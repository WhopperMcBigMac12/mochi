/*
 * mochi_magisk.c -- Magisk-compatible root layer for Rootbeer-Mochi.
 *
 * Runs after mochi_q2 has committed init_cred.  It provides the parts of
 * Magisk that live above the kernel:
 *
 *   - /system overlay mounted in init's mount namespace (setns on
 *     /proc/1/ns/mnt), with /system/bin/su served by a local daemon
 *   - module mounting for /data/adb/modules (system, system_ext,
 *     product, vendor, odm), .replace -> opaque, skip_mount honoured
 *   - post-fs-data.d, service.d and per-module scripts at root time
 *   - su client/daemon on /dev/mochi_su
 *
 * It is not Magisk: no magiskinit, no boot image patch, no Zygisk.  The
 * bootloader stays locked; everything here dies at reboot.
 */

#define _GNU_SOURCE

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif
#ifndef CLONE_NEWNS
#define CLONE_NEWNS 0x00020000
#endif
#ifndef __NR_setns
#define __NR_setns 268
#endif

#define ADB_DIR     "/data/adb"
#define MOCHI_DIR   ADB_DIR "/mochi"
#define MODULES_DIR ADB_DIR "/modules"
#define PFS_DIR     ADB_DIR "/post-fs-data.d"
#define SVC_DIR     ADB_DIR "/service.d"
#define MSU_SOCK    "/dev/mochi_su"
#define MSU_MAGIC   0x4d535531u
#define MSU_F_INTERACTIVE 1u

#define ARRAY_LEN(a) ((int)(sizeof(a) / sizeof((a)[0])))

static const char *g_parts[] = { "system", "system_ext", "product", "vendor", "odm" };

struct mod {
	char name[128];
	char path[PATH_MAX];
	int skip_mount;
};

struct msu_hdr {
	uint32_t magic;
	uint32_t uid;
	uint32_t gid;
	uint32_t argc;
	uint32_t flags;
};

static void logmsg(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	fputs("[mochi] ", stdout);
	vfprintf(stdout, fmt, ap);
	va_end(ap);
	fflush(stdout);
}
#define LOG(...) logmsg(__VA_ARGS__)

/* ------------------------------------------------------------------ */
/* small helpers                                                       */
/* ------------------------------------------------------------------ */

static int write_full(int fd, const void *buf, size_t len)
{
	const char *p = buf;

	while (len) {
		ssize_t n = write(fd, p, len);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		p += n;
		len -= (size_t)n;
	}
	return 0;
}

static int read_full(int fd, void *buf, size_t len)
{
	char *p = buf;

	while (len) {
		ssize_t n = read(fd, p, len);

		if (n == 0)
			return -1;
		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		p += n;
		len -= (size_t)n;
	}
	return 0;
}

static int join(char *out, size_t n, const char *a, const char *b)
{
	int r = snprintf(out, n, "%s/%s", a, b);

	if (r < 0 || (size_t)r >= n) {
		errno = ENAMETOOLONG;
		return -1;
	}
	return 0;
}

static int mkdir_p(const char *path, mode_t mode)
{
	char tmp[PATH_MAX];
	size_t len, i;

	if (!path || !*path)
		return -1;
	len = strlen(path);
	if (len >= sizeof(tmp)) {
		errno = ENAMETOOLONG;
		return -1;
	}
	memcpy(tmp, path, len + 1);
	while (len > 1 && tmp[len - 1] == '/')
		tmp[--len] = 0;
	for (i = 1; i < len; i++) {
		if (tmp[i] != '/')
			continue;
		tmp[i] = 0;
		if (mkdir(tmp, mode) && errno != EEXIST)
			return -1;
		tmp[i] = '/';
	}
	if (mkdir(tmp, mode) && errno != EEXIST)
		return -1;
	return 0;
}

static int rm_rf(const char *path)
{
	struct stat st;

	if (lstat(path, &st))
		return errno == ENOENT ? 0 : -1;
	if (S_ISDIR(st.st_mode)) {
		DIR *d = opendir(path);

		if (d) {
			struct dirent *de;

			while ((de = readdir(d))) {
				char child[PATH_MAX];

				if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
					continue;
				if (join(child, sizeof(child), path, de->d_name) < 0)
					continue;
				rm_rf(child);
			}
			closedir(d);
		}
		return rmdir(path);
	}
	return unlink(path);
}

static int copy_file(const char *src, const char *dst, mode_t mode)
{
	char buf[65536];
	int in, out, rc = 0;
	ssize_t n;

	in = open(src, O_RDONLY | O_CLOEXEC);
	if (in < 0)
		return -1;
	unlink(dst);
	out = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode & 07777);
	if (out < 0) {
		close(in);
		return -1;
	}
	while ((n = read(in, buf, sizeof(buf))) > 0) {
		ssize_t off = 0;

		while (off < n) {
			ssize_t w = write(out, buf + off, (size_t)(n - off));

			if (w < 0) {
				if (errno == EINTR)
					continue;
				rc = -1;
				break;
			}
			off += w;
		}
		if (rc)
			break;
	}
	if (n < 0)
		rc = -1;
	close(in);
	if (fchmod(out, mode & 07777) < 0)
		rc = -1;
	if (close(out) < 0)
		rc = -1;
	return rc;
}

static void set_opaque(const char *path)
{
	if (lsetxattr(path, "trusted.overlay.opaque", "y", 1, 0) < 0)
		LOG("[!] opaque %s: %s\n", path, strerror(errno));
}

/* Copy src into dst.  .replace marks the containing directory opaque.
 * root_own forces 0:0 so overlay content looks like system content. */
static int copy_tree(const char *src, const char *dst, int *opaque, int root_own)
{
	DIR *d;
	struct dirent *de;

	if (mkdir_p(dst, 0755) < 0)
		return -1;
	d = opendir(src);
	if (!d)
		return -1;
	while ((de = readdir(d))) {
		char s[PATH_MAX], t[PATH_MAX];
		struct stat st;

		if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
			continue;
		if (!strcmp(de->d_name, ".replace")) {
			if (opaque)
				*opaque = 1;
			continue;
		}
		if (join(s, sizeof(s), src, de->d_name) < 0)
			continue;
		if (join(t, sizeof(t), dst, de->d_name) < 0)
			continue;
		if (lstat(s, &st) < 0)
			continue;
		if (S_ISDIR(st.st_mode)) {
			int op = 0;

			if (copy_tree(s, t, &op, root_own) < 0)
				continue;
			if (op)
				set_opaque(t);
		} else if (S_ISLNK(st.st_mode)) {
			char buf[PATH_MAX];
			ssize_t n = readlink(s, buf, sizeof(buf) - 1);

			if (n < 0)
				continue;
			buf[n] = 0;
			unlink(t);
			if (symlink(buf, t) < 0)
				continue;
		} else if (S_ISREG(st.st_mode)) {
			if (copy_file(s, t, st.st_mode) < 0)
				continue;
		} else if (S_ISCHR(st.st_mode) || S_ISBLK(st.st_mode)) {
			unlink(t);
			if (mknod(t, st.st_mode, st.st_rdev) < 0)
				continue;
		} else {
			continue;
		}
		chmod(t, st.st_mode & 07777);
		lchown(t, root_own ? 0 : st.st_uid, root_own ? 0 : st.st_gid);
	}
	closedir(d);
	return 0;
}

static int enter_init_mnt(void)
{
	int fd, rc;

	fd = open("/proc/1/ns/mnt", O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		LOG("[!] open /proc/1/ns/mnt: %s\n", strerror(errno));
		return -1;
	}
	rc = (int)syscall(__NR_setns, fd, CLONE_NEWNS);
	if (rc < 0)
		LOG("[!] setns(init mnt): %s\n", strerror(errno));
	else
		LOG("[+] joined init mount namespace\n");
	close(fd);
	return rc;
}

/* ------------------------------------------------------------------ */
/* modules                                                             */
/* ------------------------------------------------------------------ */

static int mod_cmp(const void *a, const void *b)
{
	return strcmp(((const struct mod *)a)->name, ((const struct mod *)b)->name);
}

static int scan_modules(struct mod *mods, int cap)
{
	DIR *d;
	struct dirent *de;
	int n = 0;

	d = opendir(MODULES_DIR);
	if (!d)
		return 0;
	while ((de = readdir(d)) && n < cap) {
		char p[PATH_MAX], f[PATH_MAX];
		struct stat st;
		struct mod *m;

		if (de->d_name[0] == '.')
			continue;
		if (join(p, sizeof(p), MODULES_DIR, de->d_name) < 0)
			continue;
		if (lstat(p, &st) < 0 || !S_ISDIR(st.st_mode))
			continue;
		if (join(f, sizeof(f), p, "disable") < 0 || access(f, F_OK) == 0)
			continue;
		if (join(f, sizeof(f), p, "remove") < 0 || access(f, F_OK) == 0)
			continue;
		m = &mods[n++];
		snprintf(m->name, sizeof(m->name), "%s", de->d_name);
		snprintf(m->path, sizeof(m->path), "%s", p);
		m->skip_mount = join(f, sizeof(f), p, "skip_mount") == 0 &&
				access(f, F_OK) == 0;
	}
	closedir(d);
	qsort(mods, (size_t)n, sizeof(*mods), mod_cmp);
	return n;
}

/* ------------------------------------------------------------------ */
/* overlay mounting                                                    */
/* ------------------------------------------------------------------ */

static int mounted_by_us(const char *mp)
{
	FILE *f;
	char line[4096];
	int found = 0;

	f = fopen("/proc/self/mounts", "re");
	if (!f)
		return 0;
	while (fgets(line, sizeof(line), f)) {
		char dev[512], point[512], fs[64];

		if (sscanf(line, "%511s %511s %63s", dev, point, fs) != 3)
			continue;
		if (strcmp(point, mp) || strcmp(fs, "overlay"))
			continue;
		if (!strstr(line, MOCHI_DIR))
			continue;
		found = 1;
		break;
	}
	fclose(f);
	return found;
}

static int install_su(const char *upper)
{
	char exe[PATH_MAX], dir[PATH_MAX], dst[PATH_MAX];
	ssize_t n;

	n = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
	if (n <= 0)
		return -1;
	exe[n] = 0;
	if (!strncmp(exe, "/system/", 8)) {
		LOG("[!] running from %s, cannot install su\n", exe);
		return -1;
	}
	if (join(dir, sizeof(dir), upper, "bin") < 0 || mkdir_p(dir, 0755) < 0)
		return -1;
	if (join(dst, sizeof(dst), dir, "su") < 0 || copy_file(exe, dst, 0755) < 0)
		return -1;
	chown(dst, 0, 0);
	chmod(dst, 0755);
	if (join(dir, sizeof(dir), upper, "xbin") < 0 || mkdir_p(dir, 0755) < 0)
		return -1;
	if (join(dst, sizeof(dst), dir, "su") < 0 || copy_file(exe, dst, 0755) < 0)
		return -1;
	chown(dst, 0, 0);
	chmod(dst, 0755);
	LOG("[+] installed /system/bin/su\n");
	return 0;
}

static int mount_partition(const char *part, struct mod *mods, int nmod)
{
	char lower[PATH_MAX], stage[PATH_MAX], upper[PATH_MAX], work[PATH_MAX];
	char opts[3 * PATH_MAX];
	int i, have = 0, op = 0;

	snprintf(lower, sizeof(lower), "/%s", part);
	if (access(lower, F_OK))
		return 0;
	snprintf(stage, sizeof(stage), "%s/mnt/%s", MOCHI_DIR, part);
	if (join(upper, sizeof(upper), stage, "upper") < 0 ||
	    join(work, sizeof(work), stage, "work") < 0)
		return -1;
	if (mounted_by_us(lower))
		umount2(lower, MNT_DETACH);
	rm_rf(upper);
	rm_rf(work);
	if (mkdir_p(upper, 0755) < 0 || mkdir_p(work, 0755) < 0)
		return -1;
	for (i = 0; i < nmod; i++) {
		char src[PATH_MAX];
		struct stat st;

		if (mods[i].skip_mount)
			continue;
		if (join(src, sizeof(src), mods[i].path, part) < 0)
			continue;
		if (lstat(src, &st) < 0 || !S_ISDIR(st.st_mode))
			continue;
		if (copy_tree(src, upper, &op, 1) < 0) {
			LOG("[!] copy %s: %s\n", src, strerror(errno));
			continue;
		}
		if (op) {
			set_opaque(upper);
			op = 0;
		}
		have = 1;
	}
	if (!strcmp(part, "system")) {
		install_su(upper);
		have = 1;
	}
	if (!have)
		return 0;
	snprintf(opts, sizeof(opts), "lowerdir=%s,upperdir=%s,workdir=%s",
		 lower, upper, work);
	if (mount("overlay", lower, "overlay", 0, opts) < 0) {
		LOG("[!] overlay %s: %s\n", lower, strerror(errno));
		return -1;
	}
	LOG("[+] overlay %s\n", lower);
	return 1;
}

static void unmount_all(void)
{
	int i;

	for (i = ARRAY_LEN(g_parts) - 1; i >= 0; i--) {
		char mp[PATH_MAX];

		snprintf(mp, sizeof(mp), "/%s", g_parts[i]);
		if (mounted_by_us(mp)) {
			if (umount2(mp, MNT_DETACH) < 0)
				LOG("[!] umount %s: %s\n", mp, strerror(errno));
			else
				LOG("[+] unmounted %s\n", mp);
		}
	}
}

static int do_mount(void)
{
	struct mod mods[64];
	int i, n;

	if (geteuid() != 0) {
		fprintf(stderr, "mochi_magisk: root required\n");
		return 1;
	}
	enter_init_mnt();
	n = scan_modules(mods, ARRAY_LEN(mods));
	LOG("[*] %d module(s)\n", n);
	for (i = 0; i < ARRAY_LEN(g_parts); i++)
		mount_partition(g_parts[i], mods, n);
	return 0;
}

/* ------------------------------------------------------------------ */
/* scripts                                                             */
/* ------------------------------------------------------------------ */

static void run_script(const char *path, int background)
{
	pid_t p = fork();

	if (p < 0)
		return;
	if (p == 0) {
		setsid();
		if (background) {
			int fd = open("/dev/null", O_RDWR);

			if (fd >= 0) {
				dup2(fd, 0);
				dup2(fd, 1);
				dup2(fd, 2);
				if (fd > 2)
					close(fd);
			}
		}
		execl("/system/bin/sh", "sh", path, (char *)NULL);
		_exit(127);
	}
	LOG("[*] script %s pid=%d%s\n", path, (int)p, background ? " (bg)" : "");
	if (background)
		return;
	while (waitpid(p, NULL, 0) < 0 && errno == EINTR)
		;
}

static void run_dir(const char *dir, int background)
{
	struct dirent **list = NULL;
	int n, i;

	n = scandir(dir, &list, NULL, alphasort);
	if (n <= 0) {
		free(list);
		return;
	}
	for (i = 0; i < n; i++) {
		char p[PATH_MAX];
		struct stat st;

		if (list[i]->d_name[0] == '.') {
			free(list[i]);
			continue;
		}
		if (join(p, sizeof(p), dir, list[i]->d_name) == 0 &&
		    stat(p, &st) == 0 && S_ISREG(st.st_mode))
			run_script(p, background);
		free(list[i]);
	}
	free(list);
}

static void run_module_named(struct mod *mods, int nmod, const char *name, int bg)
{
	int i;

	for (i = 0; i < nmod; i++) {
		char p[PATH_MAX];

		if (join(p, sizeof(p), mods[i].path, name) < 0)
			continue;
		if (access(p, F_OK) == 0)
			run_script(p, bg);
	}
}

/* ------------------------------------------------------------------ */
/* status                                                              */
/* ------------------------------------------------------------------ */

static void print_status(void)
{
	FILE *f;
	char line[4096];
	char buf[64];
	int fd;

	LOG("[*] mount table:\n");
	f = fopen("/proc/self/mounts", "re");
	if (f) {
		while (fgets(line, sizeof(line), f)) {
			if (strstr(line, MOCHI_DIR) && strstr(line, "overlay"))
				LOG("    %s", line);
		}
		fclose(f);
	}
	fd = open(MOCHI_DIR "/su.pid", O_RDONLY | O_CLOEXEC);
	if (fd >= 0) {
		ssize_t n = read(fd, buf, sizeof(buf) - 1);

		close(fd);
		if (n > 0) {
			pid_t p;

			buf[n] = 0;
			p = (pid_t)atoi(buf);
			if (p > 1 && kill(p, 0) == 0)
				LOG("[*] su daemon pid=%d alive\n", (int)p);
			else
				LOG("[*] su daemon not running\n");
		}
	} else {
		LOG("[*] su daemon not running\n");
	}
}

/* ------------------------------------------------------------------ */
/* config and su policy                                                */
/* ------------------------------------------------------------------ */

static int g_allow_apps;
static uid_t g_allow_uids[32];
static int g_n_allow;

static int setup_dirs(void)
{
	int fd;

	if (mkdir_p(ADB_DIR, 0755) < 0 ||
	    mkdir_p(MODULES_DIR, 0755) < 0 ||
	    mkdir_p(PFS_DIR, 0755) < 0 ||
	    mkdir_p(SVC_DIR, 0755) < 0 ||
	    mkdir_p(MOCHI_DIR, 0700) < 0 ||
	    mkdir_p(MOCHI_DIR "/mnt", 0755) < 0)
		return -1;
	fd = open(MOCHI_DIR "/config",
		  O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
	if (fd >= 0) {
		const char *cfg = "# mochi_magisk\nallow_apps=0\nallow_uid=2000\n";

		write_full(fd, cfg, strlen(cfg));
		close(fd);
	}
	return 0;
}

static void load_config(void)
{
	FILE *f = fopen(MOCHI_DIR "/config", "re");
	char line[256];

	if (!f)
		return;
	while (fgets(line, sizeof(line), f)) {
		char *p = line;

		while (*p == ' ' || *p == '\t')
			p++;
		if (!strncmp(p, "allow_apps=", 11))
			g_allow_apps = atoi(p + 11);
		else if (!strncmp(p, "allow_uid=", 10) &&
			 g_n_allow < ARRAY_LEN(g_allow_uids))
			g_allow_uids[g_n_allow++] = (uid_t)strtoul(p + 10, NULL, 10);
	}
	fclose(f);
}

static int uid_allowed(uid_t uid)
{
	int i;

	if (uid == 0 || uid == 2000)
		return 1;
	for (i = 0; i < g_n_allow; i++)
		if (g_allow_uids[i] == uid)
			return 1;
	if (g_allow_apps && uid >= 10000)
		return 1;
	return 0;
}

/* ------------------------------------------------------------------ */
/* su daemon                                                           */
/* ------------------------------------------------------------------ */

static void handle_client(int c)
{
	struct msu_hdr h;
	char *args[66];
	uint32_t i, st;
	int bad = 0;

	memset(args, 0, sizeof(args));
	memset(&h, 0, sizeof(h));
	if (read_full(c, &h, sizeof(h)) < 0)
		goto out;
	if (h.magic != MSU_MAGIC || h.argc == 0 || h.argc > 64) {
		st = 2;
		write_full(c, &st, 4);
		goto out;
	}
	for (i = 0; i < h.argc; i++) {
		uint32_t len;

		if (read_full(c, &len, 4) < 0 || len > 4096) {
			bad = 1;
			break;
		}
		args[i] = malloc(len + 1);
		if (!args[i]) {
			bad = 1;
			break;
		}
		if (read_full(c, args[i], len) < 0) {
			bad = 1;
			break;
		}
		args[i][len] = 0;
	}
	if (bad) {
		st = 2;
		write_full(c, &st, 4);
		goto out;
	}
	if (!uid_allowed((uid_t)h.uid)) {
		st = 1;
		write_full(c, &st, 4);
		goto out;
	}
	st = 0;
	if (write_full(c, &st, 4) < 0)
		goto out;
	if (fork() == 0) {
		int fd;

		setsid();
		dup2(c, 0);
		dup2(c, 1);
		dup2(c, 2);
		if (c > 2)
			close(c);
		setgroups(0, NULL);
		setresgid(0, 0, 0);
		setresuid(0, 0, 0);
		fd = open("/proc/self/attr/exec", O_WRONLY | O_CLOEXEC);
		if (fd >= 0) {
			write(fd, "u:r:shell:s0", 12);
			close(fd);
		}
		execvp(args[0], args);
		_exit(127);
	}
	{
		int ws = 0;
		int32_t code;

		while (waitpid(-1, &ws, 0) < 0 && errno == EINTR)
			;
		code = WIFEXITED(ws) ? WEXITSTATUS(ws) : 128;
		if (!(h.flags & MSU_F_INTERACTIVE))
			write_full(c, &code, 4);
	}
out:
	for (i = 0; i < h.argc && i < 64; i++)
		free(args[i]);
	close(c);
}

static int daemon_loop(void)
{
	int srv, one = 1, lf;
	struct sockaddr_un sa;

	lf = open(MOCHI_DIR "/daemon.log",
		  O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
	if (lf >= 0) {
		dup2(lf, 1);
		dup2(lf, 2);
		if (lf > 2)
			close(lf);
	}
	setsid();
	signal(SIGPIPE, SIG_IGN);
	setenv("PATH", "/system/bin:/system/xbin:/vendor/bin:/odm/bin", 1);
	unlink(MSU_SOCK);
	srv = socket(AF_UNIX, SOCK_STREAM, 0);
	if (srv < 0)
		return 1;
	setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	memset(&sa, 0, sizeof(sa));
	sa.sun_family = AF_UNIX;
	strncpy(sa.sun_path, MSU_SOCK, sizeof(sa.sun_path) - 1);
	if (bind(srv, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
		LOG("[!] bind %s: %s\n", MSU_SOCK, strerror(errno));
		close(srv);
		return 1;
	}
	chmod(MSU_SOCK, 0666);
	listen(srv, 16);
	{
		char buf[32];
		int fd, n = snprintf(buf, sizeof(buf), "%d\n", (int)getpid());

		fd = open(MOCHI_DIR "/su.pid",
			  O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
		if (fd >= 0) {
			write_full(fd, buf, (size_t)n);
			close(fd);
		}
	}
	LOG("[+] su daemon pid=%d on %s\n", (int)getpid(), MSU_SOCK);
	for (;;) {
		int c = accept(srv, NULL, NULL);

		if (c < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (fork() == 0) {
			close(srv);
			handle_client(c);
			_exit(0);
		}
		close(c);
		while (waitpid(-1, NULL, WNOHANG) > 0)
			;
	}
	return 0;
}

static int spawn_daemon(void)
{
	pid_t p = fork();

	if (p < 0)
		return -1;
	if (p == 0) {
		setsid();
		if (fork() > 0)
			_exit(0);
		daemon_loop();
		_exit(0);
	}
	while (waitpid(p, NULL, 0) < 0 && errno == EINTR)
		;
	return 0;
}

static void stop_daemon(void)
{
	char buf[64];
	int fd = open(MOCHI_DIR "/su.pid", O_RDONLY | O_CLOEXEC);

	if (fd >= 0) {
		ssize_t n = read(fd, buf, sizeof(buf) - 1);

		close(fd);
		if (n > 0) {
			pid_t p;

			buf[n] = 0;
			p = (pid_t)atoi(buf);
			if (p > 1)
				kill(p, SIGTERM);
		}
		unlink(MOCHI_DIR "/su.pid");
	}
	unlink(MSU_SOCK);
}

/* ------------------------------------------------------------------ */
/* su client                                                           */
/* ------------------------------------------------------------------ */

static int connect_daemon(void)
{
	struct sockaddr_un sa;
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);

	if (fd < 0)
		return -1;
	memset(&sa, 0, sizeof(sa));
	sa.sun_family = AF_UNIX;
	strncpy(sa.sun_path, MSU_SOCK, sizeof(sa.sun_path) - 1);
	if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
		close(fd);
		return -1;
	}
	return fd;
}

static char *read_all(int fd, size_t *out)
{
	size_t cap = 8192, len = 0;
	char *buf = malloc(cap);

	if (!buf)
		return NULL;
	for (;;) {
		ssize_t n;

		if (len == cap) {
			char *nb;

			if (cap >= (64u << 20)) {
				free(buf);
				errno = EFBIG;
				return NULL;
			}
			cap *= 2;
			nb = realloc(buf, cap);
			if (!nb) {
				free(buf);
				return NULL;
			}
			buf = nb;
		}
		n = read(fd, buf + len, cap - len);
		if (n == 0)
			break;
		if (n < 0) {
			if (errno == EINTR)
				continue;
			free(buf);
			return NULL;
		}
		len += (size_t)n;
	}
	*out = len;
	return buf;
}

static int relay(int fd)
{
	for (;;) {
		fd_set rf;
		int maxfd = fd > 0 ? fd : 0;

		FD_ZERO(&rf);
		FD_SET(0, &rf);
		FD_SET(fd, &rf);
		if (select(maxfd + 1, &rf, NULL, NULL, NULL) < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (FD_ISSET(0, &rf)) {
			char b[4096];
			ssize_t n = read(0, b, sizeof(b));

			if (n <= 0)
				return 0;
			if (write_full(fd, b, (size_t)n) < 0)
				return -1;
		}
		if (FD_ISSET(fd, &rf)) {
			char b[4096];
			ssize_t n = read(fd, b, sizeof(b));

			if (n <= 0)
				return 0;
			if (write_full(1, b, (size_t)n) < 0)
				return -1;
		}
	}
}

static int su_client(int argc, char **argv)
{
	struct msu_hdr h;
	char *cmd[66];
	int n = 0, i, fd, interactive = 0;
	uint32_t st;

	if (argc >= 1 && (!strcmp(argv[0], "-h") || !strcmp(argv[0], "--help"))) {
		printf("usage: su [-c command | command [args...]]\n");
		return 0;
	}
	if (argc >= 1 && !strcmp(argv[0], "-c")) {
		if (argc < 2) {
			fprintf(stderr, "su: -c needs a command\n");
			return 2;
		}
		cmd[n++] = "/system/bin/sh";
		cmd[n++] = "-c";
		cmd[n++] = argv[1];
	} else if (argc == 0) {
		interactive = 1;
		cmd[n++] = "/system/bin/sh";
		cmd[n++] = "-i";
	} else {
		for (i = 0; i < argc && n < 64; i++)
			cmd[n++] = argv[i];
	}
	cmd[n] = NULL;

	fd = connect_daemon();
	if (fd < 0) {
		fprintf(stderr, "su: %s: %s\n", MSU_SOCK, strerror(errno));
		fprintf(stderr, "su: run mochi_magisk --post-root first\n");
		return 1;
	}
	h.magic = MSU_MAGIC;
	h.uid = (uint32_t)getuid();
	h.gid = (uint32_t)getgid();
	h.argc = (uint32_t)n;
	h.flags = interactive ? MSU_F_INTERACTIVE : 0;
	if (write_full(fd, &h, sizeof(h)) < 0)
		goto fail;
	for (i = 0; i < n; i++) {
		uint32_t len = (uint32_t)strlen(cmd[i]);

		if (write_full(fd, &len, 4) < 0 ||
		    write_full(fd, cmd[i], len) < 0)
			goto fail;
	}
	if (!interactive)
		shutdown(fd, SHUT_WR);
	if (read_full(fd, &st, 4) < 0) {
		fprintf(stderr, "su: daemon closed the connection\n");
		close(fd);
		return 1;
	}
	if (st) {
		fprintf(stderr, "su: %s\n",
			st == 1 ? "caller not allowed" : "bad request");
		close(fd);
		return 1;
	}
	if (interactive) {
		relay(fd);
		close(fd);
		return 0;
	}
	{
		size_t len = 0;
		char *out = read_all(fd, &len);

		close(fd);
		if (!out) {
			fprintf(stderr, "su: read: %s\n", strerror(errno));
			return 1;
		}
		if (len >= 4) {
			int32_t code;

			memcpy(&code, out + len - 4, 4);
			if (len > 4)
				write_full(1, out, len - 4);
			free(out);
			return code;
		}
		free(out);
		return 1;
	}
fail:
	fprintf(stderr, "su: daemon write: %s\n", strerror(errno));
	close(fd);
	return 1;
}

/* ------------------------------------------------------------------ */
/* module install / remove                                             */
/* ------------------------------------------------------------------ */

static const char *path_base(const char *p)
{
	const char *s = strrchr(p, '/');

	return s ? s + 1 : p;
}

static int cmd_install_module(const char *src)
{
	char dst[PATH_MAX], prop[PATH_MAX];
	const char *base = path_base(src);

	if (geteuid() != 0) {
		fprintf(stderr, "mochi_magisk: root required\n");
		return -1;
	}
	if (!*base || !strcmp(base, ".") || !strcmp(base, "..")) {
		fprintf(stderr, "mochi_magisk: bad module path\n");
		return -1;
	}
	if (join(prop, sizeof(prop), src, "module.prop") < 0 ||
	    access(prop, F_OK)) {
		fprintf(stderr, "mochi_magisk: %s has no module.prop\n", src);
		return -1;
	}
	if (join(dst, sizeof(dst), MODULES_DIR, base) < 0)
		return -1;
	rm_rf(dst);
	if (mkdir_p(dst, 0755) < 0)
		return -1;
	if (copy_tree(src, dst, NULL, 0) < 0)
		return -1;
	LOG("[+] installed module %s\n", base);
	return 0;
}

static int cmd_remove_module(const char *id)
{
	char dst[PATH_MAX];

	if (geteuid() != 0) {
		fprintf(stderr, "mochi_magisk: root required\n");
		return 1;
	}
	if (!*id || strchr(id, '/') || !strcmp(id, ".") || !strcmp(id, "..")) {
		fprintf(stderr, "mochi_magisk: bad module id\n");
		return 1;
	}
	if (join(dst, sizeof(dst), MODULES_DIR, id) < 0)
		return 1;
	rm_rf(dst);
	LOG("[+] removed module %s (run --mount to refresh)\n", id);
	return 0;
}

/* ------------------------------------------------------------------ */
/* commands                                                            */
/* ------------------------------------------------------------------ */

static int cmd_post_root(int with_daemon)
{
	struct mod mods[64];
	int i, n;

	if (geteuid() != 0) {
		fprintf(stderr, "mochi_magisk: root required\n");
		return 1;
	}
	if (setup_dirs() < 0) {
		fprintf(stderr, "mochi_magisk: %s: %s\n", MOCHI_DIR,
			strerror(errno));
		return 1;
	}
	load_config();
	enter_init_mnt();
	n = scan_modules(mods, ARRAY_LEN(mods));
	LOG("[*] %d module(s)\n", n);
	for (i = 0; i < ARRAY_LEN(g_parts); i++)
		mount_partition(g_parts[i], mods, n);
	run_dir(PFS_DIR, 0);
	run_module_named(mods, n, "post-fs-data.sh", 0);
	run_dir(SVC_DIR, 1);
	run_module_named(mods, n, "service.sh", 1);
	run_module_named(mods, n, "boot-completed.sh", 1);
	print_status();
	if (with_daemon) {
		spawn_daemon();
		usleep(300000);
		print_status();
	}
	return 0;
}

static void usage(const char *prog)
{
	printf("usage: %s <command>\n"
	       "\n"
	       "  --post-root              mount modules, run scripts, start su\n"
	       "  --mount                  mount modules + install /system/bin/su\n"
	       "  --unmount                unmount overlays, stop su daemon\n"
	       "  --status                 show mounts and daemon state\n"
	       "  --install-module <dir>   copy a module into /data/adb/modules\n"
	       "  --remove-module <id>     delete a module\n"
	       "  --setup                  create /data/adb layout only\n"
	       "  --no-daemon              with --post-root: do not start su\n"
	       "  --daemon                 run the su daemon in the foreground\n"
	       "\n"
	       "su is also reachable as `%s su -c <cmd>` and, once mounted,\n"
	       "as /system/bin/su.\n", prog, prog);
}

int main(int argc, char **argv)
{
	const char *base = path_base(argv[0]);
	const char *install = NULL, *remove = NULL;
	int do_post = 0, do_mount_flag = 0, do_unmount = 0, do_status = 0;
	int do_daemon_flag = 0, do_setup = 0, with_daemon = 1, i;

	if (!strcmp(base, "su") ||
	    (argc > 1 && !strcmp(argv[1], "su"))) {
		int off = !strcmp(base, "su") ? 1 : 2;

		return su_client(argc - off, argv + off);
	}
	for (i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--post-root"))
			do_post = 1;
		else if (!strcmp(argv[i], "--mount"))
			do_mount_flag = 1;
		else if (!strcmp(argv[i], "--unmount"))
			do_unmount = 1;
		else if (!strcmp(argv[i], "--status"))
			do_status = 1;
		else if (!strcmp(argv[i], "--setup"))
			do_setup = 1;
		else if (!strcmp(argv[i], "--daemon"))
			do_daemon_flag = 1;
		else if (!strcmp(argv[i], "--no-daemon"))
			with_daemon = 0;
		else if (!strcmp(argv[i], "--install-module") && i + 1 < argc)
			install = argv[++i];
		else if (!strcmp(argv[i], "--remove-module") && i + 1 < argc)
			remove = argv[++i];
		else if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) {
			usage(base);
			return 0;
		} else {
			fprintf(stderr, "%s: unknown option %s\n", base, argv[i]);
			return 2;
		}
	}
	if (do_daemon_flag)
		return daemon_loop();
	if (install) {
		return cmd_install_module(install) < 0 ? 1 : 0;
	}
	if (remove)
		return cmd_remove_module(remove);
	if (do_unmount) {
		unmount_all();
		stop_daemon();
		return 0;
	}
	if (do_setup)
		return setup_dirs() < 0 ? 1 : 0;
	if (do_post)
		return cmd_post_root(with_daemon);
	if (do_mount_flag)
		return do_mount();
	if (do_status) {
		print_status();
		return 0;
	}
	usage(base);
	return 2;
}

/* Bionic requires PT_TLS p_align >= 64 on arm64. lld emits 8 when nothing in
 * the link asks for more, and the binary is then rejected at load:
 *   "executable's TLS segment is underaligned: alignment is 8 ... needs 64".
 * A 64-byte aligned thread-local forces the segment alignment. */
__thread char g_tls_align[64] __attribute__((used, aligned(64)));
