#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <dirent.h>
#include <unistd.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/xattr.h>

#define SRCBIN "/system/bin"

static int count_entries(const char *p)
{
    DIR *d = opendir(p);
    if (!d)
        return -1;
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") && strcmp(de->d_name, ".."))
            n++;
    }
    closedir(d);
    return n;
}

/* Bind src onto clone/name, unless the live /system/bin clone already has it
 * (which happens when Magisk's own module overlay mounted successfully). */
static int bind_extra(const char *clone, const char *name, const char *src, int *added)
{
    char dst[512];
    struct stat st;
    snprintf(dst, sizeof(dst), "%s/%s", clone, name);
    if (lstat(dst, &st) == 0)
        return 0;

    int fd = open(dst, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0700);
    if (fd < 0) {
        fprintf(stderr, "create %s: %s\n", dst, strerror(errno));
        return 1;
    }
    close(fd);
    if (mount(src, dst, NULL, MS_BIND, NULL) != 0) {
        fprintf(stderr, "bind %s -> %s: %s\n", src, dst, strerror(errno));
        unlink(dst);
        return 1;
    }
    (*added)++;
    return 0;
}

static int link_extra(const char *clone, const char *name, const char *target, int *added)
{
    char dst[512];
    struct stat st;
    snprintf(dst, sizeof(dst), "%s/%s", clone, name);
    if (lstat(dst, &st) == 0)
        return 0;
    if (symlink(target, dst) != 0) {
        fprintf(stderr, "symlink %s -> %s: %s\n", dst, target, strerror(errno));
        return 1;
    }
    (*added)++;
    return 0;
}

static int build(const char *clone, const char *magisk, int do_mount)
{
    umount2(clone, MNT_DETACH);
    mkdir(clone, 0755);
    if (mount("tmpfs", clone, "tmpfs", 0, "mode=0755,size=16m") != 0) {
        fprintf(stderr, "mount tmpfs %s: %s\n", clone, strerror(errno));
        return 1;
    }

    int dfd = open(SRCBIN, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    int dfd2 = open(SRCBIN, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd < 0 || dfd2 < 0) {
        fprintf(stderr, "open %s: %s\n", SRCBIN, strerror(errno));
        return 1;
    }
    DIR *d = fdopendir(dfd2);
    if (!d) { fprintf(stderr, "fdopendir: %s\n", strerror(errno)); return 1; }

    struct dirent *de;
    int nf = 0, nd = 0, nl = 0, ns = 0, total = 0;
    while ((de = readdir(d)) != NULL) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
            continue;
        total++;
        char src[512], dst[512];
        struct stat st;
        snprintf(src, sizeof(src), "/proc/self/fd/%d/%s", dfd, de->d_name);
        snprintf(dst, sizeof(dst), "%s/%s", clone, de->d_name);
        if (fstatat(dfd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            fprintf(stderr, "stat %s: %s\n", de->d_name, strerror(errno));
            ns++;
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            if (mkdir(dst, st.st_mode & 07777) != 0 && errno != EEXIST) {
                fprintf(stderr, "mkdir %s: %s\n", dst, strerror(errno));
                ns++;
                continue;
            }
            if (mount(src, dst, NULL, MS_BIND | MS_REC, NULL) != 0) {
                fprintf(stderr, "bind dir %s: %s\n", de->d_name, strerror(errno));
                ns++;
                continue;
            }
            nd++;
        } else if (S_ISLNK(st.st_mode)) {
            char tgt[512];
            ssize_t n = readlinkat(dfd, de->d_name, tgt, sizeof(tgt) - 1);
            if (n < 0) {
                fprintf(stderr, "readlink %s: %s\n", de->d_name, strerror(errno));
                ns++;
                continue;
            }
            tgt[n] = 0;
            if (symlink(tgt, dst) != 0 && errno != EEXIST) {
                fprintf(stderr, "symlink %s: %s\n", de->d_name, strerror(errno));
                ns++;
                continue;
            }
            nl++;
        } else if (S_ISREG(st.st_mode)) {
            int fd = open(dst, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0700);
            if (fd < 0 && errno != EEXIST) {
                fprintf(stderr, "create %s: %s\n", dst, strerror(errno));
                ns++;
                continue;
            }
            if (fd >= 0) close(fd);
            if (mount(src, dst, NULL, MS_BIND, NULL) != 0) {
                fprintf(stderr, "bind file %s: %s\n", de->d_name, strerror(errno));
                ns++;
                continue;
            }
            nf++;
        } else {
            fprintf(stderr, "skip special entry %s (mode %07o)\n", de->d_name, st.st_mode);
            ns++;
        }
    }
    closedir(d); /* closes dfd2 */

    printf("mirror: total=%d reg=%d dir=%d lnk=%d skipped=%d\n", total, nf, nd, nl, ns);
    if (ns != 0 || total < 300 || nf + nd + nl != total) {
        fprintf(stderr, "ABORT: incomplete mirror, not mounting\n");
        return 2;
    }

    struct stat st;
    char su[512];
    snprintf(su, sizeof(su), "%s/su", clone);
    int added = 0;
    int su_present = (lstat(su, &st) == 0);

    /* Bind the exact magisk64 inode as su so the daemon's is_client()
     * check (same st_dev/st_ino as its own exe) accepts non-root callers. */
    unlink(su);
    {
        int fd = open(su, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0700);
        if (fd < 0) {
            fprintf(stderr, "ABORT: could not create su placeholder: %s\n", strerror(errno));
            return 3;
        }
        close(fd);
    }
    if (mount(magisk, su, NULL, MS_BIND, NULL) != 0) {
        fprintf(stderr, "ABORT: could not bind su: %s\n", strerror(errno));
        return 3;
    }
    if (!su_present)
        added++;

    /* Magisk normally injects its CLI and applets into PATH as part of its
     * /system overlay. If that overlay is unavailable (the exploit lacks
     * CAP_DAC_OVERRIDE / CAP_MAC_ADMIN), the manager sees /system/bin/su but
     * no /system/bin/magisk and reports "a su binary not from Magisk", and
     * `magisk -v` fails so the whole manager UI thinks Magisk is missing.
     * Mirror Magisk's own injection here as a guaranteed fallback. */
    if (bind_extra(clone, "magisk", magisk, &added) != 0)
        return 3;
    {
        char mpol[512];
        const char *slash = strrchr(magisk, '/');
        mpol[0] = 0;
        if (slash) {
            size_t dlen = (size_t)(slash - magisk);
            if (dlen + sizeof("/magiskpolicy") < sizeof(mpol)) {
                memcpy(mpol, magisk, dlen);
                strcpy(mpol + dlen, "/magiskpolicy");
            }
        } else {
            strcpy(mpol, "magiskpolicy");
        }
        struct stat pst;
        if (mpol[0] && lstat(mpol, &pst) == 0 &&
            bind_extra(clone, "magiskpolicy", mpol, &added) != 0)
            return 3;
    }
    if (link_extra(clone, "resetprop", "./magisk", &added) != 0)
        return 3;
    if (link_extra(clone, "supolicy", "./magiskpolicy", &added) != 0)
        return 3;

    /* Label the mirror root like a system dir (best effort). */
    {
        static const char ctx[] = "u:object_r:system_file:s0";
        if (setxattr(clone, "security.selinux", ctx, sizeof(ctx), 0) != 0)
            fprintf(stderr, "note: label clone root: %s\n", strerror(errno));
    }

    const char *checks[] = { "sh", "toybox", "app_process", "bootstrap/linker64", "su", "magisk" };
    for (unsigned i = 0; i < sizeof(checks) / sizeof(checks[0]); i++) {
        char p[512];
        snprintf(p, sizeof(p), "%s/%s", clone, checks[i]);
        if (lstat(p, &st) != 0) {
            fprintf(stderr, "ABORT: missing clone entry %s: %s\n", checks[i], strerror(errno));
            return 4;
        }
        printf("clone %-24s mode=%07o uid=%d gid=%d size=%lld%s\n", checks[i],
               st.st_mode, (int)st.st_uid, (int)st.st_gid, (long long)st.st_size,
               S_ISREG(st.st_mode) ? "" : " (not regular)");
    }
    if (lstat(su, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != 0) {
        fprintf(stderr, "ABORT: su is not a regular root-owned file\n");
        return 5;
    }

    if (!do_mount) {
        printf("buildonly: mirror ready at %s (not mounted)\n", clone);
        return 0;
    }

    if (mount(clone, SRCBIN, NULL, MS_BIND | MS_REC, NULL) != 0) {
        fprintf(stderr, "ABORT: final bind onto %s failed: %s\n", SRCBIN, strerror(errno));
        return 6;
    }

    struct stat a, b;
    int cnt = count_entries(SRCBIN);
    if (lstat(SRCBIN "/su", &a) != 0 || !S_ISREG(a.st_mode) || a.st_uid != 0) {
        fprintf(stderr, "POST-CHECK FAILED: %s/su missing or wrong; rolling back\n", SRCBIN);
        umount2(SRCBIN, MNT_DETACH);
        return 7;
    }
    if (lstat(SRCBIN "/sh", &b) != 0 || access(SRCBIN "/sh", X_OK) != 0) {
        fprintf(stderr, "POST-CHECK FAILED: %s/sh not executable; rolling back\n", SRCBIN);
        umount2(SRCBIN, MNT_DETACH);
        return 8;
    }
    if (cnt != total + added) {
        fprintf(stderr, "POST-CHECK FAILED: %s has %d entries, expected %d; rolling back\n",
                SRCBIN, cnt, total + added);
        umount2(SRCBIN, MNT_DETACH);
        return 9;
    }
    printf("MOUNTED %s entries=%d (su mode=%07o uid=%d size=%lld; sh mode=%07o size=%lld)\n",
           SRCBIN, cnt, a.st_mode, (int)a.st_uid, (long long)a.st_size,
           b.st_mode, (long long)b.st_size);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: %s build|buildonly|rollback <clone_dir> [<magisk64>]\n", argv[0]);
        return 2;
    }
    const char *mode = argv[1];
    const char *clone = argv[2];
    const char *magisk = argc > 3 ? argv[3] : "/debug_ramdisk/magisk64";

    if (!strcmp(mode, "rollback")) {
        if (umount2(SRCBIN, MNT_DETACH) != 0) {
            fprintf(stderr, "rollback umount %s: %s\n", SRCBIN, strerror(errno));
            return 1;
        }
        printf("rolled back %s\n", SRCBIN);
        return 0;
    }
    if (!strcmp(mode, "build"))
        return build(clone, magisk, 1);
    if (!strcmp(mode, "buildonly"))
        return build(clone, magisk, 0);
    fprintf(stderr, "unknown mode %s\n", mode);
    return 2;
}
