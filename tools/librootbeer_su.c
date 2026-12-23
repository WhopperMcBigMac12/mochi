// Minimal LD_PRELOAD shim for the Rootbeer runtime Magisk daemon.
//
// The exploit lands uid 0 with a reduced capability set:
//   CAP_CHOWN and CAP_DAC_OVERRIDE are missing, CAP_MAC_ADMIN is missing.
// Magisk assumes a normal root (full caps) in several places:
//
//   1. su prompt FIFOs: magiskd lchown()s /debug_ramdisk/.magisk/su_request_<pid>
//      to the manager uid. Without CAP_CHOWN that fails with EPERM and the
//      request is silently denied. We make only those FIFOs world rw instead.
//
//   2. module / Zygisk overlay: handle_modules() clones the SELinux label of
//      /system/bin onto its tmpfs worker with lsetxattr("security.selinux").
//      That needs CAP_MAC_ADMIN, which the exploit does not grant. Ignoring the
//      EPERM keeps the overlay build alive; SELinux is permissive in this flow.
//
//   3. worker tmpfs modes: commit_tmpfs()/mount_dummy() deliberately mkdir and
//      creat every worker node with mode 000 and rely on CAP_DAC_OVERRIDE (full
//      root) to keep writing inside it. With the reduced cap set that fails at
//      the second level with EACCES ("mkdir .../worker/system/bin"). We OR
//      owner rwx into worker-only mkdir/creat modes so the tree stays usable;
//      every worker node is bind-mounted over with the real file/dir, so the
//      permissions that end up in the module overlay are unchanged.
//
// No libc: this object is preloaded into a mostly static Rust binary, so it
// talks to the kernel directly.

#define AT_FDCWD (-100)
#define AT_SYMLINK_NOFOLLOW 0x100
#define EPERM 1
#define O_CREAT 0100

// aarch64 syscall numbers
#define SYS_SETXATTR 5
#define SYS_LSETXATTR 6
#define SYS_FSETXATTR 7
#define SYS_MKDIRAT 34
#define SYS_FCHMODAT 53
#define SYS_FCHOWNAT 54
#define SYS_OPENAT 56

// bionic exports errno as a function; declaring it here keeps this object
// libc-free while still reporting failures the way callers expect.
extern int *__errno(void);

static int errno_fail(long r)
{
    if (r < 0) {
        *__errno() = (int)-r;
        return -1;
    }
    return (int)r;
}

static long sys6(long n, long a, long b, long c, long d, long e, long f)
{
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    register long x5 __asm__("x5") = f;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory");
    return x0;
}

static int starts_with(const char *s, const char *p)
{
    if (!s || !p)
        return 0;
    while (*p) {
        if (*s++ != *p++)
            return 0;
    }
    return 1;
}

static int contains(const char *s, const char *p)
{
    if (!s || !p)
        return 0;
    for (; *s; s++) {
        const char *a = s;
        const char *b = p;
        while (*a && *b && *a == *b) {
            a++;
            b++;
        }
        if (!*b)
            return 1;
    }
    return 0;
}

static int is_su_request(const char *path)
{
    return contains(path, "su_request_");
}

// Magisk's per-boot scratch tree. Everything under it is private, mode-000 by
// design, and immediately bind-mounted over with the real content.
static int is_worker_path(const char *path)
{
    return contains(path, "/.magisk/worker");
}

static unsigned int worker_mode(const char *path, unsigned int mode)
{
    if (is_worker_path(path))
        mode |= 0700;
    return mode;
}

int mkdir(const char *path, unsigned int mode)
{
    return errno_fail(sys6(SYS_MKDIRAT, AT_FDCWD, (long)path,
                           (long)worker_mode(path, mode), 0, 0, 0));
}

int mkdirat(int dirfd, const char *path, unsigned int mode)
{
    return errno_fail(sys6(SYS_MKDIRAT, dirfd, (long)path,
                           (long)worker_mode(path, mode), 0, 0, 0));
}

int open(const char *path, int flags, ...)
{
    unsigned int mode = 0;
    if (flags & O_CREAT) {
        __builtin_va_list ap;
        __builtin_va_start(ap, flags);
        mode = __builtin_va_arg(ap, unsigned int);
        __builtin_va_end(ap);
    }
    return errno_fail(sys6(SYS_OPENAT, AT_FDCWD, (long)path, flags,
                           (long)worker_mode(path, mode), 0, 0));
}

int open64(const char *path, int flags, ...)
{
    unsigned int mode = 0;
    if (flags & O_CREAT) {
        __builtin_va_list ap;
        __builtin_va_start(ap, flags);
        mode = __builtin_va_arg(ap, unsigned int);
        __builtin_va_end(ap);
    }
    return errno_fail(sys6(SYS_OPENAT, AT_FDCWD, (long)path, flags,
                           (long)worker_mode(path, mode), 0, 0));
}

int openat(int dirfd, const char *path, int flags, ...)
{
    unsigned int mode = 0;
    if (flags & O_CREAT) {
        __builtin_va_list ap;
        __builtin_va_start(ap, flags);
        mode = __builtin_va_arg(ap, unsigned int);
        __builtin_va_end(ap);
    }
    return errno_fail(sys6(SYS_OPENAT, dirfd, (long)path, flags,
                           (long)worker_mode(path, mode), 0, 0));
}

int openat64(int dirfd, const char *path, int flags, ...)
{
    unsigned int mode = 0;
    if (flags & O_CREAT) {
        __builtin_va_list ap;
        __builtin_va_start(ap, flags);
        mode = __builtin_va_arg(ap, unsigned int);
        __builtin_va_end(ap);
    }
    return errno_fail(sys6(SYS_OPENAT, dirfd, (long)path, flags,
                           (long)worker_mode(path, mode), 0, 0));
}

// Paths Magisk owns / rebuilds. EPERM on metadata pushes here is expected with
// the reduced capability set and is safe to ignore.
static int is_managed_path(const char *path)
{
    return starts_with(path, "/debug_ramdisk/") ||
           starts_with(path, "/data/adb/") ||
           starts_with(path, "/system/") ||
           starts_with(path, "/system_ext/") ||
           starts_with(path, "/vendor/") ||
           starts_with(path, "/product/") ||
           starts_with(path, "/odm/");
}

int chown(const char *path, unsigned int owner, unsigned int group)
{
    if (is_su_request(path)) {
        sys6(SYS_FCHMODAT, AT_FDCWD, (long)path, 0666, 0, 0, 0);
        return 0;
    }
    long r = sys6(SYS_FCHOWNAT, AT_FDCWD, (long)path, owner, group, 0, 0);
    if (r == -EPERM && is_managed_path(path))
        return 0;
    return errno_fail(r);
}

int lchown(const char *path, unsigned int owner, unsigned int group)
{
    if (is_su_request(path)) {
        sys6(SYS_FCHMODAT, AT_FDCWD, (long)path, 0666, 0, 0, 0);
        return 0;
    }
    long r = sys6(SYS_FCHOWNAT, AT_FDCWD, (long)path, owner, group,
                  AT_SYMLINK_NOFOLLOW, 0);
    if (r == -EPERM && is_managed_path(path))
        return 0;
    return errno_fail(r);
}

static int xattr_result(long r)
{
    if (r == -EPERM)
        return 0;
    return errno_fail(r);
}

int setxattr(const char *path, const char *name, const void *value,
             unsigned long size, int flags)
{
    if (is_su_request(path))
        return 0;
    return xattr_result(
        sys6(SYS_SETXATTR, (long)path, (long)name, (long)value, (long)size, flags, 0));
}

int lsetxattr(const char *path, const char *name, const void *value,
              unsigned long size, int flags)
{
    if (is_su_request(path))
        return 0;
    return xattr_result(
        sys6(SYS_LSETXATTR, (long)path, (long)name, (long)value, (long)size, flags, 0));
}

int fsetxattr(int fd, const char *name, const void *value,
              unsigned long size, int flags)
{
    return xattr_result(
        sys6(SYS_FSETXATTR, (long)fd, (long)name, (long)value, (long)size, flags, 0));
}
