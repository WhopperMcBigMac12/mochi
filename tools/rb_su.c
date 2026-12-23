/*
 * rb_su - client for rb_daemon (the Rootbeer uid-0 fallback daemon).
 *
 * Usage:
 *   rb_su -c "command"        (su-compatible: whole command in one argument)
 *   rb_su command [args...]   (arguments are joined with spaces)
 *
 * Prints the command's stdout+stderr and exits with its status. Returns 255 if
 * the daemon is not running or the protocol fails.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#define DEFAULT_SOCK  "/data/local/tmp/rootbeer_daemon.sock"
#define ALT_SOCK      "/data/local/tmp/rb/rootbeer_daemon.sock"
#define FALLBACK_SOCK "/dev/rootbeer_daemon.sock"
/* Abstract socket: no filesystem path, so it works even when the uid-0 child
 * has no CAP_DAC_OVERRIDE and cannot create a socket inode. */
#define ABSTRACT_SOCK "@rootbeer_daemon"
#define MAX_RESP      (16u * 1024u * 1024u)

static int write_full(int fd, const void *buf, size_t n)
{
    const unsigned char *p = buf;

    while (n) {
        ssize_t r = write(fd, p, n);

        if (r < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        p += r;
        n -= (size_t)r;
    }
    return 0;
}

static socklen_t fill_addr(struct sockaddr_un *a, const char *path)
{
    memset(a, 0, sizeof(*a));
    a->sun_family = AF_UNIX;
    if (path[0] == '@') {
        a->sun_path[0] = '\0';
        strncpy(a->sun_path + 1, path + 1, sizeof(a->sun_path) - 2);
        return (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 +
                           strlen(path + 1));
    }
    strncpy(a->sun_path, path, sizeof(a->sun_path) - 1);
    return (socklen_t)sizeof(*a);
}

int main(int argc, char **argv)
{
    const char *env_path;
    const char *candidates[5];
    int candidate_count = 0;
    const char *single = NULL;
    char *cmd = NULL;
    size_t clen = 0;
    int fd = -1, i;
    struct sockaddr_un a;
    uint32_t n;
    char *buf;
    size_t cap = 8192, len = 0;
    ssize_t pos = -1;
    int status = 255;

    if (argc < 2) {
        fprintf(stderr, "usage: rb_su [-c] command [args...]\n");
        return 2;
    }
    if (strcmp(argv[1], "-c") == 0) {
        if (argc < 3) {
            fprintf(stderr, "usage: rb_su -c command\n");
            return 2;
        }
        single = argv[2];
        clen = strlen(single);
    } else {
        size_t total = 0;

        for (i = 1; i < argc; i++)
            total += strlen(argv[i]) + 1;
        cmd = malloc(total + 1);
        if (!cmd)
            return 255;
        cmd[0] = '\0';
        for (i = 1; i < argc; i++) {
            if (i > 1)
                strcat(cmd, " ");
            strcat(cmd, argv[i]);
        }
        clen = strlen(cmd);
    }
    if (single)
        cmd = (char *)single;
    if (clen == 0 || clen > (1024u * 1024u))
        return 255;

    env_path = getenv("RB_SOCK");
    if (env_path && *env_path)
        candidates[candidate_count++] = env_path;
    /* Prefer the abstract socket: it needs no writable directory and is the
     * only path that works when the uid-0 child lacks CAP_DAC_OVERRIDE. The
     * filesystem paths stay as fallbacks for older daemon instances. */
    candidates[candidate_count++] = ABSTRACT_SOCK;
    candidates[candidate_count++] = DEFAULT_SOCK;
    candidates[candidate_count++] = ALT_SOCK;
    candidates[candidate_count++] = FALLBACK_SOCK;

    for (i = 0; i < candidate_count; i++) {
        socklen_t alen = fill_addr(&a, candidates[i]);

        fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0)
            continue;
        if (connect(fd, (struct sockaddr *)&a, alen) == 0)
            break;
        fprintf(stderr, "rb_su: cannot connect to %s: %s\n",
                candidates[i], strerror(errno));
        close(fd);
        fd = -1;
    }
    if (fd < 0)
        return 255;

    n = htonl((uint32_t)clen);
    if (write_full(fd, &n, sizeof(n)) != 0 ||
        write_full(fd, cmd, clen) != 0) {
        fprintf(stderr, "rb_su: send failed: %s\n", strerror(errno));
        close(fd);
        return 255;
    }
    shutdown(fd, SHUT_WR);

    buf = malloc(cap);
    if (!buf) {
        close(fd);
        return 255;
    }
    for (;;) {
        ssize_t r;

        if (len == cap) {
            char *nb;

            if (cap >= MAX_RESP)
                break;
            cap *= 2;
            nb = realloc(buf, cap);
            if (!nb)
                break;
            buf = nb;
        }
        r = read(fd, buf + len, cap - len);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (r == 0)
            break;
        len += (size_t)r;
    }
    close(fd);

    for (ssize_t k = (ssize_t)len - 1; k >= 0; k--) {
        if ((size_t)k + 12 <= len && memcmp(buf + k, "__RB_EXIT__:", 12) == 0) {
            pos = k;
            break;
        }
    }
    if (pos >= 0) {
        int st = atoi(buf + pos + 12);

        if (st >= 0)
            status = st;
        if (pos > 0 && buf[pos - 1] == '\n')
            pos--;
    }
    if (pos > 0)
        fwrite(buf, 1, (size_t)pos, stdout);
    else if (pos < 0 && len > 0)
        fwrite(buf, 1, len, stdout);
    fflush(stdout);
    free(buf);
    return status;
}
