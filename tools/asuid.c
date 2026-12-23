#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <grp.h>
#include <sys/prctl.h>

/* Simulate an app-UID su client: setgroups/setgid/setuid, mark dumpable,
 * then exec the given command.  Requires CAP_SETGID/CAP_SETUID in the
 * caller's effective set. */
int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: asuid UID CMD [ARGS...]\n");
        return 2;
    }
    uid_t u = (uid_t)strtoul(argv[1], NULL, 10);
    gid_t g = (gid_t)u;
    if (setgroups(0, NULL))
        perror("setgroups");
    if (setresgid(g, g, g))
        perror("setresgid");
    if (setresuid(u, u, u))
        perror("setresuid");
    prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);
    execvp(argv[2], &argv[2]);
    perror("execvp");
    return 1;
}
