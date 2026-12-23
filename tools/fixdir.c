#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <sys/fsuid.h>
#include <sys/stat.h>
#include <errno.h>
#include <string.h>

/* /data/local/tmp is owned by the shell uid.  Our forged root credential has
 * no CAP_FOWNER/CAP_DAC_OVERRIDE, but we do have CAP_SETUID, so temporarily
 * adopt the owner's fsuid to chmod it, then go back to uid-0 fsuid. */
int main(int argc, char **argv) {
    const char *p = argc > 1 ? argv[1] : "/data/local/tmp";
    mode_t mode = argc > 2 ? (mode_t)strtoul(argv[2], NULL, 8) : 0777;
    int r;

    errno = 0;
    r = chmod(p, mode);           /* works if we already own it */
    if (r) {
        uid_t prev = setfsuid(2000);
        if (prev < 0) {
            perror("setfsuid(2000)");
            return 1;
        }
        errno = 0;
        r = chmod(p, mode);
        if (r)
            fprintf(stderr, "chmod as fsuid 2000: %s\n", strerror(errno));
        setfsuid(0);
    }
    fprintf(stderr, "chmod %s %04o rc=%d\n", p, (unsigned)mode, r);
    return r ? 1 : 0;
}
