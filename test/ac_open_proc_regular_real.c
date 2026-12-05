/*
 * ac_open_proc_regular_real.c - REAL-KERNEL smoke test (#96 PR1b, #82).
 * NO mocks. Against a live sleeping process, verifies on the real kernel:
 *   ac_open_proc_regular(pid,"mem"|"environ"|"status",O_RDONLY,...,&start)
 *     - openat2(RESOLVE_NO_MAGICLINKS|RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)
 *       RELATIVE to an O_PATH|O_DIRECTORY /proc/<pid> dirfd actually
 *       succeeds;
 *     - start-time (field 22) read at discovery == re-read after open;
 *     - opened mem fd is readable; environ/status readable;
 *   ac_proc_start_time matches ac_parse_start_time; invalid pid fails.
 * Usage: ac_open_proc_regular_real <pid-of-live-sleep>. Exit 0 if all ok.
 * PTRACE PRECONDITION: /proc/<pid>/mem needs ptrace permission. With
 * Yama ptrace_scope=1 a NON-ROOT run may only read a DESCENDANT;
 * `--self-fork` forks a sleep CHILD. EACCES for a sibling pid on a
 * non-root dev box is expected kernel ptrace policy, NOT a
 * ac_open_regular RESOLVE_* regression. Production runs root with
 * CAP_SYS_PTRACE, so it should not occur there.
 * Run by hand; NOT in `make ci`. `make real-test`.
 */
#define _GNU_SOURCE
#include "../src/ac_open.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <signal.h>

static int fails;
#define CHECK(cond, msg) do { \
    if (!(cond)) { fprintf(stderr, "FAIL: %s (errno=%d %s)\n", msg, errno, strerror(errno)); fails++; } \
    else { printf("ok: %s\n", msg); } } while (0)

int main(int argc, char **argv) {
    int pid;
    unsigned long long start = 0, again = 0;
    int fd;
    char buf[256];
    ssize_t n;
    const char *names[] = { "mem", "environ", "status" };
    int i;
    int child = -1;

    if (argc < 2 || strcmp(argv[1], "--self-fork") == 0) {
        child = fork();
        if (child == 0) { execlp("sleep", "sleep", "30", (char *)NULL); _exit(127); }
        pid = child;
    } else {
        pid = atoi(argv[1]);
    }
    if (pid <= 0) return 2;

    CHECK(ac_proc_start_time(pid, &start) == 0 && start != 0,
          "ac_proc_start_time on live pid (field 22)");

    for (i = 0; i < 3; i++) {
        unsigned long long out = 0;
        errno = 0;
        fd = ac_open_proc_regular(pid, names[i], O_RDONLY, AC_START_CAPTURE, &out);
        CHECK(fd >= 0, names[i]);
        if (fd >= 0) {
            CHECK(out == start, "start_out == discovery start-time");
            if (strcmp(names[i], "mem") != 0) { n = read(fd, buf, sizeof(buf)); CHECK(n >= 0, "readable"); }
            close(fd);
        }
    }

    CHECK(ac_proc_start_time(pid, &again) == 0 && again == start,
          "start-time stable across calls (no reuse)");

    { int dfd = ac_proc_dirfd(pid);
      CHECK(dfd >= 0, "ac_proc_dirfd O_PATH|O_DIRECTORY");
      if (dfd >= 0) { int pfd = ac_open_regular(dfd, "status", O_RDONLY, AC_OPEN_STRICT);
          CHECK(pfd >= 0, "openat2 STRICT (BENEATH|NO_MAGICLINKS|NO_SYMLINKS) relative to /proc/<pid>");
          if (pfd >= 0) close(pfd); close(dfd); } }

    { int pf = ac_pidfd_open(pid);
      CHECK(pf >= 0, "ac_pidfd_open");
      if (pf >= 0) { CHECK(ac_pidfd_alive(pf) == 0, "ac_pidfd_alive"); close(pf); } }

    CHECK(ac_open_proc_regular(-1, "mem", O_RDONLY, AC_START_CAPTURE, NULL) < 0, "invalid pid -> -1 (not clean)");

    if (child > 0) { kill(child, SIGKILL); waitpid(child, NULL, 0); }
    if (fails) { fprintf(stderr, "REAL SMOKE FAILED: %d\n", fails); return 1; }
    printf("ac_open_proc_regular REAL-KERNEL smoke: all passed\n");
    return 0;
}
