/*
 * ac_open_proc_regular_real.c - REAL-KERNEL smoke test (#96 PR1b, #82).
 * NO mocks. Against a live process, verifies on the real kernel:
 *   ac_open_proc_regular(pid,"mem"|"environ"|"status",O_RDONLY,...,&start)
 *     - openat2(RESOLVE_NO_MAGICLINKS|RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)
 *       RELATIVE to an O_PATH|O_DIRECTORY /proc/<pid> dirfd actually
 *       succeeds (on a host where openat2 is unavailable the opens run on
 *       the openat() fallback instead; a NOTE says so);
 *     - start-time (field 22) read at discovery == re-read after open;
 *     - each fd is the file that was asked for: pread through the mem fd
 *       returns bytes the child mapped, the environ fd matches the child's
 *       inherited environment, the status fd starts with "Name:";
 *   ac_proc_start_time matches ac_parse_start_time; invalid pid fails.
 * pidfd checks are SKIPPED when pidfd_open is unavailable (ENOSYS/EPERM):
 * pidfd liveness is optional in ac_open_proc_regular().
 * Usage: ac_open_proc_regular_real [--self-fork | <pid-of-live-process>].
 *   --self-fork (the default) forks a child that maps known bytes and
 *   reports their address over a pipe, so nothing depends on an exec
 *   having finished. An external pid skips the content checks that need a
 *   known mapping. Exit 0 if all ok.
 * PTRACE PRECONDITION: /proc/<pid>/mem needs ptrace permission. With
 * Yama ptrace_scope=1 a NON-ROOT run may only read a DESCENDANT; the
 * forked child is one. EACCES for a sibling pid on a non-root dev box is
 * expected kernel ptrace policy, NOT a ac_open_regular RESOLVE_*
 * regression. Production runs root with CAP_SYS_PTRACE, so it should not
 * occur there.
 * Run by hand; NOT in `make ci`. `make real-test`.
 */
#define _GNU_SOURCE
#include "../src/ac_open.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails;
#define CHECK(cond, msg) do { \
    if (!(cond)) { fprintf(stderr, "FAIL: %s (errno=%d %s)\n", msg, errno, strerror(errno)); fails++; } \
    else { printf("ok: %s\n", msg); } } while (0)

/* Bytes the child maps (at a non-page-aligned address) before the parent
 * opens its mem fd. */
static const unsigned char PROBE[] = "AC96-KNOWN-BYTES";

/* Read until EOF or cap bytes; -1 on error. */
static ssize_t slurp(int fd, char *buf, size_t cap)
{
    size_t total = 0;

    while (total < cap) {
        ssize_t n = read(fd, buf + total, cap - total);

        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0)
            break;
        total += (size_t)n;
    }
    return (ssize_t)total;
}

/* Fork a child that maps PROBE, reports its address, then blocks until the
 * parent closes *release (or dies). No exec: when the parent has the
 * address, the child's memory and environment are final. */
static pid_t spawn_probe(unsigned long long *addr, int *release)
{
    int up[2], down[2];
    pid_t pid;
    uintptr_t a = 0;

    if (pipe2(up, O_CLOEXEC) != 0)
        return -1;
    if (pipe2(down, O_CLOEXEC) != 0) {
        close(up[0]);
        close(up[1]);
        return -1;
    }
    pid = fork();
    if (pid < 0) {
        close(up[0]);
        close(up[1]);
        close(down[0]);
        close(down[1]);
        return -1;
    }
    if (pid == 0) {
        unsigned char *p;
        char c;

        close(up[0]);
        close(down[1]);
        p = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED)
            _exit(3);
        memcpy(p + 16, PROBE, sizeof PROBE);
        a = (uintptr_t)(p + 16);
        if (write(up[1], &a, sizeof a) != (ssize_t)sizeof a)
            _exit(4);
        /* Blocks until the parent closes its end (EOF) or dies. */
        if (read(down[0], &c, 1) < 0)
            _exit(5);
        _exit(0);
    }
    close(up[1]);
    close(down[0]);
    if (read(up[0], &a, sizeof a) != (ssize_t)sizeof a) {
        close(up[0]);
        close(down[1]);
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
        return -1;
    }
    close(up[0]);
    *addr = (unsigned long long)a;
    *release = down[1];
    return pid;
}

static void check_mem(int fd, int have_probe, unsigned long long addr)
{
    unsigned char got[sizeof PROBE];
    ssize_t n;

    if (!have_probe) {
        printf("SKIP: known-byte read through the mem fd (external pid has no known mapping)\n");
        return;
    }
    memset(got, 0, sizeof got);
    n = pread(fd, got, sizeof got, (off_t)addr);
    CHECK(n == (ssize_t)sizeof got && memcmp(got, PROBE, sizeof got) == 0,
          "pread through the mem fd returns the child's known bytes");
}

static void check_environ(int fd, int have_probe)
{
    char a[4096], b[4096];
    ssize_t na, nb = -1;
    int sfd;

    if (!have_probe) {
        printf("SKIP: environ content check (external pid)\n");
        return;
    }
    na = slurp(fd, a, sizeof a);
    sfd = open("/proc/self/environ", O_RDONLY | O_CLOEXEC);
    if (sfd >= 0) {
        nb = slurp(sfd, b, sizeof b);
        close(sfd);
    }
    /* A forked child shares this process's initial environment block, so
     * the two reads are identical; /proc/<pid>/stat or status never are. */
    CHECK(na >= 0 && na == nb && memcmp(a, b, (size_t)na) == 0,
          "environ fd reads the child's inherited environment");
}

static void check_status(int fd)
{
    char buf[256];
    ssize_t n = slurp(fd, buf, sizeof buf);

    CHECK(n > 5 && memcmp(buf, "Name:", 5) == 0,
          "status fd reads /proc/<pid>/status (starts with Name:)");
}

int main(int argc, char **argv)
{
    int pid, fd, i, dfd, pf;
    int child = -1, release = -1, have_probe = 0;
    unsigned long long probe_addr = 0, start = 0, again = 0;
    const char *names[] = { "mem", "environ", "status" };

    /* The daemon probes openat2 once in main(); do the same so an
     * ENOSYS/EPERM host selects the openat() fallback before the first
     * strict open, instead of failing it. */
    if (!ac_openat2_probe())
        printf("NOTE: openat2 unavailable here; the opens below run on the "
               "openat() fallback, not on RESOLVE_*\n");

    if (argc < 2 || strcmp(argv[1], "--self-fork") == 0) {
        child = spawn_probe(&probe_addr, &release);
        if (child < 0) {
            fprintf(stderr, "cannot spawn the probe child: %s\n", strerror(errno));
            return 2;
        }
        pid = child;
        have_probe = 1;
    } else {
        pid = atoi(argv[1]);
    }
    if (pid <= 0)
        return 2;

    CHECK(ac_proc_start_time(pid, &start) == 0 && start != 0,
          "ac_proc_start_time on live pid (field 22)");

    for (i = 0; i < 3; i++) {
        unsigned long long out = 0;

        errno = 0;
        fd = ac_open_proc_regular(pid, names[i], O_RDONLY, AC_START_CAPTURE, &out);
        CHECK(fd >= 0, names[i]);
        if (fd < 0)
            continue;
        CHECK(out == start, "start_out == discovery start-time");
        if (strcmp(names[i], "mem") == 0)
            check_mem(fd, have_probe, probe_addr);
        else if (strcmp(names[i], "environ") == 0)
            check_environ(fd, have_probe);
        else
            check_status(fd);
        close(fd);
    }

    CHECK(ac_proc_start_time(pid, &again) == 0 && again == start,
          "start-time stable across calls (no reuse)");

    dfd = ac_proc_dirfd(pid);
    CHECK(dfd >= 0, "ac_proc_dirfd O_PATH|O_DIRECTORY");
    if (dfd >= 0) {
        int pfd = ac_open_regular(dfd, "status", O_RDONLY, AC_OPEN_STRICT);

        CHECK(pfd >= 0, "openat2 STRICT (BENEATH|NO_MAGICLINKS|NO_SYMLINKS) relative to /proc/<pid>");
        if (pfd >= 0)
            close(pfd);
        close(dfd);
    }

    /* pidfd is optional in ac_open_proc_regular(): skip, don't fail, when
     * the host has no pidfd_open (ENOSYS) or blocks it (EPERM). */
    pf = ac_pidfd_open(pid);
    if (pf < 0 && (errno == ENOSYS || errno == EPERM)) {
        printf("SKIP: pidfd checks (pidfd_open unavailable: %s; optional)\n",
               strerror(errno));
    } else {
        CHECK(pf >= 0, "ac_pidfd_open");
        if (pf >= 0) {
            CHECK(ac_pidfd_alive(pf) == 0, "ac_pidfd_alive");
            close(pf);
        }
    }

    CHECK(ac_open_proc_regular(-1, "mem", O_RDONLY, AC_START_CAPTURE, NULL) < 0,
          "invalid pid -> -1 (not clean)");

    if (release >= 0)
        close(release);
    if (child > 0) {
        kill(child, SIGKILL);
        waitpid(child, NULL, 0);
    }
    if (fails) {
        fprintf(stderr, "REAL SMOKE FAILED: %d\n", fails);
        return 1;
    }
    printf("ac_open_proc_regular REAL-KERNEL smoke: all passed\n");
    return 0;
}
