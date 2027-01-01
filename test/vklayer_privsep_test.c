/*
 * SPDX-License-Identifier: MIT OR GPL-2.0-only
 *
 * vklayer_privsep_test.c -- #34 real-privilege test for the Vulkan
 * manifest JSON worker: only meaningful with real UID/GID-drop and
 * capability-clearing privileges, i.e. run as root (sudo/pkexec in CI,
 * see .github/workflows/ci.yml).  Deliberately NOT part of `make ci`:
 * the mock suite fakes root through geteuid() only, so the sandbox
 * cannot start there and the mock suite runs monolithic
 * (AC_VKLAYER_SPLIT=0) instead.
 *
 * Proves, against the real re-exec'd worker (/proc/self/exe):
 *   - blocked-on-read worker /proc status: Uid/Gid all 65534,
 *     CapEff/CapPrm/CapInh/CapBnd all zero, NoNewPrivs 1, Seccomp 2,
 *     and fd 3 is its only open fd;
 *   - a forbidden syscall and an x32-bit syscall kill the worker
 *     process with SIGSYS (not merely return EPERM);
 *   - a hung worker (never sent input) is killed by its own alarm()
 *     within a bound and reaped by the parent;
 *   - real round trips: worker output equals the monolithic result
 *     for a normal, a malformed, and an exactly-64 KiB manifest;
 *   - non-dumpable after exec, proven by a same-uid ancestor opening
 *     /proc/<pid>/environ (EACCES) with a dumpable control that opens;
 *   - a sanitized/truncated disable_environment key is never used for
 *     the environment lookup: such a layer stays listed even when the
 *     target's environment contains the sanitized/truncated name,
 *     while an ordinary ASCII key still suppresses its layer;
 *   - prints the measured per-call round-trip cost;
 *   - #161 ELF symbol worker: the same ids/capabilities/fd-3-only
 *     properties plus a 256 MiB RLIMIT_AS (the Vulkan worker stays
 *     unlimited), its own seccomp allowlist kills forbidden calls, one
 *     made from inside its parser included, and
 *     real round trips equal the in-process parse (found, missing,
 *     truncated, non-ELF) while a non-regular descriptor is refused;
 *   - #163 environ worker: the same sandbox properties, results equal to
 *     the in-process parse for every matching rule, over-long and empty
 *     environs included, and the largest request within its time limit.
 *
 * Build/run: make test/vklayer_privsep_test && sudo ./test/vklayer_privsep_test
 * (or pkexec ./test/vklayer_privsep_test where pkexec is available).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

/* Worker canary: a file that starts with this makes the ELF or environ
 * worker try a forbidden syscall as soon as its parser has read the first bytes.  The
 * daemon source below reads through this wrapper; it changes nothing for
 * any other file, and no other test's file starts this way. */
#define ELF_CANARY_MAGIC "AC-ELF-WORKER-FORBIDDEN-CANARY"

static ssize_t canary_pread(int fd, void *buf, size_t count, off_t off)
{
    ssize_t n = pread(fd, buf, count, off);

    if (off == 0 && n >= (ssize_t)sizeof(ELF_CANARY_MAGIC) &&
        memcmp(buf, ELF_CANARY_MAGIC, sizeof(ELF_CANARY_MAGIC)) == 0)
        (void)syscall(SYS_openat, -1, "", 0, 0);
    return n;
}

#define main ac_daemon_unused_main
#define pread canary_pread
#include "../src/anticheat_daemon.c"
#undef pread
#undef main

#include <grp.h>
#include <sys/mman.h>

static int failures;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL: %s\n", msg); \
        failures++; \
    } else { \
        fprintf(stderr, "PASS: %s\n", msg); \
    } \
} while (0)

/* Read all of /proc/<pid>/status into buf.  0 ok, -1 on error. */
static int read_proc_status(pid_t pid, char *buf, size_t bufsz)
{
    char path[64];
    int fd;
    size_t total = 0;

    snprintf(path, sizeof(path), "/proc/%d/status", (int)pid);
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    while (total < bufsz - 1) {
        ssize_t n = read(fd, buf + total, bufsz - 1 - total);

        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;
        total += (size_t)n;
    }
    close(fd);
    buf[total] = '\0';
    return total > 0 ? 0 : -1;
}

/* Value after "<field>:" in status text, as an unsigned integer in
 * `base`.  For Uid/Gid this is the first (real) id. */
static int status_value(const char *status, const char *field,
                        unsigned base, unsigned long long *out)
{
    char needle[48];
    const char *p;
    char *end = NULL;

    snprintf(needle, sizeof(needle), "\n%s:", field);
    p = strstr(status, needle);
    if (p)
        p += strlen(needle);
    else if (strncmp(status, field, strlen(field)) == 0 &&
             status[strlen(field)] == ':')
        p = status + strlen(field) + 1;
    else
        return -1;
    while (*p == ' ' || *p == '\t')
        p++;
    *out = strtoull(p, &end, base);
    return end != p ? 0 : -1;
}

/* All four Uid (or Gid) fields in /proc/<pid>/status equal `want`. */
static int status_all_ids(const char *status, const char *field,
                          unsigned long want)
{
    char needle[48];
    const char *p;
    int i;

    snprintf(needle, sizeof(needle), "\n%s:", field);
    p = strstr(status, needle);
    if (!p)
        return 0;
    p += strlen(needle);
    for (i = 0; i < 4; i++) {
        char *end = NULL;
        unsigned long v;

        while (*p == ' ' || *p == '\t')
            p++;
        v = strtoul(p, &end, 10);
        if (end == p || v != want)
            return 0;
        p = end;
    }
    return 1;
}

/* True iff /proc/<pid>/fd lists exactly one fd: `only`. */
static int proc_fd_only(pid_t pid, int only)
{
    char path[64];
    DIR *d;
    struct dirent *de;
    int seen = 0, ok = 1;

    snprintf(path, sizeof(path), "/proc/%d/fd", (int)pid);
    d = opendir(path);
    if (!d)
        return 0;
    while ((de = readdir(d)) != NULL) {
        char *end = NULL;
        long fd;

        if (de->d_name[0] < '0' || de->d_name[0] > '9')
            continue;
        fd = strtol(de->d_name, &end, 10);
        if (!end || *end != '\0' || fd != only)
            ok = 0;
        else
            seen = 1;
    }
    closedir(d);
    return ok && seen;
}

static long elapsed_ms(const struct timespec *a, const struct timespec *b)
{
    return (b->tv_sec - a->tv_sec) * 1000L +
           (b->tv_nsec - a->tv_nsec) / 1000000L;
}

/* Bounded reap: 0 = reaped (*status_out set), -1 = timeout. */
static int reap_bounded(pid_t pid, int timeout_ms, int *status_out,
                        long *elapsed_out)
{
    struct timespec t0, now;

    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (;;) {
        pid_t r = waitpid(pid, status_out, WNOHANG);

        if (r == pid) {
            struct timespec t1;

            clock_gettime(CLOCK_MONOTONIC, &t1);
            if (elapsed_out)
                *elapsed_out = elapsed_ms(&t0, &t1);
            return 0;
        }
        if (r < 0 && errno != EINTR)
            return -1;
        clock_gettime(CLOCK_MONOTONIC, &now);
        if (elapsed_ms(&t0, &now) >= timeout_ms)
            return -1;
        {
            struct timespec req = { 0, 5000000L };

            nanosleep(&req, NULL);
        }
    }
}

/* Fork + real sandbox hardening + fexecve of this test binary as the
 * worker, but WITHOUT sending anything: the worker blocks in its
 * seccomp-filtered recv().  Parent keeps parent_sock. */
static pid_t spawn_blocked_worker(int *parent_sock)
{
    int sv[2];
    int exe_fd;
    pid_t pid;

    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) < 0)
        return -1;
    exe_fd = open("/proc/self/exe", O_RDONLY | O_CLOEXEC);
    if (exe_fd < 0) {
        close(sv[0]);
        close(sv[1]);
        return -1;
    }
    pid = fork();
    if (pid == 0) {
        close(sv[0]);
        ac_worker_exec(exe_fd, sv[1], AC_VKLAYER_WORKER_CMD);   /* noreturn */
    }
    close(sv[1]);
    close(exe_fd);
    if (pid < 0) {
        close(sv[0]);
        return -1;
    }
    *parent_sock = sv[0];
    return pid;
}

/* Send one wire_in packet; expect a full-packet send. */
static int send_wire(int sock, const char *json, size_t len, int truncated)
{
    struct ac_vklayer_wire_in in;
    size_t send_len;
    ssize_t n;

    memset(&in, 0, sizeof(in));
    in.version = AC_VKLAYER_WORKER_VERSION;
    in.kind = AC_VKLAYER_WORKER_KIND;
    in.len = (uint32_t)len;
    in.truncated = truncated ? 1U : 0U;
    if (len)
        memcpy(in.json, json, len);
    send_len = offsetof(struct ac_vklayer_wire_in, json) + len;
    n = send(sock, &in, send_len, MSG_NOSIGNAL);
    return n == (ssize_t)send_len ? 0 : -1;
}

/* Bounded full-packet reply wait for directly-exec'd worker-entry
 * fixtures, which bypass the launcher's alarm: 0 = full packet in
 * *out, -1 = timeout or error.  Callers kill+reap the child on -1. */
static int recv_reply_deadline(int sock, struct ac_vklayer_wire_out *out,
                               int timeout_ms)
{
    struct timespec start, now;
    struct pollfd pfd;

    if (clock_gettime(CLOCK_MONOTONIC, &start) < 0)
        return -1;
    pfd.fd = sock;
    pfd.events = POLLIN;
    for (;;) {
        long remaining;
        int rc;

        if (clock_gettime(CLOCK_MONOTONIC, &now) < 0)
            return -1;
        remaining = timeout_ms -
            (long)((now.tv_sec - start.tv_sec) * 1000L +
                   (now.tv_nsec - start.tv_nsec) / 1000000L);
        if (remaining <= 0) {
            errno = ETIMEDOUT;
            return -1;
        }
        pfd.revents = 0;
        rc = poll(&pfd, 1, (int)remaining);
        if (rc == 0) {
            errno = ETIMEDOUT;
            return -1;
        }
        if (rc < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (pfd.revents & POLLIN) {
            ssize_t n = recv(sock, out, sizeof(*out), MSG_TRUNC);

            return n == (ssize_t)sizeof(*out) ? 0 : -1;
        }
        if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
            errno = EIO;
            return -1;
        }
    }
}

/* The blocked worker must show the full sandbox posture in
 * /proc/<pid>/status, readable by this (root) parent, then complete
 * one real round trip on the same socket. */
static void test_blocked_worker_status(void)
{
    static const char valid_json[] =
        "{\"layer\":{\"name\":\"VK_LAYER_mock\",\"library_path\":\"/tmp/fake.so\","
        "\"disable_environment\":{\"DISABLE_MOCK\":\"1\"}}}";
    char status[8192];
    char self_status[8192];
    unsigned long long v = 1, baseline_filters = 0;
    int have_baseline = 0;
    int sock = -1, seccomp_on = 0, tries, status_rc = 0;
    pid_t pid;
    struct ac_vklayer_wire_out out;
    ssize_t nread;
    int wstatus = 0;

    /* Parent baseline for Seccomp_filters: under an inherited filter
     * (CI containers) the worker reports Seccomp: 2 before it ever
     * installs its own, so "own filter installed" means strictly more
     * filters than the parent started with.  Falls back to Seccomp: 2
     * when the field is absent on either side. */
    if (read_proc_status(getpid(), self_status, sizeof(self_status)) == 0 &&
        status_value(self_status, "Seccomp_filters", 10,
                     &baseline_filters) == 0)
        have_baseline = 1;

    pid = spawn_blocked_worker(&sock);
    CHECK(pid > 0, "spawn blocked worker (fork + sandbox + fexecve)");
    if (pid <= 0)
        return;
    /* Poll until the worker has installed its own filter and is
     * blocked in recv(); it stays there until we send. */
    for (tries = 0; tries < 1000 && !seccomp_on; tries++) {
        struct timespec req = { 0, 5000000L };

        if (read_proc_status(pid, status, sizeof(status)) == 0) {
            unsigned long long filters = 0;

            if (have_baseline &&
                status_value(status, "Seccomp_filters", 10, &filters) == 0) {
                if (filters > baseline_filters)
                    seccomp_on = 1;
            } else if (status_value(status, "Seccomp", 10, &v) == 0 && v == 2) {
                seccomp_on = 1;
            }
        }
        if (!seccomp_on)
            nanosleep(&req, NULL);
    }
    CHECK(seccomp_on, "blocked worker installs seccomp filter (Seccomp: 2)");
    if (!seccomp_on) {
        close(sock);
        reap_bounded(pid, 3000, &wstatus, NULL);
        return;
    }
    CHECK(status_all_ids(status, "Uid", AC_WORKER_UID),
          "blocked worker Uid: all fields are the unprivileged worker uid");
    CHECK(status_all_ids(status, "Gid", AC_WORKER_GID),
          "blocked worker Gid: all fields are the unprivileged worker gid");
    status_rc |= status_value(status, "CapEff", 16, &v);
    CHECK(status_rc == 0 && v == 0, "blocked worker CapEff: 0");
    status_rc |= status_value(status, "CapPrm", 16, &v);
    CHECK(status_rc == 0 && v == 0, "blocked worker CapPrm: 0");
    status_rc |= status_value(status, "CapInh", 16, &v);
    CHECK(status_rc == 0 && v == 0, "blocked worker CapInh: 0");
    status_rc |= status_value(status, "CapBnd", 16, &v);
    CHECK(status_rc == 0 && v == 0, "blocked worker CapBnd: 0");
    status_rc |= status_value(status, "NoNewPrivs", 10, &v);
    CHECK(status_rc == 0 && v == 1, "blocked worker NoNewPrivs: 1");
    /* Non-dumpable-after-exec is proven separately in
     * test_non_dumpable_ancestor(): a sibling tracer proves nothing
     * under Yama ptrace_scope=1 (it cannot attach to a dumpable
     * sibling either), so that test uses a same-uid ANCESTOR probe
     * with a dumpable control. */
    CHECK(proc_fd_only(pid, 3),
          "blocked worker has exactly one open fd: 3 (the SEQPACKET socket)");

    /* Same socket, one real round trip. */
    CHECK(send_wire(sock, valid_json, sizeof(valid_json) - 1, 0) == 0,
          "blocked worker: parent sends one bounded packet");
    memset(&out, 0, sizeof(out));
    nread = recv(sock, &out, sizeof(out), MSG_TRUNC);
    CHECK(nread == (ssize_t)sizeof(out) &&
          ac_vklayer_output_valid(&out, AC_VKLAYER_WORKER_VERSION,
                                  AC_VKLAYER_WORKER_KIND, 0, 0) && out.status == 1 &&
          strcmp(out.found.layer[0].name, "VK_LAYER_mock") == 0,
          "blocked worker completes a valid round trip");
    close(sock);
    CHECK(reap_bounded(pid, 3000, &wstatus, NULL) == 0 &&
          WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0,
          "blocked worker exits 0 and is reaped by the parent");
}

/* --- non-dumpable proof that Yama cannot satisfy vacuously ---
 *
 * A same-uid SIBLING cannot open /proc/<pid>/environ (or ptrace) under
 * ptrace_scope=1 whether the target is dumpable or not, and a root
 * tracer bypasses dumpability entirely.  So the prober here is an
 * ANCESTOR of the worker: an intermediary forks the real blocked
 * worker, drops to uid/gid 65534 with no effective capabilities, and
 * then opens /proc/<worker>/environ.  Ancestry satisfies Yama, the
 * dropped uid removes any capability bypass, and only the worker's
 * post-exec PR_SET_DUMPABLE=0 can deny the open.  Two controls forked
 * by the same dropped ancestor pin the semantics: a dumpable 65534
 * sleeper MUST open (else the probe itself is broken and the test
 * fails), and a known non-dumpable 65534 sleeper MUST deny.  /proc
 * directory ownership is kernel-version dependent (root for
 * non-dumpable on older kernels, the cred uid on newer ones --
 * verified 65534 for both controls on a 7.x kernel), so the worker's
 * owner is asserted against the known non-dumpable sample's owner,
 * and must be 0 exactly where dumpable and non-dumpable owners
 * differ; the environ denial is the discriminating proof. */

struct dumpable_probe_result {
    int seccomp_on;
    int drop_ok;
    int cleanup_ok;
    int controls_ready;
    int worker_alive;
    int ctrl_env_ok;
    int worker_env_eacces;
    int sample_env_eacces;
    unsigned int ctrl_owner;
    unsigned int sample_owner;
    unsigned int worker_owner;
};

static int probe_drop_worker_uid(void)
{
    if (setgroups(0, NULL) < 0 ||
        setresgid(AC_WORKER_GID, AC_WORKER_GID,
                  AC_WORKER_GID) < 0 ||
        setresuid(AC_WORKER_UID, AC_WORKER_UID,
                  AC_WORKER_UID) < 0)
        return -1;
    return 0;
}

/* Fork a 65534 sleeveper that drops uid itself, sets its dumpability,
 * and only THEN signals readiness on *ready_fd.  The parent waits on
 * that signal (bounded) before probing, so a uid check alone can
 * never race ahead of PR_SET_DUMPABLE. */
static pid_t spawn_dumpable_sleeper(int nondumpable, int *ready_fd)
{
    int p[2];
    pid_t pid;

    *ready_fd = -1;
    if (pipe2(p, O_CLOEXEC) < 0)
        return -1;
    pid = fork();
    if (pid == 0) {
        char byte = 'R';

        close(p[0]);
        if (probe_drop_worker_uid() < 0)
            _exit(19);
        if (prctl(PR_SET_DUMPABLE, nondumpable ? 0 : 1, 0, 0, 0) < 0)
            _exit(20);
        if (write(p[1], &byte, 1) != 1)
            _exit(21);
        close(p[1]);
        for (;;)
            pause();
    }
    close(p[1]);
    *ready_fd = p[0];
    return pid;
}

/* Bounded wait (2 s) for a control child's readiness byte. */
static int probe_wait_ready(int fd)
{
    struct pollfd pfd;
    int tries;

    if (fd < 0)
        return 0;
    pfd.fd = fd;
    pfd.events = POLLIN;
    for (tries = 0; tries < 20; tries++) {
        int rc;

        pfd.revents = 0;
        rc = poll(&pfd, 1, 100);
        if (rc < 0 && errno == EINTR)
            continue;
        if (rc <= 0)
            continue;
        if (pfd.revents & POLLIN) {
            char byte = 0;
            ssize_t n = read(fd, &byte, 1);

            return n == 1 && byte == 'R';
        }
        if (pfd.revents & (POLLHUP | POLLERR))
            return 0;
    }
    return 0;
}

static int probe_environ(pid_t pid, int *err_out)
{
    char path[64];
    int fd;

    snprintf(path, sizeof(path), "/proc/%d/environ", (int)pid);
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        close(fd);
        *err_out = 0;
        return 1;
    }
    *err_out = errno;
    return 0;
}

static unsigned int probe_proc_owner(pid_t pid)
{
    char path[64];
    struct stat st;

    snprintf(path, sizeof(path), "/proc/%d", (int)pid);
    if (stat(path, &st) < 0)
        return (unsigned int)-1;
    return (unsigned int)st.st_uid;
}

static int probe_wait_uid(pid_t pid)
{
    char status[8192];
    int tries;

    for (tries = 0; tries < 200; tries++) {
        struct timespec req = { 0, 5000000L };

        if (read_proc_status(pid, status, sizeof(status)) == 0 &&
            status_all_ids(status, "Uid", AC_WORKER_UID))
            return 1;
        nanosleep(&req, NULL);
    }
    return 0;
}

static int probe_worker_seccomp(pid_t pid)
{
    char status[8192];
    char self_status[8192];
    unsigned long long v = 0, baseline_filters = 0;
    int have_baseline = 0, tries;

    if (read_proc_status(getpid(), self_status, sizeof(self_status)) == 0 &&
        status_value(self_status, "Seccomp_filters", 10,
                     &baseline_filters) == 0)
        have_baseline = 1;
    for (tries = 0; tries < 400; tries++) {
        struct timespec req = { 0, 5000000L };

        if (read_proc_status(pid, status, sizeof(status)) == 0) {
            unsigned long long filters = 0;

            if (have_baseline &&
                status_value(status, "Seccomp_filters", 10, &filters) == 0) {
                if (filters > baseline_filters)
                    return 1;
            } else if (status_value(status, "Seccomp", 10, &v) == 0 && v == 2)
                return 1;
        }
        nanosleep(&req, NULL);
    }
    return 0;
}

/* 1 iff /proc/<pid>/stat exists and its state field (after the last
 * ')') is not Z.  A zombie worker would report the same owner and
 * EACCES environ as a live non-dumpable one, so liveness must be
 * rechecked AFTER the probe reads, not only before them. */
static int probe_worker_not_zombie(pid_t pid)
{
    char path[64];
    char buf[1024];
    char *rp;
    int fd;
    size_t total = 0;

    snprintf(path, sizeof(path), "/proc/%d/stat", (int)pid);
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return 0;
    while (total < sizeof(buf) - 1) {
        ssize_t n = read(fd, buf + total, sizeof(buf) - 1 - total);

        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;
        total += (size_t)n;
    }
    close(fd);
    buf[total] = '\0';
    rp = strrchr(buf, ')');
    return rp != NULL && rp[1] == ' ' && rp[2] != '\0' && rp[2] != 'Z';
}

static void test_non_dumpable_ancestor(void)
{
    int pipefd[2] = { -1, -1 };
    int sv[2] = { -1, -1 };
    int exe_fd = -1;
    struct dumpable_probe_result result;
    pid_t mid, reaped_mid = -1;
    int wstatus = 0;

    memset(&result, 0, sizeof(result));
    result.ctrl_owner = result.sample_owner = result.worker_owner =
        (unsigned int)-1;
    if (pipe(pipefd) < 0 || socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC,
                                       0, sv) < 0 ||
        (exe_fd = open("/proc/self/exe", O_RDONLY | O_CLOEXEC)) < 0) {
        CHECK(0, "ancestor-probe setup (pipe/socketpair/exe fd)");
        if (pipefd[0] >= 0)
            close(pipefd[0]);
        if (pipefd[1] >= 0)
            close(pipefd[1]);
        if (sv[0] >= 0)
            close(sv[0]);
        if (sv[1] >= 0)
            close(sv[1]);
        if (exe_fd >= 0)
            close(exe_fd);
        return;
    }
    mid = fork();
    if (mid == 0) {
        struct dumpable_probe_result r;
        pid_t wpid, ctrl = -1, sample = -1;
        const char *p;
        size_t left;

        memset(&r, 0, sizeof(r));
        r.ctrl_owner = r.sample_owner = r.worker_owner = (unsigned int)-1;
        r.cleanup_ok = 1;
        close(pipefd[0]);
        close(sv[0]);
        /* Controls BEFORE the worker: they drop uid themselves and
         * signal after PR_SET_DUMPABLE, and that setup (bounded 2 s
         * readiness waits) must never eat into the worker's 1 s
         * self-kill alarm window.  Controls stay alive through the
         * probe below; the worker timeout is production behaviour
         * and is not touched. */
        {
            int ctrl_ready = -1, sample_ready = -1;
            int ctrl_signalled, sample_signalled;

            ctrl = spawn_dumpable_sleeper(0, &ctrl_ready);
            sample = spawn_dumpable_sleeper(1, &sample_ready);
            ctrl_signalled = probe_wait_ready(ctrl_ready);
            sample_signalled = probe_wait_ready(sample_ready);
            if (ctrl_ready >= 0)
                close(ctrl_ready);
            if (sample_ready >= 0)
                close(sample_ready);
            r.controls_ready = ctrl_signalled && sample_signalled &&
                               (ctrl <= 0 || probe_wait_uid(ctrl)) &&
                               (sample <= 0 || probe_wait_uid(sample));
        }
        wpid = fork();
        if (wpid == 0) {
            close(pipefd[1]);
            ac_worker_exec(exe_fd, sv[1], AC_VKLAYER_WORKER_CMD);  /* noreturn */
            _exit(126);
        }
        close(sv[1]);
        close(exe_fd);
        if (wpid > 0)
            r.seccomp_on = probe_worker_seccomp(wpid);
        r.drop_ok = probe_drop_worker_uid() == 0;
        if (r.drop_ok) {
            int err = 0;

            if (wpid > 0) {
                int st = 0;
                pid_t wr = waitpid(wpid, &st, WNOHANG);

                r.worker_alive = (wr == 0 && kill(wpid, 0) == 0);
                if (r.worker_alive) {
                    int st2 = 0;

                    r.worker_owner = probe_proc_owner(wpid);
                    r.worker_env_eacces =
                        !probe_environ(wpid, &err) && err == EACCES;
                    /* Recheck AFTER the reads: if the alarm fired in
                     * between, the worker is a zombie that mimics the
                     * live non-dumpable results above.  Still WNOHANG-
                     * unreaped and not state Z proves it was alive
                     * through the probe window (it is reaped only in
                     * cleanup below). */
                    r.worker_alive =
                        waitpid(wpid, &st2, WNOHANG) == 0 &&
                        probe_worker_not_zombie(wpid);
                }
            }
            if (ctrl > 0) {
                r.ctrl_owner = probe_proc_owner(ctrl);
                r.ctrl_env_ok = probe_environ(ctrl, &err);
            }
            if (sample > 0) {
                r.sample_owner = probe_proc_owner(sample);
                r.sample_env_eacces =
                    !probe_environ(sample, &err) && err == EACCES;
            }
        }
        if (ctrl > 0) {
            kill(ctrl, SIGKILL);
            if (waitpid(ctrl, NULL, 0) != ctrl)
                r.cleanup_ok = 0;
        }
        if (sample > 0) {
            kill(sample, SIGKILL);
            if (waitpid(sample, NULL, 0) != sample)
                r.cleanup_ok = 0;
        }
        if (wpid > 0) {
            int st = 0;

            kill(wpid, SIGKILL);
            if (waitpid(wpid, &st, 0) != wpid)
                r.cleanup_ok = 0;
        }
        p = (const char *)&r;
        left = sizeof(r);
        while (left > 0) {
            ssize_t n = write(pipefd[1], p, left);

            if (n <= 0)
                break;
            p += (size_t)n;
            left -= (size_t)n;
        }
        _exit(0);
    }
    close(pipefd[1]);
    /* Keep sv[0] (the worker's peer) OPEN in this outer parent until
     * the helper has finished probing and been reaped: closing the
     * last copy makes the worker see EOF and exit, and the probe
     * would then inspect a dead process (a vacuous pass).  Closed
     * below on every path out of this function. */
    close(sv[1]);
    close(exe_fd);
    CHECK(mid > 0, "fork same-uid ancestor probe helper");
    if (mid <= 0) {
        close(pipefd[0]);
        close(sv[0]);
        return;
    }
    {
        char *p = (char *)&result;
        size_t left = sizeof(result);

        while (left > 0) {
            ssize_t n = read(pipefd[0], p, left);

            if (n < 0 && errno == EINTR)
                continue;
            if (n <= 0)
                break;
            p += (size_t)n;
            left -= (size_t)n;
        }
        close(pipefd[0]);
    }
    while ((reaped_mid = waitpid(mid, &wstatus, 0)) < 0 && errno == EINTR)
        ;
    CHECK(reaped_mid == mid && WIFEXITED(wstatus) &&
          WEXITSTATUS(wstatus) == 0,
          "ancestor probe helper reaped");
    close(sv[0]);   /* peer held open through the probe; now released */
    if (reaped_mid != mid)
        return;
    CHECK(result.seccomp_on,
          "ancestor-spawned worker installed its seccomp filter");
    CHECK(result.drop_ok,
          "ancestor helper dropped to the unprivileged worker uid");
    CHECK(result.controls_ready,
          "both controls signalled readiness after PR_SET_DUMPABLE");
    CHECK(result.worker_alive,
          "worker still alive (peer socket held open) when probed");
    CHECK(result.ctrl_env_ok,
          "control: same-uid ancestor opens dumpable 65534 control "
          "environ (probe can succeed, denial below is not vacuous)");
    CHECK(result.sample_env_eacces,
          "control: known non-dumpable 65534 sample environ denied");
    CHECK(result.worker_env_eacces,
          "blocked worker environ EACCES to same-uid ancestor "
          "(non-dumpable after exec)");
    CHECK(result.worker_owner == result.sample_owner,
          "worker /proc owner matches known non-dumpable sample owner");
    if (result.sample_owner != result.ctrl_owner)
        CHECK(result.sample_owner == 0 && result.worker_owner == 0,
              "non-dumpable /proc owner is root where the kernel "
              "exposes that distinction");
    else
        CHECK(result.worker_owner == AC_WORKER_UID,
              "worker /proc owner is cred uid (this kernel reports "
              "cred owner regardless of dumpable; environ check "
              "above discriminates)");
    CHECK(result.cleanup_ok,
          "ancestor helper killed and reaped worker and controls");
}

/* Forbidden-syscall canary in a freshly exec'd copy of this binary:
 * hidden "__ac_vklayer_test_forbidden" mode installs the worker's
 * filter, then issues the syscall.  Death must be SIGSYS. */
static void test_forbidden_exec_cmd(const char *canary, long syscall_nr,
                                    const char *what)
{
    char nr_arg[32];
    char *const argv_copy[] = {
        (char *)"vklayer_privsep_test", (char *)canary, nr_arg, NULL
    };
    char *const envp_copy[] = { NULL };
    pid_t pid;
    int wstatus = 0;

    snprintf(nr_arg, sizeof(nr_arg), "%ld", syscall_nr);
    pid = fork();
    if (pid == 0) {
        execve("/proc/self/exe", argv_copy, envp_copy);
        _exit(127);
    }
    CHECK(pid > 0, "fork forbidden-syscall canary");
    if (pid <= 0)
        return;
    {
        pid_t reaped;

        while ((reaped = waitpid(pid, &wstatus, 0)) < 0 && errno == EINTR)
            ;
        CHECK(reaped == pid, "forbidden-syscall child actually reaped");
        if (reaped != pid)
            return;
    }
    CHECK(WIFSIGNALED(wstatus) && WTERMSIG(wstatus) == SIGSYS, what);
}

static void test_forbidden_exec(long syscall_nr, const char *what)
{
    test_forbidden_exec_cmd("__ac_vklayer_test_forbidden", syscall_nr, what);
}

/* The hidden worker subcommand must refuse to run (exit 126) unless
 * fd 3 is a SOCK_SEQPACKET socket and nothing else is open.  The
 * extra-fd case is ISOLATED: stdio and every unrelated fd are closed,
 * exactly one extra non-CLOEXEC fd above 3 remains, so a gate that
 * rejected open stdio but ignored fds above 3 would still be caught.
 * The control case closes that fd and must complete a round trip. */
static void test_worker_entry_refusal(void)
{
    static const char valid_json[] =
        "{\"layer\":{\"name\":\"VK_LAYER_mock\",\"library_path\":\"/tmp/fake.so\"}}";
    char *const argv_copy[] = {
        (char *)"vklayer_privsep_test", (char *)AC_VKLAYER_WORKER_CMD,
        (char *)"3", NULL
    };
    char *const envp_copy[] = { NULL };
    pid_t pid;
    int wstatus = 0;

    /* fd 3 is a regular file, not a socket. */
    pid = fork();
    if (pid == 0) {
        int fd = open("/dev/null", O_RDONLY);

        if (fd < 0 || dup2(fd, 3) < 0)
            _exit(127);
        execve("/proc/self/exe", argv_copy, envp_copy);
        _exit(127);
    }
    CHECK(pid > 0, "fork worker-entry refusal (regular file) test");
    if (pid > 0) {
        pid_t reaped;

        while ((reaped = waitpid(pid, &wstatus, 0)) < 0 && errno == EINTR)
            ;
        CHECK(reaped == pid && WIFEXITED(wstatus) &&
              WEXITSTATUS(wstatus) == 126,
              "worker refuses fd 3 that is not a SEQPACKET socket");
    }

    /* Isolated: fd 3 is the valid socket, stdio closed, exactly one
     * extra non-CLOEXEC fd above 3 open. */
    pid = fork();
    if (pid == 0) {
        int sv[2];
        int extra, fd;

        if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) < 0)
            _exit(127);
        extra = open("/dev/null", O_RDONLY);  /* deliberately no CLOEXEC */
        if (extra < 0 || dup2(sv[1], 3) < 0)
            _exit(127);
        for (fd = 0; fd < 4096; fd++)
            if (fd != 3 && fd != extra)
                close(fd);
        execve("/proc/self/exe", argv_copy, envp_copy);
        _exit(127);
    }
    CHECK(pid > 0, "fork worker-entry refusal (isolated extra fd) test");
    if (pid > 0) {
        pid_t reaped;

        while ((reaped = waitpid(pid, &wstatus, 0)) < 0 && errno == EINTR)
            ;
        CHECK(reaped == pid && WIFEXITED(wstatus) &&
              WEXITSTATUS(wstatus) == 126,
              "worker refuses one extra fd above 3 (stdio closed)");
    }

    /* Control: same isolation but the extra fd is closed, so fd 3 is
     * the only open fd -- the worker must run and answer. */
    {
        int sv[2];
        struct ac_vklayer_wire_out out;
        ssize_t nread;

        if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) < 0) {
            CHECK(0, "control socketpair");
            return;
        }
        pid = fork();
        if (pid == 0) {
            int fd;

            if (dup2(sv[1], 3) < 0)
                _exit(127);
            for (fd = 0; fd < 4096; fd++)
                if (fd != 3)
                    close(fd);
            execve("/proc/self/exe", argv_copy, envp_copy);
            _exit(127);
        }
        close(sv[1]);
        CHECK(pid > 0, "fork worker-entry control (only fd 3 open) test");
        if (pid <= 0) {
            close(sv[0]);
            return;
        }
        CHECK(send_wire(sv[0], valid_json, sizeof(valid_json) - 1, 0) == 0,
              "control worker: parent sends one packet");
        memset(&out, 0, sizeof(out));
        /* This fixture execs the entry point directly, bypassing the
         * launcher alarm, so the reply wait needs its own deadline:
         * on timeout close, kill and reap BEFORE reporting, so a
         * stalled worker can never hang the test. */
        if (recv_reply_deadline(sv[0], &out, 3000) < 0) {
            close(sv[0]);
            kill(pid, SIGKILL);
            reap_bounded(pid, 3000, &wstatus, NULL);
            CHECK(0, "control worker reply within deadline "
                     "(timed out; child killed and reaped)");
            return;
        }
        nread = (ssize_t)sizeof(out);
        CHECK(nread == (ssize_t)sizeof(out) &&
              ac_vklayer_output_valid(&out, AC_VKLAYER_WORKER_VERSION,
                                  AC_VKLAYER_WORKER_KIND, 0, 0) && out.status == 1,
              "control worker (only fd 3) completes a valid round trip");
        close(sv[0]);
        CHECK(reap_bounded(pid, 3000, &wstatus, NULL) == 0 &&
              WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0,
              "control worker exits 0 and is reaped");
    }
}

/* A worker that is never sent input must kill itself (alarm) inside
 * its bound, and the parent must reap it. */
static void test_hung_worker(void)
{
    int sock = -1, wstatus = 0;
    long elapsed = 0;
    pid_t pid = spawn_blocked_worker(&sock);

    CHECK(pid > 0, "spawn hung worker");
    if (pid <= 0)
        return;
    CHECK(reap_bounded(pid, 6000, &wstatus, &elapsed) == 0,
          "hung worker is reaped by the parent within 6s");
    CHECK(WIFSIGNALED(wstatus) && WTERMSIG(wstatus) == SIGALRM,
          "hung worker killed by its own alarm (SIGALRM)");
    CHECK(elapsed >= 500 && elapsed < 6000,
          "hung worker death time is the armed ~1s bound, not parent kill");
    close(sock);
}

/* Any other process of the worker's uid can stop it, and then its alarm
 * can't end it. */
static void test_stopped_worker(void)
{
    int i, sock = -1, tracked = 0;
    pid_t pid = spawn_blocked_worker(&sock);
    struct timespec t0, t1;
    siginfo_t info;

    CHECK(pid > 0, "spawn a worker to stop");
    if (pid <= 0)
        return;
    CHECK(kill(pid, SIGSTOP) == 0 &&
          waitid(P_PID, (id_t)pid, &info, WSTOPPED | WNOWAIT) == 0 &&
          info.si_code == CLD_STOPPED, "the worker is stopped");
    close(sock);
    clock_gettime(CLOCK_MONOTONIC, &t0);
    ac_worker_reap(pid, AC_VKLAYER_WORKER_CMD);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    for (i = 0; i < AC_WORKER_STALE_SLOTS; i++)
        tracked |= g_ac_worker_stale_pids[i] == pid;
    CHECK(!tracked, "a stopped worker doesn't take a slot in the stale table");
    CHECK(waitpid(pid, NULL, WNOHANG) == -1 && errno == ECHILD,
          "a stopped worker is killed and reaped");
    CHECK(elapsed_ms(&t0, &t1) < 1000, "within the bounded wait");
    if (tracked) {
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
        ac_worker_reap_stale();
    }
}

/* One manifest through the real worker, for its first layer. */
static int scan_first(const char *json, size_t len, int truncated,
                      struct ac_implicit_layer *layer)
{
    struct ac_manifest_layers found;
    int rc = ac_vklayer_worker_scan(json, len, truncated, &found);

    if (rc >= 0)
        *layer = found.layer[0];
    return rc;
}

/* The same in-process. */
static int parse_first(const char *json, size_t len,
                       struct ac_implicit_layer *layer)
{
    struct ac_manifest_layers found;

    ac_parse_layer_manifest(json, len, &found);
    *layer = found.layer[0];
    return found.count > 0;
}

/* `count` is how many layers it must have. */
static void check_round_trip(const char *json, size_t len, int truncated,
                             uint32_t count, const char *what)
{
    struct ac_manifest_layers there, here;
    char msg[256];
    int rc;

    memset(&there, 0xff, sizeof(there));
    rc = ac_vklayer_worker_scan(json, len, truncated, &there);
    ac_parse_layer_manifest(json, len, &here);
    snprintf(msg, sizeof(msg), "%s: the worker finds the same %u layer(s) as "
             "in-process parsing", what, count);
    CHECK(rc == (count ? 1 : 0) && here.count == count &&
          memcmp(&there, &here, sizeof(here)) == 0, msg);
}

/* Real round trips must equal monolithic parsing: normal, malformed,
 * and an exactly-AC_MANIFEST_MAX_BYTES manifest. */
#define L(n) "{\"name\":\"" n "\",\"library_path\":\"/" n ".so\"}"

static void test_round_trips(void)
{
    static const char normal[] =
        "{\"layer\":{\"name\":\"VK_LAYER_normal\",\"library_path\":\"/tmp/normal.so\","
        "\"disable_environment\":{\"DISABLE_NORMAL\":\"1\"}}}";
    static const char incomplete[] = "{\"layer\":{\"name\":\"VK_LAYER_x\"}}";
    static const char several[] =
        "{\"layers\":[" L("A") "," L("B") ",{\"name\":\"C\","
        "\"library_path\":\"/c.so\",\"disable_environment\":{\"NO_C\":\"1\"}}]}";
    static const char nine[] =
        "{\"layers\":[" L("1") "," L("2") "," L("3") "," L("4") "," L("5") ","
        L("6") "," L("7") "," L("8") "," L("9") "]}";
    static const char garbage[] = "not json at all {{{";
    static const char quoted[] =
        "{\"layer\":{\"name\":\"VK_LAYER_\\\"quoted\\\"\",\"library_path\":\"/tmp/q.so\"}}";
    char *big;
    size_t big_len = AC_MANIFEST_MAX_BYTES;
    struct ac_implicit_layer layer;

    check_round_trip(normal, sizeof(normal) - 1, 0, 1, "normal manifest");
    check_round_trip(several, sizeof(several) - 1, 0, 3,
                     "manifest with several layers");
    check_round_trip(nine, sizeof(nine) - 1, 0, AC_MANIFEST_MAX_LAYERS,
                     "manifest with too many layers");
    check_round_trip(incomplete, sizeof(incomplete) - 1, 0, 0,
                     "malformed (incomplete) manifest");
    check_round_trip(garbage, sizeof(garbage) - 1, 0, 0, "malformed (garbage)");
    check_round_trip(quoted, sizeof(quoted) - 1, 0, 1,
                     "manifest with escaped quotes");

    /* Content evasion cases: each must be LISTED (rc 1), never
     * inconclusive -- at most the sanitized bytes differ from the
     * monolithic raw bytes. */
    {
        static const char invalid_name[] =
            "{\"layer\":{\"name\":\"VK\xffLAYER\",\"library_path\":\"/tmp/x.so\"}}";
        static const char empty_name[] =
            "{\"layer\":{\"name\":\"\",\"library_path\":\"/x.so\"}}";
        char boundary[600];
        int boundary_len, rc;

        memset(&layer, 0, sizeof(layer));
        rc = scan_first(invalid_name, sizeof(invalid_name) - 1,
                                    0, &layer);
        CHECK(rc == 1 && strcmp(layer.name, "VK?LAYER") == 0,
              "invalid-byte name listed, sanitized to '?' (not inconclusive)");

        memset(&layer, 0, sizeof(layer));
        rc = scan_first(empty_name, sizeof(empty_name) - 1,
                                    0, &layer);
        CHECK(rc == 1 && layer.name[0] == '\0' &&
              strcmp(layer.library_path, "/x.so") == 0,
              "empty name listed as a match (not inconclusive)");

        boundary_len = snprintf(boundary, sizeof(boundary),
                                "{\"layer\":{\"name\":\"n\",\"library_path\":\"");
        memset(boundary + boundary_len, 'a', 254);
        boundary_len += 254;
        boundary[boundary_len++] = (char)0xC3;  /* first byte of é */
        boundary[boundary_len++] = (char)0xA9;  /* second byte */
        boundary[boundary_len++] = '"';
        boundary[boundary_len++] = '}';
        boundary[boundary_len++] = '}';
        boundary[boundary_len] = '\0';
        memset(&layer, 0, sizeof(layer));
        rc = scan_first(boundary, (size_t)boundary_len, 0,
                                    &layer);
        CHECK(rc == 1 && strlen(layer.library_path) == 255 &&
              layer.library_path[254] == '?',
              "254-byte path + é listed, cut sequence sanitized");

        /* The disable key is lookup identity, not display text: an
         * invalid-byte or over-long key must come back with NO usable
         * disable_env (parent discarded the sanitized/truncated
         * bytes), so the layer is listed as active instead of being
         * suppressed by a lookup of "DISABLE_?" / the 255-byte prefix.
         * The end-to-end environ cases are in
         * test_disable_env_lookup() below. */
        {
            static const char invalid_disable[] =
                "{\"layer\":{\"name\":\"VK_LAYER_invd\",\"library_path\":\"/tmp/x.so\","
                "\"disable_environment\":{\"DISABLE_\xff\":\"1\"}}}";
            char long_disable[512];
            int long_len;

            memset(&layer, 0, sizeof(layer));
            rc = scan_first(invalid_disable,
                                        sizeof(invalid_disable) - 1, 0,
                                        &layer);
            CHECK(rc == 1 && layer.disable_env[0] == '\0' &&
                  strcmp(layer.name, "VK_LAYER_invd") == 0,
                  "invalid-byte disable key discarded, layer still listed");

            long_len = snprintf(long_disable, sizeof(long_disable),
                                "{\"layer\":{\"name\":\"VK_LAYER_longd\","
                                "\"library_path\":\"/tmp/x.so\","
                                "\"disable_environment\":{\"");
            memset(long_disable + long_len, 'A', 300);
            long_len += 300;
            long_len += snprintf(long_disable + long_len,
                                 sizeof(long_disable) - (size_t)long_len,
                                 "\":\"1\"}}}");
            memset(&layer, 0, sizeof(layer));
            rc = scan_first(long_disable, (size_t)long_len, 0,
                                        &layer);
            CHECK(rc == 1 && layer.disable_env[0] == '\0' &&
                  strcmp(layer.name, "VK_LAYER_longd") == 0,
                  "300-byte disable key discarded, layer still listed");
        }
    }

    big = malloc(big_len);
    CHECK(big != NULL, "allocate exactly-64 KiB manifest");
    if (big) {
        static const char prefix[] =
            "{\"layer\":{\"name\":\"VK_LAYER_big\",\"library_path\":\"/tmp/big.so\"}}";

        memset(big, ' ', big_len);
        memcpy(big, prefix, sizeof(prefix) - 1);
        check_round_trip(big, big_len, 0, 1, "exactly-64 KiB manifest");
        memset(&layer, 0, sizeof(layer));
        CHECK(scan_first(big, big_len + 1, 0, &layer) == -1,
              "over-limit manifest rejected by the worker guard");
        free(big);
    }
}
#undef L

/* One-shot directory scan through the real worker: a manifest cut at the
 * byte cap must propagate AC_LAYER_OBSERVATION_PARTIAL into the retained
 * layer (same rule as the monolithic path and periodic parser). */
static void test_oneshot_truncated_dir(void)
{
    char tdir[] = "/tmp/ac_oneshot_worker_cap_XXXXXX";
    char path[400];
    static const char head[] =
        "{\"layer\":{\"name\":\"VK_LAYER_WORKER_CAP\",\"library_path\":\"/tmp/x.so\","
        "\"padding\":\"";
    static const char tail[] =
        "\",\"disable_environment\":{\"HIDE_PAST_CAP\":\"1\"}}}";
    static char pad[4096];
    struct ac_implicit_layer layers[AC_MAX_IMPLICIT_LAYERS];
    unsigned int count = 0;
    size_t left = AC_MANIFEST_MAX_BYTES + 16;
    FILE *fp = NULL;
    int made = mkdtemp(tdir) != NULL;
    int rc = -1;

    memset(layers, 0, sizeof(layers));
    CHECK(ac_privsep_probe() == AC_PRIVSEP_MODE_SPLIT,
          "one-shot worker byte-cap fixture runs in split mode");
    CHECK(made, "one-shot worker byte-cap fixture dir created");
    if (made) {
        snprintf(path, sizeof(path), "%s/big.json", tdir);
        fp = fopen(path, "w");
        CHECK(fp != NULL, "one-shot worker byte-cap fixture writable");
        if (fp) {
            if (fwrite(head, 1, sizeof(head) - 1, fp) !=
                sizeof(head) - 1)
                left = 0;
            else
                left -= sizeof(head) - 1;
            memset(pad, ' ', sizeof(pad));
            while (left > 0) {
                size_t want = left < sizeof(pad) ? left : sizeof(pad);

                if (fwrite(pad, 1, want, fp) != want)
                    break;
                left -= want;
            }
            (void)fwrite(tail, 1, sizeof(tail) - 1, fp);
            fclose(fp);
            rc = ac_scan_implicit_layer_dir(tdir, layers, &count, 1);
            CHECK(rc == 0 && count == 1 &&
                  strcmp(layers[0].name, "VK_LAYER_WORKER_CAP") == 0 &&
                  (layers[0].flags & AC_LAYER_OBSERVATION_PARTIAL),
                  "one-shot worker byte-capped layer is kept partial");
            unlink(path);
        }
        rmdir(tdir);
    }
}

/* --- sanitized/truncated/cut disable key must never feed the lookup ---
 *
 * No fixture files anywhere: each case builds its found[] entry
 * through the REAL worker exchange (ac_vklayer_worker_scan) or the
 * shared monolithic helper, then drives the factored
 * ac_filter_active_layers() against a real sleep(1) child exec'd
 * with a crafted environment.  The invalid-byte case puts
 * DISABLE_?=1 in the environ, the 300-byte case its 255-byte prefix,
 * and the cut case (manifest capped at 64 KiB mid-key) the short
 * prefix itself: with the bugs those layers vanished; fixed, they
 * stay listed on BOTH paths.  Ordinary ASCII controls on both paths
 * prove a genuine complete key still suppresses. */
static int pid_environ_contains(pid_t pid, const char *needle, size_t nlen)
{
    char path[64];
    char buf[16384];
    size_t total = 0;
    int fd;

    snprintf(path, sizeof(path), "/proc/%d/environ", (int)pid);
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return 0;
    while (total < sizeof(buf)) {
        ssize_t n = read(fd, buf + total, sizeof(buf) - total);

        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;
        total += (size_t)n;
    }
    close(fd);
    return total >= nlen && memmem(buf, total, needle, nlen) != NULL;
}

/* One case: synthetic found[] from `found_layer`, real target child
 * with `envp`, filter must list (expect_listed=1) or suppress (0). */
static void disable_lookup_case(const struct ac_implicit_layer *found_layer,
                                char *const envp[], const char *env_needle,
                                size_t needle_len, const char *layer_name,
                                int expect_listed, const char *what)
{
    char *const target_argv[] = { (char *)"sleep", (char *)"10", NULL };
    struct ac_implicit_layer found[1];
    struct ac_implicit_layer out[1];
    char msg[320];
    pid_t target;
    int ready = 0, reaped_child = 0, listed = -2, wstatus = 0, tries;
    int n = -2;

    found[0] = *found_layer;
    target = fork();
    if (target == 0) {
        execve("/bin/sleep", target_argv, envp);
        _exit(127);
    }
    CHECK(target > 0, "fork disable-lookup target (sleep with crafted environ)");
    if (target <= 0)
        return;
    for (tries = 0; tries < 200 && !ready && !reaped_child; tries++) {
        struct timespec req = { 0, 5000000L };
        int st = 0;
        pid_t r;

        if (pid_environ_contains(target, env_needle, needle_len))
            ready = 1;
        else if ((r = waitpid(target, &st, WNOHANG)) == target)
            reaped_child = 1;
        else
            nanosleep(&req, NULL);
    }
    snprintf(msg, sizeof(msg), "%s: target environ carries the crafted entry",
             what);
    CHECK(ready, msg);
    if (ready) {
        n = ac_filter_active_layers(target, found, 1, out, 1);

        if (n == 1 && strcmp(out[0].name, layer_name) == 0)
            listed = 1;
        else if (n == 0)
            listed = 0;
    }
    if (!reaped_child) {
        kill(target, SIGTERM);
        CHECK(reap_bounded(target, 3000, &wstatus, NULL) == 0,
              "disable-lookup target reaped after filter");
    }
    snprintf(msg, sizeof(msg), "%s (filter listed=%d, expected=%d)", what,
             listed, expect_listed);
    CHECK(listed == expect_listed, msg);
}

static void test_disable_env_lookup(void)
{
    static const char invalid_manifest[] =
        "{\"layer\":{\"name\":\"VK_LAYER_ACPRIVSEP_INVALID\","
        "\"library_path\":\"/tmp/x.so\","
        "\"disable_environment\":{\"DISABLE_\xff\":\"1\"}}}";
    static const char ascii_manifest[] =
        "{\"layer\":{\"name\":\"VK_LAYER_ACPRIVSEP_ASCII\","
        "\"library_path\":\"/tmp/x.so\","
        "\"disable_environment\":{\"DISABLE_PROBE_ASCII\":\"1\"}}}";
    static char cut_manifest[AC_MANIFEST_MAX_BYTES + 1];
    static const char cut_suffix[] =
        "\"disable_environment\":{\"DISABLE_CUTPREFIX";
    char *const env_invalid[] = { (char *)"DISABLE_?=1", NULL };
    char *const env_ascii[] = { (char *)"DISABLE_PROBE_ASCII=1", NULL };
    char *const env_cut[] = { (char *)"DISABLE_CUTPREFIX=1", NULL };
    char long_manifest[640];
    char long_needle[256];
    char *long_env;
    int long_len, n;
    struct ac_implicit_layer layer;

    /* Worker-produced found[] entries (real sandboxed exchange). */
    memset(&layer, 0, sizeof(layer));
    CHECK(scan_first(invalid_manifest,
                                 sizeof(invalid_manifest) - 1, 0,
                                 &layer) == 1,
          "worker scan invalid-byte disable manifest for lookup case");
    disable_lookup_case(&layer, env_invalid, "DISABLE_?",
                        strlen("DISABLE_?"),
                        "VK_LAYER_ACPRIVSEP_INVALID", 1,
                        "worker invalid-byte key, DISABLE_?=1 in environ");

    long_len = snprintf(long_manifest, sizeof(long_manifest),
                        "{\"layer\":{\"name\":\"VK_LAYER_ACPRIVSEP_LONG\","
                        "\"library_path\":\"/tmp/x.so\","
                        "\"disable_environment\":{\"");
    memset(long_manifest + long_len, 'A', 300);
    long_len += 300;
    long_len += snprintf(long_manifest + long_len,
                         sizeof(long_manifest) - (size_t)long_len,
                         "\":\"1\"}}}");
    memset(long_needle, 'A', 255);
    long_needle[255] = '\0';
    long_env = malloc(258);
    CHECK(long_env != NULL, "allocate 255-byte-prefix environ entry");
    if (long_env) {
        char *const env_long[] = { long_env, NULL };

        memcpy(long_env, long_needle, 255);
        memcpy(long_env + 255, "=1", 3);
        memset(&layer, 0, sizeof(layer));
        CHECK(scan_first(long_manifest, (size_t)long_len, 0,
                                     &layer) == 1,
              "worker scan 300-byte disable manifest for lookup case");
        disable_lookup_case(&layer, env_long, long_needle, 255,
                            "VK_LAYER_ACPRIVSEP_LONG", 1,
                            "worker 300-byte key, 255-byte prefix in environ");
        free(long_env);
    }

    /* Manifest capped at exactly 64 KiB inside the disable key: the
     * extracted prefix is short valid ASCII with no closing quote. */
    n = snprintf(cut_manifest, sizeof(cut_manifest),
                 "{\"layer\":{\"name\":\"VK_LAYER_ACPRIVSEP_CUT\","
                 "\"library_path\":\"/tmp/x.so\",");
    memset(cut_manifest + n, ' ',
           AC_MANIFEST_MAX_BYTES - (size_t)n - (sizeof(cut_suffix) - 1));
    memcpy(cut_manifest + AC_MANIFEST_MAX_BYTES - (sizeof(cut_suffix) - 1),
           cut_suffix, sizeof(cut_suffix) - 1);
    cut_manifest[AC_MANIFEST_MAX_BYTES] = '\0';

    memset(&layer, 0, sizeof(layer));
    CHECK(scan_first(cut_manifest, AC_MANIFEST_MAX_BYTES, 1,
                                 &layer) == 1 &&
          layer.disable_env[0] == '\0',
          "worker scan cut-mid-key manifest discards the prefix");
    disable_lookup_case(&layer, env_cut, "DISABLE_CUTPREFIX",
                        strlen("DISABLE_CUTPREFIX"),
                        "VK_LAYER_ACPRIVSEP_CUT", 1,
                        "worker cut key, prefix var in environ");

    CHECK(parse_first(cut_manifest,
                                            AC_MANIFEST_MAX_BYTES,
                                            &layer) == 1 &&
          layer.disable_env[0] == '\0',
          "monolithic cut-mid-key manifest discards the prefix");
    disable_lookup_case(&layer, env_cut, "DISABLE_CUTPREFIX",
                        strlen("DISABLE_CUTPREFIX"),
                        "VK_LAYER_ACPRIVSEP_CUT", 1,
                        "monolithic cut key, prefix var in environ");

    /* Ordinary complete ASCII key still suppresses, on both paths. */
    memset(&layer, 0, sizeof(layer));
    CHECK(scan_first(ascii_manifest,
                                 sizeof(ascii_manifest) - 1, 0,
                                 &layer) == 1 &&
          strcmp(layer.disable_env, "DISABLE_PROBE_ASCII") == 0,
          "worker scan ordinary disable manifest for lookup case");
    disable_lookup_case(&layer, env_ascii, "DISABLE_PROBE_ASCII",
                        strlen("DISABLE_PROBE_ASCII"),
                        "VK_LAYER_ACPRIVSEP_ASCII", 0,
                        "worker ordinary ASCII key in environ");

    CHECK(parse_first(ascii_manifest,
                                            sizeof(ascii_manifest) - 1,
                                            &layer) == 1 &&
          strcmp(layer.disable_env, "DISABLE_PROBE_ASCII") == 0,
          "monolithic ordinary disable manifest for lookup case");
    disable_lookup_case(&layer, env_ascii, "DISABLE_PROBE_ASCII",
                        strlen("DISABLE_PROBE_ASCII"),
                        "VK_LAYER_ACPRIVSEP_ASCII", 0,
                        "monolithic ordinary ASCII key in environ");
}


/* A non-CLOEXEC fd leaked above the exe fd in the parent (dup2'd to
 * 20 here) must be closed by the child's close_range sweep: the
 * round trip still completes and the post-exec gate sees only fd 3. */
static void test_leaked_fd_round_trip(void)
{
    static const char valid_json[] =
        "{\"layer\":{\"name\":\"VK_LAYER_mock\",\"library_path\":\"/tmp/fake.so\"}}";
    struct ac_implicit_layer layer;
    int tmp, leaked;

    tmp = open("/dev/null", O_RDONLY);        /* no O_CLOEXEC */
    leaked = tmp >= 0 ? fcntl(tmp, F_DUPFD, 20) : -1;
    if (tmp >= 0)
        close(tmp);
    CHECK(leaked >= 20, "leak a non-CLOEXEC fd at/above 20 in the parent");
    if (leaked < 0)
        return;
    memset(&layer, 0, sizeof(layer));
    CHECK(scan_first(valid_json, sizeof(valid_json) - 1, 0,
                                 &layer) == 1 &&
          strcmp(layer.name, "VK_LAYER_mock") == 0,
          "round trip completes despite the leaked fd above the exe fd");
    close(leaked);
}

/* With stdio closed before the scan, socketpair()/open() recycle
 * slots 0/1/2 for the retained fds: the move-above-2 step plus
 * EBADF-tolerant stdio closes must still produce a working worker. */
static void test_closed_stdio_round_trip(void)
{
    static const char valid_json[] =
        "{\"layer\":{\"name\":\"VK_LAYER_mock\",\"library_path\":\"/tmp/fake.so\"}}";
    pid_t pid = fork();
    int wstatus = 0;

    if (pid == 0) {
        struct ac_implicit_layer layer;
        int rc;

        close(0);
        close(1);
        close(2);
        memset(&layer, 0, sizeof(layer));
        rc = scan_first(valid_json, sizeof(valid_json) - 1, 0,
                                    &layer);
        _exit(rc == 1 ? 0 : 1);
    }
    CHECK(pid > 0, "fork closed-stdio round-trip child");
    if (pid <= 0)
        return;
    {
        pid_t reaped;

        while ((reaped = waitpid(pid, &wstatus, 0)) < 0 && errno == EINTR)
            ;
        CHECK(reaped == pid && WIFEXITED(wstatus) &&
              WEXITSTATUS(wstatus) == 0,
              "round trip completes with stdio closed at scan time");
    }
}

/* Measured per-call cost of the real sandboxed round trip. */
static void test_timing(void)
{
    static const char normal[] =
        "{\"layer\":{\"name\":\"VK_LAYER_normal\",\"library_path\":\"/tmp/normal.so\"}}";
    enum { ROUNDS = 20 };
    struct timespec t0, t1;
    struct ac_implicit_layer layer;
    int ok = 0, i;

    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (i = 0; i < ROUNDS; i++) {
        memset(&layer, 0, sizeof(layer));
        if (scan_first(normal, sizeof(normal) - 1, 0,
                                   &layer) == 1)
            ok++;
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    printf("privsep: %d real sandboxed round trips in %ld ms "
           "(%.3f ms/call)\n", ROUNDS, elapsed_ms(&t0, &t1),
           (double)elapsed_ms(&t0, &t1) / ROUNDS);
    fflush(stdout);
    CHECK(ok == ROUNDS, "all timed round trips returned the match");
}

/* --- batch protocol (#144 slice 2): real round trips, exchange
 * fault injection against a fake unsandboxed peer, and the flood
 * enumeration case.  The sandbox itself is exercised by the real
 * batch round trips; the fake peer exists only to make the parent
 * exchange misbehave deterministically (no production hooks). --- */

enum fake_batch_mode {
    FAKE_BATCH_NEVER_REPLY,
    FAKE_BATCH_SHORT_REPLY,
    FAKE_BATCH_OVERSIZED_REPLY,
    FAKE_BATCH_ERROR_THEN_OK,
};

/* Fork a fake batch peer on one end of a socketpair; the parent end
 * is returned in *sock_out.  The child consumes the header and item
 * packets, then misbehaves per mode. */
static pid_t spawn_fake_batch_peer(enum fake_batch_mode mode, int *sock_out)
{
    int sv[2];
    pid_t pid;

    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) < 0)
        return -1;
    pid = fork();
    if (pid == 0) {
        struct ac_vklayer_batch_hdr hdr;
        struct ac_vklayer_batch_in item;
        struct ac_vklayer_wire_out out;
        uint32_t i;
        ssize_t n;

        close(sv[0]);
        n = recv(sv[1], &hdr, sizeof(hdr), 0);
        if (n != (ssize_t)sizeof(hdr))
            _exit(2);
        for (i = 0; i < hdr.count; i++) {
            memset(&out, 0, sizeof(out));
            out.version = AC_VKLAYER_BATCH_VERSION;
            out.kind = AC_VKLAYER_BATCH_KIND_OUT;
            out.index = i;
            n = recv(sv[1], &item, sizeof(item), MSG_TRUNC);
            if (n < 0)
                _exit(2);
            if (mode == FAKE_BATCH_NEVER_REPLY) {
                struct timespec req = { 5, 0 };

                nanosleep(&req, NULL);
                _exit(0);
            }
            if (mode == FAKE_BATCH_SHORT_REPLY) {
                struct timespec req = { 5, 0 };

                (void)!write(sv[1], "x", 1);
                /* Stay alive with the socket open: the parent must
                 * reject the one-byte packet as a framing error, not
                 * fall through to a deadline once the peer closes. */
                nanosleep(&req, NULL);
                _exit(0);
            }
            if (mode == FAKE_BATCH_OVERSIZED_REPLY) {
                char big[sizeof(out) + 16];

                memset(big, 0, sizeof(big));
                memcpy(big, &out, sizeof(out));
                (void)!write(sv[1], big, sizeof(big));
                _exit(0);
            }
            /* FAKE_BATCH_ERROR_THEN_OK */
            if (i == 0) {
                out.status = -1;
                out.errno_ = EIO;
            } else {
                static const char name[] = "VK_LAYER_FAKE_BATCH_OK";
                static const char lib[] = "/tmp/ac_fake_batch_ok.so";

                out.status = 1;
                out.errno_ = 0;
                out.truncated = item.truncated;
                out.found.count = 1;
                memcpy(out.found.layer[0].name, name, sizeof(name));
                memcpy(out.found.layer[0].library_path, lib, sizeof(lib));
            }
            if (write(sv[1], &out, sizeof(out)) != (ssize_t)sizeof(out))
                _exit(2);
        }
        _exit(0);
    }
    close(sv[1]);
    if (pid < 0) {
        close(sv[0]);
        return -1;
    }
    *sock_out = sv[0];
    return pid;
}

static void reap_fake_peer(pid_t pid)
{
    int st;

    if (pid <= 0)
        return;
    kill(pid, SIGKILL);
    (void)waitpid(pid, &st, 0);
}

static void test_batch_periodic(void)
{
    static const char normal[] =
        "{\"layers\":[{\"name\":\"VK_LAYER_batch\",\"library_path\":\"/tmp/batch.so\","
        "\"disable_environment\":{\"DISABLE_BATCH\":\"1\"}},"
        "{\"name\":\"VK_LAYER_second\",\"library_path\":\"/tmp/2.so\"}]}";
    static const char incomplete[] = "{\"layer\":{\"name\":\"VK_LAYER_x\"}}";
    static const char bad_known_name[] =
        "{\"layer\":{\"name\":\"VK_LAYER_MANGOHUD\xff\",\"library_path\":\"/tmp/x.so\"}}";
    struct ac_vklayer_batch_item items[4];
    struct ac_vklayer_batch_result results[4];
    struct ac_manifest_layers here;
    int i, same = 1;
    int rc;
    pid_t pid;
    int sock;

    memset(items, 0, sizeof(items));
    memset(results, 0, sizeof(results));
    items[0].json = normal;
    items[0].len = sizeof(normal) - 1;
    items[1].json = incomplete;
    items[1].len = sizeof(incomplete) - 1;
    items[2].json = "not json {{{";
    items[2].len = strlen(items[2].json);
    items[3].json = bad_known_name;
    items[3].len = sizeof(bad_known_name) - 1;

    rc = ac_vklayer_worker_batch_scan(items, 4, results);
    CHECK(rc == 0, "batch round trip completes");
    CHECK(results[0].status == 1 && results[1].status == 0 &&
          results[2].status == 0 && results[3].status == 1,
          "batch per-item statuses: match, no-match, garbage, match");
    for (i = 0; i < 4; i++) {
        ac_parse_layer_manifest(items[i].json, items[i].len, &here);
        same &= memcmp(&results[i].found, &here, sizeof(here)) == 0;
    }
    CHECK(same && results[0].found.count == 2,
          "batch results equal in-process parsing");
    CHECK((results[3].found.layer[0].flags & AC_LAYER_NAME_UNTRUSTED) &&
          !ac_layer_counts_known(&results[3].found.layer[0]),
          "batch sanitized known-prefix name never counts as known");

    {
        char *const env_batch[] = { (char *)"DISABLE_BATCH=1", NULL };

        disable_lookup_case(&results[0].found.layer[0], env_batch, "DISABLE_BATCH",
                            strlen("DISABLE_BATCH"), "VK_LAYER_batch", 0,
                            "batch genuine key suppresses in real child environ");
    }

    /* Fault injection at the exchange layer. */
    {
        struct ac_vklayer_batch_result fres[2];
        struct timespec t0, t1;
        long long elapsed_ns;

        memset(fres, 0, sizeof(fres));
        pid = spawn_fake_batch_peer(FAKE_BATCH_NEVER_REPLY, &sock);
        CHECK(pid > 0, "spawn never-replying fake batch peer");
        if (pid > 0) {
            clock_gettime(CLOCK_MONOTONIC, &t0);
            errno = 0;
            rc = ac_vklayer_batch_exchange(sock, items, 2, fres, 300);
            clock_gettime(CLOCK_MONOTONIC, &t1);
            elapsed_ns = (long long)(t1.tv_sec - t0.tv_sec) * 1000000000LL +
                         (long long)(t1.tv_nsec - t0.tv_nsec);
            /* ETIMEDOUT must happen at/after the 300 ms deadline, not on
             * an early shot as soon as the send finishes; keep the upper
             * bound to catch a stalled exchange. */
            CHECK(rc < 0 && errno == ETIMEDOUT &&
                  elapsed_ns >= 300LL * 1000000LL &&
                  elapsed_ns < 3000LL * 1000000LL,
                  "batch deadline cuts off a never-replying peer at 300 ms");
            close(sock);
            reap_fake_peer(pid);
        }

        pid = spawn_fake_batch_peer(FAKE_BATCH_SHORT_REPLY, &sock);
        CHECK(pid > 0, "spawn short-reply fake batch peer");
        if (pid > 0) {
            errno = 0;
            rc = ac_vklayer_batch_exchange(sock, items, 2, fres, 2000);
            /* The peer keeps its end open, so a timeout here would mean the
             * short packet was never judged: require the framing error. */
            CHECK(rc < 0 && errno == EIO,
                  "batch short reply rejected as a framing error, not a timeout");
            close(sock);
            reap_fake_peer(pid);
        }

        pid = spawn_fake_batch_peer(FAKE_BATCH_OVERSIZED_REPLY, &sock);
        CHECK(pid > 0, "spawn oversized-reply fake batch peer");
        if (pid > 0) {
            errno = 0;
            rc = ac_vklayer_batch_exchange(sock, items, 2, fres, 2000);
            CHECK(rc < 0 && errno == EMSGSIZE,
                  "batch oversized reply rejected, never truncated");
            close(sock);
            reap_fake_peer(pid);
        }

        pid = spawn_fake_batch_peer(FAKE_BATCH_ERROR_THEN_OK, &sock);
        CHECK(pid > 0, "spawn error-status fake batch peer");
        if (pid > 0) {
            errno = 0;
            rc = ac_vklayer_batch_exchange(sock, items, 2, fres, 2000);
            CHECK(rc == 0 && fres[0].status == -1 && fres[1].status == 1 &&
                  strcmp(fres[1].found.layer[0].name, "VK_LAYER_FAKE_BATCH_OK") == 0,
                  "batch aligned error reply stays per-item");
            close(sock);
            reap_fake_peer(pid);
        }
    }

    /* Flood enumeration: 512 junk manifests in one directory must
     * not blind the pass -- the flood is flagged, the other
     * directory's manifest is still selected under round-robin, and a
     * split parse of the whole selected set succeeds conclusively. */
    {
        char tmpl[] = "/tmp/ac_periodic_flood_XXXXXX";
        char flood_dir[512], other_dir[512];
        struct ac_periodic_dir_spec specs[2];
        struct ac_periodic_manifest *manifests = NULL;
        struct ac_periodic_dir_info *infos = NULL;
        struct ac_periodic_parsed parsed;
        unsigned int nmanifests = 0, i;
        int saw_other = 0;

        CHECK(mkdtemp(tmpl) != NULL, "flood test temp dir");
        snprintf(flood_dir, sizeof(flood_dir), "%s/flood", tmpl);
        snprintf(other_dir, sizeof(other_dir), "%s/other", tmpl);
        CHECK(mkdir(flood_dir, 0755) == 0 && mkdir(other_dir, 0755) == 0,
              "flood test subdirs");
        for (i = 0; i < 512; i++) {
            char path[PATH_MAX];
            FILE *f;

            snprintf(path, sizeof(path), "%s/junk%03u.json", flood_dir, i);
            f = fopen(path, "w");
            CHECK(f != NULL, "flood fixture file");
            if (!f)
                break;
            fputs("{\"layer\":{\"name\":\"VK_LAYER_junk\",\"library_path\":\"/tmp/j.so\"}}",
                  f);
            fclose(f);
        }
        {
            char path[PATH_MAX];
            FILE *f;

            snprintf(path, sizeof(path), "%s/other.json", other_dir);
            f = fopen(path, "w");
            CHECK(f != NULL, "flood other-dir fixture file");
            if (f) {
                fputs("{\"layer\":{\"name\":\"VK_LAYER_other\",\"library_path\":\"/tmp/o.so\"}}",
                      f);
                fclose(f);
            }
        }
        specs[0].dir = flood_dir;
        specs[0].owner_home = 0;
        specs[0].owned = 0;
        specs[1].dir = other_dir;
        specs[1].owner_home = -1;
        specs[1].owned = 0;
        rc = ac_periodic_enumerate_manifests(specs, 2, &manifests,
                                             &nmanifests, &infos);
        CHECK(rc == 0 && infos && infos[0].total_json == 512 &&
              infos[0].flood && !infos[1].flood,
              "flood enumeration counts and flags the flooded directory");
        for (i = 0; i < nmanifests; i++)
            if (manifests[i].owner_home == -1)
                saw_other = 1;
        CHECK(nmanifests == 512 && saw_other,
              "flood enumeration still selects the other directory");
        memset(&parsed, 0, sizeof(parsed));
        {
            int exchanged = 0;

            rc = ac_periodic_parse_manifests(manifests, nmanifests, 1,
                                             &parsed, &exchanged);
            CHECK(rc == 0 && parsed.count == 512 && exchanged == 1,
                  "flooded set parses conclusively in batches");
        }
        ac_periodic_parsed_free(&parsed);
        for (i = 0; i < nmanifests; i++)
            free(manifests[i].path);
        free(manifests);
        free(infos);
        for (i = 0; i < 512; i++) {
            char path[PATH_MAX];

            snprintf(path, sizeof(path), "%s/junk%03u.json", flood_dir, i);
            unlink(path);
        }
        {
            char path[PATH_MAX];

            snprintf(path, sizeof(path), "%s/other.json", other_dir);
            unlink(path);
        }
        rmdir(flood_dir);
        rmdir(other_dir);
        rmdir(tmpl);
    }
}

/* ---- #161 ELF symbol worker against the real sandbox ---- */

static int elf_find_mapped_libc(char *out, size_t outsz)
{
    FILE *f = fopen("/proc/self/maps", "r");
    char line[PATH_MAX + 256];
    int found = -1;

    if (!f)
        return -1;
    while (fgets(line, sizeof(line), f)) {
        char *p = strchr(line, '/');
        char *nl;

        if (!p || !strstr(p, "/libc.so"))
            continue;
        nl = strchr(p, '\n');
        if (nl)
            *nl = '\0';
        snprintf(out, outsz, "%s", p);
        found = 0;
        break;
    }
    fclose(f);
    return found;
}

static int elf_memfd_from(int src, size_t len, int fill)
{
    unsigned char *buf = malloc(len);
    int fd = -1;

    if (!buf)
        return -1;
    if (src >= 0) {
        if (pread(src, buf, len, 0) != (ssize_t)len)
            goto out;
    } else {
        memset(buf, fill, len);
    }
    fd = memfd_create("ac_elf_test", MFD_CLOEXEC);
    if (fd >= 0 && write(fd, buf, len) != (ssize_t)len) {
        close(fd);
        fd = -1;
    }
out:
    free(buf);
    return fd;
}

/* Worker result must equal the in-process parse: same location and
 * size when found, "no match" (-1, never a worker failure) when the
 * in-process parse finds nothing. */
static int elf_parity(int fd, const char *symbol, int *mono_rc)
{
    struct ac_elf_loc wl, ml;
    uint64_t ws = 0, ms = 0;
    int mrc, wrc;

    memset(&wl, 0, sizeof(wl));
    memset(&ml, 0, sizeof(ml));
    mrc = elf_find_symbol_offset(fd, symbol, &ml, &ms);
    wrc = ac_elf_worker_find_symbol(fd, symbol, &wl, &ws);
    if (mono_rc)
        *mono_rc = mrc;
    if (mrc == 0)
        return wrc == 0 && wl.file_off == ml.file_off &&
               wl.seg_off == ml.seg_off && wl.seg_end == ml.seg_end &&
               ws == ms;
    return wrc == -1;
}

/* #162 review: a daemon running under a tighter inherited address-space
 * limit must keep its ELF worker working (the ceiling only lowers it). */
static void test_elf_worker_tight_inherited_limit(void)
{
    char libc[PATH_MAX];
    pid_t child;
    int wstatus = 0;

    if (elf_find_mapped_libc(libc, sizeof(libc)) != 0) {
        CHECK(0, "locate mapped libc for the inherited-limit test");
        return;
    }
    child = fork();
    if (child == 0) {
        const rlim_t cap = 128UL << 20;
        struct rlimit tight;
        struct ac_elf_loc wl, ml;
        uint64_t ws = 0, ms = 0;
        int fd;

        /* Only ever lower what this test itself inherited. */
        if (getrlimit(RLIMIT_AS, &tight) < 0)
            _exit(2);
        if (tight.rlim_max > cap)
            tight.rlim_max = cap;
        if (tight.rlim_cur > tight.rlim_max)
            tight.rlim_cur = tight.rlim_max;
        if (setrlimit(RLIMIT_AS, &tight) < 0)
            _exit(2);
        fd = open(libc, O_RDONLY | O_CLOEXEC);
        if (fd < 0 || elf_find_symbol_offset(fd, "puts", &ml, &ms) != 0)
            _exit(3);
        if (ac_elf_worker_find_symbol(fd, "puts", &wl, &ws) != 0)
            _exit(4);
        _exit(wl.file_off == ml.file_off && ws == ms ? 0 : 5);
    }
    CHECK(child > 0 && reap_bounded(child, 10000, &wstatus, NULL) == 0 &&
          WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0,
          "ELF worker still works under an inherited hard limit of at "
          "most 128 MiB");
}

#ifdef __x86_64__
/* The canaries that call ac_elf_seccomp_install() themselves prove what
 * the filter blocks, not that the worker installs it before it parses.
 * This one goes through the real dispatcher, worker and parser: the
 * forbidden call comes from inside elf_find_symbol_offset(). */
static void test_elf_worker_parses_under_seccomp(void)
{
    char content[4096] = ELF_CANARY_MAGIC;
    struct ac_elf_loc loc;
    uint64_t size = 0;
    int sock = -1, wstatus = 0, rc;
    int fd = memfd_create("ac_elf_canary", MFD_CLOEXEC);
    pid_t pid = -1;

    CHECK(fd >= 0 &&
          write(fd, content, sizeof(content)) == (ssize_t)sizeof(content),
          "create the ELF parser canary file");
    if (fd < 0)
        return;
    CHECK(ac_worker_spawn_limited(AC_ELF_WORKER_CMD, AC_ELF_WORKER_AS_LIMIT,
                                  &sock, &pid) == 0,
          "spawn the ELF worker for the parser canary");
    if (pid > 0) {
        rc = ac_elf_worker_exchange(sock, fd, "puts", &loc, &size);
        close(sock);
        CHECK(reap_bounded(pid, 3000, &wstatus, NULL) == 0 &&
              WIFSIGNALED(wstatus) && WTERMSIG(wstatus) == SIGSYS && rc == -2,
              "a forbidden syscall inside the ELF worker's parser kills it "
              "with SIGSYS (filter installed before parsing)");
    }
    close(fd);
}
#endif

static void test_elf_worker_round_trips(void)
{
    int have_pipe;
    char libc[PATH_MAX];
    int fd, tfd, gfd, exe, mrc = -1, p[2];
    struct ac_elf_loc loc;
    uint64_t size = 0;

    if (elf_find_mapped_libc(libc, sizeof(libc)) != 0) {
        CHECK(0, "locate mapped libc for ELF worker round trips");
        return;
    }
    fd = open(libc, O_RDONLY | O_CLOEXEC);
    CHECK(fd >= 0, "open libc for ELF worker round trips");
    if (fd < 0)
        return;
    CHECK(elf_parity(fd, "puts", &mrc) && mrc == 0,
          "ELF worker finds puts in libc exactly as the in-process parse");
    CHECK(elf_parity(fd, "ac_no_such_symbol_161", &mrc) && mrc != 0,
          "missing symbol: ELF worker reports no match, as in-process");

    exe = open("/proc/self/exe", O_RDONLY | O_CLOEXEC);
    CHECK(exe >= 0 && elf_parity(exe, "puts", NULL),
          "PIE executable (undefined puts): ELF worker matches in-process");
    if (exe >= 0)
        close(exe);

    tfd = elf_memfd_from(fd, 4096, 0);
    CHECK(tfd >= 0 && elf_parity(tfd, "puts", &mrc) && mrc != 0,
          "truncated library: ELF worker reports no match, as in-process");
    if (tfd >= 0)
        close(tfd);
    gfd = elf_memfd_from(-1, 8192, 0x41);
    CHECK(gfd >= 0 && elf_parity(gfd, "puts", &mrc) && mrc != 0,
          "non-ELF content: ELF worker reports no match, as in-process");
    if (gfd >= 0)
        close(gfd);

    have_pipe = pipe2(p, O_CLOEXEC) == 0;
    CHECK(have_pipe, "set up the non-regular (pipe) descriptor");
    if (have_pipe) {
        CHECK(ac_elf_worker_find_symbol(p[0], "puts", &loc, &size) == -2,
              "non-regular descriptor: the ELF worker refuses it (worker "
              "failure, never a result)");
        close(p[0]);
        close(p[1]);
    }
    close(fd);
}

/* One /proc/<pid>/limits value: "unlimited" reads as RLIM_INFINITY. */
static int limit_field(const char **p, unsigned long long *out)
{
    char *end = NULL;

    while (**p == ' ' || **p == '\t')
        (*p)++;
    if (strncmp(*p, "unlimited", 9) == 0) {
        *out = (unsigned long long)RLIM_INFINITY;
        *p += 9;
        return 0;
    }
    *out = strtoull(*p, &end, 10);
    if (end == *p)
        return -1;
    *p = end;
    return 0;
}

static int read_limit_bytes(pid_t pid, const char *name,
                            unsigned long long *soft,
                            unsigned long long *hard)
{
    char path[64], line[256];
    FILE *f;
    int rc = -1;

    snprintf(path, sizeof(path), "/proc/%d/limits", (int)pid);
    f = fopen(path, "r");
    if (!f)
        return -1;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, name, strlen(name)) == 0) {
            const char *p = line + strlen(name);

            if (limit_field(&p, soft) == 0 && limit_field(&p, hard) == 0)
                rc = 0;
            break;
        }
    }
    fclose(f);
    return rc;
}

static unsigned long long min_ull(unsigned long long a, unsigned long long b)
{
    return a < b ? a : b;
}

static void test_elf_worker_sandbox(void)
{
    char status[8192];
    unsigned long long v = 1, soft = 0, hard = 0;
    unsigned long long want_soft, want_hard;
    struct rlimit parent_as;
    int sock = -1, ready = 0, tries, wstatus = 0, rc = 0;
    pid_t pid = -1;

    if (getrlimit(RLIMIT_AS, &parent_as) < 0) {
        CHECK(0, "read the test's own RLIMIT_AS");
        return;
    }
    /* The ceiling only lowers what the worker inherits. */
    want_hard = min_ull((unsigned long long)parent_as.rlim_max,
                        AC_ELF_WORKER_AS_LIMIT);
    want_soft = min_ull((unsigned long long)parent_as.rlim_cur, want_hard);

    CHECK(ac_worker_spawn_limited(AC_ELF_WORKER_CMD, AC_ELF_WORKER_AS_LIMIT,
                                  &sock, &pid) == 0,
          "spawn the ELF worker (fork + sandbox + fexecve)");
    if (pid <= 0)
        return;
    /* Wait until it has exec'd and is blocked receiving its request:
     * then fd 3 is its only descriptor. */
    for (tries = 0; tries < 1000 && !ready; tries++) {
        struct timespec req = { 0, 5000000L };

        /* Exec'd (fd 3 alone) first, then read the status the checks
         * below use, so it cannot predate the worker's hardening. */
        if (proc_fd_only(pid, 3) &&
            read_proc_status(pid, status, sizeof(status)) == 0 &&
            status_all_ids(status, "Uid", AC_WORKER_UID))
            ready = 1;
        else
            nanosleep(&req, NULL);
    }
    CHECK(ready, "ELF worker reaches its request wait with only fd 3 open");
    if (ready) {
        CHECK(status_all_ids(status, "Gid", AC_WORKER_GID),
              "ELF worker Gid: all fields are the unprivileged worker gid");
        rc |= status_value(status, "CapEff", 16, &v);
        CHECK(rc == 0 && v == 0, "ELF worker CapEff: 0");
        rc |= status_value(status, "CapPrm", 16, &v);
        CHECK(rc == 0 && v == 0, "ELF worker CapPrm: 0");
        rc |= status_value(status, "CapBnd", 16, &v);
        CHECK(rc == 0 && v == 0, "ELF worker CapBnd: 0");
        rc |= status_value(status, "NoNewPrivs", 10, &v);
        CHECK(rc == 0 && v == 1, "ELF worker NoNewPrivs: 1");
        CHECK(read_limit_bytes(pid, "Max address space", &soft, &hard) == 0 &&
              soft == want_soft && hard == want_hard,
              "ELF worker address space capped at 256 MiB without raising "
              "the inherited limits");
    }
    close(sock);
    CHECK(reap_bounded(pid, 3000, &wstatus, NULL) == 0 &&
          WIFEXITED(wstatus) && WEXITSTATUS(wstatus) != 0,
          "ELF worker with no request exits non-zero and is reaped");

    /* The Vulkan worker keeps an unlimited address space. */
    sock = -1;
    pid = spawn_blocked_worker(&sock);
    CHECK(pid > 0, "spawn the Vulkan worker for the address-space check");
    if (pid > 0) {
        ready = 0;
        for (tries = 0; tries < 1000 && !ready; tries++) {
            struct timespec req = { 0, 5000000L };

            if (proc_fd_only(pid, 3))
                ready = 1;
            else
                nanosleep(&req, NULL);
        }
        CHECK(ready &&
              read_limit_bytes(pid, "Max address space", &soft, &hard) == 0 &&
              soft == (unsigned long long)parent_as.rlim_cur &&
              hard == (unsigned long long)parent_as.rlim_max,
              "Vulkan worker inherits the address-space limit unchanged");
        close(sock);
        reap_bounded(pid, 3000, &wstatus, NULL);
    }
}

/* --- environ worker (#163) ------------------------------------------- */

static int env_memfd(const void *content, size_t len)
{
    int fd = memfd_create("ac_env_test", MFD_CLOEXEC);
    const char *p = content;

    while (fd >= 0 && len > 0) {
        ssize_t n = write(fd, p, len);

        if (n <= 0) {
            close(fd);
            return -1;
        }
        p += n;
        len -= (size_t)n;
    }
    return fd;
}

/* The real worker's result for `fd` equals the in-process one: return
 * value, errno, and every field the mode carries. */
static int env_parity(int fd, const struct ac_environ_query *want_names,
                      unsigned int n, enum ac_env_mode mode, int *rc_out)
{
    struct ac_environ_query *a = calloc(n, sizeof(*a));
    struct ac_environ_query *b = calloc(n, sizeof(*b));
    int ra, rb, ea, eb, same = 0;
    unsigned int i;

    if (!a || !b)
        goto out;
    memcpy(a, want_names, n * sizeof(*a));
    memcpy(b, want_names, n * sizeof(*b));
    errno = 0;
    ra = ac_read_environ_fd(fd, a, n);
    ea = ra ? errno : 0;
    errno = 0;
    rb = ac_env_worker_read(fd, b, n, mode);
    eb = rb ? errno : 0;
    if (rc_out)
        *rc_out = rb;
    same = ra == rb && ea == eb;
    for (i = 0; i < n && same; i++) {
        same = a[i].found == b[i].found;
        if (mode == AC_ENV_VALUES)
            same = same && a[i].truncated == b[i].truncated &&
                   a[i].occurrences == b[i].occurrences &&
                   strcmp(a[i].value, b[i].value) == 0;
    }
    if (!same)
        fprintf(stderr, "  in-process %d/%d, worker %d/%d\n", ra, ea, rb, eb);
out:
    free(a);
    free(b);
    return same;
}

static void test_env_worker_round_trips(void)
{
    static const char repeated[] =
        "LD_PRELOAD=/a.so\0\0\0NOEQUALS\0=x\0LD_AUDIT=/one.so\0"
        "LD_PRELOAD=/b.so\0LD_AUDIT=/two.so\0XLD_AUDIT=no\0EMPTY=\0";
    static char big[AC_ENVIRON_BUF + 4096];
    struct ac_environ_query q[4];
    int fd, rc = -9, p[2];
    size_t len;

    memset(q, 0, sizeof(q));
    q[0].name = "LD_PRELOAD";
    q[0].last_wins = 1;
    q[1].name = "LD_AUDIT";
    q[1].collect_all = 1;
    q[2].name = "LD_PRELOAD";
    q[3].name = "EMPTY";

    fd = env_memfd(repeated, sizeof(repeated) - 1);
    CHECK(fd >= 0 && env_parity(fd, q, 4, AC_ENV_VALUES, &rc) && rc == 0,
          "repeated names, each matching rule, empty entries: environ "
          "worker equals in-process");
    CHECK(fd >= 0 && env_parity(fd, q, 4, AC_ENV_PRESENCE, &rc) && rc == 0,
          "presence mode equals in-process");
    {
        struct ac_environ_query v[4];

        memcpy(v, q, sizeof(v));
        CHECK(ac_env_worker_read(fd, v, 4, AC_ENV_VALUES) == 0 &&
              strcmp(v[0].value, "/b.so") == 0 && v[1].occurrences == 2 &&
              strstr(v[1].value, "/one.so") && strstr(v[1].value, "/two.so") &&
              strcmp(v[2].value, "/a.so") == 0 && v[3].found,
              "environ worker reports the values themselves");
    }
    if (fd >= 0)
        close(fd);

    len = (size_t)snprintf(big, sizeof(big), "LD_PRELOAD=");
    memset(big + len, 'v', AC_ENVIRON_VAL_LEN + 100);
    fd = env_memfd(big, len + AC_ENVIRON_VAL_LEN + 101);
    CHECK(fd >= 0 && env_parity(fd, q, 4, AC_ENV_VALUES, &rc) && rc == 0,
          "value over the length limit: cut identically");
    if (fd >= 0)
        close(fd);

    memset(big, 'z', sizeof(big));
    memcpy(big, "LD_PRELOAD=/early.so", sizeof("LD_PRELOAD=/early.so"));
    memcpy(big + sizeof(big) - 32, "\0LD_AUDIT=/late.so",
           sizeof("\0LD_AUDIT=/late.so"));
    fd = env_memfd(big, sizeof(big));
    CHECK(fd >= 0 && env_parity(fd, q, 4, AC_ENV_VALUES, &rc) && rc == -1,
          "environ over 256 KiB: EMSGSIZE with the early match, as "
          "in-process");
    CHECK(fd >= 0 && env_parity(fd, q, 4, AC_ENV_PRESENCE, &rc) && rc == -1,
          "environ over 256 KiB in presence mode, as in-process");
    if (fd >= 0)
        close(fd);

    fd = env_memfd("", 0);
    CHECK(fd >= 0 && env_parity(fd, q, 4, AC_ENV_VALUES, &rc) && rc == -1,
          "empty environ: ENODATA, as in-process");
    if (fd >= 0)
        close(fd);

    fd = open("/proc/self/exe", O_PATH | O_CLOEXEC);
    CHECK(fd >= 0 && env_parity(fd, q, 4, AC_ENV_VALUES, &rc) && rc == -1,
          "read error: same errno as in-process");
    if (fd >= 0)
        close(fd);

    if (pipe2(p, O_CLOEXEC) == 0) {
        CHECK(ac_env_worker_read(p[0], q, 4, AC_ENV_VALUES) == -2,
              "environ worker refuses a non-regular descriptor");
        close(p[0]);
        close(p[1]);
    }
}

/* Every name slot used, names that all share the entries' first byte, and
 * 256 KiB of short entries: the shortest possible, then entries as long as
 * the names.  The worker has one second; the time is printed. */
static void test_env_worker_largest_request(void)
{
    static char names[AC_ENV_MAX_PRESENCE][8];
    static struct ac_environ_query q[AC_ENV_MAX_PRESENCE];
    static char env[AC_ENVIRON_BUF - 2];
    static const char last[] = "\0A?_=1";    /* with its final NUL */
    static const char *const shape[2] = { "A", "A~~=" };
    static const char digits[] =
        "0123456789abcdefghijklmnopqrstuvwxyzBCDEFGHIJKLMNOPQRSTUVWXYZ";
    char msg[160];
    int s;

    for (s = 0; s < (int)AC_ENV_MAX_PRESENCE; s++) {
        snprintf(names[s], sizeof(names[s]), "A%c%c", digits[s / 60],
                 digits[s % 60]);
        q[s].name = names[s];
    }
    q[AC_ENV_MAX_PRESENCE - 1].name = "A?_";
    for (s = 0; s < 2; s++) {
        size_t elen = strlen(shape[s]) + 1, i;
        struct timespec t0, t1;
        int fd, rc = -9, same;
        long ms;

        memset(env, 0, sizeof(env));
        for (i = 0; i + elen <= sizeof(env); i += elen)
            memcpy(env + i, shape[s], elen);
        memcpy(env + sizeof(env) - sizeof(last), last, sizeof(last));
        fd = env_memfd(env, sizeof(env));
        if (fd < 0) {
            CHECK(0, "create the largest environ");
            return;
        }
        same = env_parity(fd, q, AC_ENV_MAX_PRESENCE, AC_ENV_PRESENCE, &rc);
        clock_gettime(CLOCK_MONOTONIC, &t0);
        rc = ac_env_worker_read(fd, q, AC_ENV_MAX_PRESENCE, AC_ENV_PRESENCE);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        ms = (t1.tv_sec - t0.tv_sec) * 1000 +
             (t1.tv_nsec - t0.tv_nsec) / 1000000;
        fprintf(stderr, "  512 names, 256 KiB of \"%s\" entries: %ld ms\n",
                shape[s], ms);
        snprintf(msg, sizeof(msg), "512 names in several packets, \"%s\" "
                 "entries: equal to in-process, last one found", shape[s]);
        CHECK(same && rc == 0 && q[AC_ENV_MAX_PRESENCE - 1].found &&
              !q[0].found, msg);
        close(fd);
    }
}

/* Real worker calls the routed checks make. */
static int g_env_real_calls;

static int counting_env_worker(int fd, struct ac_environ_query *vars,
                               unsigned int nvars, enum ac_env_mode mode)
{
    g_env_real_calls++;
    return ac_env_worker_read(fd, vars, nvars, mode);
}

static int env_host_ok(void)
{
    return 1;
}

static int env_host_traceable(void)
{
    return 0;
}

/* The checks themselves on a live process, through a real worker. */
static void test_env_worker_live_process(void)
{
    char *const argv_c[] = { (char *)"sleep", (char *)"10", NULL };
    char *const envp_c[] = { (char *)"LD_AUDIT=", (char *)"AC_X=1",
                             (char *)"VK_LAYER_PATH=/tmp", NULL };
    struct ac_environ_query q[1];
    char path[64];
    int tries, fd, wstatus = 0;
    pid_t pid = fork();

    if (pid == 0) {
        execve("/bin/sleep", argv_c, envp_c);
        _exit(127);
    }
    CHECK(pid > 0, "fork the environ worker's target");
    if (pid <= 0)
        return;
    for (tries = 0; tries < 200; tries++) {
        struct timespec req = { 0, 5000000L };

        if (pid_environ_contains(pid, "VK_LAYER_PATH", 13))
            break;
        nanosleep(&req, NULL);
    }
    g_env_worker_read_fn = counting_env_worker;
    g_env_untraceable_fn = env_host_ok;
    g_env_real_calls = 0;
    CHECK(check_vk_layer_env(pid) == 1 && g_env_real_calls == 1,
          "--check-vklayers finds the variable through the worker");
    CHECK(check_ld_preload(pid) >= 0 && g_env_real_calls == 2,
          "--check-preload completes through the worker");
    g_env_untraceable_fn = env_host_traceable;
    CHECK(check_vk_layer_env(pid) == 1 && g_env_real_calls == 2,
          "host that lets workers be traced: parsed in-process, still found");
    setenv(AC_PRIVSEP_ENV, "required", 1);
    CHECK(check_vk_layer_env(pid) == -1 && g_env_real_calls == 2,
          "the same host with AC_PRIVSEP=required: inconclusive");
    unsetenv(AC_PRIVSEP_ENV);
    g_env_untraceable_fn = ac_env_worker_untraceable;
    g_env_worker_read_fn = ac_env_worker_read;

    /* A target that exits after its environ was opened reads empty. */
    snprintf(path, sizeof(path), "/proc/%d/environ", (int)pid);
    fd = open(path, O_RDONLY | O_CLOEXEC);
    kill(pid, SIGKILL);
    CHECK(reap_bounded(pid, 3000, &wstatus, NULL) == 0, "target reaped");
    memset(q, 0, sizeof(q));
    q[0].name = "VK_LAYER_PATH";
    errno = 0;
    CHECK(fd >= 0 && ac_env_worker_read(fd, q, 1, AC_ENV_VALUES) == -1 &&
          errno == ENODATA && !q[0].found,
          "target gone after the open: ENODATA, not a worker failure");
    if (fd >= 0)
        close(fd);
}

static void test_env_worker_sandbox(void)
{
    char status[8192], content[4096] = ELF_CANARY_MAGIC;
    unsigned long long v = 1, soft = 0, hard = 0;
    struct ac_environ_query q[1];
    struct ac_env_wire_req in;
    struct timespec now;
    int sock = -1, ready = 0, tries, wstatus = 0, fd;
    pid_t pid = -1;

    CHECK(ac_worker_spawn_limited(AC_ENV_WORKER_CMD, AC_ENV_WORKER_AS_LIMIT,
                                  &sock, &pid) == 0,
          "spawn the environ worker");
    if (pid <= 0)
        return;
    for (tries = 0; tries < 1000 && !ready; tries++) {
        struct timespec req = { 0, 5000000L };

        if (proc_fd_only(pid, 3) &&
            read_proc_status(pid, status, sizeof(status)) == 0 &&
            status_all_ids(status, "Uid", AC_WORKER_UID))
            ready = 1;
        else
            nanosleep(&req, NULL);
    }
    CHECK(ready && status_all_ids(status, "Gid", AC_WORKER_GID),
          "environ worker waits as uid/gid 65534 with only fd 3 open");
    if (ready) {
        CHECK(status_value(status, "CapEff", 16, &v) == 0 && v == 0 &&
              status_value(status, "CapPrm", 16, &v) == 0 && v == 0 &&
              status_value(status, "CapBnd", 16, &v) == 0 && v == 0,
              "environ worker has no capabilities");
        CHECK(status_value(status, "NoNewPrivs", 10, &v) == 0 && v == 1,
              "environ worker NoNewPrivs: 1");
        CHECK(read_limit_bytes(pid, "Max address space", &soft, &hard) == 0 &&
              hard <= AC_ENV_WORKER_AS_LIMIT,
              "environ worker address space is capped");
    }
    close(sock);
    CHECK(reap_bounded(pid, 3000, &wstatus, NULL) == 0 &&
          WIFEXITED(wstatus) && WEXITSTATUS(wstatus) != 0,
          "environ worker with no request exits non-zero");

    /* The filter is in place before the names arrive and before the
     * environ is read. */
    fd = env_memfd(content, sizeof(content));
    sock = -1;
    pid = -1;
    memset(&in, 0, sizeof(in));
    in.version = AC_ENV_WORKER_VERSION;
    in.kind = AC_ENV_WORKER_KIND;
    in.mode = AC_ENV_VALUES;
    in.nnames = 1;
    CHECK(fd >= 0 &&
          ac_worker_spawn_limited(AC_ENV_WORKER_CMD, AC_ENV_WORKER_AS_LIMIT,
                                  &sock, &pid) == 0 &&
          clock_gettime(CLOCK_MONOTONIC, &now) == 0 &&
          ac_worker_send_fd(sock, &in, sizeof(in), fd, &now, 1000) == 0,
          "send a request header without its names");
    if (pid > 0) {
        CHECK(probe_worker_seccomp(pid) == 1,
              "environ worker is filtered before it reads the names");
        close(sock);
        CHECK(reap_bounded(pid, 3000, &wstatus, NULL) == 0 &&
              WIFEXITED(wstatus) && WEXITSTATUS(wstatus) != 0,
              "environ worker without its names exits non-zero");
    }
#ifdef __x86_64__
    sock = -1;
    pid = -1;
    memset(q, 0, sizeof(q));
    q[0].name = "LD_PRELOAD";
    CHECK(ac_worker_spawn_limited(AC_ENV_WORKER_CMD, AC_ENV_WORKER_AS_LIMIT,
                                  &sock, &pid) == 0,
          "spawn the environ worker for the parser canary");
    if (pid > 0) {
        int rc = ac_env_worker_exchange(sock, fd, q, 1, AC_ENV_VALUES);

        close(sock);
        CHECK(reap_bounded(pid, 3000, &wstatus, NULL) == 0 &&
              WIFSIGNALED(wstatus) && WTERMSIG(wstatus) == SIGSYS && rc == -2,
              "a forbidden syscall while reading the environ kills the "
              "worker with SIGSYS");
    }
#else
    (void)q;
#endif
    if (fd >= 0)
        close(fd);
}

/* --- dumpability right after execve, before the worker's own prctl ---
 *
 * execve makes a process dumpable again unless it cannot read the file it
 * runs.  The installed binary is 0711 for that reason (#163).  Both cases
 * run a copy of this binary through the real pre-exec sandbox, with a
 * subcommand that only reports the flag it started with; the 0755 copy is
 * the control showing the report can tell the two apart. */
#define DUMPABLE_REPORT_CMD "__ac_test_report_dumpable"

/* Returns the flag the copy started with, -1 when the copy did not report
 * one, or DUMPABLE_SETUP_FAILED when it was never started. */
#define DUMPABLE_SETUP_FAILED (-2)
static int dumpable_after_exec(mode_t mode)
{
    char path[PATH_MAX + 16], buf[65536];
    int src, dst, exe = -1, sv[2] = { -1, -1 }, copied = 0;
    int value = DUMPABLE_SETUP_FAILED;
    ssize_t n, len;
    pid_t pid;

    len = readlink("/proc/self/exe", path, PATH_MAX);
    if (len <= 0 || len >= PATH_MAX)
        return DUMPABLE_SETUP_FAILED;
    memcpy(path + len, ".XXXXXX", sizeof(".XXXXXX"));
    src = open("/proc/self/exe", O_RDONLY | O_CLOEXEC);
    dst = src < 0 ? -1 : mkostemp(path, O_CLOEXEC);
    if (dst < 0) {
        if (src >= 0)
            close(src);
        return DUMPABLE_SETUP_FAILED;
    }
    while ((n = read(src, buf, sizeof(buf))) > 0)
        if (write(dst, buf, (size_t)n) != n)
            break;
    copied = n == 0 && fchmod(dst, mode) == 0;
    close(src);
    close(dst);         /* before exec: a writable fd means ETXTBSY */
    if (copied)
        exe = open(path, O_RDONLY | O_CLOEXEC);
    unlink(path);
    if (exe < 0)
        return DUMPABLE_SETUP_FAILED;
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) < 0) {
        close(exe);
        return DUMPABLE_SETUP_FAILED;
    }
    pid = fork();
    if (pid == 0) {
        close(sv[0]);
        ac_worker_exec(exe, sv[1], DUMPABLE_REPORT_CMD);    /* noreturn */
    }
    close(exe);
    close(sv[1]);
    if (pid > 0) {
        struct pollfd pfd = { .fd = sv[0], .events = POLLIN };

        /* The child kills itself after 1 s, but not while it is stopped. */
        if (poll(&pfd, 1, 3000) <= 0 ||
            recv(sv[0], &value, sizeof(value), 0) != (ssize_t)sizeof(value))
            value = -1;
        kill(pid, SIGKILL);
        while (waitpid(pid, NULL, 0) < 0 && errno == EINTR)
            ;
    }
    close(sv[0]);
    return value;
}

static void test_exec_only_binary_not_dumpable(void)
{
    int readable = dumpable_after_exec(0755);
    int exec_only = dumpable_after_exec(0711);
    int host = -1;
    FILE *f = fopen("/proc/sys/fs/suid_dumpable", "re");

    if (f) {
        if (fscanf(f, "%d", &host) != 1)
            host = -1;
        fclose(f);
    }

    CHECK(readable != DUMPABLE_SETUP_FAILED &&
          exec_only != DUMPABLE_SETUP_FAILED,
          "set up both copies of this binary, next to it");
    if (readable == DUMPABLE_SETUP_FAILED ||
        exec_only == DUMPABLE_SETUP_FAILED)
        return;     /* says nothing about the kernel */

    CHECK(readable == 1,
          "control: a worker started from a 0755 binary begins dumpable");
    /* The kernel uses fs.suid_dumpable here.  0 and 2 don't allow an
     * attach; with 1 the mode gives no protection (see the README). */
    CHECK(host >= 0 && exec_only == host,
          "a worker started from a 0711 binary gets fs.suid_dumpable");
    if (host == 1)
        fprintf(stderr, "note: fs.suid_dumpable is 1 here, so a 0711 binary "
                        "does not protect a starting worker\n");
    else
        CHECK(exec_only == 0 || exec_only == 2,
              "a worker started from a 0711 binary is never dumpable");
}

int main(int argc, char **argv)
{
    /* Hidden subcommands first, before any test/probe work: the worker
     * re-exec target, and the forbidden-syscall canary target. */
    ac_privsep_worker_dispatch(argc, argv);   /* never returns for a worker */
    if (argc == 3 && strcmp(argv[1], DUMPABLE_REPORT_CMD) == 0) {
        int value = prctl(PR_GET_DUMPABLE, 0, 0, 0, 0);

        _exit(send(3, &value, sizeof(value), MSG_NOSIGNAL) ==
              (ssize_t)sizeof(value) ? 0 : 1);
    }
    if (argc == 3 && strcmp(argv[1], "__ac_vklayer_test_forbidden") == 0) {
        char *end = NULL;
        long nr;

        errno = 0;
        nr = strtol(argv[2], &end, 10);
        if (errno || !end || *end != '\0')
            _exit(125);
        if (ac_vklayer_seccomp_install() < 0)
            _exit(125);
        (void)syscall((int)nr, 0, 0, 0, 0, 0, 0);
        _exit(126);     /* forbidden call returned instead of killing */
    }
    if (argc == 3 && strcmp(argv[1], "__ac_elf_test_forbidden") == 0) {
        char *end = NULL;
        long nr;

        errno = 0;
        nr = strtol(argv[2], &end, 10);
        if (errno || !end || *end != '\0')
            _exit(125);
        if (ac_elf_seccomp_install() < 0)
            _exit(125);
        (void)syscall((int)nr, 0, 0, 0, 0, 0, 0);
        _exit(126);
    }
    if (argc == 3 && strcmp(argv[1], "__ac_env_test_forbidden") == 0) {
        char *end = NULL;
        long nr;

        errno = 0;
        nr = strtol(argv[2], &end, 10);
        if (errno || !end || *end != '\0')
            _exit(125);
        if (ac_env_seccomp_install() < 0)
            _exit(125);
        (void)syscall((int)nr, 0, 0, 0, 0, 0, 0);
        _exit(126);
    }

    if (geteuid() != 0) {
        fprintf(stderr, "FAIL: vklayer_privsep_test must run as real "
                "root (sudo/pkexec); the unprivileged mock cannot prove "
                "the sandbox\n");
        return 1;
    }
    ac_openat2_probe();

    test_blocked_worker_status();
    test_non_dumpable_ancestor();
    test_exec_only_binary_not_dumpable();
#ifdef __x86_64__
    test_forbidden_exec(SYS_openat,
                        "forbidden syscall kills worker with SIGSYS");
    test_forbidden_exec((long)SYS_openat | __X32_SYSCALL_BIT,
                        "x32-bit syscall kills worker with SIGSYS");
    test_forbidden_exec(SYS_socket,
                        "socket syscall kills worker with SIGSYS");
    test_forbidden_exec_cmd("__ac_elf_test_forbidden", SYS_openat,
                            "ELF worker: openat kills with SIGSYS");
    test_forbidden_exec_cmd("__ac_elf_test_forbidden", SYS_recvmsg,
                            "ELF worker: recvmsg after seccomp kills with SIGSYS");
    test_forbidden_exec_cmd("__ac_elf_test_forbidden",
                            (long)SYS_pread64 | __X32_SYSCALL_BIT,
                            "ELF worker: x32-bit pread64 kills with SIGSYS");
    test_elf_worker_parses_under_seccomp();
    test_forbidden_exec_cmd("__ac_env_test_forbidden", SYS_openat,
                            "environ worker: openat kills with SIGSYS");
    test_forbidden_exec_cmd("__ac_env_test_forbidden", SYS_recvmsg,
                            "environ worker: recvmsg after seccomp kills "
                            "with SIGSYS");
    test_forbidden_exec_cmd("__ac_env_test_forbidden",
                            (long)SYS_read | __X32_SYSCALL_BIT,
                            "environ worker: x32-bit read kills with SIGSYS");
#endif
    test_worker_entry_refusal();
    test_hung_worker();
    test_stopped_worker();
    test_round_trips();
    test_oneshot_truncated_dir();
    test_batch_periodic();
    test_disable_env_lookup();
    test_leaked_fd_round_trip();
    test_closed_stdio_round_trip();
    test_timing();
    test_elf_worker_sandbox();
    test_elf_worker_round_trips();
    test_elf_worker_tight_inherited_limit();
    test_env_worker_sandbox();
    test_env_worker_round_trips();
    test_env_worker_largest_request();
    test_env_worker_live_process();

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }
    fprintf(stderr, "all privsep checks passed\n");
    return 0;
}
