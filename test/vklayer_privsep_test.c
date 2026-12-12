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
 *   - prints the measured per-call round-trip cost.
 *
 * Build/run: make test/vklayer_privsep_test && sudo ./test/vklayer_privsep_test
 * (or pkexec ./test/vklayer_privsep_test where pkexec is available).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#define main ac_daemon_unused_main
#include "../src/anticheat_daemon.c"
#undef main

#include <grp.h>
#include <sys/ptrace.h>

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
        ac_vklayer_exec_worker(exe_fd, sv[1]);   /* noreturn */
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

/* The blocked worker must show the full sandbox posture in
 * /proc/<pid>/status, readable by this (root) parent, then complete
 * one real round trip on the same socket. */
static void test_blocked_worker_status(void)
{
    static const char valid_json[] =
        "{\"name\":\"VK_LAYER_mock\",\"library_path\":\"/tmp/fake.so\","
        "\"disable_environment\":{\"DISABLE_MOCK\":\"1\"}}";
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
    CHECK(status_all_ids(status, "Uid", AC_VKLAYER_WORKER_UID),
          "blocked worker Uid: all fields are the unprivileged worker uid");
    CHECK(status_all_ids(status, "Gid", AC_VKLAYER_WORKER_GID),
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
    {
        /* Non-dumpable after exec, proven directly: a same-uid (65534,
         * capability-less) helper must not be able to ptrace-attach the
         * blocked worker.  (/proc/<pid> directory ownership is not
         * asserted: newer kernels report the cred uid there regardless
         * of dumpable, older ones root -- the ptrace denial is the
         * invariant security property.) */
        pid_t helper = fork();

        if (helper == 0) {
            long r;

            if (setgroups(0, NULL) < 0 ||
                setresgid(AC_VKLAYER_WORKER_GID, AC_VKLAYER_WORKER_GID,
                          AC_VKLAYER_WORKER_GID) < 0 ||
                setresuid(AC_VKLAYER_WORKER_UID, AC_VKLAYER_WORKER_UID,
                          AC_VKLAYER_WORKER_UID) < 0)
                _exit(2);
            errno = 0;
            r = ptrace(PTRACE_ATTACH, pid, NULL, NULL);
            if (r < 0 && errno == EPERM)
                _exit(0);       /* denied, as non-dumpable requires */
            if (r == 0) {       /* attach succeeded: dumpable leaked */
                ptrace(PTRACE_DETACH, pid, NULL, NULL);
                _exit(1);
            }
            _exit(2);
        }
        CHECK(helper > 0, "fork same-uid ptrace helper");
        if (helper > 0) {
            pid_t reaped;

            while ((reaped = waitpid(helper, &wstatus, 0)) < 0 &&
                   errno == EINTR)
                ;
            CHECK(reaped == helper && WIFEXITED(wstatus) &&
                  WEXITSTATUS(wstatus) == 0,
                  "same-uid process ptrace-denied on blocked worker "
                  "(non-dumpable after exec)");
        }
    }
    CHECK(proc_fd_only(pid, 3),
          "blocked worker has exactly one open fd: 3 (the SEQPACKET socket)");

    /* Same socket, one real round trip. */
    CHECK(send_wire(sock, valid_json, sizeof(valid_json) - 1, 0) == 0,
          "blocked worker: parent sends one bounded packet");
    memset(&out, 0, sizeof(out));
    nread = recv(sock, &out, sizeof(out), MSG_TRUNC);
    CHECK(nread == (ssize_t)sizeof(out) &&
          ac_vklayer_output_valid(&out, 0) && out.status == 1 &&
          strcmp(out.name, "VK_LAYER_mock") == 0,
          "blocked worker completes a valid round trip");
    close(sock);
    CHECK(reap_bounded(pid, 3000, &wstatus, NULL) == 0 &&
          WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0,
          "blocked worker exits 0 and is reaped by the parent");
}

/* Forbidden-syscall canary in a freshly exec'd copy of this binary:
 * hidden "__ac_vklayer_test_forbidden" mode installs the worker's
 * filter, then issues the syscall.  Death must be SIGSYS. */
static void test_forbidden_exec(long syscall_nr, const char *what)
{
    char nr_arg[32];
    char *const argv_copy[] = {
        (char *)"vklayer_privsep_test", (char *)"__ac_vklayer_test_forbidden",
        nr_arg, NULL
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

/* The hidden worker subcommand must refuse to run (exit 126) unless
 * fd 3 is a SOCK_SEQPACKET socket and nothing else is open.  The
 * extra-fd case is ISOLATED: stdio and every unrelated fd are closed,
 * exactly one extra non-CLOEXEC fd above 3 remains, so a gate that
 * rejected open stdio but ignored fds above 3 would still be caught.
 * The control case closes that fd and must complete a round trip. */
static void test_worker_entry_refusal(void)
{
    static const char valid_json[] =
        "{\"name\":\"VK_LAYER_mock\",\"library_path\":\"/tmp/fake.so\"}";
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
        nread = recv(sv[0], &out, sizeof(out), MSG_TRUNC);
        CHECK(nread == (ssize_t)sizeof(out) &&
              ac_vklayer_output_valid(&out, 0) && out.status == 1,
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

/* Monolithic result for one manifest, through the same extractors the
 * legacy in-process branch uses. */
static int monolithic_layer(const char *json, size_t len,
                            struct ac_implicit_layer *layer)
{
    memset(layer, 0, sizeof(*layer));
    if (json_extract_string(json, len, "name", layer->name,
                            sizeof(layer->name)) &&
        json_extract_string(json, len, "library_path",
                            layer->library_path,
                            sizeof(layer->library_path))) {
        json_extract_disable_env(json, len, layer->disable_env,
                                 sizeof(layer->disable_env));
        return 1;
    }
    return 0;
}

static void check_round_trip(const char *json, size_t len, int truncated,
                             const char *what)
{
    struct ac_implicit_layer worker_layer, mono_layer;
    int worker_rc, mono_rc;
    char msg[256];

    memset(&worker_layer, 0, sizeof(worker_layer));
    worker_rc = ac_vklayer_worker_scan(json, len, truncated, &worker_layer);
    mono_rc = monolithic_layer(json, len, &mono_layer);
    fprintf(stderr, "round trip (%s): worker_rc=%d mono_rc=%d\n",
            what, worker_rc, mono_rc);
    snprintf(msg, sizeof(msg), "%s: worker rc equals monolithic rc", what);
    CHECK(worker_rc == mono_rc, msg);
    if (worker_rc == 1 && mono_rc == 1) {
        snprintf(msg, sizeof(msg), "%s: name/library_path/disable_env equal",
                 what);
        CHECK(strcmp(worker_layer.name, mono_layer.name) == 0 &&
              strcmp(worker_layer.library_path,
                     mono_layer.library_path) == 0 &&
              strcmp(worker_layer.disable_env, mono_layer.disable_env) == 0,
              msg);
    }
}

/* Real round trips must equal monolithic parsing: normal, malformed,
 * and an exactly-AC_MANIFEST_MAX_BYTES manifest. */
static void test_round_trips(void)
{
    static const char normal[] =
        "{\"name\":\"VK_LAYER_normal\",\"library_path\":\"/tmp/normal.so\","
        "\"disable_environment\":{\"DISABLE_NORMAL\":\"1\"}}";
    static const char incomplete[] = "{\"name\":\"VK_LAYER_x\"}";
    static const char garbage[] = "not json at all {{{";
    static const char quoted[] =
        "{\"name\":\"VK_LAYER_\\\"quoted\\\"\",\"library_path\":\"/tmp/q.so\"}";
    char *big;
    size_t big_len = AC_MANIFEST_MAX_BYTES;
    struct ac_implicit_layer layer;

    check_round_trip(normal, sizeof(normal) - 1, 0, "normal manifest");
    check_round_trip(incomplete, sizeof(incomplete) - 1, 0,
                     "malformed (incomplete) manifest");
    check_round_trip(garbage, sizeof(garbage) - 1, 0, "malformed (garbage)");
    check_round_trip(quoted, sizeof(quoted) - 1, 0,
                     "manifest with escaped quotes");

    /* Content evasion cases: each must be LISTED (rc 1), never
     * inconclusive -- at most the sanitized bytes differ from the
     * monolithic raw bytes. */
    {
        static const char invalid_name[] =
            "{\"name\":\"VK\xffLAYER\",\"library_path\":\"/tmp/x.so\"}";
        static const char empty_name[] =
            "{\"name\":\"\",\"library_path\":\"/x.so\"}";
        char boundary[600];
        int boundary_len, rc;

        memset(&layer, 0, sizeof(layer));
        rc = ac_vklayer_worker_scan(invalid_name, sizeof(invalid_name) - 1,
                                    0, &layer);
        CHECK(rc == 1 && strcmp(layer.name, "VK?LAYER") == 0,
              "invalid-byte name listed, sanitized to '?' (not inconclusive)");

        memset(&layer, 0, sizeof(layer));
        rc = ac_vklayer_worker_scan(empty_name, sizeof(empty_name) - 1,
                                    0, &layer);
        CHECK(rc == 1 && layer.name[0] == '\0' &&
              strcmp(layer.library_path, "/x.so") == 0,
              "empty name listed as a match (not inconclusive)");

        boundary_len = snprintf(boundary, sizeof(boundary),
                                "{\"name\":\"n\",\"library_path\":\"");
        memset(boundary + boundary_len, 'a', 254);
        boundary_len += 254;
        boundary[boundary_len++] = (char)0xC3;  /* first byte of é */
        boundary[boundary_len++] = (char)0xA9;  /* second byte */
        boundary[boundary_len++] = '"';
        boundary[boundary_len++] = '}';
        boundary[boundary_len] = '\0';
        memset(&layer, 0, sizeof(layer));
        rc = ac_vklayer_worker_scan(boundary, (size_t)boundary_len, 0,
                                    &layer);
        CHECK(rc == 1 && strlen(layer.library_path) == 255 &&
              layer.library_path[254] == '?',
              "254-byte path + é listed, cut sequence sanitized");
    }

    big = malloc(big_len);
    CHECK(big != NULL, "allocate exactly-64 KiB manifest");
    if (big) {
        static const char prefix[] =
            "{\"name\":\"VK_LAYER_big\",\"library_path\":\"/tmp/big.so\"}";

        memset(big, ' ', big_len);
        memcpy(big, prefix, sizeof(prefix) - 1);
        check_round_trip(big, big_len, 0, "exactly-64 KiB manifest");
        memset(&layer, 0, sizeof(layer));
        CHECK(ac_vklayer_worker_scan(big, big_len + 1, 0, &layer) == -1,
              "over-limit manifest rejected by the worker guard");
        free(big);
    }
}

/* A non-CLOEXEC fd leaked above the exe fd in the parent (dup2'd to
 * 20 here) must be closed by the child's close_range sweep: the
 * round trip still completes and the post-exec gate sees only fd 3. */
static void test_leaked_fd_round_trip(void)
{
    static const char valid_json[] =
        "{\"name\":\"VK_LAYER_mock\",\"library_path\":\"/tmp/fake.so\"}";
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
    CHECK(ac_vklayer_worker_scan(valid_json, sizeof(valid_json) - 1, 0,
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
        "{\"name\":\"VK_LAYER_mock\",\"library_path\":\"/tmp/fake.so\"}";
    pid_t pid = fork();
    int wstatus = 0;

    if (pid == 0) {
        struct ac_implicit_layer layer;
        int rc;

        close(0);
        close(1);
        close(2);
        memset(&layer, 0, sizeof(layer));
        rc = ac_vklayer_worker_scan(valid_json, sizeof(valid_json) - 1, 0,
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
        "{\"name\":\"VK_LAYER_normal\",\"library_path\":\"/tmp/normal.so\"}";
    enum { ROUNDS = 20 };
    struct timespec t0, t1;
    struct ac_implicit_layer layer;
    int ok = 0, i;

    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (i = 0; i < ROUNDS; i++) {
        memset(&layer, 0, sizeof(layer));
        if (ac_vklayer_worker_scan(normal, sizeof(normal) - 1, 0,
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

int main(int argc, char **argv)
{
    /* Hidden subcommands first, before any test/probe work: the worker
     * re-exec target, and the forbidden-syscall canary target. */
    if (argc == 3 && strcmp(argv[1], AC_VKLAYER_WORKER_CMD) == 0) {
        char *end = NULL;
        long sock_fd;

        errno = 0;
        sock_fd = strtol(argv[2], &end, 10);
        if (errno || !end || *end != '\0' || sock_fd < 3 || sock_fd > INT_MAX)
            _exit(126);
        return ac_vklayer_worker_main((int)sock_fd);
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

    if (geteuid() != 0) {
        fprintf(stderr, "FAIL: vklayer_privsep_test must run as real "
                "root (sudo/pkexec); the unprivileged mock cannot prove "
                "the sandbox\n");
        return 1;
    }
    ac_openat2_probe();

    test_blocked_worker_status();
#ifdef __x86_64__
    test_forbidden_exec(SYS_openat,
                        "forbidden syscall kills worker with SIGSYS");
    test_forbidden_exec((long)SYS_openat | __X32_SYSCALL_BIT,
                        "x32-bit syscall kills worker with SIGSYS");
    test_forbidden_exec(SYS_socket,
                        "socket syscall kills worker with SIGSYS");
#endif
    test_worker_entry_refusal();
    test_hung_worker();
    test_round_trips();
    test_leaked_fd_round_trip();
    test_closed_stdio_round_trip();
    test_timing();

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }
    fprintf(stderr, "all privsep checks passed\n");
    return 0;
}
