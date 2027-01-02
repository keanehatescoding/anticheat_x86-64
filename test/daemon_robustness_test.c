/*
 * SPDX-License-Identifier: MIT OR GPL-2.0-only
 *
 * daemon_robustness_test.c -- regression tests for three related #29
 * daemon robustness gaps:
 *
 *   - print_event() passed localtime()'s return straight into
 *     strftime(): a stale or hostile kernel handing back an
 *     out-of-range timestamp makes localtime() return NULL, which is a
 *     NULL deref in the CLI/monitor display path. format_event_time()
 *     must fall back to raw epoch seconds instead.
 *   - ac_resolve_timeout() reaped its SIGKILLed resolver child with a
 *     blocking waitpid(): a child wedged in uninterruptible sleep (D
 *     state) ignores SIGKILL, so the whole monitor loop stalled behind
 *     a report-path DNS resolve. waitpid_timeout() must bound that
 *     wait -- even under signal pressure, via a CLOCK_MONOTONIC
 *     deadline checked after EINTR too -- and report ETIMEDOUT instead
 *     of hanging. Children given up on are tracked and reaped by a
 *     later sweep instead of accumulating as zombies.
 *   - ac_read_environ_vars() opened /proc/<pid>/environ without
 *     O_CLOEXEC/O_NOFOLLOW and treated an EINTR-interrupted read as a
 *     hard failure (this daemon's handlers run without SA_RESTART, so
 *     SIGTERM/SIGINT mid-read surface as EINTR). The open flags and
 *     the retry are covered by inspection plus the existing mock
 *     LD_PRELOAD tests; this file covers the two helpers above.
 *
 * Plus the environ parsing gaps from the same checklist:
 *
 *   - ac_parse_environ_buf() kept the first LD_PRELOAD= entry where ld.so
 *     acts on the last, so a benign entry in front hid the real one; and
 *     a value longer than the buffer was cut off without saying so.
 *   - an empty /proc/<pid>/environ (an exited process) was reported as
 *     "nothing set" rather than inconclusive.
 *
 * Pulls anticheat_daemon.c in as-is (renaming its main() out of the way)
 * to test the real helpers, not duplicated copies.
 *
 * Build: make daemon-robustness-test
 */
/* _GNU_SOURCE for RTLD_DEFAULT/dlsym in the fault-injection section
 * below; must precede every libc header, including those pulled in via
 * anticheat_daemon.c. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#define main ac_daemon_unused_main
#include <sys/ioctl.h>
/* The daemon's ioctls go through a hook, so a test can stand in for the
 * kernel module; without one they reach the real ioctl. */
static int (*g_test_ioctl)(unsigned long req, void *arg);
static int test_ioctl(int fd, unsigned long req, void *arg)
{
    if (g_test_ioctl)
        return g_test_ioctl(req, arg);
    return ioctl(fd, req, arg);
}
#define ioctl(fd, req, arg) test_ioctl((fd), (req), (arg))
#include <sys/syslog.h>
/* Runs before each daemon log line, so a test can act at that point. */
static void (*g_test_syslog_hook)(void);
#define syslog(pri, ...) \
    ((g_test_syslog_hook ? g_test_syslog_hook() : (void)0), \
     (syslog)((pri), __VA_ARGS__))
/* While set, reading a manifest (or allocating its buffer) fails. */
static int g_test_fail_manifest_read, g_test_fail_manifest_alloc;
#include <errno.h>
#include <stdlib.h>
#include <unistd.h>
static ssize_t test_read(int fd, void *buf, size_t n)
{
    if (g_test_fail_manifest_read && n == 64 * 1024 - 1) {
        errno = EIO;
        return -1;
    }
    return read(fd, buf, n);
}
static void *test_malloc(size_t n)
{
    return g_test_fail_manifest_alloc && n == 64 * 1024 + 1 ? NULL : malloc(n);
}
#define read(fd, buf, n) test_read((fd), (buf), (n))
#define malloc(n) test_malloc(n)
#include "../src/anticheat_daemon.c"
#undef malloc
#undef read
_Static_assert(AC_MANIFEST_MAX_BYTES == 64 * 1024,
               "test_read() and test_malloc() match on this size");
#undef syslog
#undef ioctl
#undef main

#include <sys/mman.h>

#include <dlfcn.h>
#include <ftw.h>
#include <limits.h>
#include <sys/time.h>

static int failures;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL: %s\n", msg); \
        failures++; \
    } else { \
        fprintf(stderr, "PASS: %s\n", msg); \
    } \
} while (0)

/* POSIX record locks are process-owned, and F_GETLK ignores locks held
 * by the calling process.  Check the published record from a separate
 * process, exactly as `status` does: returns 0 when the child read
 * succeeded and stores whether the daemon-held record lock was seen. */
static int state_read_current_from_child(int *current_out)
{
    struct state_probe {
        int read_ok;
        int current;
    } probe;
    int pfd[2];
    pid_t pid;
    size_t got = 0;
    int status = 0;

    memset(&probe, 0, sizeof(probe));
    *current_out = 0;
    if (pipe(pfd) < 0)
        return -1;
    pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return -1;
    }
    if (pid == 0) {
        char cmode[64];
        int cconsec = -1, cfallback = -1, ccurrent = 0;
        pid_t cpid = -1;
        struct state_probe outprobe;

        close(pfd[0]);
        memset(&outprobe, 0, sizeof(outprobe));
        outprobe.read_ok =
            ac_privsep_state_read_current(cmode, sizeof(cmode), &cconsec,
                                          &cfallback, &cpid,
                                          &ccurrent) == 0;
        outprobe.current = ccurrent;
        while (got < sizeof(outprobe)) {
            ssize_t n = write(pfd[1],
                              (const char *)&outprobe + got,
                              sizeof(outprobe) - got);

            if (n < 0) {
                if (errno == EINTR)
                    continue;
                break;
            }
            got += (size_t)n;
        }
        close(pfd[1]);
        _exit(0);
    }
    close(pfd[1]);
    while (got < sizeof(probe)) {
        ssize_t n = read(pfd[0], (char *)&probe + got,
                         sizeof(probe) - got);

        if (n < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (n == 0)
            break;
        got += (size_t)n;
    }
    close(pfd[0]);
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
        ;
    if (got != sizeof(probe) || probe.read_ok != 1) {
        errno = EIO;
        return -1;
    }
    *current_out = probe.current;
    return 0;
}

/* SIGALRM poker for the EINTR-pressure test below: installed without
 * SA_RESTART so waitpid() inside waitpid_timeout() actually EINTRs,
 * the way the daemon's own SIGTERM/SIGINT handlers interrupt it. */
static volatile int pokes;

static void poke_handler(int sig)
{
    (void)sig;
    pokes++;
}

/* "HH:MM:SS" shape without depending on the machine's timezone. */
static int looks_like_clock(const char *s)
{
    return strlen(s) == 8 && s[2] == ':' && s[5] == ':' &&
        isdigit((unsigned char)s[0]) && isdigit((unsigned char)s[1]) &&
        isdigit((unsigned char)s[3]) && isdigit((unsigned char)s[4]) &&
        isdigit((unsigned char)s[6]) && isdigit((unsigned char)s[7]);
}

/* #96: a failed disable_environment read must not silently hide a layer,
 * but a target that exited or was replaced (PID reuse) is inconclusive. */

static int ac_fake_start_time_fail(int pid, unsigned long long *out)
{
    (void)pid;
    (void)out;
    errno = EIO;        /* ac_open_proc_regular reports this as EAGAIN */
    return -1;
}

static int ac_fake_pwuid_fail(uid_t uid, struct passwd *pwbuf, char *pwdata,
                              size_t pwdata_sz, struct passwd **pw)
{
    (void)uid;
    (void)pwbuf;
    (void)pwdata;
    (void)pwdata_sz;
    (void)pw;
    return EIO;
}

static char g_fake_home[PATH_MAX];

static int ac_fake_pwuid_home(uid_t uid, struct passwd *pwbuf, char *pwdata,
                              size_t pwdata_sz, struct passwd **pw)
{
    (void)pwdata;
    (void)pwdata_sz;
    memset(pwbuf, 0, sizeof(*pwbuf));
    pwbuf->pw_uid = uid;
    pwbuf->pw_dir = g_fake_home;
    *pw = pwbuf;
    return 0;
}

/* The one-shot scan counts a manifest it found but could not open, so
 * "none active" is not claimed; harmless non-manifests are not counted. */
static void test_one_shot_unread_manifest(void)
{
    static const char *const sub[] = { "/.config", "/.config/vulkan",
                                       "/.config/vulkan/implicit_layer.d" };
    char dir[PATH_MAX + 64], fifo[PATH_MAX + 128], dangling[PATH_MAX + 128];
    char procfs[PATH_MAX + 128], magic[PATH_MAX + 128], empty[PATH_MAX + 128];
    struct ac_implicit_layer layers[AC_MAX_IMPLICIT_LAYERS];
    int made, n, i;
    unsigned int base;

    snprintf(g_fake_home, sizeof(g_fake_home), "/tmp/ac_unread_XXXXXX");
    made = mkdtemp(g_fake_home) != NULL;
    for (i = 0; made && i < 3; i++) {
        snprintf(dir, sizeof(dir), "%s%s", g_fake_home, sub[i]);
        made = mkdir(dir, 0700) == 0;
    }
    CHECK(made, "one-shot unread fixture dirs created");
    if (!made)
        return;
    snprintf(fifo, sizeof(fifo), "%s/fifo.json", dir);
    snprintf(dangling, sizeof(dangling), "%s/dangling.json", dir);
    snprintf(procfs, sizeof(procfs), "%s/procfs.json", dir);
    snprintf(magic, sizeof(magic), "%s/magic.json", dir);
    snprintf(empty, sizeof(empty), "%s/empty.json", dir);

    g_pwuid_reader = ac_fake_pwuid_home;
    /* The host's own system directories may add to the count. */
    n = ac_scan_active_implicit_layers(getpid(), layers,
                                       AC_MAX_IMPLICIT_LAYERS);
    base = g_implicit_scan_unread;
    CHECK(n >= 0 && mkfifo(fifo, 0600) == 0 &&
          symlink("/nonexistent/x.json", dangling) == 0,
          "one-shot unread fixture: FIFO and dangling link");
    n = ac_scan_active_implicit_layers(getpid(), layers,
                                       AC_MAX_IMPLICIT_LAYERS);
    CHECK(n >= 0 && g_implicit_scan_unread == base,
          "one-shot: FIFO and dangling link are not unread manifests");
    CHECK(symlink("/proc/version", procfs) == 0,
          "one-shot unread fixture: link into procfs");
    n = ac_scan_active_implicit_layers(getpid(), layers,
                                       AC_MAX_IMPLICIT_LAYERS);
    CHECK(n >= 0 && g_implicit_scan_unread == base + 1,
          "one-shot: manifest link into procfs is counted as unread");
    if (n == 0)
        CHECK(check_implicit_layers(getpid()) == -1,
              "one-shot: an unread manifest is not reported as none active");
    else
        printf("SKIP: one-shot unread result (host has active layers)\n");
    unlink(procfs);

    /* Only openat2 refuses magic links; without it they are followed. */
    if (ac_openat2_probe()) {
        CHECK(symlink("/proc/self/exe", magic) == 0,
              "one-shot unread fixture: magic link");
        n = ac_scan_active_implicit_layers(getpid(), layers,
                                           AC_MAX_IMPLICIT_LAYERS);
        CHECK(n >= 0 && g_implicit_scan_unread == base + 1,
              "one-shot: a manifest behind a magic link is counted as unread");
        unlink(magic);
    } else {
        printf("SKIP: one-shot magic link (openat2 unavailable)\n");
    }

    i = open(empty, O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
    CHECK(i >= 0 && close(i) == 0, "one-shot unread fixture: empty file");
    n = ac_scan_active_implicit_layers(getpid(), layers,
                                       AC_MAX_IMPLICIT_LAYERS);
    CHECK(n >= 0 && g_implicit_scan_unread == base,
          "one-shot: an empty manifest is not unread");
    /* The host's own manifests fail too while these are set. */
    g_test_fail_manifest_read = 1;
    n = ac_scan_active_implicit_layers(getpid(), layers,
                                       AC_MAX_IMPLICIT_LAYERS);
    g_test_fail_manifest_read = 0;
    CHECK(n == 0 && g_implicit_scan_unread > base,
          "one-shot: a manifest that fails to read is counted as unread");
    g_test_fail_manifest_alloc = 1;
    n = ac_scan_active_implicit_layers(getpid(), layers,
                                       AC_MAX_IMPLICIT_LAYERS);
    g_test_fail_manifest_alloc = 0;
    CHECK(n == 0 && g_implicit_scan_unread > base,
          "one-shot: a manifest with no memory to read it is counted too");
    g_pwuid_reader = NULL;

    unlink(fifo);
    unlink(dangling);
    unlink(empty);
    for (i = 2; i >= 0; i--) {
        snprintf(dir, sizeof(dir), "%s%s", g_fake_home, sub[i]);
        rmdir(dir);
    }
    rmdir(g_fake_home);
}

static void test_resolve_pid_home(void)
{
    char home[PATH_MAX];
    struct ac_implicit_layer layers[AC_MAX_IMPLICIT_LAYERS];

    /* A failure to read/confirm start-time (or any identity check) must
     * not silently narrow the scan to system directories. */
    memset(layers, 0, sizeof(layers));
    ac_set_start_time_reader(ac_fake_start_time_fail);
    errno = 0;
    CHECK(ac_resolve_pid_home_start(getpid(), home, sizeof(home), NULL, NULL) < 0 &&
          errno == EAGAIN,
          "ac_resolve_pid_home_start start-time failure -> -1 EAGAIN");
    errno = 0;
    CHECK(ac_scan_active_implicit_layers(getpid(), layers, AC_MAX_IMPLICIT_LAYERS) < 0,
          "ac_scan_active_implicit_layers resolve EAGAIN -> inconclusive -1");
    ac_set_start_time_reader(NULL);

    /* An account-database failure after identity/start-time capture must
     * not skip the independently readable system directories in the
     * one-shot diagnostic: keep their findings, but mark per-user
     * coverage unobserved. */
    {
        int lookup_failed = 0, home_unobserved = 0;
        int n;

        g_pwuid_reader = ac_fake_pwuid_fail;
        errno = 0;
        CHECK(ac_resolve_pid_home_start(getpid(), home, sizeof(home), NULL,
                                        &lookup_failed) < 0 &&
              lookup_failed && errno == EIO,
              "failed account lookup is distinguishable from no account");
        memset(layers, 0, sizeof(layers));
        n = ac_scan_active_implicit_layers_mode_ex(
            getpid(), layers, AC_MAX_IMPLICIT_LAYERS, 0, &home_unobserved);
        g_pwuid_reader = NULL;
        CHECK(n >= 0 && home_unobserved,
              "one-shot scan keeps system-layer findings but marks home "
              "coverage unobserved after account lookup failure");
    }

    /* Normal success path for this process; skip if the test user has no
     * passwd entry. */
    errno = 0;
    if (getpwuid(getuid()) == NULL) {
        printf("SKIP: ac_resolve_pid_home own pid (no passwd entry)\n");
    } else {
        CHECK(ac_resolve_pid_home_start(getpid(), home, sizeof(home), NULL, NULL) == 0 &&
              home[0] != '\0',
              "ac_resolve_pid_home_start own pid -> home");
    }
}

#define T_NAME    "\"name\":\"VK_LAYER_T\""
#define T_LIB     "\"library_path\":\"/t.so\""
#define T_LAYER   T_NAME "," T_LIB
#define T_DIS(v)  "\"disable_environment\":{\"" v "\":\"1\"}"
#define T_K50     "KKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKK"
#define T_K255    T_K50 T_K50 T_K50 T_K50 T_K50 "KKKKK"

/* One manifest, through both parse paths.  honoured is the variable that must
 * be looked up.  When it is NULL a variable is declared but must be unproven,
 * so that the layer stays listed. */
static void check_disable_variable(const char *what, const char *json,
                                   size_t len, const char *honoured)
{
    struct ac_implicit_layer l;
    struct ac_vklayer_wire_out out;
    char msg[160];

    snprintf(msg, sizeof(msg), "disable variable %s (monolithic): %s",
             honoured ? "honoured" : "unproven", what);
    CHECK(ac_layer_from_manifest_monolithic(json, len, &l) == 1 &&
          strcmp(l.disable_env, honoured ? honoured : "") == 0 &&
          !(l.flags & AC_LAYER_DISABLE_UNPROVEN) == (honoured != NULL), msg);
    ac_vklayer_worker_handle(json, len, 0, &out);
    snprintf(msg, sizeof(msg), "disable variable %s (worker): %s",
             honoured ? "honoured" : "unproven", what);
    CHECK(out.status == 1 && out.disable_environment == 1 &&
          (!honoured || strcmp(out.disable_env, honoured) == 0) &&
          !(out.reserved & AC_VKLAYER_FLAG_DISABLE_ENV_UNTRUSTED) ==
              (honoured != NULL) &&
          ac_vklayer_output_valid(&out, 0), msg);
}

/* A manifest can't make the daemon look up another disable variable than the
 * loader does, which would hide its layer. */
static void test_disable_variable(void)
{
    static const struct {
        const char *what, *json, *honoured;
    } t[] = {
        { "a plain one", "{\"layer\":{" T_LAYER "," T_DIS("OFF") "}}", "OFF" },
        { "one before the name", "{\"layer\":{" T_DIS("OFF") "," T_LAYER "}}",
          "OFF" },
        { "one in a \"layers\" array", "{\"file_format_version\":\"1.1.2\","
          "\"layers\" : [ {" T_LAYER " , " T_DIS("OFF") " } ] }", "OFF" },
        { "one among other fields", "{\"file_format_version\":\"1.0.0\","
          "\"layer\":{\"description\":\"a \\\"b\\\" {[\",\"functions\":{"
          "\"name\":\"x\"},\"instance_extensions\":[{\"name\":\"y\"}]," T_LAYER
          ",\"enable_environment\":{\"ON\":\"1\"}," T_DIS("OFF") "}}", "OFF" },
        { "255 bytes", "{\"layer\":{" T_LAYER "," T_DIS(T_K255) "}}", T_K255 },
        { "the first of two variables", "{\"layer\":{" T_LAYER ","
          "\"disable_environment\":{\"OFF\":\"1\",\"B\":\"1\"}}}", "OFF" },
        { "anything after the end is ignored", "{\"layer\":{" T_LAYER ","
          T_DIS("OFF") "}}{" T_DIS("SET") "}", "OFF" },

        { "256 bytes", "{\"layer\":{" T_LAYER "," T_DIS(T_K255 "K") "}}", NULL },
        { "an escape", "{\"layer\":{" T_LAYER "," T_DIS("X\\u0041") "}}", NULL },
        { "an escaped member name", "{\"layer\":{" T_LAYER ","
          "\"disable\\u005fenvironment\":{\"OFF\":\"1\"}," T_DIS("SET") "}}",
          NULL },
        /* To the loader, a NUL ends the name and a bad \u escape is one. */
        { "a member name with a NUL escape", "{\"layer\":{" T_LAYER ","
          "\"disable_environment\\u0000x\":{\"OFF\":\"1\"}}}", NULL },
        { "a member name with a malformed \\u escape", "{\"layer\":{" T_LAYER
          ",\"disable_environment\\u00zz\":{\"OFF\":\"1\"}}}", NULL },
        { "one in an object before the layer", "{\"x\":{" T_DIS("SET") "},"
          "\"layer\":{" T_LAYER "," T_DIS("OFF") "}}", NULL },
        { "one in an object after the layer", "{\"layer\":{" T_LAYER "},"
          "\"x\":{" T_DIS("SET") "}}", NULL },
        { "one deeper in the layer", "{\"layer\":{\"x\":{" T_DIS("SET") "},"
          T_LAYER "}}", NULL },
        { "one outside the layer", "{" T_DIS("SET") ",\"layer\":{" T_LAYER "}}",
          NULL },
        { "a repeated one", "{\"layer\":{" T_LAYER "," T_DIS("OFF") ","
          T_DIS("SET") "}}", NULL },
        { "one repeated in another case", "{\"layer\":{" T_LAYER ","
          "\"Disable_Environment\":{\"OFF\":\"1\"}," T_DIS("SET") "}}", NULL },
        { "a second layer in the array", "{\"layers\":[{" T_LAYER "},{"
          T_LAYER "," T_DIS("SET") "}]}", NULL },
        { "a repeated \"layer\"", "{\"layer\":{" T_LAYER "},\"layer\":{"
          T_DIS("SET") "}}", NULL },
        { "\"layers\" that is an object", "{\"layers\":{\"a\":{" T_LAYER ","
          T_DIS("SET") "}}}", NULL },
        { "both \"layer\" and \"layers\"", "{\"layer\":{" T_LAYER ","
          T_DIS("SET") "},\"layers\":[]}", NULL },
        { "one only in another case", "{\"layer\":{" T_LAYER ","
          "\"DISABLE_environment\":{\"OFF\":\"1\"}}}", NULL },
        { "a repeated name", "{\"layer\":{" T_NAME "," T_LAYER ","
          T_DIS("SET") "}}", NULL },
        { "a name with an escape", "{\"layer\":{\"name\":\"A\\u0042\"," T_LIB
          "," T_DIS("SET") "}}", NULL },
        { "a manifest cut short", "{\"layer\":{" T_LAYER "," T_DIS("SET") "}",
          NULL },
    };
    /* The loader's whitespace includes bytes that isspace() doesn't. */
    static const char ctrl[] = "{\"layer\"\001:\002{" T_LAYER ","
        "\"disable_environment\"\003:{\"OFF\"\004:\"1\"}}}";
    /* The same around the fields of a manifest that isn't plain. */
    static const char ctrl_odd[] = "{\"layer\":{\"name\"\001:\002\"VK_LAYER_T\","
        "\"library_path\"\003:\004\"/t.so\"," T_DIS("X\\u0041") "}}";
    static const char nul[] = "{\"layer\":{" T_LAYER "," T_DIS("SET") "}}";
    static const char none[] = "{\"layers\":[{" T_LAYER "},{" T_LAYER "}]}";
    static const char quote[] = "{\"layer\":{\"q\\\""
        "disable_environment\":{\"SET\":\"1\"}," T_LAYER "}}";
    struct ac_implicit_layer l;
    size_t i;

    for (i = 0; i < sizeof(t) / sizeof(t[0]); i++)
        check_disable_variable(t[i].what, t[i].json, strlen(t[i].json),
                               t[i].honoured);
    check_disable_variable("control characters between tokens", ctrl,
                           sizeof(ctrl) - 1, "OFF");
    check_disable_variable("control characters in a manifest with an escape",
                           ctrl_odd, sizeof(ctrl_odd) - 1, NULL);
    check_disable_variable("a NUL byte", nul, sizeof(nul), NULL);
    CHECK(ac_layer_from_manifest_monolithic(none, sizeof(none) - 1, &l) == 1 &&
          !l.flags, "an unusual manifest with no disable variable is proven");
    /* This member's name is q"disable_environment, not the one we want. */
    CHECK(ac_layer_from_manifest_monolithic(quote, sizeof(quote) - 1,
                                            &l) == 1 &&
          !l.flags && !l.disable_env[0],
          "a member name that only ends in disable_environment is ignored");
}

static void test_vklayer_worker(void)
{
    static const char valid_json[] =
        "{\"layer\":{\"name\":\"VK_LAYER_mock\",\"library_path\":\"/tmp/fake.so\","
        "\"disable_environment\":{\"DISABLE_MOCK\":\"1\"}}}";
    struct ac_vklayer_wire_out out;

    memset(&out, 0, sizeof(out));
    ac_vklayer_worker_handle(valid_json, sizeof(valid_json) - 1, 1, &out);
    CHECK(out.version == AC_VKLAYER_WORKER_VERSION &&
          out.kind == AC_VKLAYER_WORKER_KIND, "worker version + kind");
    CHECK(out.status == 1 && out.errno_ == 0, "worker status + errno");
    CHECK(strcmp(out.name, "VK_LAYER_mock") == 0, "worker name");
    CHECK(strcmp(out.library_path, "/tmp/fake.so") == 0, "worker library_path");
    CHECK(out.disable_environment == 1 &&
          strcmp(out.disable_env, "DISABLE_MOCK") == 0,
          "worker disable_environment + disable_env");
    CHECK(out.truncated == 1, "worker truncated");
    CHECK(out.name_len == strlen(out.name) &&
          out.library_path_len == strlen(out.library_path) &&
          out.disable_env_len == strlen(out.disable_env), "worker lengths");
    CHECK(!out.reserved,
          "ordinary ASCII disable key is trusted (no untrusted flag)");

    memset(&out, 0, sizeof(out));
    ac_vklayer_worker_handle("{\"name\":\"x\"}", 12, 0, &out);
    CHECK(out.status == 0 && !out.name_len && !out.library_path_len &&
          !out.disable_env_len && !out.disable_environment,
          "incomplete manifest is a valid no-match, not inconclusive");
    /* The partial "name" extraction above must not leak into the
     * reply: a no-match field is zeroed, so strict parent validation
     * accepts it (first NUL at length 0). */
    CHECK(out.name[0] == '\0' && out.library_path[0] == '\0' &&
          ac_vklayer_output_valid(&out, 0),
          "no-match reply fields are zeroed and pass validation");

    /* Content can never make the reply inconclusive: invalid bytes
     * are sanitized to '?' by the worker, empty fields stay a match,
     * and a multi-byte character cut at the field limit becomes '?'
     * at the boundary -- the parent's strict validation accepts all
     * three (the legacy scan listed these layers). */
    {
        static const char invalid_json[] =
            "{\"name\":\"VK\xff\",\"library_path\":\"/tmp/x.so\"}";
        static const char empty_name_json[] =
            "{\"name\":\"\",\"library_path\":\"/x.so\"}";
        char boundary_json[600];
        int boundary_len;

        ac_vklayer_worker_handle(invalid_json, sizeof(invalid_json) - 1,
                                 0, &out);
        CHECK(out.status == 1 && strcmp(out.name, "VK?") == 0 &&
              ac_vklayer_output_valid(&out, 0),
              "invalid UTF-8 byte in name sanitized to '?', still a match");

        ac_vklayer_worker_handle(empty_name_json,
                                 sizeof(empty_name_json) - 1, 0, &out);
        CHECK(out.status == 1 && out.name_len == 0 &&
              strcmp(out.library_path, "/x.so") == 0 &&
              ac_vklayer_output_valid(&out, 0),
              "empty name is a valid match, never inconclusive");

        boundary_len = snprintf(boundary_json, sizeof(boundary_json),
                                "{\"name\":\"n\",\"library_path\":\"");
        memset(boundary_json + boundary_len, 'a', 254);
        boundary_len += 254;
        boundary_json[boundary_len++] = (char)0xC3;  /* first byte of é */
        boundary_json[boundary_len++] = (char)0xA9;  /* second byte */
        boundary_json[boundary_len++] = '"';
        boundary_json[boundary_len++] = '}';
        boundary_json[boundary_len] = '\0';
        ac_vklayer_worker_handle(boundary_json, (size_t)boundary_len,
                                 0, &out);
        CHECK(out.status == 1 && out.library_path_len == 255 &&
              out.library_path[254] == '?' &&
              ac_vklayer_output_valid(&out, 0),
              "UTF-8 cut at the field limit sanitized at the boundary");

        /* The disable key is lookup identity, not display text: a
         * sanitized or truncated key must be flagged untrusted so the
         * parent never looks it up (DISABLE_\xff -> DISABLE_? would
         * otherwise suppress a layer the real loader leaves active),
         * while the reply itself stays a valid listed match. */
        {
            static const char invalid_disable_json[] =
                "{\"layer\":{\"name\":\"VK_LAYER_x\",\"library_path\":\"/tmp/x.so\","
                "\"disable_environment\":{\"DISABLE_\xff\":\"1\"}}}";
            static const char empty_disable_json[] =
                "{\"layer\":{\"name\":\"VK_LAYER_x\",\"library_path\":\"/tmp/x.so\","
                "\"disable_environment\":{\"\":\"1\"}}}";
            char long_disable_json[512];
            int long_len;

            ac_vklayer_worker_handle(invalid_disable_json,
                                     sizeof(invalid_disable_json) - 1,
                                     0, &out);
            CHECK(out.status == 1 &&
                  strcmp(out.disable_env, "DISABLE_?") == 0 &&
                  (out.reserved &
                   AC_VKLAYER_FLAG_DISABLE_ENV_UNTRUSTED) &&
                  ac_vklayer_output_valid(&out, 0),
                  "invalid-byte disable key flagged untrusted, still a match");

            long_len = snprintf(long_disable_json,
                                sizeof(long_disable_json),
                                "{\"layer\":{\"name\":\"n\",\"library_path\":\"/tmp/x.so\","
                                "\"disable_environment\":{\"");
            memset(long_disable_json + long_len, 'A', 300);
            long_len += 300;
            long_len += snprintf(long_disable_json + long_len,
                                 sizeof(long_disable_json) - (size_t)long_len,
                                 "\":\"1\"}}}");
            ac_vklayer_worker_handle(long_disable_json, (size_t)long_len,
                                     0, &out);
            CHECK(out.status == 1 && out.disable_env_len == 255 &&
                  (out.reserved &
                   AC_VKLAYER_FLAG_DISABLE_ENV_UNTRUSTED) &&
                  ac_vklayer_output_valid(&out, 0),
                  "300-byte disable key truncated at cap-1 flagged untrusted");
            {
                struct ac_implicit_layer mlayer;

                CHECK(ac_layer_from_manifest_monolithic(
                          long_disable_json, (size_t)long_len,
                          &mlayer) == 1 &&
                      mlayer.disable_env[0] == '\0' &&
                      (mlayer.flags & AC_LAYER_DISABLE_UNPROVEN),
                      "overflowing disable key discarded and marked "
                      "unproven (monolithic)");
            }

            /* EOF immediately after the opening quote: a declared but
             * unusable key with an empty prefix.  The worker must flag
             * it (so it is not mistaken for "no key") and the parent
             * must accept that flag; the monolithic path discards it
             * and marks the observation unproven. */
            {
                static const char unclosed_empty_json[] =
                    "{\"name\":\"VK_LAYER_e\",\"library_path\":\"/tmp/x.so\","
                    "\"disable_environment\":{\"";
                struct ac_implicit_layer mlayer;

                ac_vklayer_worker_handle(unclosed_empty_json,
                                         sizeof(unclosed_empty_json) - 1,
                                         1, &out);
                CHECK(out.status == 1 && out.disable_environment == 1 &&
                      !out.disable_env_len &&
                      (out.reserved &
                       AC_VKLAYER_FLAG_DISABLE_ENV_UNTRUSTED) &&
                      ac_vklayer_output_valid(&out, 1),
                      "empty unclosed disable key flagged untrusted (worker)");
                CHECK(ac_layer_from_manifest_monolithic(
                          unclosed_empty_json,
                          sizeof(unclosed_empty_json) - 1, &mlayer) == 1 &&
                      mlayer.disable_env[0] == '\0' &&
                      (mlayer.flags & AC_LAYER_DISABLE_UNPROVEN),
                      "empty unclosed disable key marked unproven "
                      "(monolithic)");
            }

            /* A complete key that exactly fills the field (255 bytes,
             * closing quote seen, no discarded bytes) is not truncated
             * and must stay trusted in both paths -- unlike the
             * overflowing key above. */
            {
                char exact_json[600];
                struct ac_implicit_layer mlayer;
                int n;

                n = snprintf(exact_json, sizeof(exact_json),
                             "{\"layer\":{\"name\":\"n\",\"library_path\":\"/tmp/x.so\","
                             "\"disable_environment\":{\"");
                memset(exact_json + n, 'B', 255);
                n += 255;
                n += snprintf(exact_json + n, sizeof(exact_json) - (size_t)n,
                              "\":\"1\"}}}");
                ac_vklayer_worker_handle(exact_json, (size_t)n, 0, &out);
                CHECK(out.status == 1 && out.disable_env_len == 255 &&
                      out.disable_env[254] == 'B' && !out.reserved &&
                      ac_vklayer_output_valid(&out, 0),
                      "exactly 255-byte complete disable key stays trusted "
                      "(worker)");
                CHECK(ac_layer_from_manifest_monolithic(exact_json,
                                                        (size_t)n,
                                                        &mlayer) == 1 &&
                      strlen(mlayer.disable_env) == 255 &&
                      !(mlayer.flags & AC_LAYER_DISABLE_UNPROVEN),
                      "exactly 255-byte complete disable key stays trusted "
                      "(monolithic)");
            }

            /* One byte past the field cap with its closing quote seen:
             * the first discarded byte must flip the key untrusted, so
             * the 255/256/300 boundary is pinned independently of the
             * extractor's own overflow flag. */
            {
                char over_json[600];
                struct ac_implicit_layer mlayer;
                int n;

                n = snprintf(over_json, sizeof(over_json),
                             "{\"layer\":{\"name\":\"n\",\"library_path\":\"/tmp/x.so\","
                             "\"disable_environment\":{\"");
                memset(over_json + n, 'C', 256);
                n += 256;
                n += snprintf(over_json + n, sizeof(over_json) - (size_t)n,
                              "\":\"1\"}}}");
                ac_vklayer_worker_handle(over_json, (size_t)n, 0, &out);
                CHECK(out.status == 1 && out.disable_env_len == 255 &&
                      out.disable_env[254] == 'C' &&
                      (out.reserved &
                       AC_VKLAYER_FLAG_DISABLE_ENV_UNTRUSTED) &&
                      ac_vklayer_output_valid(&out, 0),
                      "256-byte complete disable key flagged untrusted "
                      "(worker)");
                CHECK(ac_layer_from_manifest_monolithic(over_json, (size_t)n,
                                                        &mlayer) == 1 &&
                      mlayer.disable_env[0] == '\0' &&
                      (mlayer.flags & AC_LAYER_DISABLE_UNPROVEN),
                      "256-byte complete disable key marked unproven "
                      "(monolithic)");
            }

            ac_vklayer_worker_handle(empty_disable_json,
                                     sizeof(empty_disable_json) - 1,
                                     0, &out);
            CHECK(out.status == 1 && out.disable_environment == 1 &&
                  !out.disable_env_len && !out.reserved &&
                  ac_vklayer_output_valid(&out, 0),
                  "complete empty disable key carries no untrusted flag");
            /* An unclosed declaration can legitimately produce an empty
             * key carrying the untrusted flag, so the flag is valid
             * whenever disable_environment is declared; only a reply
             * with no declared key at all is malformed (checked below). */
            out.reserved = AC_VKLAYER_FLAG_DISABLE_ENV_UNTRUSTED;
            CHECK(ac_vklayer_output_valid(&out, 0),
                  "untrusted flag with a declared empty key accepted");

            /* Cut mid-key by the 64 KiB read limit: short ASCII
             * prefix, no closing quote, far below the field cap --
             * only the missing closing quote reveals it.  Both the
             * worker (flag) and monolithic (discard) paths must treat
             * it as untrusted; a key in a manifest that ends exactly at
             * the limit keeps its lookup. */
            {
                static char cut_json[AC_MANIFEST_MAX_BYTES + 1];
                static const char cut_suffix[] =
                    "\"disable_environment\":{\"DISABLE_CUTPREFIX";
                static const char cut_after[] =
                    "\"disable_environment\":{\"DISABLE_COMPLETE\":\"1\"}}}";
                static char cut_after_json[AC_MANIFEST_MAX_BYTES + 1];
                struct ac_implicit_layer layer;
                int n;

                n = snprintf(cut_json, sizeof(cut_json),
                             "{\"layer\":{\"name\":\"VK_LAYER_cut\","
                             "\"library_path\":\"/tmp/x.so\",");
                memset(cut_json + n, ' ',
                       AC_MANIFEST_MAX_BYTES - (size_t)n -
                       (sizeof(cut_suffix) - 1));
                memcpy(cut_json + AC_MANIFEST_MAX_BYTES -
                       (sizeof(cut_suffix) - 1),
                       cut_suffix, sizeof(cut_suffix) - 1);
                cut_json[AC_MANIFEST_MAX_BYTES] = '\0';

                ac_vklayer_worker_handle(cut_json,
                                         AC_MANIFEST_MAX_BYTES, 1, &out);
                CHECK(out.status == 1 &&
                      strcmp(out.disable_env, "DISABLE_CUTPREFIX") == 0 &&
                      out.disable_env_len < 255 &&
                      (out.reserved &
                       AC_VKLAYER_FLAG_DISABLE_ENV_UNTRUSTED) &&
                      ac_vklayer_output_valid(&out, 1),
                      "cut mid-key disable prefix flagged untrusted (worker)");

                CHECK(ac_layer_from_manifest_monolithic(
                          cut_json, AC_MANIFEST_MAX_BYTES, &layer) == 1 &&
                      layer.disable_env[0] == '\0' &&
                      (layer.flags & AC_LAYER_DISABLE_UNPROVEN) &&
                      strcmp(layer.name, "VK_LAYER_cut") == 0,
                      "cut mid-key disable prefix discarded and marked "
                      "unproven (monolithic)");

                n = snprintf(cut_after_json, sizeof(cut_after_json),
                             "{\"layer\":{\"name\":\"VK_LAYER_cut2\","
                             "\"library_path\":\"/tmp/x.so\",");
                memset(cut_after_json + n, ' ',
                       AC_MANIFEST_MAX_BYTES - (size_t)n -
                       (sizeof(cut_after) - 1));
                memcpy(cut_after_json + AC_MANIFEST_MAX_BYTES -
                       (sizeof(cut_after) - 1),
                       cut_after, sizeof(cut_after) - 1);
                cut_after_json[AC_MANIFEST_MAX_BYTES] = '\0';

                ac_vklayer_worker_handle(cut_after_json,
                                         AC_MANIFEST_MAX_BYTES, 1, &out);
                CHECK(out.status == 1 && !out.reserved &&
                      strcmp(out.disable_env, "DISABLE_COMPLETE") == 0 &&
                      ac_vklayer_output_valid(&out, 1),
                      "complete manifest that fills the read limit stays trusted (worker)");

                CHECK(ac_layer_from_manifest_monolithic(
                          cut_after_json, AC_MANIFEST_MAX_BYTES,
                          &layer) == 1 &&
                      strcmp(layer.disable_env, "DISABLE_COMPLETE") == 0,
                      "complete manifest that fills the read limit stays trusted (monolithic)");
            }
        }
    }

    {
        /* Escaped disable key: the extractor does not decode JSON
         * escapes ("X\\u0041" would come out as "Xu0041" while the
         * loader reads "XA"), so the key must be unproven on BOTH
         * paths and never used for an environment lookup. */
        static const char esc_json[] =
            "{\"layer\":{\"name\":\"VK_LAYER_esc\",\"library_path\":\"/tmp/x.so\","
            "\"disable_environment\":{\"X\\u0041\":\"1\"}}}";
        struct ac_implicit_layer elayer;

        ac_vklayer_worker_handle(esc_json, sizeof(esc_json) - 1, 0, &out);
        CHECK(out.status == 1 &&
              (out.reserved & AC_VKLAYER_FLAG_DISABLE_ENV_UNTRUSTED) &&
              ac_vklayer_output_valid(&out, 0),
              "escaped disable key flagged untrusted (worker)");
        CHECK(ac_layer_from_manifest_monolithic(
                  esc_json, sizeof(esc_json) - 1, &elayer) == 1 &&
              elayer.disable_env[0] == '\0' &&
              (elayer.flags & AC_LAYER_DISABLE_UNPROVEN),
              "escaped disable key discarded and marked unproven "
              "(monolithic)");
    }
    {
        /* Escaped member name for disable_environment itself: the
         * loader decodes \u005f to '_' and honors the disable key,
         * so missing the member must not look like "no key" and turn
         * this into confirmed growth.  Both paths mark it unproven. */
        static const char esc_member_json[] =
            "{\"name\":\"VK_LAYER_esc_member\","
            "\"library_path\":\"/tmp/x.so\","
            "\"disable\\u005fenvironment\":{\"DISABLE_X\":\"1\"}}";
        struct ac_implicit_layer mlayer;

        ac_vklayer_worker_handle(esc_member_json,
                                 sizeof(esc_member_json) - 1, 0, &out);
        CHECK(out.status == 1 && out.disable_environment == 1 &&
              !out.disable_env_len &&
              (out.reserved & AC_VKLAYER_FLAG_DISABLE_ENV_UNTRUSTED) &&
              ac_vklayer_output_valid(&out, 0),
              "escaped disable_environment member flagged untrusted "
              "(worker)");
        CHECK(ac_layer_from_manifest_monolithic(
                  esc_member_json, sizeof(esc_member_json) - 1,
                  &mlayer) == 1 &&
              mlayer.disable_env[0] == '\0' &&
              (mlayer.flags & AC_LAYER_DISABLE_UNPROVEN),
              "escaped disable_environment member marked unproven "
              "(monolithic)");
    }
    {
        /* The same escaped text inside a string value is not a member
         * name and must not mark an otherwise keyless layer unproven. */
        static const char not_member_json[] =
            "{\"name\":\"VK_LAYER_plain\",\"library_path\":\"/tmp/x.so\","
            "\"note\":\"\\\"disable\\u005fenvironment\\\":{}\"}";
        struct ac_implicit_layer mlayer;

        ac_vklayer_worker_handle(not_member_json,
                                 sizeof(not_member_json) - 1, 0, &out);
        CHECK(out.status == 1 && !out.disable_environment && !out.reserved &&
              ac_vklayer_output_valid(&out, 0),
              "escaped member text inside a string value stays ignored "
              "(worker)");
        CHECK(ac_layer_from_manifest_monolithic(
                  not_member_json, sizeof(not_member_json) - 1,
                  &mlayer) == 1 &&
              !(mlayer.flags & AC_LAYER_DISABLE_UNPROVEN),
              "escaped member text inside a string value stays ignored "
              "(monolithic)");
    }
    {
        /* Escaped layer name: the extractor copies "\f" as "f" without
         * decoding it, so the visible name matches the allowlist while
         * the loader sees a different name.  Keep listing it, but mark
         * it untrusted on both paths. */
        static const char esc_name_json[] =
            "{\"name\":\"VK_LAYER_VALVE_steam_\\fossilize\","
            "\"library_path\":\"/tmp/x.so\"}";
        struct ac_implicit_layer enlayer;

        ac_vklayer_worker_handle(esc_name_json, sizeof(esc_name_json) - 1,
                                 0, &out);
        CHECK(out.status == 1 &&
              strcmp(out.name, "VK_LAYER_VALVE_steam_fossilize") == 0 &&
              (out.reserved & AC_VKLAYER_FLAG_NAME_UNTRUSTED) &&
              ac_vklayer_output_valid(&out, 0),
              "escaped layer name flagged untrusted, still listed (worker)");
        CHECK(ac_layer_from_manifest_monolithic(
                  esc_name_json, sizeof(esc_name_json) - 1, &enlayer) == 1 &&
              strcmp(enlayer.name,
                     "VK_LAYER_VALVE_steam_fossilize") == 0 &&
              (enlayer.flags & AC_LAYER_NAME_UNTRUSTED) &&
              !ac_layer_counts_known(&enlayer),
              "escaped layer name never counts as known (monolithic)");
    }
    {
        /* An overflowing disable key whose first byte is a raw NUL
         * leaves the visible key empty; the monolithic path must still
         * treat it as unproven, as the worker does. */
        static const char nul_head[] =
            "{\"name\":\"VK_LAYER_nul\",\"library_path\":\"/tmp/x.so\","
            "\"disable_environment\":{\"";
        static const char nul_tail[] = "\":\"1\"}}";
        char nul_json[512];
        size_t n, k;
        struct ac_implicit_layer nlayer;

        memcpy(nul_json, nul_head, sizeof(nul_head) - 1);
        n = sizeof(nul_head) - 1;
        nul_json[n++] = '\0';
        for (k = 0; k < 300; k++)
            nul_json[n++] = 'A';
        memcpy(nul_json + n, nul_tail, sizeof(nul_tail) - 1);
        n += sizeof(nul_tail) - 1;
        nul_json[n] = '\0';

        ac_vklayer_worker_handle(nul_json, n, 0, &out);
        CHECK(out.status == 1 &&
              (out.reserved & AC_VKLAYER_FLAG_DISABLE_ENV_UNTRUSTED) &&
              ac_vklayer_output_valid(&out, 0),
              "NUL-led overflowing disable key flagged untrusted (worker)");
        CHECK(ac_layer_from_manifest_monolithic(nul_json, n, &nlayer) == 1 &&
              nlayer.disable_env[0] == '\0' &&
              (nlayer.flags & AC_LAYER_DISABLE_UNPROVEN),
              "NUL-led overflowing disable key marked unproven "
              "(monolithic)");
    }

    CHECK(ac_vklayer_utf8_valid("ASCII") && ac_vklayer_utf8_valid("\xC3\xA9") &&
          ac_vklayer_utf8_valid("\xF0\x9F\x98\x80"), "valid UTF-8 accepted");
    CHECK(!ac_vklayer_utf8_valid("\xC3\x28") &&
          !ac_vklayer_utf8_valid("\xED\xA0\x80") &&
          !ac_vklayer_utf8_valid("\xF4\x90\x80\x80"), "invalid UTF-8 rejected");

    /* Preserve output validation independently of worker construction. */
    ac_vklayer_worker_handle(valid_json, sizeof(valid_json) - 1, 0, &out);
    out.status = 1;
    out.errno_ = 0;
    out.truncated = 0;
    out.reserved = 0;
    CHECK(ac_vklayer_output_valid(&out, 0), "valid worker reply accepted");
    out.errno_ = EPERM;
    CHECK(!ac_vklayer_output_valid(&out, 0),
          "match reply carrying an errno rejected");
    out.errno_ = 0;
    out.name_len = sizeof(out.name);   /* out-of-range length */
    CHECK(!ac_vklayer_output_valid(&out, 0), "oversized worker length rejected");
    out.name_len = (uint32_t)strlen(out.name);
    out.reserved = AC_VKLAYER_FLAG_DISABLE_ENV_UNTRUSTED;
    CHECK(ac_vklayer_output_valid(&out, 0),
          "untrusted flag on a match with a key accepted");
    out.reserved = AC_VKLAYER_FLAG_NAME_UNTRUSTED;
    CHECK(ac_vklayer_output_valid(&out, 0),
          "name-untrusted flag on a match with a name accepted");
    out.reserved = 4;   /* any reserved bit beyond bits 0..1 */
    CHECK(!ac_vklayer_output_valid(&out, 0), "malformed worker reply rejected");
    /* Start from a genuinely valid no-match reply (zeroed fields with
     * proper terminators, built by the worker itself) and set ONLY
     * the flag: if the flag check regressed, this would pass. */
    ac_vklayer_worker_handle("{\"name\":\"x\"}", 12, 0, &out);
    CHECK(out.status == 0 && ac_vklayer_output_valid(&out, 0),
          "valid no-match reply accepted before flag mutation");
    out.reserved = AC_VKLAYER_FLAG_DISABLE_ENV_UNTRUSTED;
    CHECK(!ac_vklayer_output_valid(&out, 0),
          "untrusted flag on a no-match reply rejected");

    memset(&out, 0, sizeof(out));
    out.version = AC_VKLAYER_WORKER_VERSION;
    out.kind = AC_VKLAYER_WORKER_KIND;
    out.status = -1;
    out.errno_ = EPERM;   /* C member name; serialized schema name is errno */
    out.truncated = 0;
    CHECK(ac_vklayer_output_valid(&out, 0), "explicit errno + status=-1 accepted");
    out.errno_ = 0;
    CHECK(!ac_vklayer_output_valid(&out, 0), "error reply requires errno");
}

/* ac_worker_move_fd_above_2(): on dup failure (tight RLIMIT_NOFILE)
 * the caller's descriptor must survive untouched so cleanup can close
 * it; on success the old descriptor is closed and *fd is updated.
 * Runs in a forked child because it closes stdio and lowers limits. */
static void test_move_fd_above_2(void)
{
    pid_t pid = fork();
    int status = 0;

    if (pid == 0) {
        struct rlimit rl;
        int fd, fd2, filler;

        close(0);
        close(1);
        close(2);
        fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
        if (fd < 0 || fd >= 3)
            _exit(2);
        if (ac_worker_move_fd_above_2(&fd) < 0 || fd < 3)
            _exit(3);   /* success: moved above 2 */
        if (fcntl(fd, F_GETFD) < 0)
            _exit(4);   /* ...and still open */
        close(fd);
        /* Failure: limit allows fds 0..3, fd 3 is occupied, so moving
         * a recycled stdio fd must fail EMFILE with *fd unchanged. */
        fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
        if (fd < 0 || fd >= 3)
            _exit(5);
        fd2 = fd;
        if (getrlimit(RLIMIT_NOFILE, &rl) < 0)
            _exit(6);
        rl.rlim_cur = 4;
        if (setrlimit(RLIMIT_NOFILE, &rl) < 0)
            _exit(6);
        filler = open("/dev/null", O_RDONLY | O_CLOEXEC);
        if (filler < 0)
            _exit(7);
        while (filler < 3) {    /* occupy every slot up to the limit */
            int nf = open("/dev/null", O_RDONLY | O_CLOEXEC);

            if (nf < 0)
                _exit(7);
            filler = nf;
        }
        if (ac_worker_move_fd_above_2(&fd) >= 0)
            _exit(8);   /* must fail: no fd >= 3 available */
        if (fd != fd2)
            _exit(9);   /* *fd overwritten on failure: owner leaked it */
        if (fcntl(fd, F_GETFD) < 0)
            _exit(10);  /* original descriptor still open */
        close(fd);      /* the cleanup the caller now gets to run */
        _exit(0);
    }
    CHECK(pid > 0, "fork move-fd-above-2 test child");
    if (pid <= 0)
        return;
    {
        pid_t reaped;

        while ((reaped = waitpid(pid, &status, 0)) < 0 && errno == EINTR)
            ;
        CHECK(reaped == pid && WIFEXITED(status) &&
              WEXITSTATUS(status) == 0,
              "move_fd_above_2: failure leaves *fd owned, success moves");
    }
}

/* ENOSYS close_range fallback: the soft RLIMIT_NOFILE does not bound
 * descriptors already open, so enumeration must find and close an fd
 * above a lowered soft limit while leaving fds outside the range. */
static void test_close_range_enosys_fallback(void)
{
    pid_t pid = fork();
    int status = 0;

    if (pid == 0) {
        struct rlimit rl;
        int keep, leaked;

        keep = open("/dev/null", O_RDONLY | O_CLOEXEC);       /* low fd */
        leaked = fcntl(keep, F_DUPFD_CLOEXEC, 20);            /* fd >= 20 */
        if (keep < 0 || leaked < 20)
            _exit(2);
        if (getrlimit(RLIMIT_NOFILE, &rl) < 0)
            _exit(3);
        rl.rlim_cur = 16;   /* leaked fd is now above the soft limit */
        if (setrlimit(RLIMIT_NOFILE, &rl) < 0)
            _exit(3);
        ac_worker_close_range_enosys(10, 4000000000U);
        errno = 0;
        if (!(fcntl(leaked, F_GETFD) == -1 && errno == EBADF))
            _exit(4);   /* success or any other error: still open/broken */
        if (fcntl(keep, F_GETFD) < 0)
            _exit(5);       /* fd below the range must survive */
        _exit(0);
    }
    CHECK(pid > 0, "fork close-range ENOSYS fallback test child");
    if (pid <= 0)
        return;
    {
        pid_t reaped;

        while ((reaped = waitpid(pid, &status, 0)) < 0 && errno == EINTR)
            ;
        CHECK(reaped == pid && WIFEXITED(status) &&
              WEXITSTATUS(status) == 0,
              "ENOSYS fallback closes fds above the soft RLIMIT_NOFILE");
    }
}

/* ac_privsep_state_publish(): a soft RLIMIT_FSIZE below the state
 * record size makes write() fail with EFBIG and raises SIGXFSZ, whose
 * default action kills the process.  The advisory state write must
 * absorb only the signal it generated, restore the previous mask, and
 * report failure so the caller retries later -- without terminating the
 * daemon.  Runs in a forked child because a regression kills it. */
static void test_privsep_state_publish_xfsz(void)
{
    char dir[] = "/tmp/ac_xfsz_state_XXXXXX";
    char path[256], lock_path[320];
    pid_t pid;
    int status = 0;

    CHECK(mkdtemp(dir) != NULL, "xfsz test temp dir");
    snprintf(path, sizeof(path), "%s/privsep.state", dir);
    snprintf(lock_path, sizeof(lock_path), "%s.lock", path);
    pid = fork();
    if (pid == 0) {
        struct rlimit rl;
        struct sigaction act;
        char tmp_path[320];
        sigset_t mask, xfsz;

        memset(&act, 0, sizeof(act));
        act.sa_handler = SIG_DFL;
        if (sigaction(SIGXFSZ, &act, NULL) < 0)
            _exit(2);
        sigemptyset(&xfsz);
        sigaddset(&xfsz, SIGXFSZ);
        if (sigprocmask(SIG_UNBLOCK, &xfsz, NULL) < 0)
            _exit(2);
        snprintf(tmp_path, sizeof(tmp_path), "%s.tmp%ld", path,
                 (long)getpid());
        g_privsep_state_path = path;
        if (getrlimit(RLIMIT_FSIZE, &rl) < 0)
            _exit(3);
        rl.rlim_cur = 8;
        if (setrlimit(RLIMIT_FSIZE, &rl) < 0)
            _exit(3);
        errno = 0;
        if (ac_privsep_state_publish("split", 1, 0, getpid()) != -1 ||
            errno != EFBIG)
            _exit(4);
        if (access(path, F_OK) == 0 || access(tmp_path, F_OK) == 0)
            _exit(5);   /* failed publish must install/leave nothing */
        if (sigprocmask(SIG_SETMASK, NULL, &mask) < 0)
            _exit(6);
        if (sigismember(&mask, SIGXFSZ))
            _exit(6);   /* previous mask not restored */
        _exit(0);
    }
    CHECK(pid > 0, "fork SIGXFSZ state publish test child");
    if (pid > 0) {
        pid_t reaped;

        while ((reaped = waitpid(pid, &status, 0)) < 0 && errno == EINTR)
            ;
        CHECK(reaped == pid && WIFEXITED(status) &&
              WEXITSTATUS(status) == 0,
              "state publish EFBIG survives SIGXFSZ and restores the mask");
    }
    if (g_privsep_state_lock_fd >= 0) {
        close(g_privsep_state_lock_fd);
        g_privsep_state_lock_fd = -1;
    }
    unlink(lock_path);
    unlink(path);
    rmdir(dir);
}

#ifdef __x86_64__
static void run_forbidden_child(int syscall_nr)
{
    pid_t pid = fork();
    int status = 0;

    if (pid == 0) {
        if (ac_vklayer_seccomp_install() < 0)
            _exit(125);
        (void)syscall(syscall_nr, 0, 0, 0, 0, 0, 0);
        _exit(126);   /* forbidden call returned instead of killing */
    }
    CHECK(pid > 0, "forbidden-call test fork");
    if (pid <= 0)
        return;
    {
        pid_t reaped;

        while ((reaped = waitpid(pid, &status, 0)) < 0 && errno == EINTR)
            ;
        CHECK(reaped == pid, "forbidden-call child actually reaped");
        if (reaped != pid)
            return;
    }
    CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGSYS,
          "forbidden call kills process, not merely returns EPERM");
}

static void test_vklayer_seccomp(void)
{
    pid_t pid;
    int status = 0;

    /* Allowed path: filter installation itself must not trigger kill. */
    pid = fork();
    if (pid == 0) {
        if (ac_vklayer_seccomp_install() < 0)
            _exit(125);
        _exit(0);
    }
    CHECK(pid > 0, "allowed-call test fork");
    if (pid > 0) {
        pid_t reaped;

        while ((reaped = waitpid(pid, &status, 0)) < 0 && errno == EINTR)
            ;
        CHECK(reaped == pid &&
              WIFEXITED(status) && WEXITSTATUS(status) == 0,
              "seccomp allows inherited runtime + exit (child reaped)");
    }

    run_forbidden_child(SYS_openat);
    run_forbidden_child(SYS_openat | __X32_SYSCALL_BIT); /* x32 rejected */
    run_forbidden_child(SYS_kill);
    run_forbidden_child(SYS_socket);
}
#else
static void test_vklayer_seccomp(void) { }
#endif

/* #34 privsep probe: mode selection only (the real sandboxed round
 * trip is test/vklayer_privsep_test.c, which must run as root).  The
 * probe outcome itself is environment-dependent -- split when run with
 * real privileges, unavailable+fallback when not -- so these checks
 * assert the *mapping* from environment to mode/use_worker, in
 * whichever branch this host takes. */
static void test_privsep_mode(void)
{
    char saved_privsep[128] = "", saved_split[128] = "";
    int had_privsep = getenv(AC_PRIVSEP_ENV) != NULL;
    int had_split = getenv(AC_VKLAYER_SPLIT_ENV) != NULL;
    int mode;

    if (had_privsep)
        snprintf(saved_privsep, sizeof(saved_privsep), "%s", getenv(AC_PRIVSEP_ENV));
    if (had_split)
        snprintf(saved_split, sizeof(saved_split), "%s", getenv(AC_VKLAYER_SPLIT_ENV));

    /* Default (auto): split iff the real probe round trip works. */
    unsetenv(AC_PRIVSEP_ENV);
    unsetenv(AC_VKLAYER_SPLIT_ENV);
    ac_privsep_reset_for_test();
    mode = ac_privsep_probe();
    CHECK(mode == AC_PRIVSEP_MODE_SPLIT ||
          mode == AC_PRIVSEP_MODE_UNAVAILABLE,
          "privsep auto probe -> split or unavailable-fallback");
    CHECK(ac_privsep_use_worker() == (mode == AC_PRIVSEP_MODE_SPLIT),
          "privsep auto: worker used iff probe succeeded");
    CHECK(strcmp(ac_privsep_mode_str(),
                 mode == AC_PRIVSEP_MODE_SPLIT ? "split" : "unavailable") == 0,
          "privsep auto: mode_str matches probed mode");

    /* Explicit off: monolithic, no probe round trip. */
    setenv(AC_VKLAYER_SPLIT_ENV, "0", 1);
    ac_privsep_reset_for_test();
    CHECK(ac_privsep_probe() == AC_PRIVSEP_MODE_MONOLITHIC &&
          !ac_privsep_use_worker() &&
          strcmp(ac_privsep_mode_str(), "monolithic") == 0,
          "AC_VKLAYER_SPLIT=0 -> monolithic, worker unused");

    /* AC_PRIVSEP wins over AC_VKLAYER_SPLIT, and required forbids the
     * fallback: the worker is attempted (and failure is inconclusive)
     * even when the probe cannot succeed on this host. */
    setenv(AC_PRIVSEP_ENV, "required", 1);
    ac_privsep_reset_for_test();
    mode = ac_privsep_probe();
    CHECK(mode == AC_PRIVSEP_MODE_SPLIT ||
          mode == AC_PRIVSEP_MODE_UNAVAILABLE_REQUIRED,
          "AC_PRIVSEP=required -> split or unavailable-required");
    CHECK(ac_privsep_use_worker(),
          "AC_PRIVSEP=required: worker attempted either way (no fallback)");

    /* AC_PRIVSEP=off selects monolithic on its own. */
    setenv(AC_PRIVSEP_ENV, "off", 1);
    unsetenv(AC_VKLAYER_SPLIT_ENV);
    ac_privsep_reset_for_test();
    CHECK(ac_privsep_probe() == AC_PRIVSEP_MODE_MONOLITHIC &&
          !ac_privsep_use_worker(),
          "AC_PRIVSEP=off -> monolithic, worker unused");

    /* AC_PRIVSEP="" is set-but-unrecognized: it must follow the
     * invalid-value path (keep isolation, probe) and NOT let a
     * secondary AC_VKLAYER_SPLIT=0 select monolithic. */
    setenv(AC_PRIVSEP_ENV, "", 1);
    setenv(AC_VKLAYER_SPLIT_ENV, "0", 1);
    ac_privsep_reset_for_test();
    mode = ac_privsep_probe();
    CHECK(mode != AC_PRIVSEP_MODE_MONOLITHIC &&
          (mode == AC_PRIVSEP_MODE_SPLIT ||
           mode == AC_PRIVSEP_MODE_UNAVAILABLE),
          "AC_PRIVSEP='' + AC_VKLAYER_SPLIT=0 does not bypass the probe");

    if (had_privsep)
        setenv(AC_PRIVSEP_ENV, saved_privsep, 1);
    else
        unsetenv(AC_PRIVSEP_ENV);
    if (had_split)
        setenv(AC_VKLAYER_SPLIT_ENV, saved_split, 1);
    else
        unsetenv(AC_VKLAYER_SPLIT_ENV);
    ac_privsep_reset_for_test();
}

/* The daemon state record is trusted only while its recorded pid is
 * live and not a zombie; comm may contain newlines, so the /proc stat
 * state read must span them before locating the final ')'. */
static void test_pid_state_reader(void)
{
    CHECK(ac_pid_is_unreaped_zombie(getpid()) == 0,
          "live process state readable");

    CHECK(prctl(PR_SET_NAME, "ac\nnewline", 0, 0, 0) == 0,
          "set process name with embedded newline");
    CHECK(ac_pid_is_unreaped_zombie(getpid()) == 0,
          "live process with newline in comm is not treated as unknown/zombie");
    (void)prctl(PR_SET_NAME, "daemon_robust", 0, 0, 0);
}

/* The periodic pass captures each target's start-time with its home
 * resolution; the environment lookup used to judge disable keys must
 * still be bound to that same instance, not a reused PID. */
static void test_proc_real_uid(void)
{
    uid_t uid = (uid_t)-1;

    /* The periodic pass compares this against the uid captured when it
     * resolved a target's home, so it must report the real uid. */
    CHECK(ac_proc_real_uid(getpid(), &uid) == 0 && uid == getuid(),
          "ac_proc_real_uid reports this process's real uid");
    CHECK(ac_proc_real_uid(0x7ffffff0, &uid) < 0,
          "ac_proc_real_uid fails for a nonexistent pid");
}

static void test_pid_starttime_binding(void)
{
    char *const target_argv[] = { (char *)"sleep", (char *)"30", NULL };
    /* A fixed, non-empty environment (so /proc/<pid>/environ is readable)
     * that omits the disable key regardless of the test runner's own env. */
    char *const target_envp[] = { (char *)"PATH=/usr/bin:/bin", NULL };
    int pfd[2];
    pid_t child;
    int ready = 0;
    unsigned long long start = 0;
    struct ac_implicit_layer found[1], out[1];
    unsigned int total = 0, unknown = 0, confirmed = 0;
    int unproven = 0;

    if (pipe(pfd) < 0) {
        CHECK(0, "pipe for start-time binding child");
        return;
    }
    if (fcntl(pfd[1], F_SETFD, FD_CLOEXEC) < 0) {
        close(pfd[0]);
        close(pfd[1]);
        CHECK(0, "CLOEXEC on start-time binding child pipe");
        return;
    }
    child = fork();
    if (child == 0) {
        close(pfd[0]);
        execve("/bin/sleep", target_argv, target_envp);
        /* A byte (instead of EOF on exec) reports exec failure. */
        if (write(pfd[1], "x", 1) < 0) {
            /* Nothing else to report; the parent sees the failed exec. */
        }
        _exit(127);
    }
    CHECK(child > 0, "fork controlled start-time binding child");
    close(pfd[1]);
    if (child > 0) {
        char buf;
        ssize_t n;
        int tries;

        do {
            n = read(pfd[0], &buf, 1);
        } while (n < 0 && errno == EINTR);
        close(pfd[0]);
        if (n == 0) {
            for (tries = 0; tries < 200; tries++) {
                if (ac_proc_start_time(child, &start) == 0 && start != 0) {
                    ready = 1;
                    break;
                }
                {
                    struct timespec req = { 0, 5000000L };

                    nanosleep(&req, NULL);
                }
            }
        }
        CHECK(ready, "controlled-environment child exec'd and start time read");
        if (ready) {
            memset(found, 0, sizeof(found));
            snprintf(found[0].name, sizeof(found[0].name), "VK_LAYER_bind");
            snprintf(found[0].library_path, sizeof(found[0].library_path),
                     "/tmp/x.so");
            snprintf(found[0].disable_env, sizeof(found[0].disable_env),
                     "AC_TEST_BIND_UNSET");
            CHECK(ac_filter_active_layers_counted_at(
                      child, found, 1, out, 1, &total, &unknown, &confirmed,
                      &unproven, start + 1) == -1,
                  "environment lookup rejects a different process instance");
            CHECK(ac_filter_active_layers_counted_at(
                      child, found, 1, out, 1, &total, &unknown, &confirmed,
                      &unproven, start) == 1 &&
                  total == 1 &&
                  strcmp(out[0].name, "VK_LAYER_bind") == 0,
                  "environment lookup accepts the captured process instance");
        }
        kill(child, SIGKILL);
        while (waitpid(child, NULL, 0) < 0 && errno == EINTR)
            ;
    } else {
        close(pfd[0]);
    }
}

/* The displayed layer-name lists reserve room for their omission marker
 * so fixed warning qualifiers and the worker-batch evidence suffix stay
 * inside logmsg()'s line buffer. */
static void test_periodic_name_list_bounds(void)
{
    char buf[AC_PERIODIC_NAMES_MAX];
    char name[256];
    size_t off = 0;
    unsigned int omitted = 0;

    buf[0] = '\0';
    memset(name, 'A', 255);
    name[255] = '\0';
    ac_periodic_append_layer_name_bounded(
        buf, sizeof(buf), AC_PERIODIC_NAMES_RESERVE, &off, name, &omitted);
    CHECK(buf[0] == '\0' && omitted == 1,
          "overlong name is omitted instead of consuming reserved space");
    ac_periodic_append_names_omitted(buf, sizeof(buf), &off, omitted);
    CHECK(strcmp(buf, "(+1 more)") == 0,
          "omitted name count is shown when no name fit");

    memset(name, 'B', 200);
    name[200] = '\0';
    buf[0] = '\0';
    off = 0;
    omitted = 0;
    ac_periodic_append_layer_name_bounded(
        buf, sizeof(buf), AC_PERIODIC_NAMES_RESERVE, &off, name, &omitted);
    ac_periodic_append_layer_name_bounded(
        buf, sizeof(buf), AC_PERIODIC_NAMES_RESERVE, &off, name, &omitted);
    ac_periodic_append_names_omitted(buf, sizeof(buf), &off, omitted);
    CHECK(omitted == 1 && strlen(buf) < sizeof(buf) &&
          strstr(buf, " (+1 more)") != NULL,
          "name list keeps the omission marker within its reserved budget");
}

/* #34: with every deferred-reap slot occupied by a live (stopped)
 * child, the worker must refuse to fork -- EAGAIN, inconclusive --
 * rather than risk an untrackable zombie; after the stuck children
 * die and a sweep runs, launches are allowed again. */
static void test_vklayer_reap_slots(void)
{
    static const char valid_json[] =
        "{\"name\":\"VK_LAYER_mock\",\"library_path\":\"/tmp/fake.so\"}";
    pid_t stuck[AC_WORKER_MAX_STALE];
    struct ac_implicit_layer layer;
    int i, all_forked = 1;

    for (i = 0; i < AC_WORKER_MAX_STALE; i++) {
        stuck[i] = fork();
        if (stuck[i] == 0) {
            raise(SIGSTOP);
            for (;;)
                pause();
            _exit(0);
        }
        if (stuck[i] < 0)
            all_forked = 0;
        else {
            g_ac_worker_stale_pids[i] = stuck[i];
            g_ac_worker_stale_kind[i] = AC_VKLAYER_WORKER_CMD;
        }
    }
    CHECK(all_forked, "fork sixteen stopped children for the full reap table");
    if (!all_forked) {
        for (i = 0; i < AC_WORKER_MAX_STALE; i++) {
            if (stuck[i] > 0) {
                kill(stuck[i], SIGKILL);
                waitpid(stuck[i], NULL, 0);
            }
            g_ac_worker_stale_pids[i] = 0;
            g_ac_worker_stale_kind[i] = NULL;
        }
        return;
    }
    CHECK(!ac_worker_stale_slot_free_for(AC_VKLAYER_WORKER_CMD),
          "sixteen stuck Vulkan workers fill the Vulkan reap quota");
    memset(&layer, 0, sizeof(layer));
    errno = 0;
    CHECK(ac_vklayer_worker_scan(valid_json, sizeof(valid_json) - 1, 0,
                                 &layer) < 0 && errno == EAGAIN,
          "full reap table refuses to fork with EAGAIN (inconclusive)");
    for (i = 0; i < AC_WORKER_MAX_STALE; i++) {
        kill(stuck[i], SIGKILL);
        waitpid(stuck[i], NULL, 0);
    }
    ac_worker_reap_stale();
    CHECK(ac_worker_stale_slot_free_for(AC_VKLAYER_WORKER_CMD),
          "reap slots free again after the stuck children die");
}

/* #162: each worker kind has its own full quota.  Stuck workers of one
 * kind neither block another kind's spawn nor lower its admission
 * threshold below the sixteen the Vulkan worker had alone. */
static void test_worker_reap_slots_per_kind(void)
{
    pid_t stuck[AC_WORKER_STALE_SLOTS];
    int i, all_forked = 1;

    for (i = 0; i < AC_WORKER_STALE_SLOTS; i++) {
        stuck[i] = fork();
        if (stuck[i] == 0) {
            raise(SIGSTOP);
            for (;;)
                pause();
            _exit(0);
        }
        if (stuck[i] < 0)
            all_forked = 0;
    }
    CHECK(all_forked, "fork stopped children for the per-kind test");
    if (all_forked) {
        for (i = 0; i < AC_WORKER_MAX_STALE; i++) {
            g_ac_worker_stale_pids[i] = stuck[i];
            g_ac_worker_stale_kind[i] = AC_ELF_WORKER_CMD;
        }
        CHECK(!ac_worker_stale_slot_free_for(AC_ELF_WORKER_CMD) &&
              ac_worker_stale_slot_free_for(AC_VKLAYER_WORKER_CMD),
              "sixteen stuck ELF workers block only ELF spawns");
        for (i = AC_WORKER_MAX_STALE; i < 2 * AC_WORKER_MAX_STALE; i++) {
            g_ac_worker_stale_pids[i] = stuck[i];
            g_ac_worker_stale_kind[i] = AC_ENV_WORKER_CMD;
        }
        CHECK(!ac_worker_stale_slot_free_for(AC_ENV_WORKER_CMD) &&
              ac_worker_stale_slot_free_for(AC_VKLAYER_WORKER_CMD),
              "sixteen stuck environ workers block only environ spawns");
        for (i = 2 * AC_WORKER_MAX_STALE; i < AC_WORKER_STALE_SLOTS - 1; i++) {
            g_ac_worker_stale_pids[i] = stuck[i];
            g_ac_worker_stale_kind[i] = AC_VKLAYER_WORKER_CMD;
        }
        CHECK(ac_worker_stale_slot_free_for(AC_VKLAYER_WORKER_CMD),
              "with the other quotas full, fifteen stuck Vulkan workers still "
              "admit a Vulkan spawn (threshold unchanged at sixteen)");
        i = AC_WORKER_STALE_SLOTS - 1;
        g_ac_worker_stale_pids[i] = stuck[i];
        g_ac_worker_stale_kind[i] = AC_VKLAYER_WORKER_CMD;
        CHECK(!ac_worker_stale_slot_free_for(AC_VKLAYER_WORKER_CMD) &&
              !ac_worker_stale_slot_free(),
              "each kind at its sixteen fills the table");
        kill(stuck[0], SIGKILL);
        waitpid(stuck[0], NULL, 0);
        stuck[0] = -1;
        ac_worker_reap_stale();
        CHECK(ac_worker_stale_slot_free_for(AC_ELF_WORKER_CMD) &&
              !ac_worker_stale_slot_free_for(AC_VKLAYER_WORKER_CMD) &&
              !ac_worker_stale_slot_free_for(AC_ENV_WORKER_CMD) &&
              g_ac_worker_stale_kind[0] == NULL,
              "a reaped slot returns to its own kind's quota only");
    }
    for (i = 0; i < AC_WORKER_STALE_SLOTS; i++) {
        if (stuck[i] > 0) {
            kill(stuck[i], SIGKILL);
            waitpid(stuck[i], NULL, 0);
        }
    }
    ac_worker_reap_stale();
    for (i = 0; i < AC_WORKER_STALE_SLOTS; i++) {
        g_ac_worker_stale_pids[i] = 0;
        g_ac_worker_stale_kind[i] = NULL;
    }
}

static void test_layer_env_verdict(void)
{
    struct {
        int rc, err, found;
        enum ac_layer_verdict want;
        const char *msg;
    } cases[] = {
        {  0,       0, 1, AC_LAYER_DISABLED,     "success + found -> disabled" },
        {  0,       0, 0, AC_LAYER_ACTIVE,       "success + not found -> active" },
        { -1,  EAGAIN, 0, AC_LAYER_INCONCLUSIVE, "EAGAIN (PID reuse) -> inconclusive" },
        { -1,  ESRCH,  0, AC_LAYER_INCONCLUSIVE, "ESRCH (target exited) -> inconclusive" },
        { -1,  ENOENT, 0, AC_LAYER_INCONCLUSIVE, "ENOENT (target gone) -> inconclusive" },
        { -1, ENODATA, 0, AC_LAYER_ACTIVE,       "empty environ -> active" },
        { -1,  EACCES, 0, AC_LAYER_ACTIVE,       "EACCES -> active, not hidden" },
        { -1, EMSGSIZE, 0, AC_LAYER_ACTIVE,      "oversized environ, no match -> active" },
        { -1, EMSGSIZE, 1, AC_LAYER_DISABLED,    "oversized environ, match in prefix -> disabled" },
        { -2,  EAGAIN, 0, AC_LAYER_ACTIVE,       "worker failure with EAGAIN -> active, not skipped" },
        { -2,  ESRCH,  0, AC_LAYER_ACTIVE,       "worker failure with ESRCH -> active, not skipped" },
        { -2, EMSGSIZE, 1, AC_LAYER_ACTIVE,      "worker failure with EMSGSIZE -> never disabled" },
    };
    size_t i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
        CHECK(ac_layer_env_verdict(cases[i].rc, cases[i].err, cases[i].found) == cases[i].want,
              cases[i].msg);
}

/* Periodic-conversion policy (#144 slice 2): the consecutive-failure
 * state machine driven with injected pass results, the operator
 * state file publish/read round trip, and monolithic name/disable
 * trust (a sanitized-equivalent or field-filling name must never
 * count as a known layer; an untrusted disable key never suppresses). */
static void test_privsep_policy(void)
{
    struct ac_privsep_policy_state pol;

    memset(&pol, 0, sizeof(pol));
    CHECK(ac_privsep_policy_step(&pol, 0, 1) ==
              AC_PRIVSEP_POLICY_INCONCLUSIVE &&
          pol.consecutive_failures == 1 && !pol.fallback_active,
          "auto policy: first failure inconclusive");
    CHECK(ac_privsep_policy_step(&pol, 0, 1) ==
              AC_PRIVSEP_POLICY_INCONCLUSIVE &&
          pol.consecutive_failures == 2 && !pol.fallback_active,
          "auto policy: second failure inconclusive");
    CHECK(ac_privsep_policy_step(&pol, 0, 1) ==
              AC_PRIVSEP_POLICY_FALLBACK && pol.fallback_active &&
          pol.consecutive_failures == 3,
          "auto policy: third consecutive failure falls back");
    CHECK(ac_privsep_policy_step(&pol, 0, 1) ==
              AC_PRIVSEP_POLICY_FALLBACK && pol.fallback_active,
          "auto policy: fallback persists while failures continue");
    CHECK(ac_privsep_policy_step(&pol, 0, 0) ==
              AC_PRIVSEP_POLICY_SPLIT &&
          pol.consecutive_failures == 0 && !pol.fallback_active,
          "auto policy: first success resets and restores split");

    memset(&pol, 0, sizeof(pol));
    CHECK(ac_privsep_policy_step(&pol, 1, 1) ==
              AC_PRIVSEP_POLICY_INCONCLUSIVE,
          "required policy: failure inconclusive");
    CHECK(ac_privsep_policy_step(&pol, 1, 1) ==
              AC_PRIVSEP_POLICY_INCONCLUSIVE &&
          ac_privsep_policy_step(&pol, 1, 1) ==
              AC_PRIVSEP_POLICY_INCONCLUSIVE &&
          !pol.fallback_active,
          "required policy: never falls back");

    {
        /* The publish directory must be owned by the publishing euid
         * (root-owned /run/anticheat-daemon for the daemon), so the test
         * publishes into its own freshly created directory. */
        char state_dir[] = "/tmp/ac_privsep_state_test_XXXXXX";
        char state_path[256];
        char link_path[256];
        char blocker_path[256];
        char failed_path[320];
        char mode[64];
        int consec = -1, fallback = -1;
        pid_t pid_seen = -1;
        struct stat st;

        CHECK(mkdtemp(state_dir) != NULL, "state file test temp dir");
        snprintf(state_path, sizeof(state_path), "%s/privsep.state",
                 state_dir);
        snprintf(link_path, sizeof(link_path), "%s/link.state",
                 state_dir);
        snprintf(blocker_path, sizeof(blocker_path), "%s/not-a-dir",
                 state_dir);
        snprintf(failed_path, sizeof(failed_path), "%s/privsep.state",
                 blocker_path);
        {
            int bfd = open(blocker_path,
                           O_WRONLY | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);

            CHECK(bfd >= 0, "create non-directory publish blocker");
            if (bfd >= 0)
                close(bfd);
        }
        g_privsep_state_path = state_path;
        CHECK(ac_privsep_state_publish("split", 2, 0, getpid()) == 0 &&
              stat(state_path, &st) == 0 &&
              (st.st_mode & 0777) == 0644,
              "state file publish succeeds with mode 0644");
        {
            int is_current = 0;

            CHECK(state_read_current_from_child(&is_current) == 0 &&
                  is_current,
                  "published state record is confirmed current by live lock");
            /* Simulate the state after an attempted transition whose
             * republish failed on a read-only state filesystem: the old
             * record may still be valid on disk, but its live lock was
             * released, so status must not accept it as current.  A
             * regular file where the parent directory should be forces
             * publication to fail before replacing the record while
             * still invalidating the previous lock at entry. */
            g_privsep_state_path = failed_path;
            CHECK(ac_privsep_state_publish("split", 2, 0, getpid()) < 0,
                  "publication under a non-directory parent fails");
            g_privsep_state_path = state_path;
            CHECK(state_read_current_from_child(&is_current) == 0 &&
                  !is_current,
                  "unlocked leftover state record is not confirmed current");
        }
        {
            /* A local reader's F_RDLCK is reported by F_GETLK too, but it
             * is not the daemon's write lock and must not confirm the
             * unlocked leftover as current. */
            int sfd = open(state_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
            struct flock fl;
            int is_current = 1, lr = -1;

            memset(&fl, 0, sizeof(fl));
            fl.l_type = F_RDLCK;
            fl.l_whence = SEEK_SET;
            if (sfd >= 0) {
                do {
                    lr = fcntl(sfd, F_SETLK, &fl);
                } while (lr < 0 && errno == EINTR);
            }
            CHECK(sfd >= 0 && lr == 0, "test child read-locks leftover record");
            CHECK(state_read_current_from_child(&is_current) == 0 &&
                  !is_current,
                  "reader's F_RDLCK does not confirm stale policy current");
            if (sfd >= 0)
                close(sfd);
        }
        CHECK(ac_privsep_state_read(mode, sizeof(mode), &consec,
                                    &fallback, &pid_seen) == 0 &&
              strcmp(mode, "split") == 0 && consec == 2 &&
              fallback == 0 && pid_seen == getpid(),
              "state file read back: mode, count, fallback, pid");
        {
            /* A write lock held by a different process than the pid
             * recorded in the state file must not confirm it either. */
            static const char other_pid_record[] =
                "mode=split\nconsecutive_failures=2\nfallback=0\npid=1\n";
            int sfd = open(state_path, O_RDWR | O_CLOEXEC | O_NOFOLLOW);
            struct flock fl;
            int is_current = 1;
            int wrote = 0;

            memset(&fl, 0, sizeof(fl));
            fl.l_type = F_WRLCK;
            fl.l_whence = SEEK_SET;
            if (sfd >= 0 && getpid() != 1 &&
                ftruncate(sfd, 0) == 0 &&
                lseek(sfd, 0, SEEK_SET) == 0 &&
                write(sfd, other_pid_record,
                      sizeof(other_pid_record) - 1) ==
                    (ssize_t)(sizeof(other_pid_record) - 1) &&
                fcntl(sfd, F_SETLK, &fl) == 0)
                wrote = 1;
            CHECK(wrote, "test write-locks a record naming another pid");
            CHECK(state_read_current_from_child(&is_current) == 0 &&
                  !is_current,
                  "F_WRLCK owned by a different pid does not confirm record");
            if (sfd >= 0)
                close(sfd);
        }
        CHECK(ac_privsep_state_publish("split", 3, 1, getpid()) == 0,
              "state file publish on fallback transition");
        {
            int is_current = 0;

            CHECK(state_read_current_from_child(&is_current) == 0 &&
                  is_current,
                  "republished state record confirmed current again");
        }
        CHECK(ac_privsep_state_read(mode, sizeof(mode), &consec,
                                    &fallback, &pid_seen) == 0 &&
              consec == 3 && fallback == 1,
              "fallback transition state read back");
        /* A failed startup probe is published differently for auto mode,
         * which falls back, and required mode, which doesn't (#142). */
        {
            static const struct {
                int mode;
                const char *name, *note;
            } modes[] = {
                { AC_PRIVSEP_MODE_SPLIT, "split", "" },
                { AC_PRIVSEP_MODE_MONOLITHIC, "monolithic", "off via" },
                { AC_PRIVSEP_MODE_UNAVAILABLE, "unavailable",
                  "monolithic fallback" },
                { AC_PRIVSEP_MODE_UNAVAILABLE_REQUIRED, "unavailable-required",
                  "no fallback" },
            };
            int saved_mode = g_privsep_mode;
            size_t m;

            for (m = 0; m < sizeof(modes) / sizeof(modes[0]); m++) {
                g_privsep_mode = modes[m].mode;
                ac_privsep_publish_state();
                CHECK(!g_privsep_state_pending &&
                      ac_privsep_state_read(mode, sizeof(mode), &consec,
                                            &fallback, &pid_seen) == 0 &&
                      strcmp(mode, modes[m].name) == 0 &&
                      strstr(ac_privsep_mode_note(mode), modes[m].note) &&
                      !ac_privsep_mode_note(mode)[0] == !modes[m].note[0],
                      "published mode names the policy and reads back");
            }
            g_privsep_mode = saved_mode;
        }
        /* A record another account could have written is not trusted:
         * the reader requires the file owned by this euid and not
         * group/other-writable.  The mode is changed through an fd,
         * not by path, so there is no check-then-use on the path. */
        {
            int sfd = open(state_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);

            CHECK(sfd >= 0 && fchmod(sfd, 0666) == 0,
                  "state file made group/other-writable via fd");
            if (sfd >= 0)
                close(sfd);
        }
        CHECK(ac_privsep_state_read(mode, sizeof(mode), &consec,
                                    &fallback, &pid_seen) < 0,
              "state file read refuses a group/other-writable record");
        {
            int sfd = open(state_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);

            CHECK(sfd >= 0 && fchmod(sfd, 0644) == 0,
                  "state file mode restored via fd");
            if (sfd >= 0)
                close(sfd);
        }
        /* A malformed record is rejected whole.  atoi()/atol() used to
         * turn non-numbers into 0 and accept a record with fields
         * missing, displaying defaults for corrupt state. */
        {
            static const char *const bad_records[] = {
                "mode=split\nconsecutive_failures=oops\nfallback=0\npid=1\n",
                "mode=split\nconsecutive_failures=2\nfallback=0\n",
                "mode=split\nconsecutive_failures=-1\nfallback=0\npid=1\n",
                "mode=split\nconsecutive_failures=2\nfallback=2\npid=1\n",
                "mode=split\nconsecutive_failures=2\nfallback=0\npid=0\n",
                "mode=bogus\nconsecutive_failures=2\nfallback=0\npid=1\n",
                "mode=split\nconsecutive_failures=2junk\nfallback=0\npid=1\n",
            };
            size_t b;

            for (b = 0; b < sizeof(bad_records) / sizeof(bad_records[0]); b++) {
                FILE *bf = fopen(state_path, "w");

                CHECK(bf != NULL, "malformed state fixture writable");
                if (bf) {
                    fputs(bad_records[b], bf);
                    fclose(bf);
                }
                CHECK(ac_privsep_state_read(mode, sizeof(mode), &consec,
                                            &fallback, &pid_seen) < 0,
                      "malformed state record rejected");
            }
        }
        /* Republish a valid record first: the symlink check must reject
         * the link itself, not a malformed target left by the loop
         * above, so prove the direct path reads cleanly right before. */
        CHECK(ac_privsep_state_publish("split", 1, 0, getpid()) == 0,
              "state file republished before symlink test");
        CHECK(ac_privsep_state_read(mode, sizeof(mode), &consec,
                                    &fallback, &pid_seen) == 0,
              "state file direct read succeeds before symlink test");
        /* status must not follow a symlinked state path. */
        CHECK(symlink(state_path, link_path) == 0,
              "state file symlink fixture");
        g_privsep_state_path = link_path;
        CHECK(ac_privsep_state_read(mode, sizeof(mode), &consec,
                                    &fallback, &pid_seen) < 0,
              "state file read refuses a symlink (O_NOFOLLOW)");
        unlink(link_path);
        /* A FIFO at the state path must be rejected without blocking:
         * the reader opens O_NONBLOCK, then the regular-file check
         * rejects it.  Without O_NONBLOCK this open would block until a
         * writer appeared, hanging status forever.  Run in a child so a
         * regression cannot hang the whole test. */
        {
            char fifo_path[256];
            pid_t cpid;
            int cstatus = 0;

            snprintf(fifo_path, sizeof(fifo_path), "%s/fifo.state",
                     state_dir);
            CHECK(mkfifo(fifo_path, 0600) == 0,
                  "state file FIFO fixture");
            cpid = fork();
            if (cpid == 0) {
                char cmode[64];
                int cconsec = -1, cfallback = -1;
                pid_t cpid_seen = -1;

                g_privsep_state_path = fifo_path;
                _exit(ac_privsep_state_read(cmode, sizeof(cmode), &cconsec,
                                            &cfallback, &cpid_seen) < 0 ? 0 : 1);
            }
            CHECK(cpid > 0, "fork FIFO state read test child");
            if (cpid > 0) {
                int waited = 0;
                pid_t r;

                for (;;) {
                    r = waitpid(cpid, &cstatus, WNOHANG);
                    if (r == cpid)
                        break;
                    if (r < 0 && errno == EINTR)
                        continue;
                    if (r < 0 || waited >= 200) {
                        if (r == 0) {
                            kill(cpid, SIGKILL);
                            while (waitpid(cpid, &cstatus, 0) < 0 && errno == EINTR)
                                ;
                        }
                        CHECK(0, "state file read refuses a FIFO without blocking");
                        break;
                    }
                    {
                        struct timespec ts = { 0, 50000000L };

                        nanosleep(&ts, NULL);
                    }
                    waited++;
                }
                if (r == cpid)
                    CHECK(WIFEXITED(cstatus) && WEXITSTATUS(cstatus) == 0,
                          "state file read refuses a FIFO without blocking");
            }
            unlink(fifo_path);
            g_privsep_state_path = state_path;
        }
        {
            /* A manifest-shaped symlink to the state record must not
             * release the freshness lock: POSIX record locks are
             * process-owned and any close of that inode drops them.
             * Ordinary manifest symlinks keep working. */
            char evil[340], good[340], glink[360];
            char mbuf[AC_MANIFEST_MAX_BYTES + 1];
            size_t mlen = 0;
            int mtrunc = 0, is_current = 0;

            CHECK(ac_privsep_state_publish("split", 1, 0, getpid()) == 0,
                  "state republished for freshness-lock test");
            snprintf(evil, sizeof(evil), "%s/evil.json", state_dir);
            snprintf(good, sizeof(good), "%s/good.json", state_dir);
            snprintf(glink, sizeof(glink), "%s/good-link.json", state_dir);
            CHECK(symlink(state_path, evil) == 0,
                  "state record reached through a manifest-shaped symlink");
            CHECK(ac_periodic_read_manifest(evil, mbuf, &mlen, &mtrunc,
                                            NULL, NULL, NULL) == 0,
                  "state record is not read as a manifest");
            CHECK(state_read_current_from_child(&is_current) == 0 &&
                  is_current,
                  "freshness lock survives a manifest open of the record");
            {
                FILE *fp = fopen(good, "w");

                if (fp) {
                    fputs("{\"name\":\"VK_LAYER_LINK\","
                          "\"library_path\":\"/tmp/x.so\"}", fp);
                    fclose(fp);
                }
            }
            CHECK(symlink(good, glink) == 0,
                  "ordinary manifest symlink fixture");
            CHECK(ac_periodic_read_manifest(glink, mbuf, &mlen, &mtrunc,
                                            NULL, NULL, NULL) == 1,
                  "ordinary manifest symlinks still read");
            unlink(evil);
            unlink(glink);
            unlink(good);
        }
        do {
            /* If the freshness lock cannot be re-taken because another
             * permitted reader holds a conflicting lock, the record is
             * invalidated but a retry is scheduled: status must not stay
             * on its local probe until some unrelated publication. */
            pid_t cpid;
            int pfd[2], rfd = -1, rstatus = 0;
            char ready = '0';
            ssize_t got = 0;

            CHECK(ac_privsep_state_publish("split", 1, 0, getpid()) == 0,
                  "state republished for reassert-retry test");
            ac_privsep_state_invalidate();
            if (pipe(pfd) != 0) {
                CHECK(0, "reassert-retry test pipe");
                break;
            }
            fflush(NULL);
            cpid = fork();
            if (cpid == 0) {
                struct flock fl;
                int cfd;

                close(pfd[0]);
                cfd = open(state_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
                memset(&fl, 0, sizeof(fl));
                fl.l_type = F_RDLCK;
                fl.l_whence = SEEK_SET;
                if (cfd >= 0 && fcntl(cfd, F_SETLK, &fl) == 0) {
                    ssize_t wr = write(pfd[1], "1", 1);

                    (void)wr;
                    for (;;)
                        pause();
                }
                _exit(0);
            }
            CHECK(cpid > 0, "fork reassert-retry test child");
            if (cpid > 0) {
                close(pfd[1]);
                got = read(pfd[0], &ready, 1);
                CHECK(got == 1 && ready == '1',
                      "conflicting reader holds the record lock");
                if (got == 1 && ready == '1') {
                    struct stat st;

                    rfd = open(state_path, O_RDWR | O_CLOEXEC | O_NOFOLLOW);
                    CHECK(rfd >= 0,
                          "record reopened for reassert-retry test");
                    if (rfd >= 0) {
                        g_privsep_state_cur_fd = rfd;
                        g_privsep_state_id_valid = fstat(rfd, &st) == 0;
                        if (g_privsep_state_id_valid) {
                            g_privsep_state_dev = st.st_dev;
                            g_privsep_state_ino = st.st_ino;
                        }
                        g_privsep_state_pending = 0;
                        ac_privsep_state_reassert_lock();
                        CHECK(g_privsep_state_cur_fd < 0 &&
                              g_privsep_state_pending == 1,
                              "failed lock reassert invalidates the record "
                              "and schedules a retry");
                    }
                }
                close(pfd[0]);
                kill(cpid, SIGKILL);
                while (waitpid(cpid, &rstatus, 0) < 0 && errno == EINTR)
                    ;
                ac_privsep_publish_state();
                CHECK(g_privsep_state_pending == 0 &&
                      g_privsep_state_cur_fd >= 0,
                      "scheduled retry republishes the policy record");
            }
        } while (0);
        do {
            /* Published state/lock descriptors must stay above fd 2 when
             * the daemon starts with stdio closed: a stderr warning must
             * not append to the locked record and make status fall back
             * to its local probe. */
            char cpath[320], clpath[340];
            pid_t cpid;
            int pfd[2], result = -1, status;
            ssize_t got = 0;

            snprintf(cpath, sizeof(cpath), "%s/closed_stdio.state",
                     state_dir);
            snprintf(clpath, sizeof(clpath), "%s.lock", cpath);
            if (pipe(pfd) != 0) {
                CHECK(0, "state fd-floor test pipe");
                break;
            }
            fflush(NULL);
            cpid = fork();
            if (cpid == 0) {
                int ok = 0;
                char cmode[64];
                int cconsec = -1, cfallback = -1;
                pid_t cpid_seen = -1;

                close(pfd[0]);
                g_privsep_state_path = cpath;
                g_privsep_state_lock_fd = -1;
                g_privsep_state_cur_fd = -1;
                close(STDIN_FILENO);
                close(STDOUT_FILENO);
                close(STDERR_FILENO);
                if (ac_privsep_state_publish("split", 1, 0, getpid()) == 0 &&
                    g_privsep_state_cur_fd >= 3 &&
                    g_privsep_state_lock_fd >= 3 &&
                    ac_privsep_state_read(cmode, sizeof(cmode), &cconsec,
                                          &cfallback, &cpid_seen) == 0 &&
                    strcmp(cmode, "split") == 0)
                    ok = 1;
                {
                    ssize_t wr = write(pfd[1], &ok, sizeof(ok));

                    (void)wr;
                }
                _exit(0);
            }
            if (cpid > 0) {
                close(pfd[1]);
                got = read(pfd[0], &result, sizeof(result));
                while (waitpid(cpid, &status, 0) < 0 && errno == EINTR)
                    ;
                close(pfd[0]);
            } else {
                close(pfd[0]);
                close(pfd[1]);
            }
            CHECK(cpid > 0 && got == (ssize_t)sizeof(result) &&
                  result == 1 &&
                  WIFEXITED(status) && WEXITSTATUS(status) == 0,
                  "closed-stdio publish keeps lock and record descriptors "
                  "above fd 2");
            unlink(cpath);
            unlink(clpath);
        } while (0);
        do {
            /* With fd 2 closed after the lock descriptor already exists,
             * the record temporary used to take fd 2 and a stderr warning
             * appended text to the published inode. */
            char cpath[320], clpath[340];
            pid_t cpid;
            int pfd[2], result = -1, status;
            ssize_t got = 0;

            snprintf(cpath, sizeof(cpath), "%s/stderr_closed.state",
                     state_dir);
            snprintf(clpath, sizeof(clpath), "%s.lock", cpath);
            if (pipe(pfd) != 0) {
                CHECK(0, "state stderr-closed test pipe");
                break;
            }
            fflush(NULL);
            cpid = fork();
            if (cpid == 0) {
                int ok = 0;
                char cmode[64];
                int cconsec = -1, cfallback = -1;
                pid_t cpid_seen = -1;

                close(pfd[0]);
                g_privsep_state_path = cpath;
                g_privsep_state_lock_fd = -1;
                g_privsep_state_cur_fd = -1;
                if (ac_privsep_state_lock() == 0) {
                    int pub;

                    close(STDERR_FILENO);
                    pub = ac_privsep_state_publish("split", 1, 0, getpid());
                    if (pub == 0 &&
                        g_privsep_state_cur_fd >= 3 &&
                        g_privsep_state_lock_fd >= 3) {
                        {
                            ssize_t wr = write(STDERR_FILENO,
                                               "WARNING appended\n", 17);

                            (void)wr;
                        }
                        if (ac_privsep_state_read(cmode, sizeof(cmode),
                                                  &cconsec, &cfallback,
                                                  &cpid_seen) == 0 &&
                            strcmp(cmode, "split") == 0)
                            ok = 1;
                    }
                }
                {
                    ssize_t wr = write(pfd[1], &ok, sizeof(ok));

                    (void)wr;
                }
                _exit(0);
            }
            if (cpid > 0) {
                close(pfd[1]);
                got = read(pfd[0], &result, sizeof(result));
                while (waitpid(cpid, &status, 0) < 0 && errno == EINTR)
                    ;
                close(pfd[0]);
            } else {
                close(pfd[0]);
                close(pfd[1]);
            }
            CHECK(cpid > 0 && got == (ssize_t)sizeof(result) &&
                  result == 1 &&
                  WIFEXITED(status) && WEXITSTATUS(status) == 0,
                  "record does not take stderr fd 2 and stays readable");
            unlink(cpath);
            unlink(clpath);
        } while (0);
        ac_privsep_state_invalidate();
        if (g_privsep_state_lock_fd >= 0) {
            close(g_privsep_state_lock_fd);
            g_privsep_state_lock_fd = -1;
        }
        {
            char lock_path[320];
            snprintf(lock_path, sizeof(lock_path), "%s.lock", state_path);
            unlink(lock_path);
        }
        unlink(state_path);
        unlink(blocker_path);
        rmdir(state_dir);
        g_privsep_state_path = AC_PRIVSEP_STATE_PATH;
    }

    {
        /* A Unix socket named *.json: a plain open(2) fails with ENXIO,
         * but ac_open_regular() sees its type first.  The periodic reader must
         * treat a verified non-regular entry as a skip (0), not a read
         * failure (-1) that would pin the directory's coverage as
         * incomplete; a regular manifest still reads normally. */
        char tdir[] = "/tmp/ac_sock_skip_XXXXXX";
        char sock_path[96], reg_path[96];
        char *mbuf = malloc(AC_MANIFEST_MAX_BYTES + 1);
        size_t mlen = 0;
        int mtrunc = 0;
        struct sockaddr_un sa;
        int sfd;

        CHECK(mbuf != NULL, "manifest buffer allocated");
        if (mbuf) {
            CHECK(mkdtemp(tdir) != NULL, "socket fixture dir created");
            snprintf(sock_path, sizeof(sock_path), "%s/s.json", tdir);
            snprintf(reg_path, sizeof(reg_path), "%s/r.json", tdir);
            memset(&sa, 0, sizeof(sa));
            sa.sun_family = AF_UNIX;
            snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", sock_path);
            sfd = socket(AF_UNIX, SOCK_STREAM, 0);
            CHECK(sfd >= 0 && bind(sfd, (struct sockaddr *)&sa, sizeof(sa)) == 0,
                  "unix socket fixture bound");
            if (sfd >= 0) {
                CHECK(ac_periodic_read_manifest(sock_path, mbuf, &mlen,
                                                &mtrunc, NULL, NULL,
                                                NULL) == 0,
                      "unix socket manifest is a skip, not a read failure");
                /* The loader may still read a manifest in procfs, so not
                 * reading it leaves the scan incomplete. */
                CHECK(ac_periodic_read_manifest("/proc/version", mbuf, &mlen,
                                                &mtrunc, NULL, NULL,
                                                NULL) == -1,
                      "manifest in procfs is a read failure, not a skip");
                {
                    FILE *fp = fopen(reg_path, "w");

                    CHECK(fp != NULL, "regular manifest fixture created");
                    if (fp) {
                        fputs("{}", fp);
                        fclose(fp);
                    }
                }
                CHECK(ac_periodic_read_manifest(reg_path, mbuf, &mlen,
                                                &mtrunc, NULL, NULL,
                                                NULL) == 1,
                      "regular manifest still reads");
                close(sfd);
            }
            unlink(sock_path);
            unlink(reg_path);
            rmdir(tdir);
            free(mbuf);
        }
    }

    {
        /* Reader trust is by ownership: a root-owned record is trusted
         * by a non-root reader (only root can create it in the daemon's
         * state directory), a record owned by any other account is
         * not, and group/other-writable or non-regular files are never
         * trusted.  Synthetic stat values keep this independent of the
         * test runner's uid. */
        struct stat ts;

        memset(&ts, 0, sizeof(ts));
        ts.st_mode = S_IFREG | 0644;
        ts.st_uid = 0;
        CHECK(ac_privsep_state_trusted(&ts, 1000),
              "root-owned 0644 record trusted by non-root reader");
        CHECK(ac_privsep_state_trusted(&ts, 0),
              "root-owned 0644 record trusted by root reader");
        ts.st_uid = 1000;
        CHECK(ac_privsep_state_trusted(&ts, 1000),
              "own 0644 record trusted");
        CHECK(!ac_privsep_state_trusted(&ts, 0),
              "non-root-owned record refused by root reader");
        ts.st_uid = 0;
        ts.st_mode = S_IFREG | 0666;
        CHECK(!ac_privsep_state_trusted(&ts, 1000),
              "group/other-writable record refused");
        ts.st_mode = S_IFIFO | 0644;
        CHECK(!ac_privsep_state_trusted(&ts, 1000),
              "non-regular record refused");
    }

    {
        /* The record lives in a dedicated daemon-owned directory, not
         * the report service's socket directory: publish creates that
         * directory when absent and installs the record 0644 there. */
        char root[] = "/tmp/ac_privsep_dir_test_XXXXXX";
        char nested[256];
        char path[320];
        char mode[64];
        int consec = -1, fallback = -1;
        pid_t pid_seen = -1;
        struct stat st;

        CHECK(mkdtemp(root) != NULL, "state dir test temp root");
        snprintf(nested, sizeof(nested), "%s/state", root);
        snprintf(path, sizeof(path), "%s/privsep.state", nested);
        g_privsep_state_path = path;
        CHECK(ac_privsep_state_publish("split", 1, 0, getpid()) == 0 &&
              stat(nested, &st) == 0 && S_ISDIR(st.st_mode),
              "state publish creates the dedicated directory");
        CHECK(stat(path, &st) == 0 && (st.st_mode & 0777) == 0644,
              "state record installed 0644 in the dedicated directory");
        CHECK(ac_privsep_state_read(mode, sizeof(mode), &consec,
                                    &fallback, &pid_seen) == 0 &&
              strcmp(mode, "split") == 0 && consec == 1,
              "state record read back from the dedicated directory");
        ac_privsep_state_invalidate();
        if (g_privsep_state_lock_fd >= 0) {
            close(g_privsep_state_lock_fd);
            g_privsep_state_lock_fd = -1;
        }
        {
            char lock_path[384];
            snprintf(lock_path, sizeof(lock_path), "%s.lock", path);
            unlink(lock_path);
        }
        unlink(path);
        rmdir(nested);
        rmdir(root);
        g_privsep_state_path = AC_PRIVSEP_STATE_PATH;
    }

    {
        /* Listing-cap accounting: unknown layers are classified by
         * name before the storage cap, and omitted-but-active layers
         * are an excess report, never an inflated unknown count. */
        struct ac_implicit_layer found[2], out[2];
        unsigned int total = 0, unknown = 0;
        int n;

        memset(found, 0, sizeof(found));
        snprintf(found[0].name, sizeof(found[0].name),
                 "VK_LAYER_MANGOHUD_one");
        snprintf(found[1].name, sizeof(found[1].name),
                 "VK_LAYER_MANGOHUD_two");
        n = ac_filter_active_layers_counted(getpid(), found, 2, out, 1,
                                            &total, &unknown, NULL, NULL);
        CHECK(n == 1 && total == 2 && unknown == 0,
              "allowlisted layers beyond the cap are excess, not unknown");

        memset(found, 0, sizeof(found));
        snprintf(found[0].name, sizeof(found[0].name), "VK_LAYER_TEST_UNKNOWN_A");
        snprintf(found[1].name, sizeof(found[1].name), "VK_LAYER_TEST_UNKNOWN_B");
        n = ac_filter_active_layers_counted(getpid(), found, 2, out, 1,
                                            &total, &unknown, NULL, NULL);
        CHECK(n == 1 && total == 2 && unknown == 2,
              "unknown layers are counted before the listing cap");
    }

    {
        /* Capped round-robin selection rotates between passes: 257
         * stored manifests in each of two directories exceed the
         * 512-pass cap, so without rotation the same entries would be
         * omitted on every pass. */
        char root[] = "/tmp/ac_periodic_rotate_XXXXXX";
        char dirs[2][300];
        struct ac_periodic_dir_spec specs[2];
        struct ac_periodic_manifest *m[2] = { NULL, NULL };
        struct ac_periodic_dir_info *inf[2] = { NULL, NULL };
        unsigned int counts[2] = { 0, 0 };
        unsigned int pass, k, j, differs = 0;

        CHECK(mkdtemp(root) != NULL, "rotation test temp dir");
        for (k = 0; k < 2; k++) {
            char p[700];
            unsigned int f;

            snprintf(dirs[k], sizeof(dirs[k]), "%s/d%u", root, k);
            CHECK(mkdir(dirs[k], 0755) == 0, "rotation test subdir");
            for (f = 0; f < 257; f++) {
                FILE *fp;

                snprintf(p, sizeof(p), "%s/m%03u.json", dirs[k], f);
                fp = fopen(p, "w");
                if (fp) {
                    fputs("{}", fp);
                    fclose(fp);
                }
            }
            specs[k].dir = dirs[k];
            specs[k].owner_home = (int)k;
            specs[k].owned = 0;
        }
        for (pass = 0; pass < 2; pass++) {
            CHECK(ac_periodic_enumerate_manifests(specs, 2, &m[pass],
                                                  &counts[pass],
                                                  &inf[pass]) == 0 &&
                  counts[pass] == 512,
                  pass == 0 ? "rotation pass 1 fills the cap"
                            : "rotation pass 2 fills the cap");
            /* Simulate a parsed pass: windows advance only on commit. */
            ac_periodic_commit_dir_cursors(m[pass], counts[pass]);
        }
        for (k = 0; k < counts[0] && !differs; k++) {
            int hit = 0;

            for (j = 0; j < counts[1]; j++)
                if (strcmp(m[0][k].path, m[1][j].path) == 0) {
                    hit = 1;
                    break;
                }
            if (!hit)
                differs = 1;
        }
        CHECK(differs, "capped selection rotates between passes");
        for (pass = 0; pass < 2; pass++) {
            for (k = 0; k < counts[pass]; k++)
                free(m[pass][k].path);
            free(m[pass]);
            free(inf[pass]);
        }
        for (k = 0; k < 2; k++) {
            char p[700];
            unsigned int f;

            for (f = 0; f < 257; f++) {
                snprintf(p, sizeof(p), "%s/m%03u.json", dirs[k], f);
                unlink(p);
            }
            rmdir(dirs[k]);
        }
        rmdir(root);
    }

    {
        /* Each directory resumes after the last manifest it actually
         * supplied, and only once the selected slice was committed.
         * With 520 manifests and a 512-entry store window, a pass that
         * fails before parsing (no commit) must retry the same window;
         * after commit the next pass supplies the eight left out at the
         * end, so every manifest is reached instead of the same window
         * repeating. */
        char root[] = "/tmp/ac_periodic_cursor_XXXXXX";
        char many[300];
        struct ac_periodic_dir_spec one[1];
        struct ac_periodic_manifest *a = NULL, *b = NULL, *c = NULL;
        struct ac_periodic_dir_info *ia = NULL, *ib = NULL, *ic = NULL;
        unsigned int na = 0, nb = 0, nc = 0, f, i, j;
        unsigned int new_c = 0, missing_c = 0, retry_same = 1;
        char p[700];

        CHECK(mkdtemp(root) != NULL, "cursor test temp dir");
        snprintf(many, sizeof(many), "%s/many", root);
        CHECK(mkdir(many, 0755) == 0, "cursor test subdir");
        for (f = 0; f < 520; f++) {
            FILE *fp;

            snprintf(p, sizeof(p), "%s/m%04u.json", many, f);
            fp = fopen(p, "w");
            if (fp) {
                fputs("{}", fp);
                fclose(fp);
            }
        }
        one[0].dir = many;
        one[0].owner_home = -1;
        one[0].owned = 0;
        CHECK(ac_periodic_enumerate_manifests(one, 1, &a, &na, &ia) == 0 &&
              na == AC_PERIODIC_MAX_MANIFESTS,
              "cursor pass 1 fills the cap");
        /* No commit: this pass was not parsed, so it must retry. */
        CHECK(ac_periodic_enumerate_manifests(one, 1, &b, &nb, &ib) == 0 &&
              nb == AC_PERIODIC_MAX_MANIFESTS,
              "uncommitted pass retries the same cap-sized window");
        for (i = 0; i < na; i++) {
            int same = 0;

            for (j = 0; j < nb; j++)
                if (strcmp(a[i].path, b[j].path) == 0) {
                    same = 1;
                    break;
                }
            if (!same)
                retry_same = 0;
        }
        CHECK(retry_same && na == nb,
              "failed pass re-enumerates the identical slice");
        ac_periodic_commit_dir_cursors(b, nb);
        CHECK(ac_periodic_enumerate_manifests(one, 1, &c, &nc, &ic) == 0 &&
              nc == AC_PERIODIC_MAX_MANIFESTS,
              "cursor pass after commit fills the cap");
        for (i = 0; i < na; i++) {
            int same = 0;

            for (j = 0; j < nc; j++)
                if (strcmp(a[i].path, c[j].path) == 0) {
                    same = 1;
                    break;
                }
            if (!same)
                missing_c++;
        }
        for (j = 0; j < nc; j++) {
            int same = 0;

            for (i = 0; i < na; i++)
                if (strcmp(c[j].path, a[i].path) == 0) {
                    same = 1;
                    break;
                }
            if (!same)
                new_c++;
        }
        CHECK(new_c == 8 && missing_c == 8,
              "committed pass resumes after the entries actually supplied");
        for (i = 0; i < na; i++)
            free(a[i].path);
        free(a);
        free(ia);
        for (j = 0; j < nb; j++)
            free(b[j].path);
        free(b);
        free(ib);
        for (j = 0; j < nc; j++)
            free(c[j].path);
        free(c);
        free(ic);
        for (f = 0; f < 520; f++) {
            snprintf(p, sizeof(p), "%s/m%04u.json", many, f);
            unlink(p);
        }
        rmdir(many);
        rmdir(root);
    }

    {
        /* A manifest whose read failed is retried from its own entry on
         * the next pass (bounded), while an unaffected directory keeps
         * advancing; a byte-capped manifest (io_failed without
         * read_failed) was observed as a prefix and does not pin. */
        char root[] = "/tmp/ac_periodic_retry_XXXXXX";
        char da[300], db[300], p[700];
        struct ac_periodic_dir_spec specs[2];
        struct ac_periodic_manifest *m = NULL;
        struct ac_periodic_dir_info *inf = NULL;
        struct ac_periodic_dir_cursor *ca, *cb;
        unsigned int n = 0, f, pass;
        int saw_failed;
        long a1_next = 0;

        CHECK(mkdtemp(root) != NULL, "retry test temp dir");
        snprintf(da, sizeof(da), "%s/da", root);
        snprintf(db, sizeof(db), "%s/db", root);
        CHECK(mkdir(da, 0755) == 0 && mkdir(db, 0755) == 0,
              "retry test subdirs");
        for (f = 0; f < 3; f++) {
            FILE *fp;

            snprintf(p, sizeof(p), "%s/a%u.json", da, f);
            fp = fopen(p, "w");
            if (fp) {
                fputs("{}", fp);
                fclose(fp);
            }
        }
        for (f = 0; f < 520; f++) {
            FILE *fp;

            snprintf(p, sizeof(p), "%s/b%03u.json", db, f);
            fp = fopen(p, "w");
            if (fp) {
                fputs("{}", fp);
                fclose(fp);
            }
        }
        specs[0].dir = da; specs[0].owner_home = 0; specs[0].owned = 0;
        specs[1].dir = db; specs[1].owner_home = 1; specs[1].owned = 0;
        ca = ac_periodic_dir_cursor_get(da);
        cb = ac_periodic_dir_cursor_get(db);
        CHECK(ca && cb, "retry test cursors obtainable");

        {
            char seen_db_pass1[520];
            memset(seen_db_pass1, 0, sizeof(seen_db_pass1));
            for (pass = 1; pass <= AC_PERIODIC_READ_RETRY_LIMIT + 1; pass++) {
                unsigned int k;
                int saw_db_new = 0;
                unsigned int db_seen = 0;

                CHECK(ac_periodic_enumerate_manifests(specs, 2, &m, &n,
                                                      &inf) == 0,
                      "retry enumeration succeeds");
                saw_failed = 0;
                for (k = 0; k < n; k++) {
                    const char *base;

                    if (strstr(m[k].path, "/da/a1.json") != NULL) {
                        m[k].read_failed = 1;
                        saw_failed = 1;
                        if (pass == AC_PERIODIC_READ_RETRY_LIMIT + 1)
                            a1_next = m[k].next_cookie;
                    }
                    base = strrchr(m[k].path, '/');
                    base = base ? base + 1 : m[k].path;
                    if (strncmp(base, "b", 1) == 0 && strlen(base) == 9) {
                        int idx = atoi(base + 1);
                        if (idx >= 0 && idx < 520) {
                            db_seen++;
                            if (pass == 1)
                                seen_db_pass1[idx] = 1;
                            else if (!seen_db_pass1[idx])
                                saw_db_new = 1;
                        }
                    }
                }
                CHECK(saw_failed, "failed manifest selected for retry attempt");
                ac_periodic_commit_dir_cursors(m, n);
                if (pass <= AC_PERIODIC_READ_RETRY_LIMIT) {
                    CHECK(ca && ca->has_cookie && ca->retry_count == pass &&
                          cb && cb->has_cookie,
                          "failed-read dir retries its entry while sibling "
                          "directory advances");
                    if (pass == 1)
                        CHECK(db_seen > 0 && db_seen < 520,
                              "sibling directory is capped on first pass");
                    if (pass == 2)
                        CHECK(saw_db_new,
                              "sibling cursor progresses past earlier entries");
                } else {
                    CHECK(ca && ca->has_cookie && ca->cookie == a1_next &&
                          ca->retry_count == 0,
                          "retry budget exhausted resumes just past the bad entry");
                }
                for (k = 0; k < n; k++)
                    free(m[k].path);
                free(m);
                free(inf);
                m = NULL;
                inf = NULL;
            }
        }
        CHECK(ac_periodic_enumerate_manifests(specs, 2, &m, &n,
                                              &inf) == 0,
              "byte-cap enumeration succeeds");
        for (f = 0; f < n; f++)
            if (strstr(m[f].path, "/da/") != NULL)
                m[f].io_failed = 1;
        ac_periodic_commit_dir_cursors(m, n);
        CHECK(ca && !ca->has_cookie,
              "byte-capped manifest does not pin the directory cursor");
        if (m) {
            for (f = 0; f < n; f++)
                free(m[f].path);
            free(m);
        }
        free(inf);
        for (f = 0; f < 3; f++) {
            snprintf(p, sizeof(p), "%s/a%u.json", da, f);
            unlink(p);
        }
        for (f = 0; f < 520; f++) {
            snprintf(p, sizeof(p), "%s/b%03u.json", db, f);
            unlink(p);
        }
        rmdir(da);
        rmdir(db);
        rmdir(root);
    }

    {
        /* Two failed reads in one directory larger than the pass
         * limit: when the earliest failure exhausts its budget the
         * cursor resumes just past that entry (not past the staged
         * slice), so the later failure is still retried instead of
         * waiting for the directory cursor to wrap. */
        char root[] = "/tmp/ac_periodic_multi_XXXXXX";
        char d[300], p[700];
        struct ac_periodic_dir_spec one[1];
        struct ac_periodic_manifest *m = NULL;
        struct ac_periodic_dir_info *inf = NULL;
        struct ac_periodic_dir_cursor *c;
        unsigned int n = 0, f, pass;
        char *f1 = NULL, *f2 = NULL;
        long f1_next = 0, f2_self = 0;

        CHECK(mkdtemp(root) != NULL, "multi-failure test temp dir");
        snprintf(d, sizeof(d), "%s/d", root);
        CHECK(mkdir(d, 0755) == 0, "multi-failure test subdir");
        for (f = 0; f < AC_PERIODIC_MAX_MANIFESTS + 8; f++) {
            FILE *fp;

            snprintf(p, sizeof(p), "%s/m%04u.json", d, f);
            fp = fopen(p, "w");
            if (fp) {
                fputs("{}", fp);
                fclose(fp);
            }
        }
        one[0].dir = d;
        one[0].owner_home = -1;
        one[0].owned = 0;
        c = ac_periodic_dir_cursor_get(d);
        CHECK(c != NULL, "multi-failure test cursor obtainable");

        for (pass = 1; pass <= AC_PERIODIC_READ_RETRY_LIMIT + 1; pass++) {
            CHECK(ac_periodic_enumerate_manifests(one, 1, &m, &n, &inf) == 0 &&
                  n == AC_PERIODIC_MAX_MANIFESTS,
                  "multi-failure pass selects the full slice");
            if (!m || n != AC_PERIODIC_MAX_MANIFESTS) {
                free(m);
                free(inf);
                m = NULL;
                inf = NULL;
                break;
            }
            if (pass == 1) {
                f1 = strdup(m[0].path);
                f2 = strdup(m[n - 1].path);
                f1_next = m[0].next_cookie;
                f2_self = m[n - 1].self_cookie;
                CHECK(f1 && f2, "multi-failure paths recorded");
                if (!f1 || !f2)
                    goto multi_fail_cleanup;
            }
            CHECK(f1 && f2 && strcmp(m[0].path, f1) == 0 &&
                  strcmp(m[n - 1].path, f2) == 0,
                  "retry window keeps both failed entries");
            m[0].read_failed = 1;
            m[n - 1].read_failed = 1;
            ac_periodic_commit_dir_cursors(m, n);
            if (pass <= AC_PERIODIC_READ_RETRY_LIMIT)
                CHECK(c && c->has_cookie && c->retry_count == pass,
                      "multi-failure earliest entry still retrying");
            else
                CHECK(c && c->has_cookie && c->cookie == f1_next &&
                      c->retry_count == 0,
                      "exhausted entry resumes just past itself, not past "
                      "the whole slice");
multi_fail_cleanup:
            for (f = 0; f < n; f++)
                free(m[f].path);
            free(m);
            free(inf);
            m = NULL;
            inf = NULL;
            if (!f1 || !f2)
                break;
        }

        CHECK(ac_periodic_enumerate_manifests(one, 1, &m, &n, &inf) == 0,
              "pass after exhaustion enumerates");
        if (m && f1 && f2) {
            int saw_f1 = 0, saw_f2 = 0;

            for (f = 0; f < n; f++) {
                if (strcmp(m[f].path, f1) == 0)
                    saw_f1 = 1;
                if (strcmp(m[f].path, f2) == 0) {
                    saw_f2 = 1;
                    m[f].read_failed = 1;
                }
            }
            CHECK(!saw_f1 && saw_f2,
                  "pass after exhaustion skips the dead entry and includes "
                  "the later failed one");
            ac_periodic_commit_dir_cursors(m, n);
            CHECK(c && c->has_cookie && c->cookie == f2_self && c->retry_count == 1,
                  "later failed manifest retried from its own entry");
        }
        for (f = 0; f < n; f++)
            free(m[f].path);
        free(m);
        free(inf);
        for (f = 0; f < AC_PERIODIC_MAX_MANIFESTS + 8; f++) {
            snprintf(p, sizeof(p), "%s/m%04u.json", d, f);
            unlink(p);
        }
        rmdir(d);
        rmdir(root);
        free(f1);
        free(f2);
    }

    {
        /* A huge directory is visited only up to the per-pass
         * enumeration budget: the count becomes a lower bound and the
         * directory is incomplete rather than blocking the monitor. */
        char root[] = "/tmp/ac_periodic_budget_XXXXXX";
        char many[300];
        struct ac_periodic_dir_spec one[1];
        struct ac_periodic_manifest *m = NULL;
        struct ac_periodic_dir_info *inf = NULL;
        unsigned int n = 0, f, created = 0;
        char p[700];

        CHECK(mkdtemp(root) != NULL, "budget test temp dir");
        snprintf(many, sizeof(many), "%s/many", root);
        CHECK(mkdir(many, 0755) == 0, "budget test subdir");
        for (f = 0; f < AC_PERIODIC_ENUM_BUDGET; f++) {
            FILE *fp;

            snprintf(p, sizeof(p), "%s/m%04u.json", many, f);
            fp = fopen(p, "w");
            if (fp) {
                fputs("{}", fp);
                fclose(fp);
                created++;
            }
        }
        CHECK(created == AC_PERIODIC_ENUM_BUDGET,
              "budget fixture created in full");
        one[0].dir = many;
        one[0].owner_home = -1;
        one[0].owned = 0;
        CHECK(ac_periodic_enumerate_manifests(one, 1, &m, &n, &inf) == 0 &&
              inf && inf->partial_scan && !ac_periodic_dir_complete(&inf[0]) &&
              inf->total_json == AC_PERIODIC_ENUM_BUDGET - 2,
              "bounded enumeration reports a lower bound and incomplete coverage");
        for (f = 0; f < n; f++)
            free(m[f].path);
        free(m);
        free(inf);
        for (f = 0; f < AC_PERIODIC_ENUM_BUDGET; f++) {
            snprintf(p, sizeof(p), "%s/m%04u.json", many, f);
            unlink(p);
        }
        rmdir(many);
        rmdir(root);
    }

    {
        /* Coverage is judged per directory: a flooded directory (more
         * entries than the per-directory store) is incomplete, while a
         * small sibling and a missing directory stay complete, so one
         * flooded home cannot stop baselines for another home's
         * processes.  Manifests that are gone or not regular files are
         * intentional skips; only a real read failure marks io_failed
         * (checked only when unprivileged: root ignores mode 000). */
        char root[] = "/tmp/ac_periodic_cov_XXXXXX";
        char flood[300], small[300], gone[300];
        struct ac_periodic_dir_spec specs[3];
        struct ac_periodic_manifest *m = NULL;
        struct ac_periodic_dir_info *inf = NULL;
        unsigned int n = 0, f, k;
        char p[700];

        CHECK(mkdtemp(root) != NULL, "coverage test temp dir");
        snprintf(flood, sizeof(flood), "%s/flood", root);
        snprintf(small, sizeof(small), "%s/small", root);
        snprintf(gone, sizeof(gone), "%s/absent", root);
        CHECK(mkdir(flood, 0755) == 0 && mkdir(small, 0755) == 0,
              "coverage test subdirs");
        for (f = 0; f < AC_PERIODIC_PER_DIR_STORE + 1; f++) {
            FILE *fp;

            snprintf(p, sizeof(p), "%s/m%04u.json", flood, f);
            fp = fopen(p, "w");
            if (fp) {
                fputs("{}", fp);
                fclose(fp);
            }
        }
        for (f = 0; f < 3; f++) {
            FILE *fp;

            snprintf(p, sizeof(p), "%s/s%u.json", small, f);
            fp = fopen(p, "w");
            if (fp) {
                fputs("{}", fp);
                fclose(fp);
            }
        }
        specs[0].dir = flood; specs[0].owner_home = 0; specs[0].owned = 0;
        specs[1].dir = small; specs[1].owner_home = 1; specs[1].owned = 0;
        specs[2].dir = gone;  specs[2].owner_home = 2; specs[2].owned = 0;
        CHECK(ac_periodic_enumerate_manifests(specs, 3, &m, &n, &inf) == 0,
              "coverage enumeration succeeds");
        CHECK(inf && !ac_periodic_dir_complete(&inf[0]) &&
              inf[0].taken < inf[0].total_json,
              "directory over the store cap is incomplete");
        CHECK(inf && ac_periodic_dir_complete(&inf[1]) &&
              inf[1].taken == 3,
              "small sibling directory stays complete");
        CHECK(inf && ac_periodic_dir_complete(&inf[2]) &&
              !inf[2].io_failed,
              "absent directory is complete, not an I/O failure");
        for (k = 0; k < n; k++)
            free(m[k].path);
        free(m);
        free(inf);

        {
            /* The stored window rotates between passes: two more passes
             * over the flooded directory must not select the identical
             * set, so entries beyond the first window are reached
             * eventually instead of never being examined. */
            struct ac_periodic_manifest *m2 = NULL, *m3 = NULL;
            struct ac_periodic_dir_info *inf2 = NULL, *inf3 = NULL;
            struct ac_periodic_dir_spec one[1];
            unsigned int n2 = 0, n3 = 0, a, b;
            int differ = 0;

            one[0] = specs[0];   /* the flooded directory */
            CHECK(ac_periodic_enumerate_manifests(one, 1, &m2, &n2,
                                                  &inf2) == 0,
                  "rotated-window enumeration 1 succeeds");
            ac_periodic_commit_dir_cursors(m2, n2);
            CHECK(ac_periodic_enumerate_manifests(one, 1, &m3, &n3,
                                                  &inf3) == 0,
                  "rotated-window enumeration 2 succeeds");
            for (a = 0; a < n2; a++) {
                int same = 0;

                for (b = 0; b < n3; b++)
                    if (strcmp(m2[a].path, m3[b].path) == 0) {
                        same = 1;
                        break;
                    }
                if (!same)
                    differ = 1;
            }
            CHECK(differ, "flooded directory window rotates between passes");
            for (a = 0; a < n2; a++)
                free(m2[a].path);
            free(m2);
            free(inf2);
            for (a = 0; a < n3; a++)
                free(m3[a].path);
            free(m3);
            free(inf3);
        }

        {
            struct ac_periodic_manifest cm[2];

            memset(cm, 0, sizeof(cm));
            cm[0].io_failed = 1;
            ac_periodic_clear_read_marks(cm, 2);
            CHECK(!cm[0].io_failed && !cm[1].io_failed,
                  "read marks cleared before the next parse attempt");
        }

        {
            /* A manifest cut at the byte cap was not fully observed:
             * its directory must not count as complete even though the
             * prefix produced no parse error. */
            struct ac_periodic_manifest tm[1];
            struct ac_periodic_parsed parsed;
            static char padbuf[4096];
            char big[400];
            FILE *fp;
            size_t left = AC_MANIFEST_MAX_BYTES + 16;
            static const char prefix[] =
                "{\"name\":\"VK_LAYER_TEST_PARTIAL\","
                "\"library_path\":\"/tmp/x.so\",\"padding\":\"";
            static const char suffix[] =
                "\",\"disable_environment\":{\"HIDE_PAST_CAP\":\"1\"}}";

            snprintf(big, sizeof(big), "%s/big.json", small);
            fp = fopen(big, "w");
            CHECK(fp != NULL, "byte-cap fixture writable");
            if (fp) {
                if (fwrite(prefix, 1, sizeof(prefix) - 1, fp) !=
                    sizeof(prefix) - 1)
                    left = 0;
                else
                    left -= sizeof(prefix) - 1;
            }
            memset(padbuf, ' ', sizeof(padbuf));
            while (fp && left > 0) {
                size_t want = left < sizeof(padbuf) ? left : sizeof(padbuf);

                if (fwrite(padbuf, 1, want, fp) != want)
                    break;
                left -= want;
            }
            if (fp)
                (void)fwrite(suffix, 1, sizeof(suffix) - 1, fp);
            if (fp)
                fclose(fp);
            memset(tm, 0, sizeof(tm));
            memset(&parsed, 0, sizeof(parsed));
            tm[0].path = big;
            tm[0].owner_home = -1;
            CHECK(ac_periodic_parse_manifests(tm, 1, 0, &parsed, NULL) == 0 &&
                  tm[0].io_failed && parsed.count == 1 &&
                  (parsed.layers[0].flags & AC_LAYER_OBSERVATION_PARTIAL),
                  "byte-capped manifest marks its directory incomplete and "
                  "keeps its prefix observation partial");
            ac_periodic_parsed_free(&parsed);
            unlink(big);
        }

        {
            /* A byte-capped manifest whose readable prefix is a complete
             * allowlisted layer still produces a partial classification
             * (not only a no-observation case), so the bounded per-pass
             * diagnostic must count it and the layer stays flagged
             * partial. */
            struct ac_periodic_manifest km[1];
            struct ac_periodic_parsed kparsed;
            static char padbuf[4096];
            char kbig[400], logpath[400], logbuf[1024];
            FILE *fp;
            size_t left = AC_MANIFEST_MAX_BYTES + 16;
            int oldfd = -1, logfd = -1, captured = 0, rc = -1;
            ssize_t got = 0;
            static const char kprefix[] =
                "{\"name\":\"VK_LAYER_MANGOHUD_one\","
                "\"library_path\":\"/tmp/x.so\",\"padding\":\"";
            static const char ksuffix[] =
                "\",\"disable_environment\":{\"HIDE_PAST_CAP\":\"1\"}}";

            snprintf(kbig, sizeof(kbig), "%s/known_big.json", small);
            snprintf(logpath, sizeof(logpath), "%s/parse.log", small);
            fp = fopen(kbig, "w");
            CHECK(fp != NULL, "known byte-cap fixture writable");
            if (fp) {
                if (fwrite(kprefix, 1, sizeof(kprefix) - 1, fp) !=
                    sizeof(kprefix) - 1)
                    left = 0;
                else
                    left -= sizeof(kprefix) - 1;
                memset(padbuf, ' ', sizeof(padbuf));
                while (left > 0) {
                    size_t want = left < sizeof(padbuf) ? left : sizeof(padbuf);

                    if (fwrite(padbuf, 1, want, fp) != want)
                        break;
                    left -= want;
                }
                (void)fwrite(ksuffix, 1, sizeof(ksuffix) - 1, fp);
                fclose(fp);
            }
            memset(km, 0, sizeof(km));
            memset(&kparsed, 0, sizeof(kparsed));
            km[0].path = kbig;
            km[0].owner_home = -1;
            fflush(stderr);
            oldfd = dup(STDERR_FILENO);
            logfd = open(logpath, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC,
                         0600);
            if (oldfd >= 0 && logfd >= 0 &&
                dup2(logfd, STDERR_FILENO) >= 0)
                captured = 1;
            rc = ac_periodic_parse_manifests(km, 1, 0, &kparsed, NULL);
            if (captured) {
                fflush(stderr);
                (void)dup2(oldfd, STDERR_FILENO);
            }
            if (oldfd >= 0)
                close(oldfd);
            if (logfd >= 0)
                close(logfd);
            if (captured) {
                int rfd = open(logpath, O_RDONLY | O_CLOEXEC);

                if (rfd >= 0) {
                    got = read(rfd, logbuf, sizeof(logbuf) - 1);
                    close(rfd);
                }
                if (got < 0)
                    got = 0;
                logbuf[got] = '\0';
            } else {
                logbuf[0] = '\0';
            }
            CHECK(rc == 0 && km[0].io_failed && kparsed.count == 1 &&
                  ac_layer_counts_known(&kparsed.layers[0]) &&
                  (kparsed.layers[0].flags & AC_LAYER_OBSERVATION_PARTIAL),
                  "known byte-capped match is kept partial and marks dir incomplete");
            CHECK(captured &&
                  strstr(logbuf, "1 byte-capped manifest(s) for this pass "
                         "(1 kept a partial classification, 0 produced no "
                         "observation)") != NULL,
                  "per-pass diagnostic counts a byte-capped known match");
            ac_periodic_parsed_free(&kparsed);
            unlink(kbig);
            unlink(logpath);
        }

        {
            /* parse: vanished and non-regular manifests are skips. */
            struct ac_periodic_manifest pm[2];
            struct ac_periodic_parsed parsed;
            char missing[400], asdir[400];

            snprintf(missing, sizeof(missing), "%s/nope.json", small);
            snprintf(asdir, sizeof(asdir), "%s", small);
            memset(pm, 0, sizeof(pm));
            memset(&parsed, 0, sizeof(parsed));
            pm[0].path = missing; pm[0].owner_home = -1;
            pm[1].path = asdir;   pm[1].owner_home = -1;
            CHECK(ac_periodic_parse_manifests(pm, 2, 0, &parsed, NULL) == 0 &&
                  !pm[0].io_failed && !pm[1].io_failed,
                  "vanished / non-regular manifest is a skip, not io_failed");
            ac_periodic_parsed_free(&parsed);
        }
        {
            /* Shutdown requested before a batch starts is a distinct
             * cancellation result, not a worker failure or parse error. */
            struct ac_periodic_manifest cm[1];
            struct ac_periodic_parsed parsed;

            snprintf(p, sizeof(p), "%s/s0.json", small);
            memset(cm, 0, sizeof(cm));
            memset(&parsed, 0, sizeof(parsed));
            cm[0].path = p;
            cm[0].owner_home = -1;
            g_stop = 1;
            CHECK(ac_periodic_parse_manifests(cm, 1, 1, &parsed, NULL) == -3,
                  "shutdown before a batch returns cancelled");
            g_stop = 0;
            ac_periodic_parsed_free(&parsed);
        }
        if (geteuid() != 0) {
            struct ac_periodic_manifest pm[1];
            struct ac_periodic_parsed parsed;
            int ufd;

            snprintf(p, sizeof(p), "%s/s0.json", small);
            memset(pm, 0, sizeof(pm));
            memset(&parsed, 0, sizeof(parsed));
            pm[0].path = p;
            pm[0].owner_home = -1;
            /* Change the mode through an fd, not by path, so CodeQL's
             * cpp/toctou-race-condition check stays clean. */
            ufd = open(p, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
            CHECK(ufd >= 0 && fchmod(ufd, 0) == 0,
                  "coverage test made unreadable via fd");
            if (ufd >= 0)
                close(ufd);
            CHECK(ac_periodic_parse_manifests(pm, 1, 0, &parsed, NULL) == 0 &&
                  pm[0].io_failed,
                  "unreadable manifest marks io_failed");
            ac_periodic_parsed_free(&parsed);
        }
        for (f = 0; f < AC_PERIODIC_PER_DIR_STORE + 1; f++) {
            snprintf(p, sizeof(p), "%s/m%04u.json", flood, f);
            unlink(p);
        }
        for (f = 0; f < 3; f++) {
            snprintf(p, sizeof(p), "%s/s%u.json", small, f);
            unlink(p);
        }
        rmdir(flood);
        rmdir(small);
        rmdir(root);
    }

    {
        /* A directory symlink exposes the same physical manifests through
         * multiple directory specs.  Selection must count distinct
         * manifests (not duplicate path spellings), parse each once, and
         * keep every directory association: the system copy still applies
         * to all targets and each directory's cursor accounting stays
         * complete. */
        char root[] = "/tmp/ac_periodic_dup_XXXXXX";
        char real[300], l0[300], l1[300], p[700];
        struct ac_periodic_dir_spec specs[3];
        struct ac_periodic_manifest *m = NULL;
        struct ac_periodic_dir_info *inf = NULL;
        struct ac_periodic_parsed parsed;
        unsigned int n = 0, f, k, prim = 0, alias = 0;
        int all_complete = 1, all_sys = 1, owners_sys = 1;

        CHECK(mkdtemp(root) != NULL, "duplicate-symlink test root");
        snprintf(real, sizeof(real), "%s/real", root);
        snprintf(l0, sizeof(l0), "%s/link0", root);
        snprintf(l1, sizeof(l1), "%s/link1", root);
        CHECK(mkdir(real, 0755) == 0 &&
              symlink(real, l0) == 0 && symlink(real, l1) == 0,
              "duplicate-symlink fixture directories");
        for (f = 0; f < 257; f++) {
            FILE *fp;

            snprintf(p, sizeof(p), "%s/d%03u.json", real, f);
            fp = fopen(p, "w");
            if (fp) {
                fputs("{\"name\":\"VK_LAYER_DUP\","
                      "\"library_path\":\"/tmp/x.so\"}", fp);
                fclose(fp);
            }
        }
        specs[0].dir = l0; specs[0].owner_home = 0; specs[0].owned = 0;
        specs[1].dir = l1; specs[1].owner_home = 1; specs[1].owned = 0;
        specs[2].dir = real; specs[2].owner_home = -1; specs[2].owned = 0;
        CHECK(ac_periodic_enumerate_manifests(specs, 3, &m, &n, &inf) == 0,
              "duplicate-symlink enumeration succeeds");
        if (n && m && inf) {
            for (k = 0; k < n; k++) {
                if (m[k].alias_of) {
                    alias++;
                } else {
                    prim++;
                    if (!m[k].owner_system)
                        all_sys = 0;
                }
            }
            for (k = 0; k < 3; k++)
                if (!ac_periodic_dir_complete(&inf[k]) ||
                    inf[k].taken != 257 || inf[k].total_json != 257)
                    all_complete = 0;
            CHECK(prim == 257 && alias == 514,
                  "257 shared manifests use 257 budget slots, not 771");
            CHECK(all_complete,
                  "every symlinked directory is fully accounted");
            CHECK(all_sys,
                  "system directory association reaches every primary");
            memset(&parsed, 0, sizeof(parsed));
            CHECK(ac_periodic_parse_manifests(m, n, 0, &parsed, NULL) == 0 &&
                  parsed.count == 257,
                  "each shared physical manifest is parsed once");
            for (k = 0; k < parsed.count; k++)
                if (parsed.owners[k] != -1)
                    owners_sys = 0;
            CHECK(owners_sys,
                  "shared system manifests retain all-target applicability");
            ac_periodic_parsed_free(&parsed);
        }
        if (m) {
            for (k = 0; k < n; k++)
                free(m[k].path);
            free(m);
        }
        free(inf);
        for (f = 0; f < 257; f++) {
            snprintf(p, sizeof(p), "%s/d%03u.json", real, f);
            unlink(p);
        }
        unlink(l0);
        unlink(l1);
        rmdir(real);
        rmdir(root);
    }

    {
        /* Without a system copy, two home specs sharing an inode keep
         * both home associations: parsed once but applicable to each
         * owning home, and a primary read failure propagates to the
         * alias so both directory cursors retry. */
        char root[] = "/tmp/ac_periodic_duphome_XXXXXX";
        char real[300], l0[300], l1[300], p[700];
        struct ac_periodic_dir_spec specs[2];
        struct ac_periodic_manifest *m = NULL;
        struct ac_periodic_dir_info *inf = NULL;
        struct ac_periodic_parsed parsed;
        unsigned int n = 0, k;

        CHECK(mkdtemp(root) != NULL, "duplicate-home test root");
        snprintf(real, sizeof(real), "%s/real", root);
        snprintf(l0, sizeof(l0), "%s/link0", root);
        snprintf(l1, sizeof(l1), "%s/link1", root);
        snprintf(p, sizeof(p), "%s/only.json", real);
        CHECK(mkdir(real, 0755) == 0 &&
              symlink(real, l0) == 0 && symlink(real, l1) == 0,
              "duplicate-home fixture directories");
        {
            FILE *fp = fopen(p, "w");

            if (fp) {
                fputs("{\"name\":\"VK_LAYER_HOME_DUP\","
                      "\"library_path\":\"/tmp/x.so\"}", fp);
                fclose(fp);
            }
        }
        specs[0].dir = l0; specs[0].owner_home = 0; specs[0].owned = 0;
        specs[1].dir = l1; specs[1].owner_home = 1; specs[1].owned = 0;
        CHECK(ac_periodic_enumerate_manifests(specs, 2, &m, &n, &inf) == 0 &&
              n == 2 && m && m[0].alias_of == 0 && m[1].alias_of == 1,
              "home-only duplicate keeps one primary and one alias");
        if (n == 2 && m) {
            memset(&parsed, 0, sizeof(parsed));
            CHECK(ac_periodic_parse_manifests(m, n, 0, &parsed, NULL) == 0 &&
                  parsed.count == 2 && parsed.owners[0] == 0 &&
                  parsed.owners[1] == 1,
                  "home-only shared manifest keeps both home associations");
            ac_periodic_parsed_free(&parsed);
            /* A shared manifest that can no longer be opened leaves
             * both associated directories incomplete instead of being
             * silently counted as observed. */
            unlink(p);
            CHECK(symlink("only.json", p) == 0,
                  "shared manifest replaced by a symlink loop");
            ac_periodic_clear_read_marks(m, n);
            memset(&parsed, 0, sizeof(parsed));
            CHECK(ac_periodic_parse_manifests(m, n, 0, &parsed, NULL) == 0 &&
                  parsed.count == 0 && m[0].read_failed && m[1].read_failed,
                  "unreadable shared manifest leaves both directories "
                  "incomplete");
            ac_periodic_parsed_free(&parsed);
            unlink(p);
            for (k = 0; k < n; k++)
                free(m[k].path);
            free(m);
        }
        free(inf);
        unlink(p);
        unlink(l0);
        unlink(l1);
        rmdir(real);
        rmdir(root);
    }

    {
        /* A home entry spelled through a magic link is rejected by
         * ac_open_regular, but the system entry selected for the same
         * inode must still be read: dedup may not make a readable
         * manifest disappear.  Magic-link rejection itself is kept. */
        char root[] = "/tmp/ac_periodic_magic_XXXXXX";
        char home[300], sysdir[300], sysfile[400], magic[400], target[700];
        struct ac_periodic_dir_spec specs[2];
        struct ac_periodic_manifest *m = NULL;
        struct ac_periodic_dir_info *inf = NULL;
        struct ac_periodic_parsed parsed;
        unsigned int n = 0, k;
        int found = 0;

        CHECK(mkdtemp(root) != NULL, "magic-link test root");
        snprintf(home, sizeof(home), "%s/home", root);
        snprintf(sysdir, sizeof(sysdir), "%s/sys", root);
        snprintf(sysfile, sizeof(sysfile), "%s/only.json", sysdir);
        snprintf(magic, sizeof(magic), "%s/magic.json", home);
        CHECK(mkdir(home, 0755) == 0 && mkdir(sysdir, 0755) == 0,
              "magic-link fixture directories");
        {
            FILE *fp = fopen(sysfile, "w");

            if (fp) {
                fputs("{\"name\":\"VK_LAYER_MAGIC\","
                      "\"library_path\":\"/tmp/x.so\"}", fp);
                fclose(fp);
            }
        }
        snprintf(target, sizeof(target), "/proc/self/root%s", sysfile);
        CHECK(symlink(target, magic) == 0,
              "home manifest spelled through /proc/self/root");
        specs[0].dir = home; specs[0].owner_home = 0; specs[0].owned = 0;
        specs[1].dir = sysdir; specs[1].owner_home = -1; specs[1].owned = 0;
        CHECK(ac_periodic_enumerate_manifests(specs, 2, &m, &n, &inf) == 0 &&
              n == 2 && m && m[0].alias_of == 0 && m[1].alias_of == 1,
              "magic-link and direct spellings share one identity");
        if (n == 2 && m) {
            memset(&parsed, 0, sizeof(parsed));
            CHECK(ac_periodic_parse_manifests(m, n, 0, &parsed, NULL) == 0 &&
                  parsed.count == 1 && parsed.owners[0] == -1,
                  "system association survives a rejected magic-link "
                  "primary");
            if (parsed.count == 1)
                found = strcmp(parsed.layers[0].name, "VK_LAYER_MAGIC") == 0;
            CHECK(found, "the readable system manifest is the one parsed");
            CHECK(!m[0].read_failed && !m[1].read_failed,
                  "a readable alias keeps the shared manifest observed");
            ac_periodic_parsed_free(&parsed);
        }
        if (m) {
            for (k = 0; k < n; k++)
                free(m[k].path);
            free(m);
        }
        free(inf);
        unlink(magic);
        unlink(sysfile);
        rmdir(home);
        rmdir(sysdir);
        rmdir(root);
    }

    {
        /* The recorded identity is verified on the opened file: a home
         * path replaced after selection is never parsed as (or
         * attributed to) the system manifest it used to share. */
        char root[] = "/tmp/ac_periodic_replace_XXXXXX";
        char home[300], sysdir[300], hfile[400], sfile[400];
        struct ac_periodic_dir_spec specs[2];
        struct ac_periodic_manifest *m = NULL;
        struct ac_periodic_dir_info *inf = NULL;
        struct ac_periodic_parsed parsed;
        unsigned int n = 0, k;

        CHECK(mkdtemp(root) != NULL, "identity-replacement test root");
        snprintf(home, sizeof(home), "%s/home", root);
        snprintf(sysdir, sizeof(sysdir), "%s/sys", root);
        snprintf(hfile, sizeof(hfile), "%s/only.json", home);
        snprintf(sfile, sizeof(sfile), "%s/only.json", sysdir);
        CHECK(mkdir(home, 0755) == 0 && mkdir(sysdir, 0755) == 0,
              "identity-replacement fixture directories");
        {
            FILE *fp = fopen(hfile, "w");

            if (fp) {
                fputs("{\"name\":\"VK_LAYER_SELECTED\","
                      "\"library_path\":\"/tmp/x.so\"}", fp);
                fclose(fp);
            }
        }
        CHECK(link(hfile, sfile) == 0,
              "system manifest hardlinks the selected inode");
        specs[0].dir = home; specs[0].owner_home = 0; specs[0].owned = 0;
        specs[1].dir = sysdir; specs[1].owner_home = -1; specs[1].owned = 0;
        CHECK(ac_periodic_enumerate_manifests(specs, 2, &m, &n, &inf) == 0 &&
              n == 2 && m && m[0].alias_of == 0 && m[1].alias_of == 1,
              "hardlinked spellings share one identity");
        if (n == 2 && m) {
            FILE *fp;

            /* Replace only the system spelling: its owner association
             * must be withheld, not inherited from the valid home
             * spelling. */
            unlink(sfile);
            fp = fopen(sfile, "w");
            if (fp) {
                fputs("{\"name\":\"VK_LAYER_REPLACED\","
                      "\"library_path\":\"/tmp/y.so\"}", fp);
                fclose(fp);
            }
            memset(&parsed, 0, sizeof(parsed));
            CHECK(ac_periodic_parse_manifests(m, n, 0, &parsed, NULL) == 0 &&
                  parsed.count == 1 &&
                  strcmp(parsed.layers[0].name, "VK_LAYER_SELECTED") == 0 &&
                  parsed.owners[0] == 0,
                  "replaced system path does not add an all-target owner");
            CHECK(!m[0].read_failed && m[1].read_failed,
                  "the replaced spelling leaves its own directory "
                  "incomplete");
            ac_periodic_parsed_free(&parsed);
            /* With no readable path left, the whole identity group is
             * marked instead of silently claiming the manifest was
             * observed. */
            unlink(hfile);
            ac_periodic_clear_read_marks(m, n);
            memset(&parsed, 0, sizeof(parsed));
            CHECK(ac_periodic_parse_manifests(m, n, 0, &parsed, NULL) == 0 &&
                  parsed.count == 0 && m[0].read_failed && m[1].read_failed,
                  "unreadable identity group leaves every alias "
                  "incomplete");
            ac_periodic_parsed_free(&parsed);
            for (k = 0; k < n; k++)
                free(m[k].path);
            free(m);
        }
        free(inf);
        unlink(hfile);
        unlink(sfile);
        rmdir(home);
        rmdir(sysdir);
        rmdir(root);
    }

    {
        /* The pass bound limits distinct manifests, not aliases: once
         * 512 primaries are selected, a duplicate next in another
         * directory is still attached, so that directory stays
         * complete and its owner association is kept. */
        char root[] = "/tmp/ac_periodic_cap_XXXXXX";
        char da[300], db[300], pa[400], pb[400];
        struct ac_periodic_dir_spec specs[2];
        struct ac_periodic_manifest *m = NULL;
        struct ac_periodic_dir_info *inf = NULL;
        unsigned int n = 0, f, prim = 0, alias = 0, k;

        CHECK(mkdtemp(root) != NULL, "alias-cap test root");
        snprintf(da, sizeof(da), "%s/a", root);
        snprintf(db, sizeof(db), "%s/b", root);
        CHECK(mkdir(da, 0755) == 0 && mkdir(db, 0755) == 0,
              "alias-cap fixture directories");
        for (f = 0; f < AC_PERIODIC_MAX_MANIFESTS; f++) {
            FILE *fp;

            snprintf(pa, sizeof(pa), "%s/a%03u.json", da, f);
            fp = fopen(pa, "w");
            if (fp) {
                fputs("{\"name\":\"VK_LAYER_CAP\","
                      "\"library_path\":\"/tmp/x.so\"}", fp);
                fclose(fp);
            }
        }
        snprintf(pa, sizeof(pa), "%s/a000.json", da);
        {
            int links_ok = 1;

            for (f = 0; f < AC_PERIODIC_MAX_MANIFESTS; f++) {
                snprintf(pb, sizeof(pb), "%s/b%03u.json", db, f);
                if (link(pa, pb) != 0)
                    links_ok = 0;
            }
            CHECK(links_ok, "alias-cap hardlinks created");
        }
        specs[0].dir = da; specs[0].owner_home = 0; specs[0].owned = 0;
        specs[1].dir = db; specs[1].owner_home = 1; specs[1].owned = 0;
        CHECK(ac_periodic_enumerate_manifests(specs, 2, &m, &n, &inf) == 0 &&
              n == 2 * AC_PERIODIC_MAX_MANIFESTS && m && inf,
              "alias after the primary cap is still enumerated");
        if (m && inf && n) {
            for (k = 0; k < n; k++) {
                if (m[k].alias_of)
                    alias++;
                else
                    prim++;
            }
            CHECK(prim == AC_PERIODIC_MAX_MANIFESTS &&
                  alias == AC_PERIODIC_MAX_MANIFESTS,
                  "cap counts 512 primaries and keeps 512 aliases");
            CHECK(inf[0].taken == AC_PERIODIC_MAX_MANIFESTS &&
                  inf[1].taken == AC_PERIODIC_MAX_MANIFESTS &&
                  ac_periodic_dir_complete(&inf[0]) &&
                  ac_periodic_dir_complete(&inf[1]),
                  "both directories are fully accounted at the cap");
        }
        if (m) {
            for (k = 0; k < n; k++)
                free(m[k].path);
            free(m);
        }
        free(inf);
        for (f = 0; f < AC_PERIODIC_MAX_MANIFESTS; f++) {
            snprintf(pb, sizeof(pb), "%s/b%03u.json", db, f);
            unlink(pb);
            snprintf(pa, sizeof(pa), "%s/a%03u.json", da, f);
            unlink(pa);
        }
        rmdir(da);
        rmdir(db);
        rmdir(root);
    }

    {
        /* An entry whose identity cannot be established is not admitted
         * as a primary: a later spelling of the same inode would then be
         * counted twice.  Its directory is marked incomplete and its
         * cursor moves past it. */
        char root[] = "/tmp/ac_periodic_noid_XXXXXX";
        char d[300], p[400], link[400];
        struct ac_periodic_dir_spec spec;
        struct ac_periodic_manifest *m = NULL;
        struct ac_periodic_dir_info *inf = NULL;
        unsigned int n = 0, k;

        CHECK(mkdtemp(root) != NULL, "no-identity test root");
        snprintf(d, sizeof(d), "%s", root);
        snprintf(p, sizeof(p), "%s/ok.json", d);
        snprintf(link, sizeof(link), "%s/dangling.json", d);
        {
            FILE *fp = fopen(p, "w");

            if (fp) {
                fputs("{\"name\":\"VK_LAYER_OK\","
                      "\"library_path\":\"/tmp/x.so\"}", fp);
                fclose(fp);
            }
        }
        CHECK(symlink("nowhere", link) == 0, "dangling manifest fixture");
        spec.dir = d; spec.owner_home = -1; spec.owned = 0;
        CHECK(ac_periodic_enumerate_manifests(&spec, 1, &m, &n, &inf) == 0 &&
              n == 1 && inf && inf[0].io_failed && inf[0].skipped == 1,
              "stat-failed manifest is skipped and marks coverage "
              "incomplete");
        if (m) {
            for (k = 0; k < n; k++)
                free(m[k].path);
            free(m);
        }
        free(inf);
        unlink(link);
        unlink(p);
        rmdir(root);
    }

    {
        /* A non-regular .json entry is never admitted as a manifest, but
         * it is counted as observed: a permanent FIFO must not block the
         * directory's coverage or baseline establishment. */
        char root[] = "/tmp/ac_periodic_nonreg_XXXXXX";
        char d[300], p[400], fifo[400];
        struct ac_periodic_dir_spec spec;
        struct ac_periodic_manifest *m = NULL;
        struct ac_periodic_dir_info *inf = NULL;
        unsigned int n = 0, k;

        CHECK(mkdtemp(root) != NULL, "non-regular test root");
        snprintf(d, sizeof(d), "%s", root);
        snprintf(p, sizeof(p), "%s/ok.json", d);
        snprintf(fifo, sizeof(fifo), "%s/fifo.json", d);
        {
            FILE *fp = fopen(p, "w");

            if (fp) {
                fputs("{\"name\":\"VK_LAYER_OK\","
                      "\"library_path\":\"/tmp/x.so\"}", fp);
                fclose(fp);
            }
        }
        CHECK(mkfifo(fifo, 0600) == 0, "non-regular manifest fixture");
        spec.dir = d; spec.owner_home = -1; spec.owned = 0;
        CHECK(ac_periodic_enumerate_manifests(&spec, 1, &m, &n, &inf) == 0 &&
              n == 1 && inf && inf[0].taken == 2 && inf[0].skipped == 1 &&
              inf[0].total_json == 2 && !inf[0].io_failed &&
              ac_periodic_dir_complete(&inf[0]),
              "non-regular .json entry is observed but never selected");
        if (m) {
            for (k = 0; k < n; k++)
                free(m[k].path);
            free(m);
        }
        free(inf);
        unlink(fifo);
        unlink(p);
        rmdir(root);
    }

    {
        /* Rotated partial-coverage passes must not lower a per-pid
         * baseline: with the sample 1 -> 0 -> 1 (the unknown layer
         * omitted on the middle pass) no growth may be reported, while
         * a complete pass may still lower the baseline and a partial
         * pass may raise it on real growth. */
        struct ac_layer_baseline_decision d;

        d = ac_implicit_layer_baseline_decide(1, 1, 0, 0, 0);
        CHECK(!d.establish && !d.warn && d.count == 1,
              "partial pass does not lower the baseline");
        d = ac_implicit_layer_baseline_decide(1, 1, 1, 1, 0);
        CHECK(!d.warn && d.count == 1,
              "partial pass re-seeing the baseline reports no growth");
        d = ac_implicit_layer_baseline_decide(1, 0, 1, 1, 0);
        CHECK(d.warn && d.count == 1,
              "partial pass warns on, and raises to, real growth");
        d = ac_implicit_layer_baseline_decide(1, 1, 0, 0, 1);
        CHECK(!d.warn && d.count == 0,
              "complete pass may lower the baseline");
        d = ac_implicit_layer_baseline_decide(0, 0, 1, 0, 0);
        CHECK(!d.establish && !d.warn,
              "partial pass does not establish a baseline");
        d = ac_implicit_layer_baseline_decide(0, 0, 1, 1, 1);
        CHECK(d.establish && !d.warn && d.count == 1,
              "complete pass establishes the baseline");
        d = ac_implicit_layer_baseline_decide(1, 0, 1, 0, 0);
        CHECK(!d.warn && d.count == 0,
              "partial prefix-only active observation does not prove growth");
        d = ac_implicit_layer_baseline_decide(1, 0, 2, 1, 0);
        CHECK(d.warn && d.count == 1,
              "confirmed active layer proves growth amid a partial observation");
    }

    {
        /* Baseline slots belong to a process instance, not just a
         * numeric PID: a successor reusing the PID with a new start
         * time must not inherit its predecessor's higher threshold. */
        unsigned int free_slot = AC_MAX_PROTS, slot;

        memset(g_implicit_layer_baseline, 0,
               sizeof(g_implicit_layer_baseline));
        g_implicit_layer_baseline[0].pid = 12345;
        g_implicit_layer_baseline[0].start_time = 100;
        g_implicit_layer_baseline[0].count = 5;
        g_implicit_layer_baseline[0].in_use = 1;
        slot = ac_implicit_layer_baseline_lookup(12345, 100, &free_slot);
        CHECK(slot == 0 && free_slot == 1 &&
              g_implicit_layer_baseline[0].in_use,
              "baseline slot matches pid plus start time");
        slot = ac_implicit_layer_baseline_lookup(12345, 200, &free_slot);
        CHECK(slot == AC_MAX_PROTS && free_slot == 0 &&
              !g_implicit_layer_baseline[0].in_use,
              "reused pid with new start time does not inherit baseline");
        memset(g_implicit_layer_baseline, 0,
               sizeof(g_implicit_layer_baseline));
    }

    {
        /* A declared disable key that could not be used for lookup
         * (sanitized/field-filling/unterminated) is not the same as no
         * key: the layer stays listed, but is unconfirmed and cannot
         * establish or lower a baseline. */
        struct ac_implicit_layer found[1], out[1];
        unsigned int total = 0, unknown = 0, confirmed = 0;
        int unproven = 0, n;

        memset(found, 0, sizeof(found));
        snprintf(found[0].name, sizeof(found[0].name),
                 "VK_LAYER_UNKNOWN_UNUSABLE_KEY");
        found[0].flags = AC_LAYER_DISABLE_UNPROVEN;
        n = ac_filter_active_layers_counted(getpid(), found, 1, out, 1,
                                            &total, &unknown, &confirmed,
                                            &unproven);
        CHECK(n == 1 && total == 1 && unknown == 1 && confirmed == 0 &&
              unproven,
              "declared-but-unusable disable key stays listed but "
              "unconfirmed");
        if (n == 1)
            CHECK(out[0].flags & AC_LAYER_OBSERVATION_UNCERTAIN,
                  "unconfirmed retained layer carries the uncertain flag");
    }

    {
        /* One /proc/<pid>/environ read serves every disable key of a
         * pid: duplicate keys across manifests share one query, and a
         * set key still disables while an absent one stays listed.
         * The target must be exec'd with the crafted environment:
         * setenv() in a forked child does not update the initial
         * environment area /proc/<pid>/environ exposes. */
        char *const target_argv[] = { (char *)"sleep", (char *)"10", NULL };
        char *const target_envp[] = { (char *)"DISABLE_DUP_KEY=1", NULL };
        pid_t child;
        int ready = 0, tries;
        struct ac_implicit_layer found[2], out[2];
        unsigned int total = 0, unknown = 0;
        int n;

        int pfd[2];
        int exec_ok = 0;

        /* Wait for execve() first (close-on-exec pipe, as in
         * test_pid_starttime_binding()): a runner that already exports
         * DISABLE_DUP_KEY=1 would otherwise satisfy the readiness read
         * against the pre-exec image's environment. */
        if (pipe(pfd) < 0 || fcntl(pfd[1], F_SETFD, FD_CLOEXEC) < 0) {
            CHECK(0, "pipe for environ filter target");
            child = -1;
        } else {
            child = fork();
            CHECK(child >= 0, "fork environ filter target");
            if (child == 0) {
                close(pfd[0]);
                execve("/bin/sleep", target_argv, target_envp);
                /* A byte (instead of EOF on exec) reports exec failure. */
                if (write(pfd[1], "x", 1) < 0) {
                    /* Nothing else to report; the parent sees the failure. */
                }
                _exit(127);
            }
            close(pfd[1]);
            if (child > 0) {
                char eb;
                ssize_t rn;

                do {
                    rn = read(pfd[0], &eb, 1);
                } while (rn < 0 && errno == EINTR);
                exec_ok = (rn == 0);
            }
            close(pfd[0]);
        }
        for (tries = 0; child > 0 && exec_ok && tries < 200 && !ready;
             tries++) {
            struct timespec req = { 0, 5000000L };
            char path[64], buf[4096];
            ssize_t got = -1;
            int fd;

            snprintf(path, sizeof(path), "/proc/%d/environ", (int)child);
            fd = open(path, O_RDONLY | O_CLOEXEC);
            if (fd >= 0) {
                got = read(fd, buf, sizeof(buf));
                close(fd);
            }
            if (got > 0 &&
                memmem(buf, (size_t)got, "DISABLE_DUP_KEY=1", 17) != NULL)
                ready = 1;
            else
                nanosleep(&req, NULL);
        }
        CHECK(child > 0 && ready,
              "environ filter target carries the crafted key");

        if (child > 0 && ready) {
            memset(found, 0, sizeof(found));
            snprintf(found[0].disable_env, sizeof(found[0].disable_env),
                     "DISABLE_DUP_KEY");
            snprintf(found[1].disable_env, sizeof(found[1].disable_env),
                     "DISABLE_DUP_KEY");
            n = ac_filter_active_layers_counted(child, found, 2, out, 2,
                                                &total, &unknown, NULL, NULL);
            CHECK(n == 0 && total == 0,
                  "duplicate disable key: one environ read, both layers disabled");

            memset(found, 0, sizeof(found));
            snprintf(found[0].disable_env, sizeof(found[0].disable_env),
                     "DISABLE_DUP_KEY");
            snprintf(found[1].disable_env, sizeof(found[1].disable_env),
                     "DISABLE_ABSENT_KEY");
            snprintf(found[1].name, sizeof(found[1].name),
                     "VK_LAYER_MANGOHUD_overlay");
            n = ac_filter_active_layers_counted(child, found, 2, out, 2,
                                                &total, &unknown, NULL, NULL);
            CHECK(n == 1 && total == 1 && unknown == 0 &&
                  strcmp(out[0].disable_env, "DISABLE_ABSENT_KEY") == 0,
                  "shared environ read: set key disables, absent key stays listed");
        }
        if (child > 0) {
            kill(child, SIGKILL);
            waitpid(child, NULL, 0);
        }
    }

    {
        /* A layer whose disable state cannot be proven (empty environ
         * reads back ENODATA) is still listed, but its observation must
         * not establish or overwrite the unknown-layer baseline. */
        char *const target_argv[] = { (char *)"sleep", (char *)"10", NULL };
        char *const empty_envp[] = { NULL };
        pid_t child;
        int ready = 0, tries;
        struct ac_implicit_layer found[2], out[2];
        unsigned int total = 0, unknown = 0, confirmed = 0;
        int unproven = 0, n;

        child = fork();
        CHECK(child >= 0, "fork empty-environ target");
        if (child == 0) {
            execve("/bin/sleep", target_argv, empty_envp);
            _exit(127);
        }
        for (tries = 0; child > 0 && tries < 200 && !ready; tries++) {
            struct timespec req = { 0, 5000000L };
            char path[64], buf[8], statbuf[256], exebuf[256];
            ssize_t got = -1, st = -1, exn = -1;
            int fd, sfd;

            snprintf(path, sizeof(path), "/proc/%d/environ", (int)child);
            fd = open(path, O_RDONLY | O_CLOEXEC);
            if (fd >= 0) {
                got = read(fd, buf, sizeof(buf));
                close(fd);
            }
            snprintf(path, sizeof(path), "/proc/%d/stat", (int)child);
            sfd = open(path, O_RDONLY | O_CLOEXEC);
            if (sfd >= 0) {
                st = read(sfd, statbuf, sizeof(statbuf) - 1);
                close(sfd);
            }
            snprintf(path, sizeof(path), "/proc/%d/exe", (int)child);
            exn = readlink(path, exebuf, sizeof(exebuf) - 1);
            if (exn >= 0)
                exebuf[exn] = '\0';
            if (got == 0 && st > 0 && exn > 0) {
                const char *base;

                statbuf[st] = '\0';
                base = strrchr(exebuf, '/');
                base = base ? base + 1 : exebuf;
                if (strstr(statbuf, ") Z ") == NULL &&
                    strcmp(base, "sleep") == 0)
                    ready = 1;
            }
            if (!ready)
                nanosleep(&req, NULL);
        }
        CHECK(child > 0 && ready, "empty-environ target is running");
        if (child > 0 && ready) {
            memset(found, 0, sizeof(found));
            snprintf(found[0].name, sizeof(found[0].name),
                     "VK_LAYER_UNKNOWN_UNPROVEN");
            snprintf(found[0].disable_env, sizeof(found[0].disable_env),
                     "DISABLE_ABSENT_KEY");
            n = ac_filter_active_layers_counted(child, found, 1, out, 1,
                                                &total, &unknown, &confirmed,
                                                &unproven);
            CHECK(n == 1 && total == 1 && unknown == 1 &&
                  confirmed == 0 && unproven,
                  "unprovable disable state stays listed but unconfirmed");
            {
                struct ac_layer_baseline_decision d =
                    ac_implicit_layer_baseline_decide(0, 0, unknown,
                                                      confirmed, 0);

                CHECK(!d.establish && !d.warn,
                      "unconfirmed observation cannot establish a baseline");
            }

            /* Uncertainty confined to an allowlisted layer cannot change
             * the unknown count, so it must not block baseline
             * establishment for a confirmed unknown sibling. */
            memset(found, 0, sizeof(found));
            snprintf(found[0].name, sizeof(found[0].name),
                     "VK_LAYER_MANGOHUD_overlay");
            snprintf(found[0].disable_env, sizeof(found[0].disable_env),
                     "DISABLE_ABSENT_KEY");
            snprintf(found[1].name, sizeof(found[1].name),
                     "VK_LAYER_UNKNOWN_CONFIRMED");
            total = unknown = confirmed = 0;
            unproven = 0;
            n = ac_filter_active_layers_counted(child, found, 2, out, 2,
                                                &total, &unknown, &confirmed,
                                                &unproven);
            CHECK(n == 2 && total == 2 && unknown == 1 &&
                  confirmed == 1 && !unproven,
                  "known-layer uncertainty does not mark the unknown count "
                  "unproven");
            {
                struct ac_layer_baseline_decision d =
                    ac_implicit_layer_baseline_decide(0, 0, unknown,
                                                      confirmed, 1);

                CHECK(d.establish && !d.warn && d.count == 1,
                      "known-layer uncertainty does not block baseline "
                      "establishment");
            }
        }
        if (child > 0) {
            kill(child, SIGKILL);
            waitpid(child, NULL, 0);
        }
    }

    {
        static const char bad_name[] =
            "{\"name\":\"VK_LAYER_MANGOHUD\xff\" ,\"library_path\":\"/tmp/x.so\"}";
        static const char good_name[] =
            "{\"layer\":{\"name\":\"VK_LAYER_MANGOHUD_overlay\",\"library_path\":\"/tmp/x.so\","
            "\"disable_environment\":{\"DISABLE_OK\":\"1\"}}}";
        static const char cut_name[] =
            "{\"library_path\":\"/tmp/x.so\",\"name\":\"VK_LAYER_MANGOHUD_overlay";
        static const char cut_after_name[] =
            "{\"library_path\":\"/tmp/x.so\",\"name\":\"VK_LAYER_MANGOHUD_overlay\"";
        struct ac_implicit_layer layer;
        struct ac_vklayer_wire_out out;

        memset(&layer, 0, sizeof(layer));
        CHECK(ac_layer_from_manifest_monolithic(
                  bad_name, sizeof(bad_name) - 1, &layer) == 1 &&
              (layer.flags & AC_LAYER_NAME_UNTRUSTED) &&
              !ac_layer_counts_known(&layer),
              "monolithic invalid-byte name never counts as known");
        memset(&layer, 0, sizeof(layer));
        CHECK(ac_layer_from_manifest_monolithic(
                  good_name, sizeof(good_name) - 1, &layer) == 1 &&
              !(layer.flags & AC_LAYER_NAME_UNTRUSTED) &&
              ac_layer_counts_known(&layer) &&
              strcmp(layer.disable_env, "DISABLE_OK") == 0,
              "monolithic ordinary name and key stay trusted");
        memset(&layer, 0, sizeof(layer));
        CHECK(ac_layer_from_manifest_monolithic(
                  cut_name, sizeof(cut_name) - 1, &layer) == 1 &&
              (layer.flags & AC_LAYER_NAME_UNTRUSTED) &&
              !ac_layer_counts_known(&layer),
              "monolithic unterminated name never counts as known");
        memset(&layer, 0, sizeof(layer));
        CHECK(ac_layer_from_manifest_monolithic(
                  cut_after_name, sizeof(cut_after_name) - 1, &layer) == 1 &&
              !(layer.flags & AC_LAYER_NAME_UNTRUSTED) &&
              ac_layer_counts_known(&layer),
              "monolithic complete name stays trusted when cut later");
        memset(&out, 0, sizeof(out));
        ac_vklayer_worker_handle(cut_name, sizeof(cut_name) - 1, 1, &out);
        CHECK(out.status == 1 &&
              (out.reserved & AC_VKLAYER_FLAG_NAME_UNTRUSTED) &&
              ac_vklayer_output_valid(&out, 1),
              "worker flags an unterminated name untrusted, reply valid");
        memset(&out, 0, sizeof(out));
        ac_vklayer_worker_handle(cut_after_name, sizeof(cut_after_name) - 1,
                                 1, &out);
        CHECK(out.status == 1 &&
              !(out.reserved & AC_VKLAYER_FLAG_NAME_UNTRUSTED) &&
              ac_vklayer_output_valid(&out, 1),
              "worker keeps a complete name trusted when cut later");
        /* Exact field fill vs overflow: a complete 255-byte known-prefix
         * name with its closing quote stays trusted; one byte more
         * (256 bytes, closing quote seen) discards a byte and must be
         * flagged untrusted in both paths. */
        {
            static const char prefix[] = "VK_LAYER_MANGOHUD_";
            char exact_name_json[600], over_name_json[600];
            int n;

            n = snprintf(exact_name_json, sizeof(exact_name_json),
                         "{\"name\":\"");
            memcpy(exact_name_json + n, prefix, sizeof(prefix) - 1);
            n += (int)sizeof(prefix) - 1;
            memset(exact_name_json + n, 'N',
                   255 - ((int)sizeof(prefix) - 1));
            n += 255 - ((int)sizeof(prefix) - 1);
            n += snprintf(exact_name_json + n,
                          sizeof(exact_name_json) - (size_t)n,
                          "\",\"library_path\":\"/tmp/x.so\"}");
            memset(&layer, 0, sizeof(layer));
            CHECK(ac_layer_from_manifest_monolithic(
                      exact_name_json, (size_t)n, &layer) == 1 &&
                  strlen(layer.name) == 255 &&
                  !(layer.flags & AC_LAYER_NAME_UNTRUSTED) &&
                  ac_layer_counts_known(&layer),
                  "monolithic exactly 255-byte complete name stays trusted");
            memset(&out, 0, sizeof(out));
            ac_vklayer_worker_handle(exact_name_json, (size_t)n, 0, &out);
            CHECK(out.status == 1 && out.name_len == 255 &&
                  !(out.reserved & AC_VKLAYER_FLAG_NAME_UNTRUSTED) &&
                  ac_vklayer_output_valid(&out, 0),
                  "worker exactly 255-byte complete name stays trusted");

            n = snprintf(over_name_json, sizeof(over_name_json),
                         "{\"name\":\"");
            memcpy(over_name_json + n, prefix, sizeof(prefix) - 1);
            n += (int)sizeof(prefix) - 1;
            memset(over_name_json + n, 'N',
                   256 - ((int)sizeof(prefix) - 1));
            n += 256 - ((int)sizeof(prefix) - 1);
            n += snprintf(over_name_json + n,
                          sizeof(over_name_json) - (size_t)n,
                          "\",\"library_path\":\"/tmp/x.so\"}");
            memset(&layer, 0, sizeof(layer));
            CHECK(ac_layer_from_manifest_monolithic(
                      over_name_json, (size_t)n, &layer) == 1 &&
                  (layer.flags & AC_LAYER_NAME_UNTRUSTED) &&
                  !ac_layer_counts_known(&layer),
                  "monolithic 256-byte overflowing name counts as unknown");
            memset(&out, 0, sizeof(out));
            ac_vklayer_worker_handle(over_name_json, (size_t)n, 0, &out);
            CHECK(out.status == 1 && out.name_len == 255 &&
                  (out.reserved & AC_VKLAYER_FLAG_NAME_UNTRUSTED) &&
                  ac_vklayer_output_valid(&out, 0),
                  "worker 256-byte overflowing name flagged untrusted");
        }
    }
}

/* A manifest cut at the 64 KiB byte cap but complete enough to yield a
 * layer must carry AC_LAYER_OBSERVATION_PARTIAL from the one-shot scan,
 * so `scan --check-implicit-layers` labels its active state unconfirmed
 * instead of presenting a prefix as a confirmed active layer. */
static void test_oneshot_truncated_scan(void)
{
    char tdir[] = "/tmp/ac_oneshot_cap_XXXXXX";
    char path[320];
    static const char head[] =
        "{\"name\":\"VK_LAYER_CAP_ONE\",\"library_path\":\"/tmp/x.so\","
        "\"padding\":\"";
    static const char tail[] =
        "\",\"disable_environment\":{\"HIDE_PAST_CAP\":\"1\"}}";
    static char pad[4096];
    struct ac_implicit_layer layers[AC_MAX_IMPLICIT_LAYERS];
    unsigned int count = 0;
    size_t left = AC_MANIFEST_MAX_BYTES + 16;
    FILE *fp = NULL;
    int made = mkdtemp(tdir) != NULL;
    int rc = -1;

    memset(layers, 0, sizeof(layers));
    CHECK(made, "one-shot byte-cap fixture dir created");
    if (made) {
        snprintf(path, sizeof(path), "%s/big.json", tdir);
        fp = fopen(path, "w");
        CHECK(fp != NULL, "one-shot byte-cap fixture writable");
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
            rc = ac_scan_implicit_layer_dir(tdir, layers, &count, 0);
            CHECK(rc == 0 && count == 1 &&
                  strcmp(layers[0].name, "VK_LAYER_CAP_ONE") == 0 &&
                  (layers[0].flags & AC_LAYER_OBSERVATION_PARTIAL),
                  "one-shot byte-capped layer is kept partial");
            unlink(path);
        }
        rmdir(tdir);
    }
}

/* Runs the #29 robustness checks against the daemon's own helpers (the .c
 * is #included above): event-time formatting, the bounded resolver-child
 * reap, and environ parsing -- repeated names, value truncation, an empty
 * environ, and an environ past the read buffer. Exits 1 if any check
 * failed. */
/* ---- #161 ELF symbol worker: unprivileged coverage ----
 * The real sandbox needs root (test/vklayer_privsep_test.c); here a
 * forked, unsandboxed fake peer drives every reply-validation rule of
 * ac_elf_worker_exchange(), ac_worker_recv_fd() is exercised over a
 * plain socketpair, and the render-hook pass policy is driven through
 * an injected worker call. */

/* A mapped shared library of this process with a real .dynsym. */
static int elf_test_find_lib(char *out, size_t outsz)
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

static int elf_test_count_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    struct dirent *de;
    int n = 0;

    if (!d)
        return -1;
    while ((de = readdir(d)) != NULL)
        if (de->d_name[0] != '.')
            n++;
    closedir(d);
    return n;
}

enum fake_elf_mode {
    FE_FOUND, FE_NOTFOUND, FE_BAD_VERSION, FE_BAD_KIND, FE_RESERVED,
    FE_BAD_STATUS, FE_BAD_ORDER, FE_OFF_BELOW_SEG, FE_NOTFOUND_FIELDS,
    FE_NO_OWN_LOAD, FE_OWN_SHIFTED, FE_EMPTY_LOAD, FE_MANY_LOADS,
    FE_SHORT, FE_OVERSIZE, FE_CLOSE
};

/* Fake worker: checks the request (exact size, version/kind, the
 * symbol, and exactly one regular-file descriptor), then answers per
 * mode.  Exit 0 = the request was what the real worker expects. */
static pid_t spawn_fake_elf_peer(enum fake_elf_mode mode, int *sock_out)
{
    int sv[2];
    pid_t pid;

    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) < 0)
        return -1;
    pid = fork();
    if (pid == 0) {
        struct ac_elf_wire_in in;
        struct ac_elf_wire_out out;
        unsigned char big[sizeof(out) + 8];
        struct stat st;
        ssize_t n;
        int fd = -1;

        close(sv[0]);
        memset(&in, 0, sizeof(in));
        n = ac_worker_recv_fd(sv[1], &in, sizeof(in), &fd);
        if (n != (ssize_t)sizeof(in) || fd < 0 ||
            fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) ||
            in.version != AC_ELF_WORKER_VERSION ||
            in.kind != AC_ELF_WORKER_KIND || in.reserved != 0 ||
            strcmp(in.symbol, "puts") != 0)
            _exit(3);
        memset(&out, 0, sizeof(out));
        out.version = AC_ELF_WORKER_VERSION;
        out.kind = AC_ELF_WORKER_KIND;
        out.status = 1;
        out.loc.file_off = 0x1010;
        out.loc.seg_off = 0x1000;
        out.loc.seg_end = 0x2000;
        out.loc.nloads = 1;
        out.loc.load[0].off = 0x1000;
        out.loc.load[0].end = 0x2000;
        out.sym_size = 17;
        switch (mode) {
        case FE_FOUND:
            break;
        case FE_NOTFOUND:
            memset(&out.status, 0, sizeof(out) - offsetof(struct ac_elf_wire_out, status));
            break;
        case FE_BAD_VERSION:
            out.version = AC_ELF_WORKER_VERSION + 1;
            break;
        case FE_BAD_KIND:
            out.kind = AC_VKLAYER_WORKER_KIND;
            break;
        case FE_RESERVED:
            out.reserved = 1;
            break;
        case FE_BAD_STATUS:
            out.status = 2;
            break;
        case FE_BAD_ORDER:
            out.loc.file_off = out.loc.seg_end;     /* one past the segment */
            break;
        case FE_OFF_BELOW_SEG:
            out.loc.file_off = out.loc.seg_off - 1;
            break;
        case FE_NOTFOUND_FIELDS:
            out.status = 0;                 /* fields left set */
            break;
        case FE_NO_OWN_LOAD:
            out.loc.load[0].end++;
            break;
        case FE_OWN_SHIFTED:
            out.loc.load[0].shift = 1;
            break;
        case FE_EMPTY_LOAD:
            out.loc.nloads = 2;             /* the second is all zero */
            break;
        case FE_MANY_LOADS:
            out.loc.nloads = AC_ELF_MAX_LOADS + 1;
            break;
        case FE_SHORT:
            if (write(sv[1], &out, sizeof(out) - 8) < 0)
                _exit(4);
            _exit(0);
        case FE_OVERSIZE:
            memset(big, 0, sizeof(big));
            memcpy(big, &out, sizeof(out));
            if (write(sv[1], big, sizeof(big)) < 0)
                _exit(4);
            _exit(0);
        case FE_CLOSE:
            _exit(0);
        }
        if (write(sv[1], &out, sizeof(out)) != (ssize_t)sizeof(out))
            _exit(4);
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

static int run_fake_elf(enum fake_elf_mode mode, int lib_fd,
                        struct ac_elf_loc *loc, uint64_t *size,
                        int *err_out, int *peer_ok)
{
    int sock = -1, rc, wstatus = 0;
    pid_t pid = spawn_fake_elf_peer(mode, &sock);

    *peer_ok = 0;
    if (pid <= 0)
        return -99;
    errno = 0;
    rc = ac_elf_worker_exchange(sock, lib_fd, "puts", loc, size);
    *err_out = errno;
    close(sock);
    while (waitpid(pid, &wstatus, 0) < 0 && errno == EINTR)
        ;
    *peer_ok = WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0;
    return rc;
}

static void test_elf_worker_exchange(void)
{
    static const struct {
        enum fake_elf_mode mode;
        const char *what;
    } bad[] = {
        { FE_BAD_VERSION, "ELF reply with wrong version is a worker failure" },
        { FE_BAD_KIND, "ELF reply with wrong kind is a worker failure" },
        { FE_RESERVED, "ELF reply with reserved bits is a worker failure" },
        { FE_BAD_STATUS, "ELF reply with unknown status is a worker failure" },
        { FE_BAD_ORDER, "ELF reply with file_off at seg_end is a worker failure" },
        { FE_OFF_BELOW_SEG, "ELF reply with file_off below seg_off is a worker failure" },
        { FE_NOTFOUND_FIELDS, "ELF no-match reply carrying fields is a worker failure" },
        { FE_NO_OWN_LOAD, "ELF reply without the symbol's segment in its list is a worker failure" },
        { FE_OWN_SHIFTED, "ELF reply that has it somewhere else is a worker failure" },
        { FE_EMPTY_LOAD, "ELF reply with an empty segment is a worker failure" },
        { FE_MANY_LOADS, "ELF reply with more segments than fit is a worker failure" },
    };
    struct ac_elf_loc loc;
    uint64_t size = 0;
    char longsym[AC_ELF_WORKER_SYMBOL_LEN + 1];
    int fd, rc, err = 0, peer_ok = 0;
    size_t i;

    fd = open("/proc/self/exe", O_RDONLY | O_CLOEXEC);
    CHECK(fd >= 0, "open a regular file to hand the fake ELF worker");
    if (fd < 0)
        return;

    memset(&loc, 0, sizeof(loc));
    rc = run_fake_elf(FE_FOUND, fd, &loc, &size, &err, &peer_ok);
    CHECK(peer_ok, "ELF request: one exact packet, the symbol, and one "
          "regular-file descriptor via SCM_RIGHTS");
    CHECK(rc == 0 && loc.file_off == 0x1010 && loc.seg_off == 0x1000 &&
          loc.seg_end == 0x2000 && loc.nloads == 1 &&
          loc.load[0].end == 0x2000 && size == 17,
          "valid ELF found reply fills loc and size");

    rc = run_fake_elf(FE_NOTFOUND, fd, &loc, &size, &err, &peer_ok);
    CHECK(rc == -1 && peer_ok,
          "valid ELF no-match reply is inconclusive content, not a failure");

    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        rc = run_fake_elf(bad[i].mode, fd, &loc, &size, &err, &peer_ok);
        CHECK(rc == -2 && err == EPROTO && peer_ok, bad[i].what);
    }
    rc = run_fake_elf(FE_SHORT, fd, &loc, &size, &err, &peer_ok);
    CHECK(rc == -2 && err == EIO, "short ELF reply is a worker failure");
    rc = run_fake_elf(FE_OVERSIZE, fd, &loc, &size, &err, &peer_ok);
    CHECK(rc == -2 && err == EMSGSIZE, "oversized ELF reply is a worker failure");
    rc = run_fake_elf(FE_CLOSE, fd, &loc, &size, &err, &peer_ok);
    CHECK(rc == -2, "ELF worker closing without a reply is a worker failure");

    memset(longsym, 'a', sizeof(longsym) - 1);
    longsym[sizeof(longsym) - 1] = '\0';
    errno = 0;
    CHECK(ac_elf_worker_exchange(-1, fd, longsym, &loc, &size) == -2 &&
          errno == EINVAL, "over-long ELF symbol name is refused before sending");
    errno = 0;
    CHECK(ac_elf_worker_exchange(-1, fd, "", &loc, &size) == -2 &&
          errno == EINVAL, "empty ELF symbol name is refused before sending");
    close(fd);
}

static void test_worker_recv_fd(void)
{
    struct timespec start;
    char pkt[16] = "fd-passing-test";
    char got[sizeof(pkt)];
    int sv[2], fd, rfd = -1, before, after;
    struct stat a, b;
    ssize_t n;

    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) < 0) {
        CHECK(0, "socketpair for ac_worker_recv_fd");
        return;
    }
    fd = open("/proc/self/exe", O_RDONLY | O_CLOEXEC);
    clock_gettime(CLOCK_MONOTONIC, &start);
    /* Each exchange gets its own deadline, and a failed send ends the
     * test before the blocking receive could wait forever. */
    if (fd < 0 ||
        ac_worker_send_fd(sv[0], pkt, sizeof(pkt), fd, &start, 1000) != 0) {
        CHECK(0, "ac_worker_send_fd sends one packet with one descriptor");
        goto out;
    }
    CHECK(1, "ac_worker_send_fd sends one packet with one descriptor");
    memset(got, 0, sizeof(got));
    n = ac_worker_recv_fd(sv[1], got, sizeof(got), &rfd);
    CHECK(n == (ssize_t)sizeof(pkt) && memcmp(got, pkt, sizeof(pkt)) == 0 &&
          rfd >= 0 && fstat(rfd, &a) == 0 && fstat(fd, &b) == 0 &&
          a.st_dev == b.st_dev && a.st_ino == b.st_ino,
          "ac_worker_recv_fd returns the packet and the same open file");
    if (rfd >= 0)
        close(rfd);

    clock_gettime(CLOCK_MONOTONIC, &start);
    if (ac_worker_send(sv[0], pkt, sizeof(pkt), &start, 1000) != 0) {
        CHECK(0, "plain packet without a descriptor sent");
        goto out;
    }
    CHECK(1, "plain packet without a descriptor sent");
    rfd = -1;
    errno = 0;
    CHECK(ac_worker_recv_fd(sv[1], got, sizeof(got), &rfd) < 0 &&
          errno == EPROTO && rfd == -1,
          "ac_worker_recv_fd refuses a packet carrying no descriptor");

    {
        union {
            char buf[CMSG_SPACE(sizeof(int) * 2)];
            struct cmsghdr align;
        } ctrl;
        struct msghdr msg;
        struct iovec iov;
        struct cmsghdr *c;
        int two[2];

        two[0] = fd;
        two[1] = fd;
        memset(&ctrl, 0, sizeof(ctrl));
        memset(&msg, 0, sizeof(msg));
        iov.iov_base = pkt;
        iov.iov_len = sizeof(pkt);
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = ctrl.buf;
        msg.msg_controllen = sizeof(ctrl.buf);
        c = CMSG_FIRSTHDR(&msg);
        c->cmsg_level = SOL_SOCKET;
        c->cmsg_type = SCM_RIGHTS;
        c->cmsg_len = CMSG_LEN(sizeof(two));
        memcpy(CMSG_DATA(c), two, sizeof(two));
        if (sendmsg(sv[0], &msg, MSG_DONTWAIT) != (ssize_t)sizeof(pkt)) {
            CHECK(0, "packet with two descriptors sent");
            goto out;
        }
        CHECK(1, "packet with two descriptors sent");
        before = elf_test_count_fds();
        rfd = -1;
        errno = 0;
        CHECK(ac_worker_recv_fd(sv[1], got, sizeof(got), &rfd) < 0 &&
              errno == EPROTO && rfd == -1,
              "ac_worker_recv_fd refuses two descriptors");
        after = elf_test_count_fds();
        CHECK(before >= 0 && before == after,
              "refused descriptors are all closed (no fd leak)");
    }
out:
    if (fd >= 0)
        close(fd);
    close(sv[0]);
    close(sv[1]);
}

/* Injected worker call for the pass-policy test. */
static int g_fake_elf_rc;
static int g_fake_elf_calls;

static int fake_elf_worker_find(int fd, const char *symbol,
                                struct ac_elf_loc *loc, uint64_t *size_out)
{
    (void)fd;
    (void)symbol;
    g_fake_elf_calls++;
    if (g_fake_elf_rc == 0) {
        loc->file_off = 0x11;
        loc->seg_off = 0x10;
        loc->seg_end = 0x20;
        *size_out = 5;
        return 0;
    }
    errno = EIO;
    return g_fake_elf_rc;
}

/* One periodic render-hook pass making `parses` routed lookups for
 * one protected process.  Returns the last routed result. */
static int elf_policy_pass(int fd, int parses, struct ac_elf_loc *loc)
{
    uint64_t size = 0;
    int i, rc = -9;

    ac_elf_render_pass_begin();
    for (i = 0; i < parses; i++)
        rc = ac_elf_find_symbol_routed(100, fd, "puts", loc, &size);
    ac_elf_render_pass_end();
    return rc;
}

/* SIGTERM arriving while the daemon writes a log line. */
static void stop_while_logging(void)
{
    g_stop = 1;
}

/* Injected worker whose exchange is cut short by SIGTERM. */
static int fake_elf_worker_stopped(int fd, const char *symbol,
                                   struct ac_elf_loc *loc, uint64_t *size_out)
{
    (void)fd;
    (void)symbol;
    (void)loc;
    (void)size_out;
    g_fake_elf_calls++;
    g_stop = 1;
    errno = EINTR;
    return -2;
}

/* Injected worker that fails for the first `n` calls, then succeeds. */
static int g_fake_elf_fail_first;

static int fake_elf_worker_fail_first(int fd, const char *symbol,
                                      struct ac_elf_loc *loc,
                                      uint64_t *size_out)
{
    g_fake_elf_rc = g_fake_elf_calls < g_fake_elf_fail_first ? -2 : 0;
    return fake_elf_worker_find(fd, symbol, loc, size_out);
}

static void test_elf_render_policy(void)
{
    char lib[PATH_MAX];
    struct ac_elf_loc mono, loc;
    uint64_t size_dummy = 0;
    uint64_t mono_size = 0;
    const char *saved_env = getenv(AC_PRIVSEP_ENV);
    char *saved_copy = saved_env ? strdup(saved_env) : NULL;
    int fd, rc;

    if (elf_test_find_lib(lib, sizeof(lib)) != 0) {
        CHECK(0, "locate mapped libc for the ELF policy test");
        free(saved_copy);
        return;
    }
    fd = open(lib, O_RDONLY | O_CLOEXEC);
    memset(&mono, 0, sizeof(mono));
    CHECK(fd >= 0 && elf_find_symbol_offset(fd, "puts", &mono, &mono_size) == 0,
          "in-process parse finds puts in libc (fallback reference)");
    if (fd < 0) {
        free(saved_copy);
        return;
    }

    unsetenv(AC_PRIVSEP_ENV);
    g_privsep_mode = AC_PRIVSEP_MODE_SPLIT;
    g_elf_worker_find_fn = fake_elf_worker_find;
    memset(&g_elf_privsep_policy, 0, sizeof(g_elf_privsep_policy));
    memset(&g_privsep_policy, 0, sizeof(g_privsep_policy));

    /* One-shot (no pass): a worker failure is inconclusive and leaves
     * the policy alone. */
    g_fake_elf_rc = -2;
    g_fake_elf_calls = 0;
    {
        uint64_t size = 0;

        rc = ac_elf_find_symbol_routed(100, fd, "puts", &loc, &size);
    }
    CHECK(rc == -1 && g_fake_elf_calls == 1 &&
          g_elf_privsep_policy.consecutive_failures == 0,
          "one-shot ELF worker failure: inconclusive, policy untouched");

    /* Auto mode: two failed passes stay inconclusive, and only the
     * first parse of a failed pass tries the worker. */
    g_fake_elf_calls = 0;
    rc = elf_policy_pass(fd, 3, &loc);
    CHECK(rc == -1 && g_fake_elf_calls == 1 &&
          g_elf_privsep_policy.consecutive_failures == 1 &&
          !g_elf_privsep_policy.fallback_active,
          "auto: first failed render pass is inconclusive, worker tried once");
    rc = elf_policy_pass(fd, 2, &loc);
    CHECK(rc == -1 && g_elf_privsep_policy.consecutive_failures == 2 &&
          !g_elf_privsep_policy.fallback_active,
          "auto: second failed render pass is inconclusive");
    g_fake_elf_calls = 0;
    memset(&loc, 0, sizeof(loc));
    rc = elf_policy_pass(fd, 2, &loc);
    CHECK(rc == 0 && g_fake_elf_calls == 1 &&
          g_elf_privsep_policy.fallback_active &&
          loc.file_off == mono.file_off && loc.seg_end == mono.seg_end,
          "auto: third failed render pass falls back to in-process parsing");
    CHECK(g_privsep_policy.consecutive_failures == 0 &&
          !g_privsep_policy.fallback_active,
          "ELF failures leave the Vulkan pass policy untouched");

    /* Recovery: a pass with a good exchange restores split mode. */
    g_fake_elf_rc = 0;
    memset(&loc, 0, sizeof(loc));
    rc = elf_policy_pass(fd, 1, &loc);
    CHECK(rc == 0 && loc.file_off == 0x11 &&
          g_elf_privsep_policy.consecutive_failures == 0 &&
          !g_elf_privsep_policy.fallback_active,
          "a successful ELF exchange restores split render-hook parsing");

    /* An empty pass (no parse) proves nothing and resets nothing. */
    g_fake_elf_rc = -2;
    (void)elf_policy_pass(fd, 1, &loc);
    (void)elf_policy_pass(fd, 0, &loc);
    CHECK(g_elf_privsep_policy.consecutive_failures == 1,
          "a render pass with no ELF exchange leaves the failure count");

    /* A content result (no match) is an exchange, not a failure. */
    g_fake_elf_rc = -1;
    rc = elf_policy_pass(fd, 1, &loc);
    CHECK(rc == -1 && g_elf_privsep_policy.consecutive_failures == 0,
          "an ELF no-match reply counts as a healthy exchange");

    /* A failure is contained to its own process: the same process's
     * later lookups skip the worker, other processes still try it, and
     * the policy steps once for the pass. */
    memset(&g_elf_privsep_policy, 0, sizeof(g_elf_privsep_policy));
    g_elf_worker_find_fn = fake_elf_worker_fail_first;
    g_fake_elf_fail_first = 1;
    g_fake_elf_calls = 0;
    {
        uint64_t size = 0;
        int a1, a2, b1, c1;

        ac_elf_render_pass_begin();
        a1 = ac_elf_find_symbol_routed(100, fd, "puts", &loc, &size);
        a2 = ac_elf_find_symbol_routed(100, fd, "puts", &loc, &size);
        b1 = ac_elf_find_symbol_routed(200, fd, "puts", &loc, &size);
        c1 = ac_elf_find_symbol_routed(300, fd, "puts", &loc, &size);
        ac_elf_render_pass_end();
        CHECK(a1 == -1 && a2 == -1 && b1 == 0 && c1 == 0 &&
              g_fake_elf_calls == 3,
              "ELF worker failure for one process does not skip the "
              "worker for other processes in the pass");
        CHECK(g_elf_privsep_policy.consecutive_failures == 1,
              "a pass with a contained ELF failure still counts as one "
              "failed pass");

        /* Every process failing: each tries once, the policy still
         * steps once. */
        g_fake_elf_fail_first = 100;
        g_fake_elf_calls = 0;
        ac_elf_render_pass_begin();
        a1 = ac_elf_find_symbol_routed(100, fd, "puts", &loc, &size);
        a2 = ac_elf_find_symbol_routed(100, fd, "puts", &loc, &size);
        b1 = ac_elf_find_symbol_routed(200, fd, "puts", &loc, &size);
        ac_elf_render_pass_end();
        CHECK(a1 == -1 && a2 == -1 && b1 == -1 && g_fake_elf_calls == 2 &&
              g_elf_privsep_policy.consecutive_failures == 2,
              "every process failing: one worker try each, one policy "
              "step per pass");
    }
    /* Broad failure: at most three worker tries per pass (fresh policy,
     * so the pass stays inconclusive rather than falling back). */
    memset(&g_elf_privsep_policy, 0, sizeof(g_elf_privsep_policy));
    g_fake_elf_fail_first = 100;
    g_fake_elf_calls = 0;
    {
        uint64_t size = 0;
        int p, last = 0;

        ac_elf_render_pass_begin();
        for (p = 1; p <= 6; p++)
            last = ac_elf_find_symbol_routed(100 * p, fd, "puts", &loc, &size);
        ac_elf_render_pass_end();
        CHECK(last == -1 && g_fake_elf_calls == AC_ELF_PASS_MAX_FAILURES,
              "a render pass stops trying the ELF worker after three "
              "failures");
    }
    /* The next pass resumes at the first process the cap skipped, so
     * recurring early failures cannot starve the rest of the list. */
    {
        struct ac_prot_list pl;
        unsigned int p;

        memset(&pl, 0, sizeof(pl));
        pl.count = 6;
        for (p = 0; p < pl.count; p++)
            pl.items[p].pid = 100 * (int)(p + 1);
        CHECK(g_elf_render_nresume == 3 &&
              ac_elf_render_pass_start(&pl) == 3,
              "a capped pass makes the next pass start at the first "
              "process it skipped");
        pl.items[3].pid = 999;
        CHECK(ac_elf_render_pass_start(&pl) == 4,
              "first skipped process gone: the next pass starts at the "
              "next skipped one");
        pl.items[4].pid = 998;
        pl.items[5].pid = 997;
        CHECK(ac_elf_render_pass_start(&pl) == 0,
              "every skipped process gone: the next pass starts at the top");
        pl.items[3].pid = 400;

        /* Shutdown ending a pass keeps the resume point, and a good
         * exchange before it is not a recovery. */
        g_fake_elf_rc = 0;
        g_elf_worker_find_fn = fake_elf_worker_find;
        g_elf_privsep_policy.consecutive_failures = 2;
        ac_elf_render_pass_begin();
        (void)ac_elf_find_symbol_routed(400, fd, "puts", &loc, &size_dummy);
        g_stop = 1;
        ac_elf_render_pass_end();
        g_stop = 0;
        CHECK(ac_elf_render_pass_start(&pl) == 3 &&
              g_elf_privsep_policy.consecutive_failures == 2,
              "a pass ended by shutdown keeps the resume point and the "
              "failure count");

        /* A pass that skipped nothing keeps the order that worked. */
        ac_elf_render_pass_begin();
        (void)ac_elf_find_symbol_routed(400, fd, "puts", &loc, &size_dummy);
        ac_elf_render_pass_end();
        CHECK(ac_elf_render_pass_start(&pl) == 3 &&
              g_elf_privsep_policy.consecutive_failures == 0,
              "an uncapped pass keeps the starting point");
    }

    /* One library's failure does not skip the process's other libraries,
     * and a process cut off by the cap part-way is where the next pass
     * starts. */
    memset(&g_elf_privsep_policy, 0, sizeof(g_elf_privsep_policy));
    g_elf_worker_find_fn = fake_elf_worker_fail_first;
    g_fake_elf_fail_first = 1;
    g_fake_elf_calls = 0;
    {
        int v1, v2, e1;

        ac_elf_render_pass_begin();
        v1 = ac_elf_find_symbol_routed(100, fd, "puts", &loc, &size_dummy);
        v2 = ac_elf_find_symbol_routed(100, fd, "puts", &loc, &size_dummy);
        e1 = ac_elf_find_symbol_routed(100, fd, "malloc", &loc, &size_dummy);
        ac_elf_render_pass_end();
        CHECK(v1 == -1 && v2 == -1 && e1 == 0 && g_fake_elf_calls == 2,
              "one library's worker failure still tries the process's "
              "other libraries");

        memset(&g_elf_privsep_policy, 0, sizeof(g_elf_privsep_policy));
        g_fake_elf_fail_first = 100;
        g_fake_elf_calls = 0;
        ac_elf_render_pass_begin();
        (void)ac_elf_find_symbol_routed(100, fd, "puts", &loc, &size_dummy);
        (void)ac_elf_find_symbol_routed(100, fd, "malloc", &loc, &size_dummy);
        (void)ac_elf_find_symbol_routed(200, fd, "puts", &loc, &size_dummy);
        (void)ac_elf_find_symbol_routed(200, fd, "malloc", &loc, &size_dummy);
        (void)ac_elf_find_symbol_routed(200, fd, "free", &loc, &size_dummy);
        ac_elf_render_pass_end();
        CHECK(g_fake_elf_calls == AC_ELF_PASS_MAX_FAILURES &&
              g_elf_render_nresume == 1 && g_elf_render_resume[0] == 200,
              "a process the cap cuts off part-way is where the next "
              "pass starts");
    }
    g_elf_render_nresume = 0;

    /* Two files of the same library in one process are separate lookups:
     * a failure on one does not skip the other, and neither is retried. */
    {
        int f[AC_ELF_PASS_MAX_FAILURES + 1];
        int nf = (int)(sizeof(f) / sizeof(f[0]));
        int r1, r2, r3, r4, q, ok = 1;

        for (q = 0; q < nf; q++) {
            f[q] = memfd_create("ac_elf_policy_test", MFD_CLOEXEC);
            ok = ok && f[q] >= 0;
        }
        CHECK(ok, "create distinct library files for the ELF policy test");

        memset(&g_elf_privsep_policy, 0, sizeof(g_elf_privsep_policy));
        g_fake_elf_fail_first = 1;
        g_fake_elf_calls = 0;
        ac_elf_render_pass_begin();
        r1 = ac_elf_find_symbol_routed(100, f[0], "puts", &loc, &size_dummy);
        r2 = ac_elf_find_symbol_routed(100, f[1], "puts", &loc, &size_dummy);
        r3 = ac_elf_find_symbol_routed(100, f[0], "puts", &loc, &size_dummy);
        ac_elf_render_pass_end();
        CHECK(r1 == -1 && r2 == 0 && r3 == -1 && g_fake_elf_calls == 2,
              "a failure on one library file still tries a second file "
              "with the same symbol in the same process");

        /* Both files failing: going back to the first is no new try. */
        memset(&g_elf_privsep_policy, 0, sizeof(g_elf_privsep_policy));
        g_fake_elf_fail_first = 2;
        g_fake_elf_calls = 0;
        ac_elf_render_pass_begin();
        r1 = ac_elf_find_symbol_routed(100, f[0], "puts", &loc, &size_dummy);
        r2 = ac_elf_find_symbol_routed(100, f[1], "puts", &loc, &size_dummy);
        r3 = ac_elf_find_symbol_routed(100, f[0], "puts", &loc, &size_dummy);
        r4 = ac_elf_find_symbol_routed(100, f[2], "puts", &loc, &size_dummy);
        ac_elf_render_pass_end();
        CHECK(r1 == -1 && r2 == -1 && r3 == -1 && r4 == 0 &&
              g_fake_elf_calls == 3,
              "every failed library file is remembered for the pass, not "
              "only the last one");

        /* A process that uses the whole cap itself must not be where
         * the next pass starts, or it would starve the others. */
        memset(&g_elf_privsep_policy, 0, sizeof(g_elf_privsep_policy));
        g_fake_elf_fail_first = 100;
        g_fake_elf_calls = 0;
        ac_elf_render_pass_begin();
        for (q = 0; q < nf; q++)
            (void)ac_elf_find_symbol_routed(100, f[q], "puts", &loc,
                                            &size_dummy);
        (void)ac_elf_find_symbol_routed(200, f[0], "puts", &loc, &size_dummy);
        ac_elf_render_pass_end();
        CHECK(g_fake_elf_calls == AC_ELF_PASS_MAX_FAILURES &&
              g_elf_render_nresume == 1 && g_elf_render_resume[0] == 200,
              "a process that uses the whole failure cap is not where the "
              "next pass starts");
        for (q = 0; q < nf; q++)
            if (f[q] >= 0)
                close(f[q]);
    }
    g_elf_render_nresume = 0;

    /* Shutdown requested: no new worker exchange starts. */
    g_fake_elf_rc = 0;
    g_elf_worker_find_fn = fake_elf_worker_find;
    g_fake_elf_calls = 0;
    g_stop = 1;
    {
        uint64_t size = 0;

        rc = ac_elf_find_symbol_routed(100, fd, "puts", &loc, &size);
    }
    g_stop = 0;
    CHECK(rc == -1 && g_fake_elf_calls == 0,
          "shutdown requested: the router starts no ELF worker exchange");

    /* SIGTERM during an exchange, one failed pass short of fallback:
     * not counted as a failure, and no in-process fallback parse. */
    memset(&g_elf_privsep_policy, 0, sizeof(g_elf_privsep_policy));
    g_elf_privsep_policy.consecutive_failures = 2;
    g_elf_worker_find_fn = fake_elf_worker_stopped;
    g_fake_elf_calls = 0;
    ac_elf_render_pass_begin();
    rc = ac_elf_find_symbol_routed(100, fd, "puts", &loc, &size_dummy);
    ac_elf_render_pass_end();
    g_stop = 0;
    CHECK(rc == -1 && g_fake_elf_calls == 1 &&
          g_elf_privsep_policy.consecutive_failures == 2 &&
          !g_elf_privsep_policy.fallback_active,
          "SIGTERM mid-exchange: no fallback parse, policy unchanged");

    /* SIGTERM while the failure that selects fallback is being logged:
     * the in-process parse must not start. */
    memset(&g_elf_privsep_policy, 0, sizeof(g_elf_privsep_policy));
    g_elf_privsep_policy.consecutive_failures = 2;
    g_fake_elf_rc = -2;
    g_elf_worker_find_fn = fake_elf_worker_find;
    g_fake_elf_calls = 0;
    ac_elf_render_pass_begin();
    g_test_syslog_hook = stop_while_logging;
    rc = ac_elf_find_symbol_routed(100, fd, "puts", &loc, &size_dummy);
    g_test_syslog_hook = NULL;
    CHECK(g_stop && g_elf_pass.action == AC_PRIVSEP_POLICY_FALLBACK &&
          rc == -1 && g_fake_elf_calls == 1,
          "SIGTERM while logging the failure: no fallback parse starts");
    ac_elf_render_pass_end();
    g_stop = 0;
    g_elf_privsep_policy.consecutive_failures = 2;
    g_elf_privsep_policy.fallback_active = 0;

    /* Fallback already selected for the pass: shutdown stops the
     * remaining in-process parses too. */
    g_fake_elf_rc = -2;
    g_elf_worker_find_fn = fake_elf_worker_find;
    ac_elf_render_pass_begin();
    {
        int first = ac_elf_find_symbol_routed(100, fd, "puts", &loc,
                                              &size_dummy);

        g_stop = 1;
        rc = ac_elf_find_symbol_routed(200, fd, "puts", &loc, &size_dummy);
        g_stop = 0;
        CHECK(first == 0 && rc == -1,
              "fallback pass: parses in-process until shutdown, then stops");
    }
    ac_elf_render_pass_end();
    g_fake_elf_rc = 0;

    g_elf_worker_find_fn = fake_elf_worker_find;
    memset(&g_elf_privsep_policy, 0, sizeof(g_elf_privsep_policy));

    /* Required mode never falls back. */
    setenv(AC_PRIVSEP_ENV, "required", 1);
    g_fake_elf_rc = -2;
    (void)elf_policy_pass(fd, 1, &loc);
    (void)elf_policy_pass(fd, 1, &loc);
    rc = elf_policy_pass(fd, 1, &loc);
    (void)elf_policy_pass(fd, 1, &loc);
    CHECK(rc == -1 && g_elf_privsep_policy.consecutive_failures == 4 &&
          !g_elf_privsep_policy.fallback_active,
          "required: repeated ELF worker failures never fall back");

    /* Monolithic mode never calls the worker. */
    unsetenv(AC_PRIVSEP_ENV);
    g_privsep_mode = AC_PRIVSEP_MODE_MONOLITHIC;
    g_fake_elf_calls = 0;
    memset(&loc, 0, sizeof(loc));
    rc = elf_policy_pass(fd, 1, &loc);
    CHECK(rc == 0 && g_fake_elf_calls == 0 && loc.file_off == mono.file_off,
          "monolithic mode parses in-process and never calls the ELF worker");

    g_elf_worker_find_fn = ac_elf_worker_find_symbol;
    memset(&g_elf_privsep_policy, 0, sizeof(g_elf_privsep_policy));
    ac_privsep_reset_for_test();
    if (saved_copy)
        setenv(AC_PRIVSEP_ENV, saved_copy, 1);
    else
        unsetenv(AC_PRIVSEP_ENV);
    free(saved_copy);
    close(fd);
}

/* Fake module and /proc for the periodic render pass: pids 501 and 502
 * are protected; 502 can be replaced while 501 is being checked. */
static unsigned long long g_fake_start_502;
static int g_fake_reuse_502;
static int g_fake_gets_501, g_fake_gets_502, g_fake_begins, g_fake_ends;

static int fake_render_start_time(int pid, unsigned long long *out)
{
    if (pid != 501 && pid != 502)
        return -1;
    *out = pid == 501 ? 1000 : g_fake_start_502;
    return *out ? 0 : -1;
}

static int fake_render_ioctl(unsigned long req, void *arg)
{
    if (req == AC_IOCTL_LIST_PROTECTED) {
        struct ac_prot_list *pl = arg;

        pl->count = 2;
        pl->items[0].pid = 501;
        pl->items[1].pid = 502;
        return 0;
    }
    if (req == AC_IOCTL_SCAN_BEGIN) {
        struct ac_scan_begin *b = arg;

        g_fake_begins++;
        if (b->pid == 501 && g_fake_reuse_502)
            g_fake_start_502 = 3000;
        b->starttime = b->pid == 501 ? 1000 : g_fake_start_502;
        b->n_vmas = 1;
        return 0;
    }
    if (req == AC_IOCTL_SCAN_GET) {
        struct ac_scan_get *g = arg;

        if (g->pid == 501)
            g_fake_gets_501++;
        else
            g_fake_gets_502++;
        return 0;
    }
    if (req == AC_IOCTL_SCAN_END) {
        g_fake_ends++;
        return 0;
    }
    errno = ENOTTY;
    return -1;
}

static void fake_render_pass(unsigned long long start_502, int reuse)
{
    g_fake_start_502 = start_502;
    g_fake_reuse_502 = reuse;
    g_fake_gets_501 = g_fake_gets_502 = g_fake_begins = g_fake_ends = 0;
    check_render_hooks_periodic();
}

/* The periodic render pass checks the processes that were listed, not
 * whatever holds their pids by the time their turn comes. */
static void test_render_pass_pid_reuse(void)
{
    ac_set_start_time_reader(fake_render_start_time);
    g_test_ioctl = fake_render_ioctl;
    g_elf_render_nresume = 0;

    fake_render_pass(2000, 0);
    CHECK(g_fake_gets_501 == 1 && g_fake_gets_502 == 1 &&
          g_fake_begins == 2 && g_fake_ends == 2,
          "render pass inspects both listed processes");
    fake_render_pass(2000, 1);
    CHECK(g_fake_gets_501 == 1 && g_fake_gets_502 == 0 &&
          g_fake_begins == 2 && g_fake_ends == 2,
          "render pass refuses a pid reused while an earlier process was "
          "checked, and frees the snapshot");
    fake_render_pass(0, 0);
    CHECK(g_fake_gets_501 == 1 && g_fake_gets_502 == 0 &&
          g_fake_begins == 1,
          "render pass skips a listed process that is already gone");

    g_test_ioctl = NULL;
    ac_set_start_time_reader(NULL);
}

/* --- isolated environ worker (#163) --------------------------------- */

enum fake_env_mode {
    FV_OK, FV_TRUNC, FV_EMPTY, FV_ERROR, FV_REPEAT,
    FV_BAD_VERSION, FV_BAD_KIND, FV_BAD_MODE, FV_BAD_RESERVED,
    FV_BAD_STATUS, FV_ZERO_STATUS, FV_ERR_ON_COMPLETE, FV_ERR_ZERO,
    FV_ERR_HUGE, FV_ERR_EMSGSIZE, FV_ERR_ENODATA, FV_FOUND_ON_EMPTY,
    FV_FOUND_ON_ERROR, FV_BAD_FOUND, FV_PAST_NNAMES,
    FV_NO_NUL, FV_ZERO_OCC, FV_BAD_TRUNC, FV_ENTRY_RESERVED,
    FV_NOTFOUND_VALUE, FV_NOTFOUND_OCC,
    FV_SHORT, FV_OVERSIZE, FV_CLOSE, FV_SILENT
};

/* The names every fake exchange asks for, with one rule of each kind. */
static const char *const FV_NAMES[3] = { "FV_FIRST", "FV_LAST", "FV_ALL" };

static void fake_env_queries(struct ac_environ_query *q)
{
    unsigned int i;

    memset(q, 0, 3 * sizeof(*q));
    for (i = 0; i < 3; i++)
        q[i].name = FV_NAMES[i];
    q[1].last_wins = 1;
    q[2].collect_all = 1;
}

/* Fake worker: checks the request exactly as the real one would see it,
 * then answers per mode.  Exit 0 = the request was right. */
static void fake_env_peer(int sock, enum fake_env_mode mode, int presence)
{
    struct ac_env_wire_req in;
    struct ac_env_wire_name nm[4];
    union {
        struct ac_env_wire_hdr hdr;
        struct ac_env_wire_values v;
        struct ac_env_wire_presence p;
        unsigned char raw[sizeof(struct ac_env_wire_values) + 8];
    } out;
    size_t len = presence ? sizeof(out.p) : sizeof(out.v);
    struct stat st;
    unsigned int i;
    int fd = -1;

    if (ac_worker_recv_fd(sock, &in, sizeof(in), &fd) != (ssize_t)sizeof(in) ||
        fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) ||
        in.version != AC_ENV_WORKER_VERSION ||
        in.kind != AC_ENV_WORKER_KIND || in.reserved != 0 ||
        in.nnames != 3 ||
        in.mode != (uint32_t)(presence ? AC_ENV_PRESENCE : AC_ENV_VALUES))
        _exit(3);
    if (read(sock, nm, sizeof(nm)) != (ssize_t)(3 * sizeof(nm[0])))
        _exit(3);
    for (i = 0; i < 3; i++)
        if (nm[i].rule != i || strcmp(nm[i].name, FV_NAMES[i]) != 0)
            _exit(3);

    memset(&out, 0, sizeof(out));
    out.hdr.version = AC_ENV_WORKER_VERSION;
    out.hdr.kind = AC_ENV_WORKER_KIND;
    out.hdr.mode = in.mode;
    out.hdr.status = AC_ENV_READ_COMPLETE;
    if (presence) {
        out.p.found[1] = 1;
    } else {
        out.v.val[1].found = 1;
        out.v.val[1].occurrences = 1;
        strcpy(out.v.val[1].value, "/tmp/x.so");
    }
#define FV_CLEAR_MATCHES() \
    memset(out.raw + sizeof(out.hdr), 0, sizeof(out) - sizeof(out.hdr))
    switch (mode) {
    case FV_OK:
        break;
    case FV_TRUNC:
        out.hdr.status = AC_ENV_READ_TRUNCATED;
        break;
    case FV_EMPTY:
        FV_CLEAR_MATCHES();
        out.hdr.status = AC_ENV_READ_EMPTY;
        break;
    case FV_ERROR:
        FV_CLEAR_MATCHES();
        out.hdr.status = AC_ENV_READ_ERROR;
        out.hdr.err = EACCES;
        break;
    case FV_REPEAT:
        out.v.val[1].occurrences = 7;
        out.v.val[1].truncated = 1;
        break;
    case FV_BAD_VERSION:
        out.hdr.version++;
        break;
    case FV_BAD_KIND:
        out.hdr.kind = AC_ELF_WORKER_KIND;
        break;
    case FV_BAD_MODE:
        out.hdr.mode ^= 3;
        break;
    case FV_BAD_RESERVED:
        out.hdr.reserved = 1;
        break;
    case FV_BAD_STATUS:
        out.hdr.status = AC_ENV_READ_ERROR + 1;
        break;
    case FV_ZERO_STATUS:
        FV_CLEAR_MATCHES();
        out.hdr.status = 0;
        break;
    case FV_ERR_ON_COMPLETE:
        out.hdr.err = EIO;
        break;
    case FV_ERR_ZERO:
    case FV_ERR_HUGE:
    case FV_ERR_EMSGSIZE:
    case FV_ERR_ENODATA:
        FV_CLEAR_MATCHES();
        out.hdr.status = AC_ENV_READ_ERROR;
        out.hdr.err = mode == FV_ERR_ZERO ? 0 : mode == FV_ERR_HUGE ? 4096 :
                      mode == FV_ERR_EMSGSIZE ? EMSGSIZE : ENODATA;
        break;
    case FV_FOUND_ON_EMPTY:
        out.hdr.status = AC_ENV_READ_EMPTY;
        break;
    case FV_FOUND_ON_ERROR:
        out.hdr.status = AC_ENV_READ_ERROR;
        out.hdr.err = EIO;
        break;
    case FV_BAD_FOUND:
        if (presence)
            out.p.found[1] = 2;
        else
            out.v.val[1].found = 2;
        break;
    case FV_PAST_NNAMES:
        if (presence)
            out.p.found[3] = 1;
        else
            out.v.val[3] = out.v.val[1];
        break;
    case FV_NO_NUL:
        memset(out.v.val[1].value, 'a', sizeof(out.v.val[1].value));
        break;
    case FV_ZERO_OCC:
        out.v.val[1].occurrences = 0;
        break;
    case FV_BAD_TRUNC:
        out.v.val[1].truncated = 2;
        break;
    case FV_ENTRY_RESERVED:
        out.v.val[1].reserved = 1;
        break;
    case FV_NOTFOUND_VALUE:
        out.v.val[0].value[9] = 'x';
        break;
    case FV_NOTFOUND_OCC:
        out.v.val[0].occurrences = 1;
        break;
    case FV_SHORT:
        len -= 8;
        break;
    case FV_OVERSIZE:
        len += 8;
        break;
    case FV_CLOSE:
        _exit(0);
    case FV_SILENT:
        /* Blocks until the parent closes its end. */
        _exit(read(sock, nm, sizeof(nm)) == 0 ? 0 : 5);
    }
#undef FV_CLEAR_MATCHES
    if (write(sock, &out, len) != (ssize_t)len)
        _exit(4);
    _exit(0);
}

static int run_fake_env(enum fake_env_mode mode, int presence, int env_fd,
                        struct ac_environ_query *q, int *err_out,
                        int *peer_ok)
{
    int sv[2], rc, wstatus = 0;
    pid_t pid;

    *peer_ok = 0;
    fake_env_queries(q);
    /* Results of an earlier use must not survive a failure. */
    q[0].found = q[1].found = q[2].found = 1;
    q[0].occurrences = 9;
    strcpy(q[0].value, "stale");
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) < 0)
        return -99;
    pid = fork();
    if (pid == 0) {
        close(sv[0]);
        fake_env_peer(sv[1], mode, presence);
    }
    close(sv[1]);
    if (pid < 0) {
        close(sv[0]);
        return -99;
    }
    errno = 0;
    rc = ac_env_worker_exchange(sv[0], env_fd, q, 3,
                                presence ? AC_ENV_PRESENCE : AC_ENV_VALUES);
    *err_out = errno;
    close(sv[0]);
    while (waitpid(pid, &wstatus, 0) < 0 && errno == EINTR)
        ;
    *peer_ok = WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0;
    return rc;
}

static int env_queries_empty(const struct ac_environ_query *q, unsigned int n)
{
    unsigned int i;

    for (i = 0; i < n; i++)
        if (q[i].found || q[i].truncated || q[i].occurrences ||
            q[i].value[0])
            return 0;
    return 1;
}

static void test_env_worker_exchange(void)
{
    static const struct {
        enum fake_env_mode mode;
        int values_only;
        const char *what;
    } bad[] = {
        { FV_BAD_VERSION, 0, "wrong version" },
        { FV_BAD_KIND, 0, "wrong kind" },
        { FV_BAD_MODE, 0, "the other mode" },
        { FV_BAD_RESERVED, 0, "a reserved header field set" },
        { FV_BAD_STATUS, 0, "an unknown status" },
        { FV_ZERO_STATUS, 0, "status zero" },
        { FV_ERR_ON_COMPLETE, 0, "an errno on a complete read" },
        { FV_ERR_ZERO, 0, "a read error without an errno" },
        { FV_ERR_HUGE, 0, "an errno out of range" },
        { FV_ERR_EMSGSIZE, 0, "EMSGSIZE as a read error" },
        { FV_ERR_ENODATA, 0, "ENODATA as a read error" },
        { FV_FOUND_ON_EMPTY, 0, "a match in an empty environ" },
        { FV_FOUND_ON_ERROR, 0, "a match after a read error" },
        { FV_BAD_FOUND, 0, "a found flag that is not 0 or 1" },
        { FV_PAST_NNAMES, 0, "a match past the requested names" },
        { FV_NO_NUL, 1, "an unterminated value" },
        { FV_ZERO_OCC, 1, "a match with no occurrence" },
        { FV_BAD_TRUNC, 1, "a truncated flag that is not 0 or 1" },
        { FV_ENTRY_RESERVED, 1, "a reserved entry field set" },
        { FV_NOTFOUND_VALUE, 1, "value bytes on a name not found" },
        { FV_NOTFOUND_OCC, 1, "occurrences on a name not found" },
    };
    struct ac_environ_query q[3];
    char longname[AC_MANIFEST_STR_LEN + 1], msg[160];
    int fd, rc, err = 0, ok = 0, presence, sv[2];
    size_t i;

    fd = open("/proc/self/exe", O_RDONLY | O_CLOEXEC);
    CHECK(fd >= 0, "open a regular file to hand the fake environ worker");
    if (fd < 0)
        return;

    rc = run_fake_env(FV_OK, 0, fd, q, &err, &ok);
    CHECK(ok, "environ request: descriptor, names and matching rules");
    CHECK(rc == 0 && !q[0].found && q[0].occurrences == 0 &&
          q[0].value[0] == '\0' && q[1].found && q[1].occurrences == 1 &&
          !q[1].truncated && strcmp(q[1].value, "/tmp/x.so") == 0 &&
          !q[2].found, "valid values reply fills exactly what was found");
    rc = run_fake_env(FV_REPEAT, 0, fd, q, &err, &ok);
    CHECK(rc == 0 && q[1].occurrences == 7 && q[1].truncated,
          "occurrence count and cut flag come back");
    rc = run_fake_env(FV_OK, 1, fd, q, &err, &ok);
    CHECK(rc == 0 && ok && !q[0].found && q[1].found && !q[2].found,
          "valid presence reply fills the found flags");

    for (presence = 0; presence < 2; presence++) {
        rc = run_fake_env(FV_TRUNC, presence, fd, q, &err, &ok);
        CHECK(rc == -1 && err == EMSGSIZE && q[1].found,
              "cut-off environ: -1/EMSGSIZE with its matches kept");
        rc = run_fake_env(FV_EMPTY, presence, fd, q, &err, &ok);
        CHECK(rc == -1 && err == ENODATA && env_queries_empty(q, 3),
              "empty environ: -1/ENODATA");
        rc = run_fake_env(FV_ERROR, presence, fd, q, &err, &ok);
        CHECK(rc == -1 && err == EACCES && env_queries_empty(q, 3),
              "read error in the worker: -1 with its errno");
        for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
            if (presence && bad[i].values_only)
                continue;
            rc = run_fake_env(bad[i].mode, presence, fd, q, &err, &ok);
            snprintf(msg, sizeof(msg), "%s reply with %s is a worker "
                     "failure with no results",
                     presence ? "presence" : "values", bad[i].what);
            CHECK(rc == -2 && err == EPROTO && ok &&
                  env_queries_empty(q, 3), msg);
        }
        /* Transport errors that share an errno with a content result. */
        rc = run_fake_env(FV_OVERSIZE, presence, fd, q, &err, &ok);
        CHECK(rc == -2 && err == EMSGSIZE && env_queries_empty(q, 3),
              "oversized reply is a worker failure, not a cut-off environ");
        rc = run_fake_env(FV_SHORT, presence, fd, q, &err, &ok);
        CHECK(rc == -2 && err == EIO && env_queries_empty(q, 3),
              "short reply is a worker failure");
        rc = run_fake_env(FV_CLOSE, presence, fd, q, &err, &ok);
        CHECK(rc == -2 && env_queries_empty(q, 3),
              "closing without a reply is a worker failure");
    }
    {
        struct timespec t0, t1;
        long ms;

        clock_gettime(CLOCK_MONOTONIC, &t0);
        rc = run_fake_env(FV_SILENT, 0, fd, q, &err, &ok);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        ms = (t1.tv_sec - t0.tv_sec) * 1000 +
             (t1.tv_nsec - t0.tv_nsec) / 1000000;
        CHECK(rc == -2 && ms >= AC_WORKER_TIMEOUT_MS - 50 &&
              ms < AC_WORKER_TIMEOUT_MS + 2000,
              "a silent worker is a failure at the shared deadline");
    }

    /* Requests the worker would refuse are not sent. */
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0) {
        static struct ac_environ_query many[AC_ENV_MAX_PRESENCE + 1];

        errno = 0;
        CHECK(ac_env_worker_exchange(sv[0], fd, q, 0, AC_ENV_VALUES) == -2 &&
              errno == EINVAL, "a request without names is refused");
        errno = 0;
        CHECK(ac_env_worker_exchange(sv[0], fd, many, AC_ENV_MAX_VALUES + 1,
                                     AC_ENV_VALUES) == -2 && errno == EINVAL,
              "too many names for a values request are refused");
        errno = 0;
        CHECK(ac_env_worker_exchange(sv[0], fd, many, AC_ENV_MAX_PRESENCE + 1,
                                     AC_ENV_PRESENCE) == -2 &&
              errno == EINVAL,
              "too many names for a presence request are refused");
        memset(longname, 'a', sizeof(longname) - 1);
        longname[sizeof(longname) - 1] = '\0';
        fake_env_queries(q);
        q[1].name = longname;
        errno = 0;
        CHECK(ac_env_worker_exchange(sv[0], fd, q, 3, AC_ENV_PRESENCE) == -2 &&
              errno == EINVAL, "an over-long name is refused, not cut");
        q[1].name = "";
        errno = 0;
        CHECK(ac_env_worker_exchange(sv[0], fd, q, 3, AC_ENV_PRESENCE) == -2 &&
              errno == EINVAL, "an empty name is refused");
        close(sv[0]);
        close(sv[1]);
    }
    close(fd);
}

/* The worker's side of the name packets, fed directly. */
static int recv_names_case(const void *pkt, size_t len, unsigned int nnames)
{
    static struct ac_env_wire_name names[AC_ENV_MAX_PRESENCE];
    static struct ac_environ_query vars[AC_ENV_MAX_PRESENCE];
    int sv[2], rc = -99;

    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) < 0)
        return rc;
    if (write(sv[0], pkt, len) == (ssize_t)len) {
        close(sv[0]);
        sv[0] = -1;
        rc = ac_env_worker_recv_names(sv[1], names, vars, nnames);
    }
    if (sv[0] >= 0)
        close(sv[0]);
    close(sv[1]);
    return rc;
}

static void test_env_worker_request(void)
{
    static struct ac_env_wire_name nm[AC_ENV_NAMES_PER_PACKET + 1];
    struct ac_env_wire_req in = {
        .version = AC_ENV_WORKER_VERSION, .kind = AC_ENV_WORKER_KIND,
        .mode = AC_ENV_VALUES, .nnames = AC_ENV_MAX_VALUES,
    }, t;
    unsigned int i;

    CHECK(ac_env_request_valid(&in), "worker accepts a full values request");
    t = in; t.version++;
    CHECK(!ac_env_request_valid(&t), "worker refuses another version");
    t = in; t.kind++;
    CHECK(!ac_env_request_valid(&t), "worker refuses another kind");
    t = in; t.mode = 0;
    CHECK(!ac_env_request_valid(&t), "worker refuses an unknown mode");
    t = in; t.reserved = 1;
    CHECK(!ac_env_request_valid(&t), "worker refuses a reserved bit");
    t = in; t.nnames = 0;
    CHECK(!ac_env_request_valid(&t), "worker refuses zero names");
    t = in; t.nnames++;
    CHECK(!ac_env_request_valid(&t), "worker refuses too many value names");
    t = in; t.mode = AC_ENV_PRESENCE; t.nnames = AC_ENV_MAX_PRESENCE;
    CHECK(ac_env_request_valid(&t), "worker accepts a full presence request");
    t.nnames++;
    CHECK(!ac_env_request_valid(&t),
          "worker refuses too many presence names");

    for (i = 0; i <= AC_ENV_NAMES_PER_PACKET; i++)
        snprintf(nm[i].name, sizeof(nm[i].name), "N%u", i);
    CHECK(recv_names_case(nm, 2 * sizeof(nm[0]), 2) == 0,
          "name packet of the right size is accepted");
    CHECK(recv_names_case(nm, sizeof(nm[0]), 2) == -1,
          "short name packet is refused");
    CHECK(recv_names_case(nm, 2 * sizeof(nm[0]), 1) == -1,
          "name packet with an extra name is refused");
    CHECK(recv_names_case(nm, sizeof(nm), AC_ENV_NAMES_PER_PACKET) == -1,
          "name packet longer than the largest one is refused, not cut");
    CHECK(recv_names_case(nm, AC_ENV_NAMES_PER_PACKET * sizeof(nm[0]),
                          AC_ENV_NAMES_PER_PACKET + 1) == -1,
          "missing last name packet is refused");
    nm[0].rule = AC_ENV_RULE_COLLECT + 1;
    CHECK(recv_names_case(nm, sizeof(nm[0]), 1) == -1,
          "unknown matching rule is refused");
    nm[0].rule = 0;
    nm[0].name[0] = '\0';
    CHECK(recv_names_case(nm, sizeof(nm[0]), 1) == -1,
          "empty name is refused");
    memset(nm[0].name, 'a', sizeof(nm[0].name));
    CHECK(recv_names_case(nm, sizeof(nm[0]), 1) == -1,
          "unterminated name is refused");
}

/* The indexed lookup and the plain linear one (used past
 * AC_ENVIRON_INDEX_MAX keys) agree on random small-alphabet environs,
 * where '=' in names, prefixes, duplicates and empty entries are common. */
static void test_environ_index_matches_linear(void)
{
    static struct ac_environ_query a[24], b[AC_ENVIRON_INDEX_MAX + 1];
    static const char alphabet[] = "AB=\0";
    char names[24][5], env[257];
    unsigned int seed = 163, round, i, k, matched = 0;
    int same = 1;

    for (round = 0; round < 20000 && same; round++) {
        memset(a, 0, sizeof(a));
        memset(b, 0, sizeof(b));
        for (i = 0; i < 24; i++) {
            unsigned int len = 1 + (unsigned int)rand_r(&seed) % 4;

            for (k = 0; k < len; k++)
                names[i][k] = alphabet[rand_r(&seed) % 3];
            names[i][len] = '\0';
            a[i].name = names[i];
            a[i].last_wins = rand_r(&seed) % 3 == 0;
            a[i].collect_all = !a[i].last_wins && rand_r(&seed) % 2;
            b[i] = a[i];
        }
        for (; i <= AC_ENVIRON_INDEX_MAX; i++)
            b[i].name = "unused";
        for (k = 0; k < sizeof(env) - 1; k++)
            env[k] = alphabet[rand_r(&seed) % 4];
        env[k] = '\0';
        ac_parse_environ_buf(env, k, a, 24);
        ac_parse_environ_buf(env, k, b, AC_ENVIRON_INDEX_MAX + 1);
        for (i = 0; i < 24 && same; i++) {
            matched += a[i].found != 0;
            same = a[i].found == b[i].found &&
                   a[i].occurrences == b[i].occurrences &&
                   a[i].truncated == b[i].truncated &&
                   strcmp(a[i].value, b[i].value) == 0;
        }
    }
    CHECK(same && matched > 1000,
          "indexed environ lookup equals the linear one on random input");
}

/* When may a worker be given a private environ? */
static void test_env_worker_gate(void)
{
    struct stat st;

    memset(&st, 0, sizeof(st));
    st.st_mode = S_IFREG | 0711;
    CHECK(ac_env_exe_unreadable(&st, 0), "root-owned 0711 is unreadable");
    CHECK(!ac_env_exe_unreadable(&st, 1), "an access ACL counts as readable");
    st.st_mode = S_IFREG | 0755;
    CHECK(!ac_env_exe_unreadable(&st, 0), "0755 is readable");
    st.st_mode = S_IFREG | 0750;
    CHECK(ac_env_exe_unreadable(&st, 0), "0750 with another group is not");
    st.st_gid = AC_WORKER_GID;
    CHECK(!ac_env_exe_unreadable(&st, 0),
          "group-readable by the worker's group is readable");
    st.st_mode = S_IFREG | 0711;
    CHECK(ac_env_exe_unreadable(&st, 0),
          "the worker's group without the read bit is unreadable");
    st.st_uid = AC_WORKER_UID;
    CHECK(!ac_env_exe_unreadable(&st, 0),
          "a binary owned by the worker uid counts as readable");

    CHECK(ac_env_untraceable(1, 1, 0) && ac_env_untraceable(2, -1, 0) &&
          ac_env_untraceable(3, 0, 0), "Yama 1 or higher is enough");
    CHECK(!ac_env_untraceable(0, 0, 0) && !ac_env_untraceable(-1, 2, 0),
          "readable binary without Yama is traceable");
    CHECK(ac_env_untraceable(0, 0, 1) && ac_env_untraceable(-1, 2, 1),
          "unreadable binary is enough while suid_dumpable is not 1");
    CHECK(!ac_env_untraceable(0, 1, 1),
          "unreadable binary with suid_dumpable 1 is traceable");
    CHECK(!ac_env_untraceable(0, -1, 1),
          "unreadable suid_dumpable counts as not safe");
}

/* Injected worker and host check for the router tests. */
static int g_fake_env_rc, g_fake_env_err, g_fake_env_calls;
static int g_fake_env_fail_first, g_fake_env_stop, g_fake_env_untraceable;
static int g_fake_env_gate_calls;

static int fake_env_worker(int fd, struct ac_environ_query *vars,
                           unsigned int nvars, enum ac_env_mode mode)
{
    (void)mode;
    ac_environ_reset_results(vars, nvars);
    g_fake_env_calls++;
    if (g_fake_env_stop) {
        g_stop = 1;
        errno = EINTR;
        return -2;
    }
    if (g_fake_env_calls <= g_fake_env_fail_first) {
        errno = EMSGSIZE;       /* means "cut-off environ" only after -1 */
        /* What a worker that got part-way leaves behind. */
        (void)lseek(fd, 5, SEEK_SET);
        return -2;
    }
    if (g_fake_env_rc == 0)
        vars[0].found = 1;
    errno = g_fake_env_err;
    return g_fake_env_rc;
}

static int fake_env_gate(void)
{
    g_fake_env_gate_calls++;
    return g_fake_env_untraceable;
}

static int env_route(int pid, int fd, struct ac_environ_query *q)
{
    memset(q, 0, sizeof(*q));
    q->name = "FV_REAL";
    return ac_environ_fd_routed(pid, fd, q, 1, AC_ENV_VALUES);
}

static void env_router_reset(int fail_first)
{
    memset(&g_env_privsep_policy, 0, sizeof(g_env_privsep_policy));
    memset(&g_env_pass, 0, sizeof(g_env_pass));
    memset(g_env_resume, 0, sizeof(g_env_resume));
    g_fake_env_rc = 0;
    g_fake_env_err = 0;
    g_fake_env_calls = 0;
    g_fake_env_stop = 0;
    g_fake_env_fail_first = fail_first;
    g_fake_env_untraceable = 1;
    g_env_traceable_logged = 0;
}

/* One pass over pids 100, 200, ... */
static int env_policy_pass(enum ac_env_user user, int fd, int npids,
                           struct ac_environ_query *q)
{
    int i, rc = -9;

    ac_env_pass_begin(user);
    for (i = 1; i <= npids; i++)
        rc = env_route(100 * i, fd, q);
    ac_env_pass_end();
    return rc;
}

static int g_env_log_lines;
static void count_env_log_line(void)
{
    g_env_log_lines++;
}

static void test_env_router_policy(void)
{
    const char *saved_env = getenv(AC_PRIVSEP_ENV);
    char *saved_copy = saved_env ? strdup(saved_env) : NULL;
    static const char content[] = "A=1\0FV_REAL=in-process\0";
    struct ac_environ_query q;
    struct ac_prot_list pl;
    unsigned int p;
    int fd, rc, r2;

    fd = memfd_create("ac_env_policy_test", MFD_CLOEXEC);
    if (fd < 0 ||
        write(fd, content, sizeof(content) - 1) != (ssize_t)sizeof(content) - 1) {
        CHECK(0, "create the environ stand-in");
        free(saved_copy);
        return;
    }
    memset(&pl, 0, sizeof(pl));
    pl.count = 6;
    for (p = 0; p < pl.count; p++)
        pl.items[p].pid = 100 * (int)(p + 1);
    unsetenv(AC_PRIVSEP_ENV);
    g_privsep_mode = AC_PRIVSEP_MODE_SPLIT;
    g_env_worker_read_fn = fake_env_worker;
    g_env_untraceable_fn = fake_env_gate;

    /* One-shot. */
    env_router_reset(1);
    rc = env_route(100, fd, &q);
    CHECK(rc == -2 && errno == EMSGSIZE && !q.found &&
          g_env_privsep_policy.consecutive_failures == 0,
          "one-shot environ worker failure: -2, policy untouched");

    /* Fallback after three failed passes, shared by the three users. */
    env_router_reset(1000);
    rc = env_policy_pass(AC_ENV_USER_LD, fd, 2, &q);
    CHECK(rc == -2 && g_fake_env_calls == 2 &&
          g_env_privsep_policy.consecutive_failures == 1,
          "failed environ pass: each process tried, one policy step");
    rc = env_policy_pass(AC_ENV_USER_VK, fd, 1, &q);
    CHECK(rc == -2 && g_env_privsep_policy.consecutive_failures == 2 &&
          !g_env_privsep_policy.fallback_active,
          "a failed pass of another kind continues the same count");
    g_fake_env_calls = 0;
    rc = env_policy_pass(AC_ENV_USER_IMPLICIT, fd, 2, &q);
    CHECK(rc == 0 && q.found && strcmp(q.value, "in-process") == 0 &&
          g_fake_env_calls == 1 && g_env_privsep_policy.fallback_active,
          "third failed pass parses in-process, from the start of the file");
    CHECK(g_privsep_policy.consecutive_failures == 0 &&
          g_elf_privsep_policy.consecutive_failures == 0,
          "environ failures leave the Vulkan and ELF policies alone");
    g_fake_env_fail_first = 0;
    rc = env_policy_pass(AC_ENV_USER_LD, fd, 1, &q);
    CHECK(rc == 0 && q.value[0] == '\0' &&
          g_env_privsep_policy.consecutive_failures == 0 &&
          !g_env_privsep_policy.fallback_active,
          "a pass with a good exchange restores the worker");

    /* A content result is a healthy exchange; an empty pass is nothing. */
    env_router_reset(0);
    g_env_privsep_policy.consecutive_failures = 2;
    (void)env_policy_pass(AC_ENV_USER_LD, fd, 0, &q);
    CHECK(g_env_privsep_policy.consecutive_failures == 2,
          "a pass without an exchange keeps the failure count");
    g_fake_env_rc = -1;
    g_fake_env_err = ENODATA;
    rc = env_policy_pass(AC_ENV_USER_LD, fd, 1, &q);
    CHECK(rc == -1 && errno == ENODATA &&
          g_env_privsep_policy.consecutive_failures == 0,
          "an empty environ counts as a healthy exchange");

    /* Same process twice in a pass: not retried after a failure. */
    env_router_reset(1);
    ac_env_pass_begin(AC_ENV_USER_IMPLICIT);
    rc = env_route(100, fd, &q);
    r2 = env_route(100, fd, &q);
    CHECK(rc == -2 && r2 == -2 && errno == ECANCELED && g_fake_env_calls == 1,
          "a failed process is not tried again in the same pass");
    rc = env_route(200, fd, &q);
    ac_env_pass_end();
    CHECK(rc == 0 && g_fake_env_calls == 2,
          "other processes in the pass still use the worker");

    /* The cap, and where the next pass of each kind starts. */
    env_router_reset(1000);
    rc = env_policy_pass(AC_ENV_USER_LD, fd, 6, &q);
    CHECK(rc == -2 && g_fake_env_calls == AC_ENV_PASS_MAX_FAILURES,
          "an environ pass stops trying after three failures");
    ac_env_pass_begin(AC_ENV_USER_VK);
    CHECK(ac_env_pass_start(&pl) == 0,
          "another kind of pass keeps its own starting point");
    ac_env_pass_begin(AC_ENV_USER_LD);
    CHECK(ac_env_pass_start(&pl) == 3,
          "the next pass starts at the first skipped process");
    pl.items[3].pid = 999;
    CHECK(ac_env_pass_start(&pl) == 4,
          "first skipped process gone: starts at the next one");
    pl.items[3].pid = 400;
    g_env_privsep_policy.consecutive_failures = 2;
    g_fake_env_fail_first = 0;
    (void)env_route(400, fd, &q);
    g_stop = 1;
    ac_env_pass_end();
    g_stop = 0;
    ac_env_pass_begin(AC_ENV_USER_LD);
    CHECK(ac_env_pass_start(&pl) == 3 &&
          g_env_privsep_policy.consecutive_failures == 2,
          "a pass ended by shutdown changes nothing");
    ac_env_pass_end();

    /* Shutdown. */
    env_router_reset(0);
    g_stop = 1;
    rc = env_route(100, fd, &q);
    g_stop = 0;
    CHECK(rc == -2 && g_fake_env_calls == 0,
          "shutdown requested: no environ worker exchange starts");
    env_router_reset(0);
    g_env_privsep_policy.consecutive_failures = 2;
    g_fake_env_stop = 1;
    rc = env_policy_pass(AC_ENV_USER_LD, fd, 1, &q);
    g_stop = 0;
    CHECK(rc == -2 && g_fake_env_calls == 1 &&
          g_env_privsep_policy.consecutive_failures == 2 &&
          !g_env_privsep_policy.fallback_active,
          "SIGTERM mid-exchange: no fallback parse, policy unchanged");
    env_router_reset(1000);
    g_env_privsep_policy.consecutive_failures = 2;
    ac_env_pass_begin(AC_ENV_USER_LD);
    g_test_syslog_hook = stop_while_logging;
    rc = env_route(100, fd, &q);
    g_test_syslog_hook = NULL;
    ac_env_pass_end();
    CHECK(g_stop && rc == -2, "SIGTERM while logging the failure: no "
          "fallback parse starts");
    g_stop = 0;

    /* Host that lets workers be traced. */
    env_router_reset(0);
    g_env_privsep_policy.consecutive_failures = 1;
    g_fake_env_untraceable = 0;
    g_env_log_lines = 0;
    g_test_syslog_hook = count_env_log_line;
    rc = env_policy_pass(AC_ENV_USER_LD, fd, 2, &q);
    CHECK(rc == 0 && strcmp(q.value, "in-process") == 0 &&
          g_fake_env_calls == 0 &&
          g_env_privsep_policy.consecutive_failures == 1,
          "traceable host, auto: in-process parse, no failure counted");
    CHECK(g_env_log_lines == 1, "traceable host is logged once");
    setenv(AC_PRIVSEP_ENV, "required", 1);
    rc = env_policy_pass(AC_ENV_USER_LD, fd, 1, &q);
    CHECK(rc == -2 && !q.found && g_fake_env_calls == 0 &&
          g_env_privsep_policy.consecutive_failures == 1,
          "traceable host, required: inconclusive, no failure counted");
    g_fake_env_untraceable = 1;
    rc = env_policy_pass(AC_ENV_USER_LD, fd, 1, &q);
    CHECK(rc == 0 && g_fake_env_calls == 1,
          "host no longer traceable: the worker is used again");
    g_fake_env_gate_calls = 0;
    (void)env_policy_pass(AC_ENV_USER_LD, fd, 3, &q);
    CHECK(g_fake_env_gate_calls == 3,
          "the host is checked before every exchange");
    g_test_syslog_hook = NULL;

    /* Required never falls back. */
    env_router_reset(1000);
    for (p = 0; p < 4; p++)
        rc = env_policy_pass(AC_ENV_USER_LD, fd, 1, &q);
    CHECK(rc == -2 && g_env_privsep_policy.consecutive_failures == 4 &&
          !g_env_privsep_policy.fallback_active,
          "required: environ worker failures never fall back");
    unsetenv(AC_PRIVSEP_ENV);

    env_router_reset(0);
    g_privsep_mode = AC_PRIVSEP_MODE_MONOLITHIC;
    rc = env_route(100, fd, &q);
    CHECK(rc == 0 && g_fake_env_calls == 0 &&
          strcmp(q.value, "in-process") == 0,
          "monolithic mode never calls the environ worker");

    env_router_reset(0);
    g_env_worker_read_fn = ac_env_worker_read;
    g_env_untraceable_fn = ac_env_worker_untraceable;
    ac_privsep_reset_for_test();
    if (saved_copy)
        setenv(AC_PRIVSEP_ENV, saved_copy, 1);
    free(saved_copy);
    close(fd);
}

/* The real periodic passes and one-shot checks over two live children,
 * with an injected worker. */
static pid_t g_env_child[2];
static unsigned long long g_env_child_start[2];
static int g_env_reuse_second, g_env_worker_mode;
static ino_t g_env_seen[8];
static int g_env_nseen;

static int fake_env_list_ioctl(unsigned long req, void *arg)
{
    struct ac_prot_list *pl = arg;

    if (req != AC_IOCTL_LIST_PROTECTED) {
        errno = ENOTTY;
        return -1;
    }
    pl->count = 2;
    pl->items[0].pid = g_env_child[0];
    pl->items[1].pid = g_env_child[1];
    return 0;
}

static int fake_env_start_time(int pid, unsigned long long *out)
{
    int i = pid == g_env_child[1];

    if (pid != g_env_child[0] && pid != g_env_child[1])
        return -1;
    *out = g_env_child_start[i];
    return *out ? 0 : -1;
}

static int fake_env_pass_worker(int fd, struct ac_environ_query *vars,
                                unsigned int nvars, enum ac_env_mode mode)
{
    struct stat st;

    (void)mode;
    ac_environ_reset_results(vars, nvars);
    if (fstat(fd, &st) == 0 && g_env_nseen < 8)
        g_env_seen[g_env_nseen++] = st.st_ino;
    if (g_env_reuse_second)
        g_env_child_start[1] = 777;
    if (g_env_worker_mode == 0) {       /* finds the first variable */
        vars[0].found = 1;
        vars[0].occurrences = 1;
        strcpy(vars[0].value, "/tmp/x.so");
        return 0;
    }
    if (g_env_worker_mode == 2)
        g_stop = 1;
    errno = EMSGSIZE;
    return -2;
}

static void env_periodic_case(int vk, int mode, int reuse,
                              unsigned long long second_start)
{
    env_router_reset(0);
    memset(g_preload_warned, 0, sizeof(g_preload_warned));
    memset(g_vklayer_warned, 0, sizeof(g_vklayer_warned));
    g_env_child_start[0] = 111;
    g_env_child_start[1] = second_start;
    g_env_reuse_second = reuse;
    g_env_worker_mode = mode;
    g_env_nseen = 0;
    if (vk)
        check_vk_layers_periodic();
    else
        check_ld_preload_periodic();
}

static void test_env_periodic_passes(void)
{
    int i, vk;

    for (i = 0; i < 2; i++) {
        g_env_child[i] = fork();
        if (g_env_child[i] == 0) {
            pause();
            _exit(0);
        }
    }
    if (g_env_child[0] < 0 || g_env_child[1] < 0) {
        CHECK(0, "fork children for the periodic environ passes");
        goto out;
    }
    unsetenv(AC_PRIVSEP_ENV);
    g_privsep_mode = AC_PRIVSEP_MODE_SPLIT;
    g_env_worker_read_fn = fake_env_pass_worker;
    g_env_untraceable_fn = fake_env_gate;
    g_test_ioctl = fake_env_list_ioctl;
    ac_set_start_time_reader(fake_env_start_time);

    for (vk = 0; vk < 2; vk++) {
        int (*warned)(int) = vk ? vklayer_already_warned
                                : preload_already_warned;

        env_periodic_case(vk, 0, 0, 222);
        CHECK(g_env_nseen == 2 && warned(g_env_child[0]) &&
              warned(g_env_child[1]),
              "periodic environ pass reports each process, one worker each");
        env_periodic_case(vk, 1, 0, 222);
        CHECK(g_env_nseen == 2 && !warned(g_env_child[0]) &&
              !warned(g_env_child[1]) &&
              g_env_privsep_policy.consecutive_failures == 1,
              "worker failure with EMSGSIZE is no cut-off report: retried "
              "next pass");
        env_periodic_case(vk, 0, 1, 222);
        CHECK(g_env_nseen == 1 && warned(g_env_child[0]) &&
              !warned(g_env_child[1]),
              "pid reused while an earlier process was checked is refused");
        env_periodic_case(vk, 0, 0, 0);
        CHECK(g_env_nseen == 1 && !warned(g_env_child[1]),
              "a listed process that is already gone is skipped");
        env_periodic_case(vk, 2, 0, 222);
        CHECK(g_stop && g_env_nseen == 1,
              "shutdown ends the periodic environ pass");
        g_stop = 0;
    }
    ac_set_start_time_reader(NULL);
    env_router_reset(0);
    g_env_worker_mode = 1;
    g_env_reuse_second = 0;
    CHECK(check_ld_preload(g_env_child[0]) == -1 &&
          check_vk_layer_env(g_env_child[0]) == -1,
          "one-shot environ checks are inconclusive when the worker fails");

out:
    memset(g_preload_warned, 0, sizeof(g_preload_warned));
    memset(g_vklayer_warned, 0, sizeof(g_vklayer_warned));
    env_router_reset(0);
    g_test_ioctl = NULL;
    ac_set_start_time_reader(NULL);
    g_env_worker_read_fn = ac_env_worker_read;
    g_env_untraceable_fn = ac_env_worker_untraceable;
    ac_privsep_reset_for_test();
    for (i = 0; i < 2; i++)
        if (g_env_child[i] > 0) {
            kill(g_env_child[i], SIGKILL);
            while (waitpid(g_env_child[i], NULL, 0) < 0 && errno == EINTR)
                ;
        }
}

/* ---- The render-hook check, on a library mapped into a child. ---- */

#define ELF_SYMBOL "eglSwapBuffers"

/* The code is at one place in the file and at another in memory, as lld and
 * mold lay libraries out. Multiples of the page size. */
#define ELF_TEXT_OFF  0x10000
#define ELF_TEXT_ADDR 0x30000
#define ELF_TEXT_LEN  0x30000
#define ELF_SYM_TEXT  0x10234           /* in the middle page(s) of the text */
#define ELF_SYM_OFF   (ELF_TEXT_OFF + ELF_SYM_TEXT)
#define ELF_SYM_ADDR  (ELF_TEXT_ADDR + ELF_SYM_TEXT)

/* A file with just enough in it for elf_find_symbol_offset(). */
struct tiny_elf {
    Elf64_Ehdr eh;
    Elf64_Shdr sh[4];           /* null, .dynsym, .dynstr, .shstrtab */
    Elf64_Phdr ph[2];
    Elf64_Sym sym[2];
    char dynstr[32];
    char shstrtab[32];
};

static void tiny_elf_init(struct tiny_elf *e)
{
    memset(e, 0, sizeof(*e));
    memcpy(e->eh.e_ident, ELFMAG, SELFMAG);
    e->eh.e_ident[EI_CLASS] = ELFCLASS64;
    e->eh.e_ident[EI_DATA] = ELFDATA2LSB;
    e->eh.e_shentsize = sizeof(Elf64_Shdr);
    e->eh.e_shnum = 4;
    e->eh.e_shstrndx = 3;
    e->eh.e_shoff = offsetof(struct tiny_elf, sh);
    e->eh.e_phentsize = sizeof(Elf64_Phdr);
    e->eh.e_phnum = 2;
    e->eh.e_phoff = offsetof(struct tiny_elf, ph);
    e->ph[0].p_type = PT_LOAD;
    e->ph[0].p_flags = PF_R;
    e->ph[0].p_filesz = ELF_TEXT_OFF;
    e->ph[1].p_type = PT_LOAD;
    e->ph[1].p_flags = PF_R | PF_X;
    e->ph[1].p_offset = ELF_TEXT_OFF;
    e->ph[1].p_vaddr = ELF_TEXT_ADDR;
    e->ph[1].p_filesz = ELF_TEXT_LEN;
    memcpy(e->shstrtab, "\0.dynsym\0.dynstr", 17);
    strcpy(e->dynstr + 1, ELF_SYMBOL);
    e->sh[1].sh_name = 1;
    e->sh[1].sh_type = SHT_DYNSYM;
    e->sh[1].sh_offset = offsetof(struct tiny_elf, sym);
    e->sh[1].sh_size = sizeof(e->sym);
    e->sh[1].sh_entsize = sizeof(Elf64_Sym);
    e->sh[2].sh_name = 9;
    e->sh[2].sh_type = SHT_STRTAB;
    e->sh[2].sh_offset = offsetof(struct tiny_elf, dynstr);
    e->sh[2].sh_size = sizeof(e->dynstr);
    e->sh[3].sh_type = SHT_STRTAB;
    e->sh[3].sh_offset = offsetof(struct tiny_elf, shstrtab);
    e->sh[3].sh_size = sizeof(e->shstrtab);
    e->sym[1].st_name = 1;
    e->sym[1].st_value = ELF_SYM_ADDR;
    e->sym[1].st_size = 17;
}

/* An open memory file holding buf[0..len), extended with zeros to `size`. */
static int elf_file(const void *buf, size_t len, off_t size)
{
    int fd = memfd_create("ac_elf", MFD_CLOEXEC);

    if (fd >= 0 && (write(fd, buf, len) != (ssize_t)len ||
                    (size > (off_t)len && ftruncate(fd, size) != 0))) {
        close(fd);
        return -1;
    }
    return fd;
}

static int elf_lookup(const void *buf, size_t len)
{
    struct ac_elf_loc loc;
    uint64_t size;
    int fd = elf_file(buf, len, 0), rc;

    if (fd < 0)
        return -99;
    rc = elf_find_symbol_offset(fd, ELF_SYMBOL, &loc, &size);
    close(fd);
    return rc;
}

/* Where a symbol's code is in the file, by the program headers. */
static void test_elf_translation(void)
{
    struct ac_elf_loc loc = { 0 };
    struct tiny_elf e;
    uint64_t size = 0;
    int fd;

    tiny_elf_init(&e);
    fd = elf_file(&e, sizeof(e), 0);
    CHECK(fd >= 0 && elf_find_symbol_offset(fd, ELF_SYMBOL, &loc, &size) == 0 &&
          loc.file_off == ELF_SYM_OFF && loc.seg_off == ELF_TEXT_OFF &&
          loc.seg_end == ELF_TEXT_OFF + ELF_TEXT_LEN && size == 17,
          "a symbol's address is translated to its place in the file");
    CHECK(loc.nloads == 2 && loc.load[0].off == 0 &&
          loc.load[0].end == ELF_TEXT_OFF &&
          loc.load[0].shift == (uint64_t)ELF_TEXT_OFF - ELF_TEXT_ADDR &&
          loc.load[1].off == ELF_TEXT_OFF && loc.load[1].shift == 0 &&
          loc.load[1].end == ELF_TEXT_OFF + ELF_TEXT_LEN,
          "and its segments are listed, with their distance from its own");
    close(fd);

    /* One segment for the code and the rest for data. */
    {
        struct {
            struct tiny_elf e;
            Elf64_Phdr ph[AC_ELF_MAX_LOADS + 1];
        } many;
        int i;

        tiny_elf_init(&many.e);
        many.e.eh.e_phoff = sizeof(many.e);
        for (i = 0; i <= AC_ELF_MAX_LOADS; i++)
            many.ph[i] = many.e.ph[i == 0];
        many.e.eh.e_phnum = AC_ELF_MAX_LOADS;
        CHECK(elf_lookup(&many, sizeof(many)) == 0,
              "one in a file with as many loaded segments as fit is found");
        many.e.eh.e_phnum++;
        CHECK(elf_lookup(&many, sizeof(many)) == -1,
              "but not with one more");
    }
}

#define HOOK_MAX_VMAS 512

static char hook_dir[PATH_MAX];         /* the libraries, and the links below */
static int hook_lib_fd = -1;            /* the real library */
static struct ac_vma_info hook_vmas[HOOK_MAX_VMAS];
static unsigned int hook_n_vmas;
static int hook_truncated;              /* report a cut-off snapshot */
static unsigned int hook_get_fails_at;  /* a SCAN_GET index, or 0 */
static char hook_sub[160] = "";         /* where the libraries are, in hook_dir:
                                         * nothing, or a name and a slash */
static const char *hook_lib = "libEGL.so.1";    /* the library's file name */
static int hook_no_long_links;          /* long paths can't be read */
static char hook_path[AC_VMA_PATH];     /* the library's, as reported */

/* map_files needs CAP_SYS_ADMIN, which this test doesn't have. A directory of
 * links in its form stands in for it. The library is linked by descriptor, as
 * its path may name another file by now, unless its path is too long for the
 * module, when the daemon needs it. */
static void hook_link(int pid, const struct ac_vma_info *vi, const char *path)
{
    char link[PATH_MAX + 128], target[PATH_MAX + 32];
    int is_long = strlen(path) >= AC_VMA_PATH;
    struct stat st;

    if (!is_long && hook_lib_fd >= 0 && fstat(hook_lib_fd, &st) == 0 &&
        st.st_ino == vi->inode)
        snprintf(target, sizeof(target), "/proc/self/fd/%d", hook_lib_fd);
    else
        snprintf(target, sizeof(target), "%s", path);
    snprintf(link, sizeof(link), "%s/%d/map_files/%llx-%llx", hook_dir, pid,
             vi->start, vi->end);
    unlink(link);
    if (is_long && hook_no_long_links)
        return;
    if (symlink(target, link) != 0)
        perror("symlink");
}

/* What the module reports, from /proc/<pid>/maps. */
static int hook_snapshot(int pid)
{
    char path[PATH_MAX + 64], line[PATH_MAX + 128];
    FILE *f;

    snprintf(path, sizeof(path), "%s/%d", hook_dir, pid);
    mkdir(path, 0700);
    snprintf(path, sizeof(path), "%s/%d/map_files", hook_dir, pid);
    mkdir(path, 0700);
    hook_n_vmas = 0;
    snprintf(path, sizeof(path), "/proc/%d/maps", pid);
    f = fopen(path, "r");
    if (!f)
        return -1;
    while (hook_n_vmas < HOOK_MAX_VMAS && fgets(line, sizeof(line), f)) {
        struct ac_vma_info *vi = &hook_vmas[hook_n_vmas++];
        char perms[8];
        int at = 0;

        memset(vi, 0, sizeof(*vi));
        line[strcspn(line, "\n")] = '\0';
        if (sscanf(line, "%llx-%llx %7s %llx %*s %llu %n", &vi->start,
                   &vi->end, perms, &vi->offset, &vi->inode, &at) < 5) {
            fclose(f);
            return -1;
        }
        if (perms[1] == 'w')
            vi->flags |= AC_VM_WRITE;
        if (perms[2] == 'x')
            vi->flags |= AC_VM_EXEC;
        if (line[at] == '/') {
            vi->is_file = 1;
            snprintf(vi->path, sizeof(vi->path), "%.*s",
                     (int)sizeof(vi->path) - 1, line + at);
            hook_link(pid, vi, line + at);
        }
    }
    fclose(f);
    return 0;
}

static int hook_ioctl(unsigned long req, void *arg)
{
    if (req == AC_IOCTL_SCAN_BEGIN) {
        struct ac_scan_begin *b = arg;

        if (hook_snapshot(b->pid) != 0 ||
            ac_proc_start_time(b->pid, &b->starttime) != 0)
            return -1;
        b->n_vmas = hook_n_vmas;
        b->truncated = (unsigned int)hook_truncated;
        return 0;
    }
    if (req == AC_IOCTL_SCAN_GET) {
        struct ac_scan_get *g = arg;

        if (g->index < hook_n_vmas &&
            (!hook_get_fails_at || g->index < hook_get_fails_at)) {
            g->vma = hook_vmas[g->index];
            return 0;
        }
        errno = EINVAL;
        return -1;
    }
    if (req == AC_IOCTL_SCAN_END)
        return 0;
    errno = ENOTTY;
    return -1;
}

/* What the child does with the library. */
#define HOOK_PATCH      0x0001          /* change the function */
#define HOOK_DECOY_RO   0x0002          /* a clean copy, mapped lower */
#define HOOK_DECOY_X    0x0004          /* the same, executable */
#define HOOK_DECOY_EVIL 0x0008          /* the same, of libEGL.so.evil */
#define HOOK_ANON       0x0010          /* its page is an anonymous copy */
#define HOOK_STRAY      0x0020          /* one other page elsewhere, next to
                                         * memory that isn't the library's */
#define HOOK_FLOOD      0x0040          /* more mappings than are tracked */
#define HOOK_NO_LIB     0x0080          /* only decoys */
#define HOOK_DELETED    0x0100          /* the file is unlinked */
#define HOOK_REPLACED   0x0200          /* its path has the patched file */
#define HOOK_STRAY_LEFT 0x0800          /* as HOOK_STRAY, with the text's first
                                         * page before the other memory */
#define HOOK_COPY_NEXT  0x1000          /* a clean executable copy on the other
                                         * side of that memory */
#define HOOK_HEADER     0x2000          /* the file's first segment too, in its
                                         * place, with memory up to the text */
#define HOOK_HEADER_OFF 0x4000          /* the same, one page too low */
#define HOOK_ANON_START 0x8000          /* the text's first page is anonymous */

static unsigned char *hook_map_text(unsigned char *at, int fd, int prot)
{
    unsigned char *p = mmap(at, ELF_TEXT_LEN, prot, MAP_PRIVATE | MAP_FIXED,
                            fd, ELF_TEXT_OFF);

    return p == MAP_FAILED ? NULL : p;
}

/* Returns 0 once the address space is as `what` says. */
static int hook_child_setup(int what, int fd, int evil_fd)
{
    const size_t page = 0x10000;        /* the largest there is */
    unsigned char *area, *text, *code;
    int i;

    /* Room for everything, with gaps in between. */
    area = mmap(NULL, 0x1000000, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (area == MAP_FAILED)
        return -1;
    area = (unsigned char *)(((uintptr_t)area + page) & ~(uintptr_t)(page - 1));
    if ((what & HOOK_DECOY_RO) && !hook_map_text(area, fd, PROT_READ))
        return -1;
    if ((what & HOOK_DECOY_X) &&
        !hook_map_text(area + 0x40000, fd, PROT_READ | PROT_EXEC))
        return -1;
    if ((what & HOOK_DECOY_EVIL) &&
        !hook_map_text(area + 0x80000, evil_fd, PROT_READ | PROT_EXEC))
        return -1;
    for (i = 0; (what & HOOK_FLOOD) && i <= AC_RENDER_MAX_MAPS; i++)
        if (!hook_map_text(area + 0x200000 + i * 0x40000, fd,
                           PROT_READ | PROT_EXEC))
            return -1;
    if (what & (HOOK_STRAY | HOOK_STRAY_LEFT)) {
        /* One page of the text, and next to it, where that page says the
         * function is, something else. Then a gap, or a whole copy. */
        unsigned char *other = area + 0x100000;
        int left = (what & HOOK_STRAY_LEFT) != 0;

        if (mmap(other, page, PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == MAP_FAILED)
            return -1;
        memset(other, 0xcc, page);
        if (mmap(left ? other - page : other + page, page,
                 PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_FIXED, fd,
                 ELF_TEXT_OFF + (left ? 0 : 2 * page)) == MAP_FAILED)
            return -1;
        if ((what & HOOK_COPY_NEXT) &&
            !hook_map_text(left ? other + page : other - ELF_TEXT_LEN, fd,
                           PROT_READ | PROT_EXEC))
            return -1;
    }
    if (what & HOOK_NO_LIB)
        return 0;
    text = hook_map_text(area + 0x800000, fd, PROT_READ | PROT_EXEC);
    if (!text)
        return -1;
    code = text + ELF_SYM_TEXT;
    if (what & (HOOK_HEADER | HOOK_HEADER_OFF)) {
        /* The rest up to the text stays as it is: memory without access. */
        unsigned char *at = text - ELF_TEXT_ADDR;

        if (what & HOOK_HEADER_OFF)
            at -= page;
        if (mmap(at, ELF_TEXT_OFF, PROT_READ, MAP_PRIVATE | MAP_FIXED, fd,
                 0) == MAP_FAILED)
            return -1;
    }
    if ((what & HOOK_ANON_START) &&
        mmap(text, page, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
             -1, 0) == MAP_FAILED)
        return -1;
    if (what & HOOK_ANON) {
        unsigned char *copy = malloc(page);

        if (!copy)
            return -1;
        memcpy(copy, text + page, page);
        if (mmap(text + page, page, PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == MAP_FAILED)
            return -1;
        memcpy(text + page, copy, page);
        free(copy);
    }
    if (what & HOOK_PATCH) {
        if (mprotect(text + page, page, PROT_READ | PROT_WRITE) != 0)
            return -1;
        code[4] ^= 0xff;
    }
    return mprotect(text + page, page, PROT_READ | PROT_EXEC);
}

/* A library, with `patched` code or not. Returns its descriptor. */
static int hook_library(const char *name, int patched)
{
    unsigned char *text = malloc(ELF_TEXT_LEN);
    char path[PATH_MAX + 256];
    struct tiny_elf e;
    size_t i;
    int fd, ok;

    if (!text)
        return -1;
    for (i = 0; i < ELF_TEXT_LEN; i++)
        text[i] = (unsigned char)(i * 7 + (i >> 8));
    if (patched)
        text[ELF_SYM_TEXT + 4] ^= 0xff;
    tiny_elf_init(&e);
    snprintf(path, sizeof(path), "%s/%s%s", hook_dir, hook_sub, name);
    unlink(path);
    fd = open(path, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0700);
    ok = fd >= 0 && write(fd, &e, sizeof(e)) == (ssize_t)sizeof(e) &&
         pwrite(fd, text, ELF_TEXT_LEN, ELF_TEXT_OFF) == ELF_TEXT_LEN;
    free(text);
    if (!ok && fd >= 0) {
        close(fd);
        fd = -1;
    }
    return fd;
}

/* The daemon's verdict on eglSwapBuffers in a child like that. */
static int hook_status(int what)
{
    int statuses[AC_RENDER_APIS_COUNT], i, p[2], evil_fd, rc = -100;
    char libpaths[AC_RENDER_APIS_COUNT][AC_VMA_PATH];
    char path[PATH_MAX + 256];
    char byte;
    pid_t pid;

    hook_lib_fd = hook_library(hook_lib, 0);
    evil_fd = hook_library("libEGL.so.evil", 0);
    if (hook_lib_fd < 0 || evil_fd < 0 || pipe2(p, O_CLOEXEC) != 0)
        return -100;
    pid = fork();
    if (pid == 0) {
        if (hook_child_setup(what, hook_lib_fd, evil_fd) != 0 ||
            write(p[1], "R", 1) != 1)
            _exit(1);
        for (;;)
            pause();
    }
    close(p[1]);
    if (pid > 0 && read(p[0], &byte, 1) == 1) {
        snprintf(path, sizeof(path), "%s/%s%s", hook_dir, hook_sub, hook_lib);
        if (what & HOOK_DELETED)
            unlink(path);
        if (what & HOOK_REPLACED)
            close(hook_library(hook_lib, 1));
        render_hook_statuses_for(pid, 0, statuses, libpaths);
        for (i = 0; i < (int)AC_RENDER_APIS_COUNT; i++)
            if (strcmp(AC_RENDER_APIS[i].symbol, ELF_SYMBOL) == 0) {
                rc = statuses[i];
                strcpy(hook_path, libpaths[i]);
            }
    }
    close(p[0]);
    close(hook_lib_fd);
    close(evil_fd);
    hook_lib_fd = -1;
    if (pid > 0) {
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
    }
    return rc;
}

static int remove_entry(const char *path, const struct stat *st, int type,
                        struct FTW *ftw)
{
    (void)st;
    (void)type;
    (void)ftw;
    return remove(path);
}

/* The sandboxed worker has its own tests; this parses here. */
static int hook_find_symbol(int fd, const char *symbol, struct ac_elf_loc *loc,
                            uint64_t *size_out)
{
    return elf_find_symbol_offset(fd, symbol, loc, size_out);
}

static void test_render_lib_names(void)
{
    static const struct {
        const char *name;
        int want;
    } t[] = {
        { "libEGL.so", 1 }, { "libEGL.so.1", 1 }, { "libEGL.so.1.10.275", 1 },
        { "libEGL.so (deleted)", 1 }, { "libEGL.so.1 (deleted)", 1 },
        { "libEGL.so.", 0 }, { "libEGL.so..1", 0 }, { "libEGL.so.1.", 0 },
        { "libEGL.so.1..2", 0 }, { "libEGL.so.1. (deleted)", 0 },
        { "libEGL.so.evil", 0 }, { "libEGL.so.1a", 0 }, { "libEGL.so1", 0 },
        { "libEGL.s", 0 },
    };
    char msg[96];
    size_t i;

    for (i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
        snprintf(msg, sizeof(msg), "\"%s\" is %sa name of libEGL.so",
                 t[i].name, t[i].want ? "" : "not ");
        CHECK(render_lib_name_matches(t[i].name, "libEGL.so",
                                      strlen("libEGL.so")) == t[i].want, msg);
    }
}

/* Puts the libraries where the module's copy of their path ends after `keep`
 * bytes of the name. Returns 0 if that worked. */
static int hook_long_dir(size_t keep)
{
    char path[PATH_MAX + 256];
    size_t pad = AC_VMA_PATH - 1 - keep - strlen(hook_dir) - 2;

    memset(hook_sub, 'd', pad);
    hook_sub[pad] = '\0';
    snprintf(path, sizeof(path), "%s/%s", hook_dir, hook_sub);
    strcat(hook_sub, "/");
    return mkdir(path, 0700);
}

/* Libraries whose path is too long for the module. */
static void test_hooks_long_paths(void)
{
    CHECK(hook_long_dir(0) == 0 && hook_status(0) == 0 &&
          hook_status(HOOK_PATCH) == 1,
          "a library is checked if its name is cut off");
    CHECK(strlen(hook_path) == AC_VMA_PATH - 1 &&
          strncmp(hook_path, "...", 3) == 0 &&
          strstr(hook_path, "d/libEGL.so.1") != NULL,
          "and the end of its path reported");
    CHECK(hook_status(HOOK_NO_LIB | HOOK_DECOY_EVIL) == -2,
          "and another file isn't taken for it");
    hook_no_long_links = 1;
    CHECK(hook_status(0) == -1, "a name that can't be read is inconclusive");
    hook_no_long_links = 0;
    hook_lib = "libEGL.so.1.2";
    CHECK(hook_long_dir(strlen("libEGL.so.1.")) == 0 && hook_status(0) == 0 &&
          hook_status(HOOK_PATCH) == 1,
          "a library is checked if its name is cut after a dot");
    hook_lib = "libEGL.so.1evil";
    CHECK(hook_long_dir(strlen("libEGL.so.1")) == 0 && hook_status(0) == -2,
          "a file isn't the library if only the cut name is");
    hook_lib = "libEGL.so.1";
    hook_sub[0] = '\0';
}

static void test_elf_hooks(void)
{
    static const struct {
        int what;
        int want;
        const char *msg;
    } cases[] = {
        { HOOK_PATCH, 1, "a patched one is found" },
        { HOOK_PATCH | HOOK_DECOY_RO, 1,
          "a clean copy mapped lower doesn't hide it" },
        { HOOK_PATCH | HOOK_DECOY_X, 1, "nor an executable one" },
        { HOOK_PATCH | HOOK_DECOY_EVIL, 1,
          "nor a file whose name only starts the same" },
        { HOOK_PATCH | HOOK_ANON, 1,
          "a patched anonymous copy of its page is found" },
        { HOOK_ANON, 0, "an unpatched one is clean" },
        { HOOK_STRAY, 0,
          "another page of the library next to other memory is no hook" },
        { HOOK_PATCH | HOOK_STRAY, 1, "and hides none" },
        { HOOK_STRAY | HOOK_COPY_NEXT, 0,
          "nor with a clean copy on that memory's other side" },
        { HOOK_STRAY_LEFT | HOOK_COPY_NEXT, 0, "nor the other way around" },
        { HOOK_STRAY | HOOK_COPY_NEXT | HOOK_PATCH, 1, "and they hide none" },
        { HOOK_PATCH | HOOK_ANON | HOOK_ANON_START | HOOK_HEADER, 1,
          "a hook is found in a hole that starts after another segment" },
        { HOOK_PATCH | HOOK_ANON | HOOK_ANON_START | HOOK_HEADER_OFF, -1,
          "but one that isn't in its place bounds no hole" },
        { HOOK_FLOOD, -1, "too many mappings are inconclusive" },
        { HOOK_NO_LIB, -2, "without the library it is not loaded" },
        { HOOK_NO_LIB | HOOK_DECOY_EVIL, -2,
          "nor with only a file that can't be it" },
        { HOOK_NO_LIB | HOOK_DECOY_RO, -1,
          "without executable mappings of it there is nothing to compare" },
        { HOOK_DELETED, 0, "an unlinked library is checked" },
        { HOOK_PATCH | HOOK_DELETED, 1, "and a hook in it found" },
        { HOOK_REPLACED, 0, "a file put in its place is not read" },
        { HOOK_PATCH | HOOK_REPLACED, 1, "so it can't match a hook" },
    };
    size_t i;

    strcpy(hook_dir, "/tmp/ac_render_XXXXXX");
    if (!mkdtemp(hook_dir)) {
        CHECK(0, "a directory for the libraries");
        return;
    }
    g_map_files_root = hook_dir;
    g_elf_worker_find_fn = hook_find_symbol;
    g_test_ioctl = hook_ioctl;

    CHECK(hook_status(0) == 0, "an unpatched present function is clean");
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        int got = hook_status(cases[i].what);

        if (got != cases[i].want)
            fprintf(stderr, "  wanted %d, got %d\n", cases[i].want, got);
        CHECK(got == cases[i].want, cases[i].msg);
    }
    hook_truncated = 1;
    CHECK(hook_status(0) == -1 && hook_status(HOOK_NO_LIB) == -1,
          "a cut-off list of mappings is inconclusive");
    CHECK(hook_status(HOOK_PATCH) == 1, "but what it has is checked");
    hook_truncated = 0;
    hook_get_fails_at = 1;
    CHECK(hook_status(HOOK_NO_LIB) == -1,
          "and so is one that can't be read to the end");
    hook_get_fails_at = 0;
    test_hooks_long_paths();

    g_test_ioctl = NULL;
    g_elf_worker_find_fn = ac_elf_worker_find_symbol;
    g_map_files_root = "/proc";
    nftw(hook_dir, remove_entry, 16, FTW_DEPTH | FTW_PHYS);
}

int main(int argc, char **argv)
{
    char ts[32];

    /* Worker re-exec target: ac_vklayer_worker_scan()/the privsep probe
     * fexecve /proc/self/exe -- this binary when tests call them -- so
     * dispatch the hidden worker subcommand before anything else, or
     * the re-exec would recursively run the whole test suite. */
    ac_privsep_worker_dispatch(argc, argv);   /* never returns for a worker */

    /* main() of the daemon is renamed away here, so its startup probe
     * never ran: probe before any converted procfs open can be reached. */
    ac_openat2_probe();

    test_resolve_pid_home();
    test_one_shot_unread_manifest();
    test_vklayer_worker();
    test_disable_variable();
    test_oneshot_truncated_scan();
    test_move_fd_above_2();
    test_close_range_enosys_fallback();
    test_privsep_state_publish_xfsz();
    test_vklayer_seccomp();
    test_privsep_mode();
    test_elf_worker_exchange();
    test_worker_recv_fd();
    test_elf_render_policy();
    test_render_pass_pid_reuse();
    test_elf_translation();
    test_render_lib_names();
    test_elf_hooks();
    test_env_worker_request();
    test_env_worker_exchange();
    test_environ_index_matches_linear();
    test_env_worker_gate();
    test_env_router_policy();
    test_env_periodic_passes();
    test_worker_reap_slots_per_kind();
    test_pid_state_reader();
    test_pid_starttime_binding();
    test_proc_real_uid();
    test_periodic_name_list_bounds();
    test_vklayer_reap_slots();
    test_layer_env_verdict();
    test_privsep_policy();

    /* --- format_event_time: ordinary timestamps render as a clock --- */
    memset(ts, 'X', sizeof(ts));
    format_event_time(ts, sizeof(ts), (time_t)0);
    CHECK(ts[sizeof(ts) - 1] == 'X' || ts[sizeof(ts) - 1] == '\0',
          "format_event_time does not overflow a 32-byte buffer");
    CHECK(looks_like_clock(ts),
          "epoch renders as HH:MM:SS, not garbage");

    memset(ts, 0, sizeof(ts));
    format_event_time(ts, sizeof(ts), (time_t)1234567890);
    CHECK(looks_like_clock(ts),
          "a fixed recent timestamp renders as HH:MM:SS");

    /* --- format_event_time: an out-of-range timestamp must not crash.
     * localtime() returns NULL here on glibc (and the helper must stay
     * correct wherever it doesn't); either way the result is a
     * NUL-terminated, non-empty string. On a 64-bit time_t the
     * fallback is the raw epoch digits, which additionally proves the
     * NULL branch itself ran here rather than passing vacuously. */
    memset(ts, 0, sizeof(ts));
    format_event_time(ts, sizeof(ts), (time_t)LONG_MAX);
    CHECK(ts[0] != '\0' && memchr(ts, '\0', sizeof(ts)) != NULL,
          "an extreme timestamp falls back safely instead of crashing "
          "on a NULL localtime()");
    CHECK(strcmp(ts, "9223372036854775807") == 0 || looks_like_clock(ts),
          "the extreme timestamp renders as raw epoch digits (NULL "
          "localtime branch) or, on a libc that accepts it, as a clock");

    /* --- waitpid_timeout: an already-exited child reaps at once --- */
    {
        pid_t pid = fork();

        CHECK(pid >= 0, "fork for the fast-exit reap test");
        if (pid == 0)
            _exit(0);
        if (pid > 0)
            CHECK(waitpid_timeout(pid, 2000) == 0,
                  "an exited child is reaped successfully");
    }

    /* --- waitpid_timeout: a SIGSTOPped child ignores SIGKILL-proof
     * waiting the same way a D-state child would for WNOHANG (neither
     * is reaped by a plain waitpid without WUNTRACED), so the bounded
     * wait must give up with ETIMEDOUT instead of hanging forever. */
    {
        pid_t pid = fork();
        struct timespec t0, t1;
        long elapsed_ms;
        int rc;

        CHECK(pid >= 0, "fork for the stopped-child timeout test");
        if (pid == 0) {
            raise(SIGSTOP);
            for (;;)
                pause();
            _exit(0);
        }
        if (pid <= 0)
            return 1;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        errno = 0;
        rc = waitpid_timeout(pid, 500);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        elapsed_ms = (t1.tv_sec - t0.tv_sec) * 1000L +
                     (t1.tv_nsec - t0.tv_nsec) / 1000000L;
        CHECK(rc < 0 && errno == ETIMEDOUT,
              "a stopped (unreapable) child times out with ETIMEDOUT");
        CHECK(elapsed_ms >= 300 && elapsed_ms < 10000,
              "the reap wait actually waited (~500ms), neither "
              "returning instantly nor hanging");
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
    }

    /* --- waitpid_timeout: the bound holds even when signals keep
     * interrupting waitpid() with EINTR. A 10ms-interval SIGALRM (no
     * SA_RESTART, like the daemon's own handlers) fires ~50 times
     * across a 500ms wait; the CLOCK_MONOTONIC deadline is checked
     * after every return, so the wait still lands near its bound
     * instead of stretching. */
    {
        struct sigaction sa, old_sa;
        struct itimerval it, old_it;
        pid_t pid;
        struct timespec t0, t1;
        long elapsed_ms;
        int rc;

        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = poke_handler;
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = 0;   /* no SA_RESTART: waitpid() must EINTR */
        CHECK(sigaction(SIGALRM, &sa, &old_sa) == 0,
              "install SIGALRM poker for the EINTR-pressure test");
        memset(&it, 0, sizeof(it));
        it.it_interval.tv_usec = 10000;
        it.it_value.tv_usec = 10000;
        CHECK(setitimer(ITIMER_REAL, &it, &old_it) == 0,
              "arm 10ms interval timer for the EINTR-pressure test");

        pid = fork();
        CHECK(pid >= 0, "fork for the EINTR-pressure timeout test");
        if (pid == 0) {
            raise(SIGSTOP);
            for (;;)
                pause();
            _exit(0);
        }
        if (pid <= 0) {
            memset(&it, 0, sizeof(it));
            setitimer(ITIMER_REAL, &it, NULL);
            sigaction(SIGALRM, &old_sa, NULL);
            return 1;
        }
        clock_gettime(CLOCK_MONOTONIC, &t0);
        errno = 0;
        rc = waitpid_timeout(pid, 500);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        elapsed_ms = (t1.tv_sec - t0.tv_sec) * 1000L +
                     (t1.tv_nsec - t0.tv_nsec) / 1000000L;
        memset(&it, 0, sizeof(it));
        setitimer(ITIMER_REAL, &it, NULL);
        sigaction(SIGALRM, &old_sa, NULL);
        CHECK(rc < 0 && errno == ETIMEDOUT,
              "the wait still times out with ETIMEDOUT under ~50 "
              "EINTR interruptions");
        CHECK(pokes > 0, "the timer actually interrupted the wait");
        CHECK(elapsed_ms >= 300 && elapsed_ms < 3000,
              "the wait lands near its 500ms bound under signal "
              "pressure instead of stretching");
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
    }

    /* --- abandon/reap sweep: a child given up on is tracked and later
     * reaped, not leaked as a zombie per stalled resolve. */
    {
        pid_t pid = fork();

        CHECK(pid >= 0, "fork for the stale-resolver reap test");
        if (pid == 0)
            _exit(0);
        if (pid <= 0)
            return 1;
        usleep(100000);   /* let the child exit; it is now an unreaped zombie */
        abandon_resolver_child(pid);
        CHECK(g_stale_resolvers[0] == pid,
              "an abandoned child is tracked for later reap");
        reap_stale_resolvers();
        CHECK(g_stale_resolvers[0] == 0,
              "the sweep reaps an exited tracked child and clears it");
        errno = 0;
        CHECK(waitpid(pid, NULL, WNOHANG) < 0 && errno == ECHILD,
              "the swept child is fully reaped (no zombie left)");
    }

    /* --- abandon/reap sweep: a still-running tracked child is kept,
     * then reaped once it dies. */
    {
        pid_t pid = fork();

        CHECK(pid >= 0, "fork for the still-running tracked child test");
        if (pid == 0) {
            raise(SIGSTOP);
            for (;;)
                pause();
            _exit(0);
        }
        if (pid <= 0)
            return 1;
        abandon_resolver_child(pid);
        reap_stale_resolvers();
        CHECK(g_stale_resolvers[0] == pid,
              "a still-running tracked child is kept, not dropped");
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
        reap_stale_resolvers();
        CHECK(g_stale_resolvers[0] == 0,
              "the sweep clears a tracked child once it has died");
    }

    /* --- EINTR fault injection: prove waitpid() itself returned EINTR
     * during the bounded wait, not just that a signal fired somewhere.
     * Runs only under AC_WAITPID_FAULT_TEST=1 with the fault injector
     * preloaded (see the Makefile target): arming it faults 100% of
     * the wait's WNOHANG waitpids, and the injector's counter -- read
     * back via dlsym, so this asserts against the injector's own
     * records rather than assuming -- must be nonzero afterwards. */
    if (getenv("AC_WAITPID_FAULT_TEST")) {
        int (*fault_count)(void) =
            dlsym(RTLD_DEFAULT, "waitpid_fault_count");
        pid_t pid;

        CHECK(fault_count != NULL,
              "fault injector present for the EINTR-proof test");
        if (!fault_count)
            return 1;
        CHECK(fault_count() == 0,
              "no faults injected before the armed wait");
        pid = fork();
        CHECK(pid >= 0, "fork for the EINTR-proof timeout test");
        if (pid == 0) {
            raise(SIGSTOP);
            for (;;)
                pause();
            _exit(0);
        }
        if (pid <= 0)
            return 1;
        setenv("AC_WAITPID_FAULT_ARMED", "1", 1);
        errno = 0;
        {
            int rc = waitpid_timeout(pid, 500);

            setenv("AC_WAITPID_FAULT_ARMED", "0", 1);
            CHECK(rc < 0 && errno == ETIMEDOUT,
                  "the armed wait still times out with ETIMEDOUT");
            CHECK(fault_count() > 0,
                  "waitpid() returned EINTR during the wait "
                  "(injector fired, so the retry branch ran)");
        }
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
    }

    /* --- resolve gate: with every stale slot occupied by a live child,
     * ac_resolve_timeout() refuses to fork (EAGAIN) instead of risking
     * an untrackable zombie. */
    {
        pid_t stuck[AC_MAX_STALE_RESOLVERS] = { 0 };
        struct ac_resolved_addr addrs[1];
        int i, all_forked = 1;

        for (i = 0; i < AC_MAX_STALE_RESOLVERS; i++) {
            stuck[i] = fork();
            if (stuck[i] == 0) {
                raise(SIGSTOP);
                for (;;)
                    pause();
                _exit(0);
            }
            if (stuck[i] < 0) {
                all_forked = 0;
                break;
            }
        }
        CHECK(all_forked,
              "fork eight stuck children for the full-table test");
        if (all_forked) {
            for (i = 0; i < AC_MAX_STALE_RESOLVERS; i++)
                abandon_resolver_child(stuck[i]);
            CHECK(!stale_resolver_slot_free(),
                  "eight live children fill the stale table");
            errno = 0;
            CHECK(ac_resolve_timeout("localhost", "80", addrs, 1, 5) < 0 &&
                  errno == EAGAIN,
                  "resolve with a full stale table fails fast with "
                  "EAGAIN, forking nothing");
            for (i = 0; i < AC_MAX_STALE_RESOLVERS; i++) {
                kill(stuck[i], SIGKILL);
                waitpid(stuck[i], NULL, 0);
            }
            reap_stale_resolvers();
            CHECK(stale_resolver_slot_free(),
                  "slots free again after the stuck children die");
        } else {
            for (i = 0; i < AC_MAX_STALE_RESOLVERS; i++) {
                if (stuck[i] > 0) {
                    kill(stuck[i], SIGKILL);
                    waitpid(stuck[i], NULL, 0);
                }
            }
        }
    }

    /* --- environ: a repeated name resolves the way its consumer does --- */
    {
        static const char env[] =
            "LD_PRELOAD=libMangoHud.so\0A=1\0VK_LAYER_PATH=/first\0"
            "LD_PRELOAD=/tmp/cheat.so\0VK_LAYER_PATH=/second\0"
            "LD_PRELOADX=/not/this\0";
        struct ac_environ_query q[3];

        memset(q, 0, sizeof(q));
        q[0].name = "LD_PRELOAD";
        q[0].last_wins = 1;
        q[1].name = "VK_LAYER_PATH";
        q[2].name = "LD_AUDIT";
        q[2].last_wins = 1;
        ac_parse_environ_buf(env, sizeof(env) - 1, q, 3);
        CHECK(q[0].found && strcmp(q[0].value, "/tmp/cheat.so") == 0,
              "the last LD_PRELOAD= entry wins, as it does for ld.so");
        CHECK(q[1].found && strcmp(q[1].value, "/first") == 0,
              "the first entry still wins for a getenv()-style variable");
        CHECK(!q[2].found, "a variable that isn't there is not found");
        CHECK(!q[0].truncated && !q[1].truncated,
              "values that fit are not flagged truncated");
    }

    /* --- environ: keys containing '=' match the same in both paths --- */
    {
        static const char env[] =
            "SAMPLE=VALUE=tail\0SAMPLEX=1\0";
        static const char env_prefix[] = "SAMPLEX=1\0";
        struct ac_environ_query qi[1];
        struct ac_environ_query ql[AC_ENVIRON_INDEX_MAX + 1];
        unsigned int k;

        /* Indexed path (<= 32 queries): a key containing '=' must match
         * the full name and take the value after its terminating '='. */
        memset(qi, 0, sizeof(qi));
        qi[0].name = "SAMPLE=VALUE";
        ac_parse_environ_buf(env, sizeof(env) - 1, qi, 1);
        CHECK(qi[0].found && strcmp(qi[0].value, "tail") == 0,
              "indexed lookup matches a query key containing '=' and keeps "
              "a later '=' in the value");

        /* Linear path (> 32 queries) must agree on the same input. */
        memset(ql, 0, sizeof(ql));
        for (k = 0; k < AC_ENVIRON_INDEX_MAX; k++)
            ql[k].name = "FILLER";
        ql[AC_ENVIRON_INDEX_MAX].name = "SAMPLE=VALUE";
        ac_parse_environ_buf(env, sizeof(env) - 1, ql,
                             AC_ENVIRON_INDEX_MAX + 1);
        CHECK(ql[AC_ENVIRON_INDEX_MAX].found &&
              strcmp(ql[AC_ENVIRON_INDEX_MAX].value, "tail") == 0,
              "linear lookup matches the same '='-containing key");

        memset(qi, 0, sizeof(qi));
        qi[0].name = "SAMPLE";
        ac_parse_environ_buf(env_prefix, sizeof(env_prefix) - 1, qi, 1);
        CHECK(!qi[0].found,
              "prefix query SAMPLE does not match SAMPLEX=1");

        memset(qi, 0, sizeof(qi));
        qi[0].name = "SAMPLEX";
        ac_parse_environ_buf(env, sizeof(env) - 1, qi, 1);
        CHECK(qi[0].found && strcmp(qi[0].value, "1") == 0,
              "plain full-name match still works beside '='-containing keys");
    }

    /* --- environ: every LD_AUDIT= entry is a loader input --- */
    {
        static const char env[] =
            "LD_AUDIT=/tmp/evil.so\0A=1\0LD_PRELOAD=/first.so\0"
            "LD_AUDIT=/tmp/benign.so\0LD_PRELOAD=/second.so\0"
            "LD_AUDIT=\0LD_AUDITX=/not/this\0";
        struct ac_environ_query q[2];

        memset(q, 0, sizeof(q));
        q[0].name = "LD_AUDIT";
        q[0].collect_all = 1;
        q[1].name = "LD_PRELOAD";
        q[1].last_wins = 1;
        ac_parse_environ_buf(env, sizeof(env) - 1, q, 2);
        CHECK(q[0].found && q[0].occurrences == 3 &&
              strcmp(q[0].value, "/tmp/evil.so:/tmp/benign.so") == 0,
              "repeated LD_AUDIT= entries are all kept, an empty one adds "
              "nothing, and an LD_AUDITX= lookalike is ignored");
        CHECK(!q[0].truncated, "an LD_AUDIT list that fits is not flagged");
        CHECK(q[1].found && strcmp(q[1].value, "/second.so") == 0,
              "LD_PRELOAD keeps last-wins selection beside a collect_all "
              "variable");
    }
    {
        /* Occurrences that don't all fit: bounded, flagged, still counted. */
        static char env[AC_ENVIRON_VAL_LEN * 4];
        struct ac_environ_query q;
        size_t pos = 0;
        int k;

        enum { ENTRY_LEN = sizeof("LD_AUDIT=") - 1 + AC_ENVIRON_VAL_LEN / 2 + 1 };

        /* Three fixed-size entries: provably within env[], no
         * return-value-derived sizes. */
        _Static_assert(3 * ENTRY_LEN <= AC_ENVIRON_VAL_LEN * 4,
                       "the three entries fit in env[]");
        for (k = 0; k < 3; k++) {
            memcpy(env + pos, "LD_AUDIT=", sizeof("LD_AUDIT=") - 1);
            pos += sizeof("LD_AUDIT=") - 1;
            memset(env + pos, 'a' + k, AC_ENVIRON_VAL_LEN / 2);
            pos += AC_ENVIRON_VAL_LEN / 2;
            env[pos++] = '\0';
        }
        memset(&q, 0, sizeof(q));
        q.name = "LD_AUDIT";
        q.collect_all = 1;
        ac_parse_environ_buf(env, pos, &q, 1);
        CHECK(q.found && q.truncated && q.occurrences == 3 &&
              strlen(q.value) < AC_ENVIRON_VAL_LEN &&
              q.value[0] == 'a',
              "a collected LD_AUDIT list past the cap stays in bounds, is "
              "flagged truncated, and still counts every occurrence");
    }
    {
        /* Through the real reader, from a real /proc/<pid>/environ. */
        char *envp[] = { "LD_AUDIT=/tmp/evil.so", "LD_AUDIT=/tmp/benign.so",
                         "LD_PRELOAD=/p1.so", "LD_PRELOAD=/p2.so", NULL };
        char *argv_sleep[] = { "sleep", "10", NULL };
        pid_t pid = fork();

        CHECK(pid >= 0, "fork for the repeated-LD_AUDIT environ test");
        if (pid == 0) {
            execve("/bin/sleep", argv_sleep, envp);
            _exit(127);
        }
        if (pid > 0) {
            struct ac_environ_query vars[AC_LD_INJECT_ENV_VARS_COUNT];
            char comm[32] = "";
            int tries, rc;

            for (tries = 0; tries < 200; tries++) {
                char p[64];
                FILE *f;

                snprintf(p, sizeof(p), "/proc/%d/comm", (int)pid);
                f = fopen(p, "r");
                if (f) {
                    if (fgets(comm, sizeof(comm), f) &&
                        strncmp(comm, "sleep", 5) == 0) {
                        fclose(f);
                        break;
                    }
                    fclose(f);
                }
                usleep(10 * 1000);
            }
            rc = ac_read_ld_inject_vars((int)pid, vars);
            CHECK(rc == 0 && vars[1].found &&
                  strcmp(vars[1].value,
                         "/tmp/evil.so:/tmp/benign.so") == 0,
                  "ac_read_ld_inject_vars() reports both repeated LD_AUDIT "
                  "libraries, not only the last");
            CHECK(vars[0].found && strcmp(vars[0].value, "/p2.so") == 0,
                  "ac_read_ld_inject_vars() still reports the last "
                  "LD_PRELOAD");
            kill(pid, SIGKILL);
            waitpid(pid, NULL, 0);
        }
    }

    /* --- log line: the qualifiers survive a maximum-length value --- */
    {
        struct ac_environ_query q;
        char line[AC_LOG_LINE_MAX];

        memset(&q, 0, sizeof(q));
        q.name = "LD_PRELOAD";
        memset(q.value, 'x', sizeof(q.value) - 1);
        q.found = 1;
        q.truncated = 1;
        ac_fmt_environ_warning(line, sizeof(line), 2147483647,
                               "0123456789abcde", &q, 1, AC_LD_WARN_TAIL);
        CHECK(strlen(line) <= sizeof(line) - 1 &&
              strlen(line) > strlen(AC_LD_WARN_TAIL) &&
              strcmp(line + strlen(line) - strlen(AC_LD_WARN_TAIL),
                     AC_LD_WARN_TAIL) == 0 &&
              strstr(line, "[value truncated]") != NULL &&
              strstr(line, AC_ENVIRON_LOG_CUT_NOTE) != NULL &&
              strstr(line, AC_ENVIRON_INCOMPLETE_NOTE) != NULL &&
              strstr(line, "not a verdict on its own") != NULL,
              "a full-length LD_* value keeps its truncation qualifiers, "
              "marks the extra log cut, and ends with the usual tail");

        memset(&q, 0, sizeof(q));
        q.name = "VK_LAYER_PATH";
        memset(q.value, 'y', sizeof(q.value) - 1);
        q.found = 1;
        q.truncated = 1;
        ac_fmt_environ_warning(line, sizeof(line), 1, "game", &q, 0,
                               AC_VK_WARN_TAIL);
        CHECK(strstr(line, "[value truncated]") != NULL &&
              strstr(line, "not a verdict on its own") != NULL,
              "the same holds for the Vulkan-layer warning");

        /* A collected LD_AUDIT list reports its entry count, and that
         * qualifier is reserved before the value is shortened. */
        memset(&q, 0, sizeof(q));
        q.name = "LD_AUDIT";
        q.collect_all = 1;
        memset(q.value, 'z', sizeof(q.value) - 1);
        q.found = 1;
        q.truncated = 1;
        q.occurrences = 4294967295u;
        ac_fmt_environ_warning(line, sizeof(line), 2147483647,
                               "0123456789abcde", &q, 1, AC_LD_WARN_TAIL);
        CHECK(strlen(line) <= sizeof(line) - 1 &&
              strcmp(line + strlen(line) - strlen(AC_LD_WARN_TAIL),
                     AC_LD_WARN_TAIL) == 0 &&
              strstr(line, " [4294967295 entries]") != NULL &&
              strstr(line, "[value truncated]") != NULL &&
              strstr(line, AC_ENVIRON_LOG_CUT_NOTE) != NULL &&
              strstr(line, AC_ENVIRON_INCOMPLETE_NOTE) != NULL,
              "a truncated, incomplete LD_AUDIT list still reports its "
              "entry count beside every other qualifier");

        memset(&q, 0, sizeof(q));
        q.name = "LD_AUDIT";
        q.collect_all = 1;
        snprintf(q.value, sizeof(q.value), "/a.so:/b.so");
        q.found = 1;
        q.occurrences = 2;
        ac_fmt_environ_warning(line, sizeof(line), 42, "game", &q, 0,
                               AC_LD_WARN_TAIL);
        CHECK(strncmp(line, "pid 42 (game): LD_AUDIT=/a.so:/b.so [2 entries]"
                      " set at exec -- ",
                      sizeof("pid 42 (game): LD_AUDIT=/a.so:/b.so [2 entries]"
                             " set at exec -- ") - 1) == 0,
              "a short LD_AUDIT list shows its entry count");
        q.occurrences = 1;
        snprintf(q.value, sizeof(q.value), "/a.so");
        ac_fmt_environ_warning(line, sizeof(line), 42, "game", &q, 0,
                               AC_LD_WARN_TAIL);
        CHECK(strstr(line, "LD_AUDIT=/a.so [1 entry] set at exec") != NULL,
              "a single LD_AUDIT entry is reported as 1 entry");

        memset(&q, 0, sizeof(q));
        q.name = "LD_PRELOAD";
        snprintf(q.value, sizeof(q.value), "/tmp/cheat.so");
        q.found = 1;
        ac_fmt_environ_warning(line, sizeof(line), 42, "game", &q, 0,
                               AC_LD_WARN_TAIL);
        CHECK(strncmp(line, "pid 42 (game): LD_PRELOAD=/tmp/cheat.so set at "
                      "exec -- ", 55) == 0 &&
              strstr(line, AC_ENVIRON_LOG_CUT_NOTE) == NULL &&
              strstr(line, "[value truncated]") == NULL,
              "a short value is logged whole with no qualifiers");
    }

    /* --- environ: a value too long for the buffer says so --- */
    {
        static char env[AC_ENVIRON_VAL_LEN * 2];
        struct ac_environ_query q;
        size_t fits = sizeof("LD_PRELOAD=") - 1 + AC_ENVIRON_VAL_LEN - 1;

        memset(env, 'x', sizeof(env) - 1);
        memcpy(env, "LD_PRELOAD=", sizeof("LD_PRELOAD=") - 1);
        memset(&q, 0, sizeof(q));
        q.name = "LD_PRELOAD";
        ac_parse_environ_buf(env, sizeof(env) - 1, &q, 1);
        CHECK(q.found && q.truncated &&
              strlen(q.value) == AC_ENVIRON_VAL_LEN - 1,
              "an over-long value is cut at the buffer and flagged");

        env[fits] = '\0';
        memset(&q, 0, sizeof(q));
        q.name = "LD_PRELOAD";
        ac_parse_environ_buf(env, fits, &q, 1);
        CHECK(q.found && !q.truncated &&
              strlen(q.value) == AC_ENVIRON_VAL_LEN - 1,
              "a value that exactly fills the buffer is not flagged");
    }

    /* --- environ: an exited process's empty environ is inconclusive --- */
    {
        pid_t pid = fork();

        CHECK(pid >= 0, "fork for the empty-environ test");
        if (pid == 0)
            _exit(0);
        if (pid > 0) {
            struct ac_environ_query q;
            siginfo_t si;
            int rc;

            /* Wait for the exit without reaping: the zombie keeps its
             * /proc entry, with no mm left behind it. */
            CHECK(waitid(P_PID, (id_t)pid, &si, WEXITED | WNOWAIT) == 0,
                  "child for the empty-environ test has exited");
            memset(&q, 0, sizeof(q));
            q.name = "LD_PRELOAD";
            errno = 0;
            rc = ac_read_environ_vars((int)pid, &q, 1);
            CHECK(rc == -1 && !q.found,
                  "an empty environ is reported as inconclusive, not as "
                  "nothing set");
            waitpid(pid, NULL, 0);
        }
    }

    /* --- environ: an environ past the read buffer keeps its matches --- */
    {
        /* Each execve() string is capped at 128 KiB, so three of them put
         * the total past AC_ENVIRON_BUF. LD_PRELOAD sits first, inside
         * the part that is read. */
        enum { PAD_LEN = 100 * 1024 };
        char *pad[3] = { NULL, NULL, NULL };
        char *envp[6];
        char *argv_sleep[] = { "sleep", "10", NULL };
        pid_t pid;
        unsigned int k;

        for (k = 0; k < 3; k++) {
            pad[k] = malloc(PAD_LEN + 1);
            CHECK(pad[k] != NULL, "allocate environ padding");
            if (!pad[k])
                break;
            memset(pad[k], 'p', PAD_LEN);
            pad[k][PAD_LEN] = '\0';
            memcpy(pad[k], "PAD=", 4);
        }
        envp[0] = "LD_PRELOAD=/tmp/cheat.so";
        envp[1] = pad[0];
        envp[2] = pad[1];
        envp[3] = pad[2];
        envp[4] = "LD_AUDIT=/tmp/audit.so";   /* past the buffer: unseen */
        envp[5] = NULL;
        if (pad[0] && pad[1] && pad[2]) {
            pid = fork();
            CHECK(pid >= 0, "fork for the oversized-environ test");
            if (pid == 0) {
                execve("/bin/sleep", argv_sleep, envp);
                _exit(127);
            }
            if (pid > 0) {
                struct ac_environ_query vars[AC_LD_INJECT_ENV_VARS_COUNT];
                char comm[32] = "";
                int tries, rc, err;

                /* Until the exec lands, /proc/<pid>/environ is still the
                 * forked copy of ours; wait for the new comm. */
                for (tries = 0; tries < 200; tries++) {
                    char p[64];
                    FILE *f;

                    snprintf(p, sizeof(p), "/proc/%d/comm", (int)pid);
                    f = fopen(p, "r");
                    if (f) {
                        if (fgets(comm, sizeof(comm), f) &&
                            strncmp(comm, "sleep", 5) == 0) {
                            fclose(f);
                            break;
                        }
                        fclose(f);
                    }
                    usleep(10 * 1000);
                }
                CHECK(strncmp(comm, "sleep", 5) == 0,
                      "child for the oversized-environ test has exec'd");
                errno = 0;
                rc = ac_read_ld_inject_vars((int)pid, vars);
                err = errno;
                CHECK(rc == -1 && err == EMSGSIZE,
                      "an environ past the buffer reports EMSGSIZE");
                CHECK(vars[0].found &&
                      strcmp(vars[0].value, "/tmp/cheat.so") == 0,
                      "a match in the readable part survives the EMSGSIZE");
                CHECK(!vars[1].found,
                      "an entry past the buffer is not claimed as found");
                kill(pid, SIGKILL);
                waitpid(pid, NULL, 0);
            }
        }
        for (k = 0; k < 3; k++)
            free(pad[k]);
    }

    {
        /* Wrapped-scan dedup: a resumed directory traversal that revisits
         * an entry already stored in the same pass must not count or
         * store it twice. */
        struct ac_periodic_seen_index index;

        memset(&index, 0, sizeof(index));
        CHECK(ac_periodic_seen_lookup(&index, "a.json") == NULL,
              "scan dedup on an empty index admits every name");
        CHECK(ac_periodic_seen_insert(&index, "a.json") == 0 &&
              ac_periodic_seen_insert(&index, "b.json") == 0,
              "scan dedup indexes stored basenames");
        CHECK(ac_periodic_seen_lookup(&index, "a.json") != NULL,
              "scan dedup finds an already-stored manifest name");
        CHECK(ac_periodic_seen_lookup(&index, "b.json") != NULL,
              "scan dedup finds a later stored manifest name");
        CHECK(ac_periodic_seen_lookup(&index, "c.json") == NULL,
              "scan dedup admits an unseen manifest name");
        CHECK(ac_periodic_seen_insert(&index, "a.json") == 0,
              "scan dedup reinsertion is idempotent");
    }

    {
        /* Log display escaping: control bytes in attacker-controlled
         * manifest names never reach the line-oriented log raw, while
         * ordinary name bytes are unchanged. */
        char buf[64];
        size_t off = 0;
        char small[8];
        size_t soff = 0;

        buf[0] = '\0';
        ac_periodic_append_layer_name(buf, sizeof(buf), &off,
                                      "evil\nname\x01\x7f");
        CHECK(strchr(buf, '\n') == NULL && strchr(buf, '\x01') == NULL &&
              strchr(buf, '\x7f') == NULL &&
              strcmp(buf, "evil?name??") == 0,
              "display escaping replaces control bytes with '?'");
        ac_periodic_append_layer_name(buf, sizeof(buf), &off, "utf8-\xc3\xa9");
        CHECK(strcmp(buf, "evil?name??, utf8-\xc3\xa9") == 0,
              "display escaping keeps the comma separator and UTF-8 bytes");
        memset(small, 'X', sizeof(small));
        small[0] = '\0';
        ac_periodic_append_layer_name(small, sizeof(small), &soff,
                                      "abcdefghij");
        CHECK(strlen(small) == sizeof(small) - 1 &&
              small[sizeof(small) - 1] == '\0',
              "display escaping stays NUL-terminated at the buffer cap");
    }

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }
    fprintf(stderr, "all checks passed\n");
    return 0;
}
