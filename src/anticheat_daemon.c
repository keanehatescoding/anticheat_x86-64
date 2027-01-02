/*
 * SPDX-License-Identifier: MIT OR GPL-2.0-only
 *
 * anticheat_daemon.c — userspace front-end for the kernel anticheat module.
 *
 * Commands:
 *   status                 module status
 *   protect --pid N        protect a running process
 *   protect --pid N --ns-of REFPID   protect a pid as seen inside the
 *                           pid namespace that host-pid REFPID lives in
 *                           (e.g. a sandboxed/containerized game whose
 *                           in-namespace pid is known but its host pid
 *                           isn't -- --comm below is usually simpler
 *                           when a comm name is available)
 *   protect --pid N --starttime T    protect that process only if its
 *                           start time is T (/proc/<pid>/stat field 22,
 *                           which scan prints), so never another process
 *                           that has been given pid N since
 *   protect --pid N --jit  mark this pid as a known JIT-using binary
 *                           (Mono/JVM/V8/...) -- anon-exec growth still
 *                           logs, at reduced severity, but isn't
 *                           auto-reported to the ban pipeline (also
 *                           works combined with --comm)
 *   protect --comm NAME    protect all processes matching NAME -- prefers
 *                           an exact /proc/<pid>/exe basename match
 *                           (untruncated), falling back to the raw,
 *                           15-char-truncated /proc/<pid>/comm string
 *                           when /proc/<pid>/exe isn't usable
 *   unprotect --pid N      remove protection
 *   unprotect --pid N --ns-of REFPID   remove protection from a pid as
 *                           seen inside the pid namespace that host-pid
 *                           REFPID lives in (same targeting as protect)
 *   unprotect --pid N --starttime T    same check as for protect
 *   list                   list protected processes
 *   scan --pid N           VMA scan (RWX detection)
 *   scan --pid N --ns-of REFPID   scan a pid as seen inside the pid
 *                           namespace that host-pid REFPID lives in
 *   scan --pid N --hash [--save|--check]   memory integrity baselines
 *   scan --pid N --check-hooks             Vulkan present-call hook check
 *   scan --pid N --check-preload           LD_PRELOAD/LD_AUDIT check (heuristic)
 *   scan --pid N --check-vklayers          Vulkan-layer env var check (heuristic)
 *   scan --pid N --check-implicit-layers   implicit Vulkan-layer manifest check (heuristic)
 *   syscalls               verify syscall table integrity
 *   modules                list modules + detect hidden modules
 *   vmcheck                VM/hypervisor detection (heuristic, CPUID + DMI)
 *   events [--watch]       dump pending security events (--watch: poll)
 *   lock | unlock          pin / unpin the kernel module
 *   start [--foreground]   monitoring daemon (poll events + periodic checks)
 *
 * Requires root (the kernel device only opens for CAP_SYS_ADMIN).
 */
#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdarg.h>
#include <stdint.h>
#include <errno.h>
#include <limits.h>
#include <fcntl.h>
#include <unistd.h>
#include <signal.h>
#include <time.h>
#include <dirent.h>
#include <ctype.h>
#include <cpuid.h>
#include <elf.h>
#include <netdb.h>
#include <poll.h>
#include <pwd.h>
#include <sys/prctl.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/syslog.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/limits.h>
#include <linux/seccomp.h>
#include <asm/unistd.h>

#include "ac_open.h"
#include "ac_worker.h"
#include "anticheat.h"
#include "sha256.h"

#define AC_BASELINE_DIR "/var/lib/anticheat/baselines"
#define AC_HASH_CAP      (16UL * 1024 * 1024)   /* max bytes hashed per mapping */
/* 64 KiB read chunk for hash_proc_mem(): the buffer is function-static (the
 * daemon is single-threaded, same rationale as proc_names[] below), and 64
 * KiB keeps BSS small while avoiding a 1 MiB on-stack array that is fragile
 * under small ulimit -s / LimitSTACK= (see #20). */
#define AC_READ_CHUNK    (64 * 1024)

static int dev_fd = -1;
static int g_verbose = 0;
static volatile sig_atomic_t g_stop = 0;

/* Ban-pipeline reporting (see the "server-side reporting" section below
 * for the actual implementation). Forward-declared so logmsg() -- defined
 * early, used everywhere -- can call it without moving the networking code
 * up here. */
static void ac_report(const char *event_type, const char *detail);

/* #34 privsep mode (implementation with the Vulkan JSON worker below).
 * Forward-declared so cmd_status()/cmd_start()/main() can probe and
 * report it without moving the worker code up here. */
#define AC_PRIVSEP_MODE_UNPROBED            0
#define AC_PRIVSEP_MODE_SPLIT               1
#define AC_PRIVSEP_MODE_MONOLITHIC          2
#define AC_PRIVSEP_MODE_UNAVAILABLE         3 /* probe failed: monolithic fallback */
#define AC_PRIVSEP_MODE_UNAVAILABLE_REQUIRED 4 /* probe failed, fallback forbidden */
static int ac_privsep_probe(void);
static int ac_privsep_use_worker(void);
static int ac_privsep_state_read(char *mode_buf, size_t mode_bufsz,
                                 int *consecutive_out, int *fallback_out,
                                 pid_t *pid_out);
static int ac_privsep_state_read_current(char *mode_buf, size_t mode_bufsz,
                                         int *consecutive_out,
                                         int *fallback_out, pid_t *pid_out,
                                         int *current_out);
static const char *ac_privsep_mode_str(void);
static void ac_privsep_reset_for_test(void);
/* #161 ELF symbol worker (implementation alongside the Vulkan worker). */
struct ac_elf_loc;
static int ac_elf_find_symbol_routed(int pid, int fd, const char *symbol,
                                     struct ac_elf_loc *loc,
                                     uint64_t *size_out);
static void ac_elf_render_pass_begin(void);
static unsigned int ac_elf_render_pass_start(const struct ac_prot_list *pl);
static void ac_elf_render_pass_end(void);
static void ac_privsep_worker_dispatch(int argc, char **argv);

/* ------------------------------------------------------------------ */
/* helpers                                                             */
/* ------------------------------------------------------------------ */
static void die(const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    exit(1);
}

/* logmsg()'s line buffer: anything longer is cut, so callers that print an
 * untrusted, variable-length value must budget for it (see
 * ac_fmt_environ_warning()). */
#define AC_LOG_LINE_MAX 512

static void logmsg(int pri, const char *fmt, ...)
{
    va_list ap;
    char buf[AC_LOG_LINE_MAX];

    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    syslog(pri, "%s", buf);
    if (pri <= LOG_WARNING || g_verbose)
        fprintf(stderr, "%s\n", buf);
    /* LOG_ALERT/LOG_CRIT are exactly the severities this file already uses
     * for genuine detections (ptrace deny, syscall hook, hidden module,
     * baseline tamper, anon-exec growth) -- LOG_WARNING/LOG_INFO are
     * operational messages (self-protect failures, startup/shutdown), not
     * violations. Reusing that existing severity split as the report
     * trigger avoids touching every call site individually. */
    if (pri <= LOG_CRIT)
        ac_report(pri <= LOG_ALERT ? "ALERT" : "CRITICAL", buf);
}

/* Trust-boundary clamps (#29): `el.count`, `pl.count` and `b.n_vmas` all
 * originate on the kernel side of the ioctl boundary. The daemon otherwise
 * treats the loaded module as a trust boundary (see the AC_IOCTL_VERSION
 * handshake in cmd_start, and the kzalloc-vs-kmalloc reasoning on the
 * kernel's own GET_EVENTS path): a stale or buggy module can hand back a
 * count larger than the array it describes. Each helper below caps the
 * value at the corresponding AC_MAX_* bound and warns at LOG_WARNING --
 * deliberately *not* CRIT/ALERT, so a mismatched module can't inject rows
 * into the ban pipeline via an inflated count. (The MODS_BEGIN count is
 * not clamped: unlike these best-effort periodic scans, a truncated module
 * walk must not report a clean verdict, so an over-cap count fails the
 * whole cross-check as inconclusive instead -- see crosscheck_modules().) */
static unsigned int clamp_event_count(unsigned int n)
{
    if (n > AC_MAX_EVENTS) {
        logmsg(LOG_WARNING, "kernel reported %u events (max %u); truncating",
               n, AC_MAX_EVENTS);
        return AC_MAX_EVENTS;
    }
    return n;
}

static unsigned int clamp_prot_count(unsigned int n)
{
    if (n > AC_MAX_PROTS) {
        logmsg(LOG_WARNING, "kernel reported %u protected processes (max %u); truncating",
               n, AC_MAX_PROTS);
        return AC_MAX_PROTS;
    }
    return n;
}

static unsigned int clamp_vma_count(unsigned int n)
{
    if (n > AC_MAX_VMAS) {
        logmsg(LOG_WARNING, "kernel reported %u VMAs (max %u); truncating",
               n, AC_MAX_VMAS);
        return AC_MAX_VMAS;
    }
    return n;
}

static int ioctl_ok(unsigned long req, void *arg);   /* defined just below */
static void ac_check_abi_version(const char *verb);

static int ac_open(const char *verb)
{
    dev_fd = open(AC_DEV_PATH, O_RDWR | O_CLOEXEC);
    if (dev_fd < 0)
        die("cannot open %s: %s (is the module loaded? try: sudo insmod anticheat.ko)",
            AC_DEV_PATH, strerror(errno));
    /* O_CLOEXEC atomically sets FD_CLOEXEC, but set it explicitly too for
     * kernels that ignore the flag and as defense in depth after the open. */
    fcntl(dev_fd, F_SETFD, FD_CLOEXEC);
    /* ABI version handshake at the one place every device-using subcommand
     * goes through (issue #29): it used to live only in cmd_start(), so
     * status/protect/unprotect/list/scan/syscalls/modules/events/lock could
     * all misparse structs from a stale module -- garbage fields, or an
     * out-of-range count that the clamp helpers then silently truncate --
     * while start alone refused to run. `verb` keeps start's original
     * "refusing to start" wording intact. */
    ac_check_abi_version(verb);
    return dev_fd;
}

static void ac_close(void)
{
    if (dev_fd >= 0) {
        close(dev_fd);
        dev_fd = -1;
    }
}

static int ioctl_ok(unsigned long req, void *arg)
{
    int r = ioctl(dev_fd, req, arg);

    if (r < 0)
        fprintf(stderr, "ioctl %#lx failed: %s\n", req, strerror(errno));
    return r;
}

/* Fail closed before any subcommand interprets a struct whose layout the
 * loaded module may disagree with. A mismatch is a build/deployment error,
 * never something a command should paper over with clamps or partial reads.
 * `verb` is only for the error message ("start" vs. the other commands). */
static void ac_check_abi_version(const char *verb)
{
    struct ac_status st;

    if (ioctl_ok(AC_IOCTL_STATUS, &st) < 0)
        die("cannot query module status via %s -- refusing to %s",
            AC_DEV_PATH, verb);
    if (st.version != AC_IOCTL_VERSION)
        die("ioctl ABI version mismatch: daemon built for "
            "AC_IOCTL_VERSION=%d, but the loaded kernel module reports "
            "version=%llu -- refusing to %s. Rebuild/reload a matching "
            "daemon and module pair.",
            AC_IOCTL_VERSION, st.version, verb);
}

static const char *ev_type_str(unsigned int t)
{
    switch (t) {
    case AC_EV_FORK:        return "FORK";
    case AC_EV_EXEC:        return "EXEC";
    case AC_EV_EXIT:        return "EXIT";
    case AC_EV_PTRACE:      return "PTRACE-DENIED";
    case AC_EV_PROCESS_VM:  return "PROCESS-VM-DENIED";
    case AC_EV_SYSCALL_HOOK:return "SYSCALL-HOOK";
    case AC_EV_SYSCALL_REDIRECT: return "SYSCALL-REDIRECT";
    case AC_EV_RWX:         return "RWX";
    case AC_EV_ANON_EXEC:   return "ANON-EXEC";
    case AC_EV_INFO:        return "INFO";
    case AC_EV_FORK_DROPPED:return "FORK-DROPPED";
    default:                return "UNKNOWN";
    }
}

static void format_event_time(char *buf, size_t bufsz, time_t t)
{
    /* localtime() returns NULL for out-of-range time_t values (a stale
     * or hostile kernel can hand print_event() an arbitrary u64
     * nanosecond timestamp) -- passing that NULL straight into
     * strftime() would crash the CLI/monitor display path (#29).
     * Fail safe instead: fall back to the raw epoch seconds so the
     * event is still shown, just without a wall-clock rendering. */
    struct tm *tm = localtime(&t);

    if (tm != NULL) {
        strftime(buf, bufsz, "%H:%M:%S", tm);
        return;
    }
    snprintf(buf, bufsz, "%lld", (long long)t);
}

static void print_event(const struct ac_event *e)
{
    time_t t = (time_t)(e->ts / 1000000000ULL);
    char ts[32];

    format_event_time(ts, sizeof(ts), t);
    printf("%s [%s] pid=%d comm=%s %s\n",
           ts, ev_type_str(e->type), e->pid, e->comm, e->data);
    fflush(stdout);
}

/* 1 = zombie/dead, 0 = readable and not zombie, -1 = unknown. */
static int ac_pid_is_unreaped_zombie(pid_t pid)
{
    char path[64], buf[512];
    FILE *f;
    char *rparen;
    size_t n = 0;

    snprintf(path, sizeof(path), "/proc/%d/stat", (int)pid);
    f = fopen(path, "r");
    if (!f)
        return -1;
    /* Read a bounded byte prefix across embedded newlines (comm may
     * contain one) before locating the final ')'. */
    while (n < sizeof(buf) - 1) {
        size_t got = fread(buf + n, 1, sizeof(buf) - 1 - n, f);

        if (got == 0)
            break;
        n += got;
    }
    if (ferror(f) || n == 0) {
        fclose(f);
        return -1;
    }
    fclose(f);
    buf[n] = '\0';
    rparen = strrchr(buf, ')');
    if (!rparen || rparen[1] != ' ' || !rparen[2])
        return -1;
    return (rparen[2] == 'Z' || rparen[2] == 'X') ? 1 : 0;
}

/* ------------------------------------------------------------------ */
/* command: status                                                     */
/* ------------------------------------------------------------------ */
static int cmd_status(void)
{
    struct ac_status st;

    ac_open("operate");
    if (ioctl_ok(AC_IOCTL_STATUS, &st) < 0)
        return 1;
    printf("anticheat kernel module\n");
    printf("  version           : %llu\n", st.version);
    printf("  syscall table     : %#llx\n", st.syscall_table_addr);
    printf("  protected procs   : %u\n", st.active_procs);
    printf("  events dropped    : %u\n", st.events_dropped);
    printf("  locked            : %u\n", st.locked);
    printf("  syscall hooks     : %u (last check)\n", st.syscall_hook_count);
    {
        char daemon_mode[64];
        int daemon_consec = 0, daemon_fallback = 0, daemon_current = 0;
        pid_t daemon_pid = -1;

        /* Prefer the running daemon's published state (mode +
         * consecutive worker-failure count + fallback flag): this
         * status process probe alone cannot see daemon-resident
         * degradation.  Accept the record as current only when the
         * daemon holds its live record lock on that exact inode (which
         * it releases before attempting a policy update, so a failed
         * publication leaves any leftover record visibly stale rather
         * than looking live); also keep the liveness/zombie check. */
        if (ac_privsep_state_read_current(daemon_mode, sizeof(daemon_mode),
                                          &daemon_consec, &daemon_fallback,
                                          &daemon_pid, &daemon_current) == 0 &&
            daemon_current &&
            daemon_pid > 0 &&
            (kill(daemon_pid, 0) == 0 || errno == EPERM) &&
            ac_pid_is_unreaped_zombie(daemon_pid) == 0) {
            printf("  privsep (vulkan json): %s (daemon pid %ld, "
                   "consecutive worker failures %d%s)\n",
                   daemon_mode, (long)daemon_pid, daemon_consec,
                   daemon_fallback ? ", monolithic fallback active" : "");
        } else {
            int privsep_mode = ac_privsep_probe();

            printf("  privsep (vulkan json): %s%s "
                   "(local probe; no current live daemon policy record)\n",
                   ac_privsep_mode_str(),
                   privsep_mode == AC_PRIVSEP_MODE_UNAVAILABLE ?
                       " (unavailable; monolithic fallback)" :
                   privsep_mode == AC_PRIVSEP_MODE_UNAVAILABLE_REQUIRED ?
                       " (unavailable; AC_PRIVSEP=required, per-call failures inconclusive)" :
                   privsep_mode == AC_PRIVSEP_MODE_MONOLITHIC ?
                       " (off via AC_VKLAYER_SPLIT/AC_PRIVSEP)" : "");
        }
    }
    ac_close();
    return 0;
}

/* ------------------------------------------------------------------ */
/* command: protect / unprotect / list                                */
/* ------------------------------------------------------------------ */
/* Returns the trimmed contents of /proc/pid/comm in buf (bufsz >=
 * AC_MAX_COMM + 1), or -1 if the pid doesn't exist / isn't readable. */
static int read_comm(int pid, char *buf, size_t bufsz)
{
    char path[64];
    int fd;
    ssize_t r;

    snprintf(path, sizeof(path), "/proc/%d/comm", pid);
    fd = open(path, O_RDONLY);
    if (fd < 0)
        return -1;
    r = read(fd, buf, bufsz - 1);
    close(fd);
    if (r <= 0)
        return -1;
    buf[r] = '\0';
    while (r > 0 && (buf[r - 1] == '\n' || buf[r - 1] == ' '))
        buf[--r] = '\0';
    return (int)r;
}

/* Defined further down (the scan command's helpers); forward-declared here
 * so pid_of_comm() can reuse it instead of duplicating the readlink. */
static char *proc_exe_path(int pid);

/* Returns 1 if /proc/<pid>/exe's basename exactly equals `comm`, 0 if
 * /proc/<pid>/exe is readable but definitively doesn't match, or -1 if it
 * can't be used to decide at all (process gone, EACCES reading another
 * user's /proc/<pid>/exe, or a deleted/replaced binary) -- the last case
 * is the caller's cue to fall back to the /proc/<pid>/comm string
 * heuristic instead, same as before this function existed.
 *
 * /proc/<pid>/exe resolves to the executable's real, untruncated
 * basename, unlike /proc/<pid>/comm which the kernel silently truncates
 * to TASK_COMM_LEN-1 (15) characters. That's the precision win from
 * issue #69: two differently-named binaries whose comm happens to
 * truncate to the same 15 characters are indistinguishable via comm
 * alone, but not via their exe basenames -- so preferring this check
 * avoids matching and protecting an unrelated helper process that merely
 * shares a truncated comm with the intended target. */
static int exe_path_matches(int pid, const char *comm)
{
    char *link = proc_exe_path(pid);
    const char *base;
    size_t n;

    if (!link)
        return -1;

    /* The kernel suffixes a deleted or replaced backing file's target
     * with " (deleted)"; that path no longer reliably identifies what's
     * actually running (the on-disk file may be a totally different
     * binary now, or gone outright), so don't treat it as authoritative
     * -- fall back to the comm heuristic instead of risking a wrong
     * match. */
    n = strlen(link);
    if (n > 10 && strcmp(link + n - 10, " (deleted)") == 0)
        return -1;

    base = strrchr(link, '/');
    base = base ? base + 1 : link;
    return strcmp(base, comm) == 0;
}

/* Single source of truth for "does pid identify as target name `comm`",
 * shared by pid_of_comm()'s initial /proc scan and cmd_protect()'s
 * immediately-before-the-ioctl TOCTOU re-check below -- both need the
 * exact same exe-basename-preferred, comm-string-fallback logic, and
 * having the re-check apply only the old plain comm compare would silently
 * reject every pid the exe-based match found (since that match exists
 * precisely for names whose truncated comm does *not* equal `comm`).
 *
 * Returns 1 on a match (and, if comm_out is non-NULL, copies pid's current
 * /proc/<pid>/comm string into it -- the same value that's always been
 * stored in the kernel registry's informational comm field, even when the
 * match itself was made via exe basename). Returns 0 otherwise. */
static int pid_identifies_as(int pid, const char *comm, char *comm_out,
                              size_t comm_out_sz)
{
    int exe_match = exe_path_matches(pid, comm);
    char buf[AC_MAX_COMM + 1];

    if (exe_match == 0)
        return 0;   /* exe readable and definitively not this target */

    if (exe_match < 0) {
        /* exe unusable (gone, permission denied on another user's
         * process, or a deleted/replaced binary) -- fall back to the
         * original comm-string match so this doesn't regress any case
         * the old code used to handle. */
        if (read_comm(pid, buf, sizeof(buf)) < 0 || strcmp(buf, comm) != 0)
            return 0;
    } else {
        /* exe_match == 1: matched via exe basename; still fetch the
         * (possibly truncated) comm string purely for display/registry
         * purposes, same field the kernel has always stored. */
        if (read_comm(pid, buf, sizeof(buf)) < 0)
            buf[0] = '\0';
    }
    if (comm_out)
        snprintf(comm_out, comm_out_sz, "%s", buf);
    return 1;
}

static int pid_of_comm(const char *comm, int *pids, int max)
{
    DIR *d;
    struct dirent *de;
    /* Total matches, not just stored ones: the caller needs to know when
     * the fixed-size array truncated the result, so a partial protect
     * can't be reported as a complete one. */
    int total = 0;

    d = opendir("/proc");
    if (!d)
        die("opendir /proc: %s", strerror(errno));
    while ((de = readdir(d)) != NULL) {
        int pid;

        if (de->d_name[0] < '0' || de->d_name[0] > '9')
            continue;
        pid = atoi(de->d_name);
        if (pid <= 0)
            continue;

        /* Top-level /proc/[N] entries are always keyed by tgid: a
         * non-leader thread only ever shows up under
         * /proc/[tgid]/task/[tid], never as its own top-level /proc
         * entry. So every pid this loop collects is already the
         * thread-group leader -- "tgid-stable" per issue #69 -- with no
         * extra lookup needed. */

        if (pid_identifies_as(pid, comm, NULL, 0)) {
            if (total < max)
                pids[total] = pid;
            total++;
        }
    }
    closedir(d);
    return total;
}

/* Strict positive-pid parse for --pid/--ns-of CLI arguments, same
 * rationale as ac_env_interval() above: atoi() silently truncates
 * trailing garbage ("12foo" -> 12) instead of rejecting it, so an
 * operator typo acts on the wrong pid with no error at all. Unlike
 * ac_env_interval()'s env-var fallback-to-default behavior, a bad CLI
 * argument is fatal -- die() rather than silently substituting a
 * default pid. */
static int ac_parse_pid(const char *s, const char *what)
{
    char *end;
    long v;

    errno = 0;
    v = strtol(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || v <= 0 || v > INT_MAX)
        die("invalid %s '%s': must be a positive integer pid", what, s);
    return (int)v;
}

/* --starttime: the start time that `scan` prints, so the same number. */
static unsigned long long ac_parse_starttime(const char *s)
{
    char *end;
    unsigned long long v;

    errno = 0;
    v = strtoull(s, &end, 10);
    if (errno != 0 || *s < '0' || *s > '9' || *end != '\0' || v == 0)
        die("invalid --starttime '%s': must be a positive integer", s);
    return v;
}

/* ADD_PROC or DEL_PROC. Says so if the pid now names another process. */
static int ac_proc_ioctl(unsigned long req, struct ac_proc_id *id)
{
    int r = ioctl(dev_fd, req, id);

    if (r < 0 && errno == ESTALE)
        fprintf(stderr, "pid %d is another process now: its start time is "
                "not %llu\n", id->pid, id->starttime);
    else if (r < 0)
        fprintf(stderr, "ioctl %#lx failed: %s\n", req, strerror(errno));
    return r;
}

static int cmd_protect(int argc, char **argv)
{
    unsigned long long starttime = 0;
    struct ac_proc_id id;
    int pid = -1, ref_pid = -1, jit = 0, i, n;
    const char *comm = NULL;

    for (i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--pid") == 0) {
            if (i + 1 >= argc)
                die("usage: --pid requires a value");
            pid = ac_parse_pid(argv[++i], "--pid");
        } else if (strcmp(argv[i], "--comm") == 0) {
            if (i + 1 >= argc)
                die("usage: --comm requires a value");
            comm = argv[++i];
        } else if (strcmp(argv[i], "--ns-of") == 0) {
            if (i + 1 >= argc)
                die("usage: --ns-of requires a value");
            ref_pid = ac_parse_pid(argv[++i], "--ns-of");
        } else if (strcmp(argv[i], "--starttime") == 0) {
            if (i + 1 >= argc)
                die("usage: --starttime requires a value");
            starttime = ac_parse_starttime(argv[++i]);
        } else if (strcmp(argv[i], "--jit") == 0)
            jit = 1;
    }
    if (pid < 0 && !comm)
        die("usage: anticheat protect --pid N [--ns-of REFPID] "
            "[--starttime T] [--jit] | --comm NAME [--jit]");
    if (ref_pid >= 0 && comm)
        die("usage: --ns-of cannot be combined with --comm");
    if (ref_pid >= 0 && pid < 0)
        die("usage: --ns-of requires --pid");
    if (starttime && pid < 0)
        die("usage: --starttime requires --pid");
    if (starttime && comm)
        die("usage: --starttime cannot be combined with --comm");

    ac_open("operate");
    if (comm) {
        int pids[256];
        int protected_count = 0;

        n = pid_of_comm(comm, pids, 256);
        if (n == 0) {
            fprintf(stderr, "no process with comm '%s'\n", comm);
            return 1;
        }
        if (n > 256) {
            fprintf(stderr,
                    "warning: %d processes match '%s', protecting only the first 256\n",
                    n, comm);
            n = 256;
        }
        for (i = 0; i < n; i++) {
            char cur_comm[AC_MAX_COMM + 1];

            memset(&id, 0, sizeof(id));
            /* pids[i] may have exited since the scan, and been reused by an
             * unrelated process. So take its start time first, then check
             * that it still matches, and have the kernel refuse the pid if
             * the start time is another one by then: the process checked
             * here is the one that gets protected, or none is (#36). The
             * check uses the same exe-basename-preferred match as
             * pid_of_comm() -- the plain comm string alone would reject
             * every pid that was only found via its exe basename. */
            if (ac_proc_start_time(pids[i], &id.starttime) != 0 ||
                !pid_identifies_as(pids[i], comm, cur_comm, sizeof(cur_comm))) {
                fprintf(stderr,
                        "skipping pid %d: no longer matches '%s' (exited/reused?)\n",
                        pids[i], comm);
                continue;
            }
            id.pid = pids[i];
            id.jit_allowed = jit;
            snprintf(id.comm, sizeof(id.comm), "%.*s",
                     (int)sizeof(id.comm) - 1, cur_comm);
            if (ac_proc_ioctl(AC_IOCTL_ADD_PROC, &id) == 0) {
                printf("protected pid %d (%s)\n", pids[i], id.comm);
                protected_count++;
            }
        }
        printf("%d process(es) protected\n", protected_count);
        if (protected_count == 0)
            return 1;
    } else {
        memset(&id, 0, sizeof(id));
        id.pid = pid;
        id.ref_pid = ref_pid;
        id.jit_allowed = jit;
        id.starttime = starttime;
        if (ac_proc_ioctl(AC_IOCTL_ADD_PROC, &id) < 0)
            return 1;
        printf("protected pid %d (%s)\n", pid, id.comm);
    }
    ac_close();
    return 0;
}

static int cmd_unprotect(int argc, char **argv)
{
    unsigned long long starttime = 0;
    struct ac_proc_id id;
    int pid = -1, ref_pid = -1, i;

    for (i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--pid") == 0) {
            if (i + 1 >= argc)
                die("usage: --pid requires a value");
            pid = ac_parse_pid(argv[++i], "--pid");
        } else if (strcmp(argv[i], "--ns-of") == 0) {
            if (i + 1 >= argc)
                die("usage: --ns-of requires a value");
            ref_pid = ac_parse_pid(argv[++i], "--ns-of");
        } else if (strcmp(argv[i], "--starttime") == 0) {
            if (i + 1 >= argc)
                die("usage: --starttime requires a value");
            starttime = ac_parse_starttime(argv[++i]);
        }
    }
    if (pid < 0)
        die("usage: anticheat unprotect --pid N [--ns-of REFPID] "
            "[--starttime T]");

    ac_open("operate");
    memset(&id, 0, sizeof(id));
    id.pid = pid;
    id.ref_pid = ref_pid;
    id.starttime = starttime;
    if (ac_proc_ioctl(AC_IOCTL_DEL_PROC, &id) < 0)
        return 1;
    printf("protection removed from pid %d\n", pid);
    ac_close();
    return 0;
}

static int cmd_list(void)
{
    struct ac_prot_list pl;
    unsigned int i;

    ac_open("operate");
    memset(&pl, 0, sizeof(pl));
    if (ioctl_ok(AC_IOCTL_LIST_PROTECTED, &pl) < 0)
        return 1;
    pl.count = clamp_prot_count(pl.count);
    printf("%u protected process(es):\n", pl.count);
    for (i = 0; i < pl.count; i++)
        printf("  pid %-8d %-16s jit=%s\n", pl.items[i].pid,
               pl.items[i].comm, pl.items[i].jit_allowed ? "yes" : "no");
    ac_close();
    return 0;
}

/* ------------------------------------------------------------------ */
/* command: scan (VMA + optional hash baseline)                        */
/* ------------------------------------------------------------------ */
static char *proc_exe_path(int pid)
{
    static char link[PATH_MAX];
    ssize_t n;
    char p[64];

    snprintf(p, sizeof(p), "/proc/%d/exe", pid);
    n = readlink(p, link, sizeof(link) - 1);
    if (n < 0)
        return NULL;
    link[n] = '\0';
    return link;
}

/* hash [start, start+size) as read through `mem_fd`, an already-open
 * /proc/<pid>/mem fd; returns 0 on success. Takes an fd rather than a pid
 * so callers hashing several VMAs of the same process open it once
 * instead of once per VMA. */
static int hash_proc_mem(int mem_fd, uint64_t start, uint64_t size,
                         char out_hex[65])
{
    ac_sha256_ctx ctx;
    uint64_t done = 0;
    /* Static, not stack: 1 MiB (now 64 KiB) of stack per VMA hash is fragile
     * under a reduced ulimit -s / LimitSTACK= in a root process. Safe
     * because the daemon is single-threaded (same as proc_names[]); the
     * fork()ed resolve/connect helpers never call this. */
    static uint8_t buf[AC_READ_CHUNK];

    ac_sha256_init(&ctx);
    while (done < size) {
        uint64_t want = size - done;
        ssize_t r;

        if (want > sizeof(buf))
            want = sizeof(buf);
        do {
            r = pread(mem_fd, buf, want, (off_t)(start + done));
        } while (r < 0 && errno == EINTR);
        if (r < 0) {
            /* Part of the range is unreadable (swapped, a hole, or made
             * unreadable on purpose): the digest would silently cover only
             * part of the range, so fail the whole hash instead of
             * reporting a false match/mismatch against the baseline. */
            return -1;
        }
        if (r == 0)
            break;   /* short read: handled below, same as any other gap */
        ac_sha256_update(&ctx, buf, (size_t)r);
        done += (uint64_t)r;
    }
    if (done < size) {
        /* pread() hit EOF before covering the whole requested range --
         * the same silent-partial-coverage case as the r < 0 branch
         * above, just via a short read instead of an error. */
        return -1;
    }
    {
        uint8_t d[32];
        static const char hexd[] = "0123456789abcdef";
        int i;
        ac_sha256_final(&ctx, d);
        for (i = 0; i < 32; i++) {
            out_hex[i * 2] = hexd[d[i] >> 4];
            out_hex[i * 2 + 1] = hexd[d[i] & 0xf];
        }
        out_hex[64] = '\0';
    }
    return 0;
}

/* All AC_* overrides go through here instead of getenv() directly.
 * secure_getenv() returns NULL when the process started across a real
 * credential transition (setuid/setgid exec, file capabilities, or an
 * LSM-forced transition -- i.e. AT_SECURE is set), so a privileged
 * daemon never trusts environment inherited from a less-privileged
 * caller across such a boundary. This binary is installed mode 0755
 * with no setuid bit or file capabilities, so that boundary does not
 * exist today; the wrapper is defense-in-depth for a future install
 * mode, at zero cost while it is a no-op.
 * Deliberately NOT filtered: variables passed via sudo/sudo -E. sudo
 * elevates before execve(), so the daemon starts with ruid == euid ==
 * 0 and AT_SECURE unset, where secure_getenv() == getenv(). That is
 * intended, not a gap: anyone able to invoke the daemon through sudo
 * is already the trusted operator (see THREAT_MODEL.md) with strictly
 * stronger attacks available (SIGKILL the daemon, unload an unlocked
 * module), and legitimate flows depend on sudo-passed overrides
 * (Makefile install-deck's sudo AC_BASELINE_DIR=... start, test.sh's
 * AC_*_INTERVAL overrides). */

static const char *ac_getenv(const char *name)
{
    return secure_getenv(name);
}

static const char *ac_baseline_dir(void)
{
    const char *e = ac_getenv("AC_BASELINE_DIR");

    return (e && *e) ? e : AC_BASELINE_DIR;
}

/* Strict positive-integer parse for interval-override env vars, shared by
 * every ac_*_check_interval() below. atoi() (the previous implementation,
 * used identically six times over) can't tell "unset/garbage" apart from
 * an explicit 0 and has no overflow bound; strtol() lets us reject both a
 * malformed value (trailing garbage, non-numeric, empty) and one that
 * over/underflows int, falling back to the caller's default in either
 * case instead of silently misbehaving on operator typos. */
static int ac_env_interval(const char *envname, int default_secs)
{
    const char *e = ac_getenv(envname);
    char *end;
    long v;

    if (!e || !*e)
        return default_secs;
    errno = 0;
    v = strtol(e, &end, 10);
    if (errno != 0 || *end != '\0' || end == e || v <= 0 || v > INT_MAX)
        return default_secs;
    return (int)v;
}

/* How often the daemon re-hashes protected processes' executables against
 * saved baselines. Overridable via AC_BASELINE_CHECK_INTERVAL (seconds) so
 * test.sh can exercise this on a live kernel without a real 60s wait. */
static int ac_baseline_check_interval(void)
{
    return ac_env_interval("AC_BASELINE_CHECK_INTERVAL", 60);
}

/* How often scan_protected_periodic() re-scans every protected process's
 * VMAs (RWX + anon-exec growth). Overridable via AC_SCAN_CHECK_INTERVAL
 * (seconds), mirroring ac_baseline_check_interval() above, so test.sh can
 * exercise two consecutive anon-exec scan cycles without a real 60s+
 * wait for the default 30s interval. */
static int ac_scan_check_interval(void)
{
    return ac_env_interval("AC_SCAN_CHECK_INTERVAL", 30);
}

static void ac_mkdir_baselines(void)
{
    const char *d = ac_baseline_dir();
    const char *slash = strrchr(d, '/');
    char parent[PATH_MAX];

    if (slash && slash != d) {
        snprintf(parent, sizeof(parent), "%.*s", (int)(slash - d), d);
        mkdir(parent, 0755);
    }
    mkdir(d, 0755);
}

static void baseline_path_for(const char *path, char out[PATH_MAX])
{
    char hex[65];

    ac_sha256_hex(path, strlen(path), hex);
    snprintf(out, PATH_MAX, "%s/%s.txt", ac_baseline_dir(), hex);
}

/* One baseline file per path (see baseline_path_for()) can hold multiple
 * records: a shared library with more than one executable PT_LOAD segment
 * maps as several distinct file-backed VMAs of the same path, each at its
 * own file offset. Keying/matching on (inode, offset) rather than path
 * alone -- and appending instead of truncating on --save -- keeps every
 * segment's baseline independent instead of the last --save silently
 * overwriting the others (#51). inode is redundant with the path hash in
 * the filename but is cheap to double check and free from path/rename
 * ambiguity within a single file's records. */
#define AC_BASELINE_MAX_RECORDS 256

struct ac_baseline_rec {
    unsigned long long inode;
    unsigned long long offset;
    unsigned long long size;
    char hex[65];
};

/* out_legacy (may be NULL) is set to 1 if a line failed the current
 * 4-field (inode, offset, size, hex) parse but matches the pre-#51
 * 3-field (start, size, hex) format -- i.e. a baseline saved by a daemon
 * build predating per-segment records. Those lines are otherwise
 * silently unreadable now (they carry no inode/offset to match against),
 * so callers use this to tell "never baselined" apart from "baselined by
 * an old daemon build, needs --save again" instead of reporting both
 * identically. NULL when the caller is about to overwrite the file
 * anyway (baseline_save_record()'s own reload below) since a legacy line
 * there just needs dropping, not reporting. */
static int baseline_load_records(const char *blpath, struct ac_baseline_rec *out,
                                  int *out_legacy)
{
    FILE *f = fopen(blpath, "r");
    char line[512];
    int n = 0;

    if (out_legacy)
        *out_legacy = 0;
    if (!f)
        return 0;
    while (n < AC_BASELINE_MAX_RECORDS && fgets(line, sizeof(line), f)) {
        struct ac_baseline_rec *r = &out[n];

        if (sscanf(line, "%llx %llx %llx %64s",
                   &r->inode, &r->offset, &r->size, r->hex) == 4) {
            n++;
            continue;
        }
        if (out_legacy) {
            unsigned long long a, b;
            char hex[65];

            if (sscanf(line, "%llx %llx %64s", &a, &b, hex) == 3)
                *out_legacy = 1;
        }
    }
    fclose(f);
    return n;
}

/* baseline_save_record()'s "file already holds AC_BASELINE_MAX_RECORDS
 * *other* segments' records" case -- distinct from a plain I/O failure
 * (errno-bearing, return -1) so cmd_scan can tell the operator what
 * actually happened instead of a generic "cannot write baseline". */
#define AC_BASELINE_SAVE_FULL (-2)

/* Replaces this (inode, offset, size) segment's record in place, leaving
 * every other segment's record already saved for this path untouched --
 * including one at the same (inode, offset) but a different size, since
 * two distinct file-backed VMAs can legitimately share a starting file
 * offset while covering different lengths (e.g. the same region mapped
 * twice at different addresses).
 *
 * The whole read-modify-write is done under an flock() held on blpath
 * itself, and written out via a same-directory temp file + rename()
 * rather than truncating blpath in place: without the lock, two
 * concurrent `scan --hash --save` runs against the same path (e.g. two
 * segments of one library scanned back to back mid-race) could each
 * load the same old contents and have the second's rename silently
 * discard the first's new record; without the temp file, a write error
 * or a process killed mid-fprintf() loop leaves blpath truncated with
 * only some of the previously-valid records rewritten -- exactly the
 * kind of silent baseline-coverage loss this file exists to prevent
 * (#51). rename() within the same directory is atomic, so a reader
 * (baseline_load_records()) never observes a half-written file. */
static int baseline_save_record(const char *blpath, unsigned long long inode,
                                 unsigned long long offset, unsigned long long size,
                                 const char *hex)
{
    struct ac_baseline_rec recs[AC_BASELINE_MAX_RECORDS];
    char tmp_path[PATH_MAX], lock_path[PATH_MAX];
    int i, kept = 0, n, lock_fd, tmp_fd, saved_errno;
    FILE *f;
    struct stat lst;

    /* Reject symlink baseline files: blpath is derived from SHA256(path)
     * under AC_BASELINE_DIR, which should never be a symlink. An attacker
     * with write access to the baseline dir could otherwise swap it for a
     * symlink to an arbitrary file and have the daemon overwrite it via the
     * save path. O_NOFOLLOW alone on the open below would give ELOOP,
     * but lstat lets us fail closed explicitly before flock. */
    if (lstat(blpath, &lst) == 0 && S_ISLNK(lst.st_mode)) {
        errno = ELOOP;
        return -1;
    }

    /* flock() locks whatever inode the path resolves to *at open time*.
     * Locking blpath itself doesn't work here: once a writer's rename()
     * below swaps in a new inode, its own still-held lock refers to the
     * now-unlinked old one, so a second writer that opens blpath *after*
     * that rename gets the new inode and acquires an uncontended lock on
     * it immediately -- no real mutual exclusion between concurrent
     * writers' read-modify-write windows, silently losing whichever one
     * loses the final rename(). Lock a separate, never-renamed .lock file
     * instead, so every writer contends on the same stable inode
     * regardless of how many renames have happened to blpath. */
    if (snprintf(lock_path, sizeof(lock_path), "%s.lock", blpath) >=
        (int)sizeof(lock_path)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    lock_fd = open(lock_path, O_RDWR | O_CREAT | O_NOFOLLOW, 0644);
    if (lock_fd < 0)
        return -1;
    if (flock(lock_fd, LOCK_EX) < 0) {
        saved_errno = errno;
        close(lock_fd);
        errno = saved_errno;
        return -1;
    }

    n = baseline_load_records(blpath, recs, NULL);
    for (i = 0; i < n; i++)
        if (recs[i].inode != inode || recs[i].offset != offset ||
            recs[i].size != size)
            recs[kept++] = recs[i];

    if (kept == AC_BASELINE_MAX_RECORDS) {
        /* Every slot already belongs to some other segment of this same
         * path -- there's no room for this one without dropping one of
         * them. Fail loudly rather than quietly writing back the same
         * `kept` records and claiming success while this segment ends
         * up with no baseline at all. */
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return AC_BASELINE_SAVE_FULL;
    }

    if (snprintf(tmp_path, sizeof(tmp_path), "%s.tmpXXXXXX", blpath) >=
        (int)sizeof(tmp_path)) {
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        errno = ENAMETOOLONG;
        return -1;
    }
    tmp_fd = mkstemp(tmp_path);
    if (tmp_fd < 0) {
        saved_errno = errno;
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        errno = saved_errno;
        return -1;
    }
    fchmod(tmp_fd, 0644);
    f = fdopen(tmp_fd, "w");
    if (!f) {
        saved_errno = errno;
        close(tmp_fd);
        unlink(tmp_path);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        errno = saved_errno;
        return -1;
    }

    for (i = 0; i < kept; i++)
        fprintf(f, "%llx %llx %llx %s\n", recs[i].inode, recs[i].offset,
                recs[i].size, recs[i].hex);
    fprintf(f, "%llx %llx %llx %s\n", inode, offset, size, hex);

    if (fflush(f) != 0 || fsync(tmp_fd) != 0 || fclose(f) != 0) {
        saved_errno = errno;
        unlink(tmp_path);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        errno = saved_errno;
        return -1;
    }
    if (rename(tmp_path, blpath) < 0) {
        saved_errno = errno;
        unlink(tmp_path);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        errno = saved_errno;
        return -1;
    }

    flock(lock_fd, LOCK_UN);
    close(lock_fd);
    return 0;
}

/* Verifying baselines per *run*, not per VMA (#86).
 *
 * A baseline record covers the (inode, file-offset range) one executable
 * VMA had at --save time. Matching it only against a VMA with that exact
 * (inode, offset, size) let a cheat patch text and then split the VMA
 * with madvise(MADV_DONTFORK) on one page (the differing VM_DONTCOPY flag
 * keeps the pieces from re-merging, and they all stay R-X): the first
 * fragment hit the "different mapping size" WARNING path and every later
 * fragment had no record at its offset at all, so a baselined mapping
 * went from CRIT to WARNING/silence.
 *
 * A split doesn't move anything, though: the fragments stay virtually
 * adjacent with contiguous file offsets. So executable file-backed VMAs
 * are first coalesced back into maximal runs of that shape, and each
 * record is checked against the run that contains its file range,
 * hashing across the fragment boundaries (/proc/<pid>/mem doesn't care
 * about VMA edges). Splitting therefore changes nothing about the
 * verdict. A record that overlaps a run but isn't fully inside it (a
 * fragment was unmapped, remapped elsewhere or made non-executable)
 * can no longer be verified, and is reported as such at CRIT, not
 * quietly downgraded. */
struct ac_bl_vma {
    unsigned long long start;
    unsigned long long end;
    unsigned long long offset;
    unsigned long long inode;
    char path[AC_VMA_PATH];
};

/* The executable file-backed VMAs of the process being checked, gathered
 * from the scan snapshot before any run is verified. Static for the same
 * reason as hash_proc_mem()'s buffer: ~650 KiB is too much stack, and
 * the daemon is single-threaded. */
static struct ac_bl_vma g_bl_vmas[AC_MAX_VMAS];

/* Index one past the last VMA of the run starting at v[i]: the following
 * entries extend it while they map the same file, start exactly where
 * the previous one ended, and continue its file offsets. Callers only
 * pass executable file-backed VMAs, in address order, so a fragment
 * made non-executable (or unmapped) shows up here as a gap that ends
 * the run. */
static int baseline_run_end(const struct ac_bl_vma *v, int nv, int i)
{
    int j = i + 1;

    while (j < nv && v[j].inode == v[i].inode &&
           strcmp(v[j].path, v[i].path) == 0 &&
           v[j].start == v[j - 1].end &&
           v[j].offset == v[j - 1].offset + (v[j - 1].end - v[j - 1].start))
        j++;
    return j;
}

enum {
    AC_BL_UNBASELINED,  /* no record overlaps this run */
    AC_BL_LEGACY,       /* none, but the file holds pre-#51 records */
    AC_BL_OK,           /* every record inside the run matched */
    AC_BL_HASH_FAILED,  /* a record's range couldn't be read */
    AC_BL_PARTIAL,      /* a record overlaps the run where no fitting one covers it */
    AC_BL_MISMATCH,     /* a record's content differs */
};

struct ac_bl_run_result {
    int verdict;
    /* The record `verdict` is about (MISMATCH, PARTIAL, HASH_FAILED). */
    unsigned long long off, size;
    /* MISMATCH only: no record has exactly this run's (capped) extent,
     * i.e. the mapping is also a different size than when it was saved
     * -- worth a "rebuilt in place? re-run --save" hint on the CRIT. */
    int len_changed;
};

/* Check every baseline record for the run v[i..j) against memory.
 * *mem_fd is opened lazily from /proc/<pid>/mem the first time a record
 * actually needs hashing (most runs have none), and left open for the
 * caller to reuse and close; -1 means "not opened yet", -2 "open failed,
 * don't retry". The worst verdict wins (enum order above). */
static void baseline_check_run(const struct ac_bl_vma *v, int i, int j,
                               int pid, int *mem_fd,
                               struct ac_bl_run_result *res)
{
    static struct ac_baseline_rec recs[AC_BASELINE_MAX_RECORDS];
    unsigned long long rs = v[i].offset;
    unsigned long long re = v[j - 1].offset + (v[j - 1].end - v[j - 1].start);
    unsigned long long run_len = re - rs;
    /* What each record is to this run: 0 = elsewhere, 1 = fits, 2 = partly
     * overlaps it. */
    static unsigned char kind[AC_BASELINE_MAX_RECORDS];
    char blpath[PATH_MAX], hex[65];
    int k, n, legacy = 0;

    memset(res, 0, sizeof(*res));
    res->verdict = AC_BL_UNBASELINED;
    if (run_len > AC_HASH_CAP)
        run_len = AC_HASH_CAP;
    res->len_changed = 1;

    baseline_path_for(v[i].path, blpath);
    n = baseline_load_records(blpath, recs, &legacy);
    for (k = 0; k < n; k++) {
        const struct ac_baseline_rec *r = &recs[k];
        int verdict;

        kind[k] = 0;
        if (r->inode != v[i].inode || r->size == 0 ||
            r->offset + r->size < r->offset)
            continue;
        if (r->offset + r->size <= rs || r->offset >= re)
            continue;                       /* another segment's record */
        if (r->offset < rs || r->offset + r->size > re) {
            kind[k] = 2;
            continue;
        }

        kind[k] = 1;
        if (r->offset == rs && r->size == run_len)
            res->len_changed = 0;
        if (*mem_fd == -1) {
            *mem_fd = ac_open_proc_regular(pid, "mem", O_RDONLY,
                                           AC_START_CAPTURE, NULL);
            if (*mem_fd < 0)
                *mem_fd = -2;
        }
        if (*mem_fd < 0 ||
            hash_proc_mem(*mem_fd, v[i].start + (r->offset - rs), r->size,
                          hex) < 0)
            verdict = AC_BL_HASH_FAILED;
        else if (strcmp(hex, r->hex) != 0)
            verdict = AC_BL_MISMATCH;
        else
            verdict = AC_BL_OK;
        if (verdict > res->verdict) {
            res->verdict = verdict;
            res->off = r->offset;
            res->size = r->size;
        }
    }

    /* A partly-overlapping record is excused only where records that fit
     * the run cover its whole overlap with it: two records can
     * legitimately share an offset at different sizes (see
     * baseline_save_record()), and the one this mapping was saved as is
     * the one that fits. Any byte of the overlap no fitting record hashed
     * -- e.g. a patched page past a smaller same-offset record, with the
     * larger record's tail unmapped -- leaves it PARTIAL. */
    for (k = 0; k < n && res->verdict < AC_BL_PARTIAL; k++) {
        unsigned long long lo, hi;
        int m, grew = 1;

        if (kind[k] != 2)
            continue;
        lo = recs[k].offset > rs ? recs[k].offset : rs;
        hi = recs[k].offset + recs[k].size < re ?
             recs[k].offset + recs[k].size : re;
        /* Advance lo across fitting records until it reaches hi or
         * nothing starts at or before it. */
        while (lo < hi && grew) {
            grew = 0;
            for (m = 0; m < n; m++) {
                if (kind[m] == 1 && recs[m].offset <= lo &&
                    recs[m].offset + recs[m].size > lo) {
                    lo = recs[m].offset + recs[m].size;
                    grew = 1;
                }
            }
        }
        if (lo < hi) {
            res->verdict = AC_BL_PARTIAL;
            res->off = recs[k].offset;
            res->size = recs[k].size;
        }
    }
    if (res->verdict == AC_BL_UNBASELINED && legacy)
        res->verdict = AC_BL_LEGACY;
}

/* ------------------------------------------------------------------ */
/* render-hook detection (frame-present-call inline-hook check)        */
/*                                                                      */
/* ESP/wallhack/aimbot overlays typically work by hooking the graphics */
/* API's frame-present call. On Linux this check targets three:        */
/* vkQueuePresentKHR in libvulkan.so covers native Vulkan games AND    */
/* Proton D3D9/10/11/12 titles, since DXVK/VKD3D-Proton translate D3D  */
/* down to Vulkan; glXSwapBuffers in libGL.so covers native OpenGL     */
/* games and older Proton titles still on wined3d's GL backend instead */
/* of DXVK; eglSwapBuffers in libEGL.so covers anything using EGL      */
/* instead of GLX to create its GL/GLES context, increasingly common   */
/* under Wayland and for GLES-based engines. A process only using one  */
/* or two of the three cleanly reports the rest as "not loaded", not   */
/* an error -- see check_render_hooks() below.                         */
/*                                                                      */
/* Detection needs no signature database: we read the exact same       */
/* on-disk file the target has mapped, parse out the target symbol's   */
/* file-relative offset and its first bytes there, and compare against */
/* the same bytes read from the target's memory at the equivalent      */
/* runtime address. A classic inline/trampoline hook (redirecting the  */
/* function to a jmp into injected code) changes those leading bytes;  */
/* a clean process matches byte-for-byte. The "known good" copy can't  */
/* go stale across distros or loader versions since it's whatever the  */
/* target itself is using, read fresh at check time.                   */
/*                                                                      */
/* Deliberately never dlopen()s that file: it's opened through the    */
/* target's /proc/<pid>/map_files/ (see load_render_reference() below),*/
/* i.e. whatever file the target chose to map, which is not a trusted  */
/* input -- a process can map any file it likes under a library's     */
/* name. dlopen()ing an attacker-chosen file means running its         */
/* constructors (DT_INIT/.init_array) as root. The ELF section headers */
/* and symbol table are parsed directly with plain pread() instead --  */
/* pure data reads, no code from that file is ever executed.           */
/*                                                                      */
/* Known blind spot, documented rather than silently missed: a cheat   */
/* that hooks via LD_PRELOAD interposition or a malicious Vulkan layer */
/* (VK_LAYER_*) rather than patching vkQueuePresentKHR's bytes in      */
/* place is not caught by this check -- see README.                    */
/* ------------------------------------------------------------------ */
/* Fallback comparison length when the ELF symbol table doesn't carry a
 * usable st_size (0, or absurdly large -- that field is read from the
 * same attacker-influenceable file as everything else here, see the
 * mount-namespace block comment above, so it's bounded, never trusted
 * outright). AC_HOOK_CHECK_MIN_BYTES/MAX_BYTES clamp whatever st_size
 * *does* say to a sane range either way. */
#define AC_HOOK_CHECK_DEFAULT_BYTES 32
#define AC_HOOK_CHECK_MIN_BYTES 8
#define AC_HOOK_CHECK_MAX_BYTES 512
#define AC_ELF_MAX_SHNUM    2048           /* generous; real .so files have <100 */
#define AC_ELF_MAX_STRTAB   (4 * 1024 * 1024)
#define AC_ELF_MAX_SYMS     500000
#define AC_ELF_MAX_PHNUM    256            /* generous; real .so files have <15 */
#define AC_ELF_MAX_LOADS    16             /* generous; real .so files have <8 */

/* Where a symbol's bytes live in its library file: file_off is the
 * symbol itself, [seg_off, seg_end) the file-backed extent of the
 * executable PT_LOAD containing it. load[] has every file-backed
 * PT_LOAD, that one included: a load puts each at a fixed distance from
 * the others, so they say where else the same load has the file mapped.
 * `shift` is how much larger the segment's vaddr-minus-file-offset is
 * than the symbol's segment's (modulo 2^64). Unused entries are zero. */
struct ac_elf_load {
    uint64_t off;
    uint64_t end;
    uint64_t shift;
};

struct ac_elf_loc {
    uint64_t file_off;
    uint64_t seg_off;
    uint64_t seg_end;
    uint64_t nloads;
    struct ac_elf_load load[AC_ELF_MAX_LOADS];
};

/* Translates a symbol's st_value (a *virtual address* relative to the
 * library's load base) into the file offset holding its bytes, via the
 * PT_LOAD program header that contains it (#85). st_value only equals
 * the file offset when that segment has p_vaddr == p_offset, which
 * GNU ld's default layout happens to give the text segment but lld
 * (and some gold/mold layouts, e.g. -z separate-code) routinely do not
 * -- comparing against pread(st_value) there reads unrelated bytes and
 * flags a clean library as hooked. Also requires the containing segment
 * to be PF_X: a "present-call" symbol that doesn't live in executable
 * code isn't something this check knows how to compare. Fills *loc.
 * Returns 0 on success, -1 if no executable PT_LOAD contains the
 * address, or there are more than AC_ELF_MAX_LOADS -- inconclusive, never
 * a mismatch. */
static int elf_vaddr_to_file_off(int fd, const Elf64_Ehdr *eh, uint64_t vaddr,
                                  struct ac_elf_loc *loc)
{
    struct ac_elf_loc found;
    Elf64_Phdr *phdrs;
    uint64_t delta = 0;
    size_t sz;
    unsigned int i;
    int ret = -1;

    if (eh->e_phentsize != sizeof(Elf64_Phdr) || eh->e_phnum == 0 ||
        eh->e_phnum > AC_ELF_MAX_PHNUM)
        return -1;
    sz = (size_t)eh->e_phnum * sizeof(Elf64_Phdr);
    phdrs = malloc(sz);
    if (!phdrs)
        return -1;
    if (pread(fd, phdrs, sz, (off_t)eh->e_phoff) != (ssize_t)sz)
        goto out;
    for (i = 0; i < eh->e_phnum; i++) {
        const Elf64_Phdr *ph = &phdrs[i];

        if (ph->p_type != PT_LOAD || !(ph->p_flags & PF_X))
            continue;
        /* Subtraction form so an attacker-chosen p_vaddr + p_filesz
         * can't wrap around and "contain" any address. */
        if (vaddr < ph->p_vaddr || vaddr - ph->p_vaddr >= ph->p_filesz)
            continue;
        if (ph->p_offset > UINT64_MAX - ph->p_filesz)
            continue;
        memset(&found, 0, sizeof(found));
        found.file_off = ph->p_offset + (vaddr - ph->p_vaddr);
        found.seg_off = ph->p_offset;
        found.seg_end = ph->p_offset + ph->p_filesz;
        delta = ph->p_vaddr - ph->p_offset;
        ret = 0;
        break;
    }
    for (i = 0; ret == 0 && i < eh->e_phnum; i++) {
        const Elf64_Phdr *ph = &phdrs[i];
        struct ac_elf_load *l;

        if (ph->p_type != PT_LOAD || ph->p_filesz == 0 ||
            ph->p_offset > UINT64_MAX - ph->p_filesz)
            continue;
        if (found.nloads == AC_ELF_MAX_LOADS) {
            ret = -1;
            break;
        }
        l = &found.load[found.nloads++];
        l->off = ph->p_offset;
        l->end = ph->p_offset + ph->p_filesz;
        l->shift = ph->p_vaddr - ph->p_offset - delta;
    }
    if (ret == 0)
        *loc = found;
out:
    free(phdrs);
    return ret;
}

/* Parses fd's ELF64 section headers to find `symbol` in .dynsym, using
 * only plain pread() -- never dlopen(), see the block comment above.
 * Returns 0 on success (fills *loc with where the symbol's bytes are in
 * the file -- st_value translated through its executable PT_LOAD by
 * elf_vaddr_to_file_off(), not st_value itself, see #85 -- and
 * *size_out with its declared st_size, 0 if the symbol table doesn't
 * carry one), -1 on any parse/read/bounds failure. Every failure is
 * inconclusive, never a positive detection -- a malformed or
 * unexpected-shape ELF file is a skip, same as an unreadable one.
 * x86-64 only (ELFCLASS64 / little-endian), matching the rest of this
 * project's scope. */
static int elf_find_symbol_offset(int fd, const char *symbol,
                                   struct ac_elf_loc *loc, uint64_t *size_out)
{
    Elf64_Ehdr eh;
    Elf64_Shdr *shdrs = NULL;
    char *shstrtab = NULL;
    Elf64_Sym *syms = NULL;
    char *dynstrtab = NULL;
    Elf64_Shdr *dynsym = NULL, *dynstr = NULL;
    unsigned int i, nsyms;
    int ret = -1;

    if (pread(fd, &eh, sizeof(eh), 0) != (ssize_t)sizeof(eh))
        return -1;
    if (memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0)
        return -1;
    if (eh.e_ident[EI_CLASS] != ELFCLASS64 || eh.e_ident[EI_DATA] != ELFDATA2LSB)
        return -1;
    if (eh.e_shentsize != sizeof(Elf64_Shdr) || eh.e_shnum == 0 ||
        eh.e_shnum > AC_ELF_MAX_SHNUM || eh.e_shstrndx >= eh.e_shnum)
        return -1;

    shdrs = malloc((size_t)eh.e_shnum * sizeof(Elf64_Shdr));
    if (!shdrs)
        return -1;
    if (pread(fd, shdrs, (size_t)eh.e_shnum * sizeof(Elf64_Shdr),
              (off_t)eh.e_shoff) != (ssize_t)((size_t)eh.e_shnum * sizeof(Elf64_Shdr)))
        goto out;

    {
        Elf64_Shdr *shstr = &shdrs[eh.e_shstrndx];

        if (shstr->sh_size == 0 || shstr->sh_size > AC_ELF_MAX_STRTAB)
            goto out;
        shstrtab = malloc(shstr->sh_size);
        if (!shstrtab)
            goto out;
        if (pread(fd, shstrtab, shstr->sh_size, (off_t)shstr->sh_offset) !=
            (ssize_t)shstr->sh_size)
            goto out;

        for (i = 0; i < eh.e_shnum; i++) {
            const char *name;

            if (shdrs[i].sh_name >= shstr->sh_size)
                continue;
            name = shstrtab + shdrs[i].sh_name;
            /* shstrtab is exactly sh_size bytes from pread(): the
             * start-offset check above does not guarantee a NUL before
             * the buffer's end, so an unterminated entry would make the
             * strcmp() below over-read the heap as root. Require the
             * terminator inside the buffer first; a crafted table is a
             * skip, never a read past the allocation. */
            if (!memchr(name, '\0', (size_t)(shstr->sh_size - shdrs[i].sh_name)))
                continue;
            if (shdrs[i].sh_type == SHT_DYNSYM && strcmp(name, ".dynsym") == 0)
                dynsym = &shdrs[i];
            else if (shdrs[i].sh_type == SHT_STRTAB && strcmp(name, ".dynstr") == 0)
                dynstr = &shdrs[i];
        }
    }
    if (!dynsym || !dynstr || dynsym->sh_entsize != sizeof(Elf64_Sym) ||
        dynstr->sh_size == 0 || dynstr->sh_size > AC_ELF_MAX_STRTAB)
        goto out;

    /* Bound sh_size itself, before narrowing: a crafted 64-bit sh_size
     * (say 24 * (2^32 + 1)) would otherwise truncate to a small nsyms
     * that passes the cap, and the malloc() below would be asked for the
     * full, untruncated size (#29). */
    if (dynsym->sh_size % sizeof(Elf64_Sym) != 0 ||
        dynsym->sh_size / sizeof(Elf64_Sym) > AC_ELF_MAX_SYMS)
        goto out;
    nsyms = (unsigned int)(dynsym->sh_size / sizeof(Elf64_Sym));
    if (nsyms == 0)
        goto out;

    syms = malloc(dynsym->sh_size);
    dynstrtab = malloc(dynstr->sh_size);
    if (!syms || !dynstrtab)
        goto out;
    if (pread(fd, syms, dynsym->sh_size, (off_t)dynsym->sh_offset) !=
        (ssize_t)dynsym->sh_size)
        goto out;
    if (pread(fd, dynstrtab, dynstr->sh_size, (off_t)dynstr->sh_offset) !=
        (ssize_t)dynstr->sh_size)
        goto out;

    for (i = 0; i < nsyms; i++) {
        if (syms[i].st_name == 0 || syms[i].st_name >= dynstr->sh_size ||
            syms[i].st_value == 0)
            continue;
        /* Same bound as the shstrtab loop above: dynstrtab is exactly
         * sh_size bytes, so require a NUL within the buffer before the
         * strcmp(). An attacker-influenced library without one is a
         * skip, not a heap over-read as root. */
        if (!memchr(dynstrtab + syms[i].st_name, '\0',
                    (size_t)(dynstr->sh_size - syms[i].st_name)))
            continue;
        if (strcmp(dynstrtab + syms[i].st_name, symbol) == 0) {
            if (elf_vaddr_to_file_off(fd, &eh, syms[i].st_value, loc) == 0) {
                *size_out = syms[i].st_size;
                ret = 0;
            }
            break;
        }
    }

out:
    free(shdrs);
    free(shstrtab);
    free(syms);
    free(dynstrtab);
    return ret;
}

/* One executable, file-backed VMA whose basename names a render library
 * (see find_render_lib_maps() below). Anchoring on VM_EXEC mappings is
 * what closes #84: the old "lowest-addressed VMA whose basename starts
 * with the prefix" base let a cheat hook the real function, then
 * mmap(PROT_READ) a clean copy of the library (or any file named
 * libvulkan.so.<anything>) below it -- the check would parse the decoy,
 * read the decoy's bytes, and compare clean against clean. Only a
 * mapping the CPU can actually execute can be what a present() call
 * runs, so those are what get compared -- all of them, not a chosen
 * one, so an extra executable decoy can't shadow the real mapping
 * either. */
struct ac_render_map {
    unsigned long long start;
    unsigned long long end;
    unsigned long long offset;    /* file offset of `start` */
    unsigned long long inode;
    char path[AC_VMA_PATH];
};

/* Hard cap on executable mappings tracked per library. A legitimately
 * loaded library has one text VMA (a handful if something mprotect()ed
 * pages inside it and split it); anything past this is treated as
 * inconclusive rather than silently dropping the overflow, so flooding
 * decoy mappings can't push the real one out of view. */
#define AC_RENDER_MAX_MAPS 16

/* Identity of the file one of the target's VMAs actually maps: device
 * *and* inode, the pair that names a file (an inode number alone is only
 * unique within one filesystem). */
struct ac_map_id {
    dev_t dev;
    ino_t ino;
};

/* "/proc", but for a test that may not read map_files. */
static const char *g_map_files_root = "/proc";

static void map_files_path(char *buf, size_t len, int pid,
                           unsigned long long start, unsigned long long end)
{
    snprintf(buf, len, "%s/%d/map_files/%llx-%llx", g_map_files_root, pid,
             start, end);
}

/* stat()s the file mapped at exactly [start, end) in pid through
 * /proc/<pid>/map_files/, which follows the VMA's own struct file rather
 * than re-resolving its d_path() string -- so it's the mapped file even
 * if that path now names something else, is shadowed by a mount, or was
 * unlinked. Needs CAP_SYS_ADMIN, which the daemon already requires for
 * the kernel device. Returns 0 and fills *id, -2 if the mapping is
 * definitely not a regular file (a device node, say), or -1 (no such
 * VMA any more, no access) -- never a guess. */
static int map_file_identity(int pid, unsigned long long start,
                             unsigned long long end, struct ac_map_id *id)
{
    char p[PATH_MAX];
    struct stat st;

    map_files_path(p, sizeof(p), pid, start, end);
    if (stat(p, &st) != 0)
        return -1;
    if (!S_ISREG(st.st_mode))
        return -2;
    id->dev = st.st_dev;
    id->ino = st.st_ino;
    return 0;
}

/* Reads `symbol`'s reference bytes from the file mapped at m, opened
 * through /proc/<pid>/map_files/ (see map_file_identity()), into
 * expected[] (at least AC_HOOK_CHECK_MAX_BYTES). Compares the symbol's
 * *entire* declared length (its ELF st_size, clamped to
 * [AC_HOOK_CHECK_MIN_BYTES, AC_HOOK_CHECK_MAX_BYTES], or
 * AC_HOOK_CHECK_DEFAULT_BYTES if the symbol table has no usable size for
 * it) rather than a fixed guess -- a "detour"-style hook patching
 * further into the function body than a small fixed window would still
 * be inside the function's own real bytes, and would still be caught.
 * Empirically, real present-call functions are tiny (glXSwapBuffers is
 * 17 bytes on a real system, smaller than the old fixed 32-byte window
 * -- meaning that window used to read a few bytes *past* the real
 * function into whatever follows it, which this also fixes). The length
 * is further clamped to what's left of the symbol's file-backed segment.
 * Refuses the file unless it is still the one `id` names (the VMA may
 * have been replaced since it was identified). Fills *loc and
 * *checklen_out. Returns 0 on success, -1 if inconclusive. */
static int load_render_reference(int pid, const struct ac_render_map *m,
                                  const struct ac_map_id *id,
                                  const char *symbol, struct ac_elf_loc *loc,
                                  unsigned char *expected, size_t *checklen_out)
{
    char p[PATH_MAX];
    struct stat st;
    uint64_t size;
    size_t checklen;
    int fd;
    ssize_t r;

    /* Not the d_path() string resolved through /proc/<pid>/root/ (the
     * previous approach): that still only matched the file by inode
     * number, so a same-numbered inode on another filesystem mounted at
     * that path was accepted as the reference -- different bytes there
     * fake a hook, matching attacker-chosen bytes hide one. map_files
     * hands back the mapped file itself, whatever namespace, mount or
     * unlink state its path is in. O_NONBLOCK and the S_ISREG check are
     * belt-and-braces: a VMA can't map a FIFO, but this must never block
     * the periodic scan on anything it opens. */
    map_files_path(p, sizeof(p), pid, m->start, m->end);
    fd = open(p, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0)
        return -1;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_dev != id->dev || st.st_ino != id->ino) {
        close(fd);
        return -1;
    }
    {
        int fl = fcntl(fd, F_GETFL);

        if (fl >= 0)
            (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    }
    if (ac_elf_find_symbol_routed(pid, fd, symbol, loc, &size) != 0) {
        close(fd);
        return -1;
    }
    if (size == 0)
        checklen = AC_HOOK_CHECK_DEFAULT_BYTES;
    else if (size < AC_HOOK_CHECK_MIN_BYTES)
        checklen = AC_HOOK_CHECK_MIN_BYTES;
    else if (size > AC_HOOK_CHECK_MAX_BYTES)
        checklen = AC_HOOK_CHECK_MAX_BYTES;
    else
        checklen = (size_t)size;
    if (checklen > loc->seg_end - loc->file_off)
        checklen = (size_t)(loc->seg_end - loc->file_off);

    r = pread(fd, expected, checklen, (off_t)loc->file_off);
    close(fd);
    if (r != (ssize_t)checklen)
        return -1;
    *checklen_out = checklen;
    return 0;
}

/* Whether a mapping of the library's file is where a load of it with the
 * symbol's segment at vaddr-minus-file-offset `delta` puts that part of the
 * file. Another load, or a copy mapped by hand, has it somewhere else. */
static int map_in_load(const struct ac_vma_info *vi, const struct ac_elf_loc *loc,
                       unsigned long long delta)
{
    uint64_t i;

    for (i = 0; i < loc->nloads; i++)
        if (vi->start - vi->offset == delta + loc->load[i].shift &&
            vi->offset < loc->load[i].end &&
            (vi->offset >= loc->load[i].off ||
             vi->end - vi->start > loc->load[i].off - vi->offset))
            return 1;
    return 0;
}

/* Decides whether `addr`, predicted from a mapping of file `id` whose
 * vaddr-minus-file-offset is `delta`, really belongs to that library
 * load -- not to unrelated memory that merely happens to sit where a
 * stray mapping of the file points. A mismatch at an address outside
 * the load is no evidence of a hook: a process that maps one later
 * page of the library's text by itself predicts the symbol below that
 * page, and whatever readable memory is there differs from the
 * reference. Two shapes count as "in the load":
 *
 *   - the VMA holding addr maps this same file with the same delta:
 *     the library's own text (patched in place, or clean);
 *   - the VMA holding addr is something else (an anonymous RWX page
 *     MAP_FIXED over the symbol's page, say), but it sits in a run of
 *     contiguous VMAs bounded on *both* sides by mappings of this same
 *     file, each where this load has that part of it (map_in_load()): a
 *     hole punched inside the library's own mapped span, which is what
 *     a page-replacing hook leaves behind. A mapping of the file
 *     anywhere else -- a clean copy next to the unrelated memory --
 *     bounds nothing.
 *
 * Takes its own VMA snapshot (only reached on a mismatch, so the
 * common clean path never pays for it). A neighbour only counts as
 * "this file" by map_files identity, not by the kernel's inode number
 * alone. Returns 1 if addr is in the load, 0 if it is not, and -1 if
 * the snapshot can't tell (SCAN_BEGIN/GET failure, a file VMA whose
 * identity can't be read where it would decide the answer, or a
 * truncated snapshot that ran out undecided) -- which the caller must
 * treat as inconclusive: never
 * as a hook, but never as "predicts nothing" either, or a failure
 * next to a clean decoy would read as clean. */
static int render_addr_in_load(int pid, const struct ac_map_id *id,
                               const struct ac_elf_loc *loc,
                               unsigned long long delta, unsigned long long addr)
{
    struct ac_scan_begin b;
    unsigned long long prev_end = 0;
    /* left_ok / in_hole's right side: 1 yes, 0 no, -1 can't tell (a
     * file VMA in the run, where this load would have one, whose identity
     * couldn't be read). */
    int left_ok = 0, right_unknown = 0, in_hole = 0, ret = -2;
    int complete;
    unsigned int v;

    memset(&b, 0, sizeof(b));
    b.pid = pid;
    b.emit_events = 0;
    if (ioctl(dev_fd, AC_IOCTL_SCAN_BEGIN, &b) < 0)
        return -1;
    /* Running off the end of the list decides anything only if the list
     * is complete; a truncated tail may hold the answer. */
    complete = !b.truncated && b.n_vmas <= AC_MAX_VMAS;
    b.n_vmas = clamp_vma_count(b.n_vmas);
    for (v = 0; v < b.n_vmas; v++) {
        struct ac_scan_get g;
        struct ac_vma_info *vi;
        struct ac_map_id vid;
        int same_file = 0;

        memset(&g, 0, sizeof(g));
        g.pid = pid;
        g.index = v;
        if (ioctl(dev_fd, AC_IOCTL_SCAN_GET, &g) < 0) {
            ret = -1;
            break;
        }
        vi = &g.vma;
        /* Identity only via map_files, not the kernel's i_ino: on
         * overlayfs the mapped (real) inode's number isn't what stat()
         * reports. Only reached on a mismatch, so the stat()s are rare.
         * -1 when it can't be read: that VMA might be this file. A
         * non-regular file (a GPU device node) can't be, and one that
         * isn't where this load has the file doesn't matter. */
        if (vi->is_file && map_in_load(vi, loc, delta)) {
            int idr = map_file_identity(pid, vi->start, vi->end, &vid);

            if (idr == 0)
                same_file = vid.dev == id->dev && vid.ino == id->ino;
            else if (idr == -1)
                same_file = -1;
        }

        if (in_hole) {
            /* Walking right from the hole: contiguous VMAs until one of
             * this file closes it; any gap leaves it open. */
            if (vi->start != prev_end) {
                ret = right_unknown ? -1 : 0;
                break;
            }
            if (same_file == 1) {
                ret = 1;
                break;
            }
            if (same_file < 0)
                right_unknown = 1;
            prev_end = vi->end;
            continue;
        }
        if (vi->end <= addr) {
            /* left_ok: the contiguous run ending at this VMA reaches
             * back to a mapping of this file with no gap in between. */
            if (vi->start != prev_end)
                left_ok = 0;
            if (same_file == 1)
                left_ok = 1;
            else if (same_file < 0 && left_ok == 0)
                left_ok = -1;
            prev_end = vi->end;
            continue;
        }
        if (vi->start > addr) {
            ret = 0;              /* addr itself is unmapped */
            break;
        }
        if (same_file && vi->start - vi->offset == delta) {
            /* the library's own text -- or, unidentified, maybe */
            ret = same_file == 1 ? 1 : -1;
            break;
        }
        if (vi->start != prev_end || !left_ok) {
            ret = 0;
            break;
        }
        if (left_ok < 0) {
            ret = -1;
            break;
        }
        in_hole = 1;
        prev_end = vi->end;
    }
    (void)ioctl(dev_fd, AC_IOCTL_SCAN_END, NULL);
    if (ret == -2)                /* ran off the end undecided */
        ret = complete && !right_unknown ? 0 : -1;
    return ret;
}

/* Compares the symbol's live bytes (via the target's /proc/<pid>/mem,
 * memfd) at the address one executable mapping says it's at, against
 * the reference. That address is start + (file_off - offset): every
 * piece of the text segment's mapping shares one vaddr-minus-file-offset
 * delta, so this is exactly where the loader put the symbol, whatever
 * the library's segment layout -- *even when this piece doesn't contain
 * it*. That matters: a cheat can mmap(MAP_FIXED) an anonymous RX page
 * with patched code over just the page holding the function, leaving
 * the file-backed text split around a hole; the neighbouring pieces
 * still point into the hole, so the hook is read and caught instead of
 * the check finding "no mapping contains the symbol". The flip side is
 * that a prediction is only that: a mismatch counts as a hook only once
 * render_addr_in_load() confirms the address (start and end of the
 * compared range) is the library's own text or a hole inside its span.
 * A mapping whose file range doesn't overlap the symbol's segment at
 * all (some other segment of the file), or whose mismatching prediction
 * lands outside the load, predicts nothing and returns -2. Returns 1 if
 * hooked, 0 if clean, -1 if inconclusive (nothing readable there, or
 * the in-load confirmation itself failed).
 * Accepted limit: if a library had a second executable segment sharing a
 * file page with the symbol's but loaded at another delta, its mapping's
 * prediction could be unreadable and make a clean library inconclusive.
 * Linkers emit one executable segment, and "nothing readable" must not
 * be taken for "predicts nothing" when it may be the symbol's own page. */
static int compare_render_map(int pid, int memfd, const struct ac_render_map *m,
                               const struct ac_map_id *id,
                               const struct ac_elf_loc *loc,
                               const unsigned char *expected, size_t checklen)
{
    unsigned char actual[AC_HOOK_CHECK_MAX_BYTES];
    unsigned long long delta, addr;
    ssize_t r;
    int in_load;

    if (m->end <= m->start || m->offset >= loc->seg_end ||
        m->end - m->start > UINT64_MAX - m->offset ||
        m->offset + (m->end - m->start) <= loc->seg_off)
        return -2;
    /* Unsigned wraparound is intended if file_off < offset; a garbage
     * address just fails the pread() below and reads as inconclusive. */
    delta = m->start - m->offset;
    addr = delta + loc->file_off;
    r = pread(memfd, actual, checklen, (off_t)addr);
    if (r != (ssize_t)checklen)
        return -1;
    if (memcmp(expected, actual, checklen) == 0)
        return 0;
    in_load = render_addr_in_load(pid, id, loc, delta, addr);
    if (in_load == 1)
        in_load = render_addr_in_load(pid, id, loc, delta, addr + checklen - 1);
    if (in_load < 0)
        return -1;
    return in_load ? 1 : -2;
}

struct ac_lib_result {
    unsigned int n;               /* executable mappings found */
    int not_exec;                 /* the file is also, or only, mapped
                                   * without execute permission */
    int incomplete;               /* VMA snapshot truncated, or more than
                                   * AC_RENDER_MAX_MAPS candidates -- a
                                   * mapping may be missing from maps[] */
    struct ac_render_map maps[AC_RENDER_MAX_MAPS];
};

/* Checks `symbol` in every executable mapping in res, grouping mappings
 * of the same file (map_files device + inode) so each file's ELF is
 * parsed once. Returns 1 if the symbol's bytes at any mapping's
 * predicted address differ from the reference and that address is
 * confirmed to be in the library load (hooked beats everything: a clean
 * decoy next to a hooked real mapping must not hide it), else -1 if any
 * comparison was inconclusive, the candidate list is incomplete, or no
 * mapping covered the symbol's segment, else 0. Silent by design --
 * callers decide how (or whether) to surface the result, since the
 * CLI's one-shot `scan --check-hooks` and the daemon's
 * silent-unless-hooked periodic check want very different presentation
 * of the same underlying check. libpath_out (AC_VMA_PATH bytes) gets
 * the path of the hooked mapping, or the first mapping's otherwise. */
static int check_render_lib(int pid, const struct ac_lib_result *res,
                             const char *symbol, char *libpath_out,
                             unsigned long long starttime)
{
    unsigned char expected[AC_HOOK_CHECK_MAX_BYTES];
    struct ac_map_id ids[AC_RENDER_MAX_MAPS];
    int id_ok[AC_RENDER_MAX_MAPS];
    int hooked = 0, inconclusive = res->incomplete, clean = 0;
    unsigned int i, j;
    int memfd;

    snprintf(libpath_out, AC_VMA_PATH, "%s", res->maps[0].path);

    /* TOCTOU: pid may have been reused between SCAN_BEGIN and this check.
     * kill(pid,0) is only a cheap pre-check; ac_open_proc_regular verifies
     * that field 22 still equals the real discovery-time starttime read by
     * SCAN_BEGIN, and re-checks it after opening mem. */
    if (starttime == 0) {
        errno = EAGAIN;
        return -1;
    }
    if (kill(pid, 0) < 0 && errno == ESRCH)
        return -1;
    memfd = ac_open_proc_regular(pid, "mem", O_RDONLY, starttime, NULL);
    if (memfd < 0)
        return -1;

    for (i = 0; i < res->n; i++) {
        id_ok[i] = map_file_identity(pid, res->maps[i].start,
                                     res->maps[i].end, &ids[i]) == 0;
        if (!id_ok[i])
            inconclusive = 1;
    }

    for (i = 0; i < res->n; i++) {
        struct ac_elf_loc loc = { 0 };
        size_t checklen = 0;
        int ref_ok;

        if (!id_ok[i])
            continue;
        for (j = 0; j < i; j++)
            if (id_ok[j] && ids[j].dev == ids[i].dev &&
                ids[j].ino == ids[i].ino)
                break;
        if (j < i)
            continue;             /* already checked with its group */

        ref_ok = load_render_reference(pid, &res->maps[i], &ids[i], symbol,
                                       &loc, expected, &checklen) == 0;
        for (j = i; j < res->n; j++) {
            const struct ac_render_map *mj = &res->maps[j];
            int r;

            if (!id_ok[j] || ids[j].dev != ids[i].dev ||
                ids[j].ino != ids[i].ino)
                continue;
            r = ref_ok ? compare_render_map(pid, memfd, mj, &ids[i], &loc,
                                            expected, checklen)
                       : -1;
            if (r == 1 && !hooked) {
                hooked = 1;
                snprintf(libpath_out, AC_VMA_PATH, "%s", mj->path);
            } else if (r == 0) {
                clean = 1;
            } else if (r == -1) {
                inconclusive = 1;
            }
        }
    }
    close(memfd);

    if (hooked)
        return 1;
    if (inconclusive || !clean)
        return -1;
    return 0;
}

/* Every rendering API a Linux game is realistically using -- native
 * Vulkan (and Proton D3D9/10/11/12 via DXVK/VKD3D, which translate down
 * to Vulkan too) via vkQueuePresentKHR; native OpenGL or older Proton
 * titles still on wined3d's GL backend via glXSwapBuffers; and anything
 * using EGL instead of GLX to create its GL/GLES context (increasingly
 * common under Wayland, and for GLES-based engines) via eglSwapBuffers.
 * Single source of truth for both check_render_hooks() and its periodic
 * counterpart below, so the two can't drift on which APIs/symbols they
 * check. */
static const struct {
    const char *soname;
    const char *symbol;
    const char *label;
} AC_RENDER_APIS[] = {
    { "libvulkan.so", "vkQueuePresentKHR", "Vulkan" },
    { "libGL.so",     "glXSwapBuffers",    "GLX/OpenGL" },
    { "libEGL.so",    "eglSwapBuffers",    "EGL" },
};
#define AC_RENDER_APIS_COUNT \
    (sizeof(AC_RENDER_APIS) / sizeof(AC_RENDER_APIS[0]))

/* Exact soname match (#84): `base` must be `soname` itself or `soname`
 * followed by a numeric version (".1", ".1.3.275"), optionally with the
 * " (deleted)" suffix d_path() appends to an unlinked file -- that case
 * stays a candidate rather than reading as "not loaded"; map_files
 * still opens the unlinked file, so it is checked like any other. A plain prefix match let any
 * file named e.g. libvulkan.so.evil stand in for the library.
 * Accepted limit: the name is all there is to go by, and it is the mapped
 * file's own, not that of a symlink it was loaded through. A library whose
 * file has any other name (libEGL.so.1 -> libEGL.so.evil) is not found, and
 * reads as not loaded. */
static int render_lib_name_matches(const char *base, const char *soname,
                                    size_t soname_len)
{
    static const char deleted[] = " (deleted)";
    size_t len = strlen(base), i;

    if (len >= sizeof(deleted) - 1 &&
        strcmp(base + len - (sizeof(deleted) - 1), deleted) == 0)
        len -= sizeof(deleted) - 1;
    if (len < soname_len || strncmp(base, soname, soname_len) != 0)
        return 0;
    if (len == soname_len)
        return 1;
    if (base[soname_len] != '.')
        return 0;
    for (i = soname_len; i < len; i++)          /* a digit after every dot */
        if (!isdigit((unsigned char)base[i]) &&
            (base[i] != '.' || i + 1 == len ||
             !isdigit((unsigned char)base[i + 1])))
            return 0;
    return 1;
}

/* The path of the file mapped at vi. The module cuts it to fit vi->path, which
 * may cut or lose the file's name, so a path that fills it is read again,
 * whole, from map_files. So is one that is missing. Returns NULL if that
 * fails, or else a string in vi or in buf. */
static const char *vma_whole_path(int pid, const struct ac_vma_info *vi,
                                  char *buf, size_t len)
{
    if (!vi->path[0] || strlen(vi->path) >= sizeof(vi->path) - 1) {
        char link[PATH_MAX];
        ssize_t n;

        map_files_path(link, sizeof(link), pid, vi->start, vi->end);
        n = readlink(link, buf, len);
        if (n <= 0 || (size_t)n >= len)
            return NULL;
        buf[n] = '\0';
        return buf;
    }
    return vi->path;
}

/* Single streaming pass over the target's VMAs that collects every
 * executable, file-backed mapping of every AC_RENDER_APIS[] library at
 * once -- one SCAN_BEGIN/SCAN_GET/SCAN_END cycle for all of them,
 * without collecting the (potentially thousands-of-entries) VMA list
 * into memory -- same "don't build a big buffer you don't need"
 * discipline as the rest of this file. results[] must have
 * AC_RENDER_APIS_COUNT entries, index-aligned with AC_RENDER_APIS[].
 * A nonzero expect_start names the process instance the caller means:
 * a snapshot of a task with another start time (the pid was reused) is
 * refused.  Returns 0 on success, -1 on ioctl failure or refusal. */
static int find_render_lib_maps(int pid, unsigned long long expect_start,
                                struct ac_lib_result *results,
                                unsigned long long *starttime)
{
    struct ac_scan_begin b;
    size_t soname_lens[AC_RENDER_APIS_COUNT];
    char full[PATH_MAX];
    unsigned int v, k;
    int incomplete;

    for (k = 0; k < AC_RENDER_APIS_COUNT; k++) {
        results[k].n = 0;
        results[k].not_exec = 0;
        results[k].incomplete = 0;
        soname_lens[k] = strlen(AC_RENDER_APIS[k].soname);
    }

    memset(&b, 0, sizeof(b));
    b.pid = pid;
    b.emit_events = 0;
    if (ioctl(dev_fd, AC_IOCTL_SCAN_BEGIN, &b) < 0)
        return -1;
    if (b.starttime == 0 || (expect_start && b.starttime != expect_start)) {
        (void)ioctl(dev_fd, AC_IOCTL_SCAN_END, NULL);
        errno = EAGAIN;
        return -1;
    }
    *starttime = b.starttime;
    incomplete = b.truncated || b.n_vmas > AC_MAX_VMAS;
    b.n_vmas = clamp_vma_count(b.n_vmas);
    for (v = 0; v < b.n_vmas; v++) {
        struct ac_scan_get g;
        struct ac_vma_info *vi;
        const char *path, *base;

        memset(&g, 0, sizeof(g));
        g.pid = pid;
        g.index = v;
        if (ioctl(dev_fd, AC_IOCTL_SCAN_GET, &g) < 0) {
            incomplete = 1;
            break;
        }
        vi = &g.vma;
        if (!vi->is_file)
            continue;
        path = vma_whole_path(pid, vi, full, sizeof(full));
        if (!path) {
            incomplete = 1;     /* it may be any of them */
            continue;
        }
        base = strrchr(path, '/');
        base = base ? base + 1 : path;
        for (k = 0; k < AC_RENDER_APIS_COUNT; k++) {
            struct ac_lib_result *res = &results[k];
            struct ac_render_map *m;
            size_t len;

            if (!render_lib_name_matches(base, AC_RENDER_APIS[k].soname,
                                         soname_lens[k]))
                continue;
            if (!(vi->flags & AC_VM_EXEC)) {
                res->not_exec = 1;
                continue;
            }
            if (res->n >= AC_RENDER_MAX_MAPS) {
                res->incomplete = 1;
                continue;
            }
            m = &res->maps[res->n++];
            m->start = vi->start;
            m->end = vi->end;
            m->offset = vi->offset;
            m->inode = vi->inode;
            /* For messages. The end of a long path is what has the name. */
            len = strlen(path);
            if (len < sizeof(m->path))
                snprintf(m->path, sizeof(m->path), "%s", path);
            else
                snprintf(m->path, sizeof(m->path), "...%s",
                         path + len - (sizeof(m->path) - 4));
        }
    }
    (void)ioctl(dev_fd, AC_IOCTL_SCAN_END, NULL); /* END only frees snapshot; failure is non-fatal */
    if (incomplete)
        for (k = 0; k < AC_RENDER_APIS_COUNT; k++)
            results[k].incomplete = 1;
    return 0;
}

/* render_hook_statuses_for(): the single source of truth both the
 * one-shot CLI check and the periodic daemon check build on -- collects
 * every AC_RENDER_APIS[] library's executable mappings in one VMA pass
 * via find_render_lib_maps(), then compares each one that's actually
 * loaded against a freshly-read reference copy. statuses[] must have
 * AC_RENDER_APIS_COUNT entries. Each status is -2 (that library not
 * loaded in this process -- not an error, most processes only use one
 * rendering API), -1 (inconclusive), 0 (clean), or 1 (hooked); libpaths[]
 * (same length, each AC_VMA_PATH bytes) is filled on any non-(-2)
 * status. A library not found in a truncated VMA snapshot is -1, not
 * -2: its mapping may just be past the cut-off. The same goes if the name
 * of some mapped file can't be read. So is one whose file is
 * mapped but nowhere executable: there is no code of it to compare, which
 * is also what replacing all of its text leaves. expect_start is the start
 * time of the instance to check, or 0 to check whatever holds the pid
 * now; if another process has taken the pid, every status is -1. */
static void render_hook_statuses_for(int pid, unsigned long long expect_start,
                                      int *statuses,
                                      char libpaths[][AC_VMA_PATH])
{
    struct ac_lib_result *results;
    unsigned long long starttime = 0;
    unsigned int k;

    for (k = 0; k < AC_RENDER_APIS_COUNT; k++) {
        libpaths[k][0] = '\0';
        statuses[k] = -1;
    }
    /* ~7 KiB for all three libraries -- heap, not the stack of a
     * function the periodic loop calls per protected process. */
    results = calloc(AC_RENDER_APIS_COUNT, sizeof(*results));
    if (!results)
        return;
    if (find_render_lib_maps(pid, expect_start, results, &starttime) == 0) {
        for (k = 0; k < AC_RENDER_APIS_COUNT; k++) {
            if (results[k].n == 0)
                statuses[k] = results[k].incomplete || results[k].not_exec
                              ? -1 : -2;
            else
                statuses[k] = check_render_lib(pid, &results[k],
                                               AC_RENDER_APIS[k].symbol,
                                               libpaths[k], starttime);
        }
    }
    free(results);
}

/* Shared presentation for one (api, symbol) check's result -- used by
 * both check_render_hooks() below (each call prints its own line) so
 * the Vulkan and GLX/OpenGL checks don't duplicate this switch twice.
 * Returns 1 if hooked (so the caller can track "any hook found"), 0
 * otherwise (clean, skipped, or inconclusive -- none of those are a
 * positive detection). */
static int print_render_hook_result(int pid, const char *api_label,
                                     const char *symbol, const char *libpath,
                                     int status)
{
    switch (status) {
    case -2:
        printf("  render-hook check (%s): not loaded in this process, skipping\n",
               api_label);
        return 0;
    case -1:
        printf("  render-hook check (%s): could not verify %s in %s, skipping\n",
               api_label, symbol, libpath[0] ? libpath : "(not located)");
        return 0;
    case 1:
        printf("  [!] render hook (%s): %s in %s (target pid %d) differs\n"
               "      from a freshly-loaded reference copy of the same file --\n"
               "      possible ESP/overlay/render hijack\n",
               api_label, symbol, libpath, pid);
        return 1;
    default:
        printf("  render-hook check (%s): %s clean (%s)\n", api_label, symbol, libpath);
        return 0;
    }
}

/* CLI-facing wrapper for `scan --check-hooks`. A process only using one
 * or two of the APIs above cleanly reports the rest as "not loaded", not
 * an error. */
static int check_render_hooks(int pid)
{
    int statuses[AC_RENDER_APIS_COUNT];
    char libpaths[AC_RENDER_APIS_COUNT][AC_VMA_PATH];
    int hooked = 0;
    unsigned int i;

    render_hook_statuses_for(pid, 0, statuses, libpaths);
    for (i = 0; i < AC_RENDER_APIS_COUNT; i++) {
        if (print_render_hook_result(pid, AC_RENDER_APIS[i].label,
                                      AC_RENDER_APIS[i].symbol,
                                      libpaths[i], statuses[i]))
            hooked = 1;
    }

    return hooked;
}

/* Notes which process each listed pid is now, before any worker exchange:
 * the waits for earlier entries leave time for a later one to exit and its
 * pid to be reused, and a finding in the successor must not be reported
 * under the listed process's name.  0 means gone or unreadable. */
static void ac_note_start_times(const struct ac_prot_list *pl,
                                unsigned long long *starts)
{
    unsigned int i;

    for (i = 0; i < pl->count; i++)
        if (ac_proc_start_time(pl->items[i].pid, &starts[i]) != 0)
            starts[i] = 0;
}

/* Periodic daemon-loop counterpart: silent unless a hook is actually
 * found (matching anon_baseline_check()/check_baselines_periodic()'s
 * style -- a clean or skipped check every cycle for every protected
 * process would be log noise, not signal). A detection here flows
 * through logmsg() at LOG_CRIT, which -- via the ban-pipeline reporting
 * hook in logmsg() -- also reports it if AC_REPORT_URL is configured,
 * with no separate wiring needed. */
static void check_render_hooks_periodic(void)
{
    struct ac_prot_list pl;
    unsigned long long starts[AC_MAX_PROTS];
    unsigned int i, j, k, start;

    memset(&pl, 0, sizeof(pl));
    if (ioctl(dev_fd, AC_IOCTL_LIST_PROTECTED, &pl) < 0)
        return;
    pl.count = clamp_prot_count(pl.count);
    ac_note_start_times(&pl, starts);
    /* One render-hook pass for the ELF worker's failure policy (#161).
     * It starts where a capped previous pass stopped trying the
     * worker, so every process is reached over successive passes. */
    ac_elf_render_pass_begin();
    start = ac_elf_render_pass_start(&pl);
    /* SIGTERM ends the pass between processes, so shutdown never waits
     * on worker exchanges for the remaining targets. */
    for (k = 0; k < pl.count && !g_stop; k++) {
        int statuses[AC_RENDER_APIS_COUNT];
        char libpaths[AC_RENDER_APIS_COUNT][AC_VMA_PATH];

        i = (start + k) % pl.count;
        if (starts[i] == 0)
            continue;   /* already gone, or its identity is unreadable */
        render_hook_statuses_for(pl.items[i].pid, starts[i], statuses,
                                 libpaths);
        for (j = 0; j < AC_RENDER_APIS_COUNT; j++) {
            if (statuses[j] == 1)
                logmsg(LOG_CRIT, "pid %d (%s): render hook detected in %s "
                       "(%s differs from a freshly-loaded reference copy -- "
                       "possible ESP/overlay/render hijack)",
                       pl.items[i].pid, pl.items[i].comm, libpaths[j],
                       AC_RENDER_APIS[j].symbol);
        }
    }
    ac_elf_render_pass_end();
}

/* Overridable the same way AC_BASELINE_CHECK_INTERVAL is, so test.sh can
 * exercise this on a live kernel without a long real wait. Longer default
 * than the other periodic checks: each protected process with Vulkan
 * and/or GL loaded costs an ELF section-header/symbol-table parse of
 * each library it has, not just a cheap ioctl. */
static int ac_render_hook_check_interval(void)
{
    return ac_env_interval("AC_RENDER_HOOK_CHECK_INTERVAL", 30);
}

/* Full implementations are defined later, alongside the periodic
 * environment-based checks; forward declared here (plus the struct/data
 * the CLI wrappers below need at compile time) so cmd_scan doesn't need
 * that whole section moved above this one. */
#define AC_ENVIRON_VAL_LEN 512

struct ac_environ_query {
    const char *name;                    /* variable name, no '=' */
    /* Which entry counts when the name appears more than once: the
     * first (getenv(), i.e. what the Vulkan loader sees) or, if set, the
     * last (ld.so's own scan of envp for its LD_* variables). */
    int last_wins;
    /* If set, every occurrence counts: ld.so appends each LD_AUDIT= value
     * to its audit list rather than letting the last one replace the
     * others, so all of them are loader inputs. The values are joined with
     * ':' (the list separator, so the result reads like the one ld.so
     * builds) and take precedence over last_wins. */
    int collect_all;
    char value[AC_ENVIRON_VAL_LEN];       /* out */
    int found;                            /* out */
    int truncated;                        /* out: value didn't fit */
    unsigned int occurrences;             /* out: matching entries seen,
                                           * including any past the cap */
};

static int ac_read_environ_vars(int pid, struct ac_environ_query *vars,
                                 unsigned int nvars);

/* Marks a value cut off at AC_ENVIRON_VAL_LEN, so a long list isn't
 * mistaken for the whole of it. */
static const char *ac_environ_trunc_note(const struct ac_environ_query *q)
{
    return q->truncated ? " [value truncated]" : "";
}

/* Room for ac_environ_occ_note()'s longest output, " [4294967295 entries]"
 * plus the NUL. */
#define AC_ENVIRON_OCC_NOTE_LEN 24

/* For a collect_all variable, says how many entries the parser matched, so a
 * list cut at AC_ENVIRON_VAL_LEN still tells the operator how many libraries
 * were really there. Empty for any other query. */
static const char *ac_environ_occ_note(const struct ac_environ_query *q,
                                        char *buf, size_t buflen)
{
    if (!q->collect_all || !q->found) {
        buf[0] = '\0';
        return buf;
    }
    snprintf(buf, buflen, " [%u %s]", q->occurrences,
             q->occurrences == 1 ? "entry" : "entries");
    return buf;
}

/* The dynamic-linker variables that load a caller-chosen library into the
 * process: LD_PRELOAD, and LD_AUDIT, whose audit libraries are loaded
 * before anything else and can rebind every symbol lookup. */
static const char *const AC_LD_INJECT_ENV_VARS[] = {
    "LD_PRELOAD",
    "LD_AUDIT",
};
#define AC_LD_INJECT_ENV_VARS_COUNT \
    (sizeof(AC_LD_INJECT_ENV_VARS) / sizeof(AC_LD_INJECT_ENV_VARS[0]))

static int ac_read_ld_inject_vars(int pid, struct ac_environ_query *vars);

static const char *const AC_VK_LAYER_ENV_VARS[] = {
    "VK_INSTANCE_LAYERS",
    "VK_LOADER_LAYERS_ENABLE",
    "VK_LAYER_PATH",
    "VK_ADD_LAYER_PATH",
};
#define AC_VK_LAYER_ENV_VARS_COUNT \
    (sizeof(AC_VK_LAYER_ENV_VARS) / sizeof(AC_VK_LAYER_ENV_VARS[0]))

/* Appended to a loader-variable match when /proc/<pid>/environ was larger
 * than AC_ENVIRON_BUF: ld.so acts on the *last* entry, and that is exactly
 * what the cut-off part could hold, so a match from the readable prefix may
 * not be the one in effect. */
#define AC_ENVIRON_INCOMPLETE_NOTE " [environ truncated: a later entry may override]"

/* Appended when the value had to be shortened a second time to fit the log
 * line, beyond any cut already made at AC_ENVIRON_VAL_LEN. */
#define AC_ENVIRON_LOG_CUT_NOTE " [value cut for log]"

#define AC_LD_WARN_TAIL \
    " set at exec -- common for legitimate overlay/compat tools (MangoHud, " \
    "gamemode, gamescope) as well as library-injection hooking; " \
    "informational only, not a verdict on its own"
#define AC_VK_WARN_TAIL \
    " set at exec -- common for legitimate overlay tools (MangoHud) as well " \
    "as Vulkan-layer-based hooking; informational only, not a verdict on " \
    "its own"

/* Formats "pid N (comm): NAME=<value><qualifiers><tail>" into out so that
 * the qualifiers and the tail always survive: the value is the only
 * variable-length part, so it alone is shortened, to whatever is left after
 * everything else (qualifiers reserved up front) is accounted for, and
 * AC_ENVIRON_LOG_CUT_NOTE says so when that happens. Without this, a value
 * near AC_ENVIRON_VAL_LEN fills logmsg()'s buffer and the "[value
 * truncated]" / incomplete-environ notes, which say how far to trust it,
 * are the bytes lost. out must be AC_LOG_LINE_MAX bytes (or more) so
 * logmsg() can't cut the result again. */
static void ac_fmt_environ_warning(char *out, size_t outlen, int pid,
                                    const char *comm,
                                    const struct ac_environ_query *q,
                                    int incomplete, const char *tail)
{
    const char *trunc_note = ac_environ_trunc_note(q);
    const char *inc_note = incomplete ? AC_ENVIRON_INCOMPLETE_NOTE : "";
    char occ_buf[AC_ENVIRON_OCC_NOTE_LEN];
    const char *occ_note = ac_environ_occ_note(q, occ_buf, sizeof(occ_buf));
    char head[128];
    size_t hl, reserve, vlen, cap;
    int cut;

    /* comm is kernel-supplied: bound it rather than trust a terminator. */
    hl = (size_t)snprintf(head, sizeof(head), "pid %d (%.*s): %s=", pid,
                          (int)AC_MAX_COMM, comm, q->name);
    if (hl >= sizeof(head))
        hl = sizeof(head) - 1;
    reserve = hl + strlen(occ_note) + strlen(trunc_note) +
              strlen(AC_ENVIRON_LOG_CUT_NOTE) + strlen(inc_note) +
              strlen(tail) + 1;
    cap = outlen > reserve ? outlen - reserve : 0;
    vlen = strlen(q->value);
    cut = vlen > cap;
    if (cut)
        vlen = cap;
    snprintf(out, outlen, "%s%.*s%s%s%s%s%s", head, (int)vlen, q->value,
             occ_note, trunc_note, cut ? AC_ENVIRON_LOG_CUT_NOTE : "",
             inc_note, tail);
}

/* CLI-facing wrapper for `scan --check-preload`. */
static int check_ld_preload(int pid)
{
    struct ac_environ_query vars[AC_LD_INJECT_ENV_VARS_COUNT];
    unsigned int i;
    int rc, found_any = 0, incomplete = 0;

    rc = ac_read_ld_inject_vars(pid, vars);
    if (rc == -2) {
        /* The sandboxed worker failed: errno describes the worker, not
         * the environ, so it must not be read as below. */
        printf("  LD_PRELOAD check: inconclusive -- sandboxed environ worker "
               "unavailable or failed (%s)\n", strerror(errno));
        return -1;
    }
    if (rc < 0) {
        /* EMSGSIZE: environ exceeded the read buffer. The matches parsed
         * from the prefix are still in vars[] -- report them, marked
         * incomplete, instead of discarding them with the error. Every
         * other failure leaves vars[] meaningless. */
        if (errno != EMSGSIZE) {
            printf("  LD_PRELOAD check: could not read /proc/%d/environ (%s)\n",
                   pid, strerror(errno));
            return -1;
        }
        incomplete = 1;
    }
    for (i = 0; i < AC_LD_INJECT_ENV_VARS_COUNT; i++) {
        if (!vars[i].found) {
            if (incomplete)
                printf("  %s check: not found in the readable part of environ "
                       "(environ truncated; scan incomplete)\n", vars[i].name);
            else
                printf("  %s check: not set\n", vars[i].name);
            continue;
        }
        char occ_buf[AC_ENVIRON_OCC_NOTE_LEN];

        printf("  %s check: %s%s%s%s\n", vars[i].name, vars[i].value,
               ac_environ_occ_note(&vars[i], occ_buf, sizeof(occ_buf)),
               ac_environ_trunc_note(&vars[i]),
               incomplete ? AC_ENVIRON_INCOMPLETE_NOTE : "");
        found_any = 1;
    }
    if (!found_any)
        return incomplete ? -1 : 0;
    printf("    (informational only -- also used by legitimate overlay/compat\n"
           "     tools like MangoHud, gamemode, gamescope; not a verdict)\n");
    return 1;
}

/* CLI-facing wrapper for `scan --check-vklayers`. Checks every candidate
 * variable in one /proc/<pid>/environ pass (see ac_read_environ_vars()). */
static int check_vk_layer_env(int pid)
{
    struct ac_environ_query vars[AC_VK_LAYER_ENV_VARS_COUNT];
    unsigned int i;
    int rc, found_any = 0;

    for (i = 0; i < AC_VK_LAYER_ENV_VARS_COUNT; i++) {
        memset(&vars[i], 0, sizeof(vars[i]));
        vars[i].name = AC_VK_LAYER_ENV_VARS[i];
    }
    rc = ac_read_environ_vars(pid, vars, AC_VK_LAYER_ENV_VARS_COUNT);
    if (rc == -2) {
        printf("  Vulkan-layer check: inconclusive -- sandboxed environ worker "
               "unavailable or failed (%s)\n", strerror(errno));
        return -1;
    }
    if (rc < 0) {
        printf("  Vulkan-layer check: could not fully read /proc/%d/environ (%s)\n",
               pid, strerror(errno));
        return -1;
    }
    for (i = 0; i < AC_VK_LAYER_ENV_VARS_COUNT; i++) {
        if (!vars[i].found)
            continue;
        printf("  Vulkan-layer check: %s=%s%s\n", vars[i].name, vars[i].value,
               ac_environ_trunc_note(&vars[i]));
        found_any = 1;
    }
    if (!found_any) {
        printf("  Vulkan-layer check: no layer-activation environment variables set\n");
        return 0;
    }
    printf("    (informational only -- also used by legitimate overlay tools\n"
           "     like MangoHud; not a verdict. An implicit layer manifest\n"
           "     dropped into the loader's default search directories needs\n"
           "     no environment variable and is not detected by this check --\n"
           "     see --check-implicit-layers for that)\n");
    return 1;
}

/* Defined later, alongside its own data structures; forward declared so
 * cmd_scan doesn't need that whole section moved above this one. */
static int check_implicit_layers(int pid);

static int cmd_scan(int argc, char **argv)
{
    struct ac_scan_begin b;
    int pid = -1, ref_pid = -1, host_pid, i;
    int do_hash = 0, do_save = 0, do_check = 0, do_hooks = 0, do_preload = 0;
    int do_vklayers = 0, do_implicit = 0;
    char exe[PATH_MAX] = "";
    char *exe_link;
    unsigned int v, scanned = 0;
    int mem_fd = -1, nv = 0;
    struct ac_bl_vma *vmas = g_bl_vmas;

    for (i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--pid") == 0) {
            if (i + 1 >= argc)
                die("usage: --pid requires a value");
            pid = ac_parse_pid(argv[++i], "--pid");
        } else if (strcmp(argv[i], "--ns-of") == 0) {
            if (i + 1 >= argc)
                die("usage: --ns-of requires a value");
            ref_pid = ac_parse_pid(argv[++i], "--ns-of");
        } else if (strcmp(argv[i], "--hash") == 0)
            do_hash = 1;
        else if (strcmp(argv[i], "--save") == 0)
            do_save = 1;
        else if (strcmp(argv[i], "--check") == 0)
            do_check = 1;
        else if (strcmp(argv[i], "--check-hooks") == 0)
            do_hooks = 1;
        else if (strcmp(argv[i], "--check-preload") == 0)
            do_preload = 1;
        else if (strcmp(argv[i], "--check-vklayers") == 0)
            do_vklayers = 1;
        else if (strcmp(argv[i], "--check-implicit-layers") == 0)
            do_implicit = 1;
    }
    if (pid < 0)
        die("usage: anticheat scan --pid N [--ns-of REFPID] [--hash [--save|--check]] "
            "[--check-hooks] [--check-preload] [--check-vklayers] "
            "[--check-implicit-layers]");

    ac_open("operate");
    memset(&b, 0, sizeof(b));
    b.pid = pid;
    b.ref_pid = ref_pid;
    b.emit_events = 1;
    if (ioctl_ok(AC_IOCTL_SCAN_BEGIN, &b) < 0)
        return 1;
    if (b.starttime == 0) {
        errno = EAGAIN;
        fprintf(stderr, "scan inconclusive: starttime unavailable (%s)\n",
                strerror(errno));
        (void)ioctl(dev_fd, AC_IOCTL_SCAN_END, NULL);
        return 1;
    }
    b.n_vmas = clamp_vma_count(b.n_vmas);

    /* b.resolved_pid, not `pid`, for every /proc/<pid>/... access below:
     * with --ns-of, `pid` is namespace-relative and doesn't name anything
     * in the daemon's (host) /proc at all. Equal to `pid` when --ns-of
     * wasn't given. */
    host_pid = b.resolved_pid;

    printf("scan of pid %d: %u VMA(s), %u executable, %u RWX, %u anon-exec\n",
           pid, b.n_vmas, b.exec_count, b.rwx_count, b.anon_exec_count);
    printf("start-time: %llu\n", b.starttime);
    if (b.anon_exec_count)
        printf("  (anon-exec = executable with no backing file; vdso/vvar are\n"
               "   expected here -- treat a *growing* count across repeated\n"
               "   scans as the signal, not the raw number)\n");
    if (b.truncated)
        printf("  (VMA snapshot truncated at %u entries)\n", AC_MAX_VMAS);

    if (do_hash) {
        char mem_path[64];

        exe_link = proc_exe_path(host_pid);
        if (exe_link)
            snprintf(exe, sizeof(exe), "%s", exe_link);

        /* Opened once here rather than once per VMA inside the loop
         * below: a process can have many executable file-backed VMAs,
         * and they all read through the same /proc/<pid>/mem fd. */
        snprintf(mem_path, sizeof(mem_path), "/proc/%d/mem", host_pid);
        mem_fd = ac_open_proc_regular(host_pid, "mem", O_RDONLY,
                                      b.starttime, NULL);
        if (mem_fd < 0)
            fprintf(stderr, "cannot open %s: %s\n", mem_path, strerror(errno));
    }

    /* Single pass over the VMA snapshot: the default print/RWX/anon-exec
     * report and the --hash walk both need "every executable, file-backed
     * VMA", so branch into hash/save/check handling from the same loop
     * instead of re-running AC_IOCTL_SCAN_BEGIN/GET/END a second time to
     * re-walk VMAs already fetched above. */
    for (v = 0; v < b.n_vmas; v++) {
        struct ac_scan_get g;
        struct ac_vma_info *vi;

        memset(&g, 0, sizeof(g));
        g.pid = pid;
        g.index = v;
        if (ioctl(dev_fd, AC_IOCTL_SCAN_GET, &g) < 0)
            break;
        vi = &g.vma;
        scanned++;

        if ((vi->flags & AC_VM_EXEC) && (vi->flags & AC_VM_WRITE))
            printf("  [!] RWX [%#llx-%#llx] %s\n",
                   vi->start, vi->end, vi->path[0] ? vi->path : "(anonymous)");
        else if ((vi->flags & AC_VM_EXEC) && !vi->is_file)
            printf("  [?] anon-exec [%#llx-%#llx]\n", vi->start, vi->end);
        else if ((vi->flags & AC_VM_EXEC) && g_verbose)
            printf("  exec [%#llx-%#llx] %s\n",
                   vi->start, vi->end, vi->path[0] ? vi->path : "(anonymous)");

        if (do_hash && do_check && (vi->flags & AC_VM_EXEC) && vi->is_file) {
            vmas[nv].start = vi->start;
            vmas[nv].end = vi->end;
            vmas[nv].offset = vi->offset;
            vmas[nv].inode = vi->inode;
            snprintf(vmas[nv].path, sizeof(vmas[nv].path), "%s", vi->path);
            nv++;
        }

        if (do_hash && (vi->flags & AC_VM_EXEC) && vi->is_file) {
            char hex[65], blpath[PATH_MAX];
            uint64_t size;

            size = vi->end - vi->start;
            if (size > AC_HASH_CAP)
                size = AC_HASH_CAP;
            if (mem_fd < 0 || hash_proc_mem(mem_fd, vi->start, size, hex) < 0) {
                printf("  hash failed for %s\n", vi->path);
                continue;
            }
            baseline_path_for(vi->path, blpath);
            printf("  %s [%#llx..%#llx] (offset %#llx) %s\n",
                   vi->path, vi->start, vi->start + size, vi->offset, hex);

            if (do_save) {
                int rc;

                ac_mkdir_baselines();
                rc = baseline_save_record(blpath, vi->inode, vi->offset,
                                           size, hex);
                if (rc == AC_BASELINE_SAVE_FULL)
                    fprintf(stderr, "cannot save baseline for %s: %s already"
                            " holds the maximum %d segment records\n",
                            vi->path, blpath, AC_BASELINE_MAX_RECORDS);
                else if (rc < 0)
                    fprintf(stderr, "cannot write baseline %s: %s\n",
                            blpath, strerror(errno));
                else
                    printf("    baseline saved: %s\n", blpath);
            }
        }
    }
    (void)ioctl(dev_fd, AC_IOCTL_SCAN_END, NULL); /* END only frees snapshot; failure is non-fatal */

    /* --check verifies per run of executable file-backed VMAs, not per
     * VMA, so a split mapping is checked against the record it was saved
     * as (#86) -- see baseline_check_run(). */
    if (do_hash && do_check) {
        int complete = !b.truncated && scanned == b.n_vmas;
        int r, rend;

        if (mem_fd < 0)
            mem_fd = -2;   /* already reported above; don't retry */
        for (r = 0; r < nv; r = rend) {
            struct ac_bl_run_result res;
            unsigned long long rs = vmas[r].offset;

            rend = baseline_run_end(vmas, nv, r);
            baseline_check_run(vmas, r, rend, host_pid, &mem_fd, &res);
            switch (res.verdict) {
            case AC_BL_UNBASELINED:
                printf("  %s (offset %#llx): no baseline"
                       " (run with --save first)\n", vmas[r].path, rs);
                break;
            case AC_BL_LEGACY:
                printf("  %s: legacy-format baseline"
                       " -- re-run --save to regenerate\n", vmas[r].path);
                break;
            case AC_BL_OK:
                printf("  %s (offset %#llx): ok: matches baseline\n",
                       vmas[r].path, rs);
                break;
            case AC_BL_HASH_FAILED:
                printf("  %s (offset %#llx): hash failed -- cannot check"
                       " against baseline\n", vmas[r].path, res.off);
                break;
            case AC_BL_PARTIAL:
                if (!complete && rend == nv) {
                    printf("  %s: VMA snapshot incomplete -- cannot check"
                           " against baseline\n", vmas[r].path);
                    break;
                }
                printf("  [ALERT] %s: baselined range %#llx..%#llx is only"
                       " partly mapped executable -- cannot verify (split and"
                       " unmapped/remapped since --save? if rebuilt in place,"
                       " re-run --save)\n",
                       vmas[r].path, res.off, res.off + res.size);
                break;
            case AC_BL_MISMATCH:
                printf("  [ALERT] %s (offset %#llx): memory content differs"
                       " from baseline (possible runtime patching)%s\n",
                       vmas[r].path, res.off,
                       res.len_changed ? "; mapping size also changed since"
                       " --save (rebuilt in place? re-run --save)" : "");
                break;
            }
        }
    }
    if (mem_fd >= 0)
        close(mem_fd);

    if (do_hooks)
        check_render_hooks(host_pid);

    if (do_preload)
        check_ld_preload(host_pid);

    if (do_vklayers)
        check_vk_layer_env(host_pid);

    if (do_implicit)
        check_implicit_layers(host_pid);

    ac_close();
    return 0;
}

/* ------------------------------------------------------------------ */
/* command: syscalls                                                   */
/* ------------------------------------------------------------------ */
static int cmd_syscalls(void)
{
    struct ac_syscall_check c;

    ac_open("operate");
    memset(&c, 0, sizeof(c));
    if (ioctl(dev_fd, AC_IOCTL_CHECK_SYSCALLS, &c) < 0) {
        if (errno == ENODEV)
            fprintf(stderr, "syscall table was not located at module load;"
                    " integrity check unavailable\n");
        else
            fprintf(stderr, "ioctl %#lx failed: %s\n", AC_IOCTL_CHECK_SYSCALLS,
                    strerror(errno));
        return 1;
    }
    printf("syscall table @ %#llx\n", c.table_addr);
    printf("  entries examined : %u\n", c.nr_syscalls);
    printf("  non-NULL entries : %u\n", c.total);
    printf("  hooked           : %u\n", c.hooked);
    if (c.baseline_ready) {
        printf("  boot baseline    : %s\n", c.baseline_sha256);
        printf("  current checksum : %s%s\n", c.current_sha256,
               c.checksum_mismatch ? " (MISMATCH)" : "");
        printf("  redirected       : %u (in-text handler swap since boot)\n",
               c.redirected);
    } else {
        printf("  boot baseline    : unavailable (syscall table not located at load)\n");
    }
    /* Branch on the individual counters, not c.ok: ok is false whenever
     * any of hooked/redirected/checksum_mismatch is set (see
     * ac_entry_bad()'s caller), so testing !c.ok here can't distinguish
     * which one(s) actually fired and would print the generic "hooks
     * present" message even for a redirect- or checksum-only
     * compromise. Same rationale as check_syscalls_periodic() above. */
    if (!c.hooked && c.redirected == 0 && !c.checksum_mismatch)
        printf("  result           : OK — no hooks detected\n");
    else {
        if (c.hooked)
            printf("  result           : COMPROMISED — syscall hooks present!\n");
        if (c.redirected)
            printf("  result           : COMPROMISED — in-text syscall redirect(s) present!\n");
        if (c.checksum_mismatch && !c.hooked && c.redirected == 0)
            printf("  result           : COMPROMISED — syscall checksum mismatch"
                   " (handler churn not caught by per-slot checks)!\n");
        return 2;
    }
    ac_close();
    return 0;
}

/* ------------------------------------------------------------------ */
/* command: modules                                                    */
/* ------------------------------------------------------------------ */
/* Shared /proc/modules cross-check for the `modules` command and the
 * periodic monitor.  The name table is static (256 KiB): the daemon is
 * single-threaded, and a stack array that large is fragile under small
 * ulimit -s / LimitSTACK=.  Returns the hidden-module count, or -1 if the
 * kernel-side module list could not be read. */
#define AC_MAX_PROC_MODS 4096
static char proc_names[AC_MAX_PROC_MODS][AC_MOD_NAME_LEN];

/* Returns the number of names collected (>= 0), or -1 if /proc/modules
 * could not be opened at all -- callers must NOT treat -1 as "zero
 * entries": collect_proc_modules() failing to read the userspace-visible
 * module list says nothing about which modules are actually loaded, and
 * proceeding as if the list were legitimately empty would flag every
 * kernel-reported module as hidden. A truncated read (more entries than
 * `cap`) is also -1: every module past the cap would otherwise be absent
 * from the name table and miscounted as hidden (false positives), so an
 * incomplete table is inconclusive, not a verdict. */
static long collect_proc_modules(unsigned int cap)
{
    FILE *f = fopen("/proc/modules", "r");
    char line[256];
    unsigned int n = 0;

    if (!f)
        return -1;
    /* Check the cap *before* reading: with the read first, the iteration
     * that fills the table would consume (and discard) the first excess
     * line in the loop condition, so the truncation probe below would see
     * EOF and mistake "cap + 1 entries" for exactly cap. */
    while (n < cap && fgets(line, sizeof(line), f)) {
        if (sscanf(line, "%63s", proc_names[n]) == 1)
            n++;
    }
    if (n == cap) {
        /* The loop above stops consuming input once the table is full, so
         * probe for one more line to distinguish "exactly cap entries"
         * from "cap entries and counting". */
        if (fgets(line, sizeof(line), f) != NULL) {
            fclose(f);
            return -1;
        }
    }
    fclose(f);
    return (long)n;
}

static long crosscheck_modules(int verbose)
{
    unsigned int count, i, hidden = 0, proc_count;
    long proc_count_r;
    int walk_failed = 0;

    if (ioctl(dev_fd, AC_IOCTL_MODS_BEGIN, &count) < 0)
        return -1;
    /* Fail inconclusive, not truncated: the walk below can only visit the
     * first AC_MAX_MODS indices, so a count above that would let modules
     * past the cutoff go unchecked while a clean prefix still reports
     * hidden == 0. The real module caps n_mods at AC_MAX_MODS itself, so
     * this only trips on a stale/buggy module -- the same pairing the
     * version handshake guards against. */
    if (count > AC_MAX_MODS) {
        (void)ioctl(dev_fd, AC_IOCTL_MODS_END, NULL);
        logmsg(LOG_WARNING, "crosscheck_modules: kernel reported %u modules "
               "(max %u) -- result inconclusive", count, AC_MAX_MODS);
        return -1;
    }
    proc_count_r = collect_proc_modules(AC_MAX_PROC_MODS);
    if (proc_count_r < 0) {
        /* Can't rule out "hidden" vs "we just couldn't read the visible
         * list" -- fail inconclusive rather than reporting every loaded
         * module as hidden. */
        (void)ioctl(dev_fd, AC_IOCTL_MODS_END, NULL);
        logmsg(LOG_WARNING, "crosscheck_modules: /proc/modules unreadable "
               "(%s) -- skipping hidden-module cross-check", strerror(errno));
        return -1;
    }
    proc_count = (unsigned int)proc_count_r;
    if (verbose)
        printf("%u modules in kernel list:\n", count);
    for (i = 0; i < count; i++) {
        struct ac_mod_get g;
        unsigned int j;
        int visible = 0;

        memset(&g, 0, sizeof(g));
        g.index = i;
        /* A transient failure mid-walk would otherwise fall through to
         * the success return below, letting modules later in the kernel
         * list go silently unchecked and reporting a truncated walk as a
         * clean verdict. Flag it so the caller reports inconclusive
         * instead of clean. */
        if (ioctl(dev_fd, AC_IOCTL_MODS_GET, &g) < 0) {
            walk_failed = 1;
            break;
        }
        for (j = 0; j < proc_count; j++) {
            if (strcmp(proc_names[j], g.mod.name) == 0) {
                visible = 1;
                break;
            }
        }
        if (verbose)
            printf("  %-20s size=%-10llu state=%u %s\n",
                   g.mod.name, g.mod.size, g.mod.state,
                   visible ? "" : "[HIDDEN FROM /proc/modules!]");
        if (!visible)
            hidden++;
    }
    (void)ioctl(dev_fd, AC_IOCTL_MODS_END, NULL); /* END only frees snapshot; failure is non-fatal */
    if (walk_failed) {
        logmsg(LOG_WARNING, "crosscheck_modules: kernel module walk failed "
               "at index %u/%u -- result inconclusive", i, count);
        return -1;
    }
    if (verbose)
        printf("hidden modules: %u\n", hidden);
    return hidden;
}

static int cmd_modules(void)
{
    long hidden;

    ac_open("operate");
    hidden = crosscheck_modules(1);
    ac_close();
    if (hidden < 0)
        return 1;
    return hidden ? 2 : 0;
}

/* ------------------------------------------------------------------ */
/* command: vmcheck                                                    */
/* ------------------------------------------------------------------ */
/* Two independent, purely-userspace signals that the OS itself (not any
 * specific process) is running inside a virtual machine. Neither needs
 * the kernel module or any elevated privilege: CPUID and
 * /sys/class/dmi/id/ files both already return the real, authoritative
 * hardware/firmware answer to any process on the machine, so routing
 * this through anticheat_module.c would add ioctl surface for no
 * security benefit -- same reasoning as the LD_PRELOAD/Vulkan-layer
 * checks above, which are also pure userspace reads.
 *
 * Heuristic like those checks too: running in a VM is completely normal
 * for plenty of legitimate reasons (cloud gaming, CI, testing,
 * GPU-passthrough streaming rigs), so this is never wired into the ban
 * pipeline -- see cmd_start()'s call site, which logs at
 * LOG_WARNING/LOG_INFO, never LOG_ALERT/LOG_CRIT.
 *
 * Known, unavoidable limitation: a hypervisor can be explicitly
 * configured to hide the CPUID leaf below (VMware's
 * "hypervisor.cpuid.v0 = FALSE", VirtualBox's equivalent, KVM/QEMU CPUID
 * masking) and to override the DMI strings below (QEMU's -smbios flag).
 * That defeats both checks here -- a property of the technique itself,
 * not a bug to fix (see THREAT_MODEL.md's "Explicitly out of scope").
 */

/* CPUID leaf 1, ECX bit 31: the standard "running under a hypervisor"
 * signal essentially every hypervisor sets by default. __cpuid() (not
 * the leaf-range-checked __get_cpuid()) is used deliberately -- leaf
 * 0x40000000 below is a hypervisor-reserved leaf, not a standard one,
 * and __get_cpuid() would refuse to read past whatever leaf 0 reports
 * as the max standard leaf. Returns 1 if the bit is set (and fills
 * vendor_out with the 12-char vendor ID string from leaf 0x40000000,
 * only architecturally defined once the presence bit is set), 0
 * otherwise. x86-64 only, matching this project's stated scope. */
static int detect_hypervisor_cpuid(char *vendor_out, size_t outsz)
{
    unsigned int eax, ebx, ecx, edx;

    if (vendor_out && outsz)
        vendor_out[0] = '\0';

    __cpuid(1, eax, ebx, ecx, edx);
    if (!(ecx & (1u << 31)))
        return 0;

    /* "KVMKVMKVM\0\0\0", "VMwareVMware", "VBoxVBoxVBox", "Microsoft Hv",
     * "XenVMMXenVMM", "TCGTCGTCGTCG" (QEMU's own software CPU
     * emulation, distinct from KVM-accelerated QEMU), "prl hyperv  "
     * (Parallels), "bhyve bhyve " are the known real-world values. */
    if (vendor_out && outsz >= 13) {
        __cpuid(0x40000000, eax, ebx, ecx, edx);
        memcpy(vendor_out + 0, &ebx, 4);
        memcpy(vendor_out + 4, &ecx, 4);
        memcpy(vendor_out + 8, &edx, 4);
        vendor_out[12] = '\0';
    }
    return 1;
}

static int read_dmi_field(const char *name, char *out, size_t outsz)
{
    char path[64];
    FILE *f;
    size_t n;

    out[0] = '\0';
    snprintf(path, sizeof(path), "/sys/class/dmi/id/%s", name);
    f = fopen(path, "r");
    if (!f)
        return -1;
    if (!fgets(out, (int)outsz, f)) {
        fclose(f);
        return -1;
    }
    fclose(f);
    n = strlen(out);
    while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r'))
        out[--n] = '\0';
    return 0;
}

/* Corroborating signal, not authoritative on its own: catches a
 * hypervisor that masks the CPUID leaf above but leaves default
 * BIOS/DMI strings in place. sys_vendor/product_name/board_vendor are
 * typically world-readable (unlike product_uuid/serial_number, which
 * are root-only and deliberately not read here -- nothing here needs
 * them); a permission or read failure just leaves that field empty
 * rather than failing the whole check. "Microsoft Corporation" is
 * matched only in combination with product_name containing "Virtual
 * Machine" (Hyper-V's actual value), not on sys_vendor alone -- real
 * Microsoft Surface hardware also reports sys_vendor=Microsoft
 * Corporation and would otherwise be a false positive. Returns 1 (and
 * fills `out` with which vendor/field matched) if any known VM
 * signature is found, 0 otherwise. */
static int detect_hypervisor_dmi(char *out, size_t outsz)
{
    char sys_vendor[128];
    char product_name[128];
    char board_vendor[128];

    read_dmi_field("sys_vendor", sys_vendor, sizeof(sys_vendor));
    read_dmi_field("product_name", product_name, sizeof(product_name));
    read_dmi_field("board_vendor", board_vendor, sizeof(board_vendor));

    if (out && outsz)
        out[0] = '\0';

    if (strstr(sys_vendor, "QEMU") || strstr(product_name, "QEMU")) {
        snprintf(out, outsz, "QEMU (sys_vendor=\"%s\")", sys_vendor);
        return 1;
    }
    if (strstr(sys_vendor, "VMware")) {
        snprintf(out, outsz, "VMware (sys_vendor=\"%s\")", sys_vendor);
        return 1;
    }
    if (strstr(sys_vendor, "innotek GmbH") || strstr(product_name, "VirtualBox")) {
        snprintf(out, outsz, "VirtualBox (sys_vendor=\"%s\")", sys_vendor);
        return 1;
    }
    if (strcmp(sys_vendor, "Microsoft Corporation") == 0 &&
        strstr(product_name, "Virtual Machine")) {
        snprintf(out, outsz, "Hyper-V (product_name=\"%s\")", product_name);
        return 1;
    }
    if (strstr(sys_vendor, "Xen")) {
        snprintf(out, outsz, "Xen (sys_vendor=\"%s\")", sys_vendor);
        return 1;
    }
    if (strstr(sys_vendor, "Parallels")) {
        snprintf(out, outsz, "Parallels (sys_vendor=\"%s\")", sys_vendor);
        return 1;
    }
    if (strstr(sys_vendor, "Google")) {
        snprintf(out, outsz, "Google Compute Engine (sys_vendor=\"%s\")", sys_vendor);
        return 1;
    }
    if (strstr(sys_vendor, "Amazon EC2") || strstr(board_vendor, "Amazon EC2")) {
        snprintf(out, outsz, "Amazon EC2 (sys_vendor=\"%s\")", sys_vendor);
        return 1;
    }
    if (strstr(product_name, "Bochs")) {
        snprintf(out, outsz, "Bochs (product_name=\"%s\")", product_name);
        return 1;
    }
    return 0;
}

static int cmd_vmcheck(void)
{
    char cpuid_vendor[16];
    char dmi_desc[192];
    int cpuid_hit, dmi_hit;

    cpuid_hit = detect_hypervisor_cpuid(cpuid_vendor, sizeof(cpuid_vendor));
    dmi_hit = detect_hypervisor_dmi(dmi_desc, sizeof(dmi_desc));

    printf("VM/hypervisor check:\n");
    if (cpuid_hit)
        printf("  CPUID hypervisor bit : present (vendor id: %s)\n", cpuid_vendor);
    else
        printf("  CPUID hypervisor bit : not present\n");
    if (dmi_hit)
        printf("  DMI/SMBIOS strings   : %s\n", dmi_desc);
    else
        printf("  DMI/SMBIOS strings   : no known VM vendor string found\n");

    if (cpuid_hit || dmi_hit) {
        printf("  result               : running inside a virtual machine\n"
               "    (informational only -- common for entirely legitimate\n"
               "     reasons: cloud gaming, CI, testing, GPU-passthrough\n"
               "     streaming rigs. Not a verdict -- and not something a\n"
               "     hypervisor configured to hide these signatures would\n"
               "     even show here. See THREAT_MODEL.md.)\n");
    } else {
        printf("  result               : no hypervisor detected\n");
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* command: events                                                     */
/* ------------------------------------------------------------------ */
static int cmd_events(int argc, char **argv)
{
    int watch = 0, i;
    unsigned int n;

    for (i = 0; i < argc; i++)
        if (strcmp(argv[i], "--watch") == 0)
            watch = 1;

    ac_open("operate");
    for (;;) {
        struct ac_event_list el;

        memset(&el, 0, sizeof(el));
        if (ioctl_ok(AC_IOCTL_GET_EVENTS, &el) < 0)
            return 1;
        n = clamp_event_count(el.count);
        for (i = 0; i < (int)n; i++)
            print_event(&el.events[i]);
        if (el.dropped)
            printf("(ring dropped %u events)\n", el.dropped);
        if (!watch)
            break;
        usleep(200000);
    }
    ac_close();
    return 0;
}

/* ------------------------------------------------------------------ */
/* command: lock / unlock                                              */
/* ------------------------------------------------------------------ */
static int cmd_lock(int lock)
{
    ac_open("operate");
    if (ioctl_ok(lock ? AC_IOCTL_LOCK : AC_IOCTL_UNLOCK, NULL) < 0)
        return 1;
    printf("module %s (rmmod will %s while pinned)\n",
           lock ? "pinned" : "unpinned",
           lock ? "fail" : "succeed");
    ac_close();
    return 0;
}

/* ------------------------------------------------------------------ */
/* command: start (monitoring daemon)                                  */
/* ------------------------------------------------------------------ */
static void sig_handler(int sig)
{
    (void)sig;
    g_stop = 1;
}

/* Level-triggered backstop for the ring's rising-edge syscall events
 * (#89). The kernel emits AC_EV_SYSCALL_HOOK / AC_EV_SYSCALL_REDIRECT
 * exactly once per slot transition, from inside AC_IOCTL_CHECK_SYSCALLS,
 * and the ring overwrites its oldest entry when full -- so a flood of
 * other events right after the hook goes in (repeated denied ptrace
 * attaches, fork/exec churn) evicts the only record of it. An event
 * already drained by someone else (`anticheat events`) or emitted before
 * this daemon started is equally gone. *_accounted counts the slots the
 * ring drain has actually logged; any excess the periodic check reports
 * is a hook nobody logged. */
struct ac_sys_level {
    unsigned int accounted;   /* slots logged via the ring or by us */
    unsigned int prev_excess; /* excess at the previous check */
};
static struct ac_sys_level g_hook_level, g_redirect_level;

/* Returns 1 if the caller should log `cur` level-triggered now. The excess
 * has to survive one full check period before it counts as lost: the
 * event for a hook first seen by *this* check was only just pushed into
 * the ring and the drain hasn't had a chance to log it yet. Waiting one
 * period (with the drain running in between) keeps the normal case at
 * exactly one log line, rising edge only (#52). Clamping on a decrease
 * keeps a hook that is removed and later reinstalled countable again.
 * Counts only, not slots: a hook moving from one slot to another between
 * two checks keeps the count unchanged and is only covered by its ring
 * event -- the kernel doesn't hand per-slot state to userspace. */
static int sys_level_check(struct ac_sys_level *lv, unsigned int cur)
{
    unsigned int excess;

    if (lv->accounted > cur)
        lv->accounted = cur;
    excess = cur - lv->accounted;
    if (excess && lv->prev_excess) {
        lv->accounted = cur;
        lv->prev_excess = 0;
        return 1;
    }
    lv->prev_excess = excess;
    return 0;
}

static int check_syscalls_periodic(void)
{
    /* Rising-edge state for a checksum-only compromise -- see below. */
    static int checksum_only_reported;
    struct ac_syscall_check c;

    memset(&c, 0, sizeof(c));
    if (ioctl(dev_fd, AC_IOCTL_CHECK_SYSCALLS, &c) < 0)
        return -1;
    /* hooked/redirected are normally logged by the main loop's ring
     * drain, once per rising edge (see #52) -- logging them here on
     * every poll would re-report the same persistent hook at CRIT every
     * 5s. sys_level_check() only fires when that ring event never got
     * logged at all (#89). */
    if (sys_level_check(&g_hook_level, c.hooked))
        logmsg(LOG_CRIT, "syscall table: %u slot(s) still hooked outside "
               "core kernel text with no matching ring event logged "
               "(event ring overflow?)", c.hooked);
    if (sys_level_check(&g_redirect_level, c.redirected))
        logmsg(LOG_CRIT, "syscall table: %u slot(s) still redirected "
               "within core kernel text with no matching ring event "
               "logged (event ring overflow?)", c.redirected);
    /* checksum_mismatch has no matching kernel event at all: it exists
     * specifically to catch handler churn the per-slot walk (and so
     * those two events) didn't individually flag -- see anticheat.h's
     * comment on the field. Without a report here, that case is
     * detected by the kernel every 5s but never logged or acted on by
     * the daemon at all. Track our own rising edge so it's reported
     * once per transition, same rationale as #52.
     */
    if (c.checksum_mismatch && !c.hooked && !c.redirected) {
        if (!checksum_only_reported)
            logmsg(LOG_CRIT, "syscall table checksum mismatch: boot=%s "
                   "current=%s (handler churn not individually flagged)",
                   c.baseline_sha256, c.current_sha256);
        checksum_only_reported = 1;
    } else {
        checksum_only_reported = 0;
    }
    return c.hooked;
}

/* Seconds on CLOCK_MONOTONIC, for scheduling the monitor loop's
 * periodic checks (#88). time(NULL) is the realtime clock: a backwards
 * step (NTP correcting an RTC that held local time on a dual-boot box,
 * or anyone who can set the clock) after the next_* deadlines were set
 * would keep `now >= next_*` false for the size of the step, silently
 * halting every periodic check. CLOCK_MONOTONIC never steps; wall-clock
 * time stays for log/report timestamps only. */
static time_t monotonic_seconds(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec;
}

/* el.dropped is the kernel's cumulative overwrite-oldest count (#89).
 * Every increase is events this daemon never saw -- possibly a deliberate
 * flood to push a detection out of the ring -- so it is logged at
 * LOG_CRIT and reported. Increases are batched to one line per
 * AC_RING_DROP_LOG_SECS: during the flood itself, a line (and its
 * synchronous ac_report()) per drain would slow the drain further. The
 * hook/redirect events a flood evicts are recovered separately by
 * sys_level_check(). */
#define AC_RING_DROP_LOG_SECS 10

static void note_ring_drops(unsigned int dropped)
{
    static int have_seen;
    static unsigned int seen, pending;
    static time_t next_log;
    time_t now = monotonic_seconds();

    if (!have_seen) {
        /* Drops before this daemon started aren't ours to report as a
         * flood; note them and take the count as the baseline. */
        if (dropped)
            logmsg(LOG_WARNING, "event ring dropped %u event(s) before "
                   "the daemon started", dropped);
        seen = dropped;
        have_seen = 1;
        return;
    }
    pending += dropped - seen;   /* unsigned: wrap-safe */
    seen = dropped;
    if (pending && now >= next_log) {
        logmsg(LOG_CRIT, "event ring overflow: %u event(s) dropped before "
               "the daemon could read them", pending);
        pending = 0;
        next_log = now + AC_RING_DROP_LOG_SECS;
    }
}

static int check_modules_periodic(void)
{
    long hidden = crosscheck_modules(0);

    if (hidden > 0)
        logmsg(LOG_CRIT, "%ld module(s) hidden from /proc/modules", hidden);
    return (int)hidden;
}

/* Per-pid baseline for AC_EV_ANON_EXEC-style detection: vdso/vvar are
 * anonymous+executable from process start and never change, so recording
 * whatever count we see on a pid's *first* scan as its baseline and only
 * alerting when the count later grows cleanly separates "always there"
 * kernel mappings from code that gets mapped in after we started watching
 * -- without needing to identify vdso/vvar by name in the kernel (which
 * would need arch-specific, harder-to-verify code; see the discussion in
 * anticheat.h). This does mean a pid that gets reused for an unrelated
 * process between two scans could show a spurious baseline reset; that's
 * a known, accepted limitation for this pass, not a security hole -- the
 * new process's own baseline just gets (re-)established on its first
 * scan, same as any newly-protected pid. */
struct ac_anon_baseline {
    int          pid;
    unsigned int count;
    int          in_use;
};
static struct ac_anon_baseline g_anon_baseline[AC_MAX_PROTS];

static void anon_baseline_forget_stale(const struct ac_prot_list *pl)
{
    unsigned int i, j;

    for (i = 0; i < AC_MAX_PROTS; i++) {
        if (!g_anon_baseline[i].in_use)
            continue;
        for (j = 0; j < pl->count; j++)
            if (pl->items[j].pid == g_anon_baseline[i].pid)
                break;
        if (j == pl->count)
            g_anon_baseline[i].in_use = 0;   /* no longer protected */
    }
}

/* Compares `count` (the pid's current anonymous executable mapping count)
 * against the count first observed for it, and logs any growth: a WARNING
 * for a JIT-marked process, where growth is expected, and a CRIT otherwise
 * as possible post-start code injection. The first observation just
 * records the baseline in a free g_anon_baseline slot. */
static void anon_baseline_check(int pid, const char *comm, unsigned int count,
                                 int jit_allowed)
{
    unsigned int i, free_slot = AC_MAX_PROTS;

    for (i = 0; i < AC_MAX_PROTS; i++) {
        if (g_anon_baseline[i].in_use && g_anon_baseline[i].pid == pid) {
            if (count > g_anon_baseline[i].count) {
                if (jit_allowed)
                    logmsg(LOG_WARNING, "pid %d (%s): %u new anonymous "
                           "executable mapping(s) since first observed "
                           "(was %u, now %u) -- expected for a JIT-marked "
                           "process, not auto-reported",
                           pid, comm, count - g_anon_baseline[i].count,
                           g_anon_baseline[i].count, count);
                else
                    logmsg(LOG_CRIT, "pid %d (%s): %u new anonymous executable "
                           "mapping(s) since first observed (was %u, now %u) -- "
                           "possible code injection after process start",
                           pid, comm, count - g_anon_baseline[i].count,
                           g_anon_baseline[i].count, count);
            }
            g_anon_baseline[i].count = count;
            return;
        }
        if (free_slot == AC_MAX_PROTS && !g_anon_baseline[i].in_use)
            free_slot = i;
    }
    if (free_slot != AC_MAX_PROTS) {
        g_anon_baseline[free_slot].pid = pid;
        g_anon_baseline[free_slot].count = count;
        g_anon_baseline[free_slot].in_use = 1;
    }
}

/* ------------------------------------------------------------------ */
/* environment-based hook-evasion detection (LD_PRELOAD, Vulkan layers)*/
/*                                                                      */
/* Both checks below share one primitive: catching hooking that never   */
/* touches vkQueuePresentKHR's actual bytes, so the render-hook check   */
/* above can't see it. Both are deliberately heuristics, not verdicts   */
/* -- MangoHud, gamemode, gamescope, and other legitimate tools         */
/* routinely use both LD_PRELOAD and Vulkan layers, this is literally   */
/* how MangoHud's overlay works. Both ship at LOG_WARNING, not          */
/* LOG_ALERT/LOG_CRIT, so neither flows through the ban-pipeline        */
/* auto-report hook in logmsg() (scoped to pri <= LOG_CRIT) -- an       */
/* operator sees them in the log, but they don't accumulate as a        */
/* report against a client_id on their own.                             */
/* ------------------------------------------------------------------ */
#define AC_ENVIRON_BUF (256 * 1024)
/* struct ac_environ_query, AC_ENVIRON_VAL_LEN, and the VK layer env var
 * list are declared earlier (forward declarations before check_ld_preload)
 * since the CLI wrappers there need them at compile time too. */

/* /proc/<pid>/environ is populated once at exec() and never updated by
 * the process's own later setenv() calls -- exactly what's wanted here:
 * this shows what the process launched with, not whatever it might
 * claim about itself at runtime. NUL-separated KEY=VALUE entries.
 *
 * Reads environ exactly once and checks every entry against all of
 * `vars` in the same pass (rather than making callers re-open/re-read
 * the file once per variable name), filling vars[i].found/value for
 * whichever are present. Returns 0 on success (some or none may be
 * found; check vars[i].found individually), -1 if environ couldn't be
 * read at all, read back empty, or was too large to read in full before
 * hitting AC_ENVIRON_BUF -- in the latter case vars[i].found is only
 * reliable for names that were actually matched (a variable that would
 * have appeared past the truncation point is indistinguishable from one
 * that was never set, so treat -1 as inconclusive, never a confident
 * "not set"). Returns -2 when the sandboxed worker failed: also
 * inconclusive, and errno says nothing about the environ. errno is set on
 * failure. */

/* The scan itself, over `total` bytes of NUL-separated entries; buf[total]
 * must be a NUL. Split out of ac_read_environ_vars() so it can be tested
 * without a /proc. */
static void ac_environ_append_value(struct ac_environ_query *q,
                                     const char *val)
{
    size_t have = strlen(q->value);
    size_t vlen = strlen(val);

    /* An empty occurrence adds nothing to the loader's list. */
    if (vlen == 0)
        return;
    if (have > 0) {
        /* Room for the separator and at least one byte after it, or the
         * value would end in a dangling ':'. */
        if (have + 2 >= sizeof(q->value)) {
            q->truncated = 1;
            return;
        }
        q->value[have++] = ':';
        q->value[have] = '\0';
    }
    if (vlen >= sizeof(q->value) - have)
        q->truncated = 1;
    snprintf(q->value + have, sizeof(q->value) - have, "%s", val);
}

/* Applies one matching environment entry to its query, honouring the
 * repeated-name policy described in struct ac_environ_query. */
static void ac_environ_store(struct ac_environ_query *q, const char *val)
{
    q->occurrences++;
    /* A repeated name: act on the entry (or entries) its consumer
     * does. Taking the first LD_PRELOAD= let a benign one in front
     * hide the one ld.so actually loads (#29); LD_AUDIT= entries
     * all accumulate in ld.so's audit list, so none may hide
     * another. */
    if (q->found && q->collect_all) {
        ac_environ_append_value(q, val);
        return;
    }
    if (q->found && !q->last_wins)
        return;
    snprintf(q->value, sizeof(q->value), "%s", val);
    q->truncated = strlen(val) >= sizeof(q->value);
    q->found = 1;
}

/* Upper bound on the query keys the index below can hold: the most
 * disable_environment names one implicit-layer pass can look up. A larger
 * nvars falls back to a linear scan rather than growing the stack. */
#define AC_ENVIRON_INDEX_MAX 512U

/* One step of the hash the index is keyed on (32-bit FNV-1a). */
#define AC_ENVIRON_HASH_INIT 2166136261U
#define AC_ENVIRON_BUCKETS 1024U
static unsigned int ac_environ_hash_step(unsigned int h, unsigned char c)
{
    return (h ^ c) * 16777619U;
}

static void ac_parse_environ_buf(const char *buf, size_t total,
                                 struct ac_environ_query *vars,
                                 unsigned int nvars)
{
    size_t klen[AC_ENVIRON_INDEX_MAX], max_klen = 0;
    unsigned int hash[AC_ENVIRON_INDEX_MAX], next[AC_ENVIRON_INDEX_MAX];
    unsigned int first[AC_ENVIRON_BUCKETS];
    int indexed = nvars <= AC_ENVIRON_INDEX_MAX;
    size_t pos, k;
    unsigned int i;

    /* Index the keys once by a hash of the whole name.  An entry is then
     * hashed as it is walked and looked up only where a name could end,
     * at each '=', instead of being compared against every key: environ
     * can hold over a hundred thousand entries, chosen by the target, and
     * the keys can come from planted manifests. */
    if (indexed) {
        for (i = 0; i < AC_ENVIRON_BUCKETS; i++)
            first[i] = AC_ENVIRON_INDEX_MAX;    /* chain terminator */
        for (i = 0; i < nvars; i++) {
            unsigned int h = AC_ENVIRON_HASH_INIT;

            klen[i] = strlen(vars[i].name);
            if (klen[i] > max_klen)
                max_klen = klen[i];
            for (k = 0; k < klen[i]; k++)
                h = ac_environ_hash_step(h, (unsigned char)vars[i].name[k]);
            hash[i] = h;
            next[i] = first[h % AC_ENVIRON_BUCKETS];
            first[h % AC_ENVIRON_BUCKETS] = i;
        }
    }

    for (pos = 0; pos < total; ) {
        const char *entry = buf + pos;
        size_t entry_len = strlen(entry);

        /* An empty entry is a valid envp element (execve() passes ""
         * through as a bare NUL), not end-of-data -- skip it and keep
         * scanning, or a leading "" hides every variable after it
         * (#87). The loop bound is what ends the scan. */
        if (entry_len == 0) {
            pos++;
            continue;
        }
        if (indexed) {
            unsigned int h = AC_ENVIRON_HASH_INIT;

            /* Match the full query name and require '=' immediately
             * after it, exactly like the linear path below: a query
             * name may itself contain '=', so every '=' is a possible
             * end of the name, not only the first.  The value starts
             * after the name's terminating '=', including any later
             * '=' characters. */
            for (k = 0; k < entry_len && k <= max_klen; k++) {
                if (entry[k] == '=')
                    for (i = first[h % AC_ENVIRON_BUCKETS];
                         i < AC_ENVIRON_INDEX_MAX; i = next[i])
                        if (hash[i] == h && klen[i] == k &&
                            memcmp(entry, vars[i].name, k) == 0)
                            ac_environ_store(&vars[i], entry + k + 1);
                h = ac_environ_hash_step(h, (unsigned char)entry[k]);
            }
        } else {
            for (i = 0; i < nvars; i++) {
                size_t nlen = strlen(vars[i].name);

                if (entry_len <= nlen ||
                    strncmp(entry, vars[i].name, nlen) != 0 ||
                    entry[nlen] != '=')
                    continue;
                ac_environ_store(&vars[i], entry + nlen + 1);
            }
        }
        pos += entry_len + 1;
    }
}

static void ac_environ_reset_results(struct ac_environ_query *vars,
                                     unsigned int nvars)
{
    unsigned int i;

    for (i = 0; i < nvars; i++) {
        vars[i].found = 0;
        vars[i].truncated = 0;
        vars[i].occurrences = 0;
        vars[i].value[0] = '\0';
    }
}

/* Reads and parses an already-open environ descriptor, which stays open
 * and is always read from the start: the in-process parse after a worker
 * failure gets a descriptor the worker may have read from. Runs in the
 * sandboxed worker, or in-process when that is not in use. Returns 0, or
 * -1 with errno set (see the contract above). */
static int ac_read_environ_fd(int fd, struct ac_environ_query *vars,
                              unsigned int nvars)
{
    char *buf;
    size_t total = 0;
    ssize_t n;
    int truncated;

    ac_environ_reset_results(vars, nvars);
    buf = malloc(AC_ENVIRON_BUF);
    if (!buf)
        return -1;

    /* Loop to true EOF rather than trusting a single read to capture
     * the whole file -- a real Steam/Proton/Flatpak launch environment
     * can comfortably exceed one read's worth. */
    while (total < AC_ENVIRON_BUF - 1) {
        n = pread(fd, buf + total, AC_ENVIRON_BUF - 1 - total, (off_t)total);
        if (n < 0) {
            int saved = errno;

            /* Handlers here run without SA_RESTART (see cmd_start()),
             * so a SIGTERM/SIGINT mid-read surfaces as EINTR -- retry
             * it rather than reporting this pid's environ as
             * unreadable/inconclusive over a transient interruption. */
            if (saved == EINTR)
                continue;
            free(buf);
            errno = saved;
            return -1;
        }
        if (n == 0)
            break;
        total += (size_t)n;
    }
    if (total == 0) {
        /* Nothing to read is not "nothing set": environ also reads back
         * empty for a process that has already exited (no mm left), so
         * this says nothing about what it was launched with (#29). */
        free(buf);
        errno = ENODATA;
        return -1;
    }
    truncated = (total >= AC_ENVIRON_BUF - 1);
    buf[total] = '\0';

    ac_parse_environ_buf(buf, total, vars, nvars);
    free(buf);
    if (truncated) {
        errno = EMSGSIZE;
        return -1;
    }
    return 0;
}

/* What a caller needs back for each name. */
enum ac_env_mode {
    AC_ENV_VALUES = 1,      /* found, value, truncated, occurrences */
    AC_ENV_PRESENCE = 2,    /* found only */
};

/* ac_read_environ_fd(), through the sandboxed worker whenever privsep
 * selects it; defined with the worker below. */
static int ac_environ_fd_routed(int pid, int fd,
                                struct ac_environ_query *vars,
                                unsigned int nvars, enum ac_env_mode mode);

/* Opens and identity-checks /proc/<pid>/environ, then reads it. Returns 0
 * or -1 as described above, or -2 when the sandboxed worker (or the
 * decision not to use it) failed: errno then describes the worker, never
 * the environ, and nothing is known about the target. */
static int ac_read_environ_vars_at(int pid, struct ac_environ_query *vars,
                                   unsigned int nvars, enum ac_env_mode mode,
                                   unsigned long long expected_start)
{
    int fd, rc, saved;

    ac_environ_reset_results(vars, nvars);
    fd = ac_open_proc_regular(pid, "environ", O_RDONLY,
                              expected_start, NULL);
    if (fd < 0)
        return -1;
    rc = ac_environ_fd_routed(pid, fd, vars, nvars, mode);
    saved = errno;
    close(fd);
    errno = saved;
    return rc;
}

static int ac_read_environ_vars(int pid, struct ac_environ_query *vars,
                                 unsigned int nvars)
{
    return ac_read_environ_vars_at(pid, vars, nvars, AC_ENV_VALUES,
                                   AC_START_CAPTURE);
}

/* The periodic passes that read environs. Each remembers its own resume
 * point; they share one worker failure policy (see g_env_privsep_policy). */
enum ac_env_user {
    AC_ENV_USER_LD,         /* LD_PRELOAD / LD_AUDIT */
    AC_ENV_USER_VK,         /* Vulkan-layer variables */
    AC_ENV_USER_IMPLICIT,   /* disable_environment lookups */
    AC_ENV_USERS
};
static void ac_env_pass_begin(enum ac_env_user user);
static unsigned int ac_env_pass_start(const struct ac_prot_list *pl);
static void ac_env_pass_end(void);

/* Fills vars[AC_LD_INJECT_ENV_VARS_COUNT], one per AC_LD_INJECT_ENV_VARS
 * entry; same return as ac_read_environ_vars(). LD_PRELOAD keeps
 * last-wins selection; LD_AUDIT collects every occurrence (see
 * ac_environ_query.collect_all). */
static int ac_read_ld_inject_vars_at(int pid, struct ac_environ_query *vars,
                                     unsigned long long expected_start)
{
    unsigned int i;

    for (i = 0; i < AC_LD_INJECT_ENV_VARS_COUNT; i++) {
        memset(&vars[i], 0, sizeof(vars[i]));
        vars[i].name = AC_LD_INJECT_ENV_VARS[i];
        if (strcmp(vars[i].name, "LD_AUDIT") == 0)
            vars[i].collect_all = 1;
        else
            vars[i].last_wins = 1;
    }
    return ac_read_environ_vars_at(pid, vars, AC_LD_INJECT_ENV_VARS_COUNT,
                                   AC_ENV_VALUES, expected_start);
}

static int ac_read_ld_inject_vars(int pid, struct ac_environ_query *vars)
{
    return ac_read_ld_inject_vars_at(pid, vars, AC_START_CAPTURE);
}

/* Vulkan-layer injection: the render-hook check above only catches
 * in-place byte patching of vkQueuePresentKHR; a cheat can instead
 * inject its hook via a Vulkan layer, which never touches those bytes
 * at all. This covers only the environment-variable activation path:
 * VK_INSTANCE_LAYERS (older loaders) / VK_LOADER_LAYERS_ENABLE (current
 * loaders) force-enable a layer by name; VK_LAYER_PATH / VK_ADD_LAYER_PATH
 * point the loader at additional manifest directories, which is how an
 * attacker's own layer becomes discoverable at all.
 *
 * Known, honest gap: an *implicit* layer manifest dropped directly into
 * one of the Vulkan loader's default search directories (e.g.
 * ~/.local/share/vulkan/implicit_layer.d/) is auto-enabled by the
 * loader with no environment variable involved at all, and is not
 * caught by this check -- see README. Detecting that would mean parsing
 * and cross-referencing layer manifest files against some notion of
 * "expected", a meaningfully bigger feature than an environ heuristic.
 * (AC_VK_LAYER_ENV_VARS itself is declared earlier, alongside
 * struct ac_environ_query, for the same forward-declaration reason.) */

/* Warn at most once per pid -- environ is static for the process's
 * lifetime, so re-checking every cycle would either always re-find
 * nothing or always re-find the same value; neither is worth repeating
 * in the log every cycle forever. Same in_use/pid slot-tracking pattern
 * as g_anon_baseline above. */
struct ac_preload_warned {
    int pid;
    int in_use;
};
static struct ac_preload_warned g_preload_warned[AC_MAX_PROTS];

static void preload_warned_forget_stale(const struct ac_prot_list *pl)
{
    unsigned int i, j;

    for (i = 0; i < AC_MAX_PROTS; i++) {
        if (!g_preload_warned[i].in_use)
            continue;
        for (j = 0; j < pl->count; j++)
            if (pl->items[j].pid == g_preload_warned[i].pid)
                break;
        if (j == pl->count)
            g_preload_warned[i].in_use = 0;
    }
}

static int preload_already_warned(int pid)
{
    unsigned int i;

    for (i = 0; i < AC_MAX_PROTS; i++)
        if (g_preload_warned[i].in_use && g_preload_warned[i].pid == pid)
            return 1;
    return 0;
}

static void preload_mark_warned(int pid)
{
    unsigned int i, free_slot = AC_MAX_PROTS;

    for (i = 0; i < AC_MAX_PROTS; i++) {
        if (g_preload_warned[i].in_use && g_preload_warned[i].pid == pid)
            return;
        if (free_slot == AC_MAX_PROTS && !g_preload_warned[i].in_use)
            free_slot = i;
    }
    if (free_slot != AC_MAX_PROTS) {
        g_preload_warned[free_slot].pid = pid;
        g_preload_warned[free_slot].in_use = 1;
    }
}

/* Periodic LD_PRELOAD / LD_AUDIT sweep over every protected pid. Each pid
 * is warned about at most once, since its environ is fixed at exec: for a
 * match, or -- when the environ was larger than AC_ENVIRON_BUF and nothing
 * matched in the readable part -- for the incomplete scan. Any other read
 * failure (exited process, unreadable environ) is skipped and retried on
 * the next interval. Informational only; never a verdict on its own. */
static void check_ld_preload_periodic(void)
{
    struct ac_prot_list pl;
    unsigned long long starts[AC_MAX_PROTS];
    unsigned int i, j, k, start;

    memset(&pl, 0, sizeof(pl));
    if (ioctl(dev_fd, AC_IOCTL_LIST_PROTECTED, &pl) < 0)
        return;
    pl.count = clamp_prot_count(pl.count);
    preload_warned_forget_stale(&pl);
    ac_note_start_times(&pl, starts);
    ac_env_pass_begin(AC_ENV_USER_LD);
    start = ac_env_pass_start(&pl);
    for (k = 0; k < pl.count && !g_stop; k++) {
        struct ac_environ_query vars[AC_LD_INJECT_ENV_VARS_COUNT];
        char line[AC_LOG_LINE_MAX];
        int rc, found_any = 0, incomplete = 0;

        i = (start + k) % pl.count;
        if (starts[i] == 0 || preload_already_warned(pl.items[i].pid))
            continue;
        rc = ac_read_ld_inject_vars_at(pl.items[i].pid, vars, starts[i]);
        if (rc < 0) {
            /* Only an EMSGSIZE from the read itself leaves usable matches
             * behind; anything else (exited process, unreadable environ,
             * a worker failure whatever its errno) stays inconclusive and
             * is retried next interval. */
            if (rc == -2 || errno != EMSGSIZE)
                continue;
            incomplete = 1;
        }
        for (j = 0; j < AC_LD_INJECT_ENV_VARS_COUNT; j++) {
            if (!vars[j].found)
                continue;
            found_any = 1;
            ac_fmt_environ_warning(line, sizeof(line), pl.items[i].pid,
                                   pl.items[i].comm, &vars[j], incomplete,
                                   AC_LD_WARN_TAIL);
            logmsg(LOG_WARNING, "%s", line);
        }
        if (incomplete && !found_any)
            /* An oversized environ would otherwise be skipped silently,
             * which is exactly what an entry hidden past the buffer
             * wants. */
            logmsg(LOG_WARNING, "pid %d (%s): environ larger than the %d "
                   "byte read buffer -- LD_PRELOAD/LD_AUDIT scan incomplete; "
                   "informational only, not a verdict on its own",
                   pl.items[i].pid, pl.items[i].comm, (int)AC_ENVIRON_BUF);
        /* The environ is fixed at exec, so one warning per pid is enough,
         * including for the incomplete case (no per-interval log spam). */
        if (found_any || incomplete)
            preload_mark_warned(pl.items[i].pid);
    }
    ac_env_pass_end();
}

static int ac_ld_preload_check_interval(void)
{
    return ac_env_interval("AC_LD_PRELOAD_CHECK_INTERVAL", 10);
}

/* Same warn-at-most-once-per-pid reasoning and slot-tracking pattern as
 * g_preload_warned above, kept as a separate array since a pid warned
 * for one doesn't imply anything about the other. */
struct ac_vklayer_warned {
    int pid;
    int in_use;
};
static struct ac_vklayer_warned g_vklayer_warned[AC_MAX_PROTS];

static void vklayer_warned_forget_stale(const struct ac_prot_list *pl)
{
    unsigned int i, j;

    for (i = 0; i < AC_MAX_PROTS; i++) {
        if (!g_vklayer_warned[i].in_use)
            continue;
        for (j = 0; j < pl->count; j++)
            if (pl->items[j].pid == g_vklayer_warned[i].pid)
                break;
        if (j == pl->count)
            g_vklayer_warned[i].in_use = 0;
    }
}

static int vklayer_already_warned(int pid)
{
    unsigned int i;

    for (i = 0; i < AC_MAX_PROTS; i++)
        if (g_vklayer_warned[i].in_use && g_vklayer_warned[i].pid == pid)
            return 1;
    return 0;
}

static void vklayer_mark_warned(int pid)
{
    unsigned int i, free_slot = AC_MAX_PROTS;

    for (i = 0; i < AC_MAX_PROTS; i++) {
        if (g_vklayer_warned[i].in_use && g_vklayer_warned[i].pid == pid)
            return;
        if (free_slot == AC_MAX_PROTS && !g_vklayer_warned[i].in_use)
            free_slot = i;
    }
    if (free_slot != AC_MAX_PROTS) {
        g_vklayer_warned[free_slot].pid = pid;
        g_vklayer_warned[free_slot].in_use = 1;
    }
}

/* Periodic sweep for Vulkan-layer activation variables (see
 * AC_VK_LAYER_ENV_VARS) over every protected pid, warning at most once per
 * pid. A pid whose environ can't be read in full is skipped and retried on
 * the next interval. Informational only: these variables are also set by
 * legitimate overlay tools such as MangoHud. */
static void check_vk_layers_periodic(void)
{
    struct ac_prot_list pl;
    unsigned long long starts[AC_MAX_PROTS];
    unsigned int i, j, k, start;

    memset(&pl, 0, sizeof(pl));
    if (ioctl(dev_fd, AC_IOCTL_LIST_PROTECTED, &pl) < 0)
        return;
    pl.count = clamp_prot_count(pl.count);
    vklayer_warned_forget_stale(&pl);
    ac_note_start_times(&pl, starts);
    ac_env_pass_begin(AC_ENV_USER_VK);
    start = ac_env_pass_start(&pl);
    for (k = 0; k < pl.count && !g_stop; k++) {
        struct ac_environ_query vars[AC_VK_LAYER_ENV_VARS_COUNT];
        char line[AC_LOG_LINE_MAX];

        i = (start + k) % pl.count;
        if (starts[i] == 0 || vklayer_already_warned(pl.items[i].pid))
            continue;
        for (j = 0; j < AC_VK_LAYER_ENV_VARS_COUNT; j++) {
            memset(&vars[j], 0, sizeof(vars[j]));
            vars[j].name = AC_VK_LAYER_ENV_VARS[j];
        }
        if (ac_read_environ_vars_at(pl.items[i].pid, vars,
                                    AC_VK_LAYER_ENV_VARS_COUNT,
                                    AC_ENV_VALUES, starts[i]) < 0)
            continue;
        for (j = 0; j < AC_VK_LAYER_ENV_VARS_COUNT; j++) {
            if (!vars[j].found)
                continue;
            ac_fmt_environ_warning(line, sizeof(line), pl.items[i].pid,
                                   pl.items[i].comm, &vars[j], 0,
                                   AC_VK_WARN_TAIL);
            logmsg(LOG_WARNING, "%s", line);
        }
        vklayer_mark_warned(pl.items[i].pid);
    }
    ac_env_pass_end();
}

static int ac_vk_layer_check_interval(void)
{
    return ac_env_interval("AC_VK_LAYER_CHECK_INTERVAL", 10);
}

/* ------------------------------------------------------------------ */
/* implicit Vulkan-layer manifest detection                            */
/*                                                                      */
/* --check-vklayers only sees layers activated via environment          */
/* variables. An *implicit* layer manifest dropped into one of the      */
/* Vulkan loader's default search directories is auto-enabled by the    */
/* loader for every Vulkan process -- unless the manifest itself        */
/* defines a "disable_environment" variable and the target has it set   */
/* -- with no environment variable involved at all: exactly the gap     */
/* documented when --check-vklayers shipped. This closes it by directly */
/* replicating what the loader itself does: enumerate the same          */
/* directories it searches (both the target user's own per-user paths,  */
/* the more realistic vector since writing there needs no elevated      */
/* privilege at all, and the system-wide ones), parse each manifest's    */
/* "library_path"/"disable_environment", and cross-reference against    */
/* the target's own environ (reusing ac_read_environ_vars()) to         */
/* determine whether each discovered layer is actually active for that  */
/* specific process right now.                                          */
/*                                                                      */
/* Deliberately never trusts the manifest content beyond parsing it as  */
/* data -- these files can be attacker-controlled (that's the whole     */
/* point of this check), so parsing is bounded and defensive throughout, */
/* same posture as elf_find_symbol_offset() above; nothing from a       */
/* layer's library_path is ever opened or loaded, only reported.        */
/*                                                                      */
/* A small, explicitly non-exhaustive allowlist of common legitimate    */
/* overlay layer names keeps the periodic check from warning on every   */
/* machine that happens to have MangoHud installed (extremely common).  */
/* This is a name-based heuristic, not a security boundary: a cheat     */
/* could name its own layer "VK_LAYER_MANGOHUD_overlay" to blend in --  */
/* the one-shot CLI check reports every active layer regardless of the  */
/* allowlist, precisely so a human reviewing it isn't relying on the    */
/* name check alone.                                                    */
/* ------------------------------------------------------------------ */
#define AC_MANIFEST_MAX_BYTES (64 * 1024)
#define AC_MANIFEST_STR_LEN 256
#define AC_MAX_IMPLICIT_LAYERS 64

/* Parent-side trust flags for one parsed layer.  A name whose bytes
 * were substituted by worker sanitization, or that overflowed its
 * field (bytes discarded, so it may have been truncated), is
 * display-only: it must never match the known-layer allowlist,
 * however benign its visible prefix looks.  A complete name that
 * exactly fills the field with its closing quote seen stays trusted.
 * Mirrors the disable-key rule below. */
#define AC_LAYER_NAME_UNTRUSTED 0x1U
/* The layer came from a manifest read that was cut short (byte cap),
 * so its "active" classification is a prefix observation: the loader
 * may still find a disable_environment key past the cap.  Keep it as
 * an observation, but do not count it as proof of baseline growth. */
#define AC_LAYER_OBSERVATION_PARTIAL 0x2U
/* The manifest declares a disable_environment key, but its name could
 * not be trusted for a lookup (sanitized/substituted, or the manifest
 * can be read in more than one way, hence discarded by either parse
 * path; see ac_parse_plain_manifest()).
 * The layer must stay listed, but an absent key was never proven: its
 * active state is unproven, so it cannot establish or overwrite a
 * baseline. */
#define AC_LAYER_DISABLE_UNPROVEN 0x4U
/* Set on the retained observation when its active classification is
 * unconfirmed even though the manifest itself was read whole: the
 * disable-key lookup could not be completed (unreadable/empty/truncated
 * environ), so an absent key was never proven.  Kept separate from
 * AC_LAYER_OBSERVATION_PARTIAL so the periodic report can name both
 * kinds of unconfirmed observation without inflating the confirmed
 * growth count. */
#define AC_LAYER_OBSERVATION_UNCERTAIN 0x8U

struct ac_implicit_layer {
    char name[AC_MANIFEST_STR_LEN];
    char library_path[AC_MANIFEST_STR_LEN];
    char disable_env[AC_MANIFEST_STR_LEN];   /* empty if manifest has none */
    uint32_t flags;
};

/* Known-legitimate implicit overlay/compat/vendor layer name prefixes.
 * Not exhaustive, not a security boundary -- see block comment above. */
static const char *const AC_KNOWN_LAYER_PREFIXES[] = {
    "VK_LAYER_MANGOHUD",
    "VK_LAYER_OBS_HOOK",
    "VK_LAYER_OBS_hotkeys",
    "VK_LAYER_VKBASALT",
    "VK_LAYER_RENDERDOC",
    "VK_LAYER_LATENCYFLEX",
    "VK_LAYER_VALVE_steam_overlay",
    "VK_LAYER_VALVE_steam_fossilize",
    "VK_LAYER_GOOGLE_",
    "VK_LAYER_KHRONOS_",
    "VK_LAYER_MESA_",
    "VK_LAYER_INTEL_",
    "VK_LAYER_NV_",
    "VK_LAYER_AMD_",
};
#define AC_KNOWN_LAYER_PREFIXES_COUNT \
    (sizeof(AC_KNOWN_LAYER_PREFIXES) / sizeof(AC_KNOWN_LAYER_PREFIXES[0]))

static int ac_layer_name_known(const char *name)
{
    unsigned int i;

    for (i = 0; i < AC_KNOWN_LAYER_PREFIXES_COUNT; i++)
        if (strncmp(name, AC_KNOWN_LAYER_PREFIXES[i],
                    strlen(AC_KNOWN_LAYER_PREFIXES[i])) == 0)
            return 1;
    return 0;
}

/* Allowlist membership for a parsed layer, with trust enforced: an
 * untrusted (sanitized or possibly truncated) name never counts as
 * known, even when its displayed prefix matches a known entry. */
static int ac_layer_counts_known(const struct ac_implicit_layer *layer)
{
    return !(layer->flags & AC_LAYER_NAME_UNTRUSTED) &&
           ac_layer_name_known(layer->name);
}

/* The loader's JSON parser skips every byte up to 0x20, not just those
 * isspace() accepts. */
static size_t json_skip_ws(const char *json, size_t len, size_t i)
{
    while (i < len && (unsigned char)json[i] <= ' ')
        i++;
    return i;
}

/* Finds "key" as a JSON object key (a targeted extractor for the small,
 * well-defined Vulkan layer manifest schema, not a general JSON parser)
 * followed by ':' and a quoted string, and copies the string's content
 * into out. Returns 1 if found, 0 if not. Bounded and defensive
 * throughout: the manifest is attacker-influenceable content, never
 * trusted structure. Minimal escape handling -- a backslash-escaped
 * character is copied without decoding it.  When escaped is non-NULL it
 * is set if any escape was seen, because the copied bytes then need not
 * be the loader's decoded value (e.g. "\f" copies as "f", while the
 * loader sees a form feed); callers use that to keep such a name out of
 * the allowlist rather than misreading it as a known layer. */
static int json_extract_string_ex(const char *json, size_t json_len,
                                   const char *key, char *out, size_t outsz,
                                   int *saw_closing_quote,
                                   int *overflowed, int *escaped)
{
    char needle[64];
    int needle_len;
    const char *p = json, *end = json + json_len;

    if (saw_closing_quote)
        *saw_closing_quote = 0;
    if (overflowed)
        *overflowed = 0;
    if (escaped)
        *escaped = 0;
    needle_len = snprintf(needle, sizeof(needle), "\"%s\"", key);
    if (needle_len <= 0 || (size_t)needle_len >= sizeof(needle))
        return 0;

    while (p < end) {
        const char *hit = memmem(p, (size_t)(end - p), needle, (size_t)needle_len);
        const char *q;
        size_t oi;

        if (!hit)
            return 0;
        q = hit + needle_len;
        q = json + json_skip_ws(json, json_len, (size_t)(q - json));
        if (q >= end || *q != ':') {
            p = hit + 1;
            continue;
        }
        q++;
        q = json + json_skip_ws(json, json_len, (size_t)(q - json));
        if (q >= end || *q != '"') {
            p = hit + 1;
            continue;
        }
        q++;
        oi = 0;
        while (q < end && *q != '"') {
            if (*q == '\\') {
                if (escaped)
                    *escaped = 1;
                if (q + 1 < end)
                    q++;
            }
            if (oi + 1 < outsz)
                out[oi++] = *q;
            else if (overflowed)
                *overflowed = 1;
            q++;
        }
        if (saw_closing_quote)
            *saw_closing_quote = (q < end && *q == '"') ? 1 : 0;
        out[oi < outsz ? oi : outsz - 1] = '\0';
        return 1;
    }
    return 0;
}

__attribute__((unused))
static int json_extract_string(const char *json, size_t json_len,
                                const char *key, char *out, size_t outsz)
{
    return json_extract_string_ex(json, json_len, key, out, outsz,
                                  NULL, NULL, NULL);
}

/* A JSON string's bytes, without the quotes and as written in the file. */
struct json_span {
    const char *p;
    size_t len;
    int escaped;                /* has escapes, which nothing here decodes */
};

/* Compare the contents of a JSON string literal (without quotes) to
 * target after decoding JSON escapes, ignoring case as the loader does.
 * Only ASCII target strings are needed here ("disable_environment"), so a
 * non-ASCII code point cannot equal one, nor can a string the loader rejects.
 * The loader reads \u with a malformed digit as \u0000, and compares names
 * only up to a NUL.  Bounded by len; never reads past the terminator. */
static int json_string_decodes_to(const char *s, size_t len,
                                  const char *target)
{
    size_t ti = 0, tlen = strlen(target);
    const char *p = s, *end = s + len;

    while (p < end) {
        unsigned int c;

        if (*p == '\\') {
            p++;
            if (p >= end)
                return 0;
            switch (*p) {
            case '"': c = '"'; break;
            case '\\': c = '\\'; break;
            case '/': c = '/'; break;
            case 'b': c = '\b'; break;
            case 'f': c = '\f'; break;
            case 'n': c = '\n'; break;
            case 'r': c = '\r'; break;
            case 't': c = '\t'; break;
            case 'u': {
                unsigned int v = 0;
                int k;

                if (end - p < 5)
                    return 0;
                for (k = 1; k <= 4; k++) {
                    char h = p[k];
                    int d;

                    if (h >= '0' && h <= '9')
                        d = h - '0';
                    else if (h >= 'a' && h <= 'f')
                        d = h - 'a' + 10;
                    else if (h >= 'A' && h <= 'F')
                        d = h - 'A' + 10;
                    else {
                        v = 0;
                        break;
                    }
                    v = (v << 4) | (unsigned int)d;
                }
                if (v == 0)
                    return ti == tlen;
                if (v > 0x7f)
                    return 0;
                c = v;
                p += 4;
                break;
            }
            default:
                return 0;
            }
        } else {
            c = (unsigned char)*p;
        }
        if (ti >= tlen ||
            tolower((int)c) != tolower((unsigned char)target[ti]))
            return 0;
        ti++;
        p++;
    }
    return ti == tlen;
}

/* Find a JSON object member name in json that decodes to name and return
 * a pointer to its ':' separator.  Strings are scanned with quote/escape
 * awareness so text inside a string value cannot masquerade as a member
 * name.  *escaped is set when the matched member name used any JSON
 * escape, i.e. its literal spelling differs from the loader's decoded
 * name. */
static const char *json_find_member_colon(const char *json, size_t json_len,
                                          const char *name, int *escaped)
{
    const char *p = json, *end = json + json_len;

    if (escaped)
        *escaped = 0;
    while (p < end) {
        const char *start, *q, *r;
        int had_escape = 0;

        if (*p != '"') {
            p++;
            continue;
        }
        start = ++p;
        while (p < end && *p != '"') {
            if (*p == '\\') {
                had_escape = 1;
                if (p + 1 < end)
                    p++;
            }
            p++;
        }
        if (p >= end)
            return NULL;
        q = p + 1;
        r = json + json_skip_ws(json, json_len, (size_t)(q - json));
        if (r < end && *r == ':' &&
            json_string_decodes_to(start, (size_t)(p - start), name)) {
            if (escaped)
                *escaped = had_escape;
            return r;
        }
        p = q;
    }
    return NULL;
}

/* Does the manifest mention a "disable_environment" member anywhere, in any
 * spelling the loader accepts?  If so, and it is an ordinary one, also copies
 * the first variable name after it to out, as far as it fits.  That is for
 * display only: it need not be the one the loader uses. */
static int json_extract_disable_env(const char *json, size_t json_len,
                                    char *out, size_t outsz)
{
    const char *hit;
    size_t i, oi = 0;
    int member_escaped = 0;

    out[0] = '\0';
    hit = json_find_member_colon(json, json_len, "disable_environment",
                                 &member_escaped);
    if (!hit)
        return 0;
    if (member_escaped)
        return 1;
    i = json_skip_ws(json, json_len, (size_t)(hit - json) + 1);
    if (i >= json_len || json[i] != '{')
        return 1;
    i = json_skip_ws(json, json_len, i + 1);
    if (i >= json_len || json[i] != '"')
        return 1;
    for (i++; i < json_len && json[i] != '"' && oi + 1 < outsz; i++) {
        if (json[i] == '\\' && i + 1 < json_len)
            i++;
        out[oi++] = json[i];
    }
    out[oi] = '\0';
    return 1;
}

/* Reads the string whose opening quote is at json[*i], and moves *i past the
 * closing one. Returns 0 if it has none. */
static int json_read_span(const char *json, size_t len, size_t *i,
                          struct json_span *s)
{
    size_t at = *i + 1;

    s->p = json + at;
    s->escaped = 0;
    for (; at < len && json[at] != '"'; at++) {
        if (json[at] == '\\') {
            s->escaped = 1;
            at++;
        }
    }
    if (at >= len)
        return 0;
    s->len = (size_t)(json + at - s->p);
    *i = at + 1;
    return 1;
}

/* Is `s` the member `name`? -1 when only the loader's comparison, which
 * ignores case, says so. */
static int json_span_is(const struct json_span *s, const char *name)
{
    if (s->len != strlen(name) || strncasecmp(s->p, name, s->len) != 0)
        return 0;
    return memcmp(s->p, name, s->len) == 0 ? 1 : -1;
}

/* Which of names[0..n) is the member `s`, as an index? -1 for none, -2 when
 * it is spelled differently or already in *seen. */
static int json_member_index(const struct json_span *s,
                             const char *const *names, int n,
                             unsigned int *seen)
{
    int i, is;

    for (i = 0; i < n; i++) {
        is = json_span_is(s, names[i]);
        if (is == 0)
            continue;
        if (is < 0 || (*seen & (1U << i)))
            return -2;
        *seen |= 1U << i;
        return i;
    }
    return -1;
}

static int json_span_copy(const struct json_span *s, char *out, size_t outsz)
{
    if (!s->p || s->escaped || s->len >= outsz)
        return 0;
    memcpy(out, s->p, s->len);
    out[s->len] = '\0';
    return 1;
}

/* Fills in *layer, with its disable variable, when the manifest can only be
 * read one way, and sets *has_disable if it has such a variable. Returns 0,
 * leaving both alone, for any other manifest.
 *
 * A disable variable hides a layer from the report, so it only counts if the
 * loader is certain to see the same one, on the same layer. The target may
 * have written the manifest to make us find another. So there must be exactly
 * one layer ("layer", or one element in "layers") and no other object beside
 * it, as the loader takes some of those for layers; none of the members we
 * look for may be repeated or spelled in another case; and there may be no
 * escapes in a member's name or in a value we use, nor one that doesn't fit.
 *
 * This doesn't check that the rest is valid JSON: the loader ignores the
 * file if it isn't. */
static int ac_parse_plain_manifest(const char *json, size_t len,
                                   struct ac_implicit_layer *layer,
                                   int *has_disable)
{
    static const char *const root_names[] = { "layer", "layers" };
    static const char *const layer_names[] = {
        "name", "library_path", "disable_environment",
    };
    enum { NAME, LIBRARY, DISABLE, NVALUES };
    struct json_span value[NVALUES] = { { NULL, 0, 0 } }, s;
    struct ac_implicit_layer out;
    unsigned int root_seen = 0, layer_seen = 0;
    int depth = 0, layer_depth = 0, in_disable = 0, in_layers = 0, objects = 0;
    int member = -1;            /* what the next value is, an index above */
    size_t i;

    if (memchr(json, '\0', len))
        return 0;               /* where the loader stops reading */
    for (i = json_skip_ws(json, len, 0); i < len;
         i = json_skip_ws(json, len, i)) {
        switch (json[i]) {
        case '"':
            if (!json_read_span(json, len, &i, &s))
                return 0;
            i = json_skip_ws(json, len, i);
            if (i < len && json[i] == ':') {
                i++;
                member = -1;
                if (s.escaped)
                    return 0;
                if (depth == 1)
                    member = json_member_index(&s, root_names, 2, &root_seen);
                else if (layer_depth && depth == layer_depth)
                    member = json_member_index(&s, layer_names, NVALUES,
                                               &layer_seen);
                else if (in_disable && depth == layer_depth + 1 &&
                         !value[DISABLE].p)
                    value[DISABLE] = s;     /* the loader uses the first */
                if (member == -2)
                    return 0;
            } else {
                if (layer_depth && depth == layer_depth &&
                    (member == NAME || member == LIBRARY))
                    value[member] = s;
                member = -1;
            }
            continue;
        case '{':
            depth++;
            if (depth == 2 || (depth == 3 && in_layers)) {
                if (objects++ || (depth == 2 && member != 0))
                    return 0;
                layer_depth = depth;
            } else if (layer_depth && depth == layer_depth + 1) {
                in_disable = member == DISABLE;
            }
            member = -1;
            break;
        case '[':
            depth++;
            if (depth == 2)
                in_layers = member == 1;
            member = -1;
            break;
        case '}':
        case ']':
            depth--;
            if (depth <= layer_depth)
                in_disable = 0;
            if (depth < layer_depth)
                layer_depth = 0;
            if (depth < 2)
                in_layers = 0;
            break;
        case ',':
            member = -1;
            break;
        default:                /* a number, true, false, null */
            break;
        }
        i++;
        if (depth <= 0)
            break;              /* the loader ignores what follows */
    }
    /* Both "layer" and "layers": which one counts is up to the loader. */
    if (depth != 0 || root_seen == 3U)
        return 0;
    memset(&out, 0, sizeof(out));
    if (!json_span_copy(&value[NAME], out.name, sizeof(out.name)) ||
        !json_span_copy(&value[LIBRARY], out.library_path,
                        sizeof(out.library_path)) ||
        !json_span_copy(&value[DISABLE], out.disable_env,
                        sizeof(out.disable_env)))
        return 0;
    *layer = out;
    *has_disable = value[DISABLE].p != NULL;
    return 1;
}

static size_t ac_vklayer_utf8_seq_len(const unsigned char *s);

/* Reads one manifest into *layer, for both parse paths.  Returns 0 if "name"
 * or "library_path" is missing.  Sets AC_LAYER_NAME_UNTRUSTED when the name
 * may not be the loader's: bytes were discarded, it has escapes (copied
 * without decoding), or its closing quote was never seen.  A complete
 * unescaped name stays trusted even if the manifest is cut after it.
 *
 * Sets AC_LAYER_DISABLE_UNPROVEN when a disable variable is declared but the
 * manifest is not plain (see above).  disable_env must then not be looked
 * up; it is left in place for display only.
 *
 * *has_disable says whether a disable variable is declared at all.  Neither
 * string is checked for valid UTF-8 here: each path does that itself. */
static int ac_extract_layer(const char *json, size_t json_len,
                            struct ac_implicit_layer *layer, int *has_disable)
{
    int closed = 0, overflow = 0, escaped = 0;

    memset(layer, 0, sizeof(*layer));
    *has_disable = 0;
    if (ac_parse_plain_manifest(json, json_len, layer, has_disable))
        return 1;
    if (!json_extract_string_ex(json, json_len, "name", layer->name,
                                sizeof(layer->name), &closed, &overflow,
                                &escaped) ||
        !json_extract_string(json, json_len, "library_path",
                             layer->library_path,
                             sizeof(layer->library_path)))
        return 0;
    if (overflow || escaped || (!closed && layer->name[0]))
        layer->flags |= AC_LAYER_NAME_UNTRUSTED;
    *has_disable = json_extract_disable_env(json, json_len,
                                            layer->disable_env,
                                            sizeof(layer->disable_env));
    if (*has_disable)
        layer->flags |= AC_LAYER_DISABLE_UNPROVEN;
    return 1;
}

/* Is every byte of s part of a valid UTF-8 sequence? */
static int ac_layer_utf8_valid(const char *s)
{
    size_t n;

    for (; *s; s += n) {
        n = ac_vklayer_utf8_seq_len((const unsigned char *)s);
        if (n == 0)
            return 0;
    }
    return 1;
}

/* Layer extraction without the worker, shared by the directory scan and the
 * tests.  Follows the same trust rules as the worker path: a disable variable
 * that is unproven or not valid UTF-8 is discarded, so the layer stays listed
 * instead of being suppressed by a lookup of the wrong name. */
static int ac_layer_from_manifest_monolithic(const char *json,
                                             size_t json_len,
                                             struct ac_implicit_layer *layer)
{
    int has_disable;

    if (!ac_extract_layer(json, json_len, layer, &has_disable))
        return 0;
    if (!ac_layer_utf8_valid(layer->disable_env))
        layer->flags |= AC_LAYER_DISABLE_UNPROVEN;
    if (layer->flags & AC_LAYER_DISABLE_UNPROVEN)
        layer->disable_env[0] = '\0';   /* never look it up */
    if (!ac_layer_utf8_valid(layer->name))
        layer->flags |= AC_LAYER_NAME_UNTRUSTED;
    return 1;
}

/* Account-database lookup, injectable in the included-source tests (same
 * test-seam pattern as ac_set_start_time_reader()) so an account backend
 * failure can be simulated without a fake NSS module. */
typedef int (*ac_pwuid_reader_fn)(uid_t, struct passwd *, char *, size_t,
                                  struct passwd **);
static ac_pwuid_reader_fn g_pwuid_reader;

static int ac_pwuid_read(uid_t uid, struct passwd *pwbuf, char *pwdata,
                         size_t pwdata_sz, struct passwd **pw)
{
    if (g_pwuid_reader)
        return g_pwuid_reader(uid, pwbuf, pwdata, pwdata_sz, pw);
    return getpwuid_r(uid, pwbuf, pwdata, pwdata_sz, pw);
}

/* Resolves the target process's real uid (from /proc/<pid>/status,
 * "Uid:" line, first field) and that user's home directory, so the
 * per-user implicit-layer manifest paths can be checked correctly --
 * the daemon runs as root, so its own $HOME is irrelevant to what a
 * game running as a different, unprivileged user would actually have
 * loaded. Returns 0 on success (fills home), -1 otherwise, with errno
 * distinguishing "this uid has no account/home" (EINVAL: there is
 * simply nothing per-user to check) from every other failure (gone or
 * unconfirmed target, unreadable /proc entry, failed account lookup:
 * the target was not observed).  account_lookup_failed_out separates a
 * failed account lookup after identity/start-time was verified, so the
 * periodic caller can still observe system directories while treating
 * that target's home coverage as incomplete. */
static int ac_resolve_pid_home_start_uid(int pid, char *home, size_t homesz,
                                         unsigned long long *start_out,
                                         int *account_lookup_failed_out,
                                         uid_t *uid_out)
{
    char line[256];
    uid_t uid = (uid_t)-1;
    struct passwd pwbuf, *pw = NULL;
    char pwdata[4096];
    FILE *f;
    int fd;

    if (start_out)
        *start_out = 0;
    if (account_lookup_failed_out)
        *account_lookup_failed_out = 0;
    if (uid_out)
        *uid_out = (uid_t)-1;
    /* Identity is checked around the open (start-time), so a reused PID
     * cannot make us scan some other user's home. A failure to confirm
     * identity is EAGAIN (see ac_open_proc_regular()); "no such user" is
     * EINVAL, so callers can tell "inconclusive" from "no home".  The
     * captured start-time lets the periodic pass re-check later that
     * the same instance whose home was scanned supplies its environ. */
    fd = ac_open_proc_regular(pid, "status", O_RDONLY, AC_START_CAPTURE,
                              start_out);
    if (fd < 0)
        return -1;
    f = fdopen(fd, "r");
    if (!f) {
        int e = errno;

        close(fd);
        errno = e;
        return -1;
    }
    while (fgets(line, sizeof(line), f)) {
        unsigned long v;

        if (sscanf(line, "Uid: %lu", &v) == 1) {
            uid = (uid_t)v;
            break;
        }
    }
    {
        int read_errno = 0;
        int read_failed = ferror(f);

        if (read_failed)
            read_errno = errno ? errno : EIO;
        fclose(f);
        if (read_failed) {      /* propagate read errno, not EINVAL */
            errno = read_errno;
            return -1;
        }
    }
    if (uid == (uid_t)-1) {     /* read completed; no usable Uid */
        errno = EINVAL;
        return -1;
    }
    if (uid_out)
        *uid_out = uid;         /* kept even when the account lookup fails */
    {
        int rc = ac_pwuid_read(uid, &pwbuf, pwdata, sizeof(pwdata), &pw);

        if (rc != 0) {
            /* The account database could not be consulted: unlike "no
             * such account", this says nothing about the target's
             * directories, so the caller must treat the pid as
             * unobserved.  EINVAL is reserved for the no-account
             * result, so a backend that returns it is reported as a
             * generic lookup failure instead. */
            errno = rc == EINVAL ? EIO : rc;
            if (account_lookup_failed_out)
                *account_lookup_failed_out = 1;
            return -1;
        }
    }
    if (!pw || !pw->pw_dir) {   /* read completed; no account/home */
        errno = EINVAL;
        return -1;
    }
    snprintf(home, homesz, "%s", pw->pw_dir);
    return 0;
}

static int ac_resolve_pid_home_start(int pid, char *home, size_t homesz,
                                     unsigned long long *start_out,
                                     int *account_lookup_failed_out)
{
    return ac_resolve_pid_home_start_uid(pid, home, homesz, start_out,
                                         account_lookup_failed_out, NULL);
}

/* Current real uid of a live process (/proc/<pid>/status, first "Uid:"
 * field).  Start-time alone does not identify a launcher that changes
 * its real uid in place: the periodic pass compares this against the
 * uid captured when it resolved the target's home, so results found
 * under the old account's home are never applied to the new account.
 * Returns 0 and fills *uid, or -1 (target gone or unreadable). */
static int ac_proc_real_uid(int pid, uid_t *uid)
{
    char line[256];
    FILE *f;
    int fd, found = 0;

    fd = ac_open_proc_regular(pid, "status", O_RDONLY, AC_START_CAPTURE,
                              NULL);
    if (fd < 0)
        return -1;
    f = fdopen(fd, "r");
    if (!f) {
        close(fd);
        return -1;
    }
    while (fgets(line, sizeof(line), f)) {
        unsigned long v;

        if (sscanf(line, "Uid: %lu", &v) == 1) {
            *uid = (uid_t)v;
            found = 1;
            break;
        }
    }
    if (ferror(f))
        found = 0;
    fclose(f);
    return found ? 0 : -1;
}

/* ------------------------------------------------------------------ */
/* First #34 slice: isolated Vulkan manifest JSON worker.              */
/* ------------------------------------------------------------------ */

#define AC_VKLAYER_WORKER_CMD "__ac_vklayer_json_worker"
#define AC_VKLAYER_WORKER_VERSION 1U
#define AC_VKLAYER_WORKER_KIND 0x564b4a31U /* "VKJ1" */
/* reserved bit 0 (wire_out): the disable_environment key was sanitized
 * or truncated, so it is display-only and must never feed the parent's
 * environment lookup.  Bit 1: the layer name was substituted or may
 * have been truncated (field-filling), so it must never match the
 * known-layer allowlist.  Only these bits are ever valid in
 * `reserved`. */
#define AC_VKLAYER_FLAG_DISABLE_ENV_UNTRUSTED 0x1U
#define AC_VKLAYER_FLAG_NAME_UNTRUSTED 0x2U
#define AC_VKLAYER_FLAGS_MASK \
    (AC_VKLAYER_FLAG_DISABLE_ENV_UNTRUSTED | AC_VKLAYER_FLAG_NAME_UNTRUSTED)
/* Batch protocol (version 2), used by the periodic pass: one spawn
 * serves up to AC_VKLAYER_BATCH_MAX_ITEMS manifests.  The parent
 * sends one header packet, then one packet per manifest in a fixed
 * order, and the worker replies with one fixed record per manifest
 * in the same order.  Each item packet stays within the single-shot
 * per-manifest wire size; the batch deadline is a quarter-second
 * base plus five milliseconds per manifest. */
#define AC_VKLAYER_BATCH_VERSION 2U
#define AC_VKLAYER_BATCH_KIND_HDR 0x564b4a48U  /* "VKJH" */
#define AC_VKLAYER_BATCH_KIND_ITEM 0x564b4a49U /* "VKJI" */
#define AC_VKLAYER_BATCH_KIND_OUT 0x564b4a4fU  /* "VKJO" */
#define AC_VKLAYER_BATCH_MAX_ITEMS 64U
#define AC_VKLAYER_BATCH_DEADLINE_BASE_MS 250U
#define AC_VKLAYER_BATCH_DEADLINE_PER_ITEM_MS 5U

struct ac_vklayer_batch_hdr {
    uint32_t version;
    uint32_t kind;
    uint32_t count;
    uint32_t total_bytes;
    uint32_t deadline_ms;
    uint32_t reserved;
};

struct ac_vklayer_batch_in {
    uint32_t version;
    uint32_t kind;
    uint32_t index;
    uint32_t len;
    uint32_t truncated;
    uint32_t reserved;
    char json[AC_MANIFEST_MAX_BYTES];
};

struct ac_vklayer_batch_out {
    uint32_t version;
    uint32_t kind;
    uint32_t index;
    int32_t status;             /* 1 match, 0 no match, -1 worker error */
    int32_t errno_;
    uint32_t truncated;
    uint32_t disable_environment;
    uint32_t flags;             /* AC_VKLAYER_FLAG_* bits */
    uint32_t name_len;
    uint32_t library_path_len;
    uint32_t disable_env_len;
    char name[AC_MANIFEST_STR_LEN];
    char library_path[AC_MANIFEST_STR_LEN];
    char disable_env[AC_MANIFEST_STR_LEN];
};

static uint32_t ac_vklayer_batch_deadline_ms(unsigned int count)
{
    return AC_VKLAYER_BATCH_DEADLINE_BASE_MS +
           AC_VKLAYER_BATCH_DEADLINE_PER_ITEM_MS * count;
}

#define AC_VKLAYER_SPLIT_ENV "AC_VKLAYER_SPLIT"
#define AC_PRIVSEP_ENV "AC_PRIVSEP"

/* One packet in, one fixed packet out.  JSON is never NUL-required; its
 * explicit length is bounded by AC_MANIFEST_MAX_BYTES. */
struct ac_vklayer_wire_in {
    uint32_t version;
    uint32_t kind;
    uint32_t len;
    uint32_t truncated;
    char json[AC_MANIFEST_MAX_BYTES];
};

struct ac_vklayer_wire_out {
    uint32_t version;
    uint32_t kind;
    int32_t status;             /* 1 match, 0 no match, -1 worker error */
    int32_t errno_;             /* serialized schema name: errno */
    uint32_t truncated;
    uint32_t disable_environment;
    uint32_t name_len;
    uint32_t library_path_len;
    uint32_t disable_env_len;
    uint32_t reserved;
    char name[AC_MANIFEST_STR_LEN];
    char library_path[AC_MANIFEST_STR_LEN];
    char disable_env[AC_MANIFEST_STR_LEN];
};

/* --- privsep availability probe (amendment to the approved #34 design) ---
 *
 * Probed ONCE per process, like ac_openat2_probe(): a real worker round
 * trip (fork + uid/gid drop + bounding/ambient clear + no_new_privs +
 * fexecve + seccomp + SEQPACKET reply) must succeed before any manifest
 * is trusted to the split path.  If the host cannot run the sandbox at
 * all (no CAP_SETUID/CAP_SETGID/CAP_SETPCAP, no unprivileged uid, ...),
 * the mode becomes AC_PRIVSEP_MODE_UNAVAILABLE: a loud warning is printed
 * once and parsing falls back to the legacy monolithic path, so the
 * implicit-layer check keeps detecting instead of going inconclusive on
 * every scan.  AC_PRIVSEP=required forbids that fallback: the mode is
 * UNAVAILABLE_REQUIRED, the worker is still attempted per call, and any
 * failure is inconclusive (never clean/finding) -- the pre-amendment
 * behavior, now explicit.
 *
 * Precedence: AC_PRIVSEP (auto|required|off|monolithic|...) wins when
 * set; otherwise AC_VKLAYER_SPLIT's off-values select monolithic and any
 * other/unset value means auto.  Invalid values keep isolation (auto,
 * or required if that is what was asked for).  Per-call worker failures
 * after a successful probe do NOT downgrade the mode: they stay
 * inconclusive, exactly as designed. */
static int g_privsep_mode = AC_PRIVSEP_MODE_UNPROBED;
static int g_privsep_probe_errno;

/* Periodic-pass failure policy (#144): a global count of consecutive
 * passes in which split mode was selected and the worker failed.
 * Three in a row switches the periodic check to monolithic parsing
 * (auto mode only; required mode never falls back), while the worker
 * is still attempted once per batch and the first fully successful
 * pass restores split mode.  Factored as a small state machine so
 * the mock suite can drive it with injected results. */
#define AC_PRIVSEP_FALLBACK_AFTER_FAILURES 3
#define AC_PRIVSEP_POLICY_SPLIT 0
#define AC_PRIVSEP_POLICY_INCONCLUSIVE 1
#define AC_PRIVSEP_POLICY_FALLBACK 2

struct ac_privsep_policy_state {
    int consecutive_failures;
    int fallback_active;
};

static struct ac_privsep_policy_state g_privsep_policy;

static int ac_privsep_policy_step(struct ac_privsep_policy_state *pol,
                                  int required, int worker_failed)
{
    if (!worker_failed) {
        pol->consecutive_failures = 0;
        pol->fallback_active = 0;
        return AC_PRIVSEP_POLICY_SPLIT;
    }
    pol->consecutive_failures++;
    if (required)
        return AC_PRIVSEP_POLICY_INCONCLUSIVE;
    if (pol->fallback_active ||
        pol->consecutive_failures >= AC_PRIVSEP_FALLBACK_AFTER_FAILURES) {
        pol->fallback_active = 1;
        return AC_PRIVSEP_POLICY_FALLBACK;
    }
    return AC_PRIVSEP_POLICY_INCONCLUSIVE;
}

/* Operator-visible daemon state: the consecutive-failure counter is
 * daemon-resident, and the standalone status command runs in its own
 * process, so the daemon publishes mode + count to a small file on
 * every change and status reads it back.  No kernel state involved.
 * The path is a variable only so tests (which include this file) can
 * point it at a temporary file.
 *
 * The record lives in a directory of its own, /run/anticheat-daemon,
 * owned by the publishing euid (root, for the daemon).  It must not
 * share a directory with either of the other services:
 *   - /run/anticheat is documented (README.md) as owned by the
 *     non-root report account, and publication requires the parent to
 *     be owned by the publishing euid, so every publish would fail
 *     with EPERM;
 *   - /var/lib/anticheat is the report service's database directory
 *     (server/ac_server.service: owned by the `anticheat` account,
 *     0700/0750, ReadWritePaths=), so a root-owned requirement there
 *     would break the report server, and an account-owned one would
 *     break publication.
 * /run is tmpfs: a record never outlives a reboot, and status already
 * treats a record whose pid is not live as stale.
 *
 * Settled hardening (#144): the directory must be owned by the
 * publishing euid and not group/other-writable (never a symlink); the
 * file is created private (0600) with O_EXCL so the publisher never
 * writes into a file it did not create and local readers cannot open
 * the replacement before its write lock is held; only after writing
 * and acquiring that whole-file POSIX write lock is it fchmod'd 0644
 * and installed by rename from the same-directory temporary.  status
 * reads it with O_NOFOLLOW (below), so a planted symlink can neither
 * redirect the daemon's write nor status's read. */
#define AC_PRIVSEP_STATE_PATH "/run/anticheat-daemon/privsep.state"
static const char *g_privsep_state_path = AC_PRIVSEP_STATE_PATH;
static int g_privsep_state_lock_fd = -1;
static char g_privsep_state_lock_path[PATH_MAX];
/* POSIX write record lock held on the currently published state-record
 * inode while it matches the daemon's in-memory policy.  status treats
 * the lock as the live proof that the record is current; it is released
 * before any attempted policy update so a failed publication (for
 * example a read-only /run) leaves the old record visibly stale even if
 * it cannot be unlinked.  POSIX record locks are process-owned, not
 * inherited across fork(), so resolver/worker children can never keep an
 * invalidated record looking current. */
static int g_privsep_state_cur_fd = -1;
/* Identity of the record inode carrying the freshness lock.  Manifest
 * reads must never close a descriptor for this inode: POSIX record locks
 * are process-owned and any close releases them. */
static dev_t g_privsep_state_dev;
static ino_t g_privsep_state_ino;
static int g_privsep_state_id_valid;
/* Set when the policy record needs (re)publication; the periodic pass
 * retries at its start. */
static int g_privsep_state_pending;

static void ac_privsep_state_invalidate(void)
{
    g_privsep_state_id_valid = 0;
    if (g_privsep_state_cur_fd >= 0) {
        close(g_privsep_state_cur_fd);
        g_privsep_state_cur_fd = -1;
    }
}

/* Re-take the freshness write lock after a close that may have dropped
 * it (a manifest path resolving to the record inode).  A failure means
 * the record can no longer be proven current, so stop advertising it. */
static void ac_privsep_state_reassert_lock(void)
{
    struct flock fl;
    int r;

    if (g_privsep_state_cur_fd < 0 || !g_privsep_state_id_valid)
        return;
    memset(&fl, 0, sizeof(fl));
    fl.l_type = F_WRLCK;
    fl.l_whence = SEEK_SET;
    do {
        r = fcntl(g_privsep_state_cur_fd, F_SETLK, &fl);
    } while (r < 0 && errno == EINTR);
    if (r < 0) {
        /* Someone else holds a conflicting lock on the record inode.
         * The record is no longer provably current, so stop advertising
         * it -- but schedule the same republish retry used for a failed
         * publication instead of leaving status on its local probe. */
        ac_privsep_state_invalidate();
        g_privsep_state_pending = 1;
    }
}

static int ac_privsep_state_lock(void)
{
    char lock_path[PATH_MAX];
    int fd;

    if (snprintf(lock_path, sizeof(lock_path), "%s.lock", g_privsep_state_path)
        >= (int)sizeof(lock_path)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    if (g_privsep_state_lock_fd >= 0 &&
        strcmp(g_privsep_state_lock_path, lock_path) == 0)
        return 0;
    if (g_privsep_state_lock_fd >= 0) {
        close(g_privsep_state_lock_fd);
        g_privsep_state_lock_fd = -1;
        g_privsep_state_lock_path[0] = '\0';
    }
    fd = open(lock_path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0)
        return -1;
    /* A daemon started with stdio closed must not put the lock or the
     * published record on fd 0-2: a warning written to stderr would
     * otherwise land in the record and corrupt it. */
    if (ac_worker_move_fd_above_2(&fd) < 0) {
        int saved = errno;

        close(fd);
        errno = saved;
        return -1;
    }
    /* Tighten an existing inode without replacing it (replacement would
     * let concurrent publishers lock different files). The state record
     * itself remains 0644/readable. */
    if (fchmod(fd, 0600) < 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    snprintf(g_privsep_state_lock_path, sizeof(g_privsep_state_lock_path),
             "%s", lock_path);
    g_privsep_state_lock_fd = fd;
    return 0;
}

static int ac_privsep_state_publish(const char *mode_name,
                                    int consecutive_failures,
                                    int fallback_active, pid_t pid)
{
    char tmp_path[PATH_MAX];
    char dir_path[PATH_MAX];
    char *slash;
    int fd, saved;

    /* Any previously published record stops being confirmed current as
     * soon as a new policy is about to be written: the live lock moves
     * to the replacement only after a successful rename. */
    ac_privsep_state_invalidate();
    snprintf(dir_path, sizeof(dir_path), "%s", g_privsep_state_path);
    slash = strrchr(dir_path, '/');
    if (slash && slash != dir_path) {
        struct stat st;
        mode_t old_umask;
        int mk;

        *slash = '\0';
        /* Create it 0755 whatever the daemon's umask is: a 002 umask
         * would otherwise yield a group-writable directory that the
         * check below (correctly) refuses. */
        old_umask = umask(022);
        mk = mkdir(dir_path, 0755);
        saved = errno;
        (void)umask(old_umask);
        if (mk < 0 && saved != EEXIST) {
            errno = saved;
            return -1;
        }
        if (lstat(dir_path, &st) < 0)
            return -1;
        if (S_ISLNK(st.st_mode)) {
            errno = ELOOP;
            return -1;
        }
        if (!S_ISDIR(st.st_mode)) {
            errno = ENOTDIR;
            return -1;
        }
        if (st.st_uid != geteuid() ||
            (st.st_mode & (S_IWGRP | S_IWOTH))) {
            errno = EPERM;
            return -1;
        }
    }
    /* One publisher at a time: a second daemon must not overwrite a
     * live daemon's record (status would then lose the first daemon's
     * actual mode/failure state).  The flock is held for process
     * lifetime and released automatically on exit. */
    if (ac_privsep_state_lock() < 0)
        return -1;
    if (snprintf(tmp_path, sizeof(tmp_path), "%s.tmp%ld",
                 g_privsep_state_path, (long)pid) >=
        (int)sizeof(tmp_path)) {
        errno = ENAMETOOLONG;
        goto publish_failed;
    }
    /* O_EXCL, never O_TRUNC: write only into a file this call created.
     * A leftover temporary (same pid reused after a crash) is removed
     * once and recreated; anything else that still collides is an
     * error rather than a file we would truncate.  Keep the temporary
     * private (0600) until the daemon's write lock is held on it, so a
     * local reader holding a conflicting lock cannot make publication
     * fail in an otherwise healthy, writable state directory. */
    fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC |
              O_NOFOLLOW, 0600);
    if (fd < 0 && errno == EEXIST) {
        (void)unlink(tmp_path);
        fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC |
                  O_NOFOLLOW, 0600);
    }
    if (fd < 0)
        goto publish_failed;
    if (ac_worker_move_fd_above_2(&fd) < 0) {
        saved = errno;
        close(fd);
        unlink(tmp_path);
        errno = saved;
        goto publish_failed;
    }
    if (fchmod(fd, 0600) < 0) {
        saved = errno;
        close(fd);
        unlink(tmp_path);
        errno = saved;
        goto publish_failed;
    }
    {
        char buf[256];
        int len = snprintf(buf, sizeof(buf),
                           "mode=%s\nconsecutive_failures=%d\n"
                           "fallback=%d\npid=%ld\n",
                           mode_name, consecutive_failures,
                           fallback_active, (long)pid);
        ssize_t written = 0;
        sigset_t xfsz_set, old_set, pending_set;
        int had_pending = 0, write_errno = 0;

        /* A soft RLIMIT_FSIZE below the record size makes write() fail
         * with EFBIG and raises SIGXFSZ, whose default action would
         * terminate the daemon (the state record is advisory; startup
         * must continue monitoring).  Block only this signal around
         * this write, consume the pending signal generated here, and
         * restore the previous mask -- never change the process-wide
         * disposition for unrelated writes. */
        sigemptyset(&xfsz_set);
        sigaddset(&xfsz_set, SIGXFSZ);
        if (sigprocmask(SIG_BLOCK, &xfsz_set, &old_set) < 0) {
            saved = errno;
            close(fd);
            unlink(tmp_path);
            errno = saved;
            goto publish_failed;
        }
        if (sigpending(&pending_set) == 0)
            had_pending = sigismember(&pending_set, SIGXFSZ) ? 1 : -1;
        while (len > 0 && written < len) {
            ssize_t n = write(fd, buf + written, (size_t)(len - written));

            if (n < 0) {
                if (errno == EINTR)
                    continue;
                write_errno = errno;
                break;
            }
            written += n;
        }
        if (sigpending(&pending_set) == 0 &&
            sigismember(&pending_set, SIGXFSZ) && had_pending != 1) {
            struct timespec zero = { 0, 0 };

            while (sigtimedwait(&xfsz_set, NULL, &zero) < 0 &&
                   errno == EINTR)
                ;
        }
        if (sigprocmask(SIG_SETMASK, &old_set, NULL) < 0 && !write_errno)
            write_errno = errno;
        if (write_errno) {
            close(fd);
            unlink(tmp_path);
            errno = write_errno;
            goto publish_failed;
        }
        /* Lock the replacement inode before exposing it: status only
         * trusts a record while the daemon holds its POSIX write record
         * lock, and taking the lock while the temporary is still private
         * (0600) means no local reader can already hold a conflicting
         * lock on this inode.  Process-owned POSIX locks are not
         * inherited by fork(), unlike flock/open-file-description locks. */
        {
            struct flock fl;
            int lr;

            memset(&fl, 0, sizeof(fl));
            fl.l_type = F_WRLCK;
            fl.l_whence = SEEK_SET;
            do {
                lr = fcntl(fd, F_SETLK, &fl);
            } while (lr < 0 && errno == EINTR);
            if (lr < 0) {
                saved = errno;
                close(fd);
                unlink(tmp_path);
                errno = saved;
                goto publish_failed;
            }
        }
        /* Now that the write lock is held, publish the record readable
         * (0644) just before installing it by rename. */
        if (fchmod(fd, 0644) < 0) {
            saved = errno;
            close(fd);
            unlink(tmp_path);
            errno = saved;
            goto publish_failed;
        }
    }
    if (rename(tmp_path, g_privsep_state_path) < 0) {
        saved = errno;
        close(fd);
        unlink(tmp_path);
        errno = saved;
        goto publish_failed;
    }
    {
        struct stat st;

        if (fstat(fd, &st) == 0) {
            g_privsep_state_dev = st.st_dev;
            g_privsep_state_ino = st.st_ino;
            g_privsep_state_id_valid = 1;
        }
    }
    g_privsep_state_cur_fd = fd;
    return 0;

publish_failed:
    /* The previous inode was already unlocked on entry (and any temp
     * fd closed here), so even if this best-effort removal fails on a
     * read-only /run, status can no longer confirm the old snapshot as
     * current and uses its labeled local probe. */
    {
        int saved = errno;

        (void)unlink(g_privsep_state_path);
        errno = saved;
        return -1;
    }
}

/* Strict decimal field parser for the state file: the whole token must
 * be a number in [min, max], followed by nothing but trailing
 * whitespace.  atoi()/atol() silently turned "oops" into 0 and
 * "12junk" into 12, which displayed defaults for a corrupt record. */
static int ac_state_parse_long(const char *tok, long min, long max,
                               long *out)
{
    char *end;
    long v;

    errno = 0;
    v = strtol(tok, &end, 10);
    if (errno != 0 || end == tok || v < min || v > max)
        return -1;
    while (*end == ' ' || *end == '\t' || *end == '\n' || *end == '\r')
        end++;
    if (*end != '\0')
        return -1;
    *out = v;
    return 0;
}

/* The mode names ac_privsep_mode_name() publishes.  Anything else in
 * the file is corrupt (or from an incompatible build), not a mode. */
static int ac_privsep_state_mode_valid(const char *mode)
{
    return strcmp(mode, "split") == 0 ||
           strcmp(mode, "monolithic") == 0 ||
           strcmp(mode, "unavailable") == 0;
}

/* A published record is trusted by a reader running as `euid` only if
 * it is a regular file owned by root or by that same account, and not
 * group/other-writable.  Root-owned records are trusted by non-root
 * readers: a non-root account cannot create one in a root-owned state
 * directory, and root is the daemon's normal publishing account.  A
 * record owned by any other account is refused -- a service account
 * that owns a socket directory must not be able to plant a record that
 * a privileged `status` displays, attributed to any live pid.  The
 * impact is limited to status output, but a forged record can hide a
 * monolithic fallback, so it is not trusted. */
static int ac_privsep_state_trusted(const struct stat *st, uid_t euid)
{
    return S_ISREG(st->st_mode) &&
           (st->st_uid == 0 || st->st_uid == euid) &&
           (st->st_mode & (S_IWGRP | S_IWOTH)) == 0;
}

/* Parse the published state file.  Returns 0 on success (any output
 * may be NULL), -1 when the file is absent or malformed.  Every field
 * is required and validated: a record with a valid mode but
 * "consecutive_failures=oops", a negative count, a fallback flag
 * outside {0,1}, or a non-positive pid is rejected as a whole rather
 * than displayed with defaults.  Opened O_NOFOLLOW and O_NONBLOCK and
 * required to be a regular file: a symlinked state path is refused,
 * never followed (settled #144 hardening), and a FIFO planted at the
 * path is rejected instead of blocking status in open(). */
static int ac_privsep_state_read_ex(char *mode_buf, size_t mode_bufsz,
                                    int *consecutive_out, int *fallback_out,
                                    pid_t *pid_out, int *current_out)
{
    struct stat st;
    FILE *f;
    char *line = NULL;
    size_t linecap = 0;
    ssize_t linelen;
    char mode[64] = "";
    long consec = 0, fallback = 0, pid = 0;
    int seen_mode = 0, seen_consec = 0, seen_fallback = 0, seen_pid = 0;
    int bad = 0, current = 0;
    int fd;

    if (current_out)
        *current_out = 0;
    fd = open(g_privsep_state_path,
              O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return -1;
    if (fstat(fd, &st) < 0 ||
        !ac_privsep_state_trusted(&st, geteuid())) {
        close(fd);
        return -1;
    }
    f = fdopen(fd, "r");
    if (!f) {
        close(fd);
        return -1;
    }
    while (!bad && (linelen = getline(&line, &linecap, f)) != -1) {
        long v;

        if (linelen <= 0 || (size_t)linelen > 255 ||
            memchr(line, '\0', (size_t)linelen) != NULL) {
            bad = 1;
            break;
        }

        if (strncmp(line, "mode=", 5) == 0) {
            size_t n = strlen(line + 5);

            if (seen_mode) {
                bad = 1;
            } else {
                while (n > 0 && (line[5 + n - 1] == '\n' ||
                                 line[5 + n - 1] == '\r'))
                    line[5 + --n] = '\0';
                if (strlen(line + 5) >= sizeof(mode) ||
                    !ac_privsep_state_mode_valid(line + 5))
                    bad = 1;
                else {
                    snprintf(mode, sizeof(mode), "%s", line + 5);
                    seen_mode = 1;
                }
            }
        } else if (strncmp(line, "consecutive_failures=", 21) == 0) {
            if (seen_consec || ac_state_parse_long(line + 21, 0, INT_MAX, &v) < 0)
                bad = 1;
            else {
                consec = v;
                seen_consec = 1;
            }
        } else if (strncmp(line, "fallback=", 9) == 0) {
            if (seen_fallback || ac_state_parse_long(line + 9, 0, 1, &v) < 0)
                bad = 1;
            else {
                fallback = v;
                seen_fallback = 1;
            }
        } else if (strncmp(line, "pid=", 4) == 0) {
            if (seen_pid || ac_state_parse_long(line + 4, 1, INT_MAX, &v) < 0)
                bad = 1;
            else {
                pid = v;
                seen_pid = 1;
            }
        } else {
            /* Reject malformed or unknown lines: the state record is a
             * small fixed schema published by this daemon. */
            bad = 1;
        }
    }
    if (current_out) {
        struct flock fl;
        int gr;

        /* F_GETLK reports only a conflicting lock held by another
         * process, and never blocks.  Only the daemon's own whole-file
         * write record lock (F_WRLCK owned by the pid recorded in this
         * file) proves the record still matches in-memory policy: a
         * reader's F_RDLCK or a lock held by any other pid must not make
         * an invalidated leftover record look current.  Check after
         * reading the content so a concurrent replacement cannot
         * validate stale content. */
        memset(&fl, 0, sizeof(fl));
        fl.l_type = F_WRLCK;
        fl.l_whence = SEEK_SET;
        do {
            gr = fcntl(fd, F_GETLK, &fl);
        } while (gr < 0 && errno == EINTR);
        if (gr < 0) {
            int saved = errno;

            free(line);
            fclose(f);
            errno = saved;
            return -1;
        }
        current = fl.l_type == F_WRLCK && fl.l_pid == (pid_t)pid;
    }
    free(line);
    fclose(f);
    if (bad || !seen_mode || !seen_consec || !seen_fallback || !seen_pid)
        return -1;
    if (mode_buf && mode_bufsz > 0)
        snprintf(mode_buf, mode_bufsz, "%s", mode);
    if (consecutive_out)
        *consecutive_out = (int)consec;
    if (fallback_out)
        *fallback_out = (int)fallback;
    if (pid_out)
        *pid_out = (pid_t)pid;
    if (current_out)
        *current_out = current;
    return 0;
}

__attribute__((unused))
static int ac_privsep_state_read(char *mode_buf, size_t mode_bufsz,
                                 int *consecutive_out, int *fallback_out,
                                 pid_t *pid_out)
{
    return ac_privsep_state_read_ex(mode_buf, mode_bufsz, consecutive_out,
                                    fallback_out, pid_out, NULL);
}

static int ac_privsep_state_read_current(char *mode_buf, size_t mode_bufsz,
                                         int *consecutive_out,
                                         int *fallback_out, pid_t *pid_out,
                                         int *current_out)
{
    return ac_privsep_state_read_ex(mode_buf, mode_bufsz, consecutive_out,
                                    fallback_out, pid_out, current_out);
}

static int ac_privsep_required(void)
{
    const char *v = getenv(AC_PRIVSEP_ENV);

    return v != NULL && strcmp(v, "required") == 0;
}

static int ac_env_says_off(const char *v)
{
    return v != NULL &&
           (strcmp(v, "0") == 0 || strcmp(v, "off") == 0 ||
            strcmp(v, "no") == 0 || strcmp(v, "false") == 0 ||
            strcmp(v, "monolithic") == 0 || strcmp(v, "emergency") == 0);
}

static int ac_privsep_explicitly_off(void)
{
    const char *v = getenv(AC_PRIVSEP_ENV);

    if (v != NULL)
        return ac_env_says_off(v);   /* "" is set-but-unrecognized: like
                                      * any invalid value it keeps
                                      * isolation (auto) and must not let
                                      * AC_VKLAYER_SPLIT=0 bypass the probe */
    return ac_env_says_off(getenv(AC_VKLAYER_SPLIT_ENV));
}

static const char *ac_privsep_mode_name(int mode)
{
    switch (mode) {
    case AC_PRIVSEP_MODE_SPLIT:    return "split";
    case AC_PRIVSEP_MODE_MONOLITHIC: return "monolithic";
    case AC_PRIVSEP_MODE_UNAVAILABLE:
    case AC_PRIVSEP_MODE_UNAVAILABLE_REQUIRED: return "unavailable";
    default:                       return "unknown";
    }
}

__attribute__((unused))
static void ac_privsep_reset_for_test(void)
{
    g_privsep_mode = AC_PRIVSEP_MODE_UNPROBED;
    g_privsep_probe_errno = 0;
}

static size_t ac_vklayer_utf8_seq_len(const unsigned char *s)
{
    unsigned char a = s[0];

    if (a < 0x80)
        return 1;
    if (a >= 0xC2 && a <= 0xDF) {
        if (s[1] >= 0x80 && s[1] <= 0xBF)
            return 2;
        return 0;
    }
    if (a == 0xE0) {
        if (s[1] >= 0xA0 && s[1] <= 0xBF && s[2] >= 0x80 && s[2] <= 0xBF)
            return 3;
        return 0;
    }
    if (a >= 0xE1 && a <= 0xEC) {
        if (s[1] >= 0x80 && s[1] <= 0xBF && s[2] >= 0x80 && s[2] <= 0xBF)
            return 3;
        return 0;
    }
    if (a == 0xED) {
        if (s[1] >= 0x80 && s[1] <= 0x9F && s[2] >= 0x80 && s[2] <= 0xBF)
            return 3;
        return 0;
    }
    if (a == 0xEE || a == 0xEF) {
        if (s[1] >= 0x80 && s[1] <= 0xBF && s[2] >= 0x80 && s[2] <= 0xBF)
            return 3;
        return 0;
    }
    if (a == 0xF0) {
        if (s[1] >= 0x90 && s[1] <= 0xBF && s[2] >= 0x80 && s[2] <= 0xBF &&
            s[3] >= 0x80 && s[3] <= 0xBF)
            return 4;
        return 0;
    }
    if (a >= 0xF1 && a <= 0xF3) {
        if (s[1] >= 0x80 && s[1] <= 0xBF && s[2] >= 0x80 && s[2] <= 0xBF &&
            s[3] >= 0x80 && s[3] <= 0xBF)
            return 4;
        return 0;
    }
    if (a == 0xF4) {
        if (s[1] >= 0x80 && s[1] <= 0x8F && s[2] >= 0x80 && s[2] <= 0xBF &&
            s[3] >= 0x80 && s[3] <= 0xBF)
            return 4;
        return 0;
    }
    return 0;
}

/* s must be NUL-terminated.  Check byte sequence validity, not just the
 * C-string boundary.  A raw embedded NUL can only have been placed by a
 * caller; the transport separately checks lengths against strlen(). */
static int ac_vklayer_utf8_valid(const char *s)
{
    const unsigned char *p = (const unsigned char *)s;

    while (*p) {
        size_t n = ac_vklayer_utf8_seq_len(p);

        if (n == 0)
            return 0;
        p += n;
    }
    return 1;
}

/* ac_vklayer_utf8_seq_len() checks bytes without proving they exist.  The
 * caller only calls it on NUL-terminated strings, but NUL inside a
 * multi-byte sequence makes ac_vklayer_utf8_seq_len() return 0; safe. */

/* Sanitize one extracted reply field in place and return its length:
 * every byte that is not part of a valid UTF-8 sequence (including a
 * multi-byte sequence cut at the buffer end, e.g. 254 ASCII bytes plus
 * the first byte of a 2-byte character in a 256-byte field) becomes
 * '?'.  Content must never make a reply inconclusive -- only sandbox
 * and transport failures may -- so the worker sanitizes instead of
 * emitting bytes the parent's strict UTF-8 validation would reject.
 * Safe at the buffer end: the field is NUL-terminated at cap-1 first,
 * and ac_vklayer_utf8_seq_len() short-circuits on that NUL before
 * reading past it.
 *
 * Sanitization is for DISPLAY only: *changed (when non-NULL) is set
 * whenever a byte is substituted.  A sanitized (or capped) string must
 * never be fed to a lookup or allowlist comparison -- e.g. a manifest
 * key "DISABLE_\xff" sanitizes to "DISABLE_?", and looking that up in
 * a target's environment would suppress a layer the real loader (which
 * checks the raw name) leaves active.  Callers that need lookup
 * identity must check *changed (and truncation at cap-1) and treat
 * the value as untrusted instead. */
static uint32_t ac_vklayer_sanitize_field(char *f, size_t cap, int *changed)
{
    unsigned char *s = (unsigned char *)f;
    size_t i = 0;

    if (changed)
        *changed = 0;
    f[cap - 1] = '\0';
    while (s[i]) {
        size_t n = ac_vklayer_utf8_seq_len(s + i);

        if (n == 0) {
            s[i++] = '?';
            if (changed)
                *changed = 1;
        } else
            i += n;
    }
    return (uint32_t)i;
}

static void ac_vklayer_worker_handle(const char *json, size_t json_len,
                                      int truncated,
                                      struct ac_vklayer_wire_out *out)
{
    struct ac_implicit_layer layer;
    int has_disable;

    /* A no-match reply keeps these zeroes: the parent's validation wants
     * the first NUL of each field at its declared length. */
    memset(out, 0, sizeof(*out));
    out->version = AC_VKLAYER_WORKER_VERSION;
    out->kind = AC_VKLAYER_WORKER_KIND;
    out->truncated = truncated ? 1U : 0U;
    out->errno_ = 0;
    out->status = 0;

    if (ac_extract_layer(json, json_len, &layer, &has_disable)) {
        int name_changed = 0, ignored_changed = 0, disable_changed = 0;

        memcpy(out->name, layer.name, sizeof(out->name));
        memcpy(out->library_path, layer.library_path,
               sizeof(out->library_path));
        memcpy(out->disable_env, layer.disable_env, sizeof(out->disable_env));
        out->disable_environment = has_disable ? 1U : 0U;
        out->name_len = ac_vklayer_sanitize_field(out->name,
                                                  sizeof(out->name),
                                                  &name_changed);
        out->library_path_len =
            ac_vklayer_sanitize_field(out->library_path,
                                      sizeof(out->library_path),
                                      &ignored_changed);
        out->disable_env_len =
            ac_vklayer_sanitize_field(out->disable_env,
                                      sizeof(out->disable_env),
                                      &disable_changed);
        /* The disable key feeds the parent's environment lookup and the
         * name its allowlist comparison, so both are identity, not just
         * display.  Flag them when extraction could not vouch for them or
         * sanitization substituted a byte: the parent then discards the
         * key, keeping "declared but unproven" distinct from "no key",
         * and never counts the layer as known. */
        if ((layer.flags & AC_LAYER_DISABLE_UNPROVEN) || disable_changed)
            out->reserved |= AC_VKLAYER_FLAG_DISABLE_ENV_UNTRUSTED;
        if (out->name_len &&
            ((layer.flags & AC_LAYER_NAME_UNTRUSTED) || name_changed))
            out->reserved |= AC_VKLAYER_FLAG_NAME_UNTRUSTED;
        out->status = 1;
    }
}

/* The Vulkan manifest worker's reviewed syscall allowlist: it only
 * reads packets from fd 3, writes fixed replies, and allocates. */
static int ac_vklayer_seccomp_install(void)
{
    static const int allowed[] = {
        SYS_read, SYS_write, SYS_recvfrom, SYS_close, SYS_exit, SYS_exit_group,
        SYS_rt_sigreturn, SYS_brk, SYS_mmap, SYS_munmap, SYS_mprotect,
        SYS_madvise, SYS_mremap, SYS_futex, SYS_sched_yield,
    };

    return ac_worker_seccomp_install(allowed,
                                     sizeof(allowed) / sizeof(allowed[0]));
}

static int ac_vklayer_worker_main(int sock_fd)
{
    struct ac_vklayer_wire_in in;
    struct ac_vklayer_wire_out out;
    ssize_t nread, nwritten;

    /* FIRST: execve resets PR_SET_DUMPABLE, so the pre-exec call in the
     * parent-side child protected nothing.  Re-apply it here, before
     * the fd gate, seccomp, or any input: a non-dumpable worker cannot
     * be newly ptrace'd by same-uid (nobody) processes, and its
     * /proc/<pid> directory is root-owned as the observable effect.  A
     * tracer that attached between execve and this call stays attached;
     * see AC_WORKER_UID in ac_worker.h. */
    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) < 0)
        _exit(126);
    if (!ac_worker_fd_valid(sock_fd))
        _exit(126);
    if (ac_vklayer_seccomp_install() < 0)
        _exit(126);

    memset(&in, 0, sizeof(in));
    /* MSG_TRUNC reports the true packet length: an oversized packet is
     * rejected by the exact-length check below, never silently cut. */
    nread = recv(sock_fd, &in, sizeof(in), MSG_TRUNC);
    if (nread < (ssize_t)(sizeof(in.version) + sizeof(in.kind)))
        _exit(1);
    if (in.kind == AC_VKLAYER_BATCH_KIND_HDR) {
        /* Batch protocol: header, then one item packet in and one
         * fixed reply out, in order, until the announced count is
         * served.  The pre-exec 1 s alarm and CPU limit already bound
         * this worker's life (the batch deadline for a full batch is
         * 570 ms, so the rounded-up alarm is the existing one); the
         * parent enforces the exact deadline and closes the socket
         * on expiry, which ends any blocked recv here. */
        struct ac_vklayer_batch_hdr hdr;
        static struct ac_vklayer_batch_in item;
        struct ac_vklayer_batch_out bout;
        uint32_t total = 0;
        uint32_t i;

        /* Check the received length before touching any header field,
         * then decode into an object of the header's own type: reading
         * the wire_in storage through a batch_hdr pointer would be
         * type punning (and could read past the packet). */
        if (nread != (ssize_t)sizeof(hdr))
            _exit(1);
        memset(&hdr, 0, sizeof(hdr));
        memcpy(&hdr, &in, sizeof(hdr));
        if (hdr.version != AC_VKLAYER_BATCH_VERSION ||
            hdr.kind != AC_VKLAYER_BATCH_KIND_HDR ||
            hdr.reserved != 0 || hdr.count == 0 ||
            hdr.count > AC_VKLAYER_BATCH_MAX_ITEMS ||
            hdr.deadline_ms != ac_vklayer_batch_deadline_ms(hdr.count) ||
            hdr.total_bytes >
                hdr.count * (uint32_t)AC_MANIFEST_MAX_BYTES)
            _exit(1);
        for (i = 0; i < hdr.count; i++) {
            struct ac_vklayer_wire_out out;
            ssize_t nitem;

            memset(&item, 0, sizeof(item));
            nitem = recv(sock_fd, &item, sizeof(item), MSG_TRUNC);
            if (nitem < (ssize_t)offsetof(struct ac_vklayer_batch_in,
                                         json) ||
                item.version != AC_VKLAYER_BATCH_VERSION ||
                item.kind != AC_VKLAYER_BATCH_KIND_ITEM ||
                item.index != i || item.reserved != 0 ||
                item.len > AC_MANIFEST_MAX_BYTES ||
                item.truncated > 1U ||
                item.len > sizeof(item.json) ||
                (size_t)nitem != offsetof(struct ac_vklayer_batch_in,
                                           json) + item.len)
                _exit(1);
            total += item.len;
            if (total > hdr.total_bytes)
                _exit(1);
            if (i + 1 == hdr.count && total != hdr.total_bytes)
                _exit(1);
            ac_vklayer_worker_handle(item.json, item.len,
                                     (int)item.truncated, &out);
            memset(&bout, 0, sizeof(bout));
            bout.version = AC_VKLAYER_BATCH_VERSION;
            bout.kind = AC_VKLAYER_BATCH_KIND_OUT;
            bout.index = i;
            bout.status = out.status;
            bout.errno_ = out.errno_;
            bout.truncated = out.truncated;
            bout.disable_environment = out.disable_environment;
            bout.flags = out.reserved;
            bout.name_len = out.name_len;
            bout.library_path_len = out.library_path_len;
            bout.disable_env_len = out.disable_env_len;
            memcpy(bout.name, out.name, sizeof(bout.name));
            memcpy(bout.library_path, out.library_path,
                   sizeof(bout.library_path));
            memcpy(bout.disable_env, out.disable_env,
                   sizeof(bout.disable_env));
            nwritten = write(sock_fd, &bout, sizeof(bout));
            if (nwritten != (ssize_t)sizeof(bout))
                _exit(1);
        }
        (void)close(sock_fd);
        _exit(0);
    }
    if (nread < (ssize_t)offsetof(struct ac_vklayer_wire_in, json))
        _exit(1);
    if (in.version != AC_VKLAYER_WORKER_VERSION ||
        in.kind != AC_VKLAYER_WORKER_KIND || in.len > AC_MANIFEST_MAX_BYTES ||
        in.truncated > 1U || in.len > sizeof(in.json))
        _exit(1);
    if ((size_t)nread != offsetof(struct ac_vklayer_wire_in, json) + in.len)
        _exit(1);

    ac_vklayer_worker_handle(in.json, in.len, (int)in.truncated, &out);
    nwritten = write(sock_fd, &out, sizeof(out));
    if (nwritten != (ssize_t)sizeof(out))
        _exit(1);
    (void)close(sock_fd);   /* close error cannot change a valid reply */
    _exit(0);
}

/* Validate every received field before constructing output. */

static int ac_vklayer_output_valid(const struct ac_vklayer_wire_out *r,
                                    int truncated_in)
{
    const char *fields[3];
    uint32_t lens[3];
    size_t i;

    if (r->version != AC_VKLAYER_WORKER_VERSION ||
        r->kind != AC_VKLAYER_WORKER_KIND ||
        (r->reserved & ~AC_VKLAYER_FLAGS_MASK) != 0U)
        return 0;       /* only the two untrusted bits may be set */
    if (r->status < -1 || r->status > 1 || r->errno_ < 0)
        return 0;
    if (r->truncated != (truncated_in ? 1U : 0U) || r->truncated > 1U ||
        r->disable_environment > 1U)
        return 0;
    if (r->name_len >= sizeof(r->name) || r->library_path_len >= sizeof(r->library_path) ||
        r->disable_env_len >= sizeof(r->disable_env))
        return 0;

    fields[0] = r->name;
    fields[1] = r->library_path;
    fields[2] = r->disable_env;
    lens[0] = r->name_len;
    lens[1] = r->library_path_len;
    lens[2] = r->disable_env_len;
    for (i = 0; i < 3; i++) {
        const void *nul = memchr(fields[i], '\0', lens[i] + 1U);

        if (!nul || (uint32_t)((const char *)nul - fields[i]) != lens[i])
            return 0;
        if (!ac_vklayer_utf8_valid(fields[i]))
            return 0;
    }
    if (r->status == 1) {
        /* Empty name/library_path are content, not transport failure:
         * the legacy scan listed such a layer (as "(unnamed)"), so the
         * parent must accept a zero length here -- only errno_ rejects
         * a match.  Length/terminator/UTF-8 checks already ran above.
         * The untrusted-disable-key flag means the manifest declared
         * disable_environment but its key was unusable; that includes
         * an unclosed declaration with an empty key, so the flag is
         * valid whenever disable_environment is set (and malformed
         * when no key was declared at all). */
        if (r->errno_ != 0)
            return 0;
        if (!r->disable_environment && r->disable_env_len)
            return 0;
        if ((r->reserved & AC_VKLAYER_FLAG_DISABLE_ENV_UNTRUSTED) &&
            !r->disable_environment)
            return 0;
        if ((r->reserved & AC_VKLAYER_FLAG_NAME_UNTRUSTED) &&
            !r->name_len)
            return 0;
    } else if (r->status == 0) {
        if (r->errno_ != 0 || r->name_len || r->library_path_len ||
            r->disable_env_len || r->disable_environment || r->reserved)
            return 0;
    } else if (r->status == -1) {
        if (r->errno_ == 0 || r->name_len || r->library_path_len ||
            r->disable_env_len || r->disable_environment || r->reserved)
            return 0;       /* explicit worker error, fields remain empty */
    } else {
        return 0;
    }
    return 1;
}

/* Returns 1 match, 0 no match, -1 worker/transport/parse-format failure.
 * No caller can turn a worker problem into disabled/clean/finding. */
static int ac_vklayer_worker_scan(const char *json, size_t json_len,
                                   int truncated, struct ac_implicit_layer *layer)
{
    int sock = -1;
    pid_t pid = -1;
    int result = -1;
    int sent = 0;
    int received = 0;
    size_t send_len;
    struct ac_vklayer_wire_in in;
    struct ac_vklayer_wire_out out;
    struct pollfd pfd;
    int deadline_ms = AC_WORKER_TIMEOUT_MS;
    struct timespec start, now;

    if (json_len > AC_MANIFEST_MAX_BYTES)
        return -1;
    memset(&in, 0, sizeof(in));
    in.version = AC_VKLAYER_WORKER_VERSION;
    in.kind = AC_VKLAYER_WORKER_KIND;
    in.len = (uint32_t)json_len;
    in.truncated = truncated ? 1U : 0U;
    if (json_len)
        memcpy(in.json, json, json_len);
    send_len = offsetof(struct ac_vklayer_wire_in, json) + json_len;

    if (ac_worker_spawn(AC_VKLAYER_WORKER_CMD, &sock, &pid) < 0)
        return -1;

    /* Bounded SOCK_SEQPACKET send.  EAGAIN/EINTR/short packets are
     * inconclusive; no partial JSON is ever parsed. */
    {
        ssize_t n = send(sock, &in, send_len, MSG_NOSIGNAL | MSG_DONTWAIT);

        if (n == (ssize_t)send_len)
            sent = 1;
        else if (n < 0 && errno == EINTR) {
            ssize_t retry = send(sock, &in, send_len, MSG_NOSIGNAL | MSG_DONTWAIT);

            if (retry == (ssize_t)send_len)
                sent = 1;
        }
    }
    if (!sent)
        goto out;

    memset(&out, 0, sizeof(out));
    if (clock_gettime(CLOCK_MONOTONIC, &start) < 0)
        goto out;
    pfd.fd = sock;
    pfd.events = POLLIN;
    pfd.revents = 0;
    for (;;) {
        long remaining;
        int poll_rc;

        if (clock_gettime(CLOCK_MONOTONIC, &now) < 0)
            goto out;
        remaining = deadline_ms - (int)((now.tv_sec - start.tv_sec) * 1000L +
            (now.tv_nsec - start.tv_nsec) / 1000000L);
        if (remaining <= 0) {
            errno = ETIMEDOUT;
            goto out;
        }
        poll_rc = poll(&pfd, 1, (int)remaining);
        if (poll_rc == 0) {
            errno = ETIMEDOUT;
            goto out;
        }
        if (poll_rc < 0) {
            if (errno == EINTR)
                continue;   /* recomputed absolute deadline */
            goto out;
        }
        {
            ssize_t nread = recv(sock, &out, sizeof(out), MSG_TRUNC);

            if (nread == (ssize_t)sizeof(out)) {
                received = 1;
                break;
            }
            errno = (nread > (ssize_t)sizeof(out)) ? EMSGSIZE : EIO;
            goto out;
        }
    }

    if (!received || !ac_vklayer_output_valid(&out, truncated))
        goto out;
    if (out.status == -1) {
        result = -1;
    } else if (out.status == 0) {
        result = 0;
    } else if (out.status == 1) {
        memset(layer, 0, sizeof(*layer));
        if (out.reserved & AC_VKLAYER_FLAG_NAME_UNTRUSTED)
            layer->flags |= AC_LAYER_NAME_UNTRUSTED;
        memcpy(layer->name, out.name, out.name_len);
        layer->name[out.name_len] = '\0';
        memcpy(layer->library_path, out.library_path, out.library_path_len);
        layer->library_path[out.library_path_len] = '\0';
        if (out.disable_env_len &&
            !(out.reserved & AC_VKLAYER_FLAG_DISABLE_ENV_UNTRUSTED)) {
            memcpy(layer->disable_env, out.disable_env, out.disable_env_len);
            layer->disable_env[out.disable_env_len] = '\0';
        } else if (out.reserved & AC_VKLAYER_FLAG_DISABLE_ENV_UNTRUSTED) {
            /* Flagged key: sanitized or truncated, so its bytes are not
             * the manifest's real disable_environment name.  Keep the
             * layer listed (never suppress on an unusable key), but
             * record that a key was declared and could not be checked:
             * "unproven" is not the same as "no disable key", so this
             * observation cannot establish or lower a baseline. */
            layer->flags |= AC_LAYER_DISABLE_UNPROVEN;
        }
        result = 1;
    }

out:
    if (sock >= 0)
        close(sock);
    ac_worker_reap(pid, AC_VKLAYER_WORKER_CMD);
    return result;
}

struct ac_vklayer_batch_item {
    const char *json;
    uint32_t len;
    uint32_t truncated;
};

struct ac_vklayer_batch_result {
    int32_t status;     /* 1 match, 0 no match, -1 worker error */
    struct ac_implicit_layer layer;
};

/* Drive one batch exchange over an already-spawned worker socket.
 * Split out from the spawning wrapper so tests can fault-inject with
 * a fake (unsandboxed) peer.  Returns 0 when every reply was
 * received and validated (individual results may still be status
 * -1), or -1 on any transport, framing, deadline, or validation
 * failure, which makes the whole pass inconclusive. */
static int ac_vklayer_batch_exchange(int sock,
                                     const struct ac_vklayer_batch_item *items,
                                     unsigned int count,
                                     struct ac_vklayer_batch_result *results,
                                     uint32_t deadline_ms)
{
    struct ac_vklayer_batch_hdr hdr;
    struct timespec start;
    uint32_t total = 0;
    unsigned int i;

    if (count == 0 || count > AC_VKLAYER_BATCH_MAX_ITEMS) {
        errno = EINVAL;
        return -1;
    }
    for (i = 0; i < count; i++) {
        if (items[i].len > AC_MANIFEST_MAX_BYTES ||
            items[i].truncated > 1U) {
            errno = EINVAL;
            return -1;
        }
        total += items[i].len;
    }
    if (clock_gettime(CLOCK_MONOTONIC, &start) < 0)
        return -1;
    memset(&hdr, 0, sizeof(hdr));
    hdr.version = AC_VKLAYER_BATCH_VERSION;
    hdr.kind = AC_VKLAYER_BATCH_KIND_HDR;
    hdr.count = count;
    hdr.total_bytes = total;
    hdr.deadline_ms = deadline_ms;
    if (ac_worker_send(sock, &hdr, sizeof(hdr), &start,
                              deadline_ms) < 0)
        return -1;
    for (i = 0; i < count; i++) {
        static struct ac_vklayer_batch_in in;
        struct ac_vklayer_batch_out bout;
        struct ac_vklayer_wire_out out;
        size_t send_len;

        memset(&in, 0, sizeof(in));
        in.version = AC_VKLAYER_BATCH_VERSION;
        in.kind = AC_VKLAYER_BATCH_KIND_ITEM;
        in.index = i;
        in.len = items[i].len;
        in.truncated = items[i].truncated;
        if (items[i].len)
            memcpy(in.json, items[i].json, items[i].len);
        send_len = offsetof(struct ac_vklayer_batch_in, json) +
                   items[i].len;
        if (ac_worker_send(sock, &in, send_len, &start,
                                  deadline_ms) < 0)
            return -1;
        memset(&bout, 0, sizeof(bout));
        if (ac_worker_recv(sock, &bout, sizeof(bout), &start,
                                  deadline_ms) < 0)
            return -1;
        if (bout.version != AC_VKLAYER_BATCH_VERSION ||
            bout.kind != AC_VKLAYER_BATCH_KIND_OUT || bout.index != i) {
            errno = EIO;
            return -1;
        }
        /* Reuse the single-shot field validation verbatim: translate
         * the batch record into the v1 shape (version/kind checked
         * above in batch terms) and let ac_vklayer_output_valid
         * judge status, lengths, terminators, UTF-8, and flags. */
        memset(&out, 0, sizeof(out));
        out.version = AC_VKLAYER_WORKER_VERSION;
        out.kind = AC_VKLAYER_WORKER_KIND;
        out.status = bout.status;
        out.errno_ = bout.errno_;
        out.truncated = bout.truncated;
        out.disable_environment = bout.disable_environment;
        out.reserved = bout.flags;
        out.name_len = bout.name_len;
        out.library_path_len = bout.library_path_len;
        out.disable_env_len = bout.disable_env_len;
        memcpy(out.name, bout.name, sizeof(out.name));
        memcpy(out.library_path, bout.library_path,
               sizeof(out.library_path));
        memcpy(out.disable_env, bout.disable_env,
               sizeof(out.disable_env));
        if (!ac_vklayer_output_valid(&out, (int)items[i].truncated)) {
            errno = EIO;
            return -1;
        }
        memset(&results[i], 0, sizeof(results[i]));
        results[i].status = out.status;
        if (out.status == 1) {
            struct ac_implicit_layer *layer = &results[i].layer;

            if (out.reserved & AC_VKLAYER_FLAG_NAME_UNTRUSTED)
                layer->flags |= AC_LAYER_NAME_UNTRUSTED;
            memcpy(layer->name, out.name, out.name_len);
            layer->name[out.name_len] = '\0';
            memcpy(layer->library_path, out.library_path,
                   out.library_path_len);
            layer->library_path[out.library_path_len] = '\0';
            if (out.disable_env_len &&
                !(out.reserved &
                  AC_VKLAYER_FLAG_DISABLE_ENV_UNTRUSTED)) {
                memcpy(layer->disable_env, out.disable_env,
                       out.disable_env_len);
                layer->disable_env[out.disable_env_len] = '\0';
            } else if (out.reserved &
                       AC_VKLAYER_FLAG_DISABLE_ENV_UNTRUSTED) {
                /* Keep the declared-but-unusable key distinct from an
                 * absent one (see the single-shot decode above). */
                layer->flags |= AC_LAYER_DISABLE_UNPROVEN;
            }
        }
    }
    return 0;
}

/* One sandboxed batch round trip.  Returns 0 when all replies were
 * received and validated, -1 (errno set) on any spawn, transport,
 * deadline, or validation failure. */
static int ac_vklayer_worker_batch_scan(
    const struct ac_vklayer_batch_item *items, unsigned int count,
    struct ac_vklayer_batch_result *results)
{
    int sock = -1;
    pid_t pid = -1;
    int rc;

    if (ac_worker_spawn(AC_VKLAYER_WORKER_CMD, &sock, &pid) < 0)
        return -1;
    rc = ac_vklayer_batch_exchange(sock, items, count, results,
                                   ac_vklayer_batch_deadline_ms(count));
    {
        int saved = errno;

        close(sock);
        ac_worker_reap(pid, AC_VKLAYER_WORKER_CMD);
        if (rc < 0)
            errno = saved;
    }
    return rc;
}

/* One-time privsep probe: a real sandboxed round trip with a fixed
 * known manifest.  See the mode comment at g_privsep_mode.  The result
 * is cached for the life of the process; per-call failures after a
 * successful probe stay inconclusive and never downgrade the mode. */
static int ac_privsep_probe(void)
{
    static const char probe_json[] =
        "{\"name\":\"VK_LAYER_probe\",\"library_path\":\"/tmp/probe.so\"}";
    struct ac_implicit_layer layer;
    int rc;

    if (g_privsep_mode != AC_PRIVSEP_MODE_UNPROBED)
        return g_privsep_mode;
    if (ac_privsep_explicitly_off()) {
        g_privsep_mode = AC_PRIVSEP_MODE_MONOLITHIC;
        return g_privsep_mode;
    }
    memset(&layer, 0, sizeof(layer));
    rc = ac_vklayer_worker_scan(probe_json, sizeof(probe_json) - 1, 0, &layer);
    if (rc == 1 && strcmp(layer.name, "VK_LAYER_probe") == 0 &&
        strcmp(layer.library_path, "/tmp/probe.so") == 0) {
        g_privsep_mode = AC_PRIVSEP_MODE_SPLIT;
        return g_privsep_mode;
    }
    g_privsep_probe_errno = errno;
    if (ac_privsep_required()) {
        g_privsep_mode = AC_PRIVSEP_MODE_UNAVAILABLE_REQUIRED;
        fprintf(stderr,
                "ERROR: privsep unavailable (%s) but AC_PRIVSEP=required: "
                "no monolithic fallback; Vulkan JSON, ELF and environ "
                "worker failures will be inconclusive\n",
                g_privsep_probe_errno ? strerror(g_privsep_probe_errno) :
                                        "worker probe round trip failed");
    } else {
        g_privsep_mode = AC_PRIVSEP_MODE_UNAVAILABLE;
        fprintf(stderr,
                "WARNING: privsep unavailable (%s); falling back to "
                "monolithic Vulkan JSON, render-hook ELF and environ "
                "parsing (detection retained, isolation reduced). Set AC_PRIVSEP=required to forbid "
                "this fallback\n",
                g_privsep_probe_errno ? strerror(g_privsep_probe_errno) :
                                        "worker probe round trip failed");
    }
    return g_privsep_mode;
}

static int ac_privsep_use_worker(void)
{
    int mode = ac_privsep_probe();

    return mode == AC_PRIVSEP_MODE_SPLIT ||
           mode == AC_PRIVSEP_MODE_UNAVAILABLE_REQUIRED;
}

static const char *ac_privsep_mode_str(void)
{
    return ac_privsep_mode_name(ac_privsep_probe());
}

/* Publish the daemon's current privsep mode + policy counters for
 * the status command.  Best-effort for detection, but not silently
 * dropped: a failed publication removes any stale record, is logged
 * on the first failure and periodically afterward, and is remembered
 * and retried on a later periodic pass, so a transient write failure
 * during recovery cannot leave `status` showing fallback while the
 * worker is healthy (or split after a fallback). */
static unsigned long g_privsep_state_failures;

static void ac_privsep_publish_state(void)
{
    int mode = (g_privsep_mode != AC_PRIVSEP_MODE_UNPROBED)
               ? g_privsep_mode : ac_privsep_probe();

    if (ac_privsep_state_publish(ac_privsep_mode_name(mode),
                                 g_privsep_policy.consecutive_failures,
                                 g_privsep_policy.fallback_active,
                                 getpid()) == 0) {
        if (g_privsep_state_pending)
            logmsg(LOG_INFO, "privsep: daemon state record published "
                   "after earlier failure");
        g_privsep_state_pending = 0;
        g_privsep_state_failures = 0;
    } else {
        int saved = errno;
        int was_pending = g_privsep_state_pending;

        g_privsep_state_failures++;
        if (!was_pending || g_privsep_state_failures % 60 == 0)
            logmsg(LOG_WARNING, "privsep: daemon state record publication "
                   "failed (%s); status falls back to a labeled local probe "
                   "until a retry succeeds", strerror(saved));
        g_privsep_state_pending = 1;
    }
}

/* ------------------------------------------------------------------ */
/* #34 slice 3 (#161): isolated ELF symbol worker.                     */
/*                                                                      */
/* elf_find_symbol_offset() parses section headers, .dynsym/.dynstr    */
/* and program headers of a render library the *target* chose to map  */
/* -- attacker-influenced input, parsed as root until now.  In split   */
/* mode it runs in an ac_worker_* sandbox instead: the parent keeps    */
/* everything else (finding the executable mappings, opening the file  */
/* through map_files with its identity check, choosing and reading the */
/* reference bytes, reading the target's memory) and hands the worker  */
/* only the already-open, read-only descriptor (SCM_RIGHTS) and the    */
/* symbol name.  The worker reads the file through pread() alone and   */
/* replies with where the symbol lives.                                */
/*                                                                      */
/* Every parse failure, a missing symbol included, stays inconclusive, */
/* exactly as in-process.                                               */
/*                                                                      */
/* Trust limit (#161): the parent checks the reply's shape and that    */
/* file_off lies inside the reported segment, but it does NOT verify   */
/* that file_off is the requested symbol.  A worker that lies can      */
/* point the check at any other bytes of the same file: at unchanged   */
/* code (hiding a hook on the real function) or at bytes that differ   */
/* in memory (a false "hooked").  Accepted, because the only way to    */
/* make a worker lie is a crafted library: each worker is a fresh      */
/* process whose only input is that file (the symbol names are fixed   */
/* constants), and the target controls which file it maps.  A target   */
/* that maps a crafted library already defeats this check with no      */
/* exploit at all -- it can carry the hook in the file itself (file    */
/* and memory then match), or point the section headers, which the     */
/* loader ignores, at a decoy -- so worker compromise adds no new      */
/* evasion; what it no longer gets is code execution as root.  This    */
/* check detects in-memory patching of an honestly mapped library.     */
/* ------------------------------------------------------------------ */

#define AC_ELF_WORKER_CMD "__ac_elf_symbol_worker"
#define AC_ELF_WORKER_VERSION 2U
#define AC_ELF_WORKER_KIND 0x31464c45U /* "ELF1" */
#define AC_ELF_WORKER_SYMBOL_LEN 64
/* A legal library can drive ~20 MiB of parser allocations (two 4 MiB
 * string tables, 500000 symbols); 256 MiB bounds a crafted one. */
#define AC_ELF_WORKER_AS_LIMIT (256UL * 1024UL * 1024UL)

struct ac_elf_wire_in {
    uint32_t version;
    uint32_t kind;
    uint32_t reserved;
    char symbol[AC_ELF_WORKER_SYMBOL_LEN];
};

struct ac_elf_wire_out {
    uint32_t version;
    uint32_t kind;
    uint32_t status;            /* 1 found, 0 not found / malformed */
    uint32_t reserved;
    struct ac_elf_loc loc;
    uint64_t sym_size;          /* declared st_size; parent clamps */
};

/* The ELF worker's reviewed allowlist: pread() on the received
 * descriptor, one reply write, and allocation.  The descriptor is
 * received (recvmsg) and checked (fstat) before this is installed. */
static int ac_elf_seccomp_install(void)
{
    static const int allowed[] = {
        SYS_pread64, SYS_write, SYS_close, SYS_exit, SYS_exit_group,
        SYS_rt_sigreturn, SYS_brk, SYS_mmap, SYS_munmap, SYS_mprotect,
        SYS_madvise, SYS_mremap, SYS_futex, SYS_sched_yield,
    };

    return ac_worker_seccomp_install(allowed,
                                     sizeof(allowed) / sizeof(allowed[0]));
}

static int ac_elf_symbol_valid(const char *symbol, size_t cap)
{
    const char *nul = memchr(symbol, '\0', cap);

    return nul && nul != symbol;
}

static int ac_elf_worker_main(int sock_fd)
{
    struct ac_elf_wire_in in;
    struct ac_elf_wire_out out;
    struct ac_elf_loc loc;
    struct stat st;
    uint64_t size = 0;
    ssize_t n;
    int fd = -1;

    /* Same entry order as the Vulkan worker: non-dumpable again after
     * exec, then the fd-3-only gate.  The library descriptor arrives
     * after the gate and is checked before seccomp; nothing from the
     * file itself is read until the filter is installed. */
    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) < 0)
        _exit(126);
    if (!ac_worker_fd_valid(sock_fd))
        _exit(126);
    memset(&in, 0, sizeof(in));
    n = ac_worker_recv_fd(sock_fd, &in, sizeof(in), &fd);
    if (n != (ssize_t)sizeof(in) || fd < 0)
        _exit(1);
    if (in.version != AC_ELF_WORKER_VERSION ||
        in.kind != AC_ELF_WORKER_KIND || in.reserved != 0 ||
        !ac_elf_symbol_valid(in.symbol, sizeof(in.symbol)))
        _exit(1);
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode))
        _exit(1);
    if (ac_elf_seccomp_install() < 0)
        _exit(126);

    memset(&loc, 0, sizeof(loc));
    memset(&out, 0, sizeof(out));
    out.version = AC_ELF_WORKER_VERSION;
    out.kind = AC_ELF_WORKER_KIND;
    if (elf_find_symbol_offset(fd, in.symbol, &loc, &size) == 0) {
        out.status = 1;
        out.loc = loc;
        out.sym_size = size;
    }
    if (write(sock_fd, &out, sizeof(out)) != (ssize_t)sizeof(out))
        _exit(1);
    (void)close(sock_fd);
    _exit(0);
}

/* Validate every reply field before use.  A found symbol carries
 * exactly what elf_vaddr_to_file_off() guarantees in-process,
 * seg_off <= file_off < seg_end and a list of non-empty segments with
 * the symbol's own among them; positions past the end of the file
 * are not rejected here, because the parent's own pread() of the
 * reference then comes up short and the check is inconclusive, just
 * as it is in-process (rejecting them would count a crafted file as
 * a worker failure).  A no-match reply carries no fields. */
static int ac_elf_output_valid(const struct ac_elf_wire_out *r)
{
    static const struct ac_elf_loc none;
    const struct ac_elf_loc *loc = &r->loc;
    int own = 0;
    uint64_t i;

    if (r->version != AC_ELF_WORKER_VERSION ||
        r->kind != AC_ELF_WORKER_KIND || r->reserved != 0)
        return 0;
    if (r->status == 0)
        return memcmp(loc, &none, sizeof(none)) == 0 && r->sym_size == 0;
    if (r->status != 1 || loc->seg_off > loc->file_off ||
        loc->file_off >= loc->seg_end || loc->nloads > AC_ELF_MAX_LOADS)
        return 0;
    for (i = 0; i < loc->nloads; i++) {
        const struct ac_elf_load *l = &loc->load[i];

        if (l->off >= l->end)
            return 0;
        own |= l->off == loc->seg_off && l->end == loc->seg_end &&
               l->shift == 0;
    }
    return own;
}

/* Drive one request over an already-spawned worker socket (split out
 * so tests can fault-inject with a fake peer).  Returns 0 found
 * (fills *loc and *size_out), -1 not found or malformed (inconclusive
 * content, as in-process), or -2 on any worker, transport, deadline
 * or reply-validation failure, with errno set. */
static int ac_elf_worker_exchange(int sock, int lib_fd, const char *symbol,
                                  struct ac_elf_loc *loc, uint64_t *size_out)
{
    struct ac_elf_wire_in in;
    struct ac_elf_wire_out out;
    struct timespec start;
    size_t slen = strlen(symbol);

    if (slen == 0 || slen >= sizeof(in.symbol)) {
        errno = EINVAL;
        return -2;
    }
    if (clock_gettime(CLOCK_MONOTONIC, &start) < 0)
        return -2;
    memset(&in, 0, sizeof(in));
    in.version = AC_ELF_WORKER_VERSION;
    in.kind = AC_ELF_WORKER_KIND;
    memcpy(in.symbol, symbol, slen);
    if (ac_worker_send_fd(sock, &in, sizeof(in), lib_fd, &start,
                          AC_WORKER_TIMEOUT_MS) < 0)
        return -2;
    memset(&out, 0, sizeof(out));
    if (ac_worker_recv(sock, &out, sizeof(out), &start,
                       AC_WORKER_TIMEOUT_MS) < 0)
        return -2;
    if (!ac_elf_output_valid(&out)) {
        errno = EPROTO;
        return -2;
    }
    if (out.status != 1)
        return -1;
    *loc = out.loc;
    *size_out = out.sym_size;
    return 0;
}

/* Spawn, exchange, close, bounded reap.  Same return contract as
 * ac_elf_worker_exchange(). */
static int ac_elf_worker_find_symbol(int lib_fd, const char *symbol,
                                     struct ac_elf_loc *loc,
                                     uint64_t *size_out)
{
    int sock = -1;
    pid_t pid = -1;
    int rc, saved;

    if (ac_worker_spawn_limited(AC_ELF_WORKER_CMD, AC_ELF_WORKER_AS_LIMIT,
                                &sock, &pid) < 0)
        return -2;
    rc = ac_elf_worker_exchange(sock, lib_fd, symbol, loc, size_out);
    saved = errno;
    close(sock);
    ac_worker_reap(pid, AC_ELF_WORKER_CMD);
    errno = saved;
    return rc;
}

/* Test hook: the worker call the router uses. */
static int (*g_elf_worker_find_fn)(int, const char *, struct ac_elf_loc *,
                                   uint64_t *) = ac_elf_worker_find_symbol;

/* Render-hook pass failure policy (#161): its own consecutive-failure
 * counter, separate from the periodic Vulkan pass's g_privsep_policy,
 * with the same rule -- a warning on every failed pass and, in auto
 * mode only, monolithic parsing after three consecutive failed passes;
 * a pass with at least one valid reply and no worker failure restores
 * split parsing.  The first worker failure of a pass steps the policy
 * once.  If that
 * selects fallback, the rest of the pass parses in-process.  Otherwise
 * the failure is contained to one library file of one protected
 * process: remaining lookups in that file (device and inode) for the
 * same symbol are inconclusive in this pass without retrying (each
 * failure can cost the full exchange deadline), while the process's
 * other files -- a second copy of the same library included -- and
 * every other process still get their own worker attempt.  At most
 * AC_ELF_PASS_MAX_FAILURES worker failures are taken per pass; past
 * that the worker is failing broadly, and the remaining lookups follow
 * the selected action without trying it, so a pass cannot hold the
 * monitor loop for one exchange deadline per protected process.  The
 * processes the cap skips are remembered in order, and the next pass
 * starts at the first of them still protected, so a set of recurring
 * early failures cannot leave the processes after them unchecked pass
 * after pass.  A pass that skips nothing keeps that starting point, so
 * the failing processes stay at the end of the order.  The cap is at
 * least the number of render libraries, so one failing file per library
 * never uses it up part-way through the process a pass starts at.  A
 * process with more failing files than that can use the whole cap by
 * itself; it is then not a process the next pass starts at, or it would
 * use the whole cap again in every pass and nothing after it would ever
 * be checked.  Its remaining files stay inconclusive.
 * Shutdown (g_stop) is not a worker failure: once it is requested no
 * new worker exchange or fallback parse starts and the policy is left
 * as it was.
 * Not published to privsep.state in this slice (log only; the record
 * format changes once, with the #142 item). */
#define AC_ELF_PASS_MAX_FAILURES 3
_Static_assert(AC_ELF_PASS_MAX_FAILURES >= AC_RENDER_APIS_COUNT,
               "one failing file per library must not exceed the cap");
static struct ac_privsep_policy_state g_elf_privsep_policy;

static struct {
    int active;             /* inside check_render_hooks_periodic() */
    int failed;             /* a worker failure already stepped policy */
    struct {                /* the lookups that failed this pass */
        int pid;
        const char *symbol;
        dev_t dev;          /* the library file it was in */
        ino_t ino;
    } failed_at[AC_ELF_PASS_MAX_FAILURES];
    int failures;           /* how many: worker failures this pass */
    int skipped[AC_MAX_PROTS];  /* processes the failure cap skipped */
    unsigned int nskipped;
    int action;             /* AC_PRIVSEP_POLICY_* chosen by that step */
    int exchanged;          /* at least one valid worker reply */
    int before_consec;
    int before_fallback;
} g_elf_pass;

/* Processes the last capped pass skipped, in order. */
static int g_elf_render_resume[AC_MAX_PROTS];
static unsigned int g_elf_render_nresume;

/* Index in `pl` the periodic render-hook pass starts at: the first
 * process a capped pass skipped that is still protected, or 0. */
static unsigned int ac_elf_render_pass_start(const struct ac_prot_list *pl)
{
    unsigned int i, r;

    for (r = 0; r < g_elf_render_nresume; r++)
        for (i = 0; i < pl->count; i++)
            if (pl->items[i].pid == g_elf_render_resume[r])
                return i;
    return 0;
}

/* 1 if this lookup already failed in the worker during this pass. */
static int ac_elf_render_pass_failed_at(int pid, const char *symbol,
                                        const struct stat *st)
{
    int i;

    for (i = 0; i < g_elf_pass.failures; i++)
        if (g_elf_pass.failed_at[i].pid == pid &&
            g_elf_pass.failed_at[i].dev == st->st_dev &&
            g_elf_pass.failed_at[i].ino == st->st_ino &&
            strcmp(g_elf_pass.failed_at[i].symbol, symbol) == 0)
            return 1;
    return 0;
}

/* The failure cap left a lookup for `pid` untried.  A process's lookups
 * are consecutive, so comparing with the last entry removes repeats.  A
 * process that used the whole cap itself had its turn. */
static void ac_elf_render_pass_skip(int pid)
{
    int i;

    for (i = 0; i < g_elf_pass.failures; i++)
        if (g_elf_pass.failed_at[i].pid != pid)
            break;
    if (i == g_elf_pass.failures)
        return;
    if (g_elf_pass.nskipped > 0 &&
        g_elf_pass.skipped[g_elf_pass.nskipped - 1] == pid)
        return;
    if (g_elf_pass.nskipped < AC_MAX_PROTS)
        g_elf_pass.skipped[g_elf_pass.nskipped++] = pid;
}

static void ac_elf_render_pass_begin(void)
{
    memset(&g_elf_pass, 0, sizeof(g_elf_pass));
    g_elf_pass.active = 1;
    g_elf_pass.before_consec = g_elf_privsep_policy.consecutive_failures;
    g_elf_pass.before_fallback = g_elf_privsep_policy.fallback_active;
}

static void ac_elf_render_pass_end(void)
{
    /* A pass ended by shutdown did not finish: it proves no recovery and
     * keeps the previous resume point. */
    if (g_stop) {
        g_elf_pass.active = 0;
        return;
    }
    if (g_elf_pass.active && !g_elf_pass.failed && g_elf_pass.exchanged) {
        (void)ac_privsep_policy_step(&g_elf_privsep_policy,
                                     ac_privsep_required(), 0);
        if (g_elf_pass.before_consec > 0 || g_elf_pass.before_fallback)
            logmsg(LOG_INFO, "privsep: ELF worker recovered; split "
                   "render-hook parsing restored");
    }
    if (g_elf_pass.active && g_elf_pass.nskipped > 0) {
        memcpy(g_elf_render_resume, g_elf_pass.skipped,
               sizeof(g_elf_render_resume));
        g_elf_render_nresume = g_elf_pass.nskipped;
    }
    g_elf_pass.active = 0;
}

/* First worker failure of a periodic pass: step the policy once and
 * log it.  Returns the action for the rest of the pass. */
static int ac_elf_render_pass_failed(int err)
{
    int action = ac_privsep_policy_step(&g_elf_privsep_policy,
                                        ac_privsep_required(), 1);

    g_elf_pass.failed = 1;
    g_elf_pass.action = action;
    if (action == AC_PRIVSEP_POLICY_FALLBACK && !g_elf_pass.before_fallback)
        logmsg(LOG_ERR, "privsep: ELF worker failed %d consecutive "
               "passes (%s); render-hook check falling back to monolithic "
               "ELF parsing (isolation reduced)",
               g_elf_privsep_policy.consecutive_failures, strerror(err));
    else
        logmsg(LOG_WARNING, "privsep: ELF worker failed (%s); render-hook "
               "pass %s (consecutive failures %d)", strerror(err),
               action == AC_PRIVSEP_POLICY_FALLBACK
                   ? "continues monolithically" : "inconclusive",
               g_elf_privsep_policy.consecutive_failures);
    return action;
}

/* elf_find_symbol_offset() for the render-hook check, through the
 * worker whenever privsep selects it.  Same contract as the parser:
 * 0 found, -1 inconclusive.  Outside a periodic pass (the one-shot
 * `scan --check-hooks`) a worker failure is simply inconclusive, like
 * the one-shot Vulkan worker; inside one it feeds the pass policy. */
static int ac_elf_find_symbol_routed(int pid, int fd, const char *symbol,
                                     struct ac_elf_loc *loc,
                                     uint64_t *size_out)
{
    if (ac_privsep_use_worker()) {
        struct stat st;
        int rc, action;

        /* Shutdown requested: start no new worker exchange and no
         * fallback parse. */
        if (g_stop)
            return -1;
        if (g_elf_pass.active && g_elf_pass.failed) {
            if (g_elf_pass.action == AC_PRIVSEP_POLICY_FALLBACK)
                return elf_find_symbol_offset(fd, symbol, loc, size_out);
            if (fstat(fd, &st) != 0 ||
                ac_elf_render_pass_failed_at(pid, symbol, &st))
                return -1;
            if (g_elf_pass.failures >= AC_ELF_PASS_MAX_FAILURES) {
                ac_elf_render_pass_skip(pid);
                return -1;
            }
        }
        rc = g_elf_worker_find_fn(fd, symbol, loc, size_out);
        if (rc != -2) {
            if (g_elf_pass.active)
                g_elf_pass.exchanged = 1;
            return rc;
        }
        /* An exchange cut short by shutdown is not a worker failure. */
        if (!g_elf_pass.active || g_stop)
            return -1;
        action = g_elf_pass.failed ? g_elf_pass.action
                                   : ac_elf_render_pass_failed(errno);
        /* The cap check above leaves room for this entry.  A file that
         * can't be identified still counts towards the cap. */
        if (g_elf_pass.failures < AC_ELF_PASS_MAX_FAILURES) {
            if (fstat(fd, &st) != 0)
                memset(&st, 0, sizeof(st));
            g_elf_pass.failed_at[g_elf_pass.failures].pid = pid;
            g_elf_pass.failed_at[g_elf_pass.failures].symbol = symbol;
            g_elf_pass.failed_at[g_elf_pass.failures].dev = st.st_dev;
            g_elf_pass.failed_at[g_elf_pass.failures].ino = st.st_ino;
            g_elf_pass.failures++;
        }
        /* Shutdown may have been requested while the failure was being
         * logged: the in-process parse has no worker deadline. */
        if (action != AC_PRIVSEP_POLICY_FALLBACK || g_stop)
            return -1;
    }
    return elf_find_symbol_offset(fd, symbol, loc, size_out);
}

/* ------------------------------------------------------------------ */
/* #34 (#163): isolated environ worker.                                */
/*                                                                      */
/* The target controls every byte of /proc/<pid>/environ, so in split  */
/* mode the read and the parse run in an ac_worker_* sandbox.  The     */
/* parent opens the file with its identity check, chooses the names    */
/* and their matching rules, and applies the verdicts; the worker gets */
/* the open read-only descriptor (SCM_RIGHTS) and the names.           */
/*                                                                      */
/* Trust limit: the parent cannot confirm what the worker reports, so  */
/* a compromised worker can hide or invent a variable.  Accepted: each */
/* worker sees one process's environ, so it can only lie about the     */
/* process that supplied its input, and that process can overwrite its */
/* own environment block anyway.  Processes are therefore never        */
/* batched into one worker.                                            */
/*                                                                      */
/* Unlike a manifest or a library, an environ is private to its owner  */
/* and can hold tokens: see ac_env_worker_untraceable().  Reply        */
/* contents are never logged when validation fails.                    */
/* ------------------------------------------------------------------ */

#define AC_ENV_WORKER_CMD "__ac_environ_worker"
#define AC_ENV_WORKER_VERSION 1U
#define AC_ENV_WORKER_KIND 0x31564e45U /* "ENV1" */
#define AC_ENV_WORKER_AS_LIMIT (256UL * 1024UL * 1024UL)
#define AC_ENV_MAX_VALUES 4U        /* names in one values request */
#define AC_ENV_MAX_PRESENCE 512U    /* names in one presence request */
#define AC_ENV_NAMES_PER_PACKET 64U

/* Which entry counts when a name is repeated (struct ac_environ_query). */
#define AC_ENV_RULE_FIRST 0U
#define AC_ENV_RULE_LAST 1U
#define AC_ENV_RULE_COLLECT 2U

/* How reading the environ ended. */
#define AC_ENV_READ_COMPLETE 1U
#define AC_ENV_READ_TRUNCATED 2U    /* longer than AC_ENVIRON_BUF */
#define AC_ENV_READ_EMPTY 3U
#define AC_ENV_READ_ERROR 4U        /* err holds the errno */

/* First packet, sent with the descriptor.  The names follow in packets of
 * AC_ENV_NAMES_PER_PACKET, the last one shorter. */
struct ac_env_wire_req {
    uint32_t version;
    uint32_t kind;
    uint32_t mode;              /* enum ac_env_mode */
    uint32_t nnames;
    uint32_t reserved;
};

struct ac_env_wire_name {
    uint32_t rule;
    char name[AC_MANIFEST_STR_LEN];
};

struct ac_env_wire_hdr {
    uint32_t version;
    uint32_t kind;
    uint32_t mode;
    uint32_t status;            /* AC_ENV_READ_* */
    uint32_t err;               /* AC_ENV_READ_ERROR only, else 0 */
    uint32_t reserved;
};

struct ac_env_wire_value {
    uint32_t found;
    uint32_t truncated;
    uint32_t occurrences;
    uint32_t reserved;
    char value[AC_ENVIRON_VAL_LEN];
};

/* Replies are fixed-size per mode; entries past nnames are zero. */
struct ac_env_wire_values {
    struct ac_env_wire_hdr hdr;
    struct ac_env_wire_value val[AC_ENV_MAX_VALUES];
};

struct ac_env_wire_presence {
    struct ac_env_wire_hdr hdr;
    uint8_t found[AC_ENV_MAX_PRESENCE];
};

_Static_assert(AC_LD_INJECT_ENV_VARS_COUNT <= AC_ENV_MAX_VALUES &&
               AC_VK_LAYER_ENV_VARS_COUNT <= AC_ENV_MAX_VALUES,
               "a values request must hold every fixed variable list");
_Static_assert(AC_ENV_MAX_PRESENCE <= AC_ENVIRON_INDEX_MAX,
               "the worker's parse must use the index");

/* The ELF worker's allowlist plus read(), for the name packets. */
static int ac_env_seccomp_install(void)
{
    static const int allowed[] = {
        SYS_read, SYS_pread64, SYS_write, SYS_close, SYS_exit,
        SYS_exit_group, SYS_rt_sigreturn, SYS_brk, SYS_mmap, SYS_munmap,
        SYS_mprotect, SYS_madvise, SYS_mremap, SYS_futex, SYS_sched_yield,
    };

    return ac_worker_seccomp_install(allowed,
                                     sizeof(allowed) / sizeof(allowed[0]));
}

static unsigned int ac_env_mode_max(uint32_t mode)
{
    if (mode == AC_ENV_VALUES)
        return AC_ENV_MAX_VALUES;
    if (mode == AC_ENV_PRESENCE)
        return AC_ENV_MAX_PRESENCE;
    return 0;
}

static int ac_env_request_valid(const struct ac_env_wire_req *in)
{
    return in->version == AC_ENV_WORKER_VERSION &&
           in->kind == AC_ENV_WORKER_KIND && in->reserved == 0 &&
           in->nnames > 0 && in->nnames <= ac_env_mode_max(in->mode);
}

static int ac_env_name_valid(const struct ac_env_wire_name *nm)
{
    return nm->rule <= AC_ENV_RULE_COLLECT && nm->name[0] != '\0' &&
           memchr(nm->name, '\0', sizeof(nm->name)) != NULL;
}

/* Worker side: receives every name packet into names[] and points vars[]
 * at them.  Returns 0, or -1 on any malformed packet. */
static int ac_env_worker_recv_names(int sock_fd,
                                    struct ac_env_wire_name *names,
                                    struct ac_environ_query *vars,
                                    unsigned int nnames)
{
    /* One spare byte, or read() would cut an oversized packet to the
     * expected length unnoticed. */
    unsigned char pkt[AC_ENV_NAMES_PER_PACKET *
                      sizeof(struct ac_env_wire_name) + 1];
    unsigned int i, got = 0;

    while (got < nnames) {
        unsigned int batch = nnames - got;
        size_t want;

        if (batch > AC_ENV_NAMES_PER_PACKET)
            batch = AC_ENV_NAMES_PER_PACKET;
        want = batch * sizeof(struct ac_env_wire_name);
        if (read(sock_fd, pkt, sizeof(pkt)) != (ssize_t)want)
            return -1;
        memcpy(&names[got], pkt, want);
        for (i = got; i < got + batch; i++) {
            if (!ac_env_name_valid(&names[i]))
                return -1;
            vars[i].name = names[i].name;
            vars[i].last_wins = names[i].rule == AC_ENV_RULE_LAST;
            vars[i].collect_all = names[i].rule == AC_ENV_RULE_COLLECT;
        }
        got += batch;
    }
    return 0;
}

static int ac_env_worker_main(int sock_fd)
{
    struct ac_env_wire_req in;
    struct ac_env_wire_hdr hdr;
    struct ac_env_wire_values values;
    struct ac_env_wire_presence presence;
    struct ac_env_wire_name *names;
    struct ac_environ_query *vars;
    const void *reply;
    size_t reply_len;
    struct stat st;
    unsigned int i;
    ssize_t n;
    int fd = -1;

    /* Same entry order as the ELF worker: nothing is read from the
     * received descriptor until the filter is installed. */
    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) < 0)
        _exit(126);
    if (!ac_worker_fd_valid(sock_fd))
        _exit(126);
    memset(&in, 0, sizeof(in));
    n = ac_worker_recv_fd(sock_fd, &in, sizeof(in), &fd);
    if (n != (ssize_t)sizeof(in) || fd < 0 || !ac_env_request_valid(&in))
        _exit(1);
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode))
        _exit(1);
    if (ac_env_seccomp_install() < 0)
        _exit(126);

    names = calloc(in.nnames, sizeof(*names));
    vars = calloc(in.nnames, sizeof(*vars));
    if (!names || !vars ||
        ac_env_worker_recv_names(sock_fd, names, vars, in.nnames) < 0)
        _exit(1);

    memset(&hdr, 0, sizeof(hdr));
    hdr.version = AC_ENV_WORKER_VERSION;
    hdr.kind = AC_ENV_WORKER_KIND;
    hdr.mode = in.mode;
    if (ac_read_environ_fd(fd, vars, in.nnames) == 0) {
        hdr.status = AC_ENV_READ_COMPLETE;
    } else if (errno == EMSGSIZE) {
        hdr.status = AC_ENV_READ_TRUNCATED;
    } else if (errno == ENODATA) {
        hdr.status = AC_ENV_READ_EMPTY;
    } else {
        hdr.status = AC_ENV_READ_ERROR;
        hdr.err = (uint32_t)errno;
    }

    if (in.mode == AC_ENV_VALUES) {
        memset(&values, 0, sizeof(values));
        values.hdr = hdr;
        for (i = 0; i < in.nnames; i++) {
            if (!vars[i].found)
                continue;
            values.val[i].found = 1;
            values.val[i].truncated = vars[i].truncated ? 1 : 0;
            values.val[i].occurrences = vars[i].occurrences;
            memcpy(values.val[i].value, vars[i].value,
                   strlen(vars[i].value));
        }
        reply = &values;
        reply_len = sizeof(values);
    } else {
        memset(&presence, 0, sizeof(presence));
        presence.hdr = hdr;
        for (i = 0; i < in.nnames; i++)
            presence.found[i] = vars[i].found ? 1 : 0;
        reply = &presence;
        reply_len = sizeof(presence);
    }
    if (write(sock_fd, reply, reply_len) != (ssize_t)reply_len)
        _exit(1);
    (void)close(sock_fd);
    _exit(0);
}

/* Validate the header.  The two errno values with a status of their own
 * may not come back as a read error: the callers give them a meaning. */
static int ac_env_hdr_valid(const struct ac_env_wire_hdr *h, uint32_t mode)
{
    if (h->version != AC_ENV_WORKER_VERSION ||
        h->kind != AC_ENV_WORKER_KIND || h->mode != mode || h->reserved != 0)
        return 0;
    switch (h->status) {
    case AC_ENV_READ_COMPLETE:
    case AC_ENV_READ_TRUNCATED:
    case AC_ENV_READ_EMPTY:
        return h->err == 0;
    case AC_ENV_READ_ERROR:
        return h->err > 0 && h->err < 4096 && h->err != EMSGSIZE &&
               h->err != ENODATA;
    default:
        return 0;
    }
}

/* Only a complete or cut-off read can have matched anything. */
static int ac_env_status_has_matches(uint32_t status)
{
    return status == AC_ENV_READ_COMPLETE || status == AC_ENV_READ_TRUNCATED;
}

static int ac_env_values_valid(const struct ac_env_wire_values *r,
                               unsigned int nnames)
{
    static const struct ac_env_wire_value zero;
    unsigned int i;

    if (!ac_env_hdr_valid(&r->hdr, AC_ENV_VALUES))
        return 0;
    for (i = 0; i < AC_ENV_MAX_VALUES; i++) {
        const struct ac_env_wire_value *v = &r->val[i];

        if (v->found == 0) {
            if (memcmp(v, &zero, sizeof(zero)) != 0)
                return 0;
            continue;
        }
        if (v->found != 1 || i >= nnames ||
            !ac_env_status_has_matches(r->hdr.status) ||
            v->truncated > 1 || v->occurrences == 0 || v->reserved != 0 ||
            !memchr(v->value, '\0', sizeof(v->value)))
            return 0;
    }
    return 1;
}

static int ac_env_presence_valid(const struct ac_env_wire_presence *r,
                                 unsigned int nnames)
{
    unsigned int i;

    if (!ac_env_hdr_valid(&r->hdr, AC_ENV_PRESENCE))
        return 0;
    for (i = 0; i < AC_ENV_MAX_PRESENCE; i++) {
        if (r->found[i] == 0)
            continue;
        if (r->found[i] != 1 || i >= nnames ||
            !ac_env_status_has_matches(r->hdr.status))
            return 0;
    }
    return 1;
}

/* A validated header as ac_read_environ_fd()'s return value and errno. */
static int ac_env_status_rc(const struct ac_env_wire_hdr *h)
{
    switch (h->status) {
    case AC_ENV_READ_COMPLETE:
        return 0;
    case AC_ENV_READ_TRUNCATED:
        errno = EMSGSIZE;
        return -1;
    case AC_ENV_READ_EMPTY:
        errno = ENODATA;
        return -1;
    default:
        errno = (int)h->err;
        return -1;
    }
}

static int ac_env_send_names(int sock, const struct ac_environ_query *vars,
                             unsigned int nvars, const struct timespec *start)
{
    struct ac_env_wire_name pkt[AC_ENV_NAMES_PER_PACKET];
    unsigned int i, sent = 0;

    while (sent < nvars) {
        unsigned int batch = nvars - sent;

        if (batch > AC_ENV_NAMES_PER_PACKET)
            batch = AC_ENV_NAMES_PER_PACKET;
        memset(pkt, 0, sizeof(pkt));
        for (i = 0; i < batch; i++) {
            const struct ac_environ_query *q = &vars[sent + i];
            size_t len = strlen(q->name);

            if (len == 0 || len >= sizeof(pkt[i].name)) {
                errno = EINVAL;
                return -1;
            }
            pkt[i].rule = q->collect_all ? AC_ENV_RULE_COLLECT :
                          q->last_wins ? AC_ENV_RULE_LAST :
                                         AC_ENV_RULE_FIRST;
            memcpy(pkt[i].name, q->name, len);
        }
        if (ac_worker_send(sock, pkt, batch * sizeof(pkt[0]), start,
                           AC_WORKER_TIMEOUT_MS) < 0)
            return -1;
        sent += batch;
    }
    return 0;
}

/* Drive one request over an already-spawned worker socket (split out so
 * tests can fault-inject with a fake peer).  Returns what
 * ac_read_environ_fd() would, or -2 with errno set on any worker,
 * transport, deadline or reply-validation failure; vars[] then holds no
 * results.  Presence mode fills only `found`. */
static int ac_env_worker_exchange(int sock, int env_fd,
                                  struct ac_environ_query *vars,
                                  unsigned int nvars, enum ac_env_mode mode)
{
    struct ac_env_wire_req in;
    struct timespec start;
    unsigned int i;

    ac_environ_reset_results(vars, nvars);
    if (nvars == 0 || nvars > ac_env_mode_max(mode)) {
        errno = EINVAL;
        return -2;
    }
    if (clock_gettime(CLOCK_MONOTONIC, &start) < 0)
        return -2;
    memset(&in, 0, sizeof(in));
    in.version = AC_ENV_WORKER_VERSION;
    in.kind = AC_ENV_WORKER_KIND;
    in.mode = mode;
    in.nnames = nvars;
    if (ac_worker_send_fd(sock, &in, sizeof(in), env_fd, &start,
                          AC_WORKER_TIMEOUT_MS) < 0 ||
        ac_env_send_names(sock, vars, nvars, &start) < 0)
        return -2;

    if (mode == AC_ENV_VALUES) {
        struct ac_env_wire_values out;

        memset(&out, 0, sizeof(out));
        if (ac_worker_recv(sock, &out, sizeof(out), &start,
                           AC_WORKER_TIMEOUT_MS) < 0)
            return -2;
        if (!ac_env_values_valid(&out, nvars)) {
            errno = EPROTO;
            return -2;
        }
        for (i = 0; i < nvars; i++) {
            vars[i].found = (int)out.val[i].found;
            vars[i].truncated = (int)out.val[i].truncated;
            vars[i].occurrences = out.val[i].occurrences;
            snprintf(vars[i].value, sizeof(vars[i].value), "%s",
                     out.val[i].value);
        }
        return ac_env_status_rc(&out.hdr);
    } else {
        struct ac_env_wire_presence out;

        memset(&out, 0, sizeof(out));
        if (ac_worker_recv(sock, &out, sizeof(out), &start,
                           AC_WORKER_TIMEOUT_MS) < 0)
            return -2;
        if (!ac_env_presence_valid(&out, nvars)) {
            errno = EPROTO;
            return -2;
        }
        for (i = 0; i < nvars; i++)
            vars[i].found = out.found[i];
        return ac_env_status_rc(&out.hdr);
    }
}

/* Spawn, exchange, close, bounded reap.  Same return contract as
 * ac_env_worker_exchange(). */
static int ac_env_worker_read(int env_fd, struct ac_environ_query *vars,
                              unsigned int nvars, enum ac_env_mode mode)
{
    int sock = -1;
    pid_t pid = -1;
    int rc, saved;

    if (ac_worker_spawn_limited(AC_ENV_WORKER_CMD, AC_ENV_WORKER_AS_LIMIT,
                                &sock, &pid) < 0)
        return -2;
    rc = ac_env_worker_exchange(sock, env_fd, vars, nvars, mode);
    saved = errno;
    close(sock);
    ac_worker_reap(pid, AC_ENV_WORKER_CMD);
    errno = saved;
    return rc;
}

/* A small non-negative integer from a sysctl file, or -1. */
static int ac_read_sysctl_int(const char *path)
{
    char buf[16], *end = NULL;
    ssize_t n;
    long v;
    int fd = open(path, O_RDONLY | O_CLOEXEC);

    if (fd < 0)
        return -1;
    n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0)
        return -1;
    buf[n] = '\0';
    errno = 0;
    v = strtol(buf, &end, 10);
    if (errno || end == buf || (*end != '\n' && *end != '\0') ||
        v < 0 || v > INT_MAX)
        return -1;
    return (int)v;
}

/* 1 if the worker uid cannot read (or make itself able to read) a file
 * with this owner and mode.  Conservative: any bit that could grant it
 * counts, and has_acl means an access ACL that is not evaluated. */
static int ac_env_exe_unreadable(const struct stat *st, int has_acl)
{
    if (has_acl || st->st_uid == AC_WORKER_UID || (st->st_mode & S_IROTH))
        return 0;
    return !(st->st_gid == AC_WORKER_GID && (st->st_mode & S_IRGRP));
}

/* The decision itself, from the two sysctls (-1 when unreadable) and the
 * binary's readability, so tests can cover every combination. */
static int ac_env_untraceable(int ptrace_scope, int suid_dumpable,
                              int exe_unreadable)
{
    if (ptrace_scope >= 1)
        return 1;
    return exe_unreadable && suid_dumpable >= 0 && suid_dumpable != 1;
}

/* 1 if no other process running as the worker's shared uid can attach to
 * a worker between its execve and the moment it makes itself
 * non-dumpable (see ac_worker.h).  An attached process would see the
 * environ the worker is given.  Either Yama forbids the attach, or the
 * kernel keeps the worker non-dumpable through execve because it cannot
 * read the binary, which needs fs.suid_dumpable not to be 1.  Checked
 * before every exchange: the sysctls can change at runtime. */
static int ac_env_worker_untraceable(void)
{
    struct stat st;
    int unreadable = 0;

    if (stat("/proc/self/exe", &st) == 0) {
        ssize_t acl = getxattr("/proc/self/exe", "system.posix_acl_access",
                               NULL, 0);

        unreadable = ac_env_exe_unreadable(
            &st, !(acl < 0 && (errno == ENODATA || errno == ENOTSUP)));
    }
    return ac_env_untraceable(
        ac_read_sysctl_int("/proc/sys/kernel/yama/ptrace_scope"),
        ac_read_sysctl_int("/proc/sys/fs/suid_dumpable"), unreadable);
}

/* Test hooks: the worker call and the host check the router uses. */
static int (*g_env_worker_read_fn)(int, struct ac_environ_query *,
                                   unsigned int, enum ac_env_mode) =
    ac_env_worker_read;
static int (*g_env_untraceable_fn)(void) = ac_env_worker_untraceable;
static int g_env_traceable_logged;

/* Environ pass failure policy (#163): the ELF worker's rules with one
 * consecutive-failure counter of its own, shared by the three periodic
 * passes that read environs, since they run the same worker on the same
 * processes.  The first worker failure of a pass steps the counter once;
 * three consecutive failed passes select in-process parsing in auto mode,
 * and a pass with a valid reply and no failure restores the worker.  A
 * failed process is not tried again in the same pass, and at most
 * AC_ENV_PASS_MAX_FAILURES failures are taken per pass, so a pass cannot
 * hold the monitor loop for one deadline per process.  The processes that
 * cap skips are remembered per kind of pass, and its next pass starts at
 * the first of them still protected; a pass that skips nothing keeps that
 * starting point.  Passes that never exchange anything change nothing.
 * Shutdown (g_stop) is not a worker failure: no new exchange or fallback
 * parse starts and the policy is left as it was.  Logged only, like the
 * ELF counter. */
#define AC_ENV_PASS_MAX_FAILURES 3
static struct ac_privsep_policy_state g_env_privsep_policy;

static struct {
    int active;
    enum ac_env_user user;
    int failed;             /* a worker failure already stepped policy */
    int failed_pid[AC_ENV_PASS_MAX_FAILURES];
    int failures;
    int skipped[AC_MAX_PROTS];  /* processes the failure cap skipped */
    unsigned int nskipped;
    int action;             /* AC_PRIVSEP_POLICY_* chosen by that step */
    int exchanged;          /* at least one valid worker reply */
    int before_consec;
    int before_fallback;
} g_env_pass;

/* Processes the last capped pass of each kind skipped, in order. */
static struct {
    int pid[AC_MAX_PROTS];
    unsigned int count;
} g_env_resume[AC_ENV_USERS];

static const char *ac_env_pass_name(void)
{
    switch (g_env_pass.user) {
    case AC_ENV_USER_LD:
        return "LD_PRELOAD/LD_AUDIT";
    case AC_ENV_USER_VK:
        return "Vulkan-layer variable";
    default:
        return "implicit-layer";
    }
}

static void ac_env_pass_begin(enum ac_env_user user)
{
    memset(&g_env_pass, 0, sizeof(g_env_pass));
    g_env_pass.active = 1;
    g_env_pass.user = user;
    g_env_pass.before_consec = g_env_privsep_policy.consecutive_failures;
    g_env_pass.before_fallback = g_env_privsep_policy.fallback_active;
}

/* Index in `pl` the current pass starts at: the first process a capped
 * pass of the same kind skipped that is still protected, or 0. */
static unsigned int ac_env_pass_start(const struct ac_prot_list *pl)
{
    unsigned int i, r;

    for (r = 0; r < g_env_resume[g_env_pass.user].count; r++)
        for (i = 0; i < pl->count && i < AC_MAX_PROTS; i++)
            if (pl->items[i].pid == g_env_resume[g_env_pass.user].pid[r])
                return i;
    return 0;
}

static void ac_env_pass_end(void)
{
    int active = g_env_pass.active;

    g_env_pass.active = 0;
    /* A pass ended by shutdown did not finish: it proves no recovery and
     * keeps the previous resume point. */
    if (!active || g_stop)
        return;
    if (!g_env_pass.failed && g_env_pass.exchanged) {
        (void)ac_privsep_policy_step(&g_env_privsep_policy,
                                     ac_privsep_required(), 0);
        if (g_env_pass.before_consec > 0 || g_env_pass.before_fallback)
            logmsg(LOG_INFO, "privsep: environ worker recovered; split "
                   "environ parsing restored");
    }
    if (g_env_pass.nskipped > 0) {
        memcpy(g_env_resume[g_env_pass.user].pid, g_env_pass.skipped,
               sizeof(g_env_pass.skipped));
        g_env_resume[g_env_pass.user].count = g_env_pass.nskipped;
    }
}

/* Worker failure for `pid` in a periodic pass.  The first of the pass
 * steps the policy once and logs it.  Returns the action to follow. */
static int ac_env_pass_failed(int pid, int err)
{
    /* The router's cap check leaves room for this entry. */
    if (g_env_pass.failures < AC_ENV_PASS_MAX_FAILURES)
        g_env_pass.failed_pid[g_env_pass.failures++] = pid;
    if (g_env_pass.failed)
        return g_env_pass.action;
    g_env_pass.failed = 1;
    g_env_pass.action = ac_privsep_policy_step(&g_env_privsep_policy,
                                               ac_privsep_required(), 1);
    if (g_env_pass.action == AC_PRIVSEP_POLICY_FALLBACK &&
        !g_env_pass.before_fallback)
        logmsg(LOG_ERR, "privsep: environ worker failed %d consecutive "
               "passes (%s); environ checks falling back to monolithic "
               "parsing (isolation reduced)",
               g_env_privsep_policy.consecutive_failures, strerror(err));
    else
        logmsg(LOG_WARNING, "privsep: environ worker failed (%s); %s pass "
               "%s (consecutive failures %d)", strerror(err),
               ac_env_pass_name(),
               g_env_pass.action == AC_PRIVSEP_POLICY_FALLBACK
                   ? "continues monolithically" : "inconclusive",
               g_env_privsep_policy.consecutive_failures);
    return g_env_pass.action;
}

/* 1 if this pass must not try the worker for `pid`: it already failed for
 * it, or the failure cap is used up (which records the skip). */
static int ac_env_pass_blocks(int pid)
{
    int i;

    for (i = 0; i < g_env_pass.failures; i++)
        if (g_env_pass.failed_pid[i] == pid)
            return 1;
    if (g_env_pass.failures < AC_ENV_PASS_MAX_FAILURES)
        return 0;
    if (g_env_pass.nskipped < AC_MAX_PROTS &&
        (g_env_pass.nskipped == 0 ||
         g_env_pass.skipped[g_env_pass.nskipped - 1] != pid))
        g_env_pass.skipped[g_env_pass.nskipped++] = pid;
    return 1;
}

/* Whether this host lets a worker hold an environ, logged on every
 * change. */
static int ac_env_host_allows_worker(void)
{
    if (g_env_untraceable_fn()) {
        if (g_env_traceable_logged)
            logmsg(LOG_INFO, "privsep: environ workers can no longer be "
                   "traced by other uid %d processes; sandboxed environ "
                   "parsing in use", AC_WORKER_UID);
        g_env_traceable_logged = 0;
        return 1;
    }
    if (!g_env_traceable_logged)
        logmsg(LOG_WARNING, "privsep: another uid %d process could trace a "
               "starting environ worker and read the target's environment; "
               "%s. Install the binary with mode 0711 (and "
               "fs.suid_dumpable not 1), or set kernel.yama.ptrace_scope "
               "to 1 or higher", AC_WORKER_UID,
               ac_privsep_required()
                   ? "environ checks are inconclusive (AC_PRIVSEP=required)"
                   : "parsing environs in-process instead (isolation "
                     "reduced)");
    g_env_traceable_logged = 1;
    return 0;
}

/* Return contract: see ac_read_environ_vars_at().  Outside a periodic
 * pass (the one-shot `scan` checks) a worker failure is inconclusive;
 * inside one it feeds the pass policy. */
static int ac_environ_fd_routed(int pid, int fd,
                                struct ac_environ_query *vars,
                                unsigned int nvars, enum ac_env_mode mode)
{
    int rc, err;

    if (!ac_privsep_use_worker())
        return ac_read_environ_fd(fd, vars, nvars);
    if (g_stop) {
        errno = ECANCELED;
        return -2;
    }
    /* A property of the host, not a worker failure: the policy counter
     * is left alone. */
    if (!ac_env_host_allows_worker()) {
        if (!ac_privsep_required())
            return ac_read_environ_fd(fd, vars, nvars);
        errno = EPERM;
        return -2;
    }
    if (g_env_pass.active && g_env_pass.failed) {
        if (g_env_pass.action == AC_PRIVSEP_POLICY_FALLBACK)
            return ac_read_environ_fd(fd, vars, nvars);
        if (ac_env_pass_blocks(pid)) {
            errno = ECANCELED;
            return -2;
        }
    }
    rc = g_env_worker_read_fn(fd, vars, nvars, mode);
    if (rc != -2) {
        if (g_env_pass.active)
            g_env_pass.exchanged = 1;
        return rc;
    }
    err = errno;
    /* An exchange cut short by shutdown is not a worker failure, and
     * shutdown can also arrive while the failure is being logged. */
    if (g_env_pass.active && !g_stop &&
        ac_env_pass_failed(pid, err) == AC_PRIVSEP_POLICY_FALLBACK &&
        !g_stop)
        return ac_read_environ_fd(fd, vars, nvars);
    errno = err;
    return -2;
}

/* Hidden worker subcommands (argv[1]), shared by main() and the test
 * binaries that re-exec themselves as workers.  Returns only when argv
 * names no worker; a named worker never returns. */
static void ac_privsep_worker_dispatch(int argc, char **argv)
{
    char *end = NULL;
    long sock_fd;
    int is_vk, is_elf, is_env;

    if (argc != 3)
        return;
    is_vk = strcmp(argv[1], AC_VKLAYER_WORKER_CMD) == 0;
    is_elf = strcmp(argv[1], AC_ELF_WORKER_CMD) == 0;
    is_env = strcmp(argv[1], AC_ENV_WORKER_CMD) == 0;
    if (!is_vk && !is_elf && !is_env)
        return;
    errno = 0;
    sock_fd = strtol(argv[2], &end, 10);
    if (errno || !end || *end != '\0' || sock_fd < 3 || sock_fd > INT_MAX)
        _exit(126);
    if (is_vk)
        _exit(ac_vklayer_worker_main((int)sock_fd));
    if (is_env)
        _exit(ac_env_worker_main((int)sock_fd));
    _exit(ac_elf_worker_main((int)sock_fd));
}

/* Manifests that the current one-shot scan found but could not open or
 * read, such as a link into procfs, which ac_open_regular() refuses. The
 * loader may still read them, so the result must not be a plain "none
 * active". */
static unsigned int g_implicit_scan_unread;

/* Scans one implicit_layer.d directory for *.json manifests, appending
 * successfully-parsed layers into layers[*count] (capped at
 * AC_MAX_IMPLICIT_LAYERS total across all directories -- more than that
 * many implicit layers on one machine would be extraordinary). A
 * manifest missing "name" or "library_path" is skipped, not guessed at.
 * A missing directory is the overwhelmingly common case (most machines
 * have none of these paths at all) and is silently skipped, not an
 * error.  Returns -1 only for an isolated-worker inconclusive. */
static int ac_scan_implicit_layer_dir(const char *dir,
                                        struct ac_implicit_layer *layers,
                                        unsigned int *count, int use_worker)
{
    DIR *d;
    struct dirent *de;
    int result = 0;

    d = opendir(dir);
    if (!d)
        return 0;
    while (*count < AC_MAX_IMPLICIT_LAYERS && (de = readdir(d)) != NULL) {
        char path[PATH_MAX];
        size_t namelen = strlen(de->d_name);
        int fd;
        int truncated = 0;
        char *buf;
        ssize_t n;
        struct ac_implicit_layer *layer;

        if (namelen < 5 || strcmp(de->d_name + namelen - 5, ".json") != 0)
            continue;
        snprintf(path, sizeof(path), "%s/%s", dir, de->d_name);
        /* Fix #97: two of the scanned directories live under the target
         * process's own home directory (attacker-writable). A `.json`-named
         * FIFO with no writer would hang a plain O_RDONLY open() forever,
         * stalling the periodic scan -- so open O_NONBLOCK (open returns
         * immediately on FIFOs) then fstat()/S_ISREG() to reject anything
         * that isn't a regular file (FIFO, socket, device) before reading.
         * Deliberately no O_NOFOLLOW: the Vulkan loader itself follows
         * symlinks, so skipping symlinked manifests would make a
         * `evil.json -> payload.json` symlink invisible to this scan while
         * still loaded by the real loader -- a scan-evasion blind spot
         * worse than the low-severity symlink-read it would prevent
         * (a symlinked root-readable non-JSON file fails closed in the
         * json_extract below with no read-back channel to the attacker).
         * Following symlinks keeps detection parity with the loader; the
         * FIFO/special-file risk holds through a symlink too and is still
         * closed by the S_ISREG gate in ac_open_regular(). #96 routes
         * this through ac_open_regular(AC_OPEN_FOLLOW): O_NONBLOCK +
         * fstat/S_ISREG as before (now ahead of the real open, so that a
         * device is never opened), PLUS openat2 RESOLVE_NO_MAGICLINKS so
         * a `$HOME` symlink cannot point this root scan at
         * /proc/<pid>/fd, /proc/<pid>/root or other magic links. On an
         * openat2-less kernel it warns once and falls back to the current
         * guards. */
        fd = ac_open_regular(AT_FDCWD, path, O_RDONLY, AC_OPEN_FOLLOW);
        if (fd < 0) {
            /* Vanished, or not a regular file: nothing the loader could
             * read either. ELOOP does count: it is also how a magic link
             * is refused, and the loader follows those. */
            if (errno != ENOENT && errno != ENOTDIR && errno != EINVAL)
                g_implicit_scan_unread++;
            continue;
        }
        buf = malloc(AC_MANIFEST_MAX_BYTES + 1);
        if (!buf) {
            close(fd);
            g_implicit_scan_unread++;
            continue;
        }
        do {
            n = read(fd, buf, AC_MANIFEST_MAX_BYTES - 1);
        } while (n < 0 && errno == EINTR);
        if (n > 0 && n == (ssize_t)(AC_MANIFEST_MAX_BYTES - 1)) {
            char extra;
            ssize_t extra_n;

            do {
                extra_n = read(fd, &extra, 1);
            } while (extra_n < 0 && errno == EINTR);
            if (extra_n != 0)   /* more data, or no way to tell */
                truncated = 1;
        }
        close(fd);
        if (n <= 0) {
            if (n < 0)
                g_implicit_scan_unread++;
            free(buf);
            continue;
        }
        buf[n] = '\0';

        layer = &layers[*count];
        memset(layer, 0, sizeof(*layer));
        if (use_worker && ac_privsep_use_worker()) {
            int rc = ac_vklayer_worker_scan(buf, (size_t)n, truncated, layer);

            if (rc < 0) {
                result = -1;
                free(buf);
                break;
            }
            if (rc > 0) {
                if (truncated)
                    layer->flags |= AC_LAYER_OBSERVATION_PARTIAL;
                (*count)++;
            }
        } else if (ac_layer_from_manifest_monolithic(buf, (size_t)n,
                                                     layer)) {
            if (truncated)
                layer->flags |= AC_LAYER_OBSERVATION_PARTIAL;
            (*count)++;
        }
        free(buf);
    }
    closedir(d);
    return result;
}

/* What one disable_environment lookup proves about a manifest's layer. */
enum ac_layer_verdict {
    AC_LAYER_ACTIVE,        /* not provably disabled: list it */
    AC_LAYER_DISABLED,      /* its disable_environment variable is set */
    AC_LAYER_INCONCLUSIVE,  /* target gone or replaced: conclude nothing */
};

/* Shared by implicit-layer inconclusive checks: target identity/liveness
 * can no longer be confirmed, or its data can no longer be read because
 * the process went away. */
static int ac_errno_target_gone(int err)
{
    return err == EAGAIN || err == ESRCH || err == ENOENT;
}

/* rc/err are ac_read_environ_vars()'s return value and errno; found is the
 * query's result. */
static enum ac_layer_verdict ac_layer_env_verdict(int rc, int err, int found)
{
    if (rc == 0)
        return found ? AC_LAYER_DISABLED : AC_LAYER_ACTIVE;
    /* The sandboxed worker failed: err describes the worker, so an EAGAIN
     * or EMSGSIZE here has neither meaning below. The disable state is
     * unproven and the layer stays listed. */
    if (rc == -2)
        return AC_LAYER_ACTIVE;
    /* Only EMSGSIZE leaves a usable prefix behind (same rule as the
     * LD_PRELOAD check): a variable found in it really is set; otherwise
     * the disable state is unprovable and the layer stays listed. */
    if (err == EMSGSIZE)
        return found ? AC_LAYER_DISABLED : AC_LAYER_ACTIVE;
    /* The target exited, or its identity could not be established or
     * confirmed (start-time unreadable/changed, /proc/<pid> dirfd open
     * failed, PID reuse): ac_open_proc_regular() reports every such
     * identity failure as EAGAIN, so /proc/<pid> now says nothing about
     * the process the scan started on and the layer is neither disabled
     * nor active. */
    if (ac_errno_target_gone(err))
        return AC_LAYER_INCONCLUSIVE;
    /* Same live process, disable state unprovable (EACCES, an empty environ
     * -> ENODATA, ENOMEM...). A layer that cannot be proven disabled must not
     * be hidden: a target could otherwise empty or pad its environment to
     * suppress the report. */
    return AC_LAYER_ACTIVE;
}

/* Filter already-extracted layers by the target's own environment:
 * a layer whose disable_environment variable is set in pid's environ
 * is dropped, an inconclusive environ read (-1) concludes nothing.
 * Factored out of the directory scan so tests can drive it with a
 * synthetic found[] (produced through the real worker exchange)
 * against a real child environment, without writing fixture files
 * into real scanned directories. */
/* Counted variant: *total_out (when non-NULL) receives the true
 * number of active layers, including any beyond outcap that are
 * counted but not stored, so callers can report the excess instead
 * of silently stopping at the storage cap; *unknown_out (when
 * non-NULL) receives the number of active layers whose name is not
 * allowlist-known, counted over every active layer -- before the
 * storage cap -- so listing-cap excess never inflates it;
 * *confirmed_unknown_out (when non-NULL) is the subset of those
 * active unknown layers that came from a complete manifest read (not
 * cut at the byte cap), so a partial prefix match cannot prove
 * baseline growth.  *disable_unproven_out (when non-NULL) is set when
 * at least one active UNKNOWN layer had to be kept because its disable
 * state could not be proven (environ unreadable/empty/truncated): the
 * layer is still listed, and the unknown count is uncertain, so the
 * observation cannot establish or lower a baseline.  An allowlisted
 * layer's unproven disable state does not set it, because that
 * uncertainty cannot change the unknown count.  Returns the number
 * stored, or -1 inconclusive. */
static int ac_filter_active_layers_counted_at(
    int pid, const struct ac_implicit_layer *found, unsigned int nfound,
    struct ac_implicit_layer *out, unsigned int outcap,
    unsigned int *total_out, unsigned int *unknown_out,
    unsigned int *confirmed_unknown_out, int *disable_unproven_out,
    unsigned long long expected_start)
{
    unsigned int nactive = 0, total = 0, unknown = 0;
    unsigned int confirmed_unknown = 0, i, nq = 0;
    int disable_unproven = 0;
    struct ac_environ_query *qs = NULL;
    unsigned int *qmap = NULL;   /* found[i] -> qs[] index */
    int env_rc = 0, env_err = 0;

    /* Read the target's environment once for all disable keys: the
     * scan can hand this 512 entries per pid, and duplicate keys
     * across manifests used to force one /proc/<pid>/environ read
     * each.  The multi-query reader applies the same per-name rules
     * (first occurrence, value truncation, oversized-environment
     * prefix) as the single-query calls it replaces. */
    if (nfound > 0) {
        qs = calloc(nfound, sizeof(*qs));
        qmap = malloc((size_t)nfound * sizeof(*qmap));
        if (qs && qmap) {
            for (i = 0; i < nfound; i++) {
                unsigned int k;

                qmap[i] = 0;
                if (!found[i].disable_env[0])
                    continue;
                for (k = 0; k < nq; k++)
                    if (strcmp(qs[k].name, found[i].disable_env) == 0)
                        break;
                if (k == nq) {
                    qs[nq].name = found[i].disable_env;
                    nq++;
                }
                qmap[i] = k;
            }
            if (nq > 0) {
                env_rc = ac_read_environ_vars_at(pid, qs, nq,
                                                 AC_ENV_PRESENCE,
                                                 expected_start);
                env_err = errno;
            }
        } else {
            /* Out of memory for the bookkeeping: keep the old
             * one-read-per-key behavior rather than hiding layers. */
            free(qs);
            qs = NULL;
            free(qmap);
            qmap = NULL;
        }
    }
    for (i = 0; i < nfound; i++) {
        int disable_proven = 1;

        if (found[i].disable_env[0]) {
            int rc, err, is_found;

            if (qs) {
                rc = env_rc;
                err = env_err;
                is_found = qs[qmap[i]].found;
            } else {
                struct ac_environ_query q;

                memset(&q, 0, sizeof(q));
                q.name = found[i].disable_env;
                rc = ac_read_environ_vars_at(pid, &q, 1, AC_ENV_PRESENCE,
                                             expected_start);
                err = errno;
                is_found = q.found;
            }
            switch (ac_layer_env_verdict(rc, err, is_found)) {
            case AC_LAYER_DISABLED:
                continue;       /* explicitly disabled for this process */
            case AC_LAYER_INCONCLUSIVE:
                free(qs);
                free(qmap);
                return -1;
            case AC_LAYER_ACTIVE:
                /* Only a complete read proves the key is really absent;
                 * an EMSGSIZE prefix or an unreadable/empty environ
                 * leaves the disable state unprovable (the layer is
                 * still listed, but cannot prove growth on its own). */
                if (rc != 0)
                    disable_proven = 0;
                break;
            }
        } else if (found[i].flags & AC_LAYER_DISABLE_UNPROVEN) {
            /* The manifest declared a disable_environment key whose
             * name could not be trusted for lookup: its bytes were
             * discarded so the layer stays listed, but the disable
             * state was never checked.  Keep that distinct from a
             * manifest with no key at all: an unknown layer in this
             * state cannot establish or lower a baseline, and cannot
             * prove growth on its own. */
            disable_proven = 0;
        }
        total++;
        if (!ac_layer_counts_known(&found[i])) {
            unknown++;
            if (!(found[i].flags & AC_LAYER_OBSERVATION_PARTIAL) &&
                disable_proven)
                confirmed_unknown++;
            else if (!disable_proven)
                /* Uncertainty matters to the baseline gate only where
                 * it can change the unknown count: an allowlisted
                 * layer's disable state never affects that count, so
                 * its uncertainty must not block establishing a
                 * baseline for the target. */
                disable_unproven = 1;
        }
        if (nactive < outcap) {
            out[nactive] = found[i];
            if (!disable_proven)
                out[nactive].flags |= AC_LAYER_OBSERVATION_UNCERTAIN;
            nactive++;
        }
    }
    free(qs);
    free(qmap);
    if (total_out)
        *total_out = total;
    if (unknown_out)
        *unknown_out = unknown;
    if (confirmed_unknown_out)
        *confirmed_unknown_out = confirmed_unknown;
    if (disable_unproven_out)
        *disable_unproven_out = disable_unproven;
    return (int)nactive;
}

static int ac_filter_active_layers_counted(int pid,
                                           const struct ac_implicit_layer *found,
                                           unsigned int nfound,
                                           struct ac_implicit_layer *out,
                                           unsigned int outcap,
                                           unsigned int *total_out,
                                           unsigned int *unknown_out,
                                           unsigned int *confirmed_unknown_out,
                                           int *disable_unproven_out)
{
    return ac_filter_active_layers_counted_at(
        pid, found, nfound, out, outcap, total_out, unknown_out,
        confirmed_unknown_out, disable_unproven_out, AC_START_CAPTURE);
}

static int ac_filter_active_layers(int pid,
                                   const struct ac_implicit_layer *found,
                                   unsigned int nfound,
                                   struct ac_implicit_layer *out,
                                   unsigned int outcap)
{
    return ac_filter_active_layers_counted(pid, found, nfound, out, outcap,
                                           NULL, NULL, NULL, NULL);
}

/* Enumerates every standard implicit_layer.d directory and returns the
 * layers that are actually active for this specific target: present,
 * and not disabled via its own "disable_environment" variable (if the
 * manifest defines one) in the target's own environ. Returns the count
 * found (0 is normal and common), or -1 if target identity, a manifest
 * worker, or disable-state evaluation could not be verified mid-scan:
 * inconclusive, so nothing may be reported or dropped on that evidence
 * (see ac_layer_env_verdict()).
 * If home_unobserved_out is non-NULL, *home_unobserved_out is set to 1
 * when the target's identity was verified but its per-user directories
 * could not be resolved (account backend failure): system directories
 * were still examined and any findings returned, but coverage is
 * incomplete and must not be presented as a complete "none active"
 * result. */
static int ac_scan_active_implicit_layers_mode_ex(
    int pid, struct ac_implicit_layer *out, unsigned int outcap,
    int use_worker, int *home_unobserved_out)
{
    struct ac_implicit_layer found[AC_MAX_IMPLICIT_LAYERS];
    unsigned int nfound = 0;
    char home[PATH_MAX];
    int lookup_failed = 0, home_unobserved = 0;

    g_implicit_scan_unread = 0;
    if (home_unobserved_out)
        *home_unobserved_out = 0;
    if (ac_resolve_pid_home_start(pid, home, sizeof(home), NULL,
                                  &lookup_failed) == 0) {
        char dir[PATH_MAX + 64];   /* home[] + the longest suffix below, with headroom */

        snprintf(dir, sizeof(dir), "%s/.config/vulkan/implicit_layer.d", home);
        if (ac_scan_implicit_layer_dir(dir, found, &nfound, use_worker) < 0)
            return -1;
        snprintf(dir, sizeof(dir), "%s/.local/share/vulkan/implicit_layer.d", home);
        if (ac_scan_implicit_layer_dir(dir, found, &nfound, use_worker) < 0)
            return -1;
    } else if (lookup_failed) {
        /* Identity and start-time were verified, but the account
         * database could not be consulted: per-user directories were
         * not observed, while system directories remain independently
         * checkable.  Keep those findings but mark coverage incomplete
         * so the caller cannot claim "none active" for the whole host. */
        home_unobserved = 1;
    } else if (errno != EINVAL) {
        /* Gone or unconfirmed target, or unreadable /proc entry:
         * inconclusive, never "only system layers".  EINVAL means the
         * uid simply has no account/home to check (including an
         * unreadable-but-complete status without a Uid field). */
        return -1;
    }
    if (ac_scan_implicit_layer_dir("/etc/vulkan/implicit_layer.d", found, &nfound, use_worker) < 0 ||
        ac_scan_implicit_layer_dir("/usr/local/etc/vulkan/implicit_layer.d", found, &nfound, use_worker) < 0 ||
        ac_scan_implicit_layer_dir("/usr/share/vulkan/implicit_layer.d", found, &nfound, use_worker) < 0 ||
        ac_scan_implicit_layer_dir("/usr/local/share/vulkan/implicit_layer.d", found, &nfound, use_worker) < 0)
        return -1;

    {
        int n = ac_filter_active_layers(pid, found, nfound, out, outcap);

        if (n >= 0 && home_unobserved && home_unobserved_out)
            *home_unobserved_out = 1;
        return n;
    }
}

static int ac_scan_active_implicit_layers_mode(int pid,
                                                struct ac_implicit_layer *out,
                                                unsigned int outcap,
                                                int use_worker)
{
    return ac_scan_active_implicit_layers_mode_ex(pid, out, outcap,
                                                  use_worker, NULL);
}

/* Retained for the robustness tests, which drive the per-pid
 * monolithic scan directly; the periodic pass uses its own
 * batch-enumerating implementation above. */
__attribute__((unused))
static int ac_scan_active_implicit_layers(int pid,
                                           struct ac_implicit_layer *out,
                                           unsigned int outcap)
{
    return ac_scan_active_implicit_layers_mode(pid, out, outcap, 0);
}

/* CLI-facing wrapper for `scan --check-implicit-layers`. Reports every
 * active layer regardless of the allowlist -- unlike the periodic check
 * below, a human explicitly asked to see this. */
static int check_implicit_layers(int pid)
{
    struct ac_implicit_layer layers[AC_MAX_IMPLICIT_LAYERS];
    int home_unobserved = 0;
    int n = ac_scan_active_implicit_layers_mode_ex(pid, layers,
                                                   AC_MAX_IMPLICIT_LAYERS, 1,
                                                   &home_unobserved);
    int i, unknown = 0;

    /* The mode is part of this scan's own output (not only status):
     * a reader of just this output can tell whether manifests were
     * parsed by the sandboxed worker, monolithically by explicit
     * operator choice, or monolithically because the sandbox was
     * unavailable on this host. */
    if (n < 0) {
        /* Not "none active": target or manifest verification failed, so
         * this says nothing either way. */
        printf("  Implicit Vulkan-layer check (privsep: %s): inconclusive "
               "(pid %d target or manifest verification failed during "
               "scan)\n", ac_privsep_mode_str(), pid);
        return -1;
    }
    if (n == 0) {
        if (home_unobserved) {
            printf("  Implicit Vulkan-layer check (privsep: %s): no active "
                   "layers in the system directories, but inconclusive for "
                   "this process (account lookup failed; per-user manifest "
                   "directories were not examined)\n",
                   ac_privsep_mode_str());
            return -1;
        }
        if (g_implicit_scan_unread) {
            printf("  Implicit Vulkan-layer check (privsep: %s): "
                   "inconclusive (no active layers found, but %u manifest(s) "
                   "could not be read)\n",
                   ac_privsep_mode_str(), g_implicit_scan_unread);
            return -1;
        }
        printf("  Implicit Vulkan-layer check (privsep: %s): none active "
               "for this process\n", ac_privsep_mode_str());
        return 0;
    }
    printf("  Implicit Vulkan-layer check (privsep: %s):\n",
           ac_privsep_mode_str());
    for (i = 0; i < n; i++) {
        int known = ac_layer_counts_known(&layers[i]);
        /* A retained layer whose disable state could not be proven is
         * listed but was not verified active: say so, so an operator
         * can tell it from a confirmed layer.  Confirmed results keep
         * the exact output they always had. */
        int unconfirmed = (layers[i].flags &
                           (AC_LAYER_OBSERVATION_PARTIAL |
                            AC_LAYER_OBSERVATION_UNCERTAIN)) != 0;

        printf("  Implicit Vulkan-layer: %s -> %s%s%s\n",
               layers[i].name[0] ? layers[i].name : "(unnamed)",
               layers[i].library_path[0] ? layers[i].library_path : "(no library_path)",
               known ? "" : "  [not in the known-overlay allowlist]",
               unconfirmed ? "  [active state unconfirmed]" : "");
        if (!known)
            unknown++;
    }
    if (home_unobserved)
        printf("    (incomplete coverage: account lookup failed; only "
               "system-wide manifest directories were examined, not the "
               "target's per-user directories)\n");
    if (g_implicit_scan_unread)
        printf("    (incomplete coverage: %u manifest(s) could not be "
               "read)\n", g_implicit_scan_unread);
    printf("    (informational only -- also used by legitimate overlay tools\n"
           "     like MangoHud; not a verdict. Name-based allowlist matching\n"
           "     can be spoofed by a layer that names itself similarly)\n");
    return unknown > 0 ? 1 : 0;
}

/* Periodic counterpart. Unlike the environ-based checks (LD_PRELOAD,
 * VK layer env vars), which read something fixed at exec() time,
 * manifest files live on disk and can change while a session is
 * running -- so this re-scans every cycle rather than checking once per
 * pid, but only ever warns on *growth* of the unrecognized-layer count
 * for a given pid, the same baseline-delta design as
 * anon_baseline_check(): a pid's already-active layers at first
 * observation are its baseline, not something to alert on, and only a
 * later increase (a new unrecognized layer appearing mid-session) is
 * the signal. */
struct ac_implicit_layer_baseline {
    int pid;
    unsigned long long start_time;   /* process instance identity */
    unsigned int count;
    int in_use;
};

/* Bounded-rate diagnostic for a target whose account lookup failed, so
 * its per-user manifest directories were not examined this pass.  One
 * warning per AC_PERIODIC_LOOKUP_WARN_SECS at most, carrying the first
 * affected pid and how many were skipped since the last warning, so a
 * persistent backend failure is visible without flooding the log.  A
 * lookup that succeeds and finds no account is a different case
 * (EINVAL: nothing per-user to check) and never reaches this. */
#define AC_PERIODIC_LOOKUP_WARN_SECS 300
static struct timespec g_lookup_warn_last;
static unsigned int g_lookup_warn_suppressed;

static void ac_periodic_note_home_lookup_failed(int pid)
{
    struct timespec now;

    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
        logmsg(LOG_WARNING, "periodic implicit-layer check: account "
               "lookup failed for pid %d; per-user manifest directories "
               "were not examined", pid);
        return;
    }
    if (g_lookup_warn_last.tv_sec != 0 &&
        now.tv_sec - g_lookup_warn_last.tv_sec <
            AC_PERIODIC_LOOKUP_WARN_SECS) {
        g_lookup_warn_suppressed++;
        return;
    }
    logmsg(LOG_WARNING, "periodic implicit-layer check: account lookup "
           "failed for pid %d; per-user manifest directories were not "
           "examined (%u further target(s) skipped since the last "
           "report)", pid, g_lookup_warn_suppressed);
    g_lookup_warn_last = now;
    g_lookup_warn_suppressed = 0;
}
static struct ac_implicit_layer_baseline g_implicit_layer_baseline[AC_MAX_PROTS];

/* Find this process instance's baseline slot and report an unused slot
 * for a new baseline.  A slot left by a predecessor that used the same
 * numeric PID has a different start time: release it instead of
 * inheriting its threshold, or a partially observed successor could be
 * judged against the old process's higher count and miss growth. */
static unsigned int
ac_implicit_layer_baseline_lookup(int pid, unsigned long long start_time,
                                  unsigned int *free_slot_out)
{
    unsigned int j, slot = AC_MAX_PROTS, free_slot = AC_MAX_PROTS;

    for (j = 0; j < AC_MAX_PROTS; j++) {
        if (g_implicit_layer_baseline[j].in_use &&
            g_implicit_layer_baseline[j].pid == pid) {
            if (g_implicit_layer_baseline[j].start_time == start_time) {
                if (slot == AC_MAX_PROTS)
                    slot = j;
            } else {
                g_implicit_layer_baseline[j].in_use = 0;
            }
        }
        if (free_slot == AC_MAX_PROTS &&
            !g_implicit_layer_baseline[j].in_use)
            free_slot = j;
    }
    if (free_slot_out)
        *free_slot_out = free_slot;
    return slot;
}

/* One per-pid unknown-layer baseline decision.  A capped, rotating pass
 * examines a different sample of manifests each time, so a lower count
 * on a partial-coverage pass can mean "that manifest was not sampled",
 * not "layers were removed": only a complete-coverage pass may
 * establish or lower the baseline.  A partial pass may still raise it
 * -- an observed count above the stored baseline is real growth -- so
 * the same observation does not warn again on every later pass.  The
 * cap warning already tells the operator when coverage was incomplete. */
struct ac_layer_baseline_decision {
    int establish;           /* no baseline yet: create one at count */
    int warn;                /* unknown exceeds the stored baseline */
    unsigned int count;      /* baseline to store after this observation */
};

static struct ac_layer_baseline_decision
ac_implicit_layer_baseline_decide(int have_baseline, unsigned int count,
                                  unsigned int unknown,
                                  unsigned int confirmed_unknown, int complete)
{
    struct ac_layer_baseline_decision d;

    d.establish = !have_baseline && complete;
    /* Growth is proven by active unknown layers from complete manifest
     * reads; a prefix match from a byte-capped manifest stays an
     * observation (listed) but cannot establish growth on its own.
     * Confirmed layers still prove growth on a partial pass even when
     * unrelated manifests or directories were omitted. */
    d.warn = have_baseline && confirmed_unknown > count;
    if (complete)
        d.count = unknown;
    else if (!have_baseline)
        d.count = unknown;
    else if (d.warn)
        d.count = confirmed_unknown;   /* raise only to proven count */
    else
        d.count = count;
    return d;
}

static void implicit_layer_baseline_forget_stale(const struct ac_prot_list *pl)
{
    unsigned int i, j;

    for (i = 0; i < AC_MAX_PROTS; i++) {
        if (!g_implicit_layer_baseline[i].in_use)
            continue;
        for (j = 0; j < pl->count; j++)
            if (pl->items[j].pid == g_implicit_layer_baseline[i].pid)
                break;
        if (j == pl->count)
            g_implicit_layer_baseline[i].in_use = 0;
    }
}

/* Periodic pass, restructured (#144 slice 2): enumerate every
 * distinct manifest once per pass (round-robin across directories,
 * in bounded batches), parse each once -- through the sandboxed
 * batch worker ordinarily -- then filter the parsed layers per
 * protected process against that process's own environment, which
 * is the only genuinely per-process step.  Flooding one directory
 * must never blind the check: overflow is another batch, a reported
 * flood finding, or a counted excess -- never an inconclusive pass
 * that reports nothing. */
#define AC_PERIODIC_MAX_BATCHES 8U
#define AC_PERIODIC_MAX_MANIFESTS \
    (AC_VKLAYER_BATCH_MAX_ITEMS * AC_PERIODIC_MAX_BATCHES)
_Static_assert(AC_PERIODIC_MAX_MANIFESTS <= AC_ENV_MAX_PRESENCE &&
               AC_MAX_IMPLICIT_LAYERS <= AC_ENV_MAX_PRESENCE,
               "one environ worker request must hold every disable name");
#define AC_PERIODIC_FLOOD_DIR_THRESHOLD 256U
#define AC_PERIODIC_PER_DIR_STORE 512U

struct ac_periodic_manifest {
    char *path;
    const char *dir_path;   /* source directory (for cursor retry matching) */
    int owner_home;     /* index into the pass's home list, -1 system */
    unsigned int dir;   /* index of the source directory spec */
    long self_cookie;   /* directory position at this entry */
    long next_cookie;   /* directory position after this entry */
    int io_failed;      /* parser: read failed or byte-capped (coverage) */
    int read_failed;    /* parser: read error only (retryable, not a cap) */
    /* Physical-manifest dedup: a directory symlink can expose the same
     * inode through several directory specs.  The first selected copy
     * is parsed once; later copies are aliases that preserve their own
     * directory applicability (and cursor/retry metadata) without
     * consuming another selection slot or being parsed again. */
    unsigned int alias_of;  /* 0 = primary, else primary index + 1 */
    uint64_t owner_mask;    /* homes this primary applies to */
    int owner_system;       /* primary also applies to all targets */
    dev_t identity_dev;     /* identity recorded at selection (stat) */
    ino_t identity_ino;
    int has_identity;       /* identity_dev/ino are valid */
};
_Static_assert(AC_MAX_PROTS <= 64,
               "owner_mask must cover every protected-home index");

static void ac_periodic_manifest_add_owner(struct ac_periodic_manifest *m,
                                           int owner_home)
{
    if (owner_home < 0)
        m->owner_system = 1;
    else if (owner_home < AC_MAX_PROTS)
        m->owner_mask |= (uint64_t)1 << (unsigned int)owner_home;
}

struct ac_periodic_dir_spec {
    const char *dir;
    int owner_home;
    int owned;          /* dir is malloc'd and freed by the caller */
};

struct ac_periodic_dir_info {
    unsigned int total_json;    /* .json entries seen (lower bound if partial_scan) */
    unsigned int taken;         /* entries consumed this pass (merged or
                                 * observed and intentionally skipped) */
    unsigned int skipped;       /* subset of taken that was not selected:
                                 * non-regular, unidentifiable, or the
                                 * daemon's own state record */
    int flood;
    int io_failed;              /* opendir/readdir failed (not "absent") */
    int partial_scan;           /* budget/instability stopped before a full
                                 * traversal: total_json is a lower bound */
};

/* A directory counts as fully observed only if every .json entry in it
 * was merged into this pass and neither enumerating nor reading it hit
 * an I/O error or stopped at the enumeration budget.  A missing
 * directory is fully observed (it has nothing to examine); an
 * unreadable one is not. */
static int ac_periodic_dir_complete(const struct ac_periodic_dir_info *info)
{
    return !info->io_failed && !info->partial_scan &&
           info->taken == info->total_json;
}

/* Per-directory enumeration is bounded so one huge directory cannot
 * stall the monitor: each directory visits at most this many readdir
 * entries per pass and resumes from its saved position next time. */
#define AC_PERIODIC_ENUM_BUDGET 1024U
#define AC_PERIODIC_DIR_STATE_MAX 256U

struct ac_periodic_stored_manifest {
    char *path;
    long self_cookie;   /* directory position at this entry (retry point) */
    long next_cookie;   /* directory position after this entry */
};

struct ac_periodic_dir_cursor {
    char *path;
    long cookie;
    int has_cookie;     /* resume mid-directory at cookie; 0 = beginning */
    /* Staged by enumeration and applied only once the selected slice
     * was actually parsed: an inconclusive pass retries the same
     * window instead of skipping manifests that never contributed an
     * observation.  0 = nothing staged, 1 = restart at beginning,
     * 2 = resume at pending_cookie. */
    int pending;
    long pending_cookie;
    /* Bounded retry state for the earliest manifest whose read failed:
     * the next pass resumes at retry_cookie (that entry's own position)
     * up to AC_PERIODIC_READ_RETRY_LIMIT times, then skips past just
     * that entry so later failed entries still get retried in turn and
     * one persistently unreadable manifest cannot pin the directory. */
    long retry_cookie;
    unsigned int retry_count;
    unsigned long long last_use;
};

/* A read failure is retried on this many following passes (three
 * attempts total including the first failure) before the cursor moves
 * past the entry. */
#define AC_PERIODIC_READ_RETRY_LIMIT 2U

static struct ac_periodic_dir_cursor
    g_periodic_dir_cursors[AC_PERIODIC_DIR_STATE_MAX];
static unsigned long long g_periodic_dir_cursor_tick;

static struct ac_periodic_dir_cursor *
ac_periodic_dir_cursor_get(const char *path)
{
    unsigned int i, empty = AC_PERIODIC_DIR_STATE_MAX, lru = 0;
    int lru_set = 0;
    unsigned long long oldest = 0;
    struct ac_periodic_dir_cursor *c;
    char *copy;

    for (i = 0; i < AC_PERIODIC_DIR_STATE_MAX; i++) {
        c = &g_periodic_dir_cursors[i];
        if (c->path && strcmp(c->path, path) == 0) {
            c->last_use = ++g_periodic_dir_cursor_tick;
            return c;
        }
        if (!c->path) {
            if (empty == AC_PERIODIC_DIR_STATE_MAX)
                empty = i;
        } else if (!lru_set || c->last_use < oldest) {
            oldest = c->last_use;
            lru = i;
            lru_set = 1;
        }
    }
    i = empty != AC_PERIODIC_DIR_STATE_MAX ? empty : lru;
    copy = strdup(path);
    if (!copy) {
        errno = ENOMEM;
        return NULL;
    }
    c = &g_periodic_dir_cursors[i];
    free(c->path);
    memset(c, 0, sizeof(*c));
    c->path = copy;
    c->last_use = ++g_periodic_dir_cursor_tick;
    return c;
}


/* Append one layer name to a comma-separated display list for a log
 * line, replacing C0 control bytes (including newlines) and DEL with
 * '?' so attacker-controlled manifest names cannot break the
 * line-oriented log framing.  Display only: parser identity and the
 * trust flags are untouched, and ordinary name bytes are preserved. */
static void ac_periodic_append_layer_name(char *buf, size_t bufsz,
                                          size_t *off, const char *name)
{
    size_t o = *off;
    const char *p;

    if (o < bufsz && buf[0] != '\0') {
        if (o + 1 < bufsz)
            buf[o++] = ',';
        if (o + 1 < bufsz)
            buf[o++] = ' ';
    }
    for (p = name; *p; p++) {
        unsigned char c = (unsigned char)*p;

        if (c < 0x20 || c == 0x7f)
            c = '?';
        if (o + 1 < bufsz)
            buf[o++] = (char)c;
    }
    buf[o < bufsz ? o : bufsz - 1] = '\0';
    *off = o;
}

/* Layer-name lists share the fixed warning text and batch-evidence suffix
 * inside logmsg()'s AC_LOG_LINE_MAX line.  Reserve 16 bytes for a final
 * "(+N more)" marker so a full list of 255-byte names can never push the
 * informational qualifier or the worker-batch suffix past truncation. */
#define AC_PERIODIC_NAMES_MAX 256
#define AC_PERIODIC_NAMES_RESERVE 16
_Static_assert(AC_PERIODIC_NAMES_MAX + 232 <= AC_LOG_LINE_MAX,
               "name list must leave room for fixed warning text");

static void ac_periodic_append_layer_name_bounded(
    char *buf, size_t bufsz, size_t reserve, size_t *off,
    const char *name, unsigned int *omitted)
{
    size_t limit = bufsz > reserve ? bufsz - reserve : bufsz;
    size_t need = strlen(name) + (buf[0] ? 2 : 0);
    size_t o = *off;
    const char *p;

    if (o + need + 1 > limit) {
        (*omitted)++;
        return;
    }
    if (buf[0]) {
        buf[o++] = ',';
        buf[o++] = ' ';
    }
    for (p = name; *p; p++) {
        unsigned char c = (unsigned char)*p;

        if (c < 0x20 || c == 0x7f)
            c = '?';
        buf[o++] = (char)c;
    }
    buf[o] = '\0';
    *off = o;
}

static void ac_periodic_append_names_omitted(char *buf, size_t bufsz,
                                             size_t *off,
                                             unsigned int omitted)
{
    int n;

    if (!omitted)
        return;
    n = buf[0]
            ? snprintf(buf + *off, bufsz - *off, " (+%u more)", omitted)
            : snprintf(buf, bufsz, "(+%u more)", omitted);
    if (n > 0)
        *off = strlen(buf);
}
/* Apply the cursor positions staged by the last enumeration.  Only a
 * pass whose selected manifests were actually parsed may advance a
 * directory's window: an inconclusive worker pass discards its split
 * results and leaves baselines untouched, so it must retry the same
 * slice rather than skip manifests that never contributed.
 *
 * A manifest whose read failed (distinct from a byte-capped manifest,
 * which was observed as a prefix and advances normally) is retried on
 * the next pass from its own position: the window resumes at the
 * first failed entry instead of passing it.  Retries are bounded so a
 * persistently unreadable file cannot pin the directory forever; once
 * an entry's budget is exhausted the cursor moves just past that entry
 * (not past the whole staged window), so later failed entries are
 * retried in turn. */
static void ac_periodic_commit_dir_cursors(
    const struct ac_periodic_manifest *manifests, unsigned int nmanifests)
{
    unsigned int i, m;

    for (i = 0; i < AC_PERIODIC_DIR_STATE_MAX; i++) {
        struct ac_periodic_dir_cursor *c = &g_periodic_dir_cursors[i];
        const struct ac_periodic_manifest *failed = NULL;

        if (!c->path || !c->pending)
            continue;
        for (m = 0; m < nmanifests; m++) {
            if (!manifests[m].read_failed || !manifests[m].dir_path)
                continue;
            if (strcmp(manifests[m].dir_path, c->path) == 0) {
                failed = &manifests[m];
                break;
            }
        }
        if (!failed) {
            c->retry_count = 0;
            c->retry_cookie = 0;
        } else {
            if (c->retry_count > 0 &&
                c->retry_cookie == failed->self_cookie)
                c->retry_count++;
            else {
                c->retry_cookie = failed->self_cookie;
                c->retry_count = 1;
            }
            if (c->retry_count <= AC_PERIODIC_READ_RETRY_LIMIT) {
                c->has_cookie = 1;
                c->cookie = c->retry_cookie;
                c->pending = 0;
                continue;
            }
            {
                char esc_path[PATH_MAX];
                size_t eoff = 0;

                esc_path[0] = '\0';
                ac_periodic_append_layer_name(esc_path, sizeof(esc_path),
                                              &eoff, failed->path);
                logmsg(LOG_WARNING, "periodic implicit-layer check: "
                       "manifest unreadable on %u consecutive passes; "
                       "skipping (coverage incomplete for this pass): %s",
                       c->retry_count, esc_path);
            }
            c->retry_count = 0;
            c->retry_cookie = 0;
            /* Resume immediately after the exhausted entry, not after
             * the whole staged window: a later entry that also failed
             * this pass must still be retried, not wait for a wrap. */
            c->has_cookie = 1;
            c->cookie = failed->next_cookie;
            c->pending = 0;
            continue;
        }
        if (c->pending == 2) {
            c->has_cookie = 1;
            c->cookie = c->pending_cookie;
        } else {
            c->has_cookie = 0;
            c->cookie = 0;
        }
        c->pending = 0;
    }
}

/* Drop staged positions without applying them (the pass was
 * inconclusive or failed before parsing).  The next pass re-enumerates
 * the same window. */
static void ac_periodic_discard_dir_cursors(void)
{
    unsigned int i;

    for (i = 0; i < AC_PERIODIC_DIR_STATE_MAX; i++)
        g_periodic_dir_cursors[i].pending = 0;
}

/* Bounded per-directory index of stored manifest basenames.  A
 * resumed scan whose saved cookie was invalidated (an entry before the
 * saved position disappeared) wraps through the directory and can
 * revisit an entry stored on the first leg; without this check the
 * same path would be merged twice, double-counting its layers and
 * potentially faking baseline growth.  At most
 * AC_PERIODIC_PER_DIR_STORE names are inserted, so 1024 open-addressed
 * slots keep lookups O(1) and the table cannot fill. */
#define AC_PERIODIC_SEEN_INDEX_SLOTS 1024U
struct ac_periodic_seen_index {
    const char *slots[AC_PERIODIC_SEEN_INDEX_SLOTS];
};

static unsigned int ac_periodic_name_hash(const char *name)
{
    unsigned int h = 2166136261u;

    while (*name) {
        h ^= (unsigned char)*name++;
        h *= 16777619u;
    }
    return h;
}

static const char *ac_periodic_seen_lookup(
    const struct ac_periodic_seen_index *index, const char *name)
{
    unsigned int slot = ac_periodic_name_hash(name) &
                        (AC_PERIODIC_SEEN_INDEX_SLOTS - 1);
    unsigned int probes;

    for (probes = 0; probes < AC_PERIODIC_SEEN_INDEX_SLOTS; probes++) {
        const char *entry = index->slots[slot];

        if (!entry)
            return NULL;
        if (strcmp(entry, name) == 0)
            return entry;
        slot = (slot + 1) & (AC_PERIODIC_SEEN_INDEX_SLOTS - 1);
    }
    return NULL;
}

static int ac_periodic_seen_insert(struct ac_periodic_seen_index *index,
                                   const char *name)
{
    unsigned int slot = ac_periodic_name_hash(name) &
                        (AC_PERIODIC_SEEN_INDEX_SLOTS - 1);
    unsigned int probes;

    for (probes = 0; probes < AC_PERIODIC_SEEN_INDEX_SLOTS; probes++) {
        const char *entry = index->slots[slot];

        if (!entry) {
            index->slots[slot] = name;
            return 0;
        }
        if (strcmp(entry, name) == 0)
            return 0;
        slot = (slot + 1) & (AC_PERIODIC_SEEN_INDEX_SLOTS - 1);
    }
    return -1;
}

/* Enumerate .json manifests across all directories, visiting at most
 * AC_PERIODIC_ENUM_BUDGET readdir entries per directory this pass,
 * counting every .json entry seen (the flood signal; a lower bound
 * when partial_scan is set) while storing at most
 * AC_PERIODIC_PER_DIR_STORE paths per directory and merging
 * round-robin up to AC_PERIODIC_MAX_MANIFESTS examined this pass.
 * Each directory's saved cursor is staged to advance only past the
 * entries it actually supplied this pass (or past the entries visited
 * when it supplied none), and the caller commits the staged positions
 * after parsing succeeds, so every manifest in a stable directory
 * reaches the parser eventually without rereading the whole directory
 * each pass and a failed pass retries its slice.
 * Returns 0 (possibly with zero manifests) or -1 on ENOMEM.
 * Caller frees manifest paths, the array, and infos. */
static int ac_periodic_enumerate_manifests(
    const struct ac_periodic_dir_spec *specs, unsigned int nspec,
    struct ac_periodic_manifest **out_manifests, unsigned int *out_count,
    struct ac_periodic_dir_info **out_infos)
{
    struct ac_periodic_dir_info *infos;
    struct ac_periodic_stored_manifest **stored;
    struct ac_periodic_seen_index **seen_index;
    struct ac_periodic_dir_cursor **dir_cursors;
    unsigned int *stored_counts, *cursors;
    struct ac_periodic_manifest *merged = NULL;
    struct ac_periodic_identity {
        unsigned int index;
        dev_t dev;
        ino_t ino;
        int valid;
    } *selected_ids = NULL;
    long *last_cookies;
    int *have_last_cookie;
    unsigned int i, taken = 0, nprim = 0, stored_total = 0, cap;
    int saved = 0;

    *out_manifests = NULL;
    *out_count = 0;
    *out_infos = NULL;
    infos = calloc(nspec ? nspec : 1, sizeof(*infos));
    stored = calloc(nspec ? nspec : 1, sizeof(*stored));
    seen_index = calloc(nspec ? nspec : 1, sizeof(*seen_index));
    dir_cursors = calloc(nspec ? nspec : 1, sizeof(*dir_cursors));
    stored_counts = calloc(nspec ? nspec : 1, sizeof(*stored_counts));
    cursors = calloc(nspec ? nspec : 1, sizeof(*cursors));
    last_cookies = calloc(nspec ? nspec : 1, sizeof(*last_cookies));
    have_last_cookie = calloc(nspec ? nspec : 1, sizeof(*have_last_cookie));
    if (!infos || !stored || !seen_index || !dir_cursors ||
        !stored_counts || !cursors || !last_cookies || !have_last_cookie) {
        saved = ENOMEM;
        goto fail;
    }
    for (i = 0; i < nspec; i++) {
        DIR *d;
        struct dirent *de;
        struct ac_periodic_dir_cursor *cursor;
        int start_mid, wrapped = 0, scan_done = 0;
        unsigned int visits = 0, pre_wrap_visits = 0;
        long start_cookie = 0, last_visited_cookie = 0;
        long cur_cookie = 0;
        int have_last_visited = 0;

        d = opendir(specs[i].dir);
        if (!d) {
            /* Absent is the common case; any other failure means this
             * directory was not observed, which must not look like an
             * empty one to the baseline gate. */
            if (errno != ENOENT && errno != ENOTDIR)
                infos[i].io_failed = 1;
            continue;
        }
        cursor = ac_periodic_dir_cursor_get(specs[i].dir);
        if (!cursor) {
            saved = errno ? errno : ENOMEM;
            closedir(d);
            goto fail;
        }
        dir_cursors[i] = cursor;
        cursor->pending = 0;    /* stage fresh positions for this pass */
        stored[i] = calloc(AC_PERIODIC_PER_DIR_STORE,
                           sizeof(*stored[i]));
        seen_index[i] = calloc(1, sizeof(*seen_index[i]));
        if (!stored[i] || !seen_index[i]) {
            saved = ENOMEM;
            closedir(d);
            goto fail;
        }
        start_mid = cursor->has_cookie;
        if (start_mid) {
            start_cookie = cursor->cookie;
            seekdir(d, start_cookie);
            cur_cookie = start_cookie;
        } else {
            rewinddir(d);
            cur_cookie = 0;
        }
        for (;;) {
            size_t namelen;
            long self_cookie;

            if (visits >= AC_PERIODIC_ENUM_BUDGET)
                break;      /* budget spent: stop before another visit */
            errno = 0;
            de = readdir(d);
            if (!de) {
                if (errno != 0) {
                    infos[i].io_failed = 1;     /* truncated listing */
                    break;
                }
                if (!start_mid) {
                    scan_done = 1;  /* beginning to EOF: full traversal */
                    break;
                }
                if (wrapped) {
                    /* Directory changed under us (or the saved cookie
                     * is no longer revisited).  Only exact when the
                     * first leg was empty, i.e. the scan covered the
                     * directory once from the beginning. */
                    if (pre_wrap_visits == 0)
                        scan_done = 1;
                    break;
                }
                rewinddir(d);
                wrapped = 1;
                pre_wrap_visits = visits;
                cur_cookie = 0;
                continue;
            }
            visits++;
            /* Position at this entry (for retrying a failed read) is
             * where the previous step left the stream; after readdir,
             * telldir() is the position of the next entry. */
            self_cookie = cur_cookie;
            last_visited_cookie = telldir(d);
            cur_cookie = last_visited_cookie;
            have_last_visited = 1;
            namelen = strlen(de->d_name);
            if (namelen >= 5 &&
                strcmp(de->d_name + namelen - 5, ".json") == 0 &&
                !ac_periodic_seen_lookup(seen_index[i], de->d_name)) {
                infos[i].total_json++;
                if (stored_counts[i] < AC_PERIODIC_PER_DIR_STORE) {
                    char path[PATH_MAX];
                    char *copy;

                    if (snprintf(path, sizeof(path), "%s/%s", specs[i].dir,
                                 de->d_name) < (int)sizeof(path)) {
                        copy = strdup(path);
                        if (!copy) {
                            /* Allocation failure, not a capacity
                             * limit: report ENOMEM instead of
                             * silently dropping a manifest. */
                            saved = ENOMEM;
                            closedir(d);
                            goto fail;
                        }
                        if (ac_periodic_seen_insert(
                                seen_index[i],
                                copy + strlen(specs[i].dir) + 1) < 0) {
                            free(copy);
                            saved = ENOMEM;
                            closedir(d);
                            goto fail;
                        }
                        stored[i][stored_counts[i]].path = copy;
                        stored[i][stored_counts[i]].self_cookie = self_cookie;
                        stored[i][stored_counts[i]].next_cookie =
                            last_visited_cookie;
                        stored_counts[i]++;
                    }
                }
            }
            if (wrapped) {
                long cur = telldir(d);

                if (cur == start_cookie) {
                    scan_done = 1;  /* full circle back to start */
                    break;
                }
            }
        }
        closedir(d);
        if (!scan_done)
            infos[i].partial_scan = 1;
        infos[i].flood =
            infos[i].total_json > AC_PERIODIC_FLOOD_DIR_THRESHOLD;
        stored_total += stored_counts[i];
        /* Default resume point when this directory supplies nothing
         * this pass: past what was actually visited, so a run of
         * non-manifest entries cannot pin the cursor forever (a
         * completed traversal restarts at the beginning instead).
         * The merge loop below overrides this when entries were
         * actually supplied. */
        if (scan_done) {
            cursor->pending = 1;
            cursor->pending_cookie = 0;
        } else if (have_last_visited) {
            cursor->pending = 2;
            cursor->pending_cookie = last_visited_cookie;
        }
    }
    cap = stored_total < AC_PERIODIC_MAX_MANIFESTS
              ? stored_total : AC_PERIODIC_MAX_MANIFESTS;
    merged = calloc(stored_total ? stored_total : 1, sizeof(*merged));
    selected_ids = calloc(cap ? cap : 1, sizeof(*selected_ids));
    if (!merged || !selected_ids) {
        saved = ENOMEM;
        goto fail;
    }
    /* Round-robin merge of candidates, each directory starting at the
     * head of its freshly scanned list.  Selection slots count distinct
     * physical manifests: a repeated inode from another directory spec
     * becomes an alias carrying that spec's owner/cursor metadata, so
     * duplicate symlinked directories neither consume the shared pass
     * budget nor cause the manifest to be parsed twice.  After the
     * merge each directory's saved cursor is moved to just after the
     * last entry it actually supplied, so entries not selected this
     * pass are re-read next pass rather than skipped. */
    while (1) {
        int progressed = 0;

        for (i = 0; i < nspec; i++) {
            unsigned int idx;
            unsigned int dup = UINT_MAX;
            struct stat st;
            int have_id = 0, skip = 0;
            char *path;

            if (cursors[i] >= stored_counts[i])
                continue;
            idx = cursors[i];
            path = stored[i][idx].path;
            if (stat(path, &st) != 0) {
                /* Identity could not be established: admitting this as a
                 * primary would let a later spelling of the same inode be
                 * counted again.  Keep coverage incomplete and move past
                 * it instead of pinning this directory's window. */
                infos[i].io_failed = 1;
                skip = 1;
            } else if (!S_ISREG(st.st_mode)) {
                /* Not a manifest: never admitted as a primary (with no
                 * identity a later hardlink replacement would be parsed
                 * twice), but observed so a permanent FIFO or socket
                 * cannot keep this directory incomplete forever. */
                skip = 1;
            } else if (g_privsep_state_cur_fd >= 0 &&
                       g_privsep_state_id_valid &&
                       st.st_dev == g_privsep_state_dev &&
                       st.st_ino == g_privsep_state_ino) {
                /* The daemon's own policy record: opening it as a
                 * manifest and closing it would drop the freshness lock. */
                skip = 1;
            } else {
                unsigned int p;

                have_id = 1;
                for (p = 0; p < nprim; p++) {
                    if (selected_ids[p].valid &&
                        selected_ids[p].dev == st.st_dev &&
                        selected_ids[p].ino == st.st_ino) {
                        dup = selected_ids[p].index;
                        break;
                    }
                }
            }
            if (skip) {
                /* Observed for coverage (a permanent FIFO must not block
                 * completeness) but never handed to the parser. */
                infos[i].taken++;
                infos[i].skipped++;
                last_cookies[i] = stored[i][idx].next_cookie;
                have_last_cookie[i] = 1;
                cursors[i]++;
                free(path);
                stored[i][idx].path = NULL;
                progressed = 1;
                continue;
            }
            /* The pass bound limits distinct physical manifests, not
             * aliases of ones already selected: once it is reached,
             * keep attaching aliases (with their owners and cursors)
             * and leave genuinely new manifests for the next pass. */
            if (dup == UINT_MAX && nprim >= cap)
                continue;
            cursors[i]++;
            merged[taken].path = path;
            merged[taken].dir_path = specs[i].dir;
            merged[taken].owner_home = specs[i].owner_home;
            merged[taken].dir = i;
            merged[taken].self_cookie = stored[i][idx].self_cookie;
            merged[taken].next_cookie = stored[i][idx].next_cookie;
            merged[taken].has_identity = have_id;
            if (have_id) {
                merged[taken].identity_dev = st.st_dev;
                merged[taken].identity_ino = st.st_ino;
            }
            if (dup != UINT_MAX) {
                merged[taken].alias_of = dup + 1;
                ac_periodic_manifest_add_owner(&merged[dup],
                                               specs[i].owner_home);
            } else {
                ac_periodic_manifest_add_owner(&merged[taken],
                                               specs[i].owner_home);
                if (have_id) {
                    selected_ids[nprim].index = taken;
                    selected_ids[nprim].dev = st.st_dev;
                    selected_ids[nprim].ino = st.st_ino;
                    selected_ids[nprim].valid = 1;
                }
                nprim++;
            }
            infos[i].taken++;
            last_cookies[i] = stored[i][idx].next_cookie;
            have_last_cookie[i] = 1;
            stored[i][idx].path = NULL; /* transferred to merged */
            taken++;
            progressed = 1;
        }
        if (!progressed)
            break;
    }
    for (i = 0; i < nspec; i++) {
        if (!dir_cursors[i])
            continue;
        if (!infos[i].io_failed && !infos[i].partial_scan &&
            infos[i].taken == infos[i].total_json &&
            infos[i].taken == stored_counts[i]) {
            /* Whole directory traversed and every manifest selected:
             * a complete directory can restart from the beginning. */
            dir_cursors[i]->pending = 1;
            dir_cursors[i]->pending_cookie = 0;
        } else if (have_last_cookie[i]) {
            /* Resume after the last entry consumed (supplied or skipped). */
            dir_cursors[i]->pending = 2;
            dir_cursors[i]->pending_cookie = last_cookies[i];
        }
    }
    for (i = 0; i < nspec; i++) {
        unsigned int k;

        for (k = 0; k < stored_counts[i]; k++)
            free(stored[i][k].path);
        free(stored[i]);
        free(seen_index[i]);
    }
    free(stored);
    free(seen_index);
    free(dir_cursors);
    free(stored_counts);
    free(cursors);
    free(last_cookies);
    free(have_last_cookie);
    free(selected_ids);
    *out_manifests = merged;
    *out_count = taken;
    *out_infos = infos;
    return 0;

fail:
    if (stored) {
        for (i = 0; i < nspec; i++) {
            unsigned int k;

            if (!stored[i])
                continue;
            for (k = 0; k < stored_counts[i]; k++)
                free(stored[i][k].path);
            free(stored[i]);
        }
    }
    if (seen_index) {
        for (i = 0; i < nspec; i++)
            free(seen_index[i]);
    }
    free(stored);
    free(seen_index);
    free(dir_cursors);
    free(stored_counts);
    free(cursors);
    free(last_cookies);
    free(have_last_cookie);
    free(selected_ids);
    free(merged);
    free(infos);
    errno = saved ? saved : ENOMEM;
    return -1;
}

/* Open one manifest under exactly the single-shot scan's rules
 * (ac_open_regular follow + regular-file gate).  Returns the descriptor,
 * or -1 when this path contributes nothing; *hard_out distinguishes a
 * failure that must leave coverage incomplete from a vanished,
 * non-regular or empty entry.  *open_errno_out carries the open error
 * for the group logic (a magic link is a deliberate refusal, not a
 * vanished file). */
static int ac_periodic_open_manifest(const char *path, dev_t *dev_out,
                                     ino_t *ino_out, int *open_errno_out,
                                     int *hard_out)
{
    int fd = ac_open_regular(AT_FDCWD, path, O_RDONLY, AC_OPEN_FOLLOW);
    struct stat st;

    *dev_out = (dev_t)-1;
    *ino_out = (ino_t)-1;
    *open_errno_out = 0;
    *hard_out = 0;
    if (fd < 0) {
        int open_errno = errno;

        *open_errno_out = open_errno;
        if (open_errno == ENOENT || open_errno == ENOTDIR ||
            open_errno == ELOOP || open_errno == EINVAL)
            return -1;
        *hard_out = 1;
        return -1;
    }
    if (fstat(fd, &st) < 0) {
        int saved = errno;

        close(fd);
        errno = saved;
        *hard_out = 1;
        return -1;
    }
    /* A manifest path can be an ordinary symlink to the daemon's own
     * published state record.  Reading it is harmless, but closing any
     * descriptor for that inode releases the process-owned freshness
     * lock, so refuse it and make sure the lock is held. */
    if (g_privsep_state_cur_fd >= 0 && g_privsep_state_id_valid &&
        st.st_dev == g_privsep_state_dev &&
        st.st_ino == g_privsep_state_ino) {
        close(fd);
        ac_privsep_state_reassert_lock();
        return -1;
    }
    *dev_out = st.st_dev;
    *ino_out = st.st_ino;
    return fd;
}

/* Read one opened manifest, closing fd.  Returns 1 when usable content
 * was read, 0 for an empty file, or -1 on a read error. */
static int ac_periodic_read_fd(int fd, char *buf, size_t *len_out,
                               int *truncated_out)
{
    size_t used = 0;
    int truncated = 0;

    *truncated_out = 0;
    /* Accumulate until true EOF or the byte cap: a positive short read
     * is not EOF, and treating it as one would mark a manifest complete
     * from a prefix the parser never saw. */
    for (;;) {
        ssize_t n;

        if (used == AC_MANIFEST_MAX_BYTES - 1) {
            char extra;
            ssize_t extra_n;

            do {
                extra_n = read(fd, &extra, 1);
            } while (extra_n < 0 && errno == EINTR);
            if (extra_n > 0) {
                truncated = 1;
            } else if (extra_n < 0) {
                /* The probe itself failed: that is not EOF, so the
                 * manifest was not fully read.  Report it so the caller
                 * marks the directory incomplete instead of treating a
                 * failed probe as a clean end of data. */
                int saved = errno;

                close(fd);
                errno = saved;
                return -1;
            }
            break;
        }
        n = read(fd, buf + used, AC_MANIFEST_MAX_BYTES - 1 - used);
        if (n < 0) {
            int saved;

            if (errno == EINTR)
                continue;
            saved = errno;
            close(fd);
            errno = saved;
            return -1;
        }
        if (n == 0)
            break;      /* true EOF: the file is complete */
        used += (size_t)n;
    }
    close(fd);
    if (used == 0)
        return 0;
    buf[used] = '\0';
    *len_out = used;
    *truncated_out = truncated;
    return 1;
}

/* Path-level wrapper kept for callers (and tests) that do not need the
 * group logic. */
__attribute__((unused))
static int ac_periodic_read_manifest(const char *path, char *buf,
                                     size_t *len_out, int *truncated_out,
                                     dev_t *dev_out, ino_t *ino_out,
                                     int *open_errno_out)
{
    dev_t dev;
    ino_t ino;
    int open_errno = 0, hard = 0;
    int fd = ac_periodic_open_manifest(path, &dev, &ino, &open_errno, &hard);

    if (dev_out)
        *dev_out = dev;
    if (ino_out)
        *ino_out = ino;
    if (open_errno_out)
        *open_errno_out = open_errno;
    if (fd < 0)
        return hard ? -1 : 0;
    return ac_periodic_read_fd(fd, buf, len_out, truncated_out);
}

struct ac_periodic_parsed {
    struct ac_implicit_layer *layers;
    int *owners;
    unsigned int count;
};

static void ac_periodic_parsed_free(struct ac_periodic_parsed *p)
{
    free(p->layers);
    free(p->owners);
    p->layers = NULL;
    p->owners = NULL;
    p->count = 0;
}

static int ac_periodic_parsed_append(struct ac_periodic_parsed *p,
                                     unsigned int *cap,
                                     const struct ac_implicit_layer *layer,
                                     int owner_home)
{
    if (p->count >= *cap) {
        unsigned int ncap = *cap ? *cap * 2 : 16;
        struct ac_implicit_layer *nl;
        int *no;

        if (ncap < p->count + 1)
            ncap = p->count + 1;
        nl = realloc(p->layers, (size_t)ncap * sizeof(*nl));
        if (!nl)
            return -2;
        p->layers = nl;
        no = realloc(p->owners, (size_t)ncap * sizeof(*no));
        if (!no)
            return -2;
        p->owners = no;
        *cap = ncap;
    }
    p->layers[p->count] = *layer;
    p->owners[p->count] = owner_home;
    p->count++;
    return 0;
}

/* Append one parsed primary manifest once per distinct applicable
 * owner.  A system copy applies once to every target (owner -1); a
 * home-only primary reaches each associated home without duplicating
 * the observation for any one target.  Manifests built directly by
 * tests without enumeration keep using owner_home. */
static int ac_periodic_parsed_append_owners(
    struct ac_periodic_parsed *p, unsigned int *cap,
    const struct ac_implicit_layer *layer,
    const struct ac_periodic_manifest *m)
{
    unsigned int k;

    if (m->owner_system)
        return ac_periodic_parsed_append(p, cap, layer, -1) < 0 ? -2 : 0;
    if (m->owner_mask) {
        for (k = 0; k < AC_MAX_PROTS; k++) {
            if (!(m->owner_mask & ((uint64_t)1 << k)))
                continue;
            if (ac_periodic_parsed_append(p, cap, layer, (int)k) < 0)
                return -2;
        }
        return 0;
    }
    return ac_periodic_parsed_append(p, cap, layer, m->owner_home) < 0
               ? -2 : 0;
}

/* Mark every entry naming one physical manifest (the primary and its
 * aliases) as not observed this pass, so each associated directory stays
 * incomplete and retries from its own cursor position. */
static void ac_periodic_mark_identity_group(
    struct ac_periodic_manifest *manifests, unsigned int nmanifests,
    unsigned int primary, int read_failed)
{
    unsigned int i;

    manifests[primary].io_failed = 1;
    if (read_failed)
        manifests[primary].read_failed = 1;
    for (i = 0; i < nmanifests; i++) {
        if (manifests[i].alias_of != primary + 1)
            continue;
        manifests[i].io_failed = 1;
        if (read_failed)
            manifests[i].read_failed = 1;
    }
}

/* Open and validate every spelling that contributed to one selected
 * manifest before accepting the shared result.  Each spelling is
 * checked against the identity recorded at selection: a replaced or
 * unreadable spelling withholds its owner association and leaves its
 * own directory incomplete, while the content is read once through the
 * first spelling that still identifies the manifest. */
static int ac_periodic_read_primary(
    struct ac_periodic_manifest *manifests, unsigned int nmanifests,
    unsigned int primary, char *buf, size_t *len_out, int *truncated_out)
{
    unsigned int i;
    uint64_t mask = 0;
    int system = 0, hard = 0, kept = -1;
    int rd;

    for (i = 0; i < nmanifests; i++) {
        struct ac_periodic_manifest *m;
        dev_t dev;
        ino_t ino;
        int open_errno = 0, this_hard = 0;
        int fd;

        if (i == primary)
            m = &manifests[primary];
        else if (manifests[i].alias_of == primary + 1)
            m = &manifests[i];
        else
            continue;
        fd = ac_periodic_open_manifest(m->path, &dev, &ino, &open_errno,
                                       &this_hard);
        if (fd < 0) {
            if (this_hard) {
                /* Unreadable: this spelling cannot supply the
                 * selection, so its directory is incomplete. */
                m->io_failed = 1;
                m->read_failed = 1;
                hard = 1;
            } else if (open_errno == ELOOP && m->has_identity) {
                /* A magic link is refused by policy, not retried; if no
                 * other spelling can supply the manifest, the group is
                 * marked incomplete below. */
                hard = 1;
            }
            continue;
        }
        if (m->has_identity &&
            (dev != m->identity_dev || ino != m->identity_ino)) {
            /* Replaced after selection: withhold its owner association
             * and leave its directory incomplete. */
            m->io_failed = 1;
            m->read_failed = 1;
            close(fd);
            hard = 1;
            continue;
        }
        if (m->owner_home < 0)
            system = 1;
        else if (m->owner_home < AC_MAX_PROTS)
            mask |= (uint64_t)1 << (unsigned int)m->owner_home;
        if (kept < 0)
            kept = fd;
        else
            close(fd);
    }
    if (kept < 0) {
        if (hard)
            ac_periodic_mark_identity_group(manifests, nmanifests,
                                            primary, 1);
        return 0;
    }
    /* Keep only the associations whose spelling still identifies the
     * selected manifest when the result is accepted. */
    manifests[primary].owner_mask = mask;
    manifests[primary].owner_system = system;
    rd = ac_periodic_read_fd(kept, buf, len_out, truncated_out);
    if (rd < 0)
        ac_periodic_mark_identity_group(manifests, nmanifests, primary, 1);
    else if (*truncated_out)
        ac_periodic_mark_identity_group(manifests, nmanifests, primary, 0);
    return rd;
}

/* Parse every enumerated manifest once, in batches of
 * AC_VKLAYER_BATCH_MAX_ITEMS.  Returns 0 on success, -1 on a worker
 * failure (split mode only; errno preserved), -2 on ENOMEM, or -3 when
 * shutdown was requested between batches (no new batch was started;
 * the caller discards staged cursors without counting a worker
 * failure or starting monolithic fallback).
 * Manifests that are gone, are not regular files, or are empty are
 * skipped as in the directory scan this replaces; one that failed for
 * any other reason also gets io_failed set, so the caller does not
 * treat its directory as fully observed.  *exchanged_out (when
 * non-NULL) is set to 1 only if at least one real worker exchange
 * completed: a pass with nothing readable, or with every batch
 * skipped, is "success" in the sense that it has nothing to report,
 * but proves nothing about the worker. */
static int ac_periodic_parse_manifests(
    struct ac_periodic_manifest *manifests, unsigned int nmanifests,
    int use_split, struct ac_periodic_parsed *out, int *exchanged_out)
{
    unsigned int cap = 0, pos = 0;
    unsigned int capped_no_obs = 0, capped_obs = 0;

    if (exchanged_out)
        *exchanged_out = 0;
    memset(out, 0, sizeof(*out));
    while (pos < nmanifests) {
        if (g_stop)
            return -3;
        if (use_split) {
            struct ac_vklayer_batch_item items[AC_VKLAYER_BATCH_MAX_ITEMS];
            static struct ac_vklayer_batch_result results[AC_VKLAYER_BATCH_MAX_ITEMS];
            unsigned int item_manifest[AC_VKLAYER_BATCH_MAX_ITEMS];
            char *bufs[AC_VKLAYER_BATCH_MAX_ITEMS];
            unsigned int nitems = 0, i;
            int rc;

            memset(bufs, 0, sizeof(bufs));
            while (nitems < AC_VKLAYER_BATCH_MAX_ITEMS &&
                   pos < nmanifests) {
                unsigned int mi = pos++;
                char *buf;
                size_t len;
                int truncated;

                if (manifests[mi].alias_of)
                    continue;
                buf = malloc(AC_MANIFEST_MAX_BYTES + 1);
                if (!buf) {
                    unsigned int k;

                    for (k = 0; k < nitems; k++)
                        free(bufs[k]);
                    return -2;
                }
                {
                    int rd = ac_periodic_read_primary(
                        manifests, nmanifests, mi, buf, &len, &truncated);

                    if (rd <= 0) {
                        free(buf);
                        continue;
                    }
                }
                /* Cut at the byte cap: a reliable prefix result may
                 * still be posted, but the manifest as a whole was not
                 * observed, so the directory is not complete. */
                if (truncated)
                    ac_periodic_mark_identity_group(manifests, nmanifests,
                                                    mi, 0);
                bufs[nitems] = buf;
                items[nitems].json = buf;
                items[nitems].len = (uint32_t)len;
                items[nitems].truncated = (uint32_t)truncated;
                item_manifest[nitems] = mi;
                nitems++;
            }
            if (nitems == 0)
                continue;
            /* A SIGTERM arriving while this batch's manifests were read
             * must not start another worker exchange: free the prepared
             * buffers and report the pass as cancelled. */
            if (g_stop) {
                unsigned int k;

                for (k = 0; k < nitems; k++)
                    free(bufs[k]);
                return -3;
            }
            rc = ac_vklayer_worker_batch_scan(items, nitems, results);
            {
                int saved = errno;
                unsigned int k;

                for (k = 0; k < nitems; k++)
                    free(bufs[k]);
                if (rc < 0) {
                    errno = saved;
                    return -1;
                }
            }
            /* The worker really processed a batch: this pass can
             * prove something about its availability. */
            if (exchanged_out)
                *exchanged_out = 1;
            for (i = 0; i < nitems; i++) {
                if (results[i].status == -1) {
                    errno = EIO;
                    return -1;
                }
                if (results[i].status == 1) {
                    struct ac_implicit_layer layer = results[i].layer;

                    if (items[i].truncated) {
                        layer.flags |= AC_LAYER_OBSERVATION_PARTIAL;
                        capped_obs++;
                    }
                    if (ac_periodic_parsed_append_owners(
                            out, &cap, &layer,
                            &manifests[item_manifest[i]]) < 0)
                        return -2;
                } else if (items[i].truncated) {
                    capped_no_obs++;
                }
            }
        } else {
            unsigned int processed = 0;

            while (processed < AC_VKLAYER_BATCH_MAX_ITEMS &&
                   pos < nmanifests) {
                unsigned int mi = pos++;
                char *buf;
                struct ac_implicit_layer layer;
                size_t len;
                int truncated, rd;

                if (manifests[mi].alias_of)
                    continue;
                processed++;
                buf = malloc(AC_MANIFEST_MAX_BYTES + 1);
                if (!buf)
                    return -2;
                rd = ac_periodic_read_primary(manifests, nmanifests, mi,
                                               buf, &len, &truncated);
                if (rd <= 0) {
                    free(buf);
                    continue;
                }
                /* Cut at the byte cap (see the split path above): keep
                 * any reliable prefix result, but do not count the
                 * manifest as fully observed. */
                if (truncated)
                    ac_periodic_mark_identity_group(manifests, nmanifests,
                                                    mi, 0);
                if (ac_layer_from_manifest_monolithic(buf, len, &layer)) {
                    if (truncated) {
                        layer.flags |= AC_LAYER_OBSERVATION_PARTIAL;
                        capped_obs++;
                    }
                    if (ac_periodic_parsed_append_owners(
                            out, &cap, &layer, &manifests[mi]) < 0) {
                        free(buf);
                        return -2;
                    }
                } else if (truncated) {
                    capped_no_obs++;
                }
                free(buf);
            }
        }
    }
    if (capped_no_obs > 0 || capped_obs > 0)
        logmsg(LOG_WARNING, "periodic implicit-layer check: %u byte-capped "
               "manifest(s) for this pass (%u kept a partial classification, "
               "%u produced no observation); coverage incomplete and a "
               "partial classification cannot prove growth",
               capped_no_obs + capped_obs, capped_obs, capped_no_obs);
    return 0;
}

/* Clear per-manifest read marks left by an earlier parse attempt, so
 * the coverage gate reflects the attempt that produced this pass's
 * result (a manifest the first attempt failed on may read cleanly in
 * the fallback).  Directory-enumeration errors live in
 * ac_periodic_dir_info and are deliberately untouched. */
static void ac_periodic_clear_read_marks(struct ac_periodic_manifest *m,
                                         unsigned int n)
{
    unsigned int i;

    for (i = 0; i < n; i++) {
        m[i].io_failed = 0;
        m[i].read_failed = 0;
    }
}

static void ac_periodic_implicit_pass(const struct ac_prot_list *pl)
{
    /* AC_MAX_PROTS * PATH_MAX is too large for the stack; heap it and
     * release it on every exit path (see `out:`). */
    char (*homes)[PATH_MAX] = NULL;
    int pid_home[AC_MAX_PROTS];
    unsigned long long pid_start[AC_MAX_PROTS];
    uid_t pid_uid[AC_MAX_PROTS];
    int pid_uid_known[AC_MAX_PROTS];
    int home_complete[AC_MAX_PROTS];
    int sys_complete = 1;
    unsigned int nhomes = 0, i;
    struct ac_periodic_dir_spec specs[2 * AC_MAX_PROTS + 4];
    unsigned int nspec = 0;
    struct ac_periodic_manifest *manifests = NULL;
    struct ac_periodic_dir_info *infos = NULL;
    unsigned int nmanifests = 0, total_present = 0, observed_skips = 0;
    unsigned int npids, first_pid, turn;
    struct ac_periodic_parsed parsed;
    struct ac_implicit_layer *filter_buf = NULL;
    int want_split, required, parse_rc;
    int parsed_via_worker = 0;
    int any_partial = 0;

    memset(&parsed, 0, sizeof(parsed));
    /* Retry a publication that failed on an earlier pass (transient
     * write error): the in-memory recovery is already intact, only the
     * on-disk record lags behind -- do not re-log the recovery. */
    if (g_privsep_state_pending)
        ac_privsep_publish_state();
    homes = calloc(AC_MAX_PROTS, sizeof(*homes));
    if (!homes) {
        logmsg(LOG_WARNING, "periodic implicit-layer pass skipped (%s)",
               strerror(ENOMEM));
        return;
    }
    for (i = 0; i < AC_MAX_PROTS; i++) {
        pid_home[i] = -1;
        pid_start[i] = 0;
        pid_uid[i] = (uid_t)-1;
        pid_uid_known[i] = 0;
        home_complete[i] = 1;
    }
    for (i = 0; i < pl->count && i < AC_MAX_PROTS; i++) {
        char home[PATH_MAX];
        unsigned long long start = 0;
        int lookup_failed = 0;
        unsigned int h;

        uid_t uid = (uid_t)-1;
        int rc_home = ac_resolve_pid_home_start_uid(
            pl->items[i].pid, home, sizeof(home), &start, &lookup_failed,
            &uid);

        if (uid != (uid_t)-1) {
            pid_uid[i] = uid;
            pid_uid_known[i] = 1;
        }
        if (rc_home != 0) {
            int e = errno;

            /* Remember the captured instance start-time even on these
             * failures so later environment reads still have to match
             * it.  EINVAL ("uid has no account/home") means there is
             * nothing per-user to check: system directories alone give
             * complete coverage.  An account-database lookup failure
             * still leaves a live, identity-confirmed target whose
             * confirmed system layers can prove growth above an existing
             * baseline; mark its home coverage incomplete (-3) so it
             * cannot establish or lower a baseline from system layers
             * alone.  A gone/replaced target or unreadable /proc entry
             * (-2) leaves the pid wholly unobserved this pass. */
            pid_start[i] = start;
            if (e != EINVAL) {
                if (lookup_failed && start != 0)
                    pid_home[i] = -3;   /* system dirs only; home incomplete */
                else
                    pid_home[i] = -2;   /* inconclusive for this pid only */
            }
            continue;
        }
        pid_start[i] = start;
        for (h = 0; h < nhomes; h++)
            if (strcmp(homes[h], home) == 0)
                break;
        if (h == nhomes && nhomes < AC_MAX_PROTS) {
            snprintf(homes[nhomes], sizeof(homes[nhomes]), "%s", home);
            h = nhomes++;
        }
        pid_home[i] = (h < AC_MAX_PROTS) ? (int)h : -1;
    }
    for (i = 0; i < nhomes; i++) {
        const char *suffixes[2] = { "/.config/vulkan/implicit_layer.d",
                                    "/.local/share/vulkan/implicit_layer.d" };
        unsigned int s;

        for (s = 0; s < 2; s++) {
            char *dir = NULL;
            size_t need = strlen(homes[i]) + strlen(suffixes[s]) + 1;

            dir = malloc(need);
            if (!dir) {
                /* A silently omitted directory would produce a partial
                 * layer count and could overwrite the affected
                 * process's baseline; skip the whole pass instead
                 * (baselines untouched, retried next interval). */
                logmsg(LOG_WARNING, "periodic implicit-layer pass "
                       "skipped (%s)", strerror(ENOMEM));
                goto out;
            }
            snprintf(dir, need, "%s%s", homes[i], suffixes[s]);
            specs[nspec].dir = dir;
            specs[nspec].owner_home = (int)i;
            specs[nspec].owned = 1;
            nspec++;
        }
    }
    {
        static const char *const system_dirs[] = {
            "/etc/vulkan/implicit_layer.d",
            "/usr/local/etc/vulkan/implicit_layer.d",
            "/usr/share/vulkan/implicit_layer.d",
            "/usr/local/share/vulkan/implicit_layer.d",
        };
        unsigned int s;

        for (s = 0; s < sizeof(system_dirs) / sizeof(system_dirs[0]); s++) {
            specs[nspec].dir = system_dirs[s];
            specs[nspec].owner_home = -1;
            specs[nspec].owned = 0;
            nspec++;
        }
    }
    if (ac_periodic_enumerate_manifests(specs, nspec, &manifests,
                                        &nmanifests, &infos) < 0) {
        logmsg(LOG_WARNING, "privsep: periodic implicit-layer pass "
               "skipped (manifest enumeration: %s)", strerror(errno));
        goto out;
    }
    /* Flood findings are ordinary periodic findings: same
     * LOG_WARNING channel as the unknown-layer and excess findings
     * below (logmsg prints LOG_WARNING unconditionally, verbose or
     * not) -- never a debug-only note. */
    for (i = 0; i < nspec; i++) {
        total_present += infos[i].total_json;
        observed_skips += infos[i].skipped;
        if (infos[i].io_failed) {
            any_partial = 1;
            logmsg(LOG_WARNING, "periodic implicit-layer check: "
                   "directory listing failed in %s; at least %u "
                   "manifest(s) present, resuming next pass (directory "
                   "not fully examined this pass)",
                   specs[i].dir, infos[i].total_json);
        } else if (infos[i].partial_scan) {
            any_partial = 1;
            logmsg(LOG_WARNING, "periodic implicit-layer check: directory "
                   "scan budget reached in %s; at least %u manifest(s) "
                   "present, resuming next pass (directory not fully "
                   "examined this pass)",
                   specs[i].dir, infos[i].total_json);
        }
        if (infos[i].flood)
            logmsg(LOG_WARNING, "periodic implicit-layer check: flood "
                   "suspected: %s%u manifests in %s; checking the rest "
                   "within this pass's bound",
                   infos[i].partial_scan ? "at least " : "",
                   infos[i].total_json, specs[i].dir);
    }
    if (total_present - observed_skips > nmanifests)
        logmsg(LOG_WARNING, "periodic implicit-layer check: %s%u manifests "
               "present but only %u selected for this pass (bound reached); "
               "the remainder was not selected this pass",
               any_partial ? "at least " : "",
               total_present - observed_skips, nmanifests);

    want_split = ac_privsep_use_worker();
    required = ac_privsep_required();
    if (want_split) {
        int before_consec = g_privsep_policy.consecutive_failures;
        int before_fallback = g_privsep_policy.fallback_active;
        int exchanged = 0;

        ac_periodic_clear_read_marks(manifests, nmanifests);
        parse_rc = ac_periodic_parse_manifests(manifests, nmanifests, 1,
                                               &parsed, &exchanged);
        if (parse_rc == 0) {
            /* A SIGTERM arriving while the final in-flight batch
             * completed must still cancel the pass: discard staged
             * cursors and leave worker policy, baselines, and
             * observations untouched. */
            if (g_stop)
                goto out;
            /* Only a pass that really exchanged with the worker can
             * prove it is healthy: an empty pass (no readable
             * manifests) must not reset the failure count or claim
             * recovery.  No-match exchanges count as exchanges. */
            if (exchanged) {
                int recovering = before_consec > 0 || before_fallback;
                int promoting =
                    g_privsep_mode == AC_PRIVSEP_MODE_UNAVAILABLE_REQUIRED;

                parsed_via_worker = 1;
                /* Release any published record lock before changing a
                 * published field, so a status read during the log/update
                 * interval falls back to its labeled local probe instead
                 * of confirming the previous policy as current. */
                if (recovering || promoting)
                    ac_privsep_state_invalidate();
                (void)ac_privsep_policy_step(&g_privsep_policy, required, 0);
                if (promoting)
                    g_privsep_mode = AC_PRIVSEP_MODE_SPLIT;
                if (recovering)
                    logmsg(LOG_INFO, "privsep: Vulkan worker recovered; "
                           "split periodic parsing restored");
                /* The startup probe may have failed transiently while
                 * AC_PRIVSEP=required cached UNAVAILABLE_REQUIRED; a
                 * real batch exchange proves split works, so promote
                 * and publish instead of leaving status on
                 * "unavailable" forever.  Update mode and counters
                 * together before the single recovery publication. */
                if (promoting)
                    logmsg(LOG_INFO, "privsep: Vulkan worker usable; "
                           "split mode restored");
                if (recovering || promoting)
                    ac_privsep_publish_state();
            }
        } else if (parse_rc == -3 || g_stop) {
            /* Shutdown between batches (or while an in-flight batch
             * was finishing): not a worker failure, no fallback. */
            goto out;
        } else if (parse_rc == -1) {
            int saved = errno;
            int action;

            /* Release the published record lock before changing policy
             * fields (count/fallback), so status cannot keep confirming
             * the old split record as current while fallback is already
             * selected. */
            ac_privsep_state_invalidate();
            action = ac_privsep_policy_step(&g_privsep_policy,
                                            required, 1);
            if (action == AC_PRIVSEP_POLICY_FALLBACK && !before_fallback)
                logmsg(LOG_ERR, "privsep: Vulkan worker failed %d "
                       "consecutive passes (%s); periodic implicit-layer "
                       "check falling back to monolithic parsing "
                       "(isolation reduced)",
                       g_privsep_policy.consecutive_failures,
                       strerror(saved));
            else
                logmsg(LOG_WARNING, "privsep: Vulkan worker batch "
                       "failed (%s); periodic implicit-layer pass %s "
                       "(consecutive failures %d)",
                       strerror(saved),
                       action == AC_PRIVSEP_POLICY_FALLBACK
                           ? "continues monolithically"
                           : "inconclusive",
                       g_privsep_policy.consecutive_failures);
            ac_privsep_publish_state();
            if (action == AC_PRIVSEP_POLICY_INCONCLUSIVE)
                goto out;   /* baselines untouched, nothing reported */
            ac_periodic_parsed_free(&parsed);
            ac_periodic_clear_read_marks(manifests, nmanifests);
            parse_rc = ac_periodic_parse_manifests(manifests, nmanifests,
                                                   0, &parsed, NULL);
            if (parse_rc == -3 || g_stop)
                goto out;
            if (parse_rc != 0) {
                logmsg(LOG_WARNING, "periodic implicit-layer check: "
                       "parse skipped (allocation failure); retrying next pass");
                goto out;
            }
        } else {
            logmsg(LOG_WARNING, "periodic implicit-layer check: "
                   "parse skipped (allocation failure); retrying next pass");
            goto out;       /* ENOMEM: retry next interval */
        }
    } else {
        ac_periodic_clear_read_marks(manifests, nmanifests);
        parse_rc = ac_periodic_parse_manifests(manifests, nmanifests, 0,
                                               &parsed, NULL);
        if (parse_rc == -3 || g_stop)
            goto out;
        if (parse_rc != 0) {
            logmsg(LOG_WARNING, "periodic implicit-layer check: "
                   "parse skipped (allocation failure); retrying next pass");
            goto out;
        }
    }

    /* Allocate the per-PID filter buffer before advancing cursors: a
     * rotating scan must not commit past observations that a later
     * per-process allocation failure would skip. */
    if (parsed.count > 0) {
        filter_buf = malloc((size_t)parsed.count * sizeof(*filter_buf));
        if (!filter_buf) {
            logmsg(LOG_WARNING, "periodic implicit-layer check: "
                   "parse skipped (allocation failure); retrying next pass");
            goto out;
        }
    }

    /* The selected slice was actually parsed (through the worker, or
     * monolithically after an approved fallback): only now may the
     * per-directory windows advance.  Any earlier failure discards the
     * staged positions at out: so the same slice is retried. */
    ac_periodic_commit_dir_cursors(manifests, nmanifests);

    /* Coverage for the baseline gate is per directory, not global: a
     * pass that capped or failed to read one flooded or broken home
     * must not stop baselines for processes whose own directories were
     * fully examined (see ac_implicit_layer_baseline_decide()).  A
     * process's observation is complete only if the system directories
     * and its own home's directories were each fully observed; a
     * manifest that failed to read marks its directory incomplete. */
    for (i = 0; i < nmanifests; i++)
        if (manifests[i].io_failed)
            infos[manifests[i].dir].io_failed = 1;
    for (i = 0; i < nspec; i++) {
        if (ac_periodic_dir_complete(&infos[i]))
            continue;
        if (specs[i].owner_home < 0)
            sys_complete = 0;
        else
            home_complete[specs[i].owner_home] = 0;
    }

    npids = pl->count < AC_MAX_PROTS ? pl->count : AC_MAX_PROTS;
    ac_env_pass_begin(AC_ENV_USER_IMPLICIT);
    first_pid = ac_env_pass_start(pl);
    for (turn = 0; turn < npids && !g_stop; turn++) {
        struct ac_implicit_layer layers[AC_MAX_IMPLICIT_LAYERS];
        int pid_complete;
        unsigned int total_active = 0, unknown = 0;
        unsigned int confirmed_unknown = 0, excess, j;
        unsigned int slot = AC_MAX_PROTS, free_slot = AC_MAX_PROTS;
        char names[AC_PERIODIC_NAMES_MAX];
        char unconfirmed_names[AC_PERIODIC_NAMES_MAX];
        size_t noff = 0, uoff = 0;
        unsigned int names_omitted = 0, unconfirmed_omitted = 0;
        int n, disable_unproven = 0;

        i = (first_pid + turn) % npids;
        names[0] = '\0';
        unconfirmed_names[0] = '\0';
        if (pid_home[i] == -2)
            continue;   /* target identity inconclusive this pass */
        {
            unsigned long long cur_start = 0;

            uid_t cur_uid = (uid_t)-1;

            if (pid_start[i] == 0 ||
                ac_proc_start_time(pl->items[i].pid, &cur_start) != 0 ||
                cur_start != pid_start[i])
                continue;   /* replaced since its home was resolved */
            /* Same instance, but a launcher can change its real uid in
             * place: results found under the old account's home must
             * not be applied to the new account. */
            if (pid_uid_known[i] &&
                (ac_proc_real_uid(pl->items[i].pid, &cur_uid) != 0 ||
                 cur_uid != pid_uid[i]))
                continue;   /* real uid changed since its home was resolved */
        }
        if (pid_home[i] == -3) {
            /* Account lookup failed: system directories were observed,
             * but the home directories were not, so this pass cannot
             * establish or lower the baseline (it can still warn on
             * confirmed system-layer growth above an existing one).
             * Say so, at a bounded rate: otherwise a persistent account
             * backend failure looks like a quiet, healthy check. */
            ac_periodic_note_home_lookup_failed(pl->items[i].pid);
            pid_complete = 0;
        } else {
            pid_complete = sys_complete &&
                           (pid_home[i] < 0 ||
                            home_complete[pid_home[i]]);
        }
        if (parsed.count > 0) {
            unsigned int nf = 0, k;

            for (k = 0; k < parsed.count; k++) {
                if (parsed.owners[k] == -1 ||
                    (pid_home[i] >= 0 &&
                     parsed.owners[k] == pid_home[i]))
                    filter_buf[nf++] = parsed.layers[k];
            }
            n = ac_filter_active_layers_counted_at(
                pl->items[i].pid, filter_buf, nf, layers,
                AC_MAX_IMPLICIT_LAYERS, &total_active, &unknown,
                &confirmed_unknown, &disable_unproven, pid_start[i]);
        } else {
            n = ac_filter_active_layers_counted_at(
                pl->items[i].pid, NULL, 0, layers,
                AC_MAX_IMPLICIT_LAYERS, &total_active, &unknown,
                &confirmed_unknown, &disable_unproven, pid_start[i]);
        }
        /* Inconclusive: the target exited or was replaced mid-scan, so
         * this observation says nothing.  Retry next interval and
         * leave the layer-count baseline untouched. */
        if (n < 0)
            continue;
        /* Shutdown stops the disable lookup, so its layers would all be
         * reported as unconfirmed. */
        if (g_stop)
            break;
        {
            unsigned long long cur_start = 0;

            uid_t cur_uid = (uid_t)-1;

            if (ac_proc_start_time(pl->items[i].pid, &cur_start) != 0 ||
                cur_start != pid_start[i])
                continue;   /* replaced while its layers were evaluated */
            if (pid_uid_known[i] &&
                (ac_proc_real_uid(pl->items[i].pid, &cur_uid) != 0 ||
                 cur_uid != pid_uid[i]))
                continue;   /* real uid changed while evaluated */
        }
        /* An unknown layer kept because its disable state could not be
         * proven still counts as observed (listed), but it must not
         * establish or lower a baseline: the unknown count is not fully
         * known.  Uncertainty confined to an allowlisted layer does not
         * set disable_unproven, so it cannot block the baseline gate. */
        if (disable_unproven)
            pid_complete = 0;
        for (j = 0; j < (unsigned int)n; j++) {
            const char *nm;

            if (ac_layer_counts_known(&layers[j]))
                continue;
            nm = layers[j].name[0] ? layers[j].name : "(unnamed)";
            if (layers[j].flags & (AC_LAYER_OBSERVATION_PARTIAL |
                                   AC_LAYER_OBSERVATION_UNCERTAIN)) {
                ac_periodic_append_layer_name_bounded(
                    unconfirmed_names, sizeof(unconfirmed_names),
                    AC_PERIODIC_NAMES_RESERVE, &uoff, nm,
                    &unconfirmed_omitted);
            } else {
                ac_periodic_append_layer_name_bounded(
                    names, sizeof(names), AC_PERIODIC_NAMES_RESERVE,
                    &noff, nm, &names_omitted);
            }
        }
        ac_periodic_append_names_omitted(names, sizeof(names), &noff,
                                         names_omitted);
        ac_periodic_append_names_omitted(
            unconfirmed_names, sizeof(unconfirmed_names), &uoff,
            unconfirmed_omitted);
        excess = total_active > (unsigned int)n
                     ? total_active - (unsigned int)n : 0;
        if (excess > 0) {
            logmsg(LOG_WARNING, "pid %d (%s): %u implicit Vulkan "
                   "layer observation(s) beyond the %d-layer listing cap are "
                   "not listed individually (some may be unconfirmed)",
                   pl->items[i].pid, pl->items[i].comm, excess,
                   AC_MAX_IMPLICIT_LAYERS);
        }
        slot = ac_implicit_layer_baseline_lookup(
            pl->items[i].pid, pid_start[i], &free_slot);
        {
            struct ac_layer_baseline_decision d =
                ac_implicit_layer_baseline_decide(
                    slot != AC_MAX_PROTS,
                    slot != AC_MAX_PROTS
                        ? g_implicit_layer_baseline[slot].count : 0,
                    unknown, confirmed_unknown, pid_complete);

            if (d.establish && free_slot != AC_MAX_PROTS) {
                g_implicit_layer_baseline[free_slot].pid = pl->items[i].pid;
                g_implicit_layer_baseline[free_slot].start_time =
                    pid_start[i];
                g_implicit_layer_baseline[free_slot].count = d.count;
                g_implicit_layer_baseline[free_slot].in_use = 1;
                continue;
            }
            /* Uncertain observations (unproven disable state or a
             * byte-capped manifest read) stay visible even though they
             * cannot prove growth or move the baseline: report them
             * separately so uncertainty does not silently drop the
             * periodic signal. */
            if (unknown > confirmed_unknown)
                logmsg(LOG_WARNING, "pid %d (%s): %u unconfirmed implicit "
                       "Vulkan layer observation(s) -- disable state or "
                       "manifest read incomplete; not counted as active "
                       "growth: %s%s",
                       pl->items[i].pid, pl->items[i].comm,
                       unknown - confirmed_unknown,
                       unconfirmed_names[0] ? unconfirmed_names
                                            : "beyond the listing cap",
                       parsed_via_worker
                           ? " (parsed by privsep Vulkan worker batch exchange)"
                           : "");
            if (slot == AC_MAX_PROTS)
                continue;   /* no baseline yet and no free slot */
            if (d.warn)
                logmsg(LOG_WARNING, "pid %d (%s): %u unrecognized implicit "
                       "Vulkan layer(s) active (%s) -- not in the known-overlay "
                       "allowlist; informational only, not a verdict on its own%s",
                       pl->items[i].pid, pl->items[i].comm, confirmed_unknown,
                       names[0] ? names : "beyond the listing cap",
                       parsed_via_worker
                           ? " (parsed by privsep Vulkan worker batch exchange)"
                           : "");
            g_implicit_layer_baseline[slot].count = d.count;
        }
    }
    ac_env_pass_end();

out:
    ac_periodic_discard_dir_cursors();
    ac_periodic_parsed_free(&parsed);
    free(filter_buf);
    if (manifests) {
        for (i = 0; i < nmanifests; i++)
            free(manifests[i].path);
        free(manifests);
    }
    free(infos);
    for (i = 0; i < nspec; i++)
        if (specs[i].owned)
            free((void *)specs[i].dir);
    free(homes);
}

static void check_implicit_layers_periodic(void)
{
    struct ac_prot_list pl;

    memset(&pl, 0, sizeof(pl));
    if (ioctl(dev_fd, AC_IOCTL_LIST_PROTECTED, &pl) < 0)
        return;
    pl.count = clamp_prot_count(pl.count);
    implicit_layer_baseline_forget_stale(&pl);
    ac_periodic_implicit_pass(&pl);
}

static int ac_implicit_layer_check_interval(void)
{
    return ac_env_interval("AC_IMPLICIT_LAYER_CHECK_INTERVAL", 30);
}

static int scan_protected_periodic(void)
{
    struct ac_prot_list pl;
    unsigned int i;

    memset(&pl, 0, sizeof(pl));
    if (ioctl(dev_fd, AC_IOCTL_LIST_PROTECTED, &pl) < 0)
        return -1;
    pl.count = clamp_prot_count(pl.count);
    anon_baseline_forget_stale(&pl);
    for (i = 0; i < pl.count; i++) {
        struct ac_scan_begin b;

        memset(&b, 0, sizeof(b));
        b.pid = pl.items[i].pid;
        if (ioctl(dev_fd, AC_IOCTL_SCAN_BEGIN, &b) == 0) {
            b.n_vmas = clamp_vma_count(b.n_vmas);
            if (b.rwx_count > 0)
                logmsg(LOG_WARNING, "pid %d (%s): %u RWX mapping(s) present",
                       pl.items[i].pid, pl.items[i].comm, b.rwx_count);
            anon_baseline_check(pl.items[i].pid, pl.items[i].comm,
                                 b.anon_exec_count,
                                 pl.items[i].jit_allowed != 0);
            (void)ioctl(dev_fd, AC_IOCTL_SCAN_END, NULL); /* END only frees snapshot; failure is non-fatal */
        }
    }
    return 0;
}

/* Re-verify every protected process's executable, file-backed mappings
 * against whatever baseline was saved for them via `scan --hash --save`.
 * Deliberately does NOT create a baseline here if one doesn't exist yet --
 * silently adopting whatever's currently loaded as "known good" the first
 * time the daemon happens to see a process would permanently hide a
 * compromise that predates monitoring starting. Baselines only ever come
 * from an explicit, operator-run `--save` on a binary already verified
 * clean -- this only re-checks what someone already vouched for. */
static int check_baselines_periodic(void)
{
    struct ac_bl_vma *vmas = g_bl_vmas;
    struct ac_prot_list pl;
    unsigned int i;

    memset(&pl, 0, sizeof(pl));
    if (ioctl(dev_fd, AC_IOCTL_LIST_PROTECTED, &pl) < 0)
        return -1;
    pl.count = clamp_prot_count(pl.count);
    for (i = 0; i < pl.count; i++) {
        struct ac_scan_begin b;
        unsigned int v;
        int nv, r, rend, complete;
        int mem_fd = -1;

        memset(&b, 0, sizeof(b));
        b.pid = pl.items[i].pid;
        if (ioctl(dev_fd, AC_IOCTL_SCAN_BEGIN, &b) != 0)
            continue;
        b.n_vmas = clamp_vma_count(b.n_vmas);
        nv = 0;
        complete = !b.truncated;
        for (v = 0; v < b.n_vmas; v++) {
            struct ac_scan_get g;
            struct ac_vma_info *vi;

            memset(&g, 0, sizeof(g));
            g.pid = pl.items[i].pid;
            g.index = v;
            if (ioctl(dev_fd, AC_IOCTL_SCAN_GET, &g) < 0) {
                complete = 0;
                break;
            }
            vi = &g.vma;
            if (!(vi->flags & AC_VM_EXEC) || !vi->is_file)
                continue;
            vmas[nv].start = vi->start;
            vmas[nv].end = vi->end;
            vmas[nv].offset = vi->offset;
            vmas[nv].inode = vi->inode;
            snprintf(vmas[nv].path, sizeof(vmas[nv].path), "%s", vi->path);
            nv++;
        }
        (void)ioctl(dev_fd, AC_IOCTL_SCAN_END, NULL); /* END only frees snapshot; failure is non-fatal */

        for (r = 0; r < nv; r = rend) {
            struct ac_bl_run_result res;

            rend = baseline_run_end(vmas, nv, r);
            baseline_check_run(vmas, r, rend, pl.items[i].pid, &mem_fd, &res);
            switch (res.verdict) {
            case AC_BL_LEGACY:
                logmsg(LOG_WARNING, "pid %d (%s): legacy-format baseline"
                       " for %s -- run `scan --hash --save` to regenerate",
                       pl.items[i].pid, pl.items[i].comm, vmas[r].path);
                break;
            case AC_BL_HASH_FAILED:
                /* Fail inconclusive, not silent: an unreadable segment is
                 * exactly the signal this checker exists to produce, and a
                 * deliberately-unreadable mapping must not vanish without a
                 * trace (see #23). */
                logmsg(LOG_WARNING, "pid %d (%s): could not hash %s "
                       "-- skipping baseline check for this segment this cycle",
                       pl.items[i].pid, pl.items[i].comm, vmas[r].path);
                break;
            case AC_BL_PARTIAL:
                /* The snapshot stopped early (truncated, or a GET failed),
                 * so the last run may just be cut off by that rather than
                 * by anything the process did. */
                if (!complete && rend == nv) {
                    logmsg(LOG_WARNING, "pid %d (%s): VMA snapshot "
                           "incomplete -- skipping baseline check for %s "
                           "this cycle", pl.items[i].pid, pl.items[i].comm,
                           vmas[r].path);
                    break;
                }
                logmsg(LOG_CRIT, "pid %d (%s): baselined range of %s (file "
                       "offset %#llx..%#llx) is only partly mapped executable"
                       " -- cannot verify it against the saved baseline "
                       "(split and unmapped/remapped since --save; if the "
                       "library was rebuilt in place, run `scan --hash "
                       "--save` to regenerate)",
                       pl.items[i].pid, pl.items[i].comm, vmas[r].path,
                       res.off, res.off + res.size);
                break;
            case AC_BL_MISMATCH:
                logmsg(LOG_CRIT, "pid %d (%s): memory content of %s differs "
                       "from saved baseline (possible runtime patching)%s",
                       pl.items[i].pid, pl.items[i].comm, vmas[r].path,
                       res.len_changed ? "; the mapping's size also changed"
                       " since --save -- if the library was rebuilt in place,"
                       " run `scan --hash --save` to regenerate" : "");
                break;
            }
        }
        if (mem_fd >= 0)
            close(mem_fd);
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* server-side reporting (ban pipeline)                                */
/*                                                                      */
/* Opt-in only (AC_REPORT_URL + AC_REPORT_KEY unset by default -- no    */
/* network activity unless explicitly configured, same pattern as       */
/* AC_BASELINE_DIR). Every LOG_ALERT/LOG_CRIT logmsg() call -- i.e.     */
/* every genuine detection this daemon already makes, see logmsg()      */
/* above -- gets POSTed to a minimal report-ingestion server (see       */
/* server/ac_server.py) as {client_id, event_type, detail, ts}. A human */
/* reviews accumulated reports and decides whether to ban a client_id;  */
/* this deliberately does not auto-ban on an unverified client-side     */
/* report, since a false positive here bans a real player, and nothing  */
/* client-side can attest it wasn't tampered with by the very attacker  */
/* it's trying to catch. Enforcement (a game server checking            */
/* GET /banned/<id> before allowing a connection) is out of scope --    */
/* this project has no game server to integrate with, only the API a    */
/* real one would call.                                                 */
/*                                                                      */
/* No TLS: this is plain HTTP, meant for a local/LAN deployment behind  */
/* a reverse proxy that terminates TLS for anything reachable over an   */
/* untrusted network. AC_REPORT_URL is either "host:port" (plain TCP,   */
/* no scheme) or "unix:///path/to/socket" (AF_UNIX SOCK_STREAM instead  */
/* of a network socket -- the same HTTP/1.1 request framing goes out    */
/* either way, ac_server.py just needs to be listening on that path via */
/* its own --unix-socket, see server/ac_server.py). The Unix-socket     */
/* option trades the plaintext-network-credential exposure noted above  */
/* for filesystem permissions on the socket as the trust boundary --    */
/* the natural fit when the daemon and server are co-located, which is  */
/* the deployment this project actually expects (see THREAT_MODEL.md).  */
/* ------------------------------------------------------------------ */
#define AC_REPORT_TIMEOUT_SEC 3

/* connect() with an actual bound on how long it can block. On Linux,
 * SO_SNDTIMEO/SO_RCVTIMEO -- despite being set on this socket -- do NOT
 * apply to connect() itself, only to subsequent send/recv-family calls;
 * against a host that blackholes SYN packets rather than actively
 * refusing, a plain blocking connect() can hang for the kernel's TCP
 * SYN-retry timeout (~127s), not the few seconds this is supposed to be
 * bounded by. Doing the connect non-blocking and waiting on poll()
 * enforces the real bound. Returns 0 on success (fd left in its
 * original blocking mode), -1 on failure/timeout (errno set). */
static int ac_connect_timeout(int fd, const struct sockaddr *addr,
                               socklen_t addrlen, int timeout_sec)
{
    int flags, err;
    socklen_t errlen = sizeof(err);
    struct pollfd pfd;
    int rc;

    flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0)
        return -1;
    if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0)
        return -1;

    rc = connect(fd, addr, addrlen);
    if (rc == 0) {
        fcntl(fd, F_SETFL, flags);   /* restore blocking mode for send/recv */
        return 0;
    }
    if (errno != EINPROGRESS) {
        fcntl(fd, F_SETFL, flags);
        return -1;
    }

    pfd.fd = fd;
    pfd.events = POLLOUT;
    rc = poll(&pfd, 1, timeout_sec * 1000);
    if (rc <= 0) {
        fcntl(fd, F_SETFL, flags);
        errno = (rc == 0) ? ETIMEDOUT : errno;
        return -1;
    }
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &errlen) < 0 || err != 0) {
        fcntl(fd, F_SETFL, flags);
        errno = (err != 0) ? err : errno;
        return -1;
    }

    fcntl(fd, F_SETFL, flags);
    return 0;
}

#define AC_RESOLVE_MAX 8

struct ac_resolved_addr {
    int family;
    int socktype;
    int protocol;
    socklen_t addrlen;
    struct sockaddr_storage addr;
};

/* Fix #98: the forked DNS-resolve child below never exec()s, so every fd
 * the daemon holds at fork time (log file, /dev/anticheat handle,
 * ac_server sockets, ...) would otherwise be inherited into a process
 * that only needs its result pipe -- where glibc's NSS plugin chain
 * inside getaddrinfo() could reach them. Close everything above stdio
 * except keep_fd before resolving: close_range() first (kernel-side,
 * no ceiling, O(n) in the kernel), then /proc/self/fd enumeration
 * (complete regardless of fd numbers), then an uncapped
 * sysconf(_SC_OPEN_MAX) sweep as a last resort for no-/proc + pre-5.9
 * kernels. No artificial cap: a capped sweep could leave a high-numbered
 * inherited fd (e.g. 9000) open and reachable by NSS code. */
static void ac_close_extra_fds(int keep_fd)
{
#ifdef __linux__
    /* close_range(2): close [first, last] in one syscall. Split around
     * keep_fd so the result pipe survives. On success both halves are
     * done -- return without touching /proc at all. On ENOSYS (pre-5.9
     * kernel) or any other error, fall through to the portable paths. */
    if (keep_fd <= 2) {
        if (close_range(3, ~0U, 0) == 0)
            return;
    } else {
        int r1 = 0, r2 = 0;

        if (keep_fd > 3)
            r1 = close_range(3, (unsigned int)keep_fd - 1, 0);
        r2 = close_range((unsigned int)keep_fd + 1, ~0U, 0);
        if (r1 == 0 && r2 == 0)
            return;
    }
#endif
    {
        DIR *d = opendir("/proc/self/fd");

        if (d) {
            int dir_fd = dirfd(d);
            struct dirent *de;

            while ((de = readdir(d)) != NULL) {
                char *end;
                long fd;

                if (de->d_name[0] == '.')
                    continue;
                fd = strtol(de->d_name, &end, 10);
                if (*end != '\0')
                    continue;
                if (fd <= 2 || fd == keep_fd || fd == dir_fd)
                    continue;
                close((int)fd);
            }
            closedir(d);
            return;
        }
    }
    {
        /* Last resort: /proc unavailable and close_range missing/failed.
         * Sweep the real descriptor table size -- no cap, so a high fd
         * can't survive. Slow for huge RLIMIT_NOFILE, but this path only
         * runs on pre-5.9 kernels without /proc mounted. */
        long maxfd = sysconf(_SC_OPEN_MAX);
        long fd;

        if (maxfd < 0)
            maxfd = 1024;
        for (fd = 3; fd < maxfd; fd++) {
            if (fd == keep_fd)
                continue;
            close((int)fd);
        }
    }
}

/* Bounded reap for a child we just SIGKILLed (see ac_resolve_timeout()
 * below): waitpid(pid, NULL, 0) blocks indefinitely if the child is stuck
 * in uninterruptible sleep (D state) -- SIGKILL can't touch it there --
 * which would stall the monitor loop behind a report-path DNS resolve
 * (#29). Poll with WNOHANG instead and give up after timeout_ms,
 * returning 0 when the child was reaped and -1 otherwise (errno is
 * ETIMEDOUT on a genuine timeout). The deadline is absolute
 * (CLOCK_MONOTONIC): an EINTR from a concurrent SIGTERM/SIGINT -- this
 * daemon's handlers run without SA_RESTART, see cmd_start() -- retries
 * the reap but never extends the bound, so even a signal storm can't
 * push the synchronous resolve path past its deadline. A timed-out
 * child is still running, not a zombie yet; the caller must hand it to
 * abandon_resolver_child() below rather than leaking it. */
static int waitpid_timeout(pid_t pid, long timeout_ms)
{
    struct timespec start, now;

    clock_gettime(CLOCK_MONOTONIC, &start);
    for (;;) {
        pid_t r = waitpid(pid, NULL, WNOHANG);
        long elapsed_ms;

        if (r == pid)
            return 0;
        if (r < 0 && errno != EINTR)
            return -1;
        /* r == 0 (still running) or EINTR (interrupted by a signal
         * handler without SA_RESTART): either way fall through to the
         * deadline check, so neither path can outlive the bound. */
        clock_gettime(CLOCK_MONOTONIC, &now);
        elapsed_ms = (now.tv_sec - start.tv_sec) * 1000L +
                     (now.tv_nsec - start.tv_nsec) / 1000000L;
        if (elapsed_ms >= timeout_ms) {
            errno = ETIMEDOUT;
            return -1;
        }
        usleep(20000);
    }
}

/* Resolver children that outlived waitpid_timeout(): at ETIMEDOUT the
 * child is still running, and this daemon stays its parent -- without a
 * later waitpid() it would linger as a zombie once it finally exits, one
 * per stalled resolve. Resolves only ever happen serially on the
 * daemon's single thread, so a small tracked set reaped opportunistically
 * (every resolve first sweeps for children that have since exited) is
 * enough to keep that bounded without a SIGCHLD handler, which would
 * race waitpid_timeout()'s own reaping. */
#define AC_MAX_STALE_RESOLVERS 8
static pid_t g_stale_resolvers[AC_MAX_STALE_RESOLVERS];

static void reap_stale_resolvers(void)
{
    int i;

    for (i = 0; i < AC_MAX_STALE_RESOLVERS; i++) {
        if (g_stale_resolvers[i] > 0) {
            pid_t r = waitpid(g_stale_resolvers[i], NULL, WNOHANG);

            if (r == g_stale_resolvers[i] || (r < 0 && errno == ECHILD))
                g_stale_resolvers[i] = 0;
        }
    }
}

static int stale_resolver_slot_free(void)
{
    int i;

    for (i = 0; i < AC_MAX_STALE_RESOLVERS; i++)
        if (g_stale_resolvers[i] == 0)
            return 1;
    return 0;
}

/* Hand off a still-running resolver child the bounded reap gave up on:
 * track it for a later reap_stale_resolvers() sweep and log that it is
 * still running (not yet a zombie), so the message doesn't mislead. */
static void abandon_resolver_child(pid_t pid)
{
    int i;

    reap_stale_resolvers();
    for (i = 0; i < AC_MAX_STALE_RESOLVERS; i++) {
        if (g_stale_resolvers[i] == 0) {
            g_stale_resolvers[i] = pid;
            fprintf(stderr, "ac_resolve_timeout: resolver child %d still "
                    "running after SIGKILL; tracked for later reap, "
                    "moving on\n", (int)pid);
            return;
        }
    }
    fprintf(stderr, "ac_resolve_timeout: resolver child %d still running "
            "after SIGKILL and the stale-child table is full; it will "
            "remain until process exit\n", (int)pid);
}

/* getaddrinfo() has no built-in timeout: against a slow or blackholed DNS
 * path it can block for the resolver's own timeout, which runs well past
 * AC_REPORT_TIMEOUT_SEC. ac_report() runs synchronously in the daemon's
 * only thread, so an unbounded resolve here would stall AC_IOCTL_GET_EVENTS
 * polling and let the kernel-side event ring fill and start dropping real
 * detections. Resolve in a short-lived child and bound how long we wait
 * for it with poll(), the same technique ac_connect_timeout() above uses
 * to bound connect(). Returns the number of addresses resolved (>=0), or
 * -1 on failure/timeout; the child is reaped before returning, or at
 * most a bounded reap-wait past it (see waitpid_timeout()) so a child
 * wedged in D state can't stall the monitor loop indefinitely. A child
 * the bounded reap gives up on is tracked via abandon_resolver_child()
 * and reaped by a later call's sweep, so stalled resolves can't
 * accumulate zombies either. */
static int ac_resolve_timeout(const char *host, const char *port,
                               struct ac_resolved_addr *out, int max,
                               int timeout_sec)
{
    int pfd[2];
    pid_t pid;
    int n = 0;

    /* Sweep any abandoned resolver children that have exited since the
     * last resolve before forking a new one. If every slot is still
     * occupied afterwards, every tracked child is still alive: forking
     * another child whose timeout could then hit the full-table branch
     * would hand out an untracked PID that can exit as a zombie with
     * nobody left to reap it. Refuse instead (EAGAIN) -- the caller
     * already treats any resolve failure as a logged, dropped report,
     * which bounds the damage to one lost report rather than an
     * unbounded zombie leak. */
    reap_stale_resolvers();
    if (!stale_resolver_slot_free()) {
        fprintf(stderr, "ac_resolve_timeout: %d resolver children still "
                "tracked; refusing to fork another\n",
                AC_MAX_STALE_RESOLVERS);
        errno = EAGAIN;
        return -1;
    }
    if (pipe(pfd) < 0)
        return -1;

    pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return -1;
    }
    if (pid == 0) {
        struct addrinfo hints, *res, *rp;

        close(pfd[0]);
        /* fork() without exec() carries every inherited fd into the
         * child, O_CLOEXEC or not -- including dev_fd, the daemon's
         * held-open /dev/anticheat handle (see ac_open()'s comment on
         * what keeping it open does: pins the module for as long as an
         * fd is held). This child only needs the write end of its own
         * pipe; drop the rest before doing anything else so a resolve
         * triggered mid-scan doesn't leave a second, redundant reference
         * to the device alive in a second process -- and so NSS plugins
         * loaded by getaddrinfo() below can't reach the log fd, report
         * sockets, or any other daemon fd (fix #98). */
        ac_close_extra_fds(pfd[1]);
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        if (getaddrinfo(host, port, &hints, &res) == 0) {
            for (rp = res; rp; rp = rp->ai_next) {
                struct ac_resolved_addr a;

                if (rp->ai_addrlen > sizeof(a.addr))
                    continue;
                memset(&a, 0, sizeof(a));
                a.family = rp->ai_family;
                a.socktype = rp->ai_socktype;
                a.protocol = rp->ai_protocol;
                a.addrlen = rp->ai_addrlen;
                memcpy(&a.addr, rp->ai_addr, rp->ai_addrlen);
                if (write(pfd[1], &a, sizeof(a)) != (ssize_t)sizeof(a))
                    break;
            }
            freeaddrinfo(res);
        }
        close(pfd[1]);
        _exit(0);
    }

    close(pfd[1]);
    /* An absolute deadline, not a per-call timeout_sec passed to every
     * poll(): restarting the full timeout on each iteration would let a
     * resolver trickling out one address per interval (or a slow child)
     * keep the parent here for up to (max + 1) * timeout_sec -- exactly
     * the unbounded stall this whole function exists to prevent. */
    struct timespec deadline;
    clock_gettime(CLOCK_MONOTONIC, &deadline);
    deadline.tv_sec += timeout_sec;
    /* read()/poll() on this fd can return early on a signal, and a pipe
     * gives no guarantee that a writer's single write() shows up as a
     * single reader-side read() -- so accumulate into a byte buffer
     * until a full record is available instead of assuming one read()
     * call yields one struct. The loop also stops as soon as `max`
     * addresses are collected rather than draining every record the
     * child sends, so a host with more than `max` records doesn't cost
     * extra poll()/read() round trips just to discard the rest. */
    unsigned char buf[sizeof(struct ac_resolved_addr)];
    size_t have = 0;
    while (n < max) {
        struct pollfd p = { .fd = pfd[0], .events = POLLIN };
        struct timespec now;
        long remaining_ms;
        ssize_t r;

        clock_gettime(CLOCK_MONOTONIC, &now);
        remaining_ms = (deadline.tv_sec - now.tv_sec) * 1000L +
                       (deadline.tv_nsec - now.tv_nsec) / 1000000L;
        if (remaining_ms <= 0)
            break;   /* overall resolve deadline exceeded */
        if (poll(&p, 1, (int)remaining_ms) <= 0)
            break;   /* timed out waiting on the resolver, or poll error */
        r = read(pfd[0], buf + have, sizeof(buf) - have);
        if (r <= 0)
            break;   /* child is done (successfully or not) */
        have += (size_t)r;
        if (have == sizeof(buf)) {
            memcpy(&out[n++], buf, sizeof(buf));
            have = 0;
        }
    }
    close(pfd[0]);
    kill(pid, SIGKILL);
    /* Bounded: a child wedged in D state ignores SIGKILL, and an
     * unbounded waitpid() here would stall the monitor loop behind a
     * report-path resolve (#29). On timeout the child is still running,
     * so track it for a later reap sweep instead of leaking a zombie
     * per stalled resolve. */
    if (waitpid_timeout(pid, 2000) < 0 && errno == ETIMEDOUT)
        abandon_resolver_child(pid);
    return n;
}

/* Escapes a string for embedding in a JSON string literal. event_type and
 * detail both ultimately derive from formatted log messages that can
 * contain attacker-influenced bytes (a process's comm name, a file path
 * from /proc), so this has to be correct, not just "usually fine" --
 * unescaped control characters or quotes here would let a crafted comm
 * name break the JSON body's structure. The same goes for bytes >= 0x80:
 * a comm or path is arbitrary bytes, not necessarily UTF-8, and a body
 * that isn't valid UTF-8 isn't valid JSON, so the server rejects the
 * whole report. Well-formed sequences pass through; anything else becomes
 * U+FFFD (#29). */

/* Length (2-4) of the well-formed UTF-8 sequence at s, or 0 if there isn't
 * one: a stray continuation byte, a truncated or overlong sequence, a
 * surrogate, or a code point past U+10FFFF. Never reads past a NUL. */
static size_t ac_utf8_seq_len(const unsigned char *s)
{
    size_t len, i;
    unsigned int cp;

    if (s[0] >= 0xc2 && s[0] <= 0xdf) {
        len = 2;
        cp = s[0] & 0x1f;
    } else if (s[0] >= 0xe0 && s[0] <= 0xef) {
        len = 3;
        cp = s[0] & 0x0f;
    } else if (s[0] >= 0xf0 && s[0] <= 0xf4) {
        len = 4;
        cp = s[0] & 0x07;
    } else {
        return 0;
    }
    for (i = 1; i < len; i++) {
        if ((s[i] & 0xc0) != 0x80)
            return 0;
        cp = (cp << 6) | (s[i] & 0x3f);
    }
    if ((len == 3 && cp < 0x800) || (len == 4 && cp < 0x10000) ||
        (cp >= 0xd800 && cp <= 0xdfff) || cp > 0x10ffff)
        return 0;
    return len;
}

/* Escapes `in` for embedding in a JSON string literal, writing a
 * NUL-terminated result into out[outsz] and truncating at a whole token
 * if it doesn't fit (a no-op for outsz == 0). Control characters and the
 * JSON metacharacters are escaped; well-formed UTF-8 passes through
 * unchanged, and any other byte >= 0x80 (a non-UTF-8 comm or path)
 * becomes � so the report body is always valid JSON (#29). */
static void ac_json_escape(const char *in, char *out, size_t outsz)
{
    size_t o = 0;

    if (outsz == 0)
        return;
    for (; *in && o + 7 < outsz; in++) {
        unsigned char c = (unsigned char)*in;

        if (c >= 0x80) {
            size_t len = ac_utf8_seq_len((const unsigned char *)in);

            if (len) {
                memcpy(out + o, in, len);
                o += len;
                in += len - 1;
            } else {
                memcpy(out + o, "\\ufffd", 6);
                o += 6;
            }
            continue;
        }
        switch (c) {
        case '"':  out[o++] = '\\'; out[o++] = '"';  break;
        case '\\': out[o++] = '\\'; out[o++] = '\\'; break;
        case '\n': out[o++] = '\\'; out[o++] = 'n';  break;
        case '\r': out[o++] = '\\'; out[o++] = 'r';  break;
        case '\t': out[o++] = '\\'; out[o++] = 't';  break;
        default:
            if (c < 0x20)
                o += (size_t)snprintf(out + o, outsz - o, "\\u%04x", c);
            else
                out[o++] = (char)c;
        }
    }
    out[o] = '\0';
}

/* /etc/machine-id is the standard systemd-provided stable-per-install
 * identifier; falling back to the hostname keeps reporting useful (if
 * less precise) on a system where it's absent rather than disabling
 * reporting outright. The hostname fallback is sanitized to the server's
 * CLIENT_ID_RE ([A-Za-z0-9._-]{1,128}) so an unusual hostname (spaces,
 * non-ASCII, quotes) can't get the report rejected with a 400 or corrupt
 * the JSON body -- fix #96. */
static void ac_report_client_id(char *out, size_t outsz)
{
    FILE *f = fopen("/etc/machine-id", "r");

    if (f) {
        if (fgets(out, (int)outsz, f)) {
            size_t n = strlen(out);

            while (n && (out[n - 1] == '\n' || out[n - 1] == '\r'))
                out[--n] = '\0';
            if (out[0]) {
                fclose(f);
                return;
            }
        }
        fclose(f);
    }
    if (outsz == 0)
        return;
    if (gethostname(out, outsz) == 0) {
        char *p;

        out[outsz - 1] = '\0';
        for (p = out; *p; p++) {
            unsigned char c = (unsigned char)*p;

            if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') || c == '.' || c == '_' ||
                  c == '-'))
                *p = '_';
        }
        if (out[0])
            return;
    }
    snprintf(out, outsz, "unknown");
}

/* Strict HTTP status-line parser: "HTTP/1.<minor> <code> <reason>", where
 * <minor> and <code> must each be exactly the digit count RFC 7230's
 * HTTP-version/status-code grammar specifies (one, three) -- not "one or
 * more" the way a naive digit-scanning loop would accept. sscanf()'s
 * "%d" would also accept a leading sign or extra digits -- e.g. a
 * malformed "HTTP/1.1 +200 OK" is not a valid status line, but "%d"
 * happily parses it as a real 200 and reports success anyway. The major
 * version is required to be exactly "1": ac_report() always speaks
 * plain HTTP/1.x over a raw socket (see the no-TLS note above), so
 * anything else -- "HTTP/2.0 200 OK" included -- cannot be a genuine
 * response from the configured report server and must fail closed
 * rather than being parsed as a 2xx. Returns the parsed code, or -1 if
 * resp isn't a well-formed status line (fails closed: -1 is never
 * inside the accepted 2xx range). */
static int ac_http_status_code(const char *resp)
{
    const char *p = resp;

    if (strncmp(p, "HTTP/1.", 7) != 0)
        return -1;
    p += 7;
    if (!isdigit((unsigned char)*p))
        return -1;
    p++;
    if (*p != ' ')
        return -1;
    p++;
    if (!isdigit((unsigned char)p[0]) || !isdigit((unsigned char)p[1]) ||
        !isdigit((unsigned char)p[2]))
        return -1;
    /* The three digits must end at a proper status-line delimiter: a
     * space before the reason-phrase, a line ending if the reason
     * phrase is empty, or end-of-buffer if the response was cut off
     * exactly there. Anything else -- a fourth digit, or a stray
     * non-space byte glued onto the code like "200X" -- means these
     * three digits aren't actually the whole status code. */
    if (p[3] != ' ' && p[3] != '\r' && p[3] != '\n' && p[3] != '\0')
        return -1;
    return (p[0] - '0') * 100 + (p[1] - '0') * 10 + (p[2] - '0');
}

/* Reads the start of the response into resp (NUL-terminated) until the
 * status line is complete, resp is full, or the peer stops sending. One
 * read() isn't enough: nothing makes the server's first segment carry the
 * whole status line, and a line cut short parses as a failed delivery for
 * a report that actually landed (#29). Returns the byte count, or what the
 * last read() returned (0 or -1, errno set) if nothing arrived at all.
 *
 * The socket's SO_RCVTIMEO only bounds each read(), so the loop as a whole
 * is held to timeout_sec too: a server trickling one byte per read would
 * otherwise stall the monitor loop for a timeout per byte. Each read() is
 * given only what is left of that deadline, so a byte arriving just before
 * it can't buy a whole further timeout either. */
static ssize_t ac_read_status_line(int fd, char *resp, size_t respsz,
                                   int timeout_sec)
{
    struct timespec deadline, now;
    struct timeval remaining;
    size_t total = 0;
    ssize_t n = 0;

    clock_gettime(CLOCK_MONOTONIC, &deadline);
    deadline.tv_sec += timeout_sec;
    while (total < respsz - 1) {
        clock_gettime(CLOCK_MONOTONIC, &now);
        remaining.tv_sec = deadline.tv_sec - now.tv_sec;
        remaining.tv_usec = (deadline.tv_nsec - now.tv_nsec) / 1000;
        if (remaining.tv_usec < 0) {
            remaining.tv_sec--;
            remaining.tv_usec += 1000000;
        }
        /* A zero timeval would mean "block forever" to SO_RCVTIMEO. */
        if (remaining.tv_sec < 0 ||
            (remaining.tv_sec == 0 && remaining.tv_usec == 0))
            break;
        if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &remaining,
                       sizeof(remaining)) < 0) {
            /* Report it as a failed read (errno from setsockopt), not as
             * a clean close with nothing received. */
            n = -1;
            break;
        }
        n = read(fd, resp + total, respsz - 1 - total);
        if (n <= 0)
            break;
        total += (size_t)n;
        if (memchr(resp, '\n', total))
            break;
    }
    resp[total] = '\0';
    return total ? (ssize_t)total : n;
}

#define AC_REPORT_UNIX_PREFIX "unix://"

/* A parsed AC_REPORT_URL: either a TCP host:port, or an AF_UNIX socket
 * path. `host` is dual-purpose -- for TCP it's the bare hostname passed
 * to ac_resolve_timeout() and reused verbatim as the HTTP Host: header;
 * for a unix:// destination there's no real hostname, so it's filled
 * with a fixed "localhost" placeholder for the Host: header only (the
 * same convention curl's --unix-socket uses), and sock_path carries the
 * actual filesystem path instead. */
struct ac_report_dest {
    int is_unix;
    char host[256];
    char port[32];
    char sock_path[sizeof(((struct sockaddr_un *)0)->sun_path)];
};

/* Header-safety gate for #24: dest.host and AC_REPORT_KEY are interpolated
 * verbatim into "Host:" / "Authorization:" header lines (see the snprintf()
 * in ac_report() below). A length-overflow guard already exists there, but
 * nothing rejects embedded CR/LF -- "evil\r\nInjected: x" would split the
 * request and inject attacker-controlled headers. secure_getenv() (#46)
 * shrinks who can smuggle such a value in, but header-safe input is still
 * validated independently as defense in depth. Returns 1 when s holds no
 * '\r' or '\n', 0 otherwise (NULL counts as unsafe). */
static int ac_header_value_safe(const char *s)
{
    if (!s)
        return 0;
    return strchr(s, '\r') == NULL && strchr(s, '\n') == NULL;
}

/* Parses AC_REPORT_URL into *out. Returns 0 on success; returns -1 on a
 * malformed URL, having already logged what's wrong to stderr. Kept
 * separate from ac_report() itself so the parsing logic is unit-testable
 * without needing a real socket -- see test/ac_report_url_test.c. */
static int ac_report_parse_url(const char *url, struct ac_report_dest *out)
{
    const char *host_start, *host_end, *port_str;
    size_t host_len;
    const char *orig_url = url;

    memset(out, 0, sizeof(*out));

    if (strncmp(url, AC_REPORT_UNIX_PREFIX,
                strlen(AC_REPORT_UNIX_PREFIX)) == 0) {
        const char *path = url + strlen(AC_REPORT_UNIX_PREFIX);
        if (!*path) {
            fprintf(stderr,
                    "ac_report: unix:// AC_REPORT_URL missing a socket "
                    "path\n");
            return -1;
        }
        /* sun_path has no room for a trailing NUL past this length --
         * reject up front instead of silently truncating the path and
         * connecting to the wrong (or a nonexistent) socket. */
        if (strlen(path) >= sizeof(out->sock_path)) {
            fprintf(stderr, "ac_report: unix socket path too long: %s\n",
                    path);
            return -1;
        }
        out->is_unix = 1;
        snprintf(out->sock_path, sizeof(out->sock_path), "%s", path);
        snprintf(out->host, sizeof(out->host), "localhost");
        return 0;
    }

    /* Optional http:// or https:// scheme prefix — stripped so an
     * operator can copy a full URL from documentation without getting a
     * spurious "must be host:port" error; error messages keep referencing
     * the original URL via orig_url. The daemon still speaks plain HTTP
     * over TCP even for https:// (in a TLS deployment the reverse proxy
     * terminates TLS and this still connects via plain TCP to localhost
     * — see THREAT_MODEL.md), so an https:// URL must never be mistaken
     * for an encrypted connection: a successful parse below emits an
     * explicit warning for it. Path after port (e.g. /report) is also
     * ignored — the request line is always POST /report. */
    int is_https = strncmp(url, "https://", 8) == 0;

    if (strncmp(url, "http://", 7) == 0)
        url += 7;
    else if (is_https)
        url += 8;

    /* TCP host:port — support both "host:port" and "[ipv6]:port".
     * Bracketed form is unambiguous for IPv6 literals; bare form keeps
     * backwards compat via last-colon split (e.g. "::1:8787" -> host "::1"). */
    if (url[0] == '[') {
        const char *close = strchr(url, ']');

        if (!close) {
            fprintf(stderr,
                    "ac_report: AC_REPORT_URL missing closing ']' in "
                    "IPv6 literal: %s\n", orig_url);
            return -1;
        }
        if (close[1] != ':') {
            fprintf(stderr,
                    "ac_report: AC_REPORT_URL IPv6 literal must be "
                    "followed by ':port': %s\n", url);
            return -1;
        }
        host_start = url + 1;
        host_end = close;
        port_str = close + 2;
        if (host_end == host_start) {
            fprintf(stderr,
                    "ac_report: AC_REPORT_URL has empty host: %s\n", url);
            return -1;
        }
        host_len = (size_t)(host_end - host_start);
    } else {
        const char *colon = strrchr(url, ':');

        if (!colon) {
            fprintf(stderr,
                    "ac_report: AC_REPORT_URL must be host:port or "
                    "unix:///path/to/socket\n");
            return -1;
        }
        host_start = url;
        host_end = colon;
        port_str = colon + 1;
        host_len = (size_t)(host_end - host_start);
        if (host_len == 0) {
            fprintf(stderr,
                    "ac_report: AC_REPORT_URL has empty host: %s\n", url);
            return -1;
        }
    }

    /* #24: host is interpolated verbatim into the "Host:" header line, so
     * an embedded CR/LF would split the request and inject headers. Port
     * needs no such check -- the strtoul() validation below already
     * rejects anything non-numeric. */
    if (memchr(host_start, '\r', host_len) != NULL ||
        memchr(host_start, '\n', host_len) != NULL) {
        fprintf(stderr,
                "ac_report: AC_REPORT_URL host contains CR/LF: %s\n",
                orig_url);
        return -1;
    }

    {
        const char *port_end = strchr(port_str, '/');
        size_t port_len = port_end ? (size_t)(port_end - port_str) : strlen(port_str);

        if (port_len == 0) {
            fprintf(stderr,
                    "ac_report: AC_REPORT_URL missing port: %s\n", orig_url);
            return -1;
        }
        if (port_len >= sizeof(out->port)) {
            fprintf(stderr,
                    "ac_report: AC_REPORT_URL port too long: %s\n", orig_url);
            return -1;
        }
        if (host_len >= sizeof(out->host)) {
            fprintf(stderr,
                    "ac_report: AC_REPORT_URL host too long: %s\n", orig_url);
            return -1;
        }
        {
            char port_buf[32];
            char *end;
            unsigned long port_val;

            memcpy(port_buf, port_str, port_len);
            port_buf[port_len] = '\0';
            port_val = strtoul(port_buf, &end, 10);
            if (end == port_buf || *end != '\0') {
                fprintf(stderr,
                        "ac_report: AC_REPORT_URL port is not numeric: %s\n",
                        orig_url);
                return -1;
            }
            if (port_val == 0 || port_val > 65535) {
                fprintf(stderr,
                        "ac_report: AC_REPORT_URL port out of range (1-65535): "
                        "%s\n", orig_url);
                return -1;
            }
            memcpy(out->port, port_buf, port_len + 1);
        }
    }
    memcpy(out->host, host_start, host_len);
    out->host[host_len] = '\0';

    /* https:// downgrade warning, emitted here at the success path rather
     * than at the prefix strip so the key can be the parsed destination.
     * The connection about to be made is plain HTTP (see the prefix-strip
     * comment above) — warn once per distinct destination, not per
     * report, since ac_report() re-parses AC_REPORT_URL on every send.
     * Keyed on host:port, exact by construction: overlong hosts/ports
     * are rejected above so the key always fits, an A -> B -> A sequence
     * warns for A only the first time, and same-destination URLs
     * differing only in the ignored path warn once. The set freezes once
     * full — further distinct destinations keep warning every time (fail
     * loud). Only reached for accepted URLs, so a rejected URL never
     * warns (nothing is sent in plaintext). */
    if (is_https) {
        enum { HTTPS_WARN_DSTS = 8, HTTPS_WARN_KEY = 288 };
        static char warned[HTTPS_WARN_DSTS][HTTPS_WARN_KEY];
        static unsigned warned_n = 0;
        char key[HTTPS_WARN_KEY];
        unsigned i;
        int seen = 0;

        snprintf(key, sizeof(key), "%s:%s", out->host, out->port);
        for (i = 0; i < warned_n; i++) {
            if (strcmp(warned[i], key) == 0) {
                seen = 1;
                break;
            }
        }
        if (!seen) {
            fprintf(stderr,
                    "ac_report: AC_REPORT_URL uses an https:// scheme but "
                    "the daemon sends plain HTTP (no TLS) — connecting "
                    "without encryption; use a TLS-terminating reverse "
                    "proxy or unix:// for privacy (see THREAT_MODEL.md)\n");
            if (warned_n < HTTPS_WARN_DSTS) {
                memcpy(warned[warned_n], key, sizeof(key));
                warned_n++;
            }
        }
    }
    return 0;
}


/* Delivers one event to the configured report server (AC_REPORT_URL, with
 * AC_REPORT_KEY as the bearer token) as a JSON POST. Best-effort: a no-op
 * when reporting isn't configured, and every failure -- bad URL, header
 * injection attempt, resolve/connect error, short or non-2xx response --
 * is logged and swallowed, never propagated to the monitor loop. The whole
 * exchange is bounded by AC_REPORT_TIMEOUT_SEC, including the status-line
 * read (see ac_read_status_line()). */
static void ac_report(const char *event_type, const char *detail)
{
    const char *url = ac_getenv("AC_REPORT_URL");
    const char *key = ac_getenv("AC_REPORT_KEY");
    char client_id[128], client_id_esc[256], et_esc[64], detail_esc[600];
    char body[1024], req[2048], resp[64];
    struct ac_report_dest dest;
    struct ac_resolved_addr addrs[AC_RESOLVE_MAX];
    int fd = -1, naddrs, ai;
    struct timeval tv;
    ssize_t n;

    if (!url || !*url || !key || !*key)
        return;   /* not configured -- silently a no-op, by design */

    if (ac_report_parse_url(url, &dest) != 0)
        return;   /* ac_report_parse_url() already logged what's wrong */

    /* #24 defense in depth: both values are interpolated verbatim into
     * HTTP header lines below ("Host:" / "Authorization: Bearer"), so an
     * embedded CR/LF would split the request and inject attacker headers.
     * The host is already CRLF-screened by ac_report_parse_url(), but the
     * key never passes through the parser -- and re-checking the host here
     * keeps this call site safe even if the parser ever changes. Fail
     * closed: log and send nothing. */
    if (!ac_header_value_safe(dest.host) || !ac_header_value_safe(key)) {
        fprintf(stderr, "ac_report: AC_REPORT_URL host or AC_REPORT_KEY "
                "contains CR/LF, refusing to send\n");
        return;
    }

    ac_report_client_id(client_id, sizeof(client_id));
    /* Defense in depth for #96: even though ac_report_client_id()
     * sanitizes the hostname fallback to CLIENT_ID_RE, escape client_id
     * like the other two fields so no future caller can reintroduce a
     * JSON-injection path. 256 holds the 127-char max at 2x expansion
     * (quote/backslash doubling); a control-char-heavy /etc/machine-id
     * would truncate here, safely, the same way detail already can. */
    ac_json_escape(client_id, client_id_esc, sizeof(client_id_esc));
    ac_json_escape(event_type, et_esc, sizeof(et_esc));
    ac_json_escape(detail, detail_esc, sizeof(detail_esc));
    {
        int bodyn = snprintf(body, sizeof(body),
                 "{\"client_id\":\"%s\",\"event_type\":\"%s\",\"detail\":\"%s\","
                 "\"ts\":%lld}",
                 client_id_esc, et_esc, detail_esc, (long long)time(NULL));
        if (bodyn < 0 || (size_t)bodyn >= sizeof(body)) {
            fprintf(stderr, "ac_report: report body too large to send\n");
            return;
        }
    }
    if (dest.is_unix) {
        struct sockaddr_un sun;

        memset(&sun, 0, sizeof(sun));
        sun.sun_family = AF_UNIX;
        /* dest.sock_path is already bounded to sizeof(sun.sun_path) by
         * ac_report_parse_url(), so this can't overflow. */
        memcpy(sun.sun_path, dest.sock_path, sizeof(sun.sun_path));

        fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0) {
            fprintf(stderr, "ac_report: socket() failed: %s\n",
                    strerror(errno));
            return;
        }
        tv.tv_sec = AC_REPORT_TIMEOUT_SEC;
        tv.tv_usec = 0;
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        if (ac_connect_timeout(fd, (struct sockaddr *)&sun, sizeof(sun),
                                AC_REPORT_TIMEOUT_SEC) != 0) {
            fprintf(stderr,
                    "ac_report: could not connect to unix socket %s: %s\n",
                    dest.sock_path, strerror(errno));
            close(fd);
            return;
        }
    } else {
        naddrs = ac_resolve_timeout(dest.host, dest.port, addrs,
                                     AC_RESOLVE_MAX, AC_REPORT_TIMEOUT_SEC);
        if (naddrs <= 0) {
            fprintf(stderr, "ac_report: could not resolve %s:%s\n",
                    dest.host, dest.port);
            return;
        }
        /* A hung/unreachable report server must never stall the security
         * monitoring loop -- ac_connect_timeout() bounds connect() itself
         * (which SO_SNDTIMEO/SO_RCVTIMEO do not, on Linux), and those two
         * still bound the subsequent send/recv on whichever address works. */
        for (ai = 0; ai < naddrs; ai++) {
            fd = socket(addrs[ai].family, addrs[ai].socktype,
                        addrs[ai].protocol);
            if (fd < 0)
                continue;
            tv.tv_sec = AC_REPORT_TIMEOUT_SEC;
            tv.tv_usec = 0;
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            if (ac_connect_timeout(fd, (struct sockaddr *)&addrs[ai].addr,
                                    addrs[ai].addrlen,
                                    AC_REPORT_TIMEOUT_SEC) == 0)
                break;
            close(fd);
            fd = -1;
        }
        if (fd < 0) {
            fprintf(stderr, "ac_report: could not connect to %s:%s\n",
                    dest.host, dest.port);
            return;
        }
    }

    {
        int reqn = snprintf(req, sizeof(req),
                 "POST /report HTTP/1.1\r\n"
                 "Host: %s\r\n"
                 "Authorization: Bearer %s\r\n"
                 "Content-Type: application/json\r\n"
                 "Content-Length: %zu\r\n"
                 "Connection: close\r\n"
                 "\r\n"
                 "%s",
                 dest.host, key, strlen(body), body);

        /* snprintf() returns the length the fully-formatted request would
         * have needed, even when it truncated req[] to fit -- an
         * unusually long AC_REPORT_KEY (an operator-controlled env var,
         * but nothing bounds its length before this point) could
         * otherwise silently truncate the request while Content-Length
         * still names the full, untruncated body's size: a malformed
         * request whose own framing header lies about what follows it.
         * Bail out instead of sending that. */
        if (reqn < 0 || (size_t)reqn >= sizeof(req)) {
            fprintf(stderr, "ac_report: request too large to send "
                    "(AC_REPORT_KEY/AC_REPORT_URL too long?)\n");
            close(fd);
            return;
        }
    }

    {
        size_t reqlen = strlen(req);
        size_t sent = 0;

        /* A short write is normal TCP socket behavior (send-buffer
         * pressure, or interrupted by the SO_SNDTIMEO deadline this
         * socket has set) -- checking only for a negative return and
         * assuming anything else means the whole request went out would
         * let a partial, malformed HTTP request reach the server
         * silently. */
        while (sent < reqlen) {
            ssize_t w = write(fd, req + sent, reqlen - sent);

            if (w < 0) {
                fprintf(stderr, "ac_report: send failed: %s\n", strerror(errno));
                close(fd);
                return;
            }
            if (w == 0)
                break;
            sent += (size_t)w;
        }
        if (sent != reqlen) {
            fprintf(stderr, "ac_report: short write (%zu of %zu bytes)\n",
                    sent, reqlen);
            close(fd);
            return;
        }
    }
    n = ac_read_status_line(fd, resp, sizeof(resp), AC_REPORT_TIMEOUT_SEC);
    {
        int code = -1;
        char body[64];

        /* n <= 0 (connection closed before any bytes arrived, or the
         * read itself failed/timed out) is exactly as much a failed
         * delivery as a non-2xx status -- resp is uninitialized in that
         * case, so log a fixed placeholder instead of reading it, but
         * still fail closed (code stays -1) and still log, instead of
         * silently falling through with no operator-visible indication
         * that the report never landed. */
        if (n > 0) {
            /* Parse the numeric status code from the status line only
             * -- scanning the whole raw response for " 200"/" 201" as
             * substrings would also match those digits inside a header
             * value (e.g. "Content-Length: 200") on an actual error
             * response and misreport a failed delivery as successful. */
            code = ac_http_status_code(resp);
            snprintf(body, sizeof(body), "%.60s", resp);
        } else if (n == 0) {
            snprintf(body, sizeof(body), "(connection closed, no response)");
        } else {
            snprintf(body, sizeof(body), "(read failed: %s)",
                     strerror(errno));
        }
        if (code < 200 || code >= 300)
            fprintf(stderr, "ac_report: server response status %d: %s\n",
                    code, body);
    }
    close(fd);
}

/* How long the monitor loop below asks AC_IOCTL_GET_EVENTS to block for
 * (via struct ac_event_list's block_ms field, see #61) when the ring is
 * empty -- matches the fixed 1s cadence the loop used to get for free
 * from sleep(1), so the periodic checks that share this loop iteration
 * (check_syscalls_periodic() and friends, each independently gated by
 * its own next_* deadline) keep running at the same granularity as
 * before. Real detections no longer wait out this window: the kernel
 * wakes a blocked GET_EVENTS the moment an event is pushed, regardless
 * of how much of block_ms is left. */
#define AC_MONITOR_BLOCK_MS 1000

static int cmd_start(int argc, char **argv)
{
    int foreground = 0, i;
    pid_t pid;

    for (i = 0; i < argc; i++)
        if (strcmp(argv[i], "--foreground") == 0)
            foreground = 1;

    if (geteuid() != 0)
        die("anticheat start must run as root");

    /* ac_open() does the ABI handshake here, before forking into the
     * background, so a stale module/daemon pairing fails fast instead of
     * surfacing later as confusing runtime behavior (struct layout
     * mismatches, garbage fields, ...). See issues #64 and #29. */
    ac_open("start");   /* holds /dev/anticheat open -> module pinned while we live */

    if (!foreground) {
        /* Classic double-fork daemonization: the first child exits right
         * after the second fork, so its pid is already dead by the time
         * anything could report it. Only the surviving grandchild's pid
         * is the one an operator can actually kill/track -- pass it back
         * to the original, terminal-attached parent over a pipe before
         * the intermediate first child exits, instead of printing the
         * first child's own (about-to-die) pid. Printing from the
         * grandchild itself isn't an option: by the time it exists,
         * stdout has already been freopen()'d to the log file below. */
        int pfd[2];

        if (pipe(pfd) < 0)
            die("pipe: %s", strerror(errno));

        pid = fork();
        if (pid < 0)
            die("fork: %s", strerror(errno));
        if (pid > 0) {
            pid_t final_pid = -1;
            ssize_t r;

            close(pfd[1]);
            r = read(pfd[0], &final_pid, sizeof(final_pid));
            close(pfd[0]);
            if (r == (ssize_t)sizeof(final_pid) && final_pid > 0) {
                printf("anticheat daemon started (pid %d)\n", final_pid);
                /* _exit() skips stdio flushing (unlike exit()) -- when
                 * stdout isn't a tty (e.g. redirected to a file/pipe by
                 * the caller) it's fully buffered rather than
                 * line-buffered, so without this the message above can
                 * be silently lost. */
                fflush(stdout);
                _exit(0);
            }
            fprintf(stderr, "anticheat: daemon failed to start\n");
            _exit(1);
        }
        close(pfd[0]);
        setsid();
        pid = fork();
        if (pid < 0)
            die("fork: %s", strerror(errno));
        if (pid > 0) {
            pid_t final_pid = pid;

            /* A single write() of a pid_t-sized buffer is well under
             * PIPE_BUF, so it's atomic -- the parent's read() above gets
             * it whole in one call. Best-effort: if this write somehow
             * fails, the parent's short/absent read falls back to the
             * failure message above. */
            ssize_t w = write(pfd[1], &final_pid, sizeof(final_pid));

            (void)w;
            close(pfd[1]);
            _exit(0);
        }
        close(pfd[1]);
        /* best-effort daemonization; failures are not fatal */
        if (chdir("/") < 0)
            fprintf(stderr, "daemon: chdir failed: %s\n", strerror(errno));
        if (!freopen("/dev/null", "r", stdin))
            fprintf(stderr, "daemon: stdin redirect failed\n");
        /* freopen() on a fixed path follows symlinks with no ownership
         * check: if /var/log/anticheat.log is ever replaced with a symlink
         * (anything able to write /var/log before this runs, or a TOCTOU
         * on loose directory perms), this root daemon would happily append
         * its log content to an arbitrary target file. Open it ourselves
         * with O_NOFOLLOW (rejects a symlink outright, ELOOP) and verify
         * the containing directory (/var/log) is a root-owned directory
         * without group/world write bits plus the resulting file is a
         * root-owned regular file with link count 1 and not
         * group/world-writable -- the nlink check rejects a hard link to
         * another root-owned file, which O_NOFOLLOW does not stop -- before
         * handing the fd to stdout/stderr via dup2(), which repoints the
         * existing stdout/stderr FILE* streams without needing a second
         * freopen(), so fprintf() etc. keep working unchanged for the rest
         * of the process. A single open() (not one per stream) also halves
         * the TOCTOU window versus the original two separate freopen()
         * calls. Never close logfd when it is 0/1/2: if stdout/stderr was
         * inherited closed, open() can return 1 or 2, and close() would
         * then close the just-redirected stream. */
        {
            int logfd = open("/var/log/anticheat.log",
                              O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW,
                              0640);
            struct stat lst, dst;

            if (logfd < 0) {
                fprintf(stderr, "daemon: log open failed: %s\n",
                        strerror(errno));
            } else if (fstat(logfd, &lst) < 0) {
                fprintf(stderr, "daemon: log fstat failed: %s\n",
                        strerror(errno));
                if (logfd > STDERR_FILENO)
                    close(logfd);
            } else if (stat("/var/log", &dst) < 0 || !S_ISDIR(dst.st_mode) ||
                       dst.st_uid != 0 ||
                       (dst.st_mode & (S_IWGRP | S_IWOTH))) {
                fprintf(stderr, "daemon: refusing to log to "
                        "/var/log/anticheat.log: /var/log is not a root-owned "
                        "directory with group/world write bits clear\n");
                if (logfd > STDERR_FILENO)
                    close(logfd);
            } else if (!S_ISREG(lst.st_mode) || lst.st_uid != 0 ||
                       lst.st_nlink != 1 ||
                       (lst.st_mode & (S_IWGRP | S_IWOTH))) {
                fprintf(stderr, "daemon: refusing to log to "
                        "/var/log/anticheat.log: not a root-owned regular "
                        "file with link count 1 and group/world write bits "
                        "clear\n");
                if (logfd > STDERR_FILENO)
                    close(logfd);
            } else {
                if (dup2(logfd, STDOUT_FILENO) < 0)
                    fprintf(stderr, "daemon: stdout redirect failed: %s\n",
                            strerror(errno));
                if (dup2(logfd, STDERR_FILENO) < 0)
                    fprintf(stderr, "daemon: stderr redirect failed: %s\n",
                            strerror(errno));
                if (logfd > STDERR_FILENO)
                    close(logfd);
            }
        }
        /* Prevent non-root ptrace of the daemon via /proc/self/mem or
         * PTRACE_ATTACH when running backgrounded: the daemon is already
         * self-protected via AC_IOCTL_ADD_PROC (ptrace kprobe), but making
         * it non-dumpable adds a second layer that stops even a
         * same-uid attacker from reading its memory through /proc/<pid>/mem
         * without CAP_SYS_PTRACE. Only when backgrounded: --foreground is
         * the debug path where a developer may want to strace/gdb it. */
        if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) < 0)
            fprintf(stderr, "daemon: prctl PR_SET_DUMPABLE failed: %s\n",
                    strerror(errno));
    }

    openlog("anticheat", LOG_PID | LOG_NDELAY, LOG_AUTH);
    {
        /* sigaction(), not signal(): glibc's signal() installs handlers
         * with SA_RESTART, which would make the kernel silently restart
         * a blocked AC_IOCTL_GET_EVENTS (see #61) after this handler
         * returns instead of letting the -EINTR/-ERESTARTSYS the module
         * returns actually surface -- the monitor loop below would then
         * not notice g_stop until the next full block_ms wait finishes
         * (still bounded, but no longer near-instant the way sleep(1)'s
         * interrupt-on-signal behavior used to be). Explicitly leaving
         * SA_RESTART unset keeps shutdown latency on SIGTERM/SIGINT the
         * same as before this change. */
        struct sigaction sa;

        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = sig_handler;
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = 0;   /* no SA_RESTART */
        sigaction(SIGTERM, &sa, NULL);
        sigaction(SIGINT, &sa, NULL);
    }
    signal(SIGHUP, SIG_IGN);
    /* Without this, a report endpoint that accepts a connection and closes
     * it mid-write (hostile or just misbehaving) sends SIGPIPE, whose
     * default action terminates the process -- trivial remote DoS of the
     * whole monitoring daemon via ac_report()'s socket write(). write()
     * still reports EPIPE on the next call either way, which is already
     * handled below as an ordinary send failure. */
    signal(SIGPIPE, SIG_IGN);

    logmsg(LOG_INFO, "anticheat daemon started (foreground=%d)", foreground);
    {
        int privsep_mode = ac_privsep_probe();

        if (privsep_mode == AC_PRIVSEP_MODE_UNAVAILABLE)
            logmsg(LOG_WARNING, "privsep: Vulkan JSON worker unavailable; "
                   "monolithic fallback (detection retained, isolation "
                   "reduced)");
        else if (privsep_mode == AC_PRIVSEP_MODE_UNAVAILABLE_REQUIRED)
            logmsg(LOG_WARNING, "privsep: Vulkan JSON worker unavailable "
                   "but AC_PRIVSEP=required; worker failures will be "
                   "inconclusive, no monolithic fallback");
        else
            logmsg(LOG_INFO, "privsep: Vulkan JSON worker mode: %s",
                   ac_privsep_mode_name(privsep_mode));
        ac_privsep_publish_state();
    }
    {
        struct ac_proc_id self;

        /* Protect our own pid: a cheat that can ptrace-attach or debug the
         * daemon away is a cheat that can bypass everything else here too.
         * This only stops ptrace-based attacks (see the kernel module's
         * ptrace-deny hook) -- it does not stop SIGKILL from a
         * root-privileged attacker, which is outside what this module can
         * defend against by design (see README's threat-model notes). */
        memset(&self, 0, sizeof(self));
        self.pid = getpid();
        if (ioctl(dev_fd, AC_IOCTL_ADD_PROC, &self) < 0)
            logmsg(LOG_WARNING, "failed to self-protect (pid %d): %s",
                   self.pid, strerror(errno));
        else
            logmsg(LOG_INFO, "self-protected (pid %d)", self.pid);
    }
    {
        /* Checked once here, not polled: whether the OS itself is
         * virtualized can't change mid-boot the way RWX growth or
         * hidden modules can. LOG_WARNING/LOG_INFO only, deliberately
         * never LOG_ALERT/LOG_CRIT -- see cmd_vmcheck()'s own comment
         * block for why this must never auto-feed the ban pipeline. */
        char cpuid_vendor[16];
        char dmi_desc[192];
        int cpuid_hit = detect_hypervisor_cpuid(cpuid_vendor, sizeof(cpuid_vendor));
        int dmi_hit = detect_hypervisor_dmi(dmi_desc, sizeof(dmi_desc));

        if (cpuid_hit)
            logmsg(LOG_WARNING, "running inside a virtual machine "
                   "(CPUID vendor id: %s%s%s) -- informational, not a verdict",
                   cpuid_vendor, dmi_hit ? "; " : "", dmi_hit ? dmi_desc : "");
        else if (dmi_hit)
            logmsg(LOG_WARNING, "running inside a virtual machine "
                   "(%s) -- informational, not a verdict", dmi_desc);
        else
            logmsg(LOG_INFO, "no hypervisor detected (CPUID/DMI checks)");
    }
    {
        time_t next_sys = 0, next_mod = 0, next_scan = 0, next_baseline = 0;
        time_t next_render = 0, next_preload = 0, next_vklayer = 0;
        time_t next_implicit = 0;
        int sys_check_failing = 0;

        while (!g_stop) {
            struct ac_event_list el;
            struct timespec t0, t1;
            long waited_ms;
            time_t now;
            int got;

            /* Sweep deferred privsep workers every iteration: the
             * startup probe worker can outlive its reap window and be
             * recorded stale, and no new worker is forked by the
             * (monolithic) periodic checks to sweep it later. */
            ac_worker_reap_stale();
            memset(&el, 0, sizeof(el));
            el.block_ms = AC_MONITOR_BLOCK_MS;
            clock_gettime(CLOCK_MONOTONIC, &t0);
            got = ioctl(dev_fd, AC_IOCTL_GET_EVENTS, &el);
            clock_gettime(CLOCK_MONOTONIC, &t1);
            waited_ms = (t1.tv_sec - t0.tv_sec) * 1000L +
                        (t1.tv_nsec - t0.tv_nsec) / 1000000L;
            /* got < 0 here from a SIGTERM/SIGINT during the blocking
             * ioctl (-EINTR/-ERESTARTSYS, see the sigaction comment
             * above) must skip straight to the while(!g_stop) check --
             * otherwise the periodic checks and the fallback sleep
             * below would still run first, burning most of block_ms
             * and defeating the whole point of leaving SA_RESTART
             * unset. Any other ioctl failure (e.g. ENOTTY from a
             * legacy module) falls through to the fallback sleep as
             * before. */
            if (got < 0 && g_stop)
                break;
            if (got == 0) {
                unsigned int n_ev = clamp_event_count(el.count);

                for (i = 0; i < (int)n_ev; i++) {
                    struct ac_event *e = &el.events[i];

                    if (e->type == AC_EV_PTRACE || e->type == AC_EV_PROCESS_VM)
                        logmsg(LOG_ALERT, "%s pid=%d comm=%s %s",
                               ev_type_str(e->type), e->pid, e->comm, e->data);
                    else if (e->type == AC_EV_SYSCALL_HOOK ||
                             e->type == AC_EV_SYSCALL_REDIRECT ||
                             e->type == AC_EV_FORK_DROPPED)
                        logmsg(LOG_CRIT, "%s %s", ev_type_str(e->type), e->data);
                    else
                        logmsg(LOG_INFO, "%s pid=%d comm=%s %s",
                               ev_type_str(e->type), e->pid, e->comm, e->data);
                    if (e->type == AC_EV_SYSCALL_HOOK)
                        g_hook_level.accounted++;
                    else if (e->type == AC_EV_SYSCALL_REDIRECT)
                        g_redirect_level.accounted++;
                }
                note_ring_drops(el.dropped);
            }
            now = monotonic_seconds();
            if (now >= next_sys) {
                int rc = check_syscalls_periodic();

                /* Log a failing check once per transition, not every 5s;
                 * a check that can't run is a blind spot, not a clean
                 * table. */
                if (rc < 0 && !sys_check_failing)
                    logmsg(LOG_WARNING, "periodic syscall table check "
                           "failed: %s", strerror(errno));
                else if (rc >= 0 && sys_check_failing)
                    logmsg(LOG_INFO, "periodic syscall table check "
                           "recovered");
                sys_check_failing = rc < 0;
                next_sys = now + 5;
            }
            if (now >= next_mod) {
                check_modules_periodic();
                next_mod = now + 10;
            }
            if (now >= next_scan) {
                scan_protected_periodic();
                next_scan = now + ac_scan_check_interval();
            }
            if (now >= next_baseline) {
                check_baselines_periodic();
                next_baseline = now + ac_baseline_check_interval();
            }
            if (now >= next_render) {
                check_render_hooks_periodic();
                next_render = now + ac_render_hook_check_interval();
            }
            if (now >= next_preload) {
                check_ld_preload_periodic();
                next_preload = now + ac_ld_preload_check_interval();
            }
            if (now >= next_vklayer) {
                check_vk_layers_periodic();
                next_vklayer = now + ac_vk_layer_check_interval();
            }
            if (now >= next_implicit) {
                check_implicit_layers_periodic();
                next_implicit = now + ac_implicit_layer_check_interval();
            }
            /* Fallback for anything that doesn't actually honor block_ms
             * -- a module built before this field existed (ioctl number
             * mismatch -> ENOTTY), or the userspace mock, which answers
             * GET_EVENTS immediately regardless of block_ms (see
             * test/mock_anticheat.c). In either case the ioctl call
             * above returned almost instantly with no events, and
             * without this the loop would busy-spin at 100% CPU instead
             * of blocking. When the kernel *did* block for us (real
             * events made it return early, or it genuinely waited out
             * block_ms with nothing arriving) this is a no-op -- the
             * loop's cadence is unchanged from the old fixed sleep(1). */
            if ((got != 0 || el.count == 0) && waited_ms < AC_MONITOR_BLOCK_MS)
                usleep((useconds_t)(AC_MONITOR_BLOCK_MS - waited_ms) * 1000);
        }
    }
    logmsg(LOG_INFO, "anticheat daemon stopped");
    ac_close();
    closelog();
    return 0;
}

/* ------------------------------------------------------------------ */
static void usage(const char *prog)
{
    printf("usage: %s <command> [options]\n"
           "\n"
           "  status                     kernel module status\n"
           "  protect --pid N [--ns-of REFPID] [--starttime T] [--jit] | "
           "--comm NAME [--jit]\n"
           "  unprotect --pid N [--ns-of REFPID] [--starttime T]\n"
           "  list                       list protected processes\n"
           "  scan --pid N [--ns-of REFPID] [--hash [--save|--check]] [--check-hooks] "
           "[--check-preload]\n"
           "           [--check-vklayers] [--check-implicit-layers]\n"
           "  syscalls                   verify syscall table integrity\n"
           "  modules                    kernel module list + hidden module check\n"
           "  vmcheck                    VM/hypervisor detection (heuristic)\n"
           "  events [--watch]           dump security events\n"
           "  lock | unlock              pin / unpin the kernel module\n"
           "  start [--foreground]       run the monitoring daemon\n"
           "\n"
           "All commands except 'start' may also require root.\n",
           prog);
}

int main(int argc, char **argv)
{
    const char *cmd = argc > 1 ? argv[1] : "help";

    /* Internal re-exec target.  Must run before openat2 probing, root
     * checks, logs, NSS, baselines, or any other daemon initialization. */
    ac_privsep_worker_dispatch(argc, argv);   /* never returns for a worker */

    /* #96: probe openat2 ONCE at startup, before any threads, so a
     * container seccomp profile returning EPERM (or old kernel ENOSYS)
     * selects the openat()+O_NONBLOCK+fstat/S_ISREG(+O_NOFOLLOW) fallback
     * up front instead of every ac_open_regular silently failing. */
    {
        int openat2_ok = ac_openat2_probe();
        /* quiet when available; only warn (once) when not */
        if (!openat2_ok)
            fprintf(stderr, "ac_openat2_probe: openat2 unavailable; using fallback guards\n");
    }

    /* #34: probe privsep ONCE at startup for the commands that use the
     * Vulkan JSON worker (scan/start).  status probes lazily: it prefers
     * the daemon's published state and only falls back to a local probe
     * when that record is absent, invalid, or stale (see cmd_status()),
     * so a CLI that cannot start a worker must not warn before the
     * daemon's valid state has even been read.  A failed probe warns
     * loudly and selects the monolithic fallback unless
     * AC_PRIVSEP=required; see ac_privsep_probe(). */
    if (strcmp(cmd, "scan") == 0 || strcmp(cmd, "start") == 0)
        (void)ac_privsep_probe();

    if (geteuid() != 0 && strcmp(cmd, "help") != 0) {
        /* the kernel device enforces CAP_SYS_ADMIN anyway; pre-check helps */
        fprintf(stderr, "warning: this tool is designed to run as root\n");
    }

    if (strcmp(cmd, "status") == 0)
        return cmd_status();
    if (strcmp(cmd, "protect") == 0)
        return cmd_protect(argc - 2, argv + 2);
    if (strcmp(cmd, "unprotect") == 0)
        return cmd_unprotect(argc - 2, argv + 2);
    if (strcmp(cmd, "list") == 0)
        return cmd_list();
    if (strcmp(cmd, "scan") == 0)
        return cmd_scan(argc - 2, argv + 2);
    if (strcmp(cmd, "syscalls") == 0)
        return cmd_syscalls();
    if (strcmp(cmd, "modules") == 0)
        return cmd_modules();
    if (strcmp(cmd, "vmcheck") == 0)
        return cmd_vmcheck();
    if (strcmp(cmd, "events") == 0)
        return cmd_events(argc - 2, argv + 2);
    if (strcmp(cmd, "lock") == 0)
        return cmd_lock(1);
    if (strcmp(cmd, "unlock") == 0)
        return cmd_lock(0);
    if (strcmp(cmd, "start") == 0)
        return cmd_start(argc - 2, argv + 2);
    if (strcmp(cmd, "help") == 0 || strcmp(cmd, "--help") == 0 ||
        strcmp(cmd, "-h") == 0) {
        usage(argv[0]);
        return 0;
    }
    fprintf(stderr, "unknown command '%s'\n\n", cmd);
    usage(argv[0]);
    return 1;
}
