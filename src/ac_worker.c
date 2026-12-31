/*
 * SPDX-License-Identifier: MIT OR GPL-2.0-only
 *
 * ac_worker.c - sandboxed parser-worker lifecycle (#34); see ac_worker.h.
 * Moved verbatim from anticheat_daemon.c's Vulkan manifest worker; the
 * protocol-specific parts (wire format, reply validation, the syscall
 * allowlist, the hidden subcommand) stay with each parser.
 */
#define _GNU_SOURCE
#include "ac_worker.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <asm/unistd.h>

pid_t g_ac_worker_stale_pids[AC_WORKER_STALE_SLOTS];
const char *g_ac_worker_stale_kind[AC_WORKER_STALE_SLOTS];

static _Noreturn void ac_worker_harden_fail(void)
{
    _exit(126);
}

static int ac_worker_cap_last(void)
{
    char buf[32];
    ssize_t n;
    int cap = CAP_LAST_CAP;
    int fd;
    long v;

    memset(buf, 0, sizeof(buf));
    fd = open("/proc/sys/kernel/cap_last_cap", O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        ac_worker_harden_fail();
    n = read(fd, buf, sizeof(buf) - 1);
    if (n <= 0)
        ac_worker_harden_fail();
    if (close(fd) < 0)
        ac_worker_harden_fail();
    v = strtol(buf, NULL, 10);
    if (v >= 0 && v < 256)
        cap = (int)v;
    else
        ac_worker_harden_fail();
    return cap;
}

static void ac_worker_clear_caps(void)
{
    struct __user_cap_header_struct hdr;
    struct __user_cap_data_struct data[_LINUX_CAPABILITY_U32S_3];

    memset(&hdr, 0, sizeof(hdr));
    memset(data, 0, sizeof(data));
    hdr.version = _LINUX_CAPABILITY_VERSION_3;
    hdr.pid = 0;
    if (syscall(SYS_capset, &hdr, data) < 0)
        ac_worker_harden_fail();
}

/* Final core policy may clear CAP_SETUID/CAP_SETGID/CAP_SETPCAP from
 * *effective* while retaining permitted + bounding solely for spawning.
 * Re-raise only what inherited permitted already contains.  Nothing is
 * added to bounding; all of it is removed below. */
static void ac_worker_raise_spawn_caps(void)
{
    static const int spawn_caps[] = { CAP_SETUID, CAP_SETGID, CAP_SETPCAP };
    struct __user_cap_header_struct hdr;
    struct __user_cap_data_struct data[_LINUX_CAPABILITY_U32S_3];
    size_t i;

    memset(&hdr, 0, sizeof(hdr));
    memset(data, 0, sizeof(data));
    hdr.version = _LINUX_CAPABILITY_VERSION_3;
    hdr.pid = 0;
    if (syscall(SYS_capget, &hdr, data) < 0)
        ac_worker_harden_fail();
    for (i = 0; i < sizeof(spawn_caps) / sizeof(spawn_caps[0]); i++) {
        int cap = spawn_caps[i];
        uint32_t bit = 1U << (cap % 32);

        if (data[cap / 32].permitted & bit)
            data[cap / 32].effective |= bit;
    }
    if (syscall(SYS_capset, &hdr, data) < 0)
        ac_worker_harden_fail();
}

/* ENOSYS fallback for close_range(): enumerate the actually-open
 * descriptors via a raw getdents64 on /proc/self/fd (stack buffer, no
 * opendir/malloc -- this runs in the forked child before exec, where
 * libc allocation state inherited from a parent is not safe to touch)
 * and close those in [first,last].  The RLIMIT_NOFILE soft limit does
 * NOT bound this: descriptors already open above a lowered soft limit
 * would survive a limit-bounded loop and trip the worker entry gate.
 * Closing happens after the directory is closed, in batches, with a
 * fresh enumeration per batch, so mutating the fd table mid-scan
 * cannot disturb the iteration.  Any failure to enumerate is a
 * hardening failure -- never a silent partial close. */
void ac_worker_close_range_enosys(unsigned int first, unsigned int last)
{
    for (;;) {
        char buf[1024];
        int batch[512];
        int count = 0, batch_full = 0, dir_fd, i;
        ssize_t n;

        dir_fd = open("/proc/self/fd", O_RDONLY | O_CLOEXEC | O_DIRECTORY);
        if (dir_fd < 0)
            ac_worker_harden_fail();
        for (;;) {
            size_t off = 0;

            n = syscall(SYS_getdents64, dir_fd, buf, sizeof(buf));
            if (n < 0 && errno == EINTR)
                continue;
            if (n < 0) {
                close(dir_fd);
                ac_worker_harden_fail();
            }
            if (n == 0)
                break;
            while (off + 19 <= (size_t)n && !batch_full) {
                unsigned short reclen;
                const char *name;
                size_t maxn, name_len, k;
                unsigned long long v = 0;

                memcpy(&reclen, buf + off + 16, sizeof(reclen));
                if (reclen < 19 || off + reclen > (size_t)n) {
                    close(dir_fd);
                    ac_worker_harden_fail();
                }
                name = buf + off + 19;
                /* d_reclen includes alignment padding after the NUL,
                 * whose bytes are arbitrary (reused buffer): measure
                 * the name with a bounded strnlen and harden-fail if
                 * no NUL exists within the record at all. */
                maxn = (size_t)reclen - 19;
                name_len = strnlen(name, maxn);
                if (name_len == maxn) {
                    close(dir_fd);
                    ac_worker_harden_fail();
                }
                if (name_len > 0 && name_len < 16) {
                    int numeric = 1;

                    for (k = 0; k < name_len; k++) {
                        if (name[k] < '0' || name[k] > '9') {
                            numeric = 0;
                            break;
                        }
                        v = v * 10 + (unsigned long long)(name[k] - '0');
                    }
                    if (numeric && v >= first && v <= last &&
                        v != (unsigned int)dir_fd) {
                        if (count >= (int)(sizeof(batch) / sizeof(batch[0])))
                            batch_full = 1;
                        else
                            batch[count++] = (int)v;
                    }
                }
                off += reclen;
            }
            if (batch_full)
                break;
        }
        close(dir_fd);
        for (i = 0; i < count; i++)
            (void)close(batch[i]);
        if (!batch_full)
            return;
    }
}

/* close_range(first,last): any failure other than ENOSYS (pre-5.9
 * kernels) is a hardening failure; ENOSYS uses the enumerating
 * fallback above. */
static void ac_worker_close_range(unsigned int first, unsigned int last)
{
    if (first > last)
        return;
    if (close_range(first, last, 0) == 0)
        return;
    if (errno != ENOSYS)
        ac_worker_harden_fail();
    ac_worker_close_range_enosys(first, last);
}

static void ac_worker_close_extra_fds(int keep_a, int keep_b)
{
    unsigned int a = (unsigned int)keep_a, b = (unsigned int)keep_b, tmp;

    if (keep_a < 3 || keep_b < 3 || keep_a == keep_b)
        ac_worker_harden_fail();
    if (a > b) { tmp = a; a = b; b = tmp; }
    /* everything except the two kept fds: [3,a-1] [a+1,b-1] [b+1,UINT_MAX].
     * The upper range MUST use unsigned arithmetic: (int)~0U is -1, so a
     * signed comparison would never close anything above b -- inherited
     * non-CLOEXEC fds there (the daemon's device/log/lock fds in start
     * mode) would survive exec and trip the worker's entry gate. */
    if (a > 3U)
        ac_worker_close_range(3U, a - 1U);
    if (a + 1U < b)
        ac_worker_close_range(a + 1U, b - 1U);
    if (b < ~0U)
        ac_worker_close_range(b + 1U, ~0U);
}

/* Move *fd above 2 when it landed below 3 (a caller started with a
 * standard descriptor closed, so socketpair()/open() recycled 0/1/2 for
 * the retained fds).  Closing stdio in the child must never close a
 * retained fd.  On success *fd holds the (possibly new) descriptor and
 * 0 is returned.  On failure -1 is returned and *fd is UNCHANGED: the
 * caller still owns the original descriptor, so its cleanup path can
 * (and must) close it -- overwriting *fd with -1 before the dup
 * succeeds would leak it. */
int ac_worker_move_fd_above_2(int *fd)
{
    int moved;

    if (fd == NULL || *fd < 0)
        return -1;
    if (*fd >= 3)
        return 0;
    moved = fcntl(*fd, F_DUPFD_CLOEXEC, 3);
    if (moved < 0)
        return -1;          /* *fd is still owned by the caller */
    if (close(*fd) < 0) {
        close(moved);
        return -1;          /* *fd unchanged (still open, or EBADF gone) */
    }
    *fd = moved;
    return 0;
}

/* Sandbox + self-death setup happens in the forked child BEFORE exec.
 * In particular bounding-set removal needs CAP_SETPCAP, which would be
 * lost if bounding were cleared after setresuid().  Every hardening
 * failure _exit()s; none is ignored. */
_Noreturn void ac_worker_exec_limited(int exe_fd, int sock_fd,
                                      const char *worker_cmd,
                                      unsigned long as_limit)
{
    int cap, last_cap, sig, std_fd;
    struct rlimit cpu, no_core, as;
    struct sigaction default_action;
    sigset_t empty_signal_set;
    char fd_arg[32];
    char *const child_argv[] = {
        (char *)"anticheat", (char *)worker_cmd, fd_arg, NULL
    };
    char *const child_envp[] = { NULL };

    /* Retained fds above 2 FIRST (the caller may have moved them too):
     * with a stdio slot closed at startup, socketpair()/open() can
     * recycle 0/1/2, and closing stdio must never close a retained fd. */
    if (ac_worker_move_fd_above_2(&exe_fd) < 0 ||
        ac_worker_move_fd_above_2(&sock_fd) < 0)
        ac_worker_harden_fail();

    /* No inherited environment, stdio, blocked signals, or signal
     * dispositions: exec resets caught handlers but preserves ignored
     * ones, so reset every resettable signal to SIG_DFL here -- most
     * importantly SIGALRM, whose default action is the self-kill.
     * EBADF on a stdio close just means it was already closed. */
    for (std_fd = 0; std_fd < 3; std_fd++)
        if (close(std_fd) < 0 && errno != EBADF)
            ac_worker_harden_fail();
    if (sigemptyset(&empty_signal_set) < 0 ||
        sigprocmask(SIG_SETMASK, &empty_signal_set, NULL) < 0)
        ac_worker_harden_fail();
    memset(&default_action, 0, sizeof(default_action));
    default_action.sa_handler = SIG_DFL;
    if (sigemptyset(&default_action.sa_mask) < 0)
        ac_worker_harden_fail();
    for (sig = 1; sig < NSIG; sig++) {
        if (sig == SIGKILL || sig == SIGSTOP || sig == 32 || sig == 33)
            continue;       /* unresettable, or glibc-reserved (SIGCANCEL/
                            * SIGSETXID): sigaction() EINVALs on these */
        if (sigaction(sig, &default_action, NULL) < 0)
            ac_worker_harden_fail();
    }
    /* The worker protocol is fd 3 exactly: renumber the inherited socket
     * there now (0/1/2 are already closed), moving exe_fd out of the way
     * first if it happens to occupy 3.  worker_main() then refuses to
     * run unless fd 3 is the only open fd and a SEQPACKET socket. */
    if (exe_fd == 3 && sock_fd != 3) {
        int moved_exe = fcntl(exe_fd, F_DUPFD_CLOEXEC, 10);

        if (moved_exe < 0 || close(exe_fd) < 0)
            ac_worker_harden_fail();
        exe_fd = moved_exe;
    }
    if (sock_fd != 3) {
        if (dup2(sock_fd, 3) < 0 || close(sock_fd) < 0)
            ac_worker_harden_fail();
        sock_fd = 3;
    }
    if (fcntl(sock_fd, F_SETFD, 0) < 0)
        ac_worker_harden_fail();
    if (fcntl(exe_fd, F_SETFD, FD_CLOEXEC) < 0)
        ac_worker_harden_fail();
    ac_worker_close_extra_fds(sock_fd, exe_fd);

    /* Drop supplementary groups + UID/GID, then every capability set.
     * We do not leave KEEPCAPS set; no_new_privs + empty bounding prevent
     * a re-exec from regaining anything. */
    ac_worker_raise_spawn_caps();
    if (prctl(PR_SET_KEEPCAPS, 0, 0, 0, 0) < 0)
        ac_worker_harden_fail();
    if (prctl(PR_SET_SECUREBITS, 0, 0, 0, 0) < 0)
        ac_worker_harden_fail();
    last_cap = ac_worker_cap_last();
    for (cap = 0; cap <= last_cap; cap++)
        if (prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) < 0)
            ac_worker_harden_fail();
    if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) < 0)
        ac_worker_harden_fail();
    if (syscall(SYS_setgroups, 0, NULL) < 0)
        ac_worker_harden_fail();
    if (syscall(SYS_setresgid, AC_WORKER_GID, AC_WORKER_GID,
                AC_WORKER_GID) < 0)
        ac_worker_harden_fail();
    if (syscall(SYS_setresuid, AC_WORKER_UID, AC_WORKER_UID,
                AC_WORKER_UID) < 0)
        ac_worker_harden_fail();
    ac_worker_clear_caps();
    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) < 0)
        ac_worker_harden_fail();
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0)
        ac_worker_harden_fail();

    /* RLIMIT_CPU sends SIGKILL at its hard bound; alarm() independently
     * arms SIGALRM.  Both alarm state and RLIMIT survive execve.
     * Neither ends a worker that another process of its uid has stopped;
     * ac_worker_reap() kills that one. */
    no_core.rlim_cur = 0;
    no_core.rlim_max = 0;
    if (setrlimit(RLIMIT_CORE, &no_core) < 0)
        ac_worker_harden_fail();
    cpu.rlim_cur = AC_WORKER_TIMEOUT_SEC;
    cpu.rlim_max = AC_WORKER_TIMEOUT_SEC;
    if (setrlimit(RLIMIT_CPU, &cpu) < 0)
        ac_worker_harden_fail();
    /* Optional address-space ceiling for workers whose legal inputs
     * can drive large allocations; 0 leaves the inherited limit alone.
     * A ceiling only ever lowers the inherited soft and hard limits:
     * raising a tighter inherited hard limit would fail with EPERM here
     * (capabilities are already gone) and kill every such worker, and
     * raising a tighter soft limit would loosen the operator's bound.
     * Applied before exec, so it also bounds the re-exec'd image. */
    if (as_limit) {
        rlim_t cap = (rlim_t)as_limit;

        if (getrlimit(RLIMIT_AS, &as) < 0)
            ac_worker_harden_fail();
        if (as.rlim_max > cap)
            as.rlim_max = cap;
        if (as.rlim_cur > as.rlim_max)
            as.rlim_cur = as.rlim_max;
        if (setrlimit(RLIMIT_AS, &as) < 0)
            ac_worker_harden_fail();
    }
    (void)alarm(AC_WORKER_TIMEOUT_SEC);

    {
        int fd_len = snprintf(fd_arg, sizeof(fd_arg), "%d", sock_fd);

        if (fd_len < 0 || (size_t)fd_len >= sizeof(fd_arg))
            ac_worker_harden_fail();
    }
    /* Re-exec this daemon; pre-opened exe_fd avoids any filesystem
     * lookup after privileges are removed.  Only sock_fd survives. */
    (void)fexecve(exe_fd, child_argv, child_envp);
    ac_worker_harden_fail();
}

_Noreturn void ac_worker_exec(int exe_fd, int sock_fd, const char *worker_cmd)
{
    ac_worker_exec_limited(exe_fd, sock_fd, worker_cmd, 0);
}

/* Raw BPF, kill-process seccomp; no libseccomp dependency.  Architecture
 * is checked first, x32 syscall numbers are rejected, and only the
 * caller's reviewed syscalls (at most AC_WORKER_SECCOMP_MAX_SYSCALLS)
 * are allowed.  Filter memory is stack-resident until prctl()
 * returns; no libc work follows successful installation. */
int ac_worker_seccomp_install(const int *allowed, size_t allowed_count)
{
#ifndef __x86_64__
    (void)allowed;
    (void)allowed_count;
    return -1;
#else
    struct sock_filter filter[6 + (AC_WORKER_SECCOMP_MAX_SYSCALLS * 2) + 1];
    size_t i, j = 0;
    struct sock_fprog prog;

    if (!allowed || allowed_count > AC_WORKER_SECCOMP_MAX_SYSCALLS)
        return -1;
    filter[j++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
        (uint32_t)offsetof(struct seccomp_data, arch));
    filter[j++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
        AUDIT_ARCH_X86_64, 1, 0);
    filter[j++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K,
        SECCOMP_RET_KILL_PROCESS);
    filter[j++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
        (uint32_t)offsetof(struct seccomp_data, nr));
    filter[j++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K,
        (uint32_t)__X32_SYSCALL_BIT, 0, 1);
    filter[j++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K,
        SECCOMP_RET_KILL_PROCESS);
    for (i = 0; i < allowed_count; i++) {
        filter[j++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
            (uint32_t)allowed[i], 0, 1);
        filter[j++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K,
            SECCOMP_RET_ALLOW);
    }
    filter[j++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K,
        SECCOMP_RET_KILL_PROCESS);
    prog.len = (unsigned short)j;
    prog.filter = filter;
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0)
        return -1;
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) < 0)
        return -1;
    return 0;
#endif
}

/* Entry gate for the hidden subcommand: refuse to run unless sock_fd is
 * exactly 3, 3 is an AF_UNIX SOCK_SEQPACKET socket, and nothing else is
 * open (the /proc/self/fd listing taken here is the evidence; the
 * directory's own fd is the one allowed exception).  Runs BEFORE the
 * seccomp filter, since it needs openat/readdir/getsockopt. */
int ac_worker_fd_valid(int sock_fd)
{
    struct stat st;
    int domain = -1, type = -1;
    socklen_t domain_len = sizeof(domain), type_len = sizeof(type);
    DIR *d;
    struct dirent *de;
    int dir_fd, seen_sock = 0;

    if (sock_fd != 3)
        return 0;
    if (fstat(sock_fd, &st) < 0 || !S_ISSOCK(st.st_mode))
        return 0;
    if (getsockopt(sock_fd, SOL_SOCKET, SO_DOMAIN, &domain, &domain_len) < 0 ||
        domain != AF_UNIX)
        return 0;
    if (getsockopt(sock_fd, SOL_SOCKET, SO_TYPE, &type, &type_len) < 0 ||
        type != SOCK_SEQPACKET)
        return 0;
    d = opendir("/proc/self/fd");
    if (!d)
        return 0;
    dir_fd = dirfd(d);
    while ((de = readdir(d)) != NULL) {
        char *end = NULL;
        long fd;

        if (de->d_name[0] < '0' || de->d_name[0] > '9')
            continue;
        fd = strtol(de->d_name, &end, 10);
        if (!end || *end != '\0' || fd < 0 || fd > INT_MAX) {
            closedir(d);
            return 0;
        }
        if ((int)fd == dir_fd)
            continue;
        if ((int)fd != sock_fd) {
            closedir(d);
            return 0;       /* something else is open: refuse */
        }
        seen_sock = 1;
    }
    closedir(d);
    return seen_sock;
}

void ac_worker_reap_stale(void)
{
    int i;

    for (i = 0; i < AC_WORKER_STALE_SLOTS; i++) {
        if (g_ac_worker_stale_pids[i] > 0) {
            pid_t r = waitpid(g_ac_worker_stale_pids[i], NULL, WNOHANG);

            if (r == g_ac_worker_stale_pids[i] || (r < 0 && errno == ECHILD)) {
                g_ac_worker_stale_pids[i] = 0;
                g_ac_worker_stale_kind[i] = NULL;
            }
        }
    }
}

/* Is a deferred-reap slot free?  Checked after ac_worker_reap_stale()
 * before every fork: with no slot, a worker that misses its reap
 * deadline could not be tracked and would be dropped as a permanent
 * zombie (ac_worker_abandon() would have nowhere to put it), so the
 * caller refuses to fork and the request is inconclusive (EAGAIN)
 * until a later sweep frees a slot. */
int ac_worker_stale_slot_free(void)
{
    int i;

    for (i = 0; i < AC_WORKER_STALE_SLOTS; i++)
        if (g_ac_worker_stale_pids[i] == 0)
            return 1;
    return 0;
}

/* Same, for one worker kind (its hidden subcommand): a free slot must
 * exist AND the kind must hold fewer than its AC_WORKER_MAX_STALE
 * quota.  The table has one quota per kind, so stuck workers of one
 * kind can never take the slots another kind needs to start (#162). */
int ac_worker_stale_slot_free_for(const char *worker_cmd)
{
    int i, held = 0;

    if (!ac_worker_stale_slot_free())
        return 0;
    for (i = 0; i < AC_WORKER_STALE_SLOTS; i++)
        if (g_ac_worker_stale_pids[i] != 0 && g_ac_worker_stale_kind[i] &&
            worker_cmd && strcmp(g_ac_worker_stale_kind[i], worker_cmd) == 0)
            held++;
    return held < AC_WORKER_MAX_STALE;
}

static void ac_worker_abandon(pid_t pid, const char *worker_cmd)
{
    int i;

    ac_worker_reap_stale();
    for (i = 0; i < AC_WORKER_STALE_SLOTS; i++) {
        if (g_ac_worker_stale_pids[i] == 0) {
            g_ac_worker_stale_pids[i] = pid;
            g_ac_worker_stale_kind[i] = worker_cmd;
            return;
        }
    }
}

static int ac_worker_waitpid(pid_t pid, int timeout_ms)
{
    struct timespec start, now;
    int elapsed_ms;

    if (clock_gettime(CLOCK_MONOTONIC, &start) < 0)
        return -1;
    for (;;) {
        pid_t r = waitpid(pid, NULL, WNOHANG);

        if (r == pid)
            return 0;
        if (r < 0 && errno != EINTR)
            return -1;
        if (clock_gettime(CLOCK_MONOTONIC, &now) < 0)
            return -1;
        elapsed_ms = (int)((now.tv_sec - start.tv_sec) * 1000L +
                           (now.tv_nsec - start.tv_nsec) / 1000000L);
        if (elapsed_ms >= timeout_ms) {
            errno = ETIMEDOUT;
            return -1;
        }
        /* Sleeping is bounded; EINTR does not extend the deadline. */
        {
            struct timespec req = { 0, 10000000L }; /* 10 ms */
            (void)nanosleep(&req, NULL);
        }
    }
}

/* Spawn one sandboxed worker and hand the parent its socket and pid.
 * Shared by every worker exchange; the caller owns the
 * socket and must reap (bounded) the pid.  Returns 0 or -1 with errno
 * set (EAGAIN when no stale-reap slot is free, in which case an
 * earlier abandoned worker could not be tracked if we forked). */
int ac_worker_spawn_limited(const char *worker_cmd, unsigned long as_limit,
                            int *sock_out, pid_t *pid_out)
{
    int socks[2] = { -1, -1 };
    int exe_fd = -1;
    pid_t pid;
    int saved;

    ac_worker_reap_stale();
    if (!ac_worker_stale_slot_free_for(worker_cmd)) {
        errno = EAGAIN;     /* inconclusive; a later sweep frees a slot */
        return -1;
    }
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, socks) < 0)
        return -1;
    exe_fd = open("/proc/self/exe", O_RDONLY | O_CLOEXEC);
    if (exe_fd < 0)
        goto fail;
    /* Retained fds above 2 before forking (a caller with closed stdio
     * recycles those slots in socketpair()/open()); the child also
     * re-checks in ac_worker_exec(). */
    if (ac_worker_move_fd_above_2(&socks[1]) < 0 ||
        ac_worker_move_fd_above_2(&exe_fd) < 0)
        goto fail;      /* closes every fd still >= 0, incl. any
                         * descriptor a failed move left untouched */
    pid = fork();
    if (pid < 0)
        goto fail;
    if (pid == 0) {
        if (close(socks[0]) < 0)
            _exit(126);
        ac_worker_exec_limited(exe_fd, socks[1], worker_cmd, as_limit);
    }
    close(socks[1]);
    close(exe_fd);
    *sock_out = socks[0];
    *pid_out = pid;
    return 0;

fail:
    saved = errno;
    if (socks[0] >= 0)
        close(socks[0]);
    if (socks[1] >= 0)
        close(socks[1]);
    if (exe_fd >= 0)
        close(exe_fd);
    errno = saved;
    return -1;
}

int ac_worker_spawn(const char *worker_cmd, int *sock_out, pid_t *pid_out)
{
    return ac_worker_spawn_limited(worker_cmd, 0, sock_out, pid_out);
}

/* Bounded reap: closing the socket already ends a worker waiting for
 * input.  One that is still there after the first wait is killed: its own
 * limits can't end it while it is stopped, and any process of its uid can
 * stop it.  Enough of those would use up the kind's stale quota, and no
 * worker of that kind could start.  The pid can't have been reused, as it hasn't been reaped.  Only a
 * worker that outlasts that too (it is stuck in the kernel, or we may not
 * signal it) is tracked in the stale table rather than blocking the scan. */
void ac_worker_reap(pid_t pid, const char *worker_cmd)
{
    if (pid <= 0 ||
        ac_worker_waitpid(pid, 250) == 0 || errno != ETIMEDOUT)
        return;
    (void)kill(pid, SIGKILL);
    if (ac_worker_waitpid(pid, 250) < 0 && errno == ETIMEDOUT)
        ac_worker_abandon(pid, worker_cmd);
}

/* Absolute-deadline helpers for worker exchanges.  SEQPACKET sends
 * are all-or-nothing packets: poll for writability, then one
 * non-blocking send must carry the whole packet, or the exchange is
 * inconclusive.  Received packets are size-checked with MSG_TRUNC so
 * an oversized reply is rejected, never silently cut. */
int ac_worker_remaining_ms(const struct timespec *start, uint32_t deadline_ms)
{
    struct timespec now, deadline;
    long rem_ms;
    long rem_ns;

    if (clock_gettime(CLOCK_MONOTONIC, &now) < 0)
        return -1;
    deadline.tv_sec = start->tv_sec + (time_t)(deadline_ms / 1000U);
    deadline.tv_nsec = start->tv_nsec +
                       (long)(deadline_ms % 1000U) * 1000000L;
    if (deadline.tv_nsec >= 1000000000L) {
        deadline.tv_sec++;
        deadline.tv_nsec -= 1000000000L;
    }
    if (now.tv_sec > deadline.tv_sec ||
        (now.tv_sec == deadline.tv_sec && now.tv_nsec >= deadline.tv_nsec))
        return 0;
    rem_ns = (long)(deadline.tv_sec - now.tv_sec) * 1000000000L +
             (deadline.tv_nsec - now.tv_nsec);
    if (rem_ns <= 0)
        return 0;
    /* Round up fractional ms so poll does not expire before the deadline. */
    rem_ms = (rem_ns + 999999L) / 1000000L;
    if (rem_ms > INT_MAX)
        rem_ms = INT_MAX;
    return (int)rem_ms;
}

/* One SCM_RIGHTS descriptor alongside a whole packet. */
static ssize_t ac_worker_sendmsg_fd(int sock, const void *buf, size_t len,
                                    int pass_fd)
{
    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } ctrl;
    struct msghdr msg;
    struct iovec iov;
    struct cmsghdr *c;

    memset(&ctrl, 0, sizeof(ctrl));
    memset(&msg, 0, sizeof(msg));
    iov.iov_base = (void *)buf;
    iov.iov_len = len;
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = ctrl.buf;
    msg.msg_controllen = sizeof(ctrl.buf);
    c = CMSG_FIRSTHDR(&msg);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c), &pass_fd, sizeof(pass_fd));
    return sendmsg(sock, &msg, MSG_NOSIGNAL | MSG_DONTWAIT);
}

static int ac_worker_send_packet(int sock, const void *buf, size_t len,
                                 int pass_fd, const struct timespec *start,
                                 uint32_t deadline_ms)
{
    for (;;) {
        int remaining = ac_worker_remaining_ms(start, deadline_ms);
        struct pollfd pfd;
        ssize_t n;
        int rc;

        if (remaining <= 0) {
            errno = ETIMEDOUT;
            return -1;
        }
        pfd.fd = sock;
        pfd.events = POLLOUT;
        pfd.revents = 0;
        rc = poll(&pfd, 1, remaining);
        if (rc == 0) {
            if (ac_worker_remaining_ms(start, deadline_ms) > 0)
                continue;
            errno = ETIMEDOUT;
            return -1;
        }
        if (rc < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (!(pfd.revents & POLLOUT)) {
            errno = EIO;
            return -1;
        }
        if (ac_worker_remaining_ms(start, deadline_ms) <= 0) {
            errno = ETIMEDOUT;
            return -1;
        }
        if (pass_fd < 0)
            n = send(sock, buf, len, MSG_NOSIGNAL | MSG_DONTWAIT);
        else
            n = ac_worker_sendmsg_fd(sock, buf, len, pass_fd);
        if (n == (ssize_t)len) {
            /* Resumed after the deadline between the clock check and
             * send(): a full packet still transferred is not a timely
             * exchange.  The next receive would reject the expired
             * batch anyway, so report ETIMEDOUT and let the caller close
             * the exchange rather than retrying a packet already sent. */
            if (ac_worker_remaining_ms(start, deadline_ms) <= 0) {
                errno = ETIMEDOUT;
                return -1;
            }
            return 0;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK ||
                      errno == EINTR))
            continue;
        if (n >= 0 && n < (ssize_t)len)
            errno = EIO;    /* short packet: stream alignment lost */
        return -1;
    }
}

int ac_worker_send(int sock, const void *buf, size_t len,
                   const struct timespec *start, uint32_t deadline_ms)
{
    return ac_worker_send_packet(sock, buf, len, -1, start, deadline_ms);
}

int ac_worker_send_fd(int sock, const void *buf, size_t len, int pass_fd,
                      const struct timespec *start, uint32_t deadline_ms)
{
    if (pass_fd < 0) {
        errno = EBADF;
        return -1;
    }
    return ac_worker_send_packet(sock, buf, len, pass_fd, start, deadline_ms);
}

int ac_worker_recv(int sock, void *buf, size_t len,
                   const struct timespec *start, uint32_t deadline_ms)
{
    for (;;) {
        int remaining = ac_worker_remaining_ms(start, deadline_ms);
        struct pollfd pfd;
        ssize_t n;
        int rc;

        if (remaining <= 0) {
            errno = ETIMEDOUT;
            return -1;
        }
        pfd.fd = sock;
        pfd.events = POLLIN;
        pfd.revents = 0;
        rc = poll(&pfd, 1, remaining);
        if (rc == 0) {
            if (ac_worker_remaining_ms(start, deadline_ms) > 0)
                continue;
            errno = ETIMEDOUT;
            return -1;
        }
        if (rc < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        /* A worker that has sent its final reply closes the socket
         * and exits, so the last batch reply legitimately arrives
         * with POLLIN|POLLHUP together.  Drain the queued packet
         * first (exactly as the single-shot exchange does); only a
         * hangup/error with nothing readable is a failure.  A recv
         * that returns 0 (EOF, no packet) falls through to EIO. */
        if (!(pfd.revents & POLLIN)) {
            if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
                errno = EIO;
                return -1;
            }
            continue;
        }
        n = recv(sock, buf, len, MSG_TRUNC | MSG_DONTWAIT);
        if (n == (ssize_t)len) {
            /* Readiness can arrive just as the budget expires: a reply
             * accepted after the deadline must not count, or a late
             * batch could report the worker as recovered.  A reply
             * still within budget (including POLLIN|POLLHUP drained
             * above) is accepted. */
            if (ac_worker_remaining_ms(start, deadline_ms) <= 0) {
                errno = ETIMEDOUT;
                return -1;
            }
            return 0;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK ||
                      errno == EINTR))
            continue;
        errno = (n > (ssize_t)len) ? EMSGSIZE : EIO;
        return -1;
    }
}

/* Worker side: one blocking packet plus at most one SCM_RIGHTS
 * descriptor.  Returns the packet's true length (MSG_TRUNC, so the
 * caller's exact-length check rejects an oversized packet) with
 * *fd_out set to the received descriptor, or -1 when the receive
 * fails or the control data is anything but exactly one descriptor
 * (every descriptor that did arrive is closed first). */
ssize_t ac_worker_recv_fd(int sock, void *buf, size_t len, int *fd_out)
{
    union {
        char buf[CMSG_SPACE(sizeof(int) * 4)];
        struct cmsghdr align;
    } ctrl;
    struct msghdr msg;
    struct iovec iov;
    struct cmsghdr *c;
    int got = -1, extra = 0;
    ssize_t n;

    *fd_out = -1;
    memset(&ctrl, 0, sizeof(ctrl));
    memset(&msg, 0, sizeof(msg));
    iov.iov_base = buf;
    iov.iov_len = len;
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = ctrl.buf;
    msg.msg_controllen = sizeof(ctrl.buf);
    do
        n = recvmsg(sock, &msg, MSG_TRUNC | MSG_CMSG_CLOEXEC);
    while (n < 0 && errno == EINTR);
    if (n < 0)
        return -1;
    for (c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
        size_t nfds, k;

        if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS ||
            c->cmsg_len < CMSG_LEN(0)) {
            extra = 1;
            continue;
        }
        nfds = (c->cmsg_len - CMSG_LEN(0)) / sizeof(int);
        for (k = 0; k < nfds; k++) {
            int fd;

            memcpy(&fd, CMSG_DATA(c) + k * sizeof(int), sizeof(fd));
            if (got < 0 && !extra) {
                got = fd;
            } else {
                extra = 1;
                (void)close(fd);
            }
        }
    }
    if (extra || got < 0 || (msg.msg_flags & MSG_CTRUNC)) {
        if (got >= 0)
            (void)close(got);
        errno = EPROTO;
        return -1;
    }
    *fd_out = got;
    return n;
}
