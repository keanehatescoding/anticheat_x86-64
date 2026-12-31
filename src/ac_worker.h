/*
 * ac_worker.h - sandboxed parser-worker lifecycle (#34).
 *
 * The daemon's privilege-separated parsers run in a short-lived worker:
 * the privileged parent forks, and the child drops to the shared
 * nobody/nogroup ids, clears every capability set, sets no_new_privs,
 * resets signals, closes every fd but the protocol socket, arms a 1 s
 * CPU limit and alarm, and re-execs this same binary (from a
 * pre-opened /proc/self/exe) with a hidden subcommand.  The re-exec'd
 * worker re-applies PR_SET_DUMPABLE=0, refuses to run unless fd 3 is
 * the only open fd and is an AF_UNIX SOCK_SEQPACKET socket, and
 * installs its own kill-process seccomp allowlist before reading any
 * input.
 *
 * This layer owns only that lifecycle: spawning, the sandbox setup,
 * the worker entry gate, the seccomp installer, bounded reaping (with a
 * small table of abandoned workers swept before every fork), and
 * deadline-bounded SEQPACKET send/receive.  Each parser supplies its
 * own hidden subcommand, wire format, reply validation and syscall
 * allowlist.  The users, all in anticheat_daemon.c, are the Vulkan
 * manifest worker (ac_vklayer_*), the ELF symbol worker (ac_elf_*) and
 * the environ worker (ac_env_*).
 *
 * Every hardening step in the forked child _exit()s on failure; none is
 * ignored.
 */
#ifndef AC_WORKER_H
#define AC_WORKER_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <time.h>

/* 65534 is the conventional nobody/nogroup id, SHARED with every other
 * nobody process -- it is not a unique dedicated identity, and isolation
 * must not be read as coming from the uid.  It comes from zero
 * capabilities, no_new_privs, the seccomp filter, empty env/fds, the
 * 1s self-kill, and (post-exec, in each worker's entry point) the
 * non-dumpable flag that blocks new ptrace attaches by same-uid
 * processes.  None of that stops another nobody process from signalling a
 * worker, which makes an exchange fail.  Nor does it cover the moment
 * between execve, which makes the worker dumpable again, and its entry
 * point: where the host lets same-uid processes trace each other
 * (kernel.yama.ptrace_scope=0, or no Yama), another nobody process can
 * attach then, stay attached, and change the reply.  Installing the
 * binary without read permission for others (0711) closes that moment:
 * the kernel then keeps the worker non-dumpable through execve (#163),
 * unless the host sets fs.suid_dumpable to 1.  The environ worker's input
 * is private to its owner, so the daemon does not use that worker on a
 * host where the moment is open (ac_env_worker_untraceable()). */
#define AC_WORKER_UID 65534
#define AC_WORKER_GID 65534
#define AC_WORKER_TIMEOUT_SEC 1
#define AC_WORKER_TIMEOUT_MS (AC_WORKER_TIMEOUT_SEC * 1000 + 500)
/* Deferred-reap slots each worker kind (hidden subcommand) may hold.
 * Every kind gets its own full quota, so stuck workers of one kind can
 * neither block another kind's spawn nor lower its admission threshold
 * (#162).  The table holds one quota per kind; a new kind raises
 * AC_WORKER_KINDS. */
#define AC_WORKER_MAX_STALE 16
#define AC_WORKER_KINDS 3       /* Vulkan manifest, ELF symbol, environ */
#define AC_WORKER_STALE_SLOTS (AC_WORKER_MAX_STALE * AC_WORKER_KINDS)
/* Upper bound on one worker's seccomp allowlist (sizes the stack-resident
 * BPF program). */
#define AC_WORKER_SECCOMP_MAX_SYSCALLS 64U

/* Workers that missed their reap deadline, swept before every fork.
 * Exposed for tests only. */
extern pid_t g_ac_worker_stale_pids[AC_WORKER_STALE_SLOTS];
extern const char *g_ac_worker_stale_kind[AC_WORKER_STALE_SLOTS];

/* --- parent side ---------------------------------------------------- */

/* Fork a sandboxed worker running `worker_cmd` and return the parent's
 * socket end and the child pid.  The caller owns the socket and must
 * call ac_worker_reap(pid, worker_cmd).  Returns 0, or -1 with errno set (EAGAIN
 * when no stale-reap slot is free). */
int ac_worker_spawn(const char *worker_cmd, int *sock_out, pid_t *pid_out);
/* Same, with an RLIMIT_AS ceiling (bytes) set on the worker before exec;
 * 0 leaves the address space unlimited, exactly like ac_worker_spawn(). */
int ac_worker_spawn_limited(const char *worker_cmd, unsigned long as_limit,
                            int *sock_out, pid_t *pid_out);
/* Bounded reap: a worker still there after 250 ms is killed, and tracked as
 * stale if it is not gone 250 ms after that. */
void ac_worker_reap(pid_t pid, const char *worker_cmd);
void ac_worker_reap_stale(void);
int ac_worker_stale_slot_free(void);
/* A free slot exists and `worker_cmd` holds fewer than
 * AC_WORKER_MAX_STALE of them. */
int ac_worker_stale_slot_free_for(const char *worker_cmd);

/* Absolute-deadline packet I/O on a SEQPACKET socket: each call moves
 * exactly one whole packet of `len` bytes before `start + deadline_ms`
 * (CLOCK_MONOTONIC) or fails with errno ETIMEDOUT, EIO or EMSGSIZE. */
int ac_worker_remaining_ms(const struct timespec *start, uint32_t deadline_ms);
int ac_worker_send(int sock, const void *buf, size_t len,
                   const struct timespec *start, uint32_t deadline_ms);
int ac_worker_recv(int sock, void *buf, size_t len,
                   const struct timespec *start, uint32_t deadline_ms);
/* ac_worker_send() that also passes one descriptor (SCM_RIGHTS) with
 * the packet; the caller keeps its own copy of pass_fd. */
int ac_worker_send_fd(int sock, const void *buf, size_t len, int pass_fd,
                      const struct timespec *start, uint32_t deadline_ms);

/* Move *fd above 2 (closed-stdio callers recycle 0/1/2).  On failure
 * returns -1 with *fd unchanged and still owned by the caller. */
int ac_worker_move_fd_above_2(int *fd);

/* --- child side ----------------------------------------------------- */

/* Sandbox the forked child and fexecve(exe_fd) as
 * "anticheat <worker_cmd> 3" with an empty environment.  Never returns. */
_Noreturn void ac_worker_exec(int exe_fd, int sock_fd, const char *worker_cmd);
_Noreturn void ac_worker_exec_limited(int exe_fd, int sock_fd,
                                      const char *worker_cmd,
                                      unsigned long as_limit);
/* Worker entry gate: 1 only if sock_fd is 3, an AF_UNIX SOCK_SEQPACKET
 * socket, and the only open fd.  Call before installing seccomp. */
int ac_worker_fd_valid(int sock_fd);
/* Install a kill-process seccomp filter allowing only `allowed` (x86_64;
 * returns -1 elsewhere or when allowed_count exceeds
 * AC_WORKER_SECCOMP_MAX_SYSCALLS). */
int ac_worker_seccomp_install(const int *allowed, size_t allowed_count);
/* Blocking receive of one packet plus exactly one SCM_RIGHTS descriptor
 * (worker side, before seccomp).  Returns the packet's true length or
 * -1; anything but one descriptor is an error and every received
 * descriptor is closed. */
ssize_t ac_worker_recv_fd(int sock, void *buf, size_t len, int *fd_out);
/* close_range() ENOSYS fallback; exposed for tests. */
void ac_worker_close_range_enosys(unsigned int first, unsigned int last);

#endif /* AC_WORKER_H */
