/*
 * ac_open.h - hardened open() for attacker-influenceable paths (#96).
 *
 * ac_open_regular(dirfd, path, flags, mode) opens `path` relative to
 * `dirfd` with openat2(2) and only ever returns a regular file:
 *
 *   mode == AC_OPEN_STRICT:
 *       RESOLVE_NO_MAGICLINKS | RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS
 *       for plain procfs files (e.g. /proc/<pid>/mem, environ, comm,
 *       status opened relative to a /proc/<pid> O_PATH|O_DIRECTORY
 *       dirfd). `path` must stay beneath `dirfd`; `..`, symlinks and
 *       magic links cannot escape.
 *
 *   mode == AC_OPEN_FOLLOW:
 *       RESOLVE_NO_MAGICLINKS only. Normal symlinks are still followed
 *       (e.g. Vulkan-layer manifest scan parity with the loader, #97),
 *       but magic links (/proc/<pid>/fd, /proc/<pid>/root, /proc/.../exe,
 *       /proc/.../map_files, ...) cannot redirect the open. FIFOs,
 *       sockets and devices are rejected without ever being opened:
 *       the file is located with O_PATH, checked, and only then reopened
 *       through /proc/self/fd. Files in procfs and tracefs are refused
 *       with EACCES, since reading some of them blocks or consumes data.
 *
 * Both modes add O_CLOEXEC | O_NONBLOCK (so a FIFO with no writer cannot
 * hang a privileged open, then O_NONBLOCK is cleared on the returned fd)
 * and verify with fstat()/S_ISREG(); every returned fd has O_NONBLOCK
 * cleared. On success returns an fd (caller closes). On failure -1.
 *
 * openat2(2) needs Linux >= 5.6. If the kernel returns ENOSYS, warn ONCE
 * on stderr and fall back to openat(2) + the same O_NONBLOCK/fstat/
 * S_ISREG guards (NOT fail closed; the daemon must stay available on
 * older kernels). NOTE on the openat2-less fallback: RESOLVE_* are lost;
 * no-symlinks for the FINAL component is recovered with O_NOFOLLOW in
 * STRICT, but INTERMEDIATE components are NOT blocked (not full
 * RESOLVE_NO_SYMLINKS parity) and RESOLVE_BENEATH cannot be fully
 * emulated; FOLLOW still follows symlinks. (Low risk for the
 * single-component names opened under a proc dirfd.) Header
 * compatibility: the openat2 syscall is invoked
 * directly via syscall(SYS_openat2, ...) with a local `struct open_how`
 * if <linux/openat2.h>/the syscall number is missing.
 *
 * Deliberately NOT routed through ac_open_regular (leave these alone):
 * the intentional procfs magic links /proc/<pid>/exe, /proc/<pid>/root,
 * /proc/<pid>/map_files/, and /proc/self/fd reopen; AC_DEV_PATH; the
 * lock file's O_NOFOLLOW; /proc/modules and other fixed root-owned paths.
 *
 * NOTE (seccomp, #34): once a seccomp allowlist is added, it must permit
 * openat2(2) for this helper. The PR1b proc helpers also use
 * pidfd_open(2) and pidfd_send_signal(2); allow those too.
 */
#ifndef AC_OPEN_H
#define AC_OPEN_H

enum ac_open_mode {
    AC_OPEN_STRICT = 0, /* no symlinks + no magic links + BENEATH */
    AC_OPEN_FOLLOW = 1  /* follow symlinks, still block magic links */
};

int ac_open_regular(int dirfd, const char *path, int flags,
                    enum ac_open_mode mode);
void ac_set_openat2_force_enosys(int on); /* test: simulate ENOSYS */
void ac_set_openat2_force_eperm(int on);   /* test: simulate EPERM/seccomp */
/* Test injection: make ac_pidfd_alive() behave as if pidfd_send_signal failed
 * with this errno (0 = off). */
void ac_set_pidfd_force_errno(int err);
int  ac_openat2_probe(void); /* one-time: ENOSYS/EPERM -> unavailable.
                                  Call ONCE at startup before spawning
                                  threads; flag is _Atomic relaxed. */


/*
 * PR1b (#96/#29): pid-reuse-safe opening of plain procfs files.
 * ac_proc_start_time reads /proc/<pid>/stat field 22 (starttime); source
 * INJECTABLE (ac_set_start_time_reader). ac_proc_dirfd opens /proc/<pid>
 * O_PATH|O_DIRECTORY|O_CLOEXEC; openat2(RESOLVE_BENEATH) rejects absolute
 * so files are opened RELATIVE. ac_pidfd_open/ac_pidfd_alive (pidfd);
 * pidfd does NOT close discovery->open reuse; start-time still checked.
 * ac_open_proc_regular(pid,name,flags,expected_start,start_out):
 *   1. use expected_start (caller-supplied) or capture field-22 now if
 *      AC_START_CAPTURE; SCAN_BEGIN supplies real discovery-time
 *      starttime for converted scans, while callers without it retain
 *      AC_START_CAPTURE; 2. open dirfd; 3. verify ==t0; 4. open `name`
 *      relative AC_OPEN_STRICT; 5. re-verify ==t0 + liveness after open.
 *      Missing/zero expected_start must not be substituted with
 *      AC_START_CAPTURE; converted scan callers report EAGAIN. mismatch/
 *      death/error:
 *      log (rate-limited) + -1; NEVER clean/finding; caller skips.
 *      mem fd bound to mm at open; race only at open. field-22 does NOT
 *      change on exec(); exec between discovery and open passes + mem
 *      opens the new image (different race). start-time needs no new
 *      syscall; works on openat2-less fallback. stderr rate-limited.
 *      Every failure to establish or confirm the target's identity
 *      (start-time unreadable or changed, /proc/<pid> dirfd open failed,
 *      pidfd reports dead before open, PID reuse) is reported as EAGAIN;
 *      only the final file open keeps its own errno. ESRCH/ENOENT from
 *      the final open can mean the target went away.
 * map_files/exe/root intentionally exempt; exe/comm/map_files/
 * map_file_identity + render extras remain unconverted. check_render_lib
 * uses SCAN_BEGIN.starttime for its mem open; no blanket render expansion.
 * NOTE seccomp #34: openat2 + pidfd_open + pidfd_send_signal.
 */
typedef int (*ac_start_time_fn)(int pid, unsigned long long *out);
void ac_set_start_time_reader(ac_start_time_fn fn);
int  ac_proc_start_time(int pid, unsigned long long *out);
int  ac_parse_start_time(const char *stat, unsigned long long *out);
int  ac_proc_dirfd(int pid);
int  ac_pidfd_open(int pid);
int  ac_pidfd_alive(int pidfd);
int  ac_open_proc_regular(int pid, const char *name, int flags,
                          unsigned long long expected_start,
                          unsigned long long *start_out);
#define AC_START_CAPTURE 0ULL

#endif /* AC_OPEN_H */
