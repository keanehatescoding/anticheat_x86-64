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
 *       sockets and devices are still rejected.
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
 * if <linux/openat2.h>/the syscall number is missing. openat2 is used
 * ONLY; there is no O_PATH -> reopen-via-/proc/self/fd fallback.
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
int  ac_openat2_probe(void); /* one-time: ENOSYS/EPERM -> unavailable.
                                  Call ONCE at startup before spawning
                                  threads; flag is _Atomic relaxed. */

#endif /* AC_OPEN_H */
