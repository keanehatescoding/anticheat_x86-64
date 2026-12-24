#define _GNU_SOURCE
#include "ac_open.h"

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdlib.h>
#include <stdatomic.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/vfs.h>
#include <linux/magic.h>
#include <unistd.h>
#include <string.h>

/* openat2(2): Linux 5.6+. Prefer system definitions; fall back to a
 * local `struct open_how`, the RESOLVE_* bits and the syscall number. */
#if defined(__has_include)
#  if __has_include(<linux/openat2.h>)
#    include <linux/openat2.h>
#    define AC_HAVE_OPENAT2_H 1
#  endif
#endif

#ifndef SYS_openat2
#  ifdef __NR_openat2
#    define SYS_openat2 __NR_openat2
#  else
#    define SYS_openat2 437 /* x86-64; only reached on very old headers */
#  endif
#endif

#ifndef RESOLVE_NO_MAGICLINKS
#  define RESOLVE_NO_MAGICLINKS 0x02
#endif
#ifndef RESOLVE_NO_SYMLINKS
#  define RESOLVE_NO_SYMLINKS 0x04
#endif
#ifndef RESOLVE_BENEATH
#  define RESOLVE_BENEATH 0x08
#endif

#ifndef AC_HAVE_OPENAT2_H
struct open_how {
    unsigned long long flags;
    unsigned long long mode;
    unsigned long long resolve;
};
#endif

/* Set once openat2 is determined unavailable (ENOSYS/EPERM); not about whether the warning was emitted. _Atomic relaxed. */
static _Atomic int ac_openat2_unavailable; /* relaxed atomic */
static bool ac_openat2_force_enosys; /* test injection */
static bool ac_openat2_force_eperm; /* test injection */


void ac_set_openat2_force_enosys(int on) { ac_openat2_force_enosys = on ? true : false; atomic_store_explicit(&ac_openat2_unavailable, 0, memory_order_relaxed); }
void ac_set_openat2_force_eperm(int on) { ac_openat2_force_eperm = on ? true : false; atomic_store_explicit(&ac_openat2_unavailable, 0, memory_order_relaxed); }

/* One-time startup probe: openat2 on "/" with RESOLVE_NO_MAGICLINKS
 * (+O_PATH|O_DIRECTORY|O_CLOEXEC). 1 if openat2 works; 0 + mark
 * unavailable on ENOSYS OR EPERM (older seccomp container profiles
 * return EPERM for unknown syscalls, not ENOSYS). A genuine EPERM on a
 * real path later in STRICT mode is NOT swallowed; this only probes "/". */
int ac_openat2_probe(void)
{
    struct open_how how;
    int fd;

    if (ac_openat2_force_enosys || ac_openat2_force_eperm) { atomic_store_explicit(&ac_openat2_unavailable, 1, memory_order_relaxed); return 0; }
    memset(&how, 0, sizeof(how));
    how.flags = (unsigned long long)(O_PATH | O_DIRECTORY | O_CLOEXEC);
    how.mode = 0;
    how.resolve = RESOLVE_NO_MAGICLINKS;
    fd = (int)syscall(SYS_openat2, AT_FDCWD, "/", &how, sizeof(how));
    if (fd >= 0) { close(fd); atomic_store_explicit(&ac_openat2_unavailable, 0, memory_order_relaxed); return 1; }
    if (errno == ENOSYS || errno == EPERM) { atomic_store_explicit(&ac_openat2_unavailable, 1, memory_order_relaxed); return 0; }
    return 1;
}

/* Second half of an AC_OPEN_FOLLOW open: `pathfd` is an O_PATH descriptor,
 * which only locates the file. Checks what it is, then really opens that
 * same file, whatever its path leads to by now. Consumes pathfd. */
static int ac_reopen_regular(int pathfd, int flags)
{
    char self[64];
    struct stat st;
    struct statfs sfs;
    int fd, e;

    if (fstat(pathfd, &st) != 0 || fstatfs(pathfd, &sfs) != 0) {
        e = errno;
        close(pathfd);
        errno = e;
        return -1;
    }
    if (!S_ISREG(st.st_mode)) {
        close(pathfd);
        errno = EINVAL; /* not a regular file */
        return -1;
    }
    /* These count as regular files, but reading one can block for good and
     * take data from its real reader (/proc/kmsg, trace_pipe). */
    if (sfs.f_type == PROC_SUPER_MAGIC || sfs.f_type == TRACEFS_MAGIC) {
        close(pathfd);
        errno = EACCES;
        return -1;
    }
    snprintf(self, sizeof(self), "/proc/self/fd/%d", pathfd);
    fd = open(self, flags);
    e = errno;
    close(pathfd);
    /* The file does exist, so don't let a failure here (no /proc, say)
     * look like a missing path or one of the refusals above. */
    if (fd < 0)
        errno = (e == ENOENT || e == ENOTDIR || e == ELOOP || e == EINVAL)
                ? EIO : e;
    return fd;
}

int ac_open_regular(int dirfd, const char *path, int flags,
                    enum ac_open_mode mode)
{
    int fd;
    int cflags;
    int first_flags;
    int fallback_flags;
    unsigned long long resolve;
    struct open_how how;
    struct stat st;

    if (!path) {
        errno = EINVAL;
        return -1;
    }

    cflags = flags | O_CLOEXEC | O_NONBLOCK;
    /* A FOLLOW path is chosen by the scanned process, and opening a device
     * can be enough to act on it: /dev/watchdog starts a countdown to a
     * reset. So only locate the file first; see ac_reopen_regular(). */
    first_flags = mode == AC_OPEN_FOLLOW ? O_PATH | O_CLOEXEC : cflags;
    /* On the openat2-less fallback, STRICT loses RESOLVE_*; recover
     * no-symlinks for the FINAL component with O_NOFOLLOW. Intermediate
     * symlinks are NOT blocked (not full RESOLVE_NO_SYMLINKS parity).
     * FOLLOW (Vulkan parity) must still follow normal symlinks. */
    fallback_flags = first_flags | (mode == AC_OPEN_STRICT ? O_NOFOLLOW : 0);

    /* RESOLVE_NO_MAGICLINKS is always on. STRICT adds BENEATH +
     * NO_SYMLINKS; FOLLOW (e.g. Vulkan loader parity) leaves normal
     * symlinks resolvable. Magic links can never redirect the open. */
    resolve = RESOLVE_NO_MAGICLINKS;
    if (mode == AC_OPEN_STRICT)
        resolve |= RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS;

    how.flags = (unsigned long long)(unsigned int)first_flags;
    how.mode = 0;
    how.resolve = resolve;

    if (atomic_load_explicit(&ac_openat2_unavailable, memory_order_relaxed)) {
        fd = openat(dirfd, path, fallback_flags);
    } else if (ac_openat2_force_enosys) {
        fd = -1; errno = ENOSYS; /* test injection */
    } else if (ac_openat2_force_eperm) {
        fd = -1; errno = EPERM; /* test injection */
    } else {
        fd = (int)syscall(SYS_openat2, dirfd, path, &how, sizeof(how));
    }
    if (fd < 0 && errno == ENOSYS && !atomic_load_explicit(&ac_openat2_unavailable, memory_order_relaxed)) {
        /* Old kernel or seccomp ENOSYS: keep working with current guards
         * rather than failing closed. openat2-only semantics (RESOLVE_*)
         * are lost (STRICT recovers final-component O_NOFOLLOW; BENEATH
         * not emulated); O_NONBLOCK + fstat/S_ISREG still reject
         * FIFO/socket/device; warn once. Only ENOSYS triggers this; a
         * genuine EPERM on a real path in STRICT mode is NOT swallowed. */
        if (!atomic_load_explicit(&ac_openat2_unavailable, memory_order_relaxed)) {
            fprintf(stderr,
                    "ac_open_regular: openat2(2) unavailable (ENOSYS); "
                    "falling back to openat() with existing guards\n");
            atomic_store_explicit(&ac_openat2_unavailable, 1, memory_order_relaxed);
        }
        fd = openat(dirfd, path, fallback_flags);
    }
    if (fd < 0)
        return -1;
    if (mode == AC_OPEN_FOLLOW) {
        fd = ac_reopen_regular(fd, cflags);
        if (fd < 0)
            return -1;
    }

    if (fstat(fd, &st) != 0) {
        int e = errno;
        close(fd);
        errno = e;
        return -1;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        errno = EINVAL; /* not a regular file */
        return -1;
    }

    /* O_NONBLOCK only kept a FIFO open() from hanging; clear it so
     * reads have plain blocking semantics. */
    {
        int fl = fcntl(fd, F_GETFL);
        if (fl >= 0)
            (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    }
    return fd;
}

/* ---- PR1b: pid-reuse-safe procfs opening (#96/#29) ---- */

#ifndef SYS_pidfd_open
#  define SYS_pidfd_open 434 /* x86-64; only reached on old headers */
#endif
#ifndef SYS_pidfd_send_signal
#  define SYS_pidfd_send_signal 424
#endif

static ac_start_time_fn ac_start_time_reader;

void ac_set_start_time_reader(ac_start_time_fn fn) { ac_start_time_reader = fn; }

/* rate-limit ac_open_proc_regular stderr so a churn of short-lived
 * monitored pids cannot flood the journal. */
static _Atomic unsigned ac_proc_log_count;
static void ac_proc_log(const char *fmt, ...)
{
    unsigned n = atomic_fetch_add_explicit(&ac_proc_log_count, 1, memory_order_relaxed);
    va_list ap;
    if (n < 64) {
        va_start(ap, fmt);
        vfprintf(stderr, fmt, ap);
        va_end(ap);
        if (n == 63)
            fputs("ac_open_proc_regular: further messages rate-limited\n", stderr); /* not via ac_proc_log (would bump count past 64) */
    }
}

/* Parse starttime (field 22) from a raw /proc/<pid>/stat string.
 * `comm` (field 2, in parens) can contain SPACES and ')' (and '('); a
 * monitored process can rename itself to attack a naive sscanf or
 * split-on-spaces parse. So skip past the LAST ')' in the buffer and
 * count fields from field 3 (state) there; starttime is field 22. */
int ac_parse_start_time(const char *stat, unsigned long long *out)
{
    const char *rparen, *p;
    int field = 3; /* first token after ')' is field 3 (state) */

    if (!stat || !out) { errno = EINVAL; return -1; }
    rparen = strrchr(stat, ')');
    if (!rparen || !rparen[1]) { errno = EINVAL; return -1; }

    p = rparen + 1;
    while (*p) {
        /* skip leading spaces */
        while (*p == ' ') p++;
        if (!*p) break;
        if (field == 22) {
            char *end = NULL;
            unsigned long long v;
            errno = 0;
            v = strtoull(p, &end, 10);
            /* reject garbage-as-zero + overflow + nonzero sentinel:
             * field-22 must be a real nonzero number, not 0/AC_START_CAPTURE. */
            if (end == p || errno == ERANGE || v == 0) {
                errno = EINVAL; return -1;
            }
            *out = v;
            return 0;
        }
        /* skip this token */
        while (*p && *p != ' ') p++;
        field++;
    }
    errno = EINVAL; return -1;
}

static int ac_default_start_time(int pid, unsigned long long *out)
{
    char path[64];
    char buf[4096];
    int fd;
    ssize_t n;

    if (pid <= 0 || !out) { errno = EINVAL; return -1; }
    snprintf(path, sizeof(path), "/proc/%d/stat", pid);
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) { errno = EIO; return -1; }
    buf[n] = '\0';
    return ac_parse_start_time(buf, out);
}

int ac_proc_start_time(int pid, unsigned long long *out)
{
    if (ac_start_time_reader)
        return ac_start_time_reader(pid, out);
    return ac_default_start_time(pid, out);
}

int ac_proc_dirfd(int pid)
{
    char path[64];
    int dfd;

    if (pid <= 0) { errno = EINVAL; return -1; }
    snprintf(path, sizeof(path), "/proc/%d", pid);
    dfd = open(path, O_PATH | O_DIRECTORY | O_CLOEXEC);
    return dfd;
}

int ac_pidfd_open(int pid)
{
    long r;
    if (pid <= 0) { errno = EINVAL; return -1; }
    r = syscall(SYS_pidfd_open, pid, 0u);
    if (r < 0) return -1;
    return (int)r;
}

static int ac_pidfd_force_errno; /* test injection */

void ac_set_pidfd_force_errno(int err) { ac_pidfd_force_errno = err; }

/* 0 = alive or unknown, -1 = dead. Only ESRCH means dead. EPERM (a live
 * process this caller may not signal: no CAP_KILL, or a seccomp filter that
 * returns EPERM) and ENOSYS (a filter or kernel without pidfd_send_signal)
 * say nothing about liveness; the start-time re-read around the open is what
 * proves identity and death. */
int ac_pidfd_alive(int pidfd)
{
    if (pidfd < 0) { errno = EINVAL; return -1; }
    if (ac_pidfd_force_errno)
        errno = ac_pidfd_force_errno;
    else if (syscall(SYS_pidfd_send_signal, pidfd, 0, NULL, 0u) == 0)
        return 0;
    return errno == ESRCH ? -1 : 0;
}

int ac_open_proc_regular(int pid, const char *name, int flags,
                         unsigned long long expected_start,
                         unsigned long long *start_out)
{
    unsigned long long t0 = 0, t1 = 0;
    int dfd = -1, fd = -1, pidfd = -1;
    int saved;

    if (pid <= 0 || !name || !*name) { errno = EINVAL; return -1; }

    /* 1. EXPECTED discovery start-time. expected_start==AC_START_CAPTURE
     * means "capture now": read field 22 at call time and compare against
     * re-reads after open. If a real discovery-time value is supplied
     * (NOT AC_START_CAPTURE), compare against THAT. Converted SCAN_BEGIN
     * scans supply SCAN_BEGIN.starttime; callers without discovery-time
     * starttime retain AC_START_CAPTURE. */
    if (expected_start != AC_START_CAPTURE) {
        t0 = expected_start;
    } else if (ac_proc_start_time(pid, &t0) != 0) {
        saved = errno;
        ac_proc_log("ac_open_proc_regular: pid %d start-time unreadable (%s); "
                "skipping (not clean, not finding)\n", pid, strerror(saved));
        errno = EAGAIN;     /* identity unconfirmed: inconclusive, whatever the raw errno */
        return -1;
    }

    /* 2. open /proc/<pid> O_PATH|O_DIRECTORY dirfd */
    dfd = ac_proc_dirfd(pid);
    if (dfd < 0) {
        saved = errno;
        ac_proc_log("ac_open_proc_regular: pid %d proc dirfd open failed "
                "(%s); skipping (not clean, not finding)\n", pid, strerror(saved));
        errno = EAGAIN;     /* identity unconfirmed: inconclusive */
        return -1;
    }

    /* 3. verify start-time again after opening the dirfd */
    if (ac_proc_start_time(pid, &t1) != 0 || t1 != t0) {
        ac_proc_log("ac_open_proc_regular: pid %d start-time mismatch/"
                "death before open; skipping (not clean, not finding)\n", pid);
        close(dfd); errno = EAGAIN; return -1;
    }

    /* optional pidfd liveness (does not close the discovery->open race) */
    pidfd = ac_pidfd_open(pid);
    if (pidfd >= 0 && ac_pidfd_alive(pidfd) != 0) {
        ac_proc_log("ac_open_proc_regular: pid %d not alive; "
                "skipping (not clean, not finding)\n", pid);
        close(pidfd); close(dfd); errno = EAGAIN; return -1;
    }

    /* 4. open name RELATIVE to dirfd (openat2 STRICT) */
    fd = ac_open_regular(dfd, name, flags, AC_OPEN_STRICT);
    saved = errno;
    close(dfd);
    if (fd < 0) {
        if (pidfd >= 0) close(pidfd);
        ac_proc_log("ac_open_proc_regular: pid %d open %s failed (%s); "
                "skipping (not clean, not finding)\n", pid, name, strerror(saved));
        errno = saved; return -1;
    }

    /* 5. re-verify start-time + liveness AFTER open; then caller reads.
     * `mem` fd is bound to mm at open; the race is only at open. */
    if (ac_proc_start_time(pid, &t1) != 0 || t1 != t0 ||
        (pidfd >= 0 && ac_pidfd_alive(pidfd) != 0)) {
        ac_proc_log("ac_open_proc_regular: pid %d start-time mismatch/"
                "death after open; skipping (not clean, not finding)\n", pid);
        close(fd); if (pidfd >= 0) close(pidfd); errno = EAGAIN; return -1;
    }
    if (pidfd >= 0) close(pidfd);
    if (start_out) *start_out = t0;
    return fd;
}
