#define _GNU_SOURCE
#include "ac_open.h"

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdatomic.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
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

int ac_open_regular(int dirfd, const char *path, int flags,
                    enum ac_open_mode mode)
{
    int fd;
    int cflags;
    int fallback_flags;
    unsigned long long resolve;
    struct open_how how;
    struct stat st;

    if (!path) {
        errno = EINVAL;
        return -1;
    }

    cflags = flags | O_CLOEXEC | O_NONBLOCK;
    /* On the openat2-less fallback, STRICT loses RESOLVE_*; recover
     * no-symlinks for the FINAL component with O_NOFOLLOW. Intermediate
     * symlinks are NOT blocked (not full RESOLVE_NO_SYMLINKS parity).
     * FOLLOW (Vulkan parity) must still follow normal symlinks. */
    fallback_flags = cflags | (mode == AC_OPEN_STRICT ? O_NOFOLLOW : 0);

    /* RESOLVE_NO_MAGICLINKS is always on. STRICT adds BENEATH +
     * NO_SYMLINKS; FOLLOW (e.g. Vulkan loader parity) leaves normal
     * symlinks resolvable. Magic links can never redirect the open. */
    resolve = RESOLVE_NO_MAGICLINKS;
    if (mode == AC_OPEN_STRICT)
        resolve |= RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS;

    how.flags = (unsigned long long)(unsigned int)cflags;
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
