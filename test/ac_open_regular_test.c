/*
 * ac_open_regular_test.c - unit test for #96 src/ac_open.c.
 *
 * Uses a private tmpdir (no kernel module / root). Covers:
 *   - regular file opens; O_CLOEXEC set; O_NONBLOCK cleared on return;
 *   - STRICT: symlink escape + `..` + absolute path rejected
 *     (RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS); relative beneath allowed;
 *   - magic links rejected in both modes (/proc/self/exe, /proc/self/fd,
 *     tmp symlink pointing at a proc magic link);
 *   - FIFO (no writer, must NOT hang) / socket / device rejected
 *     (fstat + S_ISREG); nothing is opened for read;
 *   - #97 regression: FOLLOW mode still follows a symlinked Vulkan
 *     manifest (`evil.json -> payload.json`) so a symlinked manifest is
 *     still scanned, while magic links stay blocked;
 *   - openat2 ENOSYS fallback exercised via ac_set_openat2_force_enosys;
 *     EPERM/seccomp probe exercised via ac_set_openat2_force_eperm.
 *
 * Fixtures are checked: a missing fixture is a FAIL (or an explicit SKIP
 * for bind()), never a passing rejection. Rejections of existing targets
 * must not be ENOENT.
 */
#define _GNU_SOURCE
#include "../src/ac_open.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

static int fails;
#define CHECK(cond, msg) do { \
    if (!(cond)) { fprintf(stderr, "FAIL: %s\n", msg); fails++; } \
    else { printf("ok: %s\n", msg); } } while (0)

static int wr(const char *p, const char *s) {
    int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    ssize_t n;
    if (fd < 0) return -1;
    n = write(fd, s, strlen(s));
    close(fd);
    return n == (ssize_t)strlen(s) ? 0 : -1;
}

/* Call immediately after ac_open_regular(): true only if the open failed for
 * a reason other than a missing path. ENOENT means a fixture is missing, not
 * that the guard held. Closes fd if the open unexpectedly succeeded. */
static int rejected(int fd) {
    int e = errno;
    if (fd >= 0) { close(fd); return 0; }
    return e != ENOENT;
}

/* PR1: ENOSYS hook + EPERM seccomp probe + fallback, manifest preserved. */
static void test_openat2_enosys_eperm(int dirfd, const char *inside) {
    int fd;
    /* ENOSYS injection -> openat() current-guards fallback */
    ac_set_openat2_force_enosys(1);
    fd = ac_open_regular(dirfd, inside, O_RDONLY, AC_OPEN_STRICT);
    CHECK(fd >= 0, "openat2 ENOSYS -> openat() current-guards fallback");
    if (fd >= 0) close(fd);
    ac_set_openat2_force_enosys(0);

    /* EPERM-probe: openat2 blocked by seccomp -> probe marks unavailable
     * (ENOSYS or EPERM on "/") -> ac_open_regular falls back, so a
     * manifest/symlinked case is still opened (not silently disabled). */
    ac_set_openat2_force_eperm(1);
    CHECK(ac_openat2_probe() == 0, "EPERM on openat2 -> probe unavailable");
    fd = ac_open_regular(dirfd, inside, O_RDONLY, AC_OPEN_FOLLOW);
    CHECK(fd >= 0, "EPERM probe -> fallback still opens (not disabled)");
    if (fd >= 0) close(fd);
    /* but a genuine EPERM on a real path in STRICT (openat2 available)
     * is NOT swallowed by the ENOSYS fallback */
    ac_set_openat2_force_eperm(0);
    ac_set_openat2_force_enosys(0);
    ac_openat2_probe(); /* reset unavailable */
    ac_set_openat2_force_eperm(1);
    fd = ac_open_regular(dirfd, inside, O_RDONLY, AC_OPEN_STRICT);
    CHECK(fd < 0, "genuine EPERM in STRICT not swallowed (not ENOSYS fallback)");
    if (fd >= 0) close(fd);
    ac_set_openat2_force_eperm(0);
    ac_openat2_probe();
}

int main(void) {
    char tmpl[] = "/tmp/ac_open_test.XXXXXX";
    char *d = mkdtemp(tmpl);
    char in[512], out[512], link[512], fifo[512], sock[512], jlink[512],
         payload[512], proc_link[512];
    char buf[64];
    int fd, dirfd, s, fl, n;
    struct sockaddr_un un;
    struct stat st;

    if (!d) { perror("mkdtemp"); return 2; }

    /* The daemon probes openat2 once in main() before any open. Do the same
     * so an ENOSYS/EPERM host selects the documented fallback before the
     * first assertion. */
    ac_openat2_probe();

    snprintf(in, sizeof in, "%s/inside.txt", d);
    snprintf(out, sizeof out, "%s_outside.txt", d); /* sibling, outside dir */
    snprintf(link, sizeof link, "%s/escape", d);
    snprintf(fifo, sizeof fifo, "%s/a.fifo", d);
    snprintf(sock, sizeof sock, "%s/a.sock", d);
    snprintf(jlink, sizeof jlink, "%s/evil.json", d);
    snprintf(payload, sizeof payload, "%s/payload.json", d);
    snprintf(proc_link, sizeof proc_link, "%s/proc_magic", d);

    CHECK(wr(in, "inside") == 0, "fixture: inside.txt");
    CHECK(wr(out, "OUTSIDE-SECRET") == 0, "fixture: outside sibling file");
    CHECK(wr(payload, "{\"name\":\"x\",\"library_path\":\"/x.so\"}") == 0,
          "fixture: payload.json");
    CHECK(symlink(out, link) == 0, "fixture: escape symlink");
    CHECK(symlink(payload, jlink) == 0, "fixture: evil.json symlink");
    CHECK(symlink("/proc/self/exe", proc_link) == 0, "fixture: proc magic symlink");
    CHECK(mkfifo(fifo, 0600) == 0 && stat(fifo, &st) == 0 && S_ISFIFO(st.st_mode),
          "fixture: FIFO");

    dirfd = open(d, O_PATH | O_DIRECTORY | O_CLOEXEC);
    CHECK(dirfd >= 0, "open tmpdir O_PATH|O_DIRECTORY");

    /* regular file, STRICT, relative beneath */
    fd = ac_open_regular(dirfd, "inside.txt", O_RDONLY, AC_OPEN_STRICT);
    CHECK(fd >= 0, "STRICT regular file beneath dirfd opens");
    if (fd >= 0) {
        fl = fcntl(fd, F_GETFL); n = (int)read(fd, buf, sizeof buf - 1);
        if (n > 0) buf[n] = 0;
        CHECK(n == 6 && memcmp(buf, "inside", 6) == 0, "readable content");
        CHECK(fl >= 0 && !(fl & O_NONBLOCK), "O_NONBLOCK cleared on return");
        CHECK(fcntl(fd, F_GETFD) & FD_CLOEXEC, "O_CLOEXEC set");
        close(fd);
    }

    /* symlink escape rejected STRICT (requires openat2; skip on fallback) */
    if (ac_openat2_probe()) {
        fd = ac_open_regular(dirfd, "escape", O_RDONLY, AC_OPEN_STRICT);
        CHECK(rejected(fd), "STRICT rejects symlink escape outside dirfd");
        /* `..` escape to an EXISTING sibling rejected STRICT (not unrelated ENOENT) */
        {
            char *sl = strrchr(out, '/');
            const char *base = sl ? sl + 1 : out;
            char dotdot[600];
            snprintf(dotdot, sizeof dotdot, "../%s", base);
            fd = ac_open_regular(AT_FDCWD, out, O_RDONLY, AC_OPEN_FOLLOW);
            CHECK(fd >= 0, "sibling `out` itself opens unconstrained (FOLLOW)");
            if (fd >= 0) close(fd);
            fd = ac_open_regular(dirfd, dotdot, O_RDONLY, AC_OPEN_STRICT);
            CHECK(rejected(fd), "STRICT rejects `..` escape to existing sibling");
        }
        /* absolute path rejected STRICT (BENEATH rejects absolute) */
        fd = ac_open_regular(dirfd, out, O_RDONLY, AC_OPEN_STRICT);
        CHECK(rejected(fd), "STRICT rejects absolute path");
    } else {
        printf("ok: SKIP BENEATH assertions (openat2 unavailable; fallback active)\n");
    }
    /* FOLLOW still allows symlink escape for normal symlinks */
    fd = ac_open_regular(AT_FDCWD, link, O_RDONLY, AC_OPEN_FOLLOW);
    CHECK(fd >= 0, "FOLLOW follows normal symlink");
    if (fd >= 0) { n = (int)read(fd, buf, sizeof buf - 1); if (n > 0) buf[n] = 0;
        CHECK(n >= 13 && memcmp(buf, "OUTSIDE-SECRET", 13) == 0, "FOLLOW reads target");
        close(fd); }

    /* magic links blocked BOTH modes; require openat2 (RESOLVE_NO_MAGICLINKS).
     * On the documented FOLLOW fallback openat2 is absent and these would
     * open, so probe first. Regular, ordinary-symlink and special-file
     * tests stay active in fallback mode. */
    if (ac_openat2_probe()) {
        fd = ac_open_regular(AT_FDCWD, "/proc/self/exe", O_RDONLY, AC_OPEN_FOLLOW);
        CHECK(rejected(fd), "magic link /proc/self/exe rejected (FOLLOW, NO_MAGICLINKS)");
        fd = ac_open_regular(AT_FDCWD, proc_link, O_RDONLY, AC_OPEN_FOLLOW);
        CHECK(rejected(fd), "tmp symlink -> /proc/self/exe rejected (NO_MAGICLINKS)");
        /* magic-link fd target */
        {
            int z = open(in, O_RDONLY);
            char fdpath[64];
            CHECK(z >= 0, "fixture: fd for /proc/self/fd/N");
            snprintf(fdpath, sizeof fdpath, "/proc/self/fd/%d", z);
            fd = ac_open_regular(AT_FDCWD, fdpath, O_RDONLY, AC_OPEN_FOLLOW);
            CHECK(rejected(fd), "magic link /proc/self/fd/N rejected");
            if (z >= 0) close(z);
        }
    } else {
        printf("ok: SKIP magic-link assertions (openat2 unavailable; fallback active)\n");
    }

    /* FIFO no-writer must not hang + reject (fixture verified above) */
    fd = ac_open_regular(AT_FDCWD, fifo, O_RDONLY, AC_OPEN_FOLLOW);
    CHECK(fd < 0, "FIFO rejected (O_NONBLOCK + S_ISREG), no hang");
    if (fd >= 0) close(fd);

    /* socket rejected; only counts if the socket fixture really exists */
    s = socket(AF_UNIX, SOCK_STREAM, 0);
    if (s < 0) {
        printf("SKIP socket rejection: socket() failed (%s)\n", strerror(errno));
    } else {
        memset(&un, 0, sizeof un); un.sun_family = AF_UNIX;
        snprintf(un.sun_path, sizeof un.sun_path, "%.*s",
                 (int)sizeof(un.sun_path) - 1, sock);
        if (bind(s, (struct sockaddr *)&un, sizeof un) == 0) {
            CHECK(stat(sock, &st) == 0 && S_ISSOCK(st.st_mode), "fixture: socket");
            fd = ac_open_regular(AT_FDCWD, sock, O_RDONLY, AC_OPEN_FOLLOW);
            CHECK(fd < 0, "socket rejected (S_ISREG)");
            if (fd >= 0) close(fd);
        } else {
            printf("SKIP socket rejection: bind() failed (%s)\n", strerror(errno));
        }
        close(s); unlink(sock);
    }

    /* device rejected */
    fd = ac_open_regular(AT_FDCWD, "/dev/null", O_RDONLY, AC_OPEN_FOLLOW);
    CHECK(fd < 0, "device /dev/null rejected (S_ISREG)");
    if (fd >= 0) close(fd);

    /* #97 regression: symlinked manifest still scanned in FOLLOW */
    fd = ac_open_regular(AT_FDCWD, jlink, O_RDONLY, AC_OPEN_FOLLOW);
    CHECK(fd >= 0, "#97 symlinked .json manifest still opened (FOLLOW)");
    if (fd >= 0) { n = (int)read(fd, buf, sizeof buf - 1); if (n > 0) buf[n] = 0;
        CHECK(strstr(buf, "library_path") != NULL, "#97 symlinked manifest content scanned");
        close(fd); }
    /* same symlink rejected in STRICT */
    {
        int d2 = open(d, O_PATH | O_DIRECTORY | O_CLOEXEC);
        fd = ac_open_regular(d2 >= 0 ? d2 : AT_FDCWD, "evil.json", O_RDONLY, AC_OPEN_STRICT);
        CHECK(rejected(fd), "symlinked manifest rejected in STRICT");
        if (d2 >= 0) close(d2);
    }

    test_openat2_enosys_eperm(dirfd, "inside.txt");

    /* NULL path */
    fd = ac_open_regular(dirfd, NULL, O_RDONLY, AC_OPEN_STRICT);
    CHECK(fd < 0, "NULL path rejected");

    if (dirfd >= 0) close(dirfd);
    /* best-effort cleanup */
    unlink(in); unlink(out); unlink(link); unlink(fifo); unlink(jlink);
    unlink(payload); unlink(proc_link); rmdir(d);

    if (fails) { fprintf(stderr, "ac_open_regular_test: %d FAILED\n", fails); return 1; }
    printf("ac_open_regular_test: all passed\n");
    return 0;
}
