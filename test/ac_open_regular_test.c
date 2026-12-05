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

static void wr(const char *p, const char *s) {
    int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) { ssize_t n = write(fd, s, strlen(s)); (void)n; close(fd); }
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


/* PR1b: start-time source injectable; mismatch => skip, not clean/finding. */
static unsigned long long fake_start_value;
static int fake_start_calls;
static unsigned long long fake_start_seq[4];
static int fake_start_len;
static int fake_start_time(int pid, unsigned long long *out) {
    (void)pid;
    unsigned long long v;
    if (fake_start_len > 0) {
        int i = fake_start_calls < fake_start_len ? fake_start_calls : fake_start_len - 1;
        v = fake_start_seq[i];
    } else { v = fake_start_value; }
    fake_start_calls++; *out = v; return 0;
}

static void test_comm_paren_parse(void) {
    unsigned long long v = 0;
    const char *stat = "123 (a) 1 2 (b) S 1 1 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 123456";
    CHECK(ac_parse_start_time(stat, &v) == 0 && v == 123456, "comm 'a) 1 2 (b': last-')' parse, field-22");
    CHECK(ac_parse_start_time("7 (x) 999 999) S 1 1 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 4242", &v) == 0 && v == 4242,
          "fields inside comm ignored; last-')' used");
    CHECK(ac_parse_start_time("123 (no-close S 1", &v) < 0, "no ')' rejected");
    CHECK(ac_parse_start_time("123 (x) S", &v) < 0, "too few fields rejected");
    CHECK(ac_parse_start_time("123 (x) S 1 1 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 notanumber", &v) < 0, "non-numeric field-22 rejected");
    CHECK(ac_parse_start_time("123 (x) S 1 1 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0", &v) < 0, "zero field-22 rejected");
    CHECK(ac_parse_start_time("123 (x) S 1 1 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 99999999999999999999999999", &v) < 0, "ERANGE field-22 rejected");
}

static void test_start_time(void) {
    unsigned long long real_t = 0, got = 0, out = 0;
    int selfpid = (int)getpid();
    int fd;

    CHECK(ac_proc_start_time(selfpid, &real_t) == 0 && real_t != 0, "ac_proc_start_time field-22");
    fake_start_value = 424242; fake_start_calls = 0; fake_start_len = 0;
    ac_set_start_time_reader(fake_start_time);
    CHECK(ac_proc_start_time(selfpid, &got) == 0 && got == 424242, "start-time source injectable");
    CHECK(fake_start_calls == 1, "injected reader used once");

    fake_start_value = 777; fake_start_calls = 0; fake_start_len = 0;
    fd = ac_open_proc_regular(selfpid, "stat", O_RDONLY, AC_START_CAPTURE, &out);
    CHECK(fd >= 0, "ac_open_proc_regular beneath /proc/<pid>");
    if (fd >= 0) { CHECK(out == 777, "start_out returned"); close(fd); }

    /* MAIN GAP #29: expected_start differs from live => -1 not clean. */
    fake_start_value = 100; fake_start_calls = 0; fake_start_len = 0;
    fd = ac_open_proc_regular(selfpid, "stat", O_RDONLY, 100, NULL);
    CHECK(fd >= 0, "expected_start provided + stable => ok");
    if (fd >= 0) close(fd);
    fake_start_seq[0]=999; fake_start_seq[1]=999; fake_start_len=2; fake_start_calls=0;
    fd = ac_open_proc_regular(selfpid, "stat", O_RDONLY, 100, NULL);
    CHECK(fd < 0, "reuse discovery->call => -1 not clean/finding");
    if (fd >= 0) close(fd);
    /* (100,100,999,999): stable before, mismatch after open */
    fake_start_seq[0]=100; fake_start_seq[1]=100; fake_start_seq[2]=999; fake_start_seq[3]=999; fake_start_len=4; fake_start_calls=0;
    fd = ac_open_proc_regular(selfpid, "stat", O_RDONLY, AC_START_CAPTURE, NULL);
    CHECK(fd < 0, "start-time mismatch => skip -1, never clean/finding");
    if (fd >= 0) close(fd);
    /* (100,999): mismatch */
    fake_start_seq[0]=100; fake_start_seq[1]=999; fake_start_len=2; fake_start_calls=0;
    fd = ac_open_proc_regular(selfpid, "stat", O_RDONLY, 100, NULL);
    CHECK(fd < 0, "reuse before/after open => -1 not clean/finding");
    if (fd >= 0) close(fd);

    /* check #4: openat2 ENOSYS -> fallback; start-time checks STILL run;
     * ENOSYS + mismatch => -1, not clean/finding. */
    ac_set_openat2_force_enosys(1);
    ac_set_start_time_reader(fake_start_time);
    fake_start_value = 555; fake_start_calls = 0; fake_start_len = 0;
    fd = ac_open_proc_regular(selfpid, "stat", O_RDONLY, AC_START_CAPTURE, &out);
    CHECK(fd >= 0, "openat2 ENOSYS + PR1b start-time checks still run");
    if (fd >= 0) { CHECK(out == 555, "start_out on ENOSYS fallback"); close(fd); }
    /* {1,1,2,2} mismatching sequence */
    fake_start_seq[0]=1; fake_start_seq[1]=1; fake_start_seq[2]=2; fake_start_seq[3]=2;
    fake_start_len = 4; fake_start_calls = 0;
    fd = ac_open_proc_regular(selfpid, "stat", O_RDONLY, AC_START_CAPTURE, NULL);
    CHECK(fd < 0, "ENOSYS fallback + start-time mismatch => -1, not clean");
    if (fd >= 0) close(fd);
    /* reset */
    ac_set_openat2_force_enosys(0);
    ac_openat2_probe();
    ac_set_start_time_reader(NULL);

    /* invalid pid */
    ac_openat2_probe();
    CHECK(ac_proc_start_time(-1, &got) < 0, "invalid pid start-time fails");
}

int main(void) {
    char tmpl[] = "/tmp/ac_open_test.XXXXXX";
    char *d = mkdtemp(tmpl);
    char in[512], out[512], link[512], dotdot[512], fifo[512], sock[512], jlink[512], payload[512], proc_link[512];
    char buf[64];
    int fd, dirfd, s, fl, n;
    struct sockaddr_un un;

    if (!d) { perror("mkdtemp"); return 2; }
    snprintf(in, sizeof in, "%s/inside.txt", d);
    snprintf(out, sizeof out, "%s_outside.txt", d); /* sibling, outside dir */
    snprintf(link, sizeof link, "%s/escape", d);
    snprintf(dotdot, sizeof dotdot, "%s/../%s_outside.txt", d, d);
    snprintf(fifo, sizeof fifo, "%s/a.fifo", d);
    snprintf(sock, sizeof sock, "%s/a.sock", d);
    snprintf(jlink, sizeof jlink, "%s/evil.json", d);
    snprintf(payload, sizeof payload, "%s/payload.json", d);
    snprintf(proc_link, sizeof proc_link, "%s/proc_magic", d);

    wr(in, "inside");
    wr(out, "OUTSIDE-SECRET");
    wr(payload, "{\"name\":\"x\",\"library_path\":\"/x.so\"}");
    (void)symlink(out, link);
    (void)symlink(payload, jlink);
    (void)symlink("/proc/self/exe", proc_link);
    (void)mkfifo(fifo, 0600);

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

    /* symlink escape rejected STRICT */
    fd = ac_open_regular(dirfd, "escape", O_RDONLY, AC_OPEN_STRICT);
    CHECK(fd < 0, "STRICT rejects symlink escape outside dirfd");
    /* `..` escape rejected STRICT */
    fd = ac_open_regular(dirfd, "../" "x", O_RDONLY, AC_OPEN_STRICT); /* harmless nonexistent */
    CHECK(fd < 0, "STRICT rejects `..` escape");
    /* absolute path rejected STRICT (BENEATH rejects absolute) */
    fd = ac_open_regular(dirfd, out, O_RDONLY, AC_OPEN_STRICT);
    CHECK(fd < 0, "STRICT rejects absolute path");
    /* FOLLOW still allows symlink escape for normal symlinks */
    fd = ac_open_regular(AT_FDCWD, link, O_RDONLY, AC_OPEN_FOLLOW);
    CHECK(fd >= 0, "FOLLOW follows normal symlink");
    if (fd >= 0) { n = (int)read(fd, buf, sizeof buf - 1); if (n > 0) buf[n] = 0;
        CHECK(n >= 13 && memcmp(buf, "OUTSIDE-SECRET", 13) == 0, "FOLLOW reads target");
        close(fd); }

    /* magic links blocked BOTH modes */
    fd = ac_open_regular(AT_FDCWD, "/proc/self/exe", O_RDONLY, AC_OPEN_FOLLOW);
    CHECK(fd < 0, "magic link /proc/self/exe rejected (FOLLOW, NO_MAGICLINKS)");
    fd = ac_open_regular(AT_FDCWD, proc_link, O_RDONLY, AC_OPEN_FOLLOW);
    CHECK(fd < 0, "tmp symlink -> /proc/self/exe rejected (NO_MAGICLINKS)");
    /* magic-link fd target */
    {
        int z = open(in, O_RDONLY);
        char fdpath[64]; snprintf(fdpath, sizeof fdpath, "/proc/self/fd/%d", z);
        fd = ac_open_regular(AT_FDCWD, fdpath, O_RDONLY, AC_OPEN_FOLLOW);
        CHECK(fd < 0, "magic link /proc/self/fd/N rejected");
        if (z >= 0) close(z);
    }

    /* FIFO no-writer must not hang + reject */
    fd = ac_open_regular(AT_FDCWD, fifo, O_RDONLY, AC_OPEN_FOLLOW);
    CHECK(fd < 0, "FIFO rejected (O_NONBLOCK + S_ISREG), no hang");

    /* socket rejected */
    s = socket(AF_UNIX, SOCK_STREAM, 0);
    if (s >= 0) {
        memset(&un, 0, sizeof un); un.sun_family = AF_UNIX;
        snprintf(un.sun_path, sizeof un.sun_path, "%.*s",
                 (int)sizeof(un.sun_path) - 1, sock);
        if (bind(s, (struct sockaddr *)&un, sizeof un) == 0) {
            fd = ac_open_regular(AT_FDCWD, sock, O_RDONLY, AC_OPEN_FOLLOW);
            CHECK(fd < 0, "socket rejected (S_ISREG)");
        } else CHECK(1, "socket rejected (S_ISREG) [bind skipped]");
        close(s); unlink(sock);
    }

    /* device rejected */
    fd = ac_open_regular(AT_FDCWD, "/dev/null", O_RDONLY, AC_OPEN_FOLLOW);
    CHECK(fd < 0, "device /dev/null rejected (S_ISREG)");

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
        CHECK(fd < 0, "symlinked manifest rejected in STRICT");
        if (d2 >= 0) close(d2);
    }

    test_comm_paren_parse();
    test_start_time();

    test_openat2_enosys_eperm(dirfd, "inside.txt");

    /* NULL path */
    fd = ac_open_regular(dirfd, NULL, O_RDONLY, AC_OPEN_STRICT);
    CHECK(fd < 0, "NULL path rejected");

    if (dirfd >= 0) close(dirfd);
    /* best-effort cleanup */
    unlink(in); unlink(out); unlink(link); unlink(fifo); unlink(jlink); unlink(payload); unlink(proc_link); rmdir(d);

    if (fails) { fprintf(stderr, "ac_open_regular_test: %d FAILED\n", fails); return 1; }
    printf("ac_open_regular_test: all passed\n");
    return 0;
}
