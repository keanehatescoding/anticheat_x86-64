/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * ac_posture.c - read-only report on the platform's security settings; see
 * ac_posture.h. Everything comes from files that only the kernel writes.
 */
#define _GNU_SOURCE

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#include "ac_posture.h"

#define SECURITYFS "/sys/kernel/security"
#define SECURE_BOOT_VAR \
    "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"

static const char *const names[AC_POSTURE_COUNT] = {
    [AC_POSTURE_SECURE_BOOT] = "Secure Boot enabled",
    [AC_POSTURE_TPM2] = "TPM 2.0",
    [AC_POSTURE_MEASURED_BOOT] = "measured boot log",
    [AC_POSTURE_LOCKDOWN] = "lockdown in integrity mode",
    [AC_POSTURE_MODULE_SIG] = "module signatures enforced",
    [AC_POSTURE_KEXEC] = "kexec disabled",
    [AC_POSTURE_BPF_LSM] = "BPF LSM active",
    [AC_POSTURE_IOMMU] = "IOMMU on",
    [AC_POSTURE_DMA] = "IOMMU passthrough off",
};

__attribute__((format(printf, 3, 4)))
static void set(struct ac_posture_item *it, enum ac_posture_state state,
                const char *fmt, ...)
{
    va_list ap;

    it->state = state;
    va_start(ap, fmt);
    vsnprintf(it->detail, sizeof(it->detail), fmt, ap);
    va_end(ap);
}

static int full_path(const char *root, const char *path, char out[PATH_MAX])
{
    int n = snprintf(out, PATH_MAX, "%s%s", root, path);

    return n < 0 || n >= PATH_MAX ? -ENAMETOOLONG : 0;
}

/* Reads a file into `buf`. Returns its length, which is less than `size`, or a
 * negative errno; -E2BIG if it doesn't fit. */
static int read_bytes(const char *root, const char *path, char *buf, size_t size)
{
    char full[PATH_MAX];
    size_t n = 0;
    int fd, err = full_path(root, path, full);

    if (err)
        return err;
    fd = open(full, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0)
        return -errno;
    for (;;) {
        ssize_t r = read(fd, buf + n, size - n);

        if (r < 0 && errno == EINTR)
            continue;
        if (r < 0)
            err = -errno;
        if (r <= 0)
            break;
        n += (size_t)r;
        if (n == size) {
            err = -E2BIG;
            break;
        }
    }
    close(fd);
    return err ? err : (int)n;
}

/* The same for a text file: `buf` gets a string, without the newline at its
 * end. -EINVAL if the file contains a NUL. */
static int read_file(const char *root, const char *path, char *buf, size_t size)
{
    int n = read_bytes(root, path, buf, size);

    if (n < 0)
        return n;
    if (memchr(buf, '\0', (size_t)n))
        return -EINVAL;
    if (n && buf[n - 1] == '\n')
        n--;
    buf[n] = '\0';
    return n;
}

/* 0 if `path` exists, or a negative errno. */
static int exists(const char *root, const char *path)
{
    char full[PATH_MAX];
    struct stat st;
    int err = full_path(root, path, full);

    if (err)
        return err;
    return stat(full, &st) == 0 ? 0 : -errno;
}

/* For a file that couldn't be read. If it is missing although `parent`, which
 * is there whenever such files can be, exists, then the kernel doesn't have the
 * feature: that is `state`, explained by `why`. Anything else is unknown. */
static void set_unread(struct ac_posture_item *it, const char *root, int err,
                       const char *path, const char *parent,
                       enum ac_posture_state state, const char *why)
{
    if (err != -ENOENT)
        set(it, AC_POSTURE_UNKNOWN, "can't read %s: %s", path, strerror(-err));
    else if (exists(root, parent) != 0)
        set(it, AC_POSTURE_UNKNOWN, "%s is not available", parent);
    else
        set(it, state, "%s", why);
}

static void check_secure_boot(const char *root, struct ac_posture_item *it)
{
    char v[16];
    /* Four bytes of attributes, then the value. */
    int n = read_bytes(root, SECURE_BOOT_VAR, v, sizeof(v));

    if (n == -ENOENT && exists(root, "/sys/firmware") == 0 &&
        exists(root, "/sys/firmware/efi") == -ENOENT)
        set(it, AC_POSTURE_NO, "not booted through UEFI");
    else if (n < 0)
        set(it, AC_POSTURE_UNKNOWN, "can't read the SecureBoot variable: %s",
            strerror(-n));
    else if (n != 5 || (v[4] != 0 && v[4] != 1))
        set(it, AC_POSTURE_UNKNOWN, "unexpected SecureBoot variable");
    else
        set(it, v[4] ? AC_POSTURE_YES : AC_POSTURE_NO, "SecureBoot = %d", v[4]);
}

/* Calls fn() for each entry of a directory but "." and "..", until it returns
 * nonzero. Returns the number of entries, or a negative errno. */
static int each_entry(const char *root, const char *path,
                      int (*fn)(const char *root, const char *name, void *arg),
                      void *arg)
{
    char full[PATH_MAX];
    struct dirent *de;
    int n = 0, err = full_path(root, path, full);
    DIR *d;

    if (err)
        return err;
    d = opendir(full);
    if (!d)
        return -errno;
    while (errno = 0, (de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        n++;
        if (fn && fn(root, de->d_name, arg))
            break;
    }
    if (!de && errno)
        n = -errno;
    closedir(d);
    return n;
}

/* *arg: 2 if there is a TPM 2.0, else 1 if there is another, else a negative
 * errno if the version of one couldn't be read or isn't one we know. */
static int tpm_version(const char *root, const char *name, void *arg)
{
    char path[PATH_MAX], v[16];
    int *found = arg, n;

    if (strncmp(name, "tpm", 3) != 0)
        return 0;
    n = snprintf(path, sizeof(path), "/sys/class/tpm/%s/tpm_version_major", name);
    n = n < (int)sizeof(path) ? read_file(root, path, v, sizeof(v)) :
                                -ENAMETOOLONG;
    if (n >= 0 && strcmp(v, "1") != 0 && strcmp(v, "2") != 0)
        n = -EINVAL;
    if (n < 0) {
        *found = n;
        return 0;
    }
    if (strcmp(v, "2") == 0) {
        *found = 2;
        return 1;
    }
    if (*found == 0)
        *found = 1;
    return 0;
}

static void check_tpm(const char *root, struct ac_posture_item *it)
{
    int found = 0;
    int n = each_entry(root, "/sys/class/tpm", tpm_version, &found);

    if (n < 0)
        set_unread(it, root, n, "/sys/class/tpm", "/sys/class", AC_POSTURE_NO,
                   "no TPM");
    else if (found == 2)
        set(it, AC_POSTURE_YES, "present");
    else if (found < 0)
        set(it, AC_POSTURE_UNKNOWN, "can't read the TPM's version: %s",
            strerror(-found));
    else
        set(it, AC_POSTURE_NO, found ? "the TPM is not version 2.0" : "no TPM");
}

struct event_logs {
    int err;                    /* why one couldn't be read, or 0 */
    int empty, found;
};

/* The kernel names a log's directory after its TPM, and only has one if the
 * firmware handed it a log. */
static int event_log(const char *root, const char *name, void *arg)
{
    struct event_logs *l = arg;
    char path[PATH_MAX], buf[1];        /* too small for a log of any length */
    int n;

    if (strncmp(name, "tpm", 3) != 0)
        return 0;
    n = snprintf(path, sizeof(path), SECURITYFS "/%s/binary_bios_measurements",
                 name);
    n = n < (int)sizeof(path) ? read_bytes(root, path, buf, sizeof(buf)) :
                                -ENAMETOOLONG;
    if (n == -E2BIG)            /* there is at least one byte */
        return l->found = 1;
    if (n == 0)
        l->empty = 1;
    else if (n != -ENOENT)
        l->err = n;
    return 0;
}

static void check_measured_boot(const char *root, struct ac_posture_item *it)
{
    struct event_logs l = { 0 };
    int n = each_entry(root, SECURITYFS, event_log, &l);

    if (l.found)
        set(it, AC_POSTURE_YES, "present, not checked against the PCRs");
    else if (n < 0 || l.err)
        set(it, AC_POSTURE_UNKNOWN, "can't read %s: %s",
            n < 0 ? SECURITYFS : "the firmware's event log",
            strerror(n < 0 ? -n : -l.err));
    else if (l.empty)
        set(it, AC_POSTURE_NO, "the firmware's event log is empty");
    else                        /* unless securityfs isn't mounted */
        set_unread(it, root, -ENOENT, SECURITYFS, SECURITYFS "/lsm",
                   AC_POSTURE_NO, "no event log from the firmware");
}

static void check_lockdown(const char *root, struct ac_posture_item *it)
{
    static const char path[] = SECURITYFS "/lockdown";
    char v[128];
    int n = read_file(root, path, v, sizeof(v));

    if (n < 0)
        set_unread(it, root, n, path, SECURITYFS "/lsm", AC_POSTURE_NO,
                   "the lockdown LSM is not active");
    else if (strstr(v, "[integrity]"))
        set(it, AC_POSTURE_YES, "integrity");
    else if (strstr(v, "[confidentiality]"))
        set(it, AC_POSTURE_NO,
            "confidentiality, which also restricts what BPF can read");
    else if (strstr(v, "[none]"))
        set(it, AC_POSTURE_NO, "none");
    else
        set(it, AC_POSTURE_UNKNOWN, "unexpected content in %s", path);
}

/* With sig_enforce off, a kernel that checks signatures still rejects unsigned
 * modules while lockdown is active, in either mode. */
static void check_module_sig_lockdown(const char *root,
                                      struct ac_posture_item *it)
{
    static const char path[] = SECURITYFS "/lockdown";
    char v[128];
    int n = read_file(root, path, v, sizeof(v));

    if (n < 0)
        set_unread(it, root, n, path, SECURITYFS "/lsm", AC_POSTURE_NO,
                   "sig_enforce = N, and the lockdown LSM is not active");
    else if (strstr(v, "[integrity]") || strstr(v, "[confidentiality]"))
        set(it, AC_POSTURE_YES, "by lockdown, although sig_enforce = N");
    else if (strstr(v, "[none]"))
        set(it, AC_POSTURE_NO, "sig_enforce = N, lockdown = none");
    else
        set(it, AC_POSTURE_UNKNOWN, "unexpected content in %s", path);
}

static void check_module_sig(const char *root, struct ac_posture_item *it)
{
    static const char path[] = "/sys/module/module/parameters/sig_enforce";
    char v[16];
    int n = read_file(root, path, v, sizeof(v));

    if (n < 0)
        set_unread(it, root, n, path, "/sys/module", AC_POSTURE_NO,
                   "the kernel doesn't check module signatures");
    else if (strcmp(v, "Y") == 0)
        set(it, AC_POSTURE_YES, "sig_enforce = Y");
    else if (strcmp(v, "N") == 0)
        check_module_sig_lockdown(root, it);
    else
        set(it, AC_POSTURE_UNKNOWN, "unexpected content in %s", path);
}

static void check_kexec(const char *root, struct ac_posture_item *it)
{
    static const char path[] = "/proc/sys/kernel/kexec_load_disabled";
    char v[16];
    int n = read_file(root, path, v, sizeof(v));

    if (n < 0)
        set_unread(it, root, n, path, "/proc/sys/kernel", AC_POSTURE_YES,
                   "the kernel has no kexec");
    else if (strcmp(v, "0") == 0 || strcmp(v, "1") == 0)
        set(it, v[0] == '1' ? AC_POSTURE_YES : AC_POSTURE_NO,
            "kexec_load_disabled = %s", v);
    else
        set(it, AC_POSTURE_UNKNOWN, "unexpected content in %s", path);
}

static void check_bpf_lsm(const char *root, struct ac_posture_item *it)
{
    static const char path[] = SECURITYFS "/lsm";
    char v[512], *save, *t;
    int n = read_file(root, path, v, sizeof(v));

    if (n < 0) {
        set(it, AC_POSTURE_UNKNOWN, "can't read %s: %s", path, strerror(-n));
        return;
    }
    if (n == 0) {               /* "capability" is always in it */
        set(it, AC_POSTURE_UNKNOWN, "%s is empty", path);
        return;
    }
    for (t = strtok_r(v, ",", &save); t; t = strtok_r(NULL, ",", &save)) {
        if (strcmp(t, "bpf") == 0) {
            set(it, AC_POSTURE_YES, "active");
            return;
        }
    }
    set(it, AC_POSTURE_NO, "bpf is not in %s", path);
}

static void check_iommu(const char *root, struct ac_posture_item *it)
{
    int n = each_entry(root, "/sys/class/iommu", NULL, NULL);

    if (n < 0)
        set_unread(it, root, n, "/sys/class/iommu", "/sys/class", AC_POSTURE_NO,
                   "the kernel has no IOMMU support");
    else if (n == 0)
        set(it, AC_POSTURE_NO, "no active IOMMU");
    else
        set(it, AC_POSTURE_YES, "%d unit%s", n, n == 1 ? "" : "s");
}

struct dma_groups {
    int direct, unreadable;
    char first[40];             /* the first of the direct ones */
};

static int dma_group(const char *root, const char *name, void *arg)
{
    struct dma_groups *g = arg;
    char path[PATH_MAX], v[32];
    int n = snprintf(path, sizeof(path), "/sys/kernel/iommu_groups/%s/type",
                     name);

    n = n < (int)sizeof(path) ? read_file(root, path, v, sizeof(v)) :
                                -ENAMETOOLONG;
    if (n < 0 || (strcmp(v, "identity") != 0 && strcmp(v, "unmanaged") != 0)) {
        /* "DMA" and "DMA-FQ" translate; "blocked" allows none at all. */
        if (n < 0 || (strcmp(v, "DMA") != 0 && strcmp(v, "DMA-FQ") != 0 &&
                      strcmp(v, "blocked") != 0))
            g->unreadable++;
        return 0;
    }
    if (g->direct++ == 0)
        snprintf(g->first, sizeof(g->first), "%.20s is %.9s", name, v);
    return 0;
}

/* What the kernel's isspace() accepts, which includes the byte 0xa0. */
#define KERNEL_SPACE " \t\n\v\f\r\xa0"

/* Takes the next argument off the command line, without its quotes, the way the
 * kernel's next_arg() does: a quote anywhere protects spaces up to the next
 * one, but only those around the whole argument or its value are removed.
 * *val is NULL if the argument has no "=". Returns NULL at the end. */
static char *next_arg(char **args, char **val)
{
    char *p = *args + strspn(*args, KERNEL_SPACE), *param, *end, *eq = NULL;
    int quoted = *p == '"', in_quote = quoted;

    if (!*p)
        return NULL;
    param = p += quoted;
    for (; *p && (in_quote || !strchr(KERNEL_SPACE, *p)); p++) {
        if (*p == '=' && !eq && p != param)
            eq = p;
        if (*p == '"')
            in_quote = !in_quote;
    }
    end = p;
    *args = *p ? p + 1 : p;
    *end = '\0';
    *val = NULL;
    if (eq) {
        *eq = '\0';
        *val = eq + 1;
        if (**val == '"') {
            (*val)++;
            quoted = 1;
        }
    }
    if (quoted && end > param && end[-1] == '"')
        end[-1] = '\0';
    return param;
}

/* Does the command line turn passthrough on? As in the kernel, the last of the
 * options that decide this counts. -1 if that depends on the kernel: older ones
 * (6.12, for example) don't know "enable" and "disable" and ignore them. */
static int cmdline_passthrough(char *cmdline)
{
    char *save, *t, *v;
    int on = 0, old = 0;    /* on a current and on an older kernel */

    while ((t = next_arg(&cmdline, &v)) != NULL) {
        if (!v) {
            if (strcmp(t, "--") == 0)
                break;          /* the rest is for init */
        } else if (strcmp(t, "iommu.passthrough") == 0) {
            if (strchr("1yYtT", *v) && *v)
                on = old = 1;
            else if (strchr("0nNfF", *v) && *v)
                on = old = 0;
            else if (*v == 'e' || *v == 'E')
                on = 1;
            else if (*v == 'd' || *v == 'D')
                on = 0;
            else if (strncasecmp(v, "on", 2) == 0)
                on = old = 1;
            else if (strncasecmp(v, "of", 2) == 0)
                on = old = 0;
        } else if (strcmp(t, "iommu") == 0) {
            /* Like the kernel's iommu_setup(): only the start of each value is
             * compared, and nothing after "usedac" is read. */
            for (v = strtok_r(v, ",", &save);
                 v && strncmp(v, "usedac", 6) != 0;
                 v = strtok_r(NULL, ",", &save)) {
                if (strncmp(v, "pt", 2) == 0)
                    on = old = 1;
                else if (strncmp(v, "nopt", 4) == 0)
                    on = old = 0;
            }
        }
    }
    return on == old ? on : -1;
}

/* The groups show what each device gets now. The command line also matters for
 * devices that are plugged in later. */
static void check_dma(const char *root, struct ac_posture_item *it)
{
    static const char path[] = "/sys/kernel/iommu_groups";
    struct dma_groups g = { 0 };
    char cmdline[16384];
    int n = each_entry(root, path, dma_group, &g);
    int c = read_file(root, "/proc/cmdline", cmdline, sizeof(cmdline));
    int on = c >= 0 ? cmdline_passthrough(cmdline) : 0;

    if (on > 0)
        set(it, AC_POSTURE_NO, "turned on by the kernel command line");
    else if (n < 0)
        set_unread(it, root, n, path, "/sys/kernel", AC_POSTURE_NO,
                   "the kernel has no IOMMU support");
    else if (n == 0)
        set(it, AC_POSTURE_NO, "no device is behind an IOMMU");
    else if (g.direct)
        set(it, AC_POSTURE_NO,
            "%d of %d device groups not under the kernel's DMA translation: "
            "group %s",
            g.direct, n, g.first);
    else if (g.unreadable)
        set(it, AC_POSTURE_UNKNOWN, "can't tell for %d of %d device groups",
            g.unreadable, n);
    else if (c < 0)
        set(it, AC_POSTURE_UNKNOWN, "can't read /proc/cmdline: %s",
            strerror(-c));
    else if (on < 0)
        set(it, AC_POSTURE_UNKNOWN,
            "iommu.passthrough=enable/disable works only on newer kernels");
    else
        set(it, AC_POSTURE_YES,
            "DMA is translated or blocked for all %d device groups", n);
}

void ac_posture_check(const char *root,
                      struct ac_posture_item item[AC_POSTURE_COUNT])
{
    memset(item, 0, sizeof(*item) * AC_POSTURE_COUNT);
    check_secure_boot(root, &item[AC_POSTURE_SECURE_BOOT]);
    check_tpm(root, &item[AC_POSTURE_TPM2]);
    check_measured_boot(root, &item[AC_POSTURE_MEASURED_BOOT]);
    check_lockdown(root, &item[AC_POSTURE_LOCKDOWN]);
    check_module_sig(root, &item[AC_POSTURE_MODULE_SIG]);
    check_kexec(root, &item[AC_POSTURE_KEXEC]);
    check_bpf_lsm(root, &item[AC_POSTURE_BPF_LSM]);
    check_iommu(root, &item[AC_POSTURE_IOMMU]);
    check_dma(root, &item[AC_POSTURE_DMA]);
}

int ac_posture_print(FILE *out,
                     const struct ac_posture_item item[AC_POSTURE_COUNT])
{
    static const char *const word[] = { "no", "yes", "unknown" };
    int i, missing = 0;

    for (i = 0; i < AC_POSTURE_COUNT; i++) {
        fprintf(out, "  %-27s: %-7s (%s)\n", names[i], word[item[i].state],
                item[i].detail);
        missing += item[i].state != AC_POSTURE_YES;
    }
    return missing;
}
