/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * posture_test.c - the posture report's conditions (#132), each against fake
 * trees in which it holds, doesn't hold, and can't be told.
 */
#define _GNU_SOURCE

#include <errno.h>
#include <ftw.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../src/ac_posture.h"

#define SB "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"
#define TPM "/sys/class/tpm/tpm0/tpm_version_major"
#define LOG "/sys/kernel/security/tpm0/binary_bios_measurements"
#define LOG1 "/sys/kernel/security/tpm1/binary_bios_measurements"
#define LOCKDOWN "/sys/kernel/security/lockdown"
#define LSM "/sys/kernel/security/lsm"
#define SIG "/sys/module/module/parameters/sig_enforce"
#define KEXEC "/proc/sys/kernel/kexec_load_disabled"
#define GROUPS "/sys/kernel/iommu_groups"
#define CMDLINE "/proc/cmdline"

static char root[] = "/tmp/ac_posture_test.XXXXXX";
static int failures;

static void die(const char *what)
{
    perror(what);
    exit(1);
}

static void path_of(char out[PATH_MAX], const char *path)
{
    if (snprintf(out, PATH_MAX, "%s%s", root, path) >= PATH_MAX)
        die("path");
}

static void make_dir(const char *path)
{
    char full[PATH_MAX], *p;

    path_of(full, path);
    for (p = full + sizeof(root); (p = strchr(p, '/')) != NULL; p++) {
        *p = '\0';
        if (mkdir(full, 0755) && errno != EEXIST)
            die(full);
        *p = '/';
    }
    if (mkdir(full, 0755) && errno != EEXIST)
        die(full);
}

static void put_bytes(const char *path, const void *data, size_t len)
{
    char full[PATH_MAX], dir[PATH_MAX];
    FILE *f;

    snprintf(dir, sizeof(dir), "%s", path);
    *strrchr(dir, '/') = '\0';
    make_dir(dir);
    path_of(full, path);
    f = fopen(full, "w");
    if (!f || fwrite(data, 1, len, f) != len || fclose(f))
        die(full);
}

static void put(const char *path, const char *text)
{
    put_bytes(path, text, strlen(text));
}

static int rm_entry(const char *path, const struct stat *st, int flag,
                    struct FTW *ftw)
{
    (void)st; (void)flag; (void)ftw;
    return remove(path);
}

static void drop(const char *path)
{
    char full[PATH_MAX];

    path_of(full, path);
    if (nftw(full, rm_entry, 16, FTW_DEPTH | FTW_PHYS) && errno != ENOENT)
        die(full);
}

/* A file that can't be read, also for root: reading a directory fails. */
static void unreadable(const char *path)
{
    drop(path);
    make_dir(path);
}

/* A system on which every condition holds. */
static void good(void)
{
    drop("/sys");
    drop("/proc");
    put_bytes(SB, "\6\0\0\0\1", 5);
    put(TPM, "2\n");
    put(LOG, "some events");
    put(LOCKDOWN, "none [integrity] confidentiality\n");
    put(LSM, "capability,landlock,lockdown,yama,bpf");
    put(SIG, "Y\n");
    put(KEXEC, "1\n");
    make_dir("/sys/class/iommu/dmar0");
    put(GROUPS "/0/type", "DMA\n");
    put(GROUPS "/1/type", "DMA-FQ\n");
    put(GROUPS "/2/type", "blocked\n");
    put(CMDLINE, "root=/dev/sda1 quiet\n");
}

/* Checks condition `id`, and that no other one is affected unless `others`. */
static void expect(const char *what, enum ac_posture_id id,
                   enum ac_posture_state want, int others)
{
    static const char *const word[] = { "no", "yes", "unknown" };
    struct ac_posture_item item[AC_POSTURE_COUNT];
    int i, ok;

    ac_posture_check(root, item);
    ok = item[id].state == want && item[id].detail[0];
    for (i = 0; i < AC_POSTURE_COUNT && !others; i++)
        if (i != (int)id && item[i].state != AC_POSTURE_YES)
            ok = 0;
    printf("%s: %s (%s: %s)\n", ok ? "PASS" : "FAIL", what,
           word[item[id].state], item[id].detail);
    if (!ok) {
        printf("  wanted %s\n", word[want]);
        ac_posture_print(stdout, item);
        failures++;
    }
}

#define CASE(what, id, want, change) \
    do { good(); change; expect(what, AC_POSTURE_##id, AC_POSTURE_##want, 0); } while (0)
/* For a change that is bound to affect other conditions too. */
#define CASE_WIDE(what, id, want, change) \
    do { good(); change; expect(what, AC_POSTURE_##id, AC_POSTURE_##want, 1); } while (0)

static void cmdline(const char *args, enum ac_posture_state want)
{
    good();
    put(CMDLINE, args);
    expect(args, AC_POSTURE_DMA, want, 0);
}

int main(void)
{
    struct ac_posture_item item[AC_POSTURE_COUNT];
    char big[600];
    FILE *null = fopen("/dev/null", "w");
    int i, n;

    if (!null || !mkdtemp(root))
        die("setup");

    CASE("everything holds", SECURE_BOOT, YES, (void)0);
    ac_posture_check(root, item);
    n = ac_posture_print(null, item);
    printf("%s: none missing\n", n == 0 ? "PASS" : "FAIL");
    failures += n != 0;

    CASE("Secure Boot off", SECURE_BOOT, NO, put_bytes(SB, "\6\0\0\0\0", 5));
    CASE("Secure Boot variable too short", SECURE_BOOT, UNKNOWN,
         put_bytes(SB, "\6\0\0\0", 4));
    CASE("Secure Boot variable too long", SECURE_BOOT, UNKNOWN,
         put_bytes(SB, "\6\0\0\0\1\1", 6));
    CASE("Secure Boot variable with a newline after it", SECURE_BOOT, UNKNOWN,
         put_bytes(SB, "\6\0\0\0\1\n", 6));
    CASE("Secure Boot variable with another value", SECURE_BOOT, UNKNOWN,
         put_bytes(SB, "\6\0\0\0\2", 5));
    CASE("Secure Boot variable unreadable", SECURE_BOOT, UNKNOWN, unreadable(SB));
    CASE("efivarfs not mounted", SECURE_BOOT, UNKNOWN, drop(SB));
    CASE("not booted through UEFI", SECURE_BOOT, NO, drop("/sys/firmware/efi"));

    CASE("TPM 1.2", TPM2, NO, put(TPM, "1\n"));
    CASE("TPM version empty", TPM2, UNKNOWN, put(TPM, ""));
    CASE("TPM version with other content", TPM2, UNKNOWN, put(TPM, "x\n"));
    CASE("TPM version with a NUL", TPM2, UNKNOWN, put_bytes(TPM, "2\0x\n", 4));
    CASE("TPM version with two newlines", TPM2, UNKNOWN, put(TPM, "2\n\n"));
    CASE("TPM 2.0 after one with an empty version", TPM2, YES,
         (put(TPM, ""), put("/sys/class/tpm/tpm1/tpm_version_major", "2\n")));
    CASE("TPM 1.2 and one with an empty version", TPM2, UNKNOWN,
         (put(TPM, "1\n"), put("/sys/class/tpm/tpm1/tpm_version_major", "")));
    CASE("TPM version unreadable", TPM2, UNKNOWN, unreadable(TPM));
    CASE("TPM version missing", TPM2, UNKNOWN, drop(TPM));
    CASE("no TPM", TPM2, NO, drop("/sys/class/tpm/tpm0"));
    CASE("no TPM support", TPM2, NO, drop("/sys/class/tpm"));
    CASE("TPM 2.0 as the second one", TPM2, YES,
         (put(TPM, "1\n"), put("/sys/class/tpm/tpm1/tpm_version_major", "2\n")));

    CASE("no event log", MEASURED_BOOT, NO, drop(LOG));
    CASE("empty event log", MEASURED_BOOT, NO, put(LOG, ""));
    CASE("event log of one byte", MEASURED_BOOT, YES, put(LOG, "x"));
    CASE("event log of one newline", MEASURED_BOOT, YES, put(LOG, "\n"));
    CASE("event log of a TPM with another number", MEASURED_BOOT, YES,
         (drop("/sys/kernel/security/tpm0"), put(LOG1, "some events")));
    CASE("event log of the second TPM", MEASURED_BOOT, YES,
         (put(LOG, ""), put(LOG1, "some events")));
    CASE("one event log unreadable, one there", MEASURED_BOOT, YES,
         (unreadable(LOG), put(LOG1, "some events")));
    CASE("one event log unreadable, one empty", MEASURED_BOOT, UNKNOWN,
         (unreadable(LOG), put(LOG1, "")));
    CASE("no directory for an event log", MEASURED_BOOT, NO,
         drop("/sys/kernel/security/tpm0"));
    CASE("event log unreadable", MEASURED_BOOT, UNKNOWN, unreadable(LOG));

    CASE("lockdown none", LOCKDOWN, NO,
         put(LOCKDOWN, "[none] integrity confidentiality\n"));
    CASE("lockdown confidentiality", LOCKDOWN, NO,
         put(LOCKDOWN, "none integrity [confidentiality]\n"));
    CASE("lockdown with other content", LOCKDOWN, UNKNOWN, put(LOCKDOWN, "x\n"));
    CASE("lockdown unreadable", LOCKDOWN, UNKNOWN, unreadable(LOCKDOWN));
    CASE("lockdown not active", LOCKDOWN, NO, drop(LOCKDOWN));

    CASE("sig_enforce off, lockdown integrity", MODULE_SIG, YES, put(SIG, "N\n"));
    CASE_WIDE("sig_enforce off, lockdown confidentiality", MODULE_SIG, YES,
              (put(SIG, "N\n"),
               put(LOCKDOWN, "none integrity [confidentiality]\n")));
    CASE_WIDE("sig_enforce off, lockdown none", MODULE_SIG, NO,
              (put(SIG, "N\n"),
               put(LOCKDOWN, "[none] integrity confidentiality\n")));
    CASE_WIDE("sig_enforce off, lockdown not active", MODULE_SIG, NO,
              (put(SIG, "N\n"), drop(LOCKDOWN)));
    CASE_WIDE("sig_enforce off, lockdown unreadable", MODULE_SIG, UNKNOWN,
              (put(SIG, "N\n"), unreadable(LOCKDOWN)));
    CASE("sig_enforce with other content", MODULE_SIG, UNKNOWN, put(SIG, "?\n"));
    CASE("sig_enforce unreadable", MODULE_SIG, UNKNOWN, unreadable(SIG));
    CASE("no module signatures", MODULE_SIG, NO, drop(SIG));

    CASE("kexec enabled", KEXEC, NO, put(KEXEC, "0\n"));
    CASE("kexec with other content", KEXEC, UNKNOWN, put(KEXEC, "\n"));
    CASE("kexec unreadable", KEXEC, UNKNOWN, unreadable(KEXEC));
    CASE("kernel without kexec", KEXEC, YES, drop(KEXEC));

    CASE("no BPF LSM", BPF_LSM, NO, put(LSM, "capability,yama"));
    CASE("an LSM whose name contains bpf", BPF_LSM, NO, put(LSM, "yama,bpfx,xbpf"));
    CASE("lsm empty", BPF_LSM, UNKNOWN, put(LSM, ""));
    CASE("lsm unreadable", BPF_LSM, UNKNOWN, unreadable(LSM));
    memset(big, 'a', sizeof(big));
    CASE("lsm too long", BPF_LSM, UNKNOWN, put_bytes(LSM, big, sizeof(big)));

    CASE("no active IOMMU", IOMMU, NO, drop("/sys/class/iommu/dmar0"));
    CASE("no IOMMU support", IOMMU, NO, drop("/sys/class/iommu"));
    CASE("IOMMU directory unreadable", IOMMU, UNKNOWN,
         (drop("/sys/class/iommu"), put("/sys/class/iommu", "")));

    CASE("one group with passthrough", DMA, NO, put(GROUPS "/1/type", "identity\n"));
    CASE("one unmanaged group", DMA, NO, put(GROUPS "/1/type", "unmanaged\n"));
    CASE("a group of another type", DMA, UNKNOWN, put(GROUPS "/1/type", "new\n"));
    CASE("a group's type unreadable", DMA, UNKNOWN, unreadable(GROUPS "/1/type"));
    CASE("passthrough counts more than an unreadable type", DMA, NO,
         (unreadable(GROUPS "/0/type"), put(GROUPS "/1/type", "identity\n")));
    CASE("no groups", DMA, NO, (drop(GROUPS), make_dir(GROUPS)));
    CASE("kernel without groups", DMA, NO, drop(GROUPS));
    CASE("command line unreadable", DMA, UNKNOWN, unreadable(CMDLINE));

    cmdline("iommu=pt", AC_POSTURE_NO);
    cmdline("quiet iommu=force,pt ro", AC_POSTURE_NO);
    cmdline("iommu.passthrough=1", AC_POSTURE_NO);
    cmdline("iommu.passthrough=on", AC_POSTURE_NO);
    cmdline("iommu.passthrough=0", AC_POSTURE_YES);
    cmdline("iommu=pt iommu.passthrough=0", AC_POSTURE_YES);
    cmdline("iommu=pt iommu=nopt", AC_POSTURE_YES);
    cmdline("iommu.passthrough=0 iommu=pt", AC_POSTURE_NO);
    cmdline("iommu.passthrough=", AC_POSTURE_YES);
    cmdline("xiommu=pt", AC_POSTURE_YES);
    /* The kernel compares only the start of each value. */
    cmdline("iommu=ptx", AC_POSTURE_NO);
    cmdline("iommu=pt iommu=noptx", AC_POSTURE_YES);
    cmdline("iommu=usedac,pt", AC_POSTURE_YES);
    cmdline("iommu=pt,usedac,nopt", AC_POSTURE_NO);
    /* Older kernels ignore "enable" and "disable". */
    cmdline("iommu.passthrough=enable", AC_POSTURE_UNKNOWN);
    cmdline("iommu.passthrough=disable", AC_POSTURE_YES);
    cmdline("iommu.passthrough=1 iommu.passthrough=enable", AC_POSTURE_NO);
    cmdline("iommu.passthrough=1 iommu.passthrough=disable", AC_POSTURE_UNKNOWN);
    cmdline("iommu.passthrough=enable iommu.passthrough=disable",
            AC_POSTURE_YES);
    cmdline("iommu.passthrough=1 iommu.passthrough=disable "
            "iommu.passthrough=enable", AC_POSTURE_NO);
    cmdline("iommu.passthrough=disable iommu.passthrough=enable",
            AC_POSTURE_UNKNOWN);
    cmdline("iommu.passthrough=enable iommu=pt", AC_POSTURE_NO);
    cmdline("iommu.passthrough=enable iommu=nopt", AC_POSTURE_YES);
    cmdline("quiet -- iommu=pt", AC_POSTURE_YES);
    cmdline("iommu=nopt\riommu=pt", AC_POSTURE_NO);
    cmdline("quiet\viommu=pt\fro", AC_POSTURE_NO);
    cmdline("quiet\xa0" "iommu=pt", AC_POSTURE_NO);
    cmdline("iommu=\"pt\"", AC_POSTURE_NO);
    cmdline("quiet \"iommu=force,pt\" ro", AC_POSTURE_NO);
    cmdline("iommu.passthrough=\"1\"", AC_POSTURE_NO);
    cmdline("iommu=\"pt", AC_POSTURE_NO);
    cmdline("dyndbg=\"file a.c +p\" iommu=pt", AC_POSTURE_NO);
    cmdline("dyndbg=\"x iommu=pt y\" ro", AC_POSTURE_YES);
    cmdline("\"dyndbg=x iommu=pt\"", AC_POSTURE_YES);
    cmdline("dyndbg=\"x -- y\" iommu=pt", AC_POSTURE_NO);
    cmdline("iommu", AC_POSTURE_YES);

    /* Without the parent directories, nothing can be said about anything. */
    CASE_WIDE("no securityfs", LOCKDOWN, UNKNOWN, drop("/sys/kernel/security"));
    CASE_WIDE("no securityfs", BPF_LSM, UNKNOWN, drop("/sys/kernel/security"));
    CASE_WIDE("no securityfs", MEASURED_BOOT, UNKNOWN, drop("/sys/kernel/security"));
    drop("/sys");
    drop("/proc");
    ac_posture_check(root, item);
    for (i = n = 0; i < AC_POSTURE_COUNT; i++)
        n += item[i].state == AC_POSTURE_UNKNOWN;
    printf("%s: nothing mounted: all unknown\n",
           n == AC_POSTURE_COUNT ? "PASS" : "FAIL");
    failures += n != AC_POSTURE_COUNT;
    n = ac_posture_print(null, item);
    printf("%s: unknown ones count as missing\n",
           n == AC_POSTURE_COUNT ? "PASS" : "FAIL");
    failures += n != AC_POSTURE_COUNT;

    fclose(null);
    drop("");
    printf("%s\n", failures ? "FAILED" : "ALL PASS");
    return failures ? 1 : 0;
}
