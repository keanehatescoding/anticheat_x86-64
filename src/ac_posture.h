/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * ac_posture.h - read-only report on the platform's security settings (#132).
 *
 * The conditions are those that Easy Anti-Cheat for Linux v2 is reported to
 * look for. This only says whether each one holds here. It can't tell whether
 * EAC would accept the system.
 */
#ifndef AC_POSTURE_H
#define AC_POSTURE_H

#include <stdio.h>

enum ac_posture_state {
    AC_POSTURE_NO = 0,
    AC_POSTURE_YES = 1,
    AC_POSTURE_UNKNOWN = 2      /* couldn't be read; never reported as "no" */
};

enum ac_posture_id {
    AC_POSTURE_SECURE_BOOT,
    AC_POSTURE_TPM2,
    AC_POSTURE_MEASURED_BOOT,
    AC_POSTURE_LOCKDOWN,
    AC_POSTURE_MODULE_SIG,
    AC_POSTURE_KEXEC,
    AC_POSTURE_BPF_LSM,
    AC_POSTURE_IOMMU,
    AC_POSTURE_DMA,
    AC_POSTURE_COUNT
};

struct ac_posture_item {
    enum ac_posture_state state;
    char detail[160];
};

/* Evaluates every condition. `root` is put before each path ("" for the real
 * system). */
void ac_posture_check(const char *root,
                      struct ac_posture_item item[AC_POSTURE_COUNT]);

/* Prints the report. Returns how many conditions don't hold or are unknown. */
int ac_posture_print(FILE *out,
                     const struct ac_posture_item item[AC_POSTURE_COUNT]);

#endif /* AC_POSTURE_H */
