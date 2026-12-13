/*
 * SPDX-License-Identifier: MIT OR GPL-2.0-only
 *
 * fuzz_environ.c -- libFuzzer harness for ac_parse_environ_buf() in
 * anticheat_daemon.c (#34 follow-up).
 *
 * The parser walks a target process's /proc/<pid>/environ: NUL-separated
 * KEY=VALUE entries whose content is whatever the (possibly hostile)
 * target chose to launch with. Production invariants reproduced here:
 * buf[total] is a NUL (ac_read_environ_vars() guarantees it; the parser
 * legitimately strlens each entry), and the query set/flags mirror the
 * two production constructors -- LD_* variables (LD_PRELOAD last-wins,
 * LD_AUDIT collect-all) plus the VK_LAYER_* variables (default flags).
 *
 * Corpus seed files are newline-separated for readability in git; the
 * harness rewrites '\n' to '\0' before parsing, so the parser sees
 * exactly the byte shape production hands it. Raw NUL bytes in input
 * pass through unchanged (they are separators too).
 *
 * Build: make fuzz-environ   (needs clang; see test/fuzz/README.md)
 * Run:   ./test/fuzz_environ test/fuzz/corpus/environ -max_total_time=60
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#define main ac_daemon_unused_main
#include "../../src/anticheat_daemon.c"
#undef main

/* Mirror ac_read_ld_inject_vars() flag selection exactly. */
static void fuzz_environ_init_vars(struct ac_environ_query *vars,
                                   unsigned int *nvars)
{
    unsigned int i, n = 0;

    for (i = 0; i < AC_LD_INJECT_ENV_VARS_COUNT; i++) {
        memset(&vars[n], 0, sizeof(vars[n]));
        vars[n].name = AC_LD_INJECT_ENV_VARS[i];
        if (strcmp(vars[n].name, "LD_AUDIT") == 0)
            vars[n].collect_all = 1;
        else
            vars[n].last_wins = 1;
        n++;
    }
    /* Mirror check_vk_layer_env(): names only, default flags. */
    for (i = 0; i < AC_VK_LAYER_ENV_VARS_COUNT; i++) {
        memset(&vars[n], 0, sizeof(vars[n]));
        vars[n].name = AC_VK_LAYER_ENV_VARS[i];
        n++;
    }
    *nvars = n;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    struct ac_environ_query vars[AC_LD_INJECT_ENV_VARS_COUNT +
                                 AC_VK_LAYER_ENV_VARS_COUNT];
    unsigned int nvars = 0, i;
    char *buf;

    if (size == 0 || size > AC_ENVIRON_BUF)
        return 0;

    buf = malloc(size + 1);
    if (!buf)
        return 0;
    memcpy(buf, data, size);
    buf[size] = '\0';
    /* Corpus files use '\n' as the entry separator (see header). */
    for (i = 0; i < size; i++)
        if (buf[i] == '\n')
            buf[i] = '\0';

    fuzz_environ_init_vars(vars, &nvars);
    ac_parse_environ_buf(buf, size, vars, nvars);

    /* Exercise the warning formatter's truncation/occurrence notes on
     * whatever state the parse produced, mirroring both production
     * call sites: the VK-layer site passes incomplete=0 with
     * AC_VK_WARN_TAIL, the LD-inject site passes a real incomplete
     * flag with AC_LD_WARN_TAIL. pid/comm are synthetic (no target
     * process exists here; both are %.*s-bounded inside the formatter
     * and the output is discarded), which is the only necessarily
     * non-production part -- q, incomplete, and tail are production
     * values, so the reserve/cut arithmetic takes the same branches
     * a live warning would. */
    {
        char line[AC_LOG_LINE_MAX];

        for (i = 0; i < nvars; i++) {
            ac_fmt_environ_warning(line, sizeof(line), 1, "fuzz",
                                   &vars[i], 0, AC_VK_WARN_TAIL);
            ac_fmt_environ_warning(line, sizeof(line), 1, "fuzz",
                                   &vars[i], 1, AC_LD_WARN_TAIL);
        }
    }

    free(buf);
    return 0;
}
