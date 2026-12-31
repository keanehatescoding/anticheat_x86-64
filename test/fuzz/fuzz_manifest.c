/*
 * SPDX-License-Identifier: MIT OR GPL-2.0-only
 *
 * fuzz_manifest.c -- libFuzzer harness for the Vulkan implicit-layer
 * manifest JSON extractors in anticheat_daemon.c (#34 follow-up).
 *
 * These parsers run on attacker-influenced file content: an implicit
 * layer manifest in a per-user search directory needs no privilege to
 * drop, and the periodic daemon check parses such manifests inside the
 * privileged core. The first #34 slice isolates the one-shot
 * --check-implicit-layers scan in a worker; this harness exists to
 * find memory bugs in the extractors themselves (ASan + UBSan), so a
 * parser crash is caught here rather than in production -- and so the
 * crash rate can inform which parser gets a worker next.
 *
 * Covers both extraction paths production uses, on identical bytes:
 *   - ac_layer_from_manifest_monolithic() (core / fallback path), and
 *   - ac_vklayer_worker_handle() (the sandboxed worker's handler,
 *     including UTF-8 sanitization and the untrusted-disable-key flag).
 *
 * Beyond memory safety, the harness asserts the logical properties
 * whose violations were the substantive findings of PR #141's review
 * rounds, so the fuzzer doubles as a regression guard for them:
 *   - every reply the honest worker produces passes the parent's
 *     strict validator (ac_vklayer_output_valid): content must never
 *     make a worker reply invalid/inconclusive, only sandbox or
 *     transport failures may;
 *   - worker and monolithic paths agree on match vs no-match;
 *   - the untrusted-disable-key flag is set exactly when the raw
 *     disable key was substituted by sanitization, overflowed the field
 *     (closing quote seen but bytes discarded), or was unterminated
 *     (closing quote never seen, including an empty unclosed
 *     declaration); a complete key that exactly fills the field stays
 *     trusted. In particular the flag is never clear for a substituted,
 *     overflowed, or unterminated key, which is the case that must
 *     never reach an environment lookup.
 * A violated property abort()s, which libFuzzer reports as a crash
 * with the offending input saved -- triage it like any sanitizer bug.
 *
 * Inputs are capped at AC_MANIFEST_MAX_BYTES, matching the production
 * read cap: bytes past it can never reach these functions in prod.
 *
 * Build: make fuzz-manifest   (needs clang; see test/fuzz/README.md)
 * Run:   ./test/fuzz_manifest test/fuzz/corpus/manifest -max_total_time=60
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#define main ac_daemon_unused_main
#include "../../src/anticheat_daemon.c"
#undef main

#include <stdlib.h> /* abort() for violated properties */

/* Re-scan the declared disable key independently of the extractor, so
 * the oracle below cannot inherit a bug in the flags it is judging.
 * Same rules as production (member name via json_find_member_colon,
 * optional whitespace, '{', optional whitespace, opening quote; a
 * backslash marks the key escaped and skips the byte after it), but the
 * flags are derived here from the input bytes.  Returns 0 when the
 * worker claimed a key this scan cannot find. */
static int fuzz_scan_disable_key(const uint8_t *data, size_t size,
                                char *raw, size_t rawsz,
                                int *saw_closing_quote, int *overflowed,
                                int *escaped)
{
    const char *json = (const char *)data, *end = json + size;
    const char *hit, *q;
    size_t oi = 0;
    int member_escaped = 0;

    *saw_closing_quote = 0;
    *overflowed = 0;
    *escaped = 0;
    raw[0] = '\0';
    hit = json_find_member_colon(json, size, "disable_environment",
                                &member_escaped);
    if (!hit)
        return 0;
    if (member_escaped) {
        *escaped = 1;
        return 1;
    }
    q = hit + 1;
    while (q < end && isspace((unsigned char)*q))
        q++;
    if (q >= end || *q != '{')
        return 0;
    q++;
    while (q < end && isspace((unsigned char)*q))
        q++;
    if (q >= end || *q != '"')
        return 0;
    q++;
    while (q < end && *q != '"') {
        if (*q == '\\') {
            *escaped = 1;
            if (q + 1 < end)
                q++;
        }
        if (oi + 1 < rawsz)
            raw[oi++] = *q;
        else
            *overflowed = 1;
        q++;
    }
    *saw_closing_quote = (q < end && *q == '"') ? 1 : 0;
    raw[oi < rawsz ? oi : rawsz - 1] = '\0';
    return 1;
}

/* Assert the #141-review properties for one honest worker reply
 * against the monolithic result on the same bytes. */
static void fuzz_manifest_check_reply(const uint8_t *data, size_t size,
                      const struct ac_vklayer_wire_out *out,
                      int truncated, int mono_match)
{
    /* Property 1: the honest worker's reply must pass the parent's
     * strict validator (the truncated bit must echo the input we
     * handed the handler). */
    if (!ac_vklayer_output_valid(out, truncated))
    abort();

    /* Property 2: worker and monolithic agree on match vs no-match. */
    if ((out->status == 1) != mono_match)
    abort();

    /* Property 3: untrusted-flag exactness for a present disable key
     * on a match. Re-extract the raw key and re-derive, independently
     * of the handler, whether it was substituted, overflowed the field,
     * or was unterminated; the sanitized copy must also be
     * byte-identical to the worker's field. */
    if (out->status == 1 && out->disable_environment) {
    char raw[AC_MANIFEST_STR_LEN];
    char clean[AC_MANIFEST_STR_LEN];
    int saw_closing_quote = 0, overflowed = 0, escaped = 0, changed = 0;
    int flag, expect;
    uint32_t clean_len;

    if (!fuzz_scan_disable_key(data, size, raw, sizeof(raw),
                   &saw_closing_quote, &overflowed, &escaped)) {
        /* The independent scan is a simple exact-name finder; the
         * extractor may legitimately report a declared-but-unproven key
         * it cannot use for lookup (case-variant name, ambiguous
         * layer/structure) that this scan does not model.  Accept only
         * the empty+untrusted form. */
        if (out->disable_env_len == 0 && out->disable_env[0] == '\0' &&
            (out->reserved & AC_VKLAYER_FLAG_DISABLE_ENV_UNTRUSTED))
            return;
        abort();    /* worker claimed a key the independent scan cannot find */
    }
    memcpy(clean, raw, sizeof(clean));
    clean_len = ac_vklayer_sanitize_field(clean, sizeof(clean),
                          &changed);
    if (clean_len != out->disable_env_len ||
        memcmp(clean, out->disable_env, clean_len) != 0) {
        /* The extractor marks a declared-but-unproven key as
         * untrusted without copying its bytes when it cannot prove
         * which key the loader will read (ambiguous layer structure,
         * a decoy/nested copy, or an unscoped-but-ambiguous form).
         * The wire then carries an empty untrusted key; accept that.
         * The independent scan only models one key's byte shape, not
         * these higher-level ambiguities, so skip the flag check. */
        if (!(out->disable_env_len == 0 && out->disable_env[0] == '\0' &&
              (out->reserved & AC_VKLAYER_FLAG_DISABLE_ENV_UNTRUSTED)))
            abort();
        return;
    }
    flag = (out->reserved & AC_VKLAYER_FLAG_DISABLE_ENV_UNTRUSTED) != 0;
    expect = !saw_closing_quote || overflowed || escaped ||
         (out->disable_env_len > 0 && changed);
    if (flag != expect) {
        /* An ambiguous but clean-looking key (e.g. an empty name that
         * is a duplicate / out-of-scope disable_environment) makes the
         * extractor report the declared-but-unproven empty+untrusted
         * form, while this scan's byte-shape flags see a well-formed
         * key.  The scan does not model structure/ambiguity. */
        if (out->disable_env_len == 0 && out->disable_env[0] == '\0' &&
            (out->reserved & AC_VKLAYER_FLAG_DISABLE_ENV_UNTRUSTED))
            return;
        abort();
    }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    struct ac_implicit_layer layer;
    struct ac_vklayer_wire_out out;
    char scratch[AC_MANIFEST_STR_LEN];
    int saw_closing_quote = 0;
    int mono_match;

    if (size == 0 || size > AC_MANIFEST_MAX_BYTES)
    return 0;

    /* Monolithic path (periodic check / AC_PRIVSEP=off fallback). */
    mono_match = ac_layer_from_manifest_monolithic((const char *)data,
                           size, &layer) ? 1 : 0;
    (void)ac_layer_name_known(layer.name);

    /* Worker path, truncated and untruncated: the two inputs differ
     * only in the wire reply's truncated bit, so exercise both. */
    ac_vklayer_worker_handle((const char *)data, size, 0, &out);
    fuzz_manifest_check_reply(data, size, &out, 0, mono_match);
    ac_vklayer_worker_handle((const char *)data, size, 1, &out);
    fuzz_manifest_check_reply(data, size, &out, 1, mono_match);

    /* The raw extractors, including keys production never asks for
     * with a plain string value ("disable_environment" is an object):
     * a fuzzer-reachable mismatch here is still a memory bug. */
    (void)json_extract_string((const char *)data, size, "name",
                  scratch, sizeof(scratch));
    (void)json_extract_string((const char *)data, size, "library_path",
                  scratch, sizeof(scratch));
    (void)json_extract_string((const char *)data, size,
                  "disable_environment",
                  scratch, sizeof(scratch));
    (void)json_extract_disable_env_ex((const char *)data, size,
                      scratch, sizeof(scratch),
                      &saw_closing_quote, NULL, NULL);

    /* Sanitizer over fuzzer bytes copied into a field-shaped buffer:
     * production only ever hands it extractor output capped at
     * AC_MANIFEST_STR_LEN-1, so density-pack the input the same way. */
    {
    char field[AC_MANIFEST_STR_LEN];
    size_t n = size < sizeof(field) - 1 ? size : sizeof(field) - 1;
    int changed = 0;

    memcpy(field, data, n);
    field[n] = '\0';
    (void)ac_vklayer_sanitize_field(field, sizeof(field), &changed);
    }
    return 0;
}
