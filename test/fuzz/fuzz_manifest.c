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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    struct ac_implicit_layer layer;
    struct ac_vklayer_wire_out out;
    char scratch[AC_MANIFEST_STR_LEN];
    int saw_closing_quote = 0;

    if (size == 0 || size > AC_MANIFEST_MAX_BYTES)
        return 0;

    /* Monolithic path (periodic check / AC_PRIVSEP=off fallback). */
    (void)ac_layer_from_manifest_monolithic((const char *)data, size,
                                             &layer);
    (void)ac_layer_name_known(layer.name);

    /* Worker path, truncated and untruncated: the two inputs differ
     * only in the wire reply's truncated bit, so exercise both. */
    ac_vklayer_worker_handle((const char *)data, size, 0, &out);
    ac_vklayer_worker_handle((const char *)data, size, 1, &out);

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
                                      &saw_closing_quote);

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
