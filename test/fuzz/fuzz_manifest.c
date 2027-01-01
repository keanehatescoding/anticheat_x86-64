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
 *   - a disable variable the daemon would look up is the one the Vulkan
 *     loader uses, for the only layer in the manifest; and when it reports
 *     none at all, the loader finds none either.  What the loader does is
 *     modelled below by a separate parser, sharing no code with the daemon;
 *   - both paths agree on that variable and on whether it is proven.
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

/* A model of the loader's JSON parser (cJSON) and of how it finds layers,
 * from Vulkan-Loader v1.4.326: whitespace is every byte up to 0x20, member
 * names are decoded and compared without case, the first match wins, and
 * what follows the root value is ignored.  It accepts some input the loader
 * rejects (such as odd numbers), and takes objects after "layer" for layers
 * in every file, not only in format 1.0.0 as the loader does.  Both only make
 * the checks stricter. */
struct model {
    const char *p, *end;
    unsigned int layers;                /* objects taken for a layer */
    int has_disable;                    /* any of them has a variable */
    char disable[AC_MANIFEST_MAX_BYTES + 1];    /* the last one's, decoded */
};

static void model_ws(struct model *m)
{
    while (m->p < m->end && (unsigned char)*m->p <= ' ')
        m->p++;
}

static int model_eat(struct model *m, char c)
{
    model_ws(m);
    if (m->p >= m->end || *m->p != c)
        return 0;
    m->p++;
    return 1;
}

/* Decodes a string into out, which holds outsz bytes, cutting it to fit.
 * A code point above 0x7f becomes a byte that is in no name of interest.  \u
 * with a malformed digit is a NUL, and still takes up four characters. */
static int model_string(struct model *m, char *out, size_t outsz)
{
    const char *q;              /* the closing quote */
    size_t n = 0;

    if (!model_eat(m, '"'))
        return 0;
    for (q = m->p; q < m->end && *q != '"'; q++)
        if (*q == '\\')
            q++;
    if (q >= m->end)
        return 0;
    while (m->p < q) {
        char c = *m->p++;

        if (c == '\\') {
            static const char from[] = "\"\\/bfnrt", to[] = "\"\\/\b\f\n\r\t";
            const char *k;

            c = *m->p++;
            if (c == 'u') {
                unsigned int v = 0;
                int i;

                if (q - m->p < 4)
                    return 0;
                for (i = 0; i < 4 && isxdigit((unsigned char)m->p[i]); i++)
                    v = v * 16 + (unsigned int)(isdigit((unsigned char)m->p[i]) ?
                        m->p[i] - '0' : tolower((unsigned char)m->p[i]) - 'a' + 10);
                if (i < 4)
                    v = 0;
                m->p += 4;
                c = v > 0x7f ? (char)0xff : (char)v;
            } else {
                k = c ? strchr(from, c) : NULL;
                if (!k)
                    return 0;
                c = to[k - from];
            }
        }
        if (n + 1 < outsz)
            out[n++] = c;
    }
    out[n] = '\0';
    return model_eat(m, '"');
}

enum model_ctx { IN_OTHER, IN_ROOT, IN_LAYERS, IN_LAYER, IN_DISABLE };

static int model_value(struct model *m, enum model_ctx ctx, int depth)
{
    unsigned int seen = 0;      /* first match wins */
    int first = 1, object;
    char name[32], close;

    model_ws(m);
    if (m->p >= m->end || depth > 1000)
        return 0;
    if (*m->p == '"')
        return model_string(m, name, sizeof(name));
    if (*m->p != '{' && *m->p != '[') {         /* number, true, ... */
        const char *start = m->p;

        while (m->p < m->end && (isalnum((unsigned char)*m->p) ||
                                 strchr("+-.", *m->p)) && *m->p)
            m->p++;
        return m->p > start;
    }
    object = *m->p++ == '{';
    close = object ? '}' : ']';
    if (ctx == IN_LAYER)
        m->layers++;
    if (model_eat(m, close))
        return 1;
    do {
        enum model_ctx sub = IN_OTHER;

        name[0] = '\0';
        if (object) {
            if (ctx == IN_DISABLE && first) {
                if (!model_string(m, m->disable, sizeof(m->disable)))
                    return 0;
                m->has_disable = 1;
            } else if (!model_string(m, name, sizeof(name))) {
                return 0;
            }
            if (!model_eat(m, ':'))
                return 0;
        }
        first = 0;
        if (ctx == IN_LAYERS) {
            sub = IN_LAYER;
        } else if (ctx == IN_ROOT && !strcasecmp(name, "layer") &&
                   !(seen & 1U)) {
            seen |= 1U;
            sub = IN_LAYER;
        } else if (ctx == IN_ROOT && !strcasecmp(name, "layers") &&
                   !(seen & 2U)) {
            seen |= 2U;
            sub = IN_LAYERS;
        } else if (ctx == IN_ROOT && (seen & 1U)) {
            sub = IN_LAYER;
        } else if (ctx == IN_LAYER &&
                   !strcasecmp(name, "disable_environment") && !(seen & 4U)) {
            seen |= 4U;
            sub = IN_DISABLE;
        }
        model_ws(m);
        /* Only an object can be a layer or hold a variable. */
        if ((sub == IN_LAYER || sub == IN_DISABLE) && m->p < m->end &&
            *m->p != '{')
            sub = IN_OTHER;
        if (!model_value(m, sub, depth + 1))
            return 0;
    } while (model_eat(m, ','));
    return model_eat(m, close);
}

/* Assert the properties for one honest worker reply against the
 * monolithic result and the loader model on the same bytes. */
static void fuzz_manifest_check_reply(const uint8_t *data, size_t size,
                                      const struct ac_vklayer_wire_out *out,
                                      int truncated, int mono_match,
                                      const struct ac_implicit_layer *mono)
{
    static struct model m;
    const char *nul = memchr(data, '\0', size);
    int unproven;

    /* The honest worker's reply must pass the parent's strict validator
     * (the truncated bit must echo the input we handed the handler). */
    if (!ac_vklayer_output_valid(out, truncated))
        abort();
    if ((out->status == 1) != mono_match)
        abort();
    if (!mono_match)
        return;

    /* Both paths reach the same verdict on the disable variable. */
    unproven = (out->reserved & AC_VKLAYER_FLAG_DISABLE_ENV_UNTRUSTED) != 0;
    if (unproven != ((mono->flags & AC_LAYER_DISABLE_UNPROVEN) != 0))
        abort();
    if (unproven) {
        if (mono->disable_env[0])
            abort();
        return;
    }
    if (strcmp(mono->disable_env, out->disable_env) != 0)
        abort();

    /* The loader ignores a manifest that isn't valid JSON, and reads it
     * only up to a NUL. */
    m.p = (const char *)data;
    m.end = nul ? nul : m.p + size;
    m.layers = 0;
    m.has_disable = 0;
    m.disable[0] = '\0';
    model_ws(&m);
    if (m.p >= m.end || *m.p != '{' || !model_value(&m, IN_ROOT, 0))
        return;
    if (!out->disable_environment) {
        if (m.has_disable)
            abort();            /* missed one */
    } else if (m.layers != 1 || !m.has_disable ||
               strcmp(m.disable, out->disable_env) != 0) {
        abort();                /* would look up the wrong one */
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    struct ac_implicit_layer layer;
    struct ac_vklayer_wire_out out;
    char scratch[AC_MANIFEST_STR_LEN];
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
    fuzz_manifest_check_reply(data, size, &out, 0, mono_match, &layer);
    ac_vklayer_worker_handle((const char *)data, size, 1, &out);
    fuzz_manifest_check_reply(data, size, &out, 1, mono_match, &layer);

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
    (void)json_extract_disable_env((const char *)data, size,
                                   scratch, sizeof(scratch));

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
