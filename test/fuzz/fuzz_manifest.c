/*
 * SPDX-License-Identifier: MIT OR GPL-2.0-only
 *
 * fuzz_manifest.c -- libFuzzer harness for the Vulkan implicit-layer
 * manifest parser in anticheat_daemon.c (#34 follow-up).
 *
 * The parser runs on attacker-influenced file content: an implicit
 * layer manifest in a per-user search directory needs no privilege to
 * drop, and the periodic daemon check parses such manifests inside the
 * privileged core. The first #34 slice isolates the one-shot
 * --check-implicit-layers scan in a worker; this harness exists to
 * find memory bugs in the parser itself (ASan + UBSan), so a
 * parser crash is caught here rather than in production -- and so the
 * crash rate can inform which parser gets a worker next.
 *
 * Covers both paths production uses, on identical bytes:
 *   - ac_parse_layer_manifest() (core / fallback path), and
 *   - ac_vklayer_worker_handle() (the sandboxed worker's handler).
 *
 * Beyond memory safety, the harness asserts the logical properties
 * whose violations were the substantive findings of PR #141's review
 * rounds and of #179, so the fuzzer doubles as a regression guard:
 *   - every reply the honest worker produces passes the parent's
 *     strict validator (ac_vklayer_output_valid): content must never
 *     make a worker reply invalid/inconclusive, only sandbox or
 *     transport failures may;
 *   - both paths find exactly the same;
 *   - every layer that the Vulkan loader finds is reported, unless the
 *     daemon says that it left layers out;
 *   - a disable variable the daemon would look up is the one the loader
 *     uses for that layer, and when it reports none at all, the loader
 *     finds none either.
 * What the loader does is modelled below by a separate parser, sharing no
 * code with the daemon.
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
#define MODEL_STR 512                   /* more than the daemon holds */

/* HAS_NAME and HAS_LIB are for the members that the loader uses: the first of
 * that name, if it is a string. ANY_NAME and ANY_LIB are for the first string
 * of that name, even after one that isn't a string. The daemon may report
 * that, and it is what `name` and `lib` hold. */
enum { HAS_NAME = 1, HAS_LIB = 2, HAS_DISABLE = 4, LIB_ESCAPED = 8,
       NOT_LOADED = 16,         /* the loader doesn't take it for a layer */
       ANY_NAME = 32, ANY_LIB = 64, HAS_COMPONENTS = 128 };

struct model_layer {
    unsigned int has;
    char name[MODEL_STR], lib[MODEL_STR], disable[MODEL_STR];   /* decoded */
};

struct model {
    const char *p, *end;
    struct model_layer layer;           /* the one being read */
    unsigned int layers;                /* objects taken for a layer so far */
    /* How those compare with what the daemon reports, see model_layer_end(). */
    const struct ac_manifest_layers *found;
    unsigned int right, next, passed, missed;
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

/* Is the library path that the daemon reports this layer's, or empty if it has
 * none? It is only for display, so one that doesn't fit may be cut, and one
 * with escapes or invalid UTF-8 may differ. */
static int same_library(const struct ac_implicit_layer *got,
                        const struct model_layer *want)
{
    const char *c;

    if (!(want->has & ANY_LIB))
        return (want->has & HAS_COMPONENTS) && !got->library_path[0];
    if (want->has & LIB_ESCAPED)
        return 1;
    for (c = want->lib; *c; c++)
        if ((unsigned char)*c >= 0x80)
            return 1;
    return strncmp(got->library_path, want->lib, AC_MANIFEST_STR_LEN - 1) == 0;
}

/* Could `got` be the daemon's report of `want`? Not if it has another name, or
 * if it would look up the wrong disable variable or wrongly none. */
static int same_layer(const struct ac_implicit_layer *got,
                      const struct model_layer *want)
{
    if (!(want->has & ANY_NAME) ||
        (!(got->flags & AC_LAYER_NAME_UNTRUSTED) &&
         strcmp(got->name, want->name) != 0))
        return 0;
    if (!(got->flags & AC_LAYER_DISABLE_UNPROVEN) &&
        strcmp(got->disable_env,
               want->has & HAS_DISABLE ? want->disable : "") != 0)
        return 0;
    return same_library(got, want);
}

/* Compares the layer just read with the reported ones. There may be more layers
 * than memory for them, so this keeps only counts:
 * - right: that many reported layers are in the file, in their order, the last
 *   of them just before layer number `next`;
 * - passed: that many reported layers were used up in looking for the layers
 *   that the loader finds;
 * - missed: the number, from 1, of the first of those that had none left. */
static void model_layer_end(struct model *m)
{
    const struct ac_manifest_layers *found = m->found;
    const struct model_layer *l = &m->layer;

    m->layers++;
    if (m->right < found->count && same_layer(&found->layer[m->right], l)) {
        m->right++;
        m->next = m->layers;
    }
    /* The loader drops some of these, such as one with both a path and
     * components; the daemon must still report them. */
    if (m->missed || (l->has & (HAS_NAME | NOT_LOADED)) != HAS_NAME ||
        !(l->has & (HAS_LIB | HAS_COMPONENTS)))
        return;
    while (m->passed < found->count &&
           !same_layer(&found->layer[m->passed], l))
        m->passed++;
    if (m->passed < found->count)
        m->passed++;
    else
        m->missed = m->layers;
}

/* IN_EXTRAS is a repeated "layers", which the loader doesn't read but the
 * daemon may, and IN_EXTRA an object in it. */
enum model_ctx {
    IN_OTHER, IN_ROOT, IN_LAYERS, IN_LAYER, IN_EXTRAS, IN_EXTRA, IN_DISABLE
};

/* `l` is the layer being read, if any. */
static int model_value(struct model *m, enum model_ctx ctx,
                       struct model_layer *l, int depth)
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
    if (ctx == IN_LAYER || ctx == IN_EXTRA) {
        l = &m->layer;
        l->has = ctx == IN_EXTRA ? NOT_LOADED : 0;
        ctx = IN_LAYER;
    }
    if (model_eat(m, close))
        return 1;
    do {
        enum model_ctx sub = IN_OTHER;
        char *value = NULL;     /* where a string goes */
        int repeated = 0;

        name[0] = '\0';
        if (object) {
            if (ctx == IN_DISABLE && first) {
                if (!model_string(m, l->disable, sizeof(l->disable)))
                    return 0;
                l->has |= HAS_DISABLE;
            } else if (!model_string(m, name, sizeof(name))) {
                return 0;
            }
            if (!model_eat(m, ':'))
                return 0;
        }
        first = 0;
        if (ctx == IN_LAYERS) {
            sub = IN_LAYER;
        } else if (ctx == IN_EXTRAS) {
            sub = IN_EXTRA;
        } else if (ctx == IN_ROOT && !strcasecmp(name, "layer") &&
                   !(seen & 1U)) {
            seen |= 1U;
            sub = IN_LAYER;
        } else if (ctx == IN_ROOT && !strcasecmp(name, "layers")) {
            sub = seen & 2U ? IN_EXTRAS : IN_LAYERS;
            seen |= 2U;
        } else if (ctx == IN_ROOT && (seen & 1U)) {
            sub = IN_LAYER;
        } else if (ctx == IN_LAYER &&
                   !strcasecmp(name, "disable_environment") && !(seen & 4U)) {
            seen |= 4U;
            sub = IN_DISABLE;
        } else if (ctx == IN_LAYER && !strcasecmp(name, "name") &&
                   !(l->has & ANY_NAME)) {
            repeated = (seen & 8U) != 0;
            seen |= 8U;
            value = l->name;
        } else if (ctx == IN_LAYER && !strcasecmp(name, "library_path") &&
                   !(l->has & ANY_LIB)) {
            repeated = (seen & 16U) != 0;
            seen |= 16U;
            value = l->lib;
        } else if (ctx == IN_LAYER && !strcasecmp(name, "component_layers")) {
            l->has |= HAS_COMPONENTS;
        }
        model_ws(m);
        /* The name and path must be strings. */
        if (value && m->p < m->end && *m->p == '"') {
            const char *start = m->p;

            if (!model_string(m, value, MODEL_STR))
                return 0;
            if (value == l->lib && memchr(start, '\\', (size_t)(m->p - start)))
                l->has |= LIB_ESCAPED;
            l->has |= value == l->name ? ANY_NAME : ANY_LIB;
            if (!repeated)
                l->has |= value == l->name ? HAS_NAME : HAS_LIB;
            continue;
        }
        /* Only an object can be a layer or hold a variable. */
        if ((sub == IN_LAYER || sub == IN_EXTRA || sub == IN_DISABLE) &&
            m->p < m->end && *m->p != '{')
            sub = IN_OTHER;
        if (!model_value(m, sub, l, depth + 1))
            return 0;
        if (sub == IN_LAYER || sub == IN_EXTRA)
            model_layer_end(m);
    } while (model_eat(m, ','));
    return model_eat(m, close);
}

/* The daemon must report every layer that the loader finds, in the same order.
 * It may report more: e.g. the loader drops a layer if its first "name" isn't
 * a string, whatever comes later. But whatever it reports must be right, and it
 * may only leave out layers that come after all of those, and say so. */
static void check_against_model(const uint8_t *data, size_t size,
                                const struct ac_manifest_layers *found)
{
    static struct model m;
    const char *nul = memchr(data, '\0', size);

    /* The loader ignores a manifest that isn't valid JSON, and reads it
     * only up to a NUL. */
    memset(&m, 0, sizeof(m));
    m.found = found;
    m.p = (const char *)data;
    m.end = nul ? nul : m.p + size;
    if (m.end - m.p >= 3 && memcmp(m.p, "\xEF\xBB\xBF", 3) == 0)
        m.p += 3;
    model_ws(&m);
    if (m.p >= m.end || *m.p != '{' || !model_value(&m, IN_ROOT, NULL, 0))
        return;
    if (m.right < found->count)
        abort();                /* one is not in the file, or is wrong */
    if (m.missed && (!found->unread || m.missed <= m.next))
        abort();                /* missed it, or got it wrong */
}

static void check_worker(const uint8_t *data, size_t size, int truncated,
                         const struct ac_manifest_layers *found)
{
    struct ac_vklayer_wire_out out;

    memset(&out, 0xff, sizeof(out));
    ac_vklayer_worker_handle((const char *)data, size, truncated, &out);
    if (!ac_vklayer_output_valid(&out, AC_VKLAYER_WORKER_VERSION,
                                 AC_VKLAYER_WORKER_KIND, 0, truncated))
        abort();
    if (memcmp(&out.found, found, sizeof(*found)) != 0)
        abort();
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    struct ac_manifest_layers found;
    unsigned int i;

    if (size == 0 || size > AC_MANIFEST_MAX_BYTES)
        return 0;

    memset(&found, 0xff, sizeof(found));
    ac_parse_layer_manifest((const char *)data, size, &found);
    for (i = 0; i < found.count; i++)
        (void)ac_layer_counts_known(&found.layer[i]);
    check_worker(data, size, 0, &found);
    check_worker(data, size, 1, &found);
    check_against_model(data, size, &found);

    /* The sanitizer over fuzzer bytes in a field-shaped buffer. */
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
