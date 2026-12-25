/* vim: set ft=c nu et sw=2 fdc=2 fdm=syntax : */
#define LUA_LIB
#include <assert.h>
#include <lauxlib.h>
#include <limits.h>
#include <lua.h>
#include <lualib.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "unidata.h"

/* UTF-8 string operations */

#define LU_VERSION "0.3.0" /* value of utf8.version */

#define LU_BUFFSZ     8           /* entries in a small on-stack buffer */
#define LU_UTF8_MAX   0x7FFFFFFFu /* max value accepted by encode/decode */
#define LU_MAXCP      0x10FFFFu   /* largest Unicode codepoint */
#define lu_iscontp(p) ((*(p) & 0xC0) == 0x80)
#define lu_u8(c)      ((c) & 0xFF)

/* clang-format off */
typedef struct lu_Slice { const char *s, *e; } lu_Slice;

static lu_Slice lu_newslice(const char *s, size_t len)
{ lu_Slice r; assert(s != NULL); return (r.s = s, r.e = s + len), r; }

static int luU_invalidcp(utfint ch)
{ return (ch > LU_MAXCP || (0xD800u <= ch && ch <= 0xDFFFu)); }
/* clang-format on */

#ifndef LU_QL
# define LU_QL(x) "'" x "'"
#endif

static size_t luU_encode(char *buff, utfint x) {
    int    n = 1;      /* bytes written so far, counting from the end */
    utfint mfb = 0x3f; /* bits available in the first byte */
    assert(x <= LU_UTF8_MAX);
    if (x < 0x80) return (buff[LU_BUFFSZ - 1] = x & 0x7F), 1;
    while (x > mfb) {
        buff[LU_BUFFSZ - (n++)] = 0x80 | (x & 0x3f);
        x >>= 6;
        mfb >>= 1; /* one less bit remains in the first byte */
    }
    buff[LU_BUFFSZ - n] = (char)lu_u8((~mfb << 1) | x);
    return n;
}

static const char *luU_decode(const char *s, utfint *val, int strict) {
    /* smallest value for each continuation count; below it is overlong */
    static const utfint limits[] = {~0u,      0x80u,     0x800u,
                                    0x10000u, 0x200000u, 0x4000000u};
    int                 c = lu_u8(s[0]);
    utfint              res = 0;
    if (c >= 0xFE) return NULL; /* would need six or more continuation bytes */
    if (c < 0x80)
        res = c;
    else {
        int count = 0;
        /* no length needed: a string's final NUL is not a continuation */
        for (; c & 0x40; c <<= 1) {
            int cc = lu_u8(s[++count]);
            if ((cc & 0xC0) != 0x80) return NULL; /* not a continuation byte */
            res = (res << 6) | (cc & 0x3F);
        }
        /* c holds the lead byte's bits shifted left once per continuation */
        res |= ((utfint)(c & 0x7F) << (count * 5));
        if (res > LU_UTF8_MAX || res < limits[count])
            return NULL; /* invalid byte sequence */
        s += count;
    }
    /* reject codepoints above U+10FFFF and surrogates */
    if (strict && luU_invalidcp(res)) return NULL;
    if (val) *val = res;
    return s + 1; /* include the first byte */
}

static const char *luU_prev(const char *s, const char *e) {
    while (s < e && lu_iscontp(e - 1)) --e;
    return s < e ? e - 1 : s;
}

static const char *luU_next(const char *s, const char *e) {
    while (s < e && lu_iscontp(s + 1)) ++s;
    return s < e ? s + 1 : e;
}

static size_t luU_length(lu_Slice s) {
    size_t i;
    for (i = 0; s.s < s.e; ++i) s.s = luU_next(s.s, s.e);
    return i;
}

static const char *luU_offset(lu_Slice s, lua_Integer off, lua_Integer idx) {
    const char *p = s.s + off - 1;
    if (idx >= 0) {
        while (p < s.e && idx > 0) p = luU_next(p, s.e), --idx;
        return idx == 0 ? p : NULL;
    } else {
        while (s.s < p && idx < 0) p = luU_prev(s.s, p), ++idx;
        return idx == 0 ? p : NULL;
    }
}

static const char *luU_relat(lu_Slice s, lua_Integer idx) {
    if (idx >= 0) return luU_offset(s, 1, idx - 1);
    return luU_offset(s, s.e - s.s + 1, idx);
}

static int luU_range(lu_Slice s, lua_Integer *i, lua_Integer *j) {
    const char *ps = luU_relat(s, *i), *pe = luU_relat(s, *j);
    *i = (ps ? ps : (*i > 0 ? s.e : s.s)) - s.s;
    *j = (pe ? luU_next(pe, s.e) : (*j > 0 ? s.e : s.s)) - s.s;
    return *i < *j;
}

/* Sequence length by the top nibble of a lead byte; correct only for leads
 * 0xC2..0xF4, as luU_invalidoffset checks first (-1: continuation byte) */
static uint8_t lu_prefixlen[] = {1,  1,  1,  1,  1, 1, 1, 1,
                                 -1, -1, -1, -1, 2, 2, 3, 4};

static const char *luU_invalidseq(lu_Slice sl, uint8_t c) {
    const char *s = sl.s, *e = sl.e;
    uint8_t     c2, c3, c4, needed_bytes = lu_prefixlen[c >> 4];
    if (e - s < needed_bytes) return s; /* String is truncated */
    c2 = *(s + 1);
    if ((c2 & 0xC0) != 0x80) return s; /* 2nd byte is not a continuation byte */
    if (needed_bytes >= 3) {
        if (((c3 = s[2]) & 0xC0) != 0x80) return s; /* not a continuation */
        if (needed_bytes == 3) {
            if (c == 0xE0 && c2 < 0xA0) return s;  /* Overlong 3-byte unit */
            if (c == 0xED && c2 >= 0xA0) return s; /* Surrogate */
        } else {
            c4 = *(s + 3);
            if ((c4 & 0xC0) != 0x80) return s;     /* 4th is not continuation */
            if (c == 0xF0 && c2 < 0x90) return s;  /* Overlong 4-byte unit */
            if (c == 0xF4 && c2 >= 0x90) return s; /* Above U+10FFFF */
        }
    }
    return NULL;
}

static const char *luU_invalidoffset(lu_Slice sl) {
    const char *s = sl.s, *e = sl.e;
    for (; s < e; ++s) {
        uint8_t c = *s;
        if (c >= 0x80) {
            /* At the start of a sequence:
             * - c < 0xC0: continuation byte, invalid here.
             * - c < 0xC2: overlong 2-byte lead.
             * - c >= 0xF5: invalid codepoint > U+10FFFF or 0xFE/0xFF. */
            if (c < 0xC2 || c >= 0xF5) return s;
            if (luU_invalidseq(lu_newslice(s, e - s), c)) return s;
            s += lu_prefixlen[c >> 4] - 1;
        }
    }
    return NULL;
}

/* Unicode character categories */

#define lu_tabsize(t)     (sizeof(t) / sizeof((t)[0]))
#define luT_in(t, ch)     luT_find(t, lu_tabsize(t), ch)
#define luT_typein(t, ch) luT_rangetype(t, lu_tabsize(t), ch)

#define lu_categories(X) \
    X('a', alpha)        \
    X('c', cntrl)        \
    X('d', digit)        \
    X('l', lower)        \
    X('p', punct)        \
    X('s', space)        \
    X('t', compose)      \
    X('u', upper)        \
    X('x', xdigit)

#define lu_converters(X) \
    X(lower)             \
    X(upper)             \
    X(title)             \
    X(fold)

#define luT_instep(e, ch) ((ch - (e)->first) % (e)->step == 0)

#define lu_rangeentry(name, type)                                  \
    static type *name(type *t, size_t size, utfint ch) {           \
        size_t begin = 0, end = size;                              \
        /* keys ascend, so nothing can be below the first entry */ \
        if (ch < t[0].first) return NULL;                          \
        while (begin < end) {                                      \
            size_t mid = (begin + end) / 2;                        \
            if (t[mid].last < ch)                                  \
                begin = mid + 1;                                   \
            else if (t[mid].first > ch)                            \
                end = mid;                                         \
            else                                                   \
                return t + mid;                                    \
        }                                                          \
        return NULL;                                               \
    }

#define lu_rangeentries(X)        \
    X(luT_findentry, range_table) \
    X(luT_conventry, conv_table)  \
    X(luT_typeentry, type_table)

#define X(name, type) lu_rangeentry(name, type)
lu_rangeentries(X)
#undef X

static int luT_find(range_table *t, size_t size, utfint ch) {
    range_table *e = luT_findentry(t, size, ch);
    return e != NULL && luT_instep(e, ch);
}

static utfint luT_convert(conv_table *t, size_t size, utfint ch) {
    conv_table *e = luT_conventry(t, size, ch);
    return e != NULL && luT_instep(e, ch) ? ch + e->offset : ch;
}

static int luT_rangetype(type_table *t, size_t size, utfint ch) {
    type_table *e = luT_typeentry(t, size, ch);
    return e != NULL ? e->type : 0;
}

#define lu_pointsearch(name, type, table)                          \
    static type *name(utfint ch) {                                 \
        size_t begin = 0, end = lu_tabsize(table);                 \
        /* keys ascend, so nothing can be below the first entry */ \
        if (ch < table[0].key) return NULL;                        \
        while (begin < end) {                                      \
            size_t mid = (begin + end) / 2;                        \
            utfint found = table[mid].key;                         \
            if (found < ch)                                        \
                begin = mid + 1;                                   \
            else if (found > ch)                                   \
                end = mid;                                         \
            else                                                   \
                return &table[mid];                                \
        }                                                          \
        return NULL;                                               \
    }

/* Normalization */

#define luN_findcanon(ch) luT_typein(nfc_combining_table, ch)

#define lu_pointsearches(X)                                 \
    X(luN_quickcheck, nfc_table, nfc_quickcheck_table)      \
    X(luN_combineentry, combine_table, nfc_composite_table) \
    X(luN_decompose, decompose_table, nfc_decompose_table)

#define X(name, type, table) lu_pointsearch(name, type, table)
lu_pointsearches(X)
#undef X

static int luN_combine(utfint cp1, utfint cp2, utfint *dest) {
    unsigned       hash = (cp1 * 213) + cp2;
    combine_table *e = luN_combineentry(hash);
    if (e == NULL || e->cp1 != cp1 || e->cp2 != cp2) return 0;
    if (dest) *dest = e->dest;
    return 1;
}

static int luN_isbothstarters(nfc_table *entry) {
    /* only for the _2 reasons are data1 and data2 both pieces of ch */
    return entry
        && (entry->reason == REASON_MUST_CONVERT_2
            || entry->reason == REASON_MAYBE_CONVERT_2)
        && !luN_findcanon(entry->data1) && !luN_findcanon(entry->data2);
}

static int luN_flat(utfint ch, utfint *out, int n) {
    nfc_table *entry = luN_quickcheck(ch);
    if (luN_isbothstarters(entry))
        return luN_flat(entry->data2, out, luN_flat(entry->data1, out, n));
    return assert(n < LU_BUFFSZ), (out[n++] = ch), n;
}

static utfint luN_firstpiece(utfint ch) {
    nfc_table *entry = luN_quickcheck(ch);
    return luN_isbothstarters(entry) ? luN_firstpiece(entry->data1) : ch;
}

static int luC_mark(utfint ch, utfint starter, int cc, int prevcc) {
    decompose_table *decomp, *decomp2;
    if (cc <= prevcc) return 1;
    if (luN_combine(starter, ch, NULL)) return 0;
    decomp = luN_decompose(starter);
    if (decomp) {
        if (decomp->canon_cls2 > cc && luN_combine(decomp->to1, ch, NULL))
            return 0;
        decomp2 = luN_decompose(decomp->to1);
        if (decomp2 && decomp2->canon_cls2 > cc
            && luN_combine(decomp2->to1, ch, NULL))
            return 0;
    }
    return 1;
}

static int luC_check(utfint ch, nfc_table *e, utfint st, int cc, int pcc) {
    assert(e->reason >= 0 && e->reason < REASON_MAX);
    switch (e->reason) {
    default:
    case REASON_MUST_CONVERT_1:
    case REASON_MUST_CONVERT_2: return 0;
    case REASON_MAYBE_CONVERT_1:
    case REASON_MAYBE_CONVERT_2: /* only a composing context changes it */
        return pcc || !luN_combine(st, luN_firstpiece(ch), NULL);
    case REASON_STARTER_CAN_COMBINE: return pcc || !luN_combine(st, ch, NULL);
    case REASON_COMBINING_MARK: return luC_mark(ch, st, cc, pcc);
    case REASON_JAMO_VOWEL: return pcc || st < 0x1100 || st > 0x1112;
    case REASON_JAMO_TRAILING:
        return pcc || st < 0xAC00 || st > 0xD7A3 || (st - 0xAC00) % 28 != 0;
    }
}

static void luN_merge(uint32_t *src, uint32_t *dest, size_t n1, size_t n2) {
    uint32_t *src2 = src + n1;
    while (n1 && n2) {
        if (lu_u8(*src) > lu_u8(*src2))
            *dest++ = *src2++, n2--;
        else
            *dest++ = *src++, n1--;
    }
    for (; n1; --n1) *dest++ = *src++;
    for (; n2; --n2) *dest++ = *src2++;
}

static void luN_mergepass(uint32_t **ps, uint32_t **pd, size_t n, size_t run) {
    uint32_t *temp, *src = *ps, *dest = *pd;
    size_t    i, blocksize = run * 2, limit = n & ~(blocksize - 1);
    for (i = 0; i < limit; i += blocksize)
        luN_merge(&src[i], &dest[i], run, run);
    if (n - limit <= run)
        memcpy(&dest[limit], &src[limit], (n - limit) * sizeof(uint32_t));
    else
        luN_merge(&src[limit], &dest[limit], run, n - limit - run);
    temp = src, src = dest, dest = temp;
    *ps = src, *pd = dest;
}

static void luN_stablesort(uint32_t *vector, uint32_t *scratch, size_t size) {
    /* Stable bottom-up merge sort for combining marks in NFC normalization. */
    uint32_t *src, *dest, temp;
    size_t    runsize, i, limit = size - 1;
    for (i = 0; i < limit; i += 2)
        if (lu_u8(vector[i]) > lu_u8(vector[i + 1]))
            temp = vector[i], vector[i] = vector[i + 1], vector[i + 1] = temp;
    if (size <= 2) return;
    runsize = 2, src = vector, dest = scratch;
    while (runsize < size)
        luN_mergepass(&src, &dest, size, runsize), runsize *= 2;
    if (dest == vector) memcpy(vector, scratch, size * sizeof(uint32_t));
}

static void luN_stableinsert(uint32_t *v, size_t size, size_t i) {
    uint32_t item = v[i], cc = lu_u8(item);
    for (; i > 0 && cc < lu_u8(v[i - 1]); --i) v[i] = v[i - 1];
    for (; i < size - 1 && cc > lu_u8(v[i + 1]); ++i) v[i] = v[i + 1];
    v[i] = item;
}

static void luL_addutf8char(luaL_Buffer *B, utfint ch);

/*
 * NFC conversion works on one starter plus the following combining-mark run
 * (or a directly following starter).  If the sequence is already NFC we copy
 * it verbatim; otherwise we:
 *   1) prefer precomposed codepoints when possible;
 *   2) stably sort combining marks by canonical class;
 *   3) convert deprecated codepoints to their recommended forms;
 *   4) use precomposed Hangul syllables when possible.
 */
typedef struct lu_NFC {
    lua_State   *L;               /* interpreter: errors, vector */
    luaL_Buffer *B;               /* output buffer being filled */
    const char  *s, *e, *to_copy; /* input cursor, end, copy start */
    utfint       starter, ch;     /* current starter, current ch */
    int          canon_cls, prev_cc, fixedup; /* class of ch, prev; changed */
    uint32_t     onstack[LU_BUFFSZ * 2];      /* vector, then sort scratch */
    size_t       vec_size, vec_max;           /* in use, capacity */
    uint32_t    *vector;                      /* onstack, or a grown userdata */
    nfc_table   *entry;                       /* NFC entry for ch, or NULL */
    utfint       pend[LU_BUFFSZ];             /* queued decomposition pieces */
    int          npend, has_virtual;          /* pend count, ch has no source */
} lu_NFC;

static void luV_grow(lu_NFC *ctx, size_t needed) {
    size_t    nsz = ctx->vec_max;
    uint32_t *nvec;
    if (needed < nsz) return;
    while (needed >= nsz) nsz *= 2;
    nvec = (uint32_t *)lua_newuserdata(ctx->L, nsz * 2 * sizeof(uint32_t));
    memcpy(nvec, ctx->vector, ctx->vec_size * sizeof(uint32_t));
    /* Slot 2 anchors the userdata, so a later error cannot leak it */
    lua_replace(ctx->L, 2);
    ctx->vec_max = nsz, ctx->vector = nvec;
}

static void luN_sort(lu_NFC *ctx) {
    size_t i;
    for (i = 1; i < ctx->vec_size; i++)
        if (lu_u8(ctx->vector[i - 1]) > lu_u8(ctx->vector[i])) break;
    if (i >= ctx->vec_size) return;
    luN_stablesort(ctx->vector, ctx->vector + ctx->vec_max, ctx->vec_size);
    ctx->fixedup = 1;
}

static int luN_fixmust1(lu_NFC *ctx, size_t i) {
    nfc_table *mark_entry = luN_quickcheck(ctx->vector[i] >> 8);
    ctx->vector[i] = (mark_entry->data1 << 8) | mark_entry->data2;
    return ctx->fixedup = 1;
}

static int luN_fixdecomp2(lu_NFC *ctx, size_t i, decompose_table *decomp) {
    decompose_table *decomp2 = luN_decompose(decomp->to1);
    int              markcc = lu_u8(ctx->vector[i]);
    utfint           mark = ctx->vector[i] >> 8;
    if (!decomp2 || decomp2->canon_cls2 <= markcc
        || !luN_combine(decomp2->to1, mark, &ctx->starter))
        return 0;
    luV_grow(ctx, ctx->vec_size + 1);
    memmove(&ctx->vector[i + 2], &ctx->vector[i + 1],
            sizeof(uint32_t) * (ctx->vec_size - i - 1));
    memmove(&ctx->vector[2], &ctx->vector[0], sizeof(uint32_t) * i);
    ctx->vector[0] = (decomp2->to2 << 8) | luN_findcanon(decomp2->to2);
    ctx->vector[1] = (decomp->to2 << 8) | luN_findcanon(decomp->to2);
    ctx->vec_size++;
    luN_stableinsert(ctx->vector, ctx->vec_size, 1);
    luN_stableinsert(ctx->vector, ctx->vec_size, 0);
    return ctx->fixedup = 1;
}

static int luN_fixdecomp(lu_NFC *ctx, size_t i, int markcc, utfint mark) {
    decompose_table *decomp;
    int              class2;
    decomp = luN_decompose(ctx->starter);
    if (!decomp) return 0;
    if (decomp->canon_cls2 > markcc
        && luN_combine(decomp->to1, mark, &ctx->starter)) {
        class2 = luN_findcanon(decomp->to2);
        memmove(&ctx->vector[1], &ctx->vector[0], sizeof(uint32_t) * i);
        ctx->vector[0] = (decomp->to2 << 8) | class2;
        luN_stableinsert(ctx->vector, ctx->vec_size, 0);
        return ctx->fixedup = 1;
    }
    return luN_fixdecomp2(ctx, i, decomp);
}

static int luN_fix(lu_NFC *ctx, size_t i) {
    uint32_t markcc = lu_u8(ctx->vector[i]);
    utfint   mark = ctx->vector[i] >> 8;
    if (i != 0 && markcc <= lu_u8(ctx->vector[i - 1])) return 0;
    if (luN_combine(ctx->starter, mark, &ctx->starter)) {
        ctx->vec_size--;
        memmove(&ctx->vector[i], &ctx->vector[i + 1],
                sizeof(uint32_t) * (ctx->vec_size - i));
        return ctx->fixedup = 1;
    }
    return luN_fixdecomp(ctx, i, markcc, mark);
}

static int luN_fixone(lu_NFC *ctx, size_t i) {
    nfc_table *mark_entry = luN_quickcheck(ctx->vector[i] >> 8);
    int        reason = mark_entry ? mark_entry->reason : REASON_MAX;
    switch (reason) {
    case REASON_MUST_CONVERT_1: return luN_fixmust1(ctx, i);
    case REASON_COMBINING_MARK: return luN_fix(ctx, i);
    /* luN_expandmust2 has expanded MUST_CONVERT_2, and MAYBE ones are
       starters, so neither reaches the combining run */
    default:
    case REASON_MAX:
    case REASON_MUST_CONVERT_2:
    case REASON_MAYBE_CONVERT_1:
    case REASON_MAYBE_CONVERT_2: return 0;
    }
}

static void luN_emit(lu_NFC *ctx) {
    size_t i;
    if (ctx->fixedup) {
        if (ctx->starter != (utfint)-1) luL_addutf8char(ctx->B, ctx->starter);
        for (i = 0; i < ctx->vec_size; i++)
            luL_addutf8char(ctx->B, ctx->vector[i] >> 8);
    } else {
        luaL_addlstring(ctx->B, ctx->to_copy, ctx->s - ctx->to_copy);
    }
}

static void luN_expandmust2(lu_NFC *ctx) {
    size_t     i, j, n = 0;
    nfc_table *me;
    for (i = 0; i < ctx->vec_size; i++) {
        me = luN_quickcheck(ctx->vector[i] >> 8);
        if (me && me->reason == REASON_MUST_CONVERT_2) n++;
    }
    if (n == 0) return;
    luV_grow(ctx, ctx->vec_size + n);
    /* Expanding from the front would be quadratic in place */
    for (i = ctx->vec_size, j = i + n; i-- > 0;) {
        me = luN_quickcheck(ctx->vector[i] >> 8);
        if (!me || me->reason != REASON_MUST_CONVERT_2)
            ctx->vector[--j] = ctx->vector[i];
        else {
            ctx->vector[--j] = (me->data2 << 8) | luN_findcanon(me->data2);
            ctx->vector[--j] = (me->data1 << 8) | luN_findcanon(me->data1);
        }
    }
    ctx->vec_size += n, ctx->fixedup = 1;
}

static int luN_process(lu_NFC *ctx) {
    size_t i = 0;
    luN_sort(ctx);
    luN_expandmust2(ctx);
    while (i < ctx->vec_size)
        if (!luN_fixone(ctx, i)) ++i;
    luN_emit(ctx);
    if (ctx->s >= ctx->e) return 1;
    return (ctx->vec_size = 0, ctx->fixedup = 0), 0;
}

static void luN_accumulate(lu_NFC *ctx) {
    luV_grow(ctx, ctx->vec_size + 1);
    ctx->vector[ctx->vec_size++] = (ctx->ch << 8) | lu_u8(ctx->canon_cls);
}

static int luN_splitstarter(lu_NFC *ctx, const char *ns) {
    utfint conv1, conv2;
    int    cc1, cc2;
    if (!ctx->entry || ctx->entry->reason != REASON_MUST_CONVERT_2) return 0;
    conv1 = ctx->entry->data1;
    cc1 = luN_findcanon(conv1);
    if (!cc1) return 0;
    conv2 = ctx->entry->data2;
    cc2 = luN_findcanon(conv2);
    luV_grow(ctx, ctx->vec_size + 2);
    ctx->vector[ctx->vec_size++] = (conv1 << 8) | lu_u8(cc1);
    ctx->vector[ctx->vec_size++] = (conv2 << 8) | lu_u8(cc2);
    ctx->s = ns, ctx->prev_cc = cc2;
    return ctx->fixedup = 1;
}

static void luN_nextstarter(lu_NFC *ctx) {
    ctx->fixedup = 0;
    if (ctx->entry) {
        if (ctx->entry->reason == REASON_STARTER_CAN_COMBINE
            && luN_combine(ctx->starter, ctx->ch, &ctx->ch)) {
            ctx->fixedup = 1;
        } else if (
                ctx->entry->reason == REASON_JAMO_VOWEL
                && ctx->starter >= 0x1100 && ctx->starter <= 0x1112) {
            ctx->ch = 0xAC00 + ((ctx->starter - 0x1100) * 588)
                    + ((ctx->ch - 0x1161) * 28);
            ctx->fixedup = 1;
        } else if (ctx->entry->reason == REASON_JAMO_TRAILING) {
            if (ctx->starter >= 0xAC00 && ctx->starter <= 0xD7A3
                && (ctx->starter - 0xAC00) % 28 == 0) {
                ctx->ch = ctx->starter + ctx->ch - 0x11A7;
                ctx->fixedup = 1;
            }
        }
    }
    if (!ctx->fixedup) luL_addutf8char(ctx->B, ctx->starter);
}

static void luN_splitconvert(lu_NFC *ctx, utfint conv1, utfint conv2) {
    nfc_table *conv_entry = luN_quickcheck(conv1);
    utfint     conv3;
    int        cc2 = luN_findcanon(conv2), cc3 = cc2;
    assert(cc2); /* data1 is a starter, and two starters went to luN_expand */
    if (conv_entry && conv_entry->reason == REASON_MUST_CONVERT_2) {
        conv3 = conv2;
        conv1 = conv_entry->data1;
        conv2 = conv_entry->data2;
        cc2 = luN_findcanon(conv2);
        assert(cc2); /* conv2 is the second piece of a two-mark conversion */
        ctx->starter = conv1;
        ctx->vector[0] = (conv2 << 8) | cc2;
        ctx->vector[1] = (conv3 << 8) | cc3;
        ctx->vec_size = 2;
        ctx->canon_cls = cc3;
    } else {
        ctx->starter = conv1;
        ctx->vector[0] = (conv2 << 8) | cc2;
        ctx->vec_size = 1;
        ctx->canon_cls = cc2;
    }
    ctx->fixedup = 1;
}

static void luN_convertstarter(lu_NFC *ctx) {
    if (!ctx->entry) return;
    if (ctx->entry->reason == REASON_MUST_CONVERT_1) {
        ctx->starter = ctx->entry->data1;
        ctx->fixedup = 1;
        return;
    }
    if (ctx->entry->reason != REASON_MUST_CONVERT_2) return;
    luN_splitconvert(ctx, ctx->entry->data1, ctx->entry->data2);
}

static void luN_expand(lu_NFC *ctx) {
    utfint out[LU_BUFFSZ];
    int    i, n = luN_flat(ctx->ch, out, 0);
    utfint c = out[0];
    for (i = n - 1; i > 0; --i) ctx->pend[ctx->npend++] = out[i];
    ctx->ch = c, ctx->entry = luN_quickcheck(c), ctx->has_virtual = 1;
}

static int luN_starter(lu_NFC *ctx, const char *new_s) {
    ctx->entry = luN_quickcheck(ctx->ch);
    if (luN_isbothstarters(ctx->entry)) luN_expand(ctx);
    if (luN_splitstarter(ctx, new_s)) return 1;
    if (ctx->prev_cc) {
        if (luN_process(ctx)) return 2;
    } else if (ctx->starter != (utfint)-1) {
        luN_nextstarter(ctx);
    }
    ctx->starter = ctx->ch;
    ctx->to_copy = ctx->s;
    /* A queued piece has no source text, so never copy verbatim */
    if (ctx->has_virtual) ctx->fixedup = 1;
    return luN_convertstarter(ctx), 0;
}

static void luN_init(lu_NFC *c, lua_State *L, luaL_Buffer *B, lu_Slice v) {
    c->L = L, c->B = B;
    c->s = v.s, c->e = v.e;
    c->to_copy = v.s;
    c->starter = (utfint)-1, c->ch = 0;
    c->canon_cls = 0, c->prev_cc = 0;
    c->fixedup = 0;
    c->vec_size = 0;
    c->vec_max = LU_BUFFSZ;
    c->vector = c->onstack, c->entry = NULL;
    c->npend = 0, c->has_virtual = 0;
}

static int luN_next(lu_NFC *ctx, const char **new_s) {
    if (ctx->npend) {
        ctx->ch = ctx->pend[--ctx->npend];
        *new_s = ctx->s;
        return (ctx->has_virtual = 1), 1;
    }
    if (ctx->s >= ctx->e) return 0;
    *new_s = luU_decode(ctx->s, &ctx->ch, 1);
    if (*new_s == NULL) luaL_error(ctx->L, "string is not valid UTF-8");
    return (ctx->has_virtual = 0), 1;
}

static void luN_run(lu_NFC *ctx) {
    int         r;
    const char *ns;
    while (luN_next(ctx, &ns)) {
        ctx->canon_cls = luN_findcanon(ctx->ch);
        if (ctx->canon_cls)
            luN_accumulate(ctx);
        else {
            r = luN_starter(ctx, ns);
            if (r == 1) continue;
            if (r == 2) return;
        }
        ctx->s = ns, ctx->prev_cc = ctx->canon_cls;
    }
    if (ctx->vec_size && luN_process(ctx)) return;
    if (ctx->starter != (utfint)-1) luL_addutf8char(ctx->B, ctx->starter);
}

/* Character classes, case mapping and width */

#define X(cls, name) \
    static int luT_is##name(utfint ch) { return luT_in(name##_table, ch); }
lu_categories(X)
#undef X

#define X(name)                                                      \
    static utfint lu_to##name(utfint ch) {                           \
        return luT_convert(                                          \
                to##name##_table, lu_tabsize(to##name##_table), ch); \
    }
lu_converters(X)
#undef X

static int luT_isgraph(utfint ch) {
    if (luT_in(space_table, ch)) return 0;
    if (luT_in(graph_table, ch)) return 1;
    if (luT_in(compose_table, ch)) return 1;
    return 0;
}

static int luT_isalnum(utfint ch) {
    if (luT_in(alpha_table, ch)) return 1;
    if (luT_in(alnum_extend_table, ch)) return 1;
    return 0;
}

static lua_Integer luW_width(utfint ch, lua_Integer ambi, lua_Integer def) {
    if (luT_in(unprintable_table, ch)) return def;
    if (luT_in(zerowidth_table, ch)) return def;
    if (luT_in(doublewidth_table, ch)) return 2;
    if (luT_in(ambiwidth_table, ch)) return ambi;
    return 1;
}

/* string module compatible interface */

/* clang-format off */
static int luL_typeerror(lua_State *L, int idx, const char *tname)
{ return luaL_error(L, "%s expected, got %s", tname, luaL_typename(L, idx)); }
/* clang-format on */

static lu_Slice lu_checkslice(lua_State *L, int idx) {
    size_t      len;
    const char *s = luaL_checklstring(L, idx, &len);
    return lu_newslice(s, len);
}

static lu_Slice lu_toslice(lua_State *L, int idx) {
    size_t      len;
    const char *s = lua_tolstring(L, idx, &len);
    return lu_newslice(s, len);
}

static const char *luU_decodechecked(lua_State *L, const char *p, utfint *pv) {
    *pv = 0, p = luU_decode(p, pv, 0);
    if (p == NULL) luaL_error(L, "invalid UTF-8 code");
    return p;
}

static const char *luU_decodestrict(lua_State *L, const char *p, utfint *pv) {
    p = luU_decodechecked(L, p, pv);
    if (luU_invalidcp(*pv)) luaL_error(L, "invalid UTF-8 code");
    return p;
}

static void luL_addutf8char(luaL_Buffer *B, utfint ch) {
    char   buff[LU_BUFFSZ];
    size_t n = luU_encode(buff, ch);
    luaL_addlstring(B, buff + LU_BUFFSZ - n, n);
}

static lua_Integer luB_relat(lua_Integer pos, size_t len) {
    if (pos >= 0) return pos;
    if (0u - (size_t)pos > len) return 0;
    return (lua_Integer)len + pos + 1;
}

static lu_Slice luB_range(lua_State *L, int arg, lu_Slice v) {
    size_t      len = v.e - v.s;
    lua_Integer i = luB_relat(luaL_optinteger(L, arg, 1), len);
    lua_Integer j = luB_relat(luaL_optinteger(L, arg + 1, len), len);
    luaL_argcheck(
            L, 1 <= i && i <= (lua_Integer)len + 1, arg,
            "initial position out of bounds");
    luaL_argcheck(
            L, j <= (lua_Integer)len, arg + 1, "final position out of bounds");
    return v.e = v.s + j, v.s += i - 1, v;
}

static int Lutf8_len(lua_State *L) {
    lu_Slice    sl = lu_checkslice(L, 1), r = luB_range(L, 2, sl);
    const char *p, *e = r.e, *s = sl.s;
    size_t      n;
    int         lax = lua_toboolean(L, 4);
    for (n = 0, p = r.s; p < e; ++n) {
        if (lax)
            p = luU_next(p, e);
        else {
            utfint      ch;
            const char *np = luU_decode(p, &ch, !lax);
            if (np == NULL || luU_invalidcp(ch))
                return lua_pushnil(L), lua_pushinteger(L, p - s + 1), 2;
            p = np;
        }
    }
    return lua_pushinteger(L, n), 1;
}

static int Lutf8_sub(lua_State *L) {
    lu_Slice    sl = lu_checkslice(L, 1);
    const char *s = sl.s, *e = sl.e;
    lua_Integer posi = luaL_checkinteger(L, 2);
    lua_Integer posj = luaL_optinteger(L, 3, -1);
    if (luU_range(lu_newslice(s, e - s), &posi, &posj))
        return lua_pushlstring(L, s + posi, posj - posi), 1;
    return lua_pushliteral(L, ""), 1;
}

static int luT_attaches(utfint code) {
    if (code < compose_table[0].first) return 0;
    return luT_iscompose(code) || luT_in(spacing_mark_table, code);
}

static int Lutf8_reverse(lua_State *L) {
    lu_Slice    sl = lu_checkslice(L, 1);
    const char *prev, *pprev, *e = sl.e, *s = sl.s;
    int         lax = lua_toboolean(L, 2);
    luaL_Buffer B;
    luaL_buffinit(L, &B);
    if (lax) {
        for (prev = e; s < prev; e = prev) {
            prev = luU_prev(s, prev);
            luaL_addlstring(&B, prev, e - prev);
        }
    } else {
        /* e stays put over marks, so they are copied out with their base */
        for (prev = e; s < prev; prev = pprev) {
            utfint code = 0;
            pprev = luU_prev(s, prev), assert(pprev);
            if (luU_decodechecked(L, pprev, &code) != prev)
                return luaL_error(L, "invalid UTF-8 code");
            if (luU_invalidcp(code)) return luaL_error(L, "invalid UTF-8 code");
            if (!luT_attaches(code))
                luaL_addlstring(&B, pprev, e - pprev), e = pprev;
        }
        luaL_addlstring(&B, s, e - s); /* marks with no base before them */
    }
    return luaL_pushresult(&B), 1;
}

static int Lutf8_byte(lua_State *L) {
    size_t      n = 0;
    lu_Slice    sl = lu_checkslice(L, 1);
    const char *s = sl.s, *e = sl.e;
    lua_Integer posi = luaL_optinteger(L, 2, 1);
    lua_Integer posj = luaL_optinteger(L, 3, posi);
    int         lax = lua_toboolean(L, 4);
    if (luU_range(lu_newslice(s, e - s), &posi, &posj)) {
        size_t count = luU_length(lu_newslice(s + posi, posj - posi));
        luaL_argcheck(L, count <= INT_MAX, 1, "string slice too long");
        luaL_checkstack(L, (int)count, "string slice too long");
        for (e = s + posj, s = s + posi; s < e; ++n) {
            utfint ch = 0;
            s = luU_decodechecked(L, s, &ch);
            if (!lax && luU_invalidcp(ch))
                return luaL_error(L, "invalid UTF-8 code");
            lua_pushinteger(L, ch);
        }
    }
    return (int)n;
}

static int Lutf8_codepoint(lua_State *L) {
    lu_Slice    sl = lu_checkslice(L, 1);
    const char *s = sl.s, *e = sl.e;
    size_t      len = e - s;
    lua_Integer posi = luB_relat(luaL_optinteger(L, 2, 1), len);
    lua_Integer posj = luB_relat(luaL_optinteger(L, 3, posi), len);
    int         n, lax = lua_toboolean(L, 4);
    const char *se;
    luaL_argcheck(L, posi >= 1, 2, "out of bounds");
    luaL_argcheck(L, posj <= (lua_Integer)len, 3, "out of bounds");
    if (posi > posj) return 0; /* empty interval */
    luaL_argcheck(L, posj - posi < INT_MAX, 1, "string slice too long");
    n = (int)(posj - posi + 1);
    luaL_checkstack(L, n, "string slice too long");
    for (n = 0, se = s + posj, s += posi - 1; s < se; ++n) {
        utfint code = 0;
        s = luU_decodechecked(L, s, &code);
        if (!lax && luU_invalidcp(code))
            return luaL_error(L, "invalid UTF-8 code");
        lua_pushinteger(L, code);
    }
    return n;
}

static int Lutf8_char(lua_State *L) {
    int         i, n = lua_gettop(L);
    luaL_Buffer B;
    luaL_buffinit(L, &B);
    for (i = 1; i <= n; ++i) {
        lua_Integer code = luaL_checkinteger(L, i);
        luaL_argcheck(
                L, 0 <= code && code <= LU_UTF8_MAX, i, "value out of range");
        luL_addutf8char(&B, (utfint)code);
    }
    return luaL_pushresult(&B), 1;
}

#define X(name)                                                 \
    static int Lutf8_##name(lua_State *L) {                     \
        int t = lua_type(L, 1);                                 \
        if (t == LUA_TNUMBER) {                                 \
            lua_Integer code = luaL_checkinteger(L, 1);         \
            luaL_argcheck(                                      \
                    L, 0 <= code && code <= LU_MAXCP, 1,        \
                    "value out of range");                      \
            lua_pushinteger(L, lu_to##name((utfint)code));      \
        } else if (t == LUA_TSTRING) {                          \
            luaL_Buffer B;                                      \
            lu_Slice    sl = lu_checkslice(L, 1);               \
            const char *s = sl.s, *e = sl.e;                    \
            luaL_buffinit(L, &B);                               \
            while (s < e) {                                     \
                utfint ch = 0;                                  \
                s = luU_decodechecked(L, s, &ch);               \
                if (luU_invalidcp(ch))                          \
                    return luaL_error(L, "invalid UTF-8 code"); \
                luL_addutf8char(&B, lu_to##name(ch));           \
            }                                                   \
            luaL_pushresult(&B);                                \
        } else                                                  \
            return luL_typeerror(L, 1, "number/string");        \
        return 1;                                               \
    }
lu_converters(X)
#undef X

/* unicode extra interface */

static int luE_error(lua_State *L, const char *s) {
    utfint      ch;
    const char *e = luU_decode(s, &ch, 1);
    /* show the whole character, or the byte value if it is not printable */
    if (e != NULL && ch >= 0x20 && (ch < 0x7F || ch >= 0xA0)) {
        lua_pushlstring(L, s, e - s);
        return luaL_error(L, "invalid escape '%s'", lua_tostring(L, -1));
    }
    return luaL_error(L, "invalid escape '<\\%d>'", (unsigned char)*s);
}

static int luE_digit(utfint ch, int base) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (base != 16) return -1;
    if (ch >= 'A' && ch <= 'F') return 10 + (ch - 'A');
    if (ch >= 'a' && ch <= 'f') return 10 + (ch - 'a');
    return -1;
}

static void luE_parse(lua_State *L, lu_Slice *sl, int hex, utfint *pch) {
    const char *s = sl->s, *e = sl->e;
    utfint      code = 0;
    int         in_bracket = 0, digits = 0, base = hex ? 16 : 10;
    if (s < e && *s == '{') ++s, in_bracket = 1;
    for (; s < e; ++s) {
        utfint ch = (unsigned char)*s;
        int    digit = luE_digit(ch, base);
        if (digit < 0) {
            if (in_bracket && ch == '}')
                ++s, in_bracket = 0;
            else if (in_bracket || digits == 0)
                luE_error(L, s);
            break;
        }
        if (code > (LU_MAXCP - digit) / base)
            luaL_error(L, "escape value out of range");
        code = code * base + digit, digits++;
    }
    if (in_bracket) luaL_error(L, "unfinished escape");
    if (!digits) luaL_error(L, "invalid escape: expected digit");
    *pch = code;
    sl->s = s;
}

static void luE_prefix(lua_State *L, lu_Slice *sl, utfint *ch) {
    const char *s = sl->s, *e = sl->e;
    int         hex = 0;
    if (s >= e) luaL_error(L, "unfinished escape");
    switch (*s) {
        /* clang-format off */
    case '0': case '1': case '2': case '3':
    case '4': case '5': case '6': case '7':
    case '8': case '9': case '{':
        break;
    /* clang-format on */
    case 'x':
    case 'X': hex = 1; /* FALLTHROUGH */
    case 'u':
    case 'U': ++s; break;
    default:
        s = luU_decodechecked(L, s, ch);
        sl->s = s;
        return;
    }
    sl->s = s;
    luE_parse(L, sl, hex, ch);
}

static int Lutf8_escape(lua_State *L) {
    lu_Slice    sl = lu_checkslice(L, 1);
    luaL_Buffer B;
    luaL_buffinit(L, &B);
    while (sl.s < sl.e) {
        utfint ch = 0;
        sl.s = luU_decodechecked(L, sl.s, &ch);
        if (ch == '%') luE_prefix(L, &sl, &ch);
        luL_addutf8char(&B, ch);
    }
    return luaL_pushresult(&B), 1;
}

static int Lutf8_insert(lua_State *L) {
    lu_Slice    sl = lu_checkslice(L, 1);
    const char *s = sl.s, *e = sl.e;
    size_t      sublen;
    const char *subs;
    luaL_Buffer B;
    int         nargs = 2;
    const char *first = e;
    if (lua_gettop(L) > 2) {
        lua_Integer idx = luaL_checkinteger(L, 2);
        if (idx != 0) first = luU_relat(lu_newslice(s, e - s), idx);
        luaL_argcheck(L, first, 2, "invalid index");
        ++nargs;
    }
    subs = luaL_checklstring(L, nargs, &sublen);
    if (sublen == 0) return lua_settop(L, 1), 1;
    luaL_buffinit(L, &B);
    luaL_addlstring(&B, s, first - s);
    luaL_addlstring(&B, subs, sublen);
    luaL_addlstring(&B, first, e - first);
    return luaL_pushresult(&B), 1;
}

static int Lutf8_remove(lua_State *L) {
    lu_Slice    sl = lu_checkslice(L, 1);
    const char *s = sl.s, *e = sl.e;
    lua_Integer posi = luaL_optinteger(L, 2, -1);
    lua_Integer posj = luaL_optinteger(L, 3, -1);
    luaL_Buffer B;
    if (!luU_range(lu_newslice(s, e - s), &posi, &posj))
        return lua_settop(L, 1), 1;
    luaL_buffinit(L, &B);
    luaL_addlstring(&B, s, posi);
    luaL_addlstring(&B, s + posj, e - s - posj);
    return luaL_pushresult(&B), 1;
}

static const char *luB_at(lu_Slice v, lua_Integer o, lua_Integer i) {
    const char *p;
    if (o > v.e - v.s + 1) o = v.e - v.s + 1; /* past the end */
    if (i != 0) return luU_offset(v, o, i);
    if (o < 1) return NULL; /* no character contains position 0 */
    if (p = v.s + o - 1, lu_iscontp(p)) return luU_prev(v.s, p);
    return p;
}

static int lu_pushoffset(lua_State *L, lu_Slice v, const char *p) {
    utfint      ch = 0;
    const char *next;
    if (p == NULL || p == v.e) return 0;
    next = luU_decode(p, &ch, 1);
    if (next == NULL || lu_iscontp(next))
        return luaL_error(L, "invalid UTF-8 code");
    return lua_pushinteger(L, p - v.s + 1), lua_pushinteger(L, ch), 2;
}

static int Lutf8_charpos(lua_State *L) {
    lu_Slice    sl = lu_checkslice(L, 1);
    const char *s = sl.s, *e = sl.e;
    lua_Integer offset = 1;
    if (lua_isnoneornil(L, 3)) {
        lua_Integer idx = luaL_optinteger(L, 2, 0);
        if (idx > 0)
            --idx;
        else if (idx < 0)
            offset = e - s + 1;
        return lu_pushoffset(L, sl, luB_at(sl, offset, idx));
    }
    offset = luB_relat(luaL_optinteger(L, 2, 1), e - s);
    if (offset < 1) offset = 1;
    return lu_pushoffset(L, sl, luB_at(sl, offset, luaL_checkinteger(L, 3)));
}

static void lu_moveback(const char *s, lua_Integer *pposi, lua_Integer *pn) {
    lua_Integer posi = *pposi, n = *pn;
    while (n < 0 && posi > 0) {
        posi--;
        /* skip continuations */
        while (posi > 0 && lu_iscontp(s + posi)) posi--;
        n++;
    }
    *pposi = posi, *pn = n;
}

static void lu_moveforward(lu_Slice s, lua_Integer *pposi, lua_Integer *pn) {
    lua_Integer posi = *pposi, n = *pn, len = s.e - s.s;
    n--; /* current position is already on the first character */
    while (n > 0 && posi < len) {
        posi++;
        while (posi < len && lu_iscontp(s.s + posi)) posi++;
        n--;
    }
    *pposi = posi, *pn = n;
}

static lua_Integer lu_endoffset(lua_State *L, const char *s, lua_Integer posi) {
    if ((s[posi] & 0x80) != 0) {
        if (lu_iscontp(s + posi))
            return luaL_error(L, "initial position is a continuation byte");
        while (lu_iscontp(s + posi + 1)) posi++;
    }
    /* else one-byte character: final position is the initial one */
    return posi + 1;
}

static int Lutf8_offset(lua_State *L) {
    size_t      len;
    const char *s = luaL_checklstring(L, 1, &len);
    lua_Integer n = luaL_checkinteger(L, 2), posi = (n >= 0) ? 1 : len + 1;
    posi = luB_relat(luaL_optinteger(L, 3, posi), len);
    luaL_argcheck(
            L, 1 <= posi && --posi <= (lua_Integer)len, 3,
            "position out of bounds");
    if (n == 0) {
        /* find beginning of current byte sequence */
        while (posi > 0 && lu_iscontp(s + posi)) posi--;
    } else {
        if (lu_iscontp(s + posi))
            return luaL_error(L, "initial position is a continuation byte");
        if (n < 0)
            lu_moveback(s, &posi, &n);
        else
            lu_moveforward(lu_newslice(s, len), &posi, &n);
    }
    if (n != 0) return lua_pushnil(L), 1;
    lua_pushinteger(L, posi + 1);
    return lua_pushinteger(L, lu_endoffset(L, s, posi)), 2;
}

static int Lutf8_next(lua_State *L) {
    lu_Slice    sl = lu_checkslice(L, 1);
    const char *s = sl.s, *e = sl.e;
    lua_Integer offset = luB_relat(luaL_optinteger(L, 2, 1), e - s);
    lua_Integer idx = luaL_optinteger(L, 3, !lua_isnoneornil(L, 2));
    return lu_pushoffset(L, sl, luB_at(sl, offset, idx));
}

static int lu_iteraux(lua_State *L, int strict) {
    lu_Slice    sl = lu_checkslice(L, 1);
    const char *s = sl.s, *e = sl.e;
    lua_Integer n = lua_tointeger(L, 2);
    const char *p;
    if (n < 0 || n >= e - s) return 0; /* no more codepoints */
    p = n == 0 ? s : luU_next(s + n - 1, e);
    if (p < e) {
        utfint      code = 0;
        const char *next = luU_decodechecked(L, p, &code);
        if ((strict && luU_invalidcp(code)) || lu_iscontp(next))
            return luaL_error(L, "invalid UTF-8 code");
        return lua_pushinteger(L, p - s + 1), lua_pushinteger(L, code), 2;
    }
    return 0; /* no more codepoints */
}

static int luL_iterstrict(lua_State *L) { return lu_iteraux(L, 1); }
static int luL_iterlax(lua_State *L) { return lu_iteraux(L, 0); }

static int Lutf8_codes(lua_State *L) {
    int         lax = lua_toboolean(L, 2);
    const char *s = luaL_checkstring(L, 1);
    luaL_argcheck(L, !lu_iscontp(s), 1, "invalid UTF-8 code");
    lua_pushcfunction(L, lax ? luL_iterlax : luL_iterstrict);
    lua_pushvalue(L, 1);
    return lua_pushinteger(L, 0), 3;
}

static lua_Integer luW_opt(lua_State *L, int idx, lua_Integer *pdef) {
    lua_Integer ambi = luaL_optinteger(L, idx, 1);
    *pdef = luaL_optinteger(L, idx + 1, 0);
    luaL_argcheck(L, ambi >= 0, idx, "value out of range");
    luaL_argcheck(L, *pdef >= 0, idx + 1, "value out of range");
    return ambi;
}

static int luW_string(lua_State *L) {
    lu_Slice    r = luB_range(L, 2, lu_checkslice(L, 1));
    const char *s = r.s, *e = r.e;
    lua_Integer ambi, def, width = 0;
    ambi = luW_opt(L, 4, &def);
    while (s < e) {
        utfint ch = 0;
        s = luU_decodestrict(L, s, &ch);
        width += luW_width(ch, ambi, def);
    }
    return lua_pushinteger(L, width), 1;
}

static int Lutf8_width(lua_State *L) {
    lua_Integer code, ambi, def, w;
    int         t = lua_type(L, 1);
    if (t != LUA_TNUMBER && t != LUA_TSTRING)
        return luL_typeerror(L, 1, "number/string");
    if (t == LUA_TSTRING) return luW_string(L);
    code = luaL_checkinteger(L, 1);
    luaL_argcheck(L, 0 <= code && code <= LU_MAXCP, 1, "value out of range");
    ambi = luW_opt(L, 2, &def);
    w = luW_width((utfint)code, ambi, def);
    return lua_pushinteger(L, w), 1;
}

static int Lutf8_widthindex(lua_State *L) {
    lu_Slice    sl = lu_checkslice(L, 1);
    lua_Integer chwidth, width = luaL_checkinteger(L, 2);
    lu_Slice    r = luB_range(L, 3, sl);
    lua_Integer idx, def, ambi = luW_opt(L, 5, &def);
    const char *s = r.s, *e = r.e;
    for (idx = 0; s < e; ++idx, width -= chwidth) {
        utfint ch = 0;
        s = luU_decodestrict(L, s, &ch);
        chwidth = luW_width(ch, ambi, def);
        if (width <= chwidth) {
            lua_pushinteger(L, idx + 1);
            return lua_pushinteger(L, width), lua_pushinteger(L, chwidth), 3;
        }
    }
    return lua_pushinteger(L, idx), 1;
}

static int Lutf8_widthlimit(lua_State *L) {
    lu_Slice    sl = lu_checkslice(L, 1);
    lua_Integer width = luaL_checkinteger(L, 2);
    lu_Slice    r = luB_range(L, 3, sl);
    lua_Integer chwidth, def, ambi = luW_opt(L, 5, &def);
    const char *base, *n, *s = r.s, *e = r.e, *h = sl.s;
    utfint      ch;
    if (width >= 0) {
        for (; s < e; s = n, width -= chwidth) {
            n = luU_decodestrict(L, s, &ch);
            chwidth = luW_width(ch, ambi, def);
            if (width < chwidth) break;
        }
        lua_pushinteger(L, s - h);
    } else {
        for (base = e; s < e && width != 0; e = n, width += chwidth) {
            luU_decodestrict(L, n = luU_prev(s, e), &ch);
            chwidth = luW_width(ch, ambi, def);
            if (width + chwidth > 0) break;
            if (chwidth != 0) base = n;
        }
        lua_pushinteger(L, (s < e ? base : e) - h + 1);
    }
    return lua_pushinteger(L, width), 2;
}

static int Lutf8_ncasecmp(lua_State *L) {
    lu_Slice    sl1 = lu_checkslice(L, 1);
    const char *s1 = sl1.s, *e1 = sl1.e;
    lu_Slice    sl2 = lu_checkslice(L, 2);
    const char *s2 = sl2.s, *e2 = sl2.e;
    while (s1 < e1 || s2 < e2) {
        utfint ch1 = 0, ch2 = 0;
        if (s1 == e1) /* the string that ends first is the smaller */
            ch2 = 1;
        else if (s2 == e2)
            ch1 = 1;
        else {
            s1 = luU_decodechecked(L, s1, &ch1);
            s2 = luU_decodechecked(L, s2, &ch2);
            if (luU_invalidcp(ch1) || luU_invalidcp(ch2))
                return luaL_error(L, "invalid UTF-8 code");
            ch1 = lu_tofold(ch1), ch2 = lu_tofold(ch2);
        }
        if (ch1 != ch2) {
            lua_pushinteger(L, ch1 > ch2 ? 1 : -1);
            return 1;
        }
    }
    return lua_pushinteger(L, 0), 1;
}

/* utf8 pattern matching implement */

#ifndef LU_MAXCAPTURES
# define LU_MAXCAPTURES 32 /* default cap on captures in a pattern */
#endif                     /* LU_MAXCAPTURES */

#define LU_CAP_UNFINISHED (-1) /* len of a capture that is still open */
#define LU_CAP_POSITION   (-2) /* len of a capture that is a position */

typedef struct lu_MatchState {
    int          matchdepth; /* remaining 'match' recursion depth */
    lu_Slice     src;        /* source string */
    const char  *cur;        /* current position in the source string */
    lu_Slice     pat;        /* pattern; start may be past an anchor */
    int          tr;         /* replacement type for gsub */
    lua_Integer *pn;         /* substitution counter for gsub */
    const char  *lastmatch;  /* end of last match in gsub */
    int          changed;    /* whether gsub replaced any match */
    lua_State   *L;          /* interpreter, for errors and results */
    int          level;      /* number of captures (open or closed) */
    const char  *ip;         /* start of the current match attempt */
    lua_Integer  ii;         /* its character index, counted from 0 */
    struct {
        const char *init;      /* start of the capture in the source */
        ptrdiff_t   len;       /* length, or a LU_CAP_* marker */
    } capture[LU_MAXCAPTURES]; /* captures in opening order */
} lu_MatchState;

static const char *luM_match(lu_MatchState *ms, const char *p);

/* maximum recursion depth for 'match' */
#if !defined(LU_MAXCCALLS)
#define LU_MAXCCALLS 200
#endif

#define LU_ESC      '%'          /* pattern escape character */
#define LU_SPECIALS "^$*+?.([%-" /* chars that rule out a plain search */

static int luM_checkcapture(lu_MatchState *ms, int l) {
    l -= '1';
    if (l < 0 || l >= ms->level || ms->capture[l].len == LU_CAP_UNFINISHED)
        return luaL_error(ms->L, "invalid capture index %%%d", l + 1);
    return l;
}

static int luM_toclosecapture(lu_MatchState *ms) {
    int level = ms->level;
    while (--level >= 0)
        if (ms->capture[level].len == LU_CAP_UNFINISHED) return level;
    return luaL_error(ms->L, "invalid pattern capture");
}

static const char *luM_classend(lu_MatchState *ms, const char *p) {
    utfint ch = 0;
    p = luU_decodechecked(ms->L, p, &ch);
    switch (ch) {
    case LU_ESC:
        if (p == ms->pat.e)
            luaL_error(ms->L, "malformed pattern (ends with " LU_QL("%%") ")");
        return luU_next(p, ms->pat.e);
    case '[': /* bytewise: no continuation byte equals ']' or '%' */
        if (*p == '^') p++;
        do { /* look for a `]' */
            if (p == ms->pat.e)
                luaL_error(ms->L, "malformed pattern (missing " LU_QL("]") ")");
            if (*(p++) == LU_ESC && p < ms->pat.e)
                p++; /* skip escapes (e.g. `%]') */
        } while (*p != ']');
        return p + 1;
    default: return p;
    }
}

static int luM_class(utfint c, utfint cl) {
    int res;
    switch (lu_tolower(cl)) {
#define X(cls, name) \
    case cls: res = luT_is##name(c); break;
        lu_categories(X)
#undef X
    case 'g': res = luT_isgraph(c); break;
    case 'w': res = luT_isalnum(c); break;
    case 'z': res = (c == 0); break; /* deprecated in Lua 5.2 */
    default: return (cl == c);
    }
    return (luT_islower(cl) ? res : !res);
}

static int luM_bracketclass(lu_MatchState *ms, utfint c, lu_Slice set) {
    const char *p = set.s, *ec = set.e;
    int         sig = 1;
    assert(*p == '[');
    if (*++p == '^') sig = 0, p++; /* skip the `^' */
    while (p < ec) {
        utfint ch = 0;
        p = luU_decodechecked(ms->L, p, &ch);
        if (ch == LU_ESC) {
            p = luU_decodechecked(ms->L, p, &ch);
            if (luM_class(c, ch)) return sig;
        } else {
            utfint      next = 0;
            const char *np = luU_decodechecked(ms->L, p, &next);
            if (next == '-' && np < ec) {
                p = luU_decodechecked(ms->L, np, &next);
                if (ch <= c && c <= next) return sig;
            } else if (ch == c)
                return sig;
        }
    }
    return !sig;
}

static int luM_single(lu_MatchState *ms, const char *s, lu_Slice item) {
    utfint      ch = 0, pch = 0;
    const char *p = item.s;
    if (s >= ms->src.e) return 0;
    luU_decodechecked(ms->L, s, &ch);
    p = luU_decodechecked(ms->L, p, &pch);
    switch (pch) {
    case '.': return 1; /* matches any char */
    case LU_ESC: luU_decodechecked(ms->L, p, &pch); return luM_class(ch, pch);
    case '[': return luM_bracketclass(ms, ch, lu_newslice(p - 1, item.e - p));
    default: return pch == ch;
    }
}

static const char *luM_balance(lu_MatchState *ms, const char **p) {
    const char *s = ms->cur, *msg = "malformed pattern "
                                    "(missing arguments to " LU_QL("%%b") ")";
    utfint      ch = 0, begin = 0, end = 0;
    int         cont = 1;
    *p = luU_decodechecked(ms->L, *p, &begin);
    if (*p >= ms->pat.e) luaL_error(ms->L, msg);
    *p = luU_decodechecked(ms->L, *p, &end);
    s = luU_decodechecked(ms->L, s, &ch);
    if (ch != begin) return NULL;
    while (s < ms->src.e) {
        s = luU_decodechecked(ms->L, s, &ch);
        if (ch == end)
            --cont;
        else if (ch == begin)
            cont++;
        if (cont == 0) return s;
    }
    return NULL; /* string ends out of balance */
}

static const char *luM_maxexpand(lu_MatchState *ms, lu_Slice item) {
    const char *s = ms->cur, *m = s; /* end of the repetitions of item */
    while (luM_single(ms, m, item)) m = luU_next(m, ms->src.e);
    /* try the rest of the pattern, from the most repetitions down */
    for (; s <= m; m = luU_prev(s, m)) {
        const char *res;
        ms->cur = m;
        if ((res = luM_match(ms, item.e + 1)) != NULL) return res;
        /* else didn't match; reduce 1 repetition to try again */
        if (s == m) break;
    }
    return NULL;
}

static const char *luM_minexpand(lu_MatchState *ms, lu_Slice item) {
    for (;;) {
        const char *res = luM_match(ms, item.e + 1);
        if (res != NULL) return res;
        if (!luM_single(ms, ms->cur, item)) return NULL;
        ms->cur = luU_next(
                ms->cur, ms->src.e); /* try with one more repetition */
    }
}

static const char *luM_startcapture(lu_MatchState *ms, const char *p) {
    const char *res;
    int         level = ms->level, pos = (*p == ')'); /* position capture? */
    if (level >= LU_MAXCAPTURES) luaL_error(ms->L, "too many captures");
    ms->capture[level].init = ms->cur;
    ms->capture[level].len = pos ? LU_CAP_POSITION : LU_CAP_UNFINISHED;
    ms->level = level + 1;
    if ((res = luM_match(ms, p + pos)) == NULL) /* match failed? */
        ms->level--;                            /* undo capture */
    return res;
}

static const char *luM_endcapture(lu_MatchState *ms, const char *p) {
    int         l = luM_toclosecapture(ms);
    const char *res;
    ms->capture[l].len = ms->cur - ms->capture[l].init; /* close capture */
    if ((res = luM_match(ms, p)) == NULL)               /* match failed? */
        ms->capture[l].len = LU_CAP_UNFINISHED;         /* undo capture */
    return res;
}

static const char *luM_capture(lu_MatchState *ms, const char *s, int l) {
    size_t len = ms->capture[l = luM_checkcapture(ms, l)].len;
    if ((size_t)(ms->src.e - s) >= len
        && memcmp(ms->capture[l].init, s, len) == 0)
        return s + len;
    return NULL;
}

#define LU_OK   0    /* step finished; *ps is the result */
#define LU_FAIL (-1) /* step failed to match */
#define LU_INIT 1    /* keep matching from *ps, *pp */
#define LU_DFLT 2    /* not handled; use the default step */

static int luM_basic(lu_MatchState *ms, const char *p, utfint ch) {
    assert(ch == '(' || ch == ')' || ch == '$');
    switch (ch) {
    case '(': ms->cur = luM_startcapture(ms, p + 1); return LU_OK;
    case ')': ms->cur = luM_endcapture(ms, p + 1); return LU_OK;
    case '$':
        if ((p + 1) != ms->pat.e) return LU_DFLT;
        if (ms->cur != ms->src.e) return LU_FAIL;
        /* FALLTHROUGH */
    default: return LU_OK;
    }
}

static int luM_escapedbalance(lu_MatchState *ms, const char **p) {
    const char *s = luM_balance(ms, p);
    if (s != NULL) return (ms->cur = s), LU_INIT;
    return LU_FAIL;
}

static int luM_escapedfrontier(lu_MatchState *ms, const char **p) {
    const char *ep;
    lu_Slice    set;
    utfint      previous = 0, current = 0;
    if (**p != '[') luaL_error(ms->L, "missing '[' after '%%f' in pattern");
    ep = luM_classend(ms, *p);
    set = lu_newslice(*p, ep - 1 - *p);
    if (ms->cur != ms->src.s)
        luU_decodechecked(ms->L, luU_prev(ms->src.s, ms->cur), &previous);
    if (ms->cur != ms->src.e) luU_decodechecked(ms->L, ms->cur, &current);
    if (!luM_bracketclass(ms, previous, set)
        && luM_bracketclass(ms, current, set))
        return (*p = ep), LU_INIT;
    return LU_FAIL;
}

static int luM_escapeddigit(lu_MatchState *ms, utfint ch) {
    const char *res = luM_capture(ms, ms->cur, ch);
    if (res != NULL) return (ms->cur = res), LU_INIT;
    return LU_FAIL;
}

static int luM_escaped(lu_MatchState *ms, const char **p, utfint ch) {
    if (ch == 'b') return luM_escapedbalance(ms, p);
    if (ch == 'f') return luM_escapedfrontier(ms, p);
    if (ch >= '0' && ch <= '9') return luM_escapeddigit(ms, ch);
    return LU_DFLT;
}

static int luM_suffix(lu_MatchState *ms, lu_Slice item, const char **pp) {
    const char *res, *next_ep;
    const char *s = ms->cur, *next = luU_next(s, ms->src.e);
    switch (*item.e) {
    case '?':
        next_ep = luU_next(item.e, ms->pat.e);
        ms->cur = next;
        if ((res = luM_match(ms, next_ep)) != NULL)
            return (ms->cur = res), LU_OK;
        ms->cur = s;
        return (*pp = next_ep), LU_INIT;
    case '+':
    case '*':
        ms->cur = (*item.e == '+') ? next : s;
        return (ms->cur = luM_maxexpand(ms, item)), LU_OK;
    case '-': return (ms->cur = luM_minexpand(ms, item)), LU_OK;
    default: ms->cur = next, *pp = item.e; return LU_INIT;
    }
}

static int luM_step(lu_MatchState *ms, const char *p, const char **pp) {
    utfint      ch = 0, ech = 0;
    const char *op, *ep;
    lu_Slice    item;
    int         r;
    luU_decodechecked(ms->L, p, &ch);
    switch (ch) { /* clang-format off */
    case '(': case ')': case '$': /* clang-format on */
        /* LU_DFLT is resolved here, so callers never see it */
        if ((r = luM_basic(ms, p, ch)) != LU_DFLT) return r;
        break;
    case LU_ESC:
        op = p, p = luU_decodechecked(ms->L, p + 1, &ech);
        if ((r = luM_escaped(ms, &p, ech)) != LU_DFLT) return (*pp = p), r;
        p = op;
        break;
    }
    ep = luM_classend(ms, p), item = lu_newslice(p, ep - p);
    if (luM_single(ms, ms->cur, item)) return luM_suffix(ms, item, pp);
    if (*ep == '*' || *ep == '?' || *ep == '-') return (*pp = ep + 1), LU_INIT;
    return LU_FAIL;
}

static const char *luM_match(lu_MatchState *ms, const char *p) {
    const char *res, *entry = ms->cur;
    int         r = LU_OK;
    if (ms->matchdepth-- == 0) luaL_error(ms->L, "pattern too complex");
    while (p != ms->pat.e && (r = luM_step(ms, p, &p)) == LU_INIT) continue;
    res = (r == LU_FAIL) ? NULL : ms->cur;
    if (res == NULL) ms->cur = entry; /* give the cursor back on failure */
    return ms->matchdepth++, res;
}

static const char *luM_memfind(lu_Slice s1, lu_Slice s2) {
    const char *init; /* to search for a `*s2' inside `s1' */
    size_t      l1 = s1.e - s1.s, l2 = s2.e - s2.s;
    if (l2 == 0) return s1.s; /* empty strings are everywhere */
    if (l2 > l1) return NULL; /* avoids a negative `l1' */
    l2--, l1 = l1 - l2;       /* `s2' cannot be found after that */
    while (l1 > 0 && (init = (const char *)memchr(s1.s, *s2.s, l1)) != NULL) {
        init++; /* 1st char is already checked */
        if (memcmp(init, s2.s + 1, l2) == 0) return init - 1;
        /* correct `l1' and `s1' to try again */
        l1 -= init - s1.s, s1.s = init;
    }
    return NULL; /* not found */
}

static lua_Integer luM_posindex(lu_MatchState *ms, const char *p) {
    const char *s = ms->ip;
    lua_Integer i = ms->ii;
    assert(p >= s);
    for (; s < ms->src.e && s < p; ++i) s = luU_next(s, ms->src.e);
    return s == p ? i : i - 1;
}

static int luM_pushone(lu_MatchState *ms, int i, lu_Slice s) {
    ptrdiff_t l;
    if (i >= ms->level) {
        if (i == 0) return lua_pushlstring(ms->L, s.s, s.e - s.s), 1;
        return luaL_error(ms->L, "invalid capture index");
    }
    l = ms->capture[i].len;
    if (l == LU_CAP_UNFINISHED) luaL_error(ms->L, "unfinished capture");
    if (l != LU_CAP_POSITION)
        return lua_pushlstring(ms->L, ms->capture[i].init, l), 1;
    return lua_pushinteger(ms->L, luM_posindex(ms, ms->capture[i].init) + 1), 1;
}

static int luM_pushcaptures(lu_MatchState *ms, lu_Slice s) {
    int i, nlevels = (ms->level == 0 && s.s) ? 1 : ms->level;
    luaL_checkstack(ms->L, nlevels, "too many captures");
    for (i = 0; i < nlevels; i++) luM_pushone(ms, i, s);
    return nlevels; /* number of strings pushed */
}

static int luM_nospecials(lu_Slice pat) {
    const char *p = pat.s, *ep = pat.e;
    for (; p < ep; p += strlen(p) + 1) /* may have more after \0 */
        if (strpbrk(p, LU_SPECIALS)) return 0;
    return 1; /* no special chars found */
}

/* utf8 pattern matching interface */

static int luM_findplain(lu_MatchState *ms, lu_Slice c) {
    const char *s2, *e2;
    while ((s2 = luM_memfind(c, ms->pat)) != NULL) {
        e2 = s2 + (ms->pat.e - ms->pat.s);
        c.s = s2 + 1;
        /* a match must cover whole characters */
        if ((s2 == ms->src.s || !lu_iscontp(s2))
            && (e2 == s2 || !lu_iscontp(e2))) {
            lua_pushinteger(ms->L, luM_posindex(ms, s2) + 1);
            lua_pushinteger(ms->L, luM_posindex(ms, e2));
            return 2;
        }
    }
    return 0;
}

static int luM_findat(lu_MatchState *ms, const char *s, lua_Integer i, int f) {
    lua_State  *L = ms->L;
    const char *res;
    lu_Slice    none = {NULL, NULL};
    ms->level = 0;
    ms->cur = ms->ip = s, ms->ii = i - 1;
    assert(ms->matchdepth == LU_MAXCCALLS);
    if ((res = luM_match(ms, ms->pat.s)) != NULL) {
        if (f) {
            lua_pushinteger(L, i); /* start */
            lua_pushinteger(
                    L, i + luU_length(lu_newslice(s, res - s)) - 1); /* end */
            return luM_pushcaptures(ms, none) + 2;
        }
        return luM_pushcaptures(ms, lu_newslice(s, res - s));
    }
    return 0;
}

static int luM_findpattern(lu_MatchState *m, lu_Slice c, lua_Integer i, int f) {
    const char *init = c.s;
    int         n, anchor = (*m->pat.s == '^');
    if (anchor) m->pat.s++;                 /* skip anchor character */
    if (i < 0) i += luU_length(m->src) + 1; /* index of init */
    m->matchdepth = LU_MAXCCALLS;
    do {
        if ((n = luM_findat(m, init, i, f))) return n;
        if (init == m->src.e) return 0;
        i += 1, init = luU_next(init, m->src.e);
    } while (!anchor);
    return 0;
}

static int luM_find(lua_State *L, int find) {
    lu_Slice      sl = lu_checkslice(L, 1);
    const char   *s = sl.s, *es = sl.e;
    lu_Slice      pl = lu_checkslice(L, 2);
    lua_Integer   idx = luaL_optinteger(L, 3, 1);
    lu_MatchState ms;
    const char   *init;
    int           n;
    if (!idx) idx = 1;
    init = luU_relat(lu_newslice(s, es - s), idx);
    if (init == NULL) {
        if (idx > 0) return lua_pushnil(L), 1;
        init = s, idx = 1; /* start before the subject: clamp to 1 */
    }
    ms.L = L;
    ms.matchdepth = LU_MAXCCALLS;
    ms.src = sl, ms.pat = pl, ms.ip = s, ms.ii = 0;
    /* explicit request or no special characters? */
    if (find && (lua_toboolean(L, 4) || luM_nospecials(pl)))
        n = luM_findplain(&ms, lu_newslice(init, es - init));
    else
        n = luM_findpattern(&ms, lu_newslice(init, es - init), idx, find);
    if (n) return n;
    return lua_pushnil(L), 1; /* not found */
}

static int Lutf8_find(lua_State *L) { return luM_find(L, 1); }
static int Lutf8_match(lua_State *L) { return luM_find(L, 0); }

static void luM_setupint(lua_State *L, int i, lua_Integer v) {
    lua_pushinteger(L, v), lua_replace(L, lua_upvalueindex(i));
}

static int luM_gmatch(lua_State *L) {
    lu_MatchState ms;
    lu_Slice      sl = lu_checkslice(L, lua_upvalueindex(1));
    lu_Slice      pl = lu_checkslice(L, lua_upvalueindex(2));
    lua_Integer   pos = lua_tointeger(L, lua_upvalueindex(3));
    lua_Integer   last = lua_tointeger(L, lua_upvalueindex(4));
    const char   *src, *e, *s = sl.s, *es = sl.e, *p = pl.s;
    ms.L = L, ms.matchdepth = LU_MAXCCALLS, ms.src = sl, ms.pat = pl;
    ms.ii = lua_tointeger(L, lua_upvalueindex(5));
    for (src = s + pos; src <= es; src = luU_next(src, es), ++ms.ii) {
        ms.level = 0, ms.cur = ms.ip = src;
        assert(ms.matchdepth == LU_MAXCCALLS);
        if ((e = luM_match(&ms, p)) != NULL && e - s != last) {
            luM_setupint(L, 3, e - s), luM_setupint(L, 4, e - s);
            luM_setupint(L, 5, luM_posindex(&ms, e));
            return luM_pushcaptures(&ms, lu_newslice(src, e - src));
        }
        if (src == es) return 0;
    }
    return 0; /* not found */
}

static int Lutf8_gmatch(lua_State *L) {
    lu_Slice    sl = lu_checkslice(L, 1);
    lua_Integer idx, i;
    const char *init;
    luaL_checkstring(L, 2);
    idx = luaL_optinteger(L, 3, 1);
    init = luU_relat(sl, idx ? idx : 1);
    i = idx > 0 ? idx - 1 : 0;
    if (init == NULL)
        init = idx > 0 ? sl.e + 1 : sl.s; /* outside s */
    else if (idx < 0)
        i = (lua_Integer)luU_length(sl) + idx;
    lua_settop(L, 2);
    lua_pushinteger(L, init - sl.s); /* current position */
    lua_pushinteger(L, -1);          /* last match end */
    lua_pushinteger(L, i);           /* character index of the position */
    return lua_pushcclosure(L, luM_gmatch, 5), 1;
}

static void luM_adds(lu_MatchState *ms, luaL_Buffer *B, lu_Slice s) {
    lu_Slice    newsl = lu_toslice(ms->L, 3);
    const char *news = newsl.s, *new_end = newsl.e;
    while (news < new_end) {
        utfint ch = 0;
        news = luU_decodechecked(ms->L, news, &ch);
        if (ch != LU_ESC)
            luL_addutf8char(B, ch);
        else {
            news = luU_decodechecked(ms->L, news, &ch); /* skip ESC */
            if (ch == '0')
                luaL_addlstring(B, s.s, s.e - s.s);
            else if (ch < '0' || ch > '9') {
                const char *msg = "invalid use of " LU_QL(
                        "%c") " in replacement string";
                if (ch != LU_ESC) luaL_error(ms->L, msg, LU_ESC);
                luL_addutf8char(B, ch);
            } else {
                luM_pushone(ms, ch - '1', s);
                luaL_addvalue(B); /* add capture to accumulated result */
            }
        }
    }
}

static int luM_addvalue(lu_MatchState *ms, luaL_Buffer *B, lu_Slice s, int tr) {
    lua_State *L = ms->L;
    int        n;
    switch (tr) {
    case LUA_TFUNCTION:
        lua_pushvalue(L, 3);
        n = luM_pushcaptures(ms, s);
        lua_call(L, n, 1);
        break;
    case LUA_TTABLE:
        luM_pushone(ms, 0, s);
        lua_gettable(L, 3);
        break;
    default: /* LUA_TNUMBER or LUA_TSTRING */ return luM_adds(ms, B, s), 1;
    }
    if (!lua_toboolean(L, -1)) { /* nil or false? */
        lua_pop(L, 1);
        return luaL_addlstring(B, s.s, s.e - s.s), 0; /* keep original text */
    }
    if (!lua_isstring(L, -1))
        return luaL_error(
                L, "invalid replacement value (a %s)", luaL_typename(L, -1));
    return luaL_addvalue(B), 1; /* add result to accumulator */
}

static int luM_onematch(lu_MatchState *ms, luaL_Buffer *B, lu_Slice *src) {
    const char  *e, *s = src->s, *es = src->e, *p = ms->pat.s;
    utfint       ch;
    int          tr = ms->tr;
    lua_Integer *pn = ms->pn;
    ms->level = 0, ms->cur = s;
    assert(ms->matchdepth == LU_MAXCCALLS && ms->ip == s);
    if ((e = luM_match(ms, p)) != NULL && e != ms->lastmatch) {
        (*pn)++;
        ms->changed |= luM_addvalue(ms, B, lu_newslice(s, e - s), tr);
        ms->lastmatch = e, ms->ii = luM_posindex(ms, e), ms->ip = e;
        return (src->s = e), 1;
    }
    if (s >= es) return 0;
    src->s = luU_decodechecked(ms->L, s, &ch), luL_addutf8char(B, ch);
    return ms->ii = luM_posindex(ms, src->s), ms->ip = src->s, 1;
}

static int Lutf8_gsub(lua_State *L) {
    lu_Slice      sl = lu_checkslice(L, 1);
    lu_Slice      pl = lu_checkslice(L, 2);
    const char   *s = sl.s, *es = sl.e;
    lua_Integer   n = 0, max_s = luaL_optinteger(L, 4, (es - s) + 1);
    int           t = lua_type(L, 3), anchor = (*pl.s == '^');
    lu_MatchState ms;
    luaL_Buffer   B;
    int ok = t == LUA_TNUMBER || t == LUA_TSTRING || t == LUA_TFUNCTION
          || t == LUA_TTABLE;
    luaL_argcheck(L, ok, 3, "string/function/table expected");
    luaL_buffinit(L, &B);
    ms.L = L, ms.matchdepth = LU_MAXCCALLS, ms.src = sl, ms.pat = pl;
    ms.ip = s, ms.ii = 0;
    if (anchor) ms.pat.s++; /* skip anchor character */
    ms.tr = t, ms.pn = &n, ms.lastmatch = NULL, ms.changed = 0;
    while (n < max_s)
        if (!luM_onematch(&ms, &B, &sl) || anchor) break;
    if (!ms.changed)
        lua_pushvalue(L, 1); /* return original string */
    else {
        luaL_addlstring(&B, sl.s, es - sl.s);
        luaL_pushresult(&B);
    }
    return lua_pushinteger(L, n), 2; /* number of substitutions */
}

/* validity and normalization interface */

static int Lutf8_isvalid(lua_State *L) {
    lu_Slice    sl = lu_checkslice(L, 1);
    const char *s = sl.s, *e = sl.e;
    const char *invalid = luU_invalidoffset(lu_newslice(s, e - s));
    return lua_pushboolean(L, invalid == NULL), 1;
}

static int Lutf8_invalidoffset(lua_State *L) {
    lu_Slice    sl = lu_checkslice(L, 1);
    const char *invalid, *s = sl.s, *e = sl.e, *orig_s = s;
    lua_Integer offset = luaL_optinteger(L, 2, 0);
    if (offset > 1) {
        offset -= 1;
        if (offset >= e - s) return lua_pushnil(L), 1;
        s += offset;
    } else if (offset < 0 && s - e < offset)
        s = e + offset;
    if ((invalid = luU_invalidoffset(lu_newslice(s, e - s))) == NULL)
        return lua_pushnil(L), 1;
    return lua_pushinteger(L, invalid - orig_s + 1), 1;
}

static void luU_skipinvalid(lu_Slice *s, const char **pinvalid) {
    const char *e = s->e, *invalid = *pinvalid;
    s->s = invalid;
    /* luU_invalidoffset returns s->s itself while that byte is invalid */
    while (s->s == invalid)
        s->s++, invalid = luU_invalidoffset(lu_newslice(s->s, e - s->s));
    *pinvalid = invalid;
}

static int luU_cleanreplace(lua_State *L, lu_Slice s, lu_Slice r) {
    const char *invalid = luU_invalidoffset(s);
    const char *e = s.e;
    luaL_Buffer B;
    luaL_buffinit(L, &B);
    for (;;) {
        /* Invariant: 's' points to first GOOD byte not in output buffer,
         * 'invalid' points to first BAD byte after that */
        luaL_addlstring(&B, s.s, invalid - s.s);
        luaL_addlstring(&B, r.s, r.e - r.s);
        /* Replace a contiguous run of bad bytes with a single replacement. */
        luU_skipinvalid(&s, &invalid);
        if (invalid == NULL) {
            luaL_addlstring(&B, s.s, e - s.s);
            /* String was not clean */
            return luaL_pushresult(&B), lua_pushboolean(L, 0), 2;
        }
    }
}

static int Lutf8_clean(lua_State *L) {
    lu_Slice    sl = lu_checkslice(L, 1);
    const char *s = sl.s, *e = sl.e;

    /* Default replacement string is REPLACEMENT CHARACTER U+FFFD */
    size_t      repl_len;
    const char *r = luaL_optlstring(L, 2, "\xEF\xBF\xBD", &repl_len);

    if (lua_gettop(L) > 1
        && luU_invalidoffset(lu_newslice(r, repl_len)) != NULL)
        /* Check if replacement string is valid UTF-8 or not */
        luaL_error(L, "replacement string must be valid UTF-8");

    if (luU_invalidoffset(lu_newslice(s, e - s)) == NULL)
        /* Return input string without modification */
        /* String was clean already */
        return lua_settop(L, 1), lua_pushboolean(L, 1), 2;
    return luU_cleanreplace(L, lu_newslice(s, e - s), lu_newslice(r, repl_len));
}

static int luN_checkcp(utfint ch, nfc_table *e, utfint st, int cc, int pcc) {
    if (cc && cc < pcc) return 0;
    if (e && !luC_check(ch, e, st, cc, pcc)) return 0;
    return 1;
}

static int luN_scan(lua_State *L, lu_Slice *v, utfint *st, int *pc) {
    const char *np, *p = v->s, *e = v->e;
    utfint      ch = 0;
    int         cc;
    for (; p < e; p = np) {
        np = luU_decode(p, &ch, 1);
        luaL_argcheck(L, (np != NULL), 1, "string is not valid UTF-8");
        cc = luN_findcanon(ch);
        if (!luN_checkcp(ch, luN_quickcheck(ch), *st, cc, *pc)) return 0;
        if (!(*pc = cc)) *st = ch, v->s = p;
    }
    return 1;
}

static int Lutf8_isnfc(lua_State *L) {
    lu_Slice sl = lu_checkslice(L, 1);
    utfint   starter = 0;
    int      prevcc = 0;
    return lua_pushboolean(L, luN_scan(L, &sl, &starter, &prevcc)), 1;
}

static int Lutf8_normalize_nfc(lua_State *L) {
    lu_Slice    sl = lu_checkslice(L, 1);
    lu_Slice    scan = sl;
    const char *e = sl.e, *s = sl.s;
    utfint      starter = 0;
    int         prevcc = 0;
    lu_NFC      ctx;
    luaL_Buffer B;

    /* First scan to see if we can find any problems... if not, we may just
     * return the input string unchanged */
    if (luN_scan(L, &scan, &starter, &prevcc))
        return lua_settop(L, 1), lua_pushboolean(L, 1), 2;

    /* We will need to build a new string, this one is not NFC */
    lua_settop(L, 1), lua_pushnil(L); /* slot 2 for luV_grow */
    luaL_buffinit(L, &B);
    luaL_addlstring(&B, s, scan.s - s);
    luN_init(&ctx, L, &B, lu_newslice(scan.s, e - scan.s));
    luN_run(&ctx);
    return luaL_pushresult(&B), lua_pushboolean(L, 0), 2;
}

/* grapheme cluster interface */

#define luG_hangultype(ch) luT_typein(hangul_table, ch)
#define luG_indictype(ch)  luT_typein(indic_table, ch)

typedef enum lu_GraphemeState {
    GS_NO,      /* no rule matched: cluster ends */
    GS_BIND,    /* take next into the cluster */
    GS_BREAK,   /* explicit break before next */
    GS_CONTINUE /* retry; the rule moved p and ch */
} lu_GraphemeState;

typedef struct lu_GraphemeCtx {
    lua_State  *L;                  /* interpreter, for decode errors */
    const char *s, *e, *p, *next_p; /* start, end, cluster end, next end */
    utfint      ch, next_ch;        /* current and candidate codepoint */
} lu_GraphemeCtx;

static int luG_ctrl(lu_GraphemeCtx *ctx) {
    if (ctx->ch == '\r') {
        if (ctx->next_ch == '\n') return GS_BIND;
        return GS_BREAK;
    }
    if (ctx->ch == '\n' || ctx->next_ch == '\r' || ctx->next_ch == '\n')
        return GS_BREAK;
    if (luT_in(gb_control_table, ctx->ch) && !luT_in(prepend_table, ctx->ch)
        && ctx->ch != 0x200D && !luT_in(compose_table, ctx->ch))
        return GS_BREAK;
    if (luT_in(gb_control_table, ctx->next_ch)
        && !luT_in(prepend_table, ctx->next_ch)
        && !luT_in(compose_table, ctx->next_ch))
        return GS_BREAK;
    return GS_NO;
}

static int luG_zwj(lu_GraphemeCtx *ctx) {
    utfint      nextnext_ch;
    const char *probe_ep;
    if (ctx->next_ch != 0x200D) return GS_NO;
    if (ctx->next_p < ctx->e && luT_in(pictographic_table, ctx->ch)) {
        probe_ep = luU_decodechecked(ctx->L, ctx->next_p, &nextnext_ch);
        if (luT_in(pictographic_table, nextnext_ch))
            return (ctx->p = probe_ep, ctx->ch = nextnext_ch), GS_CONTINUE;
    }
    return GS_BIND;
}

static int luG_indic(lu_GraphemeCtx *ctx) {
    utfint      probed_ch;
    const char *probe;
    int         indic_type, saw_linker;
    if (luG_indictype(ctx->ch) != INDIC_CONSONANT) return GS_NO;
    probed_ch = ctx->next_ch, probe = ctx->next_p;
    indic_type = luG_indictype(probed_ch);
    saw_linker = 0;
    while (indic_type) {
        if (indic_type == INDIC_LINKER) {
            saw_linker = 1;
        } else if (indic_type == INDIC_CONSONANT) {
            if (!saw_linker) break;
            return (ctx->p = probe, ctx->ch = probed_ch), GS_CONTINUE;
        }
        if (probe >= ctx->e) break;
        probe = luU_decodechecked(ctx->L, probe, &probed_ch);
        indic_type = luG_indictype(probed_ch);
    }
    return GS_NO;
}

static void luG_extendscan(lu_GraphemeCtx *ctx) {
    utfint      probed_ch;
    const char *probe = ctx->next_p;
    while (probe < ctx->e) {
        probe = luU_decodechecked(ctx->L, probe, &probed_ch);
        if (probed_ch == 0x200D) {
            if (probe < ctx->e) {
                probe = luU_decodechecked(ctx->L, probe, &probed_ch);
                if (luT_in(pictographic_table, probed_ch))
                    ctx->next_p = probe, ctx->next_ch = probed_ch;
            }
            break;
        } else {
            /* only marks and skin tones (U+1F3FB..U+1F3FF) extend it */
            if (!luT_in(compose_table, probed_ch)
                && (probed_ch < 0x1F3FB || probed_ch > 0x1F3FF))
                break;
            ctx->next_p = probe, ctx->next_ch = probed_ch;
        }
    }
}

static int luG_hangul(lu_GraphemeCtx *ctx) {
    int hangul2, hangul1 = luG_hangultype(ctx->ch);
    if (!hangul1) return GS_NO;
    hangul2 = luG_hangultype(ctx->next_ch);
    if (!hangul2) return GS_NO;
    if (hangul1 == HANGUL_L) return (hangul2 != HANGUL_T) ? GS_BIND : GS_NO;
    if (hangul1 == HANGUL_LV || hangul1 == HANGUL_V)
        return (hangul2 == HANGUL_V || hangul2 == HANGUL_T) ? GS_BIND : GS_NO;
    assert(hangul1 == HANGUL_LVT || hangul1 == HANGUL_T);
    return (hangul2 == HANGUL_T) ? GS_BIND : GS_NO;
}

static int luG_extend(lu_GraphemeCtx *ctx) {
    if (luT_in(compose_table, ctx->next_ch)
        || (ctx->next_ch >= 0x1F3FB && ctx->next_ch <= 0x1F3FF)) {
        if (ctx->next_p < ctx->e && luT_in(pictographic_table, ctx->ch))
            luG_extendscan(ctx);
        return GS_BIND;
    }
    if (luT_in(spacing_mark_table, ctx->next_ch)) return GS_BIND;
    if (luT_in(prepend_table, ctx->ch)) return GS_BIND;
    /* a regional indicator pair; 0xFFFE, a noncharacter, keeps out a third */
    if (ctx->ch >= 0x1F1E6 && ctx->ch <= 0x1F1FF && ctx->next_ch >= 0x1F1E6
        && ctx->next_ch <= 0x1F1FF)
        return (ctx->p = ctx->next_p, ctx->ch = 0xFFFE), GS_CONTINUE;
    return luG_hangul(ctx);
}

static void luG_next(lu_GraphemeCtx *ctx) {
    int r;
    for (;;) {
        if (ctx->p >= ctx->e) return;
        ctx->next_p = luU_decodechecked(ctx->L, ctx->p, &ctx->next_ch);
        r = luG_ctrl(ctx);
        if (!r) r = luG_indic(ctx);
        if (!r) r = luG_zwj(ctx);
        if (!r) r = luG_extend(ctx);
        if (r == GS_BREAK || r == GS_NO) return;
        if (r == GS_CONTINUE) continue;
        ctx->p = ctx->next_p, ctx->ch = ctx->next_ch;
    }
}

static int luG_iter(lua_State *L) {
    const char    *s = luaL_checkstring(L, lua_upvalueindex(1));
    lua_Integer    pos = luaL_checkinteger(L, lua_upvalueindex(2));
    lua_Integer    end = luaL_checkinteger(L, lua_upvalueindex(3));
    lu_GraphemeCtx ctx;
    if (pos > end) return lua_pushnil(L), 1;
    ctx.L = L;
    ctx.s = s, ctx.e = s + end;
    ctx.p = luU_decodechecked(L, s + pos - 1, &ctx.ch);
    luG_next(&ctx);
    lua_pushinteger(L, (ctx.p - s) + 1);
    lua_replace(L, lua_upvalueindex(2));
    return lua_pushinteger(L, pos), lua_pushinteger(L, ctx.p - s), 2;
}

static int Lutf8_grapheme_indices(lua_State *L) {
    size_t      len;
    const char *s = luaL_checklstring(L, 1, &len);
    lua_Integer start = luB_relat(luaL_optinteger(L, 2, 1), len);
    lua_Integer end = luB_relat(luaL_optinteger(L, 3, len), len);
    luaL_argcheck(L, start >= 1, 2, "out of range");
    luaL_argcheck(L, end <= (lua_Integer)len, 3, "out of range");
    if (start <= end) {
        luaL_argcheck(
                L, !lu_iscontp(s + start - 1), 2,
                "initial position is a continuation byte");
        luaL_argcheck(
                L, !lu_iscontp(s + end), 3,
                "final position is inside a character");
    }
    lua_settop(L, 1);
    lua_pushinteger(L, start), lua_pushinteger(L, end);
    return lua_pushcclosure(L, luG_iter, 3), 1;
}

/* lua module import interface */

#if LUA_VERSION_NUM >= 502
static const char LU_UTF8PATT[] = "[\0-\x7F\xC2-\xFD][\x80-\xBF]*";
#else
static const char LU_UTF8PATT[] = "[%z\1-\x7F\xC2-\xFD][\x80-\xBF]*";
#endif

LUALIB_API int luaopen_utf8(lua_State *L) {
    luaL_Reg utf8libs[] = {
#define ENTRY(name) {#name, Lutf8_##name}
            ENTRY(offset),  ENTRY(codes),         ENTRY(codepoint),

            ENTRY(find),    ENTRY(gmatch),        ENTRY(gsub),
            ENTRY(match),   ENTRY(len),           ENTRY(sub),
            ENTRY(reverse), ENTRY(lower),         ENTRY(upper),
            ENTRY(byte),    ENTRY(char),

            ENTRY(title),   ENTRY(fold),          ENTRY(escape),
            ENTRY(insert),  ENTRY(remove),        ENTRY(charpos),
            ENTRY(next),    ENTRY(ncasecmp),

            ENTRY(width),   ENTRY(widthindex),    ENTRY(widthlimit),

            ENTRY(isvalid), ENTRY(invalidoffset), ENTRY(clean),
            ENTRY(isnfc),   ENTRY(normalize_nfc), ENTRY(grapheme_indices),
#undef ENTRY
            {NULL, NULL}};

#if LUA_VERSION_NUM >= 502
    luaL_newlib(L, utf8libs);
#else
    luaL_register(L, "utf8", utf8libs);
#endif

    lua_pushlstring(L, LU_UTF8PATT, sizeof(LU_UTF8PATT) - 1);
    lua_setfield(L, -2, "charpattern");
    lua_pushliteral(L, LU_VERSION), lua_setfield(L, -2, "version");
    return 1;
}

/* win32cc: flags+='-Wall -Wextra -s -O2 -mdll -DLUA_BUILD_AS_DLL'
 * win32cc: libs+='-llua54.dll' output='lua-utf8.dll'
 * win32cc: run='lua.exe test.lua'
 * maccc: run='lua -- test_compat.lua'
 * maccc: flags+='-g --coverage -bundle -undefined dynamic_lookup'
 * output='lua-utf8.so' */
