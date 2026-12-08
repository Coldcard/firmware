/*
 * pq_hash.c - STM32L4S5 bare-metal HW HASH (SHA-256) + Cifra SW fallback
 */
#include <string.h>

#include "pq_hash.h"

#if defined(STM32L4S5xx)
#define PQ_HAS_HW_HASH 1
#include "stm32l4xx.h"
#else
#define PQ_HAS_HW_HASH 0
#endif

/* Provided by external/libngu/ngu/random.c on both STM32 (checked TRNG) and Unix. */
extern void my_random_bytes(uint8_t *dest, uint32_t count);

static bool g_hw_hash_enabled = (PQ_HAS_HW_HASH != 0);

bool pq_hw_hash_available(void) {
    return PQ_HAS_HW_HASH != 0;
}

bool pq_hw_hash_enabled(void) {
    return g_hw_hash_enabled;
}

bool pq_set_hw_hash(bool enable) {
#if PQ_HAS_HW_HASH
    g_hw_hash_enabled = enable;
    if (enable) {
        RCC->AHB2ENR |= RCC_AHB2ENR_HASHEN;
        (void)RCC->AHB2ENR;
    }
#else
    (void)enable;
    g_hw_hash_enabled = false;
#endif
    return g_hw_hash_enabled;
}

void pq_memzero(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0;
    }
}

void pq_random_bytes(uint8_t *dst, size_t len) {
    if (len > 0) {
        my_random_bytes(dst, (uint32_t)len);
    }
}

void pq_sha512_raw(const uint8_t *in, size_t in_len, uint8_t out[64]) {
    cf_sha512_context ctx;
    cf_sha512_init(&ctx);
    cf_sha512_update(&ctx, in, in_len);
    cf_sha512_digest_final(&ctx, out);
}

/* =========================================================================
 * STM32L4S5 Bare-Metal Hardware SHA-256 Driver
 * ========================================================================= */
#if PQ_HAS_HW_HASH

static inline void hw_hash_ensure_clk(void) {
    if (!(RCC->AHB2ENR & RCC_AHB2ENR_HASHEN)) {
        RCC->AHB2ENR |= RCC_AHB2ENR_HASHEN;
        (void)RCC->AHB2ENR;
    }
}

static inline void hw_hash_begin(size_t total_len) {
    hw_hash_ensure_clk();
    /* 8-bit byte-swapped input, SHA-256, Hash mode, reset core & FIFO */
    HASH->CR = HASH_CR_DATATYPE_1 | HASH_CR_ALGO | HASH_CR_INIT;
    HASH->STR = (uint32_t)(8U * (total_len & 3U));
}

static inline void hw_hash_finish_read(uint8_t *out, size_t out_len, size_t total_len) {
    HASH->STR = (uint32_t)(8U * (total_len & 3U)) | HASH_STR_DCAL;
    while (!(HASH->SR & HASH_SR_DCIS)) {
    }

    uint32_t h;
    if (out_len == 16) {
        h = __REV(HASH->HR[0]); memcpy(out +  0, &h, 4);
        h = __REV(HASH->HR[1]); memcpy(out +  4, &h, 4);
        h = __REV(HASH->HR[2]); memcpy(out +  8, &h, 4);
        h = __REV(HASH->HR[3]); memcpy(out + 12, &h, 4);
    } else if (out_len == 32) {
        h = __REV(HASH->HR[0]);        memcpy(out +  0, &h, 4);
        h = __REV(HASH->HR[1]);        memcpy(out +  4, &h, 4);
        h = __REV(HASH->HR[2]);        memcpy(out +  8, &h, 4);
        h = __REV(HASH->HR[3]);        memcpy(out + 12, &h, 4);
        h = __REV(HASH->HR[4]);        memcpy(out + 16, &h, 4);
        h = __REV(HASH_DIGEST->HR[5]); memcpy(out + 20, &h, 4);
        h = __REV(HASH_DIGEST->HR[6]); memcpy(out + 24, &h, 4);
        h = __REV(HASH_DIGEST->HR[7]); memcpy(out + 28, &h, 4);
    } else {
        uint8_t full[32];
        h = __REV(HASH->HR[0]);        memcpy(full +  0, &h, 4);
        h = __REV(HASH->HR[1]);        memcpy(full +  4, &h, 4);
        h = __REV(HASH->HR[2]);        memcpy(full +  8, &h, 4);
        h = __REV(HASH->HR[3]);        memcpy(full + 12, &h, 4);
        h = __REV(HASH->HR[4]);        memcpy(full + 16, &h, 4);
        h = __REV(HASH_DIGEST->HR[5]); memcpy(full + 20, &h, 4);
        h = __REV(HASH_DIGEST->HR[6]); memcpy(full + 24, &h, 4);
        h = __REV(HASH_DIGEST->HR[7]); memcpy(full + 28, &h, 4);
        memcpy(out, full, out_len <= 32 ? out_len : 32);
    }
}

/* Stream arbitrary byte slices into 32-bit HASH->DIN writes. */
typedef struct {
    uint8_t rem[4];
    uint32_t nrem;
} hw_feeder_t;

static inline void hw_feed_bytes(hw_feeder_t *f, const uint8_t *p, size_t len) {
    if (f->nrem) {
        while (len && f->nrem < 4) {
            f->rem[f->nrem++] = *p++;
            len--;
        }
        if (f->nrem == 4) {
            uint32_t w;
            memcpy(&w, f->rem, 4);
            HASH->DIN = w;
            f->nrem = 0;
        }
    }
    while (len >= 16) {
        uint32_t w0, w1, w2, w3;
        memcpy(&w0, p +  0, 4);
        memcpy(&w1, p +  4, 4);
        memcpy(&w2, p +  8, 4);
        memcpy(&w3, p + 12, 4);
        HASH->DIN = w0;
        HASH->DIN = w1;
        HASH->DIN = w2;
        HASH->DIN = w3;
        p += 16;
        len -= 16;
    }
    while (len >= 4) {
        uint32_t w;
        memcpy(&w, p, 4);
        HASH->DIN = w;
        p += 4;
        len -= 4;
    }
    while (len--) {
        f->rem[f->nrem++] = *p++;
    }
}

static inline void hw_feed_flush(hw_feeder_t *f) {
    if (f->nrem) {
        uint32_t w = 0;
        memcpy(&w, f->rem, f->nrem);
        HASH->DIN = w;
        f->nrem = 0;
    }
}

static inline void hw_feed_pkseed64(const uint8_t pk_seed[16]) {
    uint32_t w0, w1, w2, w3;
    memcpy(&w0, pk_seed +  0, 4);
    memcpy(&w1, pk_seed +  4, 4);
    memcpy(&w2, pk_seed +  8, 4);
    memcpy(&w3, pk_seed + 12, 4);
    HASH->DIN = w0;
    HASH->DIN = w1;
    HASH->DIN = w2;
    HASH->DIN = w3;
    /* 48 zero bytes = 12 words */
    HASH->DIN = 0; HASH->DIN = 0; HASH->DIN = 0; HASH->DIN = 0;
    HASH->DIN = 0; HASH->DIN = 0; HASH->DIN = 0; HASH->DIN = 0;
    HASH->DIN = 0; HASH->DIN = 0; HASH->DIN = 0; HASH->DIN = 0;
}

static void hw_sha256_raw_n(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_len) {
    hw_hash_begin(in_len);
    const uint8_t *p = in;
    size_t rem = in_len;
    while (rem >= 16) {
        uint32_t w0, w1, w2, w3;
        memcpy(&w0, p +  0, 4);
        memcpy(&w1, p +  4, 4);
        memcpy(&w2, p +  8, 4);
        memcpy(&w3, p + 12, 4);
        HASH->DIN = w0;
        HASH->DIN = w1;
        HASH->DIN = w2;
        HASH->DIN = w3;
        p += 16;
        rem -= 16;
    }
    while (rem >= 4) {
        uint32_t w;
        memcpy(&w, p, 4);
        HASH->DIN = w;
        p += 4;
        rem -= 4;
    }
    if (rem) {
        uint32_t w = 0;
        memcpy(&w, p, rem);
        HASH->DIN = w;
    }
    hw_hash_finish_read(out, out_len, in_len);
}

#endif /* PQ_HAS_HW_HASH */

/* =========================================================================
 * Public SHA-256 API (HW / SW dispatch)
 * ========================================================================= */

void pq_sha256_raw_n(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_len) {
#if PQ_HAS_HW_HASH
    if (g_hw_hash_enabled) {
        hw_sha256_raw_n(in, in_len, out, out_len);
        return;
    }
#endif
    cf_sha256_context ctx;
    uint8_t full[32];
    cf_sha256_init(&ctx);
    cf_sha256_update(&ctx, in, in_len);
    if (out_len == 32) {
        cf_sha256_digest_final(&ctx, out);
    } else {
        cf_sha256_digest_final(&ctx, full);
        memcpy(out, full, out_len <= 32 ? out_len : 32);
    }
}

void pq_sha256_raw(const uint8_t *in, size_t in_len, uint8_t out[32]) {
    pq_sha256_raw_n(in, in_len, out, 32);
}

void pq_sha256_prefix64_2(const uint8_t pk_seed[16],
                          const uint8_t *a, size_t a_len,
                          const uint8_t *b, size_t b_len,
                          uint8_t *out, size_t out_len) {
#if PQ_HAS_HW_HASH
    if (g_hw_hash_enabled) {
        size_t total = 64 + a_len + b_len;
        hw_hash_begin(total);
        hw_feed_pkseed64(pk_seed);
        hw_feeder_t f = { {0}, 0 };
        hw_feed_bytes(&f, a, a_len);
        hw_feed_bytes(&f, b, b_len);
        hw_feed_flush(&f);
        hw_hash_finish_read(out, out_len, total);
        return;
    }
#endif
    static const uint8_t zeros[48] = {0};
    cf_sha256_context ctx;
    uint8_t full[32];
    cf_sha256_init(&ctx);
    cf_sha256_update(&ctx, pk_seed, 16);
    cf_sha256_update(&ctx, zeros, 48);
    cf_sha256_update(&ctx, a, a_len);
    cf_sha256_update(&ctx, b, b_len);
    if (out_len == 32) {
        cf_sha256_digest_final(&ctx, out);
    } else {
        cf_sha256_digest_final(&ctx, full);
        memcpy(out, full, out_len <= 32 ? out_len : 32);
    }
}

void pq_sha256_prefix64_3(const uint8_t pk_seed[16],
                          const uint8_t *a, size_t a_len,
                          const uint8_t *b, size_t b_len,
                          const uint8_t *c, size_t c_len,
                          uint8_t *out, size_t out_len) {
#if PQ_HAS_HW_HASH
    if (g_hw_hash_enabled) {
        size_t total = 64 + a_len + b_len + c_len;
        hw_hash_begin(total);
        hw_feed_pkseed64(pk_seed);
        hw_feeder_t f = { {0}, 0 };
        hw_feed_bytes(&f, a, a_len);
        hw_feed_bytes(&f, b, b_len);
        hw_feed_bytes(&f, c, c_len);
        hw_feed_flush(&f);
        hw_hash_finish_read(out, out_len, total);
        return;
    }
#endif
    static const uint8_t zeros[48] = {0};
    cf_sha256_context ctx;
    uint8_t full[32];
    cf_sha256_init(&ctx);
    cf_sha256_update(&ctx, pk_seed, 16);
    cf_sha256_update(&ctx, zeros, 48);
    cf_sha256_update(&ctx, a, a_len);
    cf_sha256_update(&ctx, b, b_len);
    cf_sha256_update(&ctx, c, c_len);
    if (out_len == 32) {
        cf_sha256_digest_final(&ctx, out);
    } else {
        cf_sha256_digest_final(&ctx, full);
        memcpy(out, full, out_len <= 32 ? out_len : 32);
    }
}

/* =========================================================================
 * Clonable Incremental SHA-256 Context
 * ========================================================================= */

void pq_sha256_init(pq_sha256_ctx_t *ctx) {
#if PQ_HAS_HW_HASH
    if (g_hw_hash_enabled) {
        ctx->buf_len = 0;
        ctx->use_hw = 1;
        return;
    }
#endif
    ctx->use_hw = 0;
    ctx->buf_len = 0;
    cf_sha256_init(&ctx->sw);
}

void pq_sha256_update(pq_sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    if (len == 0) {
        return;
    }
#if PQ_HAS_HW_HASH
    if (ctx->use_hw) {
        if ((size_t)ctx->buf_len + len <= sizeof(ctx->buf)) {
            memcpy(ctx->buf + ctx->buf_len, data, len);
            ctx->buf_len += (uint16_t)len;
            return;
        }
        /* Spill cleanly to SW Cifra for messages > 128 bytes. */
        cf_sha256_init(&ctx->sw);
        if (ctx->buf_len) {
            cf_sha256_update(&ctx->sw, ctx->buf, ctx->buf_len);
        }
        ctx->use_hw = 0;
        cf_sha256_update(&ctx->sw, data, len);
        return;
    }
#endif
    cf_sha256_update(&ctx->sw, data, len);
}

void pq_sha256_final_n(pq_sha256_ctx_t *ctx, uint8_t *out, size_t out_len) {
#if PQ_HAS_HW_HASH
    if (ctx->use_hw) {
        hw_sha256_raw_n(ctx->buf, ctx->buf_len, out, out_len);
        return;
    }
#endif
    uint8_t full[32];
    if (out_len == 32) {
        cf_sha256_digest_final(&ctx->sw, out);
    } else {
        cf_sha256_digest_final(&ctx->sw, full);
        memcpy(out, full, out_len <= 32 ? out_len : 32);
    }
}

void pq_sha256_final(pq_sha256_ctx_t *ctx, uint8_t out[32]) {
    pq_sha256_final_n(ctx, out, 32);
}

/* =========================================================================
 * DWT Cycle Counter & Self-Test
 * ========================================================================= */

void pq_dwt_enable(void) {
#if PQ_HAS_HW_HASH
    CoreDebug->DEMCR |= CoreDebug_DEMCR_TRCENA_Msk;
    DWT->CYCCNT = 0;
    DWT->CTRL |= DWT_CTRL_CYCCNTENA_Msk;
#endif
}

uint32_t pq_dwt_cycles(void) {
#if PQ_HAS_HW_HASH
    return DWT->CYCCNT;
#else
    return 0;
#endif
}

int pq_selftest_hash(void) {
    /* FIPS 180-4 SHA-256("") and SHA-256("abc") */
    static const uint8_t exp_empty[32] = {
        0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14,
        0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
        0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
        0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55
    };
    static const uint8_t exp_abc[32] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
        0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
        0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
    };

    bool saved = g_hw_hash_enabled;
    uint8_t d_sw[32], d_hw[32];

    /* Test empty and "abc" in current mode */
    pq_sha256_raw((const uint8_t *)"", 0, d_hw);
    if (memcmp(d_hw, exp_empty, 32) != 0) { return -1; }

    pq_sha256_raw((const uint8_t *)"abc", 3, d_hw);
    if (memcmp(d_hw, exp_abc, 32) != 0) { return -2; }

    /* Compare HW vs SW across tricky alignment & block-boundary lengths */
    static const size_t lens[] = {
        0, 1, 2, 3, 4, 5, 16, 22, 31, 32, 33, 55, 56, 63, 64, 65,
        102, 112, 118, 127, 128, 129, 255, 256, 300, 1024
    };
    uint8_t pat[1028];
    for (size_t i = 0; i < sizeof(pat); i++) {
        pat[i] = (uint8_t)((i * 37U + 13U) & 0xFFU);
    }

    for (size_t t = 0; t < sizeof(lens) / sizeof(lens[0]); t++) {
        size_t l = lens[t];
        /* Test both aligned (pat) and unaligned (pat + 1) input pointers */
        for (size_t off = 0; off < 2; off++) {
            pq_set_hw_hash(false);
            pq_sha256_raw(pat + off, l, d_sw);

            pq_set_hw_hash(saved);
            pq_sha256_raw(pat + off, l, d_hw);
            if (memcmp(d_sw, d_hw, 32) != 0) {
                pq_set_hw_hash(saved);
                return -10 - (int)t;
            }

            /* Also verify 16-byte truncated fast path */
            uint8_t d16[16];
            pq_sha256_raw_n(pat + off, l, d16, 16);
            if (memcmp(d_sw, d16, 16) != 0) {
                pq_set_hw_hash(saved);
                return -50 - (int)t;
            }
        }
    }

    /* Verify prefix64_2 (SLH-DSA adrs=22 & SHRINCS adrs=32 + long payload 1024B) */
    uint8_t pk_seed[16];
    memcpy(pk_seed, pat, 16);
    static const size_t a_lens[] = { 22, 32 };
    static const size_t b_lens[] = { 16, 32, 38, 64, 560, 1024 };
    for (size_t ai = 0; ai < 2; ai++) {
        for (size_t bi = 0; bi < sizeof(b_lens) / sizeof(b_lens[0]); bi++) {
            pq_set_hw_hash(false);
            pq_sha256_prefix64_2(pk_seed, pat + 1, a_lens[ai], pat + 3, b_lens[bi], d_sw, 16);

            pq_set_hw_hash(saved);
            pq_sha256_prefix64_2(pk_seed, pat + 1, a_lens[ai], pat + 3, b_lens[bi], d_hw, 16);
            if (memcmp(d_sw, d_hw, 16) != 0) {
                pq_set_hw_hash(saved);
                return -100 - (int)(ai * 10 + bi);
            }
        }
    }

    /* Verify prefix64_3 (SLH-DSA h: adrs22 + m1 + m2; SHRINCS tree: adrs32 + l + r) */
    for (size_t ai = 0; ai < 2; ai++) {
        pq_set_hw_hash(false);
        pq_sha256_prefix64_3(pk_seed, pat + 1, a_lens[ai], pat + 33, 16, pat + 50, 16, d_sw, 16);

        pq_set_hw_hash(saved);
        pq_sha256_prefix64_3(pk_seed, pat + 1, a_lens[ai], pat + 33, 16, pat + 50, 16, d_hw, 16);
        if (memcmp(d_sw, d_hw, 16) != 0) {
            pq_set_hw_hash(saved);
            return -200 - (int)ai;
        }
    }

    /* Verify clonable ctx (short HW path + >128B spill path) */
    pq_set_hw_hash(saved);
    pq_sha256_ctx_t base;
    pq_sha256_init(&base);
    pq_sha256_update(&base, pat, 64);

    pq_sha256_ctx_t c1 = base;
    pq_sha256_update(&c1, pat + 64, 48);
    pq_sha256_final(&c1, d_hw);

    pq_set_hw_hash(false);
    pq_sha256_raw(pat, 112, d_sw);
    if (memcmp(d_sw, d_hw, 32) != 0) {
        pq_set_hw_hash(saved);
        return -301;
    }

    pq_set_hw_hash(saved);
    pq_sha256_ctx_t c2 = base;
    pq_sha256_update(&c2, pat + 64, 200);
    pq_sha256_final(&c2, d_hw);

    pq_set_hw_hash(false);
    pq_sha256_raw(pat, 264, d_sw);
    pq_set_hw_hash(saved);
    if (memcmp(d_sw, d_hw, 32) != 0) {
        return -302;
    }

    return 0;
}
