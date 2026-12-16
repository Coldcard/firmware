/*
 * pq_hash.c - STM32L4S5 bare-metal HW HASH (SHA-256) + register-level PQ accelerators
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

static inline uint32_t load_be32(const uint8_t *p) {
    uint32_t w;
    memcpy(&w, p, 4);
    return __builtin_bswap32(w);
}

static inline void store_be32(uint8_t *p, uint32_t w) {
    w = __builtin_bswap32(w);
    memcpy(p, &w, 4);
}

static inline uint32_t load_be16(const uint8_t *p) {
    return ((uint32_t)p[0] << 8) | (uint32_t)p[1];
}

/* =========================================================================
 * STM32L4S5 Bare-Metal Hardware SHA-256 Driver
 * ========================================================================= */
#if PQ_HAS_HW_HASH

/* Bootloader already enables HASHEN; keep CR constants minimal (single write). */
#define HW_CR_SHA256_8B   (HASH_CR_DATATYPE_1 | HASH_CR_ALGO | HASH_CR_INIT)
#define HW_CR_SHA256_32B  (HASH_CR_ALGO | HASH_CR_INIT)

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

static inline void hw_feed_pkseed64_8b(const uint8_t pk_seed[16]) {
    uint32_t w0, w1, w2, w3;
    memcpy(&w0, pk_seed +  0, 4);
    memcpy(&w1, pk_seed +  4, 4);
    memcpy(&w2, pk_seed +  8, 4);
    memcpy(&w3, pk_seed + 12, 4);
    HASH->DIN = w0;
    HASH->DIN = w1;
    HASH->DIN = w2;
    HASH->DIN = w3;
    HASH->DIN = 0; HASH->DIN = 0; HASH->DIN = 0; HASH->DIN = 0;
    HASH->DIN = 0; HASH->DIN = 0; HASH->DIN = 0; HASH->DIN = 0;
    HASH->DIN = 0; HASH->DIN = 0; HASH->DIN = 0; HASH->DIN = 0;
}

static inline void hw_feed_zeros12(void) {
    HASH->DIN = 0; HASH->DIN = 0; HASH->DIN = 0; HASH->DIN = 0;
    HASH->DIN = 0; HASH->DIN = 0; HASH->DIN = 0; HASH->DIN = 0;
    HASH->DIN = 0; HASH->DIN = 0; HASH->DIN = 0; HASH->DIN = 0;
}

static void hw_sha256_raw_n(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_len) {
    HASH->CR = HW_CR_SHA256_8B;
    HASH->STR = (uint32_t)(8U * (in_len & 3U));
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
 * General SHA-256 API (HW / SW dispatch)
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
        HASH->CR = HW_CR_SHA256_8B;
        HASH->STR = (uint32_t)(8U * (total & 3U));
        hw_feed_pkseed64_8b(pk_seed);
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
        HASH->CR = HW_CR_SHA256_8B;
        HASH->STR = (uint32_t)(8U * (total & 3U));
        hw_feed_pkseed64_8b(pk_seed);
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
 * Specialized Zero-Overhead Register-Level HW Accelerators
 * ========================================================================= */

/* --- SLH-DSA Cat-1 (n=16, 22-byte ADRSc) --- */

void pq_slh_f(const uint8_t pk_seed[16], const uint8_t adrsc[22],
              const uint8_t m[16], uint8_t out[16]) {
#if PQ_HAS_HW_HASH
    if (g_hw_hash_enabled) {
        uint32_t a0 = load_be32(adrsc +  0);
        uint32_t a1 = load_be32(adrsc +  4);
        uint32_t a2 = load_be32(adrsc +  8);
        uint32_t a3 = load_be32(adrsc + 12);
        uint32_t a4 = load_be32(adrsc + 16);
        uint32_t a5_hi = load_be16(adrsc + 20) << 16;
        uint32_t t0 = load_be32(m +  0);
        uint32_t t1 = load_be32(m +  4);
        uint32_t t2 = load_be32(m +  8);
        uint32_t t3 = load_be32(m + 12);

        HASH->CR = HW_CR_SHA256_32B;
        HASH->STR = 16U;
        HASH->DIN = load_be32(pk_seed +  0);
        HASH->DIN = load_be32(pk_seed +  4);
        HASH->DIN = load_be32(pk_seed +  8);
        HASH->DIN = load_be32(pk_seed + 12);
        hw_feed_zeros12();
        HASH->DIN = a0;
        HASH->DIN = a1;
        HASH->DIN = a2;
        HASH->DIN = a3;
        HASH->DIN = a4;
        HASH->DIN = a5_hi | (t0 >> 16);
        HASH->DIN = (t0 << 16) | (t1 >> 16);
        HASH->DIN = (t1 << 16) | (t2 >> 16);
        HASH->DIN = (t2 << 16) | (t3 >> 16);
        HASH->DIN = (t3 << 16);
        HASH->STR = 16U | HASH_STR_DCAL; /* 102 % 4 == 2 bytes => 16 valid bits */
        while (!(HASH->SR & HASH_SR_DCIS)) {
        }
        store_be32(out +  0, HASH->HR[0]);
        store_be32(out +  4, HASH->HR[1]);
        store_be32(out +  8, HASH->HR[2]);
        store_be32(out + 12, HASH->HR[3]);
        return;
    }
#endif
    pq_sha256_prefix64_2(pk_seed, adrsc, 22, m, 16, out, 16);
}

void pq_slh_h(const uint8_t pk_seed[16], const uint8_t adrsc[22],
              const uint8_t m1[16], const uint8_t m2[16], uint8_t out[16]) {
#if PQ_HAS_HW_HASH
    if (g_hw_hash_enabled) {
        uint32_t a0 = load_be32(adrsc +  0);
        uint32_t a1 = load_be32(adrsc +  4);
        uint32_t a2 = load_be32(adrsc +  8);
        uint32_t a3 = load_be32(adrsc + 12);
        uint32_t a4 = load_be32(adrsc + 16);
        uint32_t a5_hi = load_be16(adrsc + 20) << 16;
        uint32_t t0 = load_be32(m1 +  0);
        uint32_t t1 = load_be32(m1 +  4);
        uint32_t t2 = load_be32(m1 +  8);
        uint32_t t3 = load_be32(m1 + 12);
        uint32_t u0 = load_be32(m2 +  0);
        uint32_t u1 = load_be32(m2 +  4);
        uint32_t u2 = load_be32(m2 +  8);
        uint32_t u3 = load_be32(m2 + 12);

        HASH->CR = HW_CR_SHA256_32B;
        HASH->STR = 16U;
        HASH->DIN = load_be32(pk_seed +  0);
        HASH->DIN = load_be32(pk_seed +  4);
        HASH->DIN = load_be32(pk_seed +  8);
        HASH->DIN = load_be32(pk_seed + 12);
        hw_feed_zeros12();
        HASH->DIN = a0;
        HASH->DIN = a1;
        HASH->DIN = a2;
        HASH->DIN = a3;
        HASH->DIN = a4;
        HASH->DIN = a5_hi | (t0 >> 16);
        HASH->DIN = (t0 << 16) | (t1 >> 16);
        HASH->DIN = (t1 << 16) | (t2 >> 16);
        HASH->DIN = (t2 << 16) | (t3 >> 16);
        HASH->DIN = (t3 << 16) | (u0 >> 16);
        HASH->DIN = (u0 << 16) | (u1 >> 16);
        HASH->DIN = (u1 << 16) | (u2 >> 16);
        HASH->DIN = (u2 << 16) | (u3 >> 16);
        HASH->DIN = (u3 << 16);
        HASH->STR = 16U | HASH_STR_DCAL; /* 118 % 4 == 2 bytes => 16 valid bits */
        while (!(HASH->SR & HASH_SR_DCIS)) {
        }
        store_be32(out +  0, HASH->HR[0]);
        store_be32(out +  4, HASH->HR[1]);
        store_be32(out +  8, HASH->HR[2]);
        store_be32(out + 12, HASH->HR[3]);
        return;
    }
#endif
    pq_sha256_prefix64_3(pk_seed, adrsc, 22, m1, 16, m2, 16, out, 16);
}

void pq_slh_chain(const uint8_t pk_seed[16], const uint8_t adrsc[22],
                  uint32_t start_i, uint32_t steps,
                  const uint8_t x[16], uint8_t tmp[16]) {
    if (steps == 0) {
        if (tmp != x) {
            memcpy(tmp, x, 16);
        }
        return;
    }
#if PQ_HAS_HW_HASH
    if (g_hw_hash_enabled) {
        uint32_t p0 = load_be32(pk_seed +  0);
        uint32_t p1 = load_be32(pk_seed +  4);
        uint32_t p2 = load_be32(pk_seed +  8);
        uint32_t p3 = load_be32(pk_seed + 12);
        uint32_t a0 = load_be32(adrsc +  0);
        uint32_t a1 = load_be32(adrsc +  4);
        uint32_t a2 = load_be32(adrsc +  8);
        uint32_t a3 = load_be32(adrsc + 12);
        uint32_t a4_hi = load_be16(adrsc + 16) << 16;
        uint32_t t0 = load_be32(x +  0);
        uint32_t t1 = load_be32(x +  4);
        uint32_t t2 = load_be32(x +  8);
        uint32_t t3 = load_be32(x + 12);

        for (uint32_t j = 0; j < steps; j++) {
            uint32_t ctr = start_i + j;
            HASH->CR = HW_CR_SHA256_32B;
            HASH->STR = 16U;
            HASH->DIN = p0;
            HASH->DIN = p1;
            HASH->DIN = p2;
            HASH->DIN = p3;
            hw_feed_zeros12();
            HASH->DIN = a0;
            HASH->DIN = a1;
            HASH->DIN = a2;
            HASH->DIN = a3;
            HASH->DIN = a4_hi | (ctr >> 16);
            HASH->DIN = (ctr << 16) | (t0 >> 16);
            HASH->DIN = (t0 << 16) | (t1 >> 16);
            HASH->DIN = (t1 << 16) | (t2 >> 16);
            HASH->DIN = (t2 << 16) | (t3 >> 16);
            HASH->DIN = (t3 << 16);
            HASH->STR = 16U | HASH_STR_DCAL;
            while (!(HASH->SR & HASH_SR_DCIS)) {
            }
            t0 = HASH->HR[0];
            t1 = HASH->HR[1];
            t2 = HASH->HR[2];
            t3 = HASH->HR[3];
        }
        store_be32(tmp +  0, t0);
        store_be32(tmp +  4, t1);
        store_be32(tmp +  8, t2);
        store_be32(tmp + 12, t3);
        return;
    }
#endif
    uint8_t adrs_local[22];
    memcpy(adrs_local, adrsc, 22);
    if (tmp != x) {
        memcpy(tmp, x, 16);
    }
    for (uint32_t j = 0; j < steps; j++) {
        store_be32(adrs_local + 18, start_i + j);
        pq_sha256_prefix64_2(pk_seed, adrs_local, 22, tmp, 16, tmp, 16);
    }
}

/* --- SHRINCS (n=16, 32-byte ADRS) --- */

void pq_shrincs_f(const uint8_t pk_seed[16], const uint8_t adrs[32],
                  const uint8_t m[16], uint8_t out[16]) {
#if PQ_HAS_HW_HASH
    if (g_hw_hash_enabled) {
        HASH->CR = HW_CR_SHA256_8B;
        HASH->STR = 0U;
        hw_feed_pkseed64_8b(pk_seed);
        uint32_t w;
        memcpy(&w, adrs +  0, 4); HASH->DIN = w;
        memcpy(&w, adrs +  4, 4); HASH->DIN = w;
        memcpy(&w, adrs +  8, 4); HASH->DIN = w;
        memcpy(&w, adrs + 12, 4); HASH->DIN = w;
        memcpy(&w, adrs + 16, 4); HASH->DIN = w;
        memcpy(&w, adrs + 20, 4); HASH->DIN = w;
        memcpy(&w, adrs + 24, 4); HASH->DIN = w;
        memcpy(&w, adrs + 28, 4); HASH->DIN = w;
        memcpy(&w, m +  0, 4); HASH->DIN = w;
        memcpy(&w, m +  4, 4); HASH->DIN = w;
        memcpy(&w, m +  8, 4); HASH->DIN = w;
        memcpy(&w, m + 12, 4); HASH->DIN = w;
        HASH->STR = HASH_STR_DCAL; /* 112 % 4 == 0 */
        while (!(HASH->SR & HASH_SR_DCIS)) {
        }
        w = __REV(HASH->HR[0]); memcpy(out +  0, &w, 4);
        w = __REV(HASH->HR[1]); memcpy(out +  4, &w, 4);
        w = __REV(HASH->HR[2]); memcpy(out +  8, &w, 4);
        w = __REV(HASH->HR[3]); memcpy(out + 12, &w, 4);
        return;
    }
#endif
    pq_sha256_prefix64_2(pk_seed, adrs, 32, m, 16, out, 16);
}

void pq_shrincs_h(const uint8_t pk_seed[16], const uint8_t adrs[32],
                  const uint8_t m1[16], const uint8_t m2[16], uint8_t out[16]) {
#if PQ_HAS_HW_HASH
    if (g_hw_hash_enabled) {
        HASH->CR = HW_CR_SHA256_8B;
        HASH->STR = 0U;
        hw_feed_pkseed64_8b(pk_seed);
        uint32_t w;
        memcpy(&w, adrs +  0, 4); HASH->DIN = w;
        memcpy(&w, adrs +  4, 4); HASH->DIN = w;
        memcpy(&w, adrs +  8, 4); HASH->DIN = w;
        memcpy(&w, adrs + 12, 4); HASH->DIN = w;
        memcpy(&w, adrs + 16, 4); HASH->DIN = w;
        memcpy(&w, adrs + 20, 4); HASH->DIN = w;
        memcpy(&w, adrs + 24, 4); HASH->DIN = w;
        memcpy(&w, adrs + 28, 4); HASH->DIN = w;
        memcpy(&w, m1 +  0, 4); HASH->DIN = w;
        memcpy(&w, m1 +  4, 4); HASH->DIN = w;
        memcpy(&w, m1 +  8, 4); HASH->DIN = w;
        memcpy(&w, m1 + 12, 4); HASH->DIN = w;
        memcpy(&w, m2 +  0, 4); HASH->DIN = w;
        memcpy(&w, m2 +  4, 4); HASH->DIN = w;
        memcpy(&w, m2 +  8, 4); HASH->DIN = w;
        memcpy(&w, m2 + 12, 4); HASH->DIN = w;
        HASH->STR = HASH_STR_DCAL; /* 128 % 4 == 0 */
        while (!(HASH->SR & HASH_SR_DCIS)) {
        }
        w = __REV(HASH->HR[0]); memcpy(out +  0, &w, 4);
        w = __REV(HASH->HR[1]); memcpy(out +  4, &w, 4);
        w = __REV(HASH->HR[2]); memcpy(out +  8, &w, 4);
        w = __REV(HASH->HR[3]); memcpy(out + 12, &w, 4);
        return;
    }
#endif
    pq_sha256_prefix64_3(pk_seed, adrs, 32, m1, 16, m2, 16, out, 16);
}

void pq_shrincs_chain(const uint8_t pk_seed[16], uint8_t adrs[32],
                      uint32_t start, uint32_t steps,
                      const uint8_t m[16], uint8_t out[16]) {
    if (steps == 0) {
        if (out != m) {
            memcpy(out, m, 16);
        }
        return;
    }
#if PQ_HAS_HW_HASH
    if (g_hw_hash_enabled) {
        uint32_t p0 = load_be32(pk_seed +  0);
        uint32_t p1 = load_be32(pk_seed +  4);
        uint32_t p2 = load_be32(pk_seed +  8);
        uint32_t p3 = load_be32(pk_seed + 12);
        uint32_t a0 = load_be32(adrs +  0);
        uint32_t a1 = load_be32(adrs +  4);
        uint32_t a2 = load_be32(adrs +  8);
        uint32_t a3 = load_be32(adrs + 12);
        uint32_t a4 = load_be32(adrs + 16);
        uint32_t a5 = load_be32(adrs + 20);
        uint32_t a6 = load_be32(adrs + 24);
        uint32_t t0 = load_be32(m +  0);
        uint32_t t1 = load_be32(m +  4);
        uint32_t t2 = load_be32(m +  8);
        uint32_t t3 = load_be32(m + 12);

        uint32_t end = start + steps;
        HASH->STR = 0U;
        for (uint32_t i = start; i < end; i++) {
            HASH->CR = HW_CR_SHA256_32B;
            HASH->DIN = p0;
            HASH->DIN = p1;
            HASH->DIN = p2;
            HASH->DIN = p3;
            hw_feed_zeros12();
            HASH->DIN = a0;
            HASH->DIN = a1;
            HASH->DIN = a2;
            HASH->DIN = a3;
            HASH->DIN = a4;
            HASH->DIN = a5;
            HASH->DIN = a6;
            HASH->DIN = i;
            HASH->DIN = t0;
            HASH->DIN = t1;
            HASH->DIN = t2;
            HASH->DIN = t3;
            HASH->STR = HASH_STR_DCAL;
            while (!(HASH->SR & HASH_SR_DCIS)) {
            }
            t0 = HASH->HR[0];
            t1 = HASH->HR[1];
            t2 = HASH->HR[2];
            t3 = HASH->HR[3];
        }
        /* Match original side effect: adrs[28..31] holds last hash address */
        store_be32(adrs + 28, end - 1);
        store_be32(out +  0, t0);
        store_be32(out +  4, t1);
        store_be32(out +  8, t2);
        store_be32(out + 12, t3);
        return;
    }
#endif
    if (out != m) {
        memcpy(out, m, 16);
    }
    for (uint32_t i = start; i < start + steps; i++) {
        store_be32(adrs + 28, i);
        pq_sha256_prefix64_2(pk_seed, adrs, 32, out, 16, out, 16);
    }
}

/* SWAR base-4 digit sum across 4x32-bit big-endian words (64 2-bit digits, max 192). */
static inline uint32_t swar_sum_w4(uint32_t h0, uint32_t h1, uint32_t h2, uint32_t h3) {
    uint32_t s0 = (h0 & 0x33333333U) + ((h0 >> 2) & 0x33333333U);
    uint32_t s1 = (h1 & 0x33333333U) + ((h1 >> 2) & 0x33333333U);
    uint32_t s2 = (h2 & 0x33333333U) + ((h2 >> 2) & 0x33333333U);
    uint32_t s3 = (h3 & 0x33333333U) + ((h3 >> 2) & 0x33333333U);
    s0 = (s0 + (s0 >> 4)) & 0x0F0F0F0FU;
    s1 = (s1 + (s1 >> 4)) & 0x0F0F0F0FU;
    s2 = (s2 + (s2 >> 4)) & 0x0F0F0F0FU;
    s3 = (s3 + (s3 >> 4)) & 0x0F0F0F0FU;
    return ((s0 + s1 + s2 + s3) * 0x01010101U) >> 24;
}

/* SWAR base-256 byte sum across 4x32-bit words (16 bytes, max 4080). */
static inline uint32_t swar_sum_w256(uint32_t h0, uint32_t h1, uint32_t h2, uint32_t h3) {
    uint32_t even = (h0 & 0x00FF00FFU) + (h1 & 0x00FF00FFU)
                  + (h2 & 0x00FF00FFU) + (h3 & 0x00FF00FFU);
    uint32_t odd  = ((h0 >> 8) & 0x00FF00FFU) + ((h1 >> 8) & 0x00FF00FFU)
                  + ((h2 >> 8) & 0x00FF00FFU) + ((h3 >> 8) & 0x00FF00FFU);
    uint32_t s16 = even + odd;
    return (s16 & 0xFFFFU) + (s16 >> 16);
}

/*
 * Pipelined hardware WOTS+C grinder for SHRINCS-L (w=4) and SHRINCS-B (w=256).
 * Overlaps the SWAR digit sum of trial `ctr` with HW SHA-256 compression of `ctr + 1`.
 */
bool pq_shrincs_grind_hw(const uint8_t pk_seed[16], const uint8_t adrs[32],
                         const uint8_t digest[16], uint32_t w, uint32_t swn,
                         uint32_t *ctr_out, uint8_t res_out[16]) {
#if PQ_HAS_HW_HASH
    if (w == 4U) {
        if (swn > 192U) {
            return false;
        }
    } else if (w == 256U) {
        if (swn > 4080U) {
            return false;
        }
    } else {
        return false;
    }

    uint32_t p0 = load_be32(pk_seed +  0);
    uint32_t p1 = load_be32(pk_seed +  4);
    uint32_t p2 = load_be32(pk_seed +  8);
    uint32_t p3 = load_be32(pk_seed + 12);
    uint32_t a0 = load_be32(adrs +  0);
    uint32_t a1 = load_be32(adrs +  4);
    uint32_t a2 = load_be32(adrs +  8);
    uint32_t a3 = load_be32(adrs + 12);
    uint32_t a4 = load_be32(adrs + 16);
    uint32_t a5 = load_be32(adrs + 20);
    uint32_t a6 = load_be32(adrs + 24);
    uint32_t a7 = load_be32(adrs + 28);
    uint32_t d0 = load_be32(digest +  0);
    uint32_t d1 = load_be32(digest +  4);
    uint32_t d2 = load_be32(digest +  8);
    uint32_t d3 = load_be32(digest + 12);

#define START_GRIND_HASH(c_val) do { \
    HASH->CR = HW_CR_SHA256_32B; \
    HASH->DIN = p0; HASH->DIN = p1; HASH->DIN = p2; HASH->DIN = p3; \
    hw_feed_zeros12(); \
    HASH->DIN = a0; HASH->DIN = a1; HASH->DIN = a2; HASH->DIN = a3; \
    HASH->DIN = a4; HASH->DIN = a5; HASH->DIN = a6; HASH->DIN = a7; \
    HASH->DIN = d0; HASH->DIN = d1; HASH->DIN = d2; HASH->DIN = d3; \
    HASH->DIN = (c_val); \
    HASH->STR = HASH_STR_DCAL; \
} while (0)

    HASH->STR = 0U;
    START_GRIND_HASH(0U);
    if (w == 4U) {
        for (uint32_t ctr = 0; ctr < 0xFFFFFFFFU; ctr++) {
            while (!(HASH->SR & HASH_SR_DCIS)) {
            }
            uint32_t h0 = HASH->HR[0];
            uint32_t h1 = HASH->HR[1];
            uint32_t h2 = HASH->HR[2];
            uint32_t h3 = HASH->HR[3];
            START_GRIND_HASH(ctr + 1U);

            if (swar_sum_w4(h0, h1, h2, h3) == swn) {
                while (!(HASH->SR & HASH_SR_DCIS)) {
                }
                store_be32(res_out +  0, h0);
                store_be32(res_out +  4, h1);
                store_be32(res_out +  8, h2);
                store_be32(res_out + 12, h3);
                *ctr_out = ctr;
                return true;
            }
        }
    } else {
        for (uint32_t ctr = 0; ctr < 0xFFFFFFFFU; ctr++) {
            while (!(HASH->SR & HASH_SR_DCIS)) {
            }
            uint32_t h0 = HASH->HR[0];
            uint32_t h1 = HASH->HR[1];
            uint32_t h2 = HASH->HR[2];
            uint32_t h3 = HASH->HR[3];
            START_GRIND_HASH(ctr + 1U);

            if (swar_sum_w256(h0, h1, h2, h3) == swn) {
                while (!(HASH->SR & HASH_SR_DCIS)) {
                }
                store_be32(res_out +  0, h0);
                store_be32(res_out +  4, h1);
                store_be32(res_out +  8, h2);
                store_be32(res_out + 12, h3);
                *ctr_out = ctr;
                return true;
            }
        }
    }
#undef START_GRIND_HASH
    while (!(HASH->SR & HASH_SR_DCIS)) {
    }
    return false;
#else
    (void)pk_seed; (void)adrs; (void)digest; (void)w; (void)swn; (void)ctr_out; (void)res_out;
    return false;
#endif
}

/* --- XMSS OID 0x000000ff (n=16, padding_len=4, SHA2) --- */

void pq_xmss_prf_keygen(const uint8_t key[16], const uint8_t pub_seed[16],
                        const uint32_t addr[8], uint8_t out[16]) {
#if PQ_HAS_HW_HASH
    if (g_hw_hash_enabled) {
        /* padding(4)=4 || key(16) || pub_seed(16) || addr(32) = 68 bytes (17 words) */
        HASH->CR = HW_CR_SHA256_32B;
        HASH->STR = 0U;
        HASH->DIN = 4U; /* XMSS_HASH_PADDING_PRF_KEYGEN */
        HASH->DIN = load_be32(key +  0);
        HASH->DIN = load_be32(key +  4);
        HASH->DIN = load_be32(key +  8);
        HASH->DIN = load_be32(key + 12);
        HASH->DIN = load_be32(pub_seed +  0);
        HASH->DIN = load_be32(pub_seed +  4);
        HASH->DIN = load_be32(pub_seed +  8);
        HASH->DIN = load_be32(pub_seed + 12);
        HASH->DIN = addr[0]; HASH->DIN = addr[1]; HASH->DIN = addr[2]; HASH->DIN = addr[3];
        HASH->DIN = addr[4]; HASH->DIN = addr[5]; HASH->DIN = addr[6]; HASH->DIN = addr[7];
        HASH->STR = HASH_STR_DCAL;
        while (!(HASH->SR & HASH_SR_DCIS)) {
        }
        store_be32(out +  0, HASH->HR[0]);
        store_be32(out +  4, HASH->HR[1]);
        store_be32(out +  8, HASH->HR[2]);
        store_be32(out + 12, HASH->HR[3]);
        return;
    }
#endif
    uint8_t buf[68];
    store_be32(buf, 4U);
    memcpy(buf + 4, key, 16);
    memcpy(buf + 20, pub_seed, 16);
    for (int i = 0; i < 8; i++) {
        store_be32(buf + 36 + i * 4, addr[i]);
    }
    pq_sha256_raw_n(buf, 68, out, 16);
}

void pq_xmss_gen_chain(const uint8_t pub_seed[16], uint32_t addr[8],
                       uint32_t start, uint32_t steps, uint32_t w,
                       const uint8_t in[16], uint8_t out[16]) {
#if PQ_HAS_HW_HASH
    if (g_hw_hash_enabled) {
        uint32_t p0 = load_be32(pub_seed +  0);
        uint32_t p1 = load_be32(pub_seed +  4);
        uint32_t p2 = load_be32(pub_seed +  8);
        uint32_t p3 = load_be32(pub_seed + 12);
        uint32_t a0 = addr[0], a1 = addr[1], a2 = addr[2], a3 = addr[3];
        uint32_t a4 = addr[4], a5 = addr[5];
        uint32_t t0 = load_be32(in +  0);
        uint32_t t1 = load_be32(in +  4);
        uint32_t t2 = load_be32(in +  8);
        uint32_t t3 = load_be32(in + 12);

        uint32_t end = start + steps;
        if (end > w) {
            end = w;
        }
        HASH->STR = 0U;
        for (uint32_t i = start; i < end; i++) {
            /* 1) PRF(pub_seed, addr(hash=i, km=0)) -> key (52B = 13 words, 1 block) */
            HASH->CR = HW_CR_SHA256_32B;
            HASH->DIN = 3U; /* XMSS_HASH_PADDING_PRF */
            HASH->DIN = p0; HASH->DIN = p1; HASH->DIN = p2; HASH->DIN = p3;
            HASH->DIN = a0; HASH->DIN = a1; HASH->DIN = a2; HASH->DIN = a3;
            HASH->DIN = a4; HASH->DIN = a5; HASH->DIN = i;  HASH->DIN = 0U;
            HASH->STR = HASH_STR_DCAL;
            while (!(HASH->SR & HASH_SR_DCIS)) {
            }
            uint32_t k0 = HASH->HR[0], k1 = HASH->HR[1], k2 = HASH->HR[2], k3 = HASH->HR[3];

            /* 2) PRF(pub_seed, addr(hash=i, km=1)) -> bitmask (52B, 1 block) */
            HASH->CR = HW_CR_SHA256_32B;
            HASH->DIN = 3U;
            HASH->DIN = p0; HASH->DIN = p1; HASH->DIN = p2; HASH->DIN = p3;
            HASH->DIN = a0; HASH->DIN = a1; HASH->DIN = a2; HASH->DIN = a3;
            HASH->DIN = a4; HASH->DIN = a5; HASH->DIN = i;  HASH->DIN = 1U;
            HASH->STR = HASH_STR_DCAL;
            while (!(HASH->SR & HASH_SR_DCIS)) {
            }
            uint32_t m0 = HASH->HR[0], m1 = HASH->HR[1], m2 = HASH->HR[2], m3 = HASH->HR[3];

            /* 3) F(key, t ^ mask) (36B = 9 words, 1 block) */
            HASH->CR = HW_CR_SHA256_32B;
            HASH->DIN = 0U; /* XMSS_HASH_PADDING_F */
            HASH->DIN = k0; HASH->DIN = k1; HASH->DIN = k2; HASH->DIN = k3;
            HASH->DIN = t0 ^ m0;
            HASH->DIN = t1 ^ m1;
            HASH->DIN = t2 ^ m2;
            HASH->DIN = t3 ^ m3;
            HASH->STR = HASH_STR_DCAL;
            while (!(HASH->SR & HASH_SR_DCIS)) {
            }
            t0 = HASH->HR[0]; t1 = HASH->HR[1]; t2 = HASH->HR[2]; t3 = HASH->HR[3];
        }
        if (end > start) {
            addr[6] = end - 1;
            addr[7] = 1U;
        }
        store_be32(out +  0, t0);
        store_be32(out +  4, t1);
        store_be32(out +  8, t2);
        store_be32(out + 12, t3);
        return;
    }
#endif
    (void)pub_seed; (void)addr; (void)start; (void)steps; (void)w; (void)in; (void)out;
}

void pq_xmss_thash_f(const uint8_t pub_seed[16], uint32_t addr[8],
                     const uint8_t in[16], uint8_t out[16]) {
    pq_xmss_gen_chain(pub_seed, addr, addr[6], 1, addr[6] + 1, in, out);
}

void pq_xmss_thash_h(const uint8_t pub_seed[16], uint32_t addr[8],
                     const uint8_t in[32], uint8_t out[16]) {
#if PQ_HAS_HW_HASH
    if (g_hw_hash_enabled) {
        uint32_t p0 = load_be32(pub_seed +  0);
        uint32_t p1 = load_be32(pub_seed +  4);
        uint32_t p2 = load_be32(pub_seed +  8);
        uint32_t p3 = load_be32(pub_seed + 12);
        uint32_t a0 = addr[0], a1 = addr[1], a2 = addr[2], a3 = addr[3];
        uint32_t a4 = addr[4], a5 = addr[5], a6 = addr[6];

        /* 1) PRF(pub_seed, addr(km=0)) -> key */
        HASH->CR = HW_CR_SHA256_32B;
        HASH->STR = 0U;
        HASH->DIN = 3U;
        HASH->DIN = p0; HASH->DIN = p1; HASH->DIN = p2; HASH->DIN = p3;
        HASH->DIN = a0; HASH->DIN = a1; HASH->DIN = a2; HASH->DIN = a3;
        HASH->DIN = a4; HASH->DIN = a5; HASH->DIN = a6; HASH->DIN = 0U;
        HASH->STR = HASH_STR_DCAL;
        while (!(HASH->SR & HASH_SR_DCIS)) {
        }
        uint32_t k0 = HASH->HR[0], k1 = HASH->HR[1], k2 = HASH->HR[2], k3 = HASH->HR[3];

        /* 2) PRF(pub_seed, addr(km=1)) -> bitmask[0..15] */
        HASH->CR = HW_CR_SHA256_32B;
        HASH->DIN = 3U;
        HASH->DIN = p0; HASH->DIN = p1; HASH->DIN = p2; HASH->DIN = p3;
        HASH->DIN = a0; HASH->DIN = a1; HASH->DIN = a2; HASH->DIN = a3;
        HASH->DIN = a4; HASH->DIN = a5; HASH->DIN = a6; HASH->DIN = 1U;
        HASH->STR = HASH_STR_DCAL;
        while (!(HASH->SR & HASH_SR_DCIS)) {
        }
        uint32_t m0 = HASH->HR[0], m1 = HASH->HR[1], m2 = HASH->HR[2], m3 = HASH->HR[3];

        /* 3) PRF(pub_seed, addr(km=2)) -> bitmask[16..31] */
        HASH->CR = HW_CR_SHA256_32B;
        HASH->DIN = 3U;
        HASH->DIN = p0; HASH->DIN = p1; HASH->DIN = p2; HASH->DIN = p3;
        HASH->DIN = a0; HASH->DIN = a1; HASH->DIN = a2; HASH->DIN = a3;
        HASH->DIN = a4; HASH->DIN = a5; HASH->DIN = a6; HASH->DIN = 2U;
        HASH->STR = HASH_STR_DCAL;
        while (!(HASH->SR & HASH_SR_DCIS)) {
        }
        uint32_t n0 = HASH->HR[0], n1 = HASH->HR[1], n2 = HASH->HR[2], n3 = HASH->HR[3];

        /* 4) H(key, in ^ bitmask) (52B = 13 words, 1 block) */
        HASH->CR = HW_CR_SHA256_32B;
        HASH->DIN = 1U; /* XMSS_HASH_PADDING_H */
        HASH->DIN = k0; HASH->DIN = k1; HASH->DIN = k2; HASH->DIN = k3;
        HASH->DIN = load_be32(in +  0) ^ m0;
        HASH->DIN = load_be32(in +  4) ^ m1;
        HASH->DIN = load_be32(in +  8) ^ m2;
        HASH->DIN = load_be32(in + 12) ^ m3;
        HASH->DIN = load_be32(in + 16) ^ n0;
        HASH->DIN = load_be32(in + 20) ^ n1;
        HASH->DIN = load_be32(in + 24) ^ n2;
        HASH->DIN = load_be32(in + 28) ^ n3;
        HASH->STR = HASH_STR_DCAL;
        while (!(HASH->SR & HASH_SR_DCIS)) {
        }
        addr[7] = 2U;
        store_be32(out +  0, HASH->HR[0]);
        store_be32(out +  4, HASH->HR[1]);
        store_be32(out +  8, HASH->HR[2]);
        store_be32(out + 12, HASH->HR[3]);
        return;
    }
#endif
    (void)pub_seed; (void)addr; (void)in; (void)out;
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

    if (saved) {
        pq_set_hw_hash(true); /* ensure clock once */
    }

    pq_sha256_raw((const uint8_t *)"", 0, d_hw);
    if (memcmp(d_hw, exp_empty, 32) != 0) { return -1; }

    pq_sha256_raw((const uint8_t *)"abc", 3, d_hw);
    if (memcmp(d_hw, exp_abc, 32) != 0) { return -2; }

    /* SWAR digit-sum self-test against naive byte/2-bit sum */
    static const uint32_t swar_vecs[4][4] = {
        { 0x00000000U, 0x00000000U, 0x00000000U, 0x00000000U },
        { 0xFFFFFFFFU, 0xFFFFFFFFU, 0xFFFFFFFFU, 0xFFFFFFFFU },
        { 0xAAAAAAAAU, 0x55555555U, 0x12345678U, 0x9ABCDEF0U },
        { 0x03030303U, 0xC0C0C0C0U, 0x7F80FF01U, 0xDEADBEEFU },
    };
    for (int v = 0; v < 4; v++) {
        uint8_t b[16];
        for (int k = 0; k < 4; k++) { store_be32(b + k * 4, swar_vecs[v][k]); }
        uint32_t exp4 = 0, exp256 = 0;
        for (int i = 0; i < 16; i++) {
            exp256 += b[i];
            exp4 += ((b[i] >> 6) & 3U) + ((b[i] >> 4) & 3U) + ((b[i] >> 2) & 3U) + (b[i] & 3U);
        }
        if (swar_sum_w4(swar_vecs[v][0], swar_vecs[v][1], swar_vecs[v][2], swar_vecs[v][3]) != exp4) {
            return -3;
        }
        if (swar_sum_w256(swar_vecs[v][0], swar_vecs[v][1], swar_vecs[v][2], swar_vecs[v][3]) != exp256) {
            return -4;
        }
    }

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
        for (size_t off = 0; off < 2; off++) {
            pq_set_hw_hash(false);
            pq_sha256_raw(pat + off, l, d_sw);

            pq_set_hw_hash(saved);
            pq_sha256_raw(pat + off, l, d_hw);
            if (memcmp(d_sw, d_hw, 32) != 0) {
                pq_set_hw_hash(saved);
                return -10 - (int)t;
            }

            uint8_t d16[16];
            pq_sha256_raw_n(pat + off, l, d16, 16);
            if (memcmp(d_sw, d16, 16) != 0) {
                pq_set_hw_hash(saved);
                return -50 - (int)t;
            }
        }
    }

    /* Verify specialized SLH-DSA & SHRINCS register-level accelerators HW == SW */
    uint8_t pk_seed[16];
    memcpy(pk_seed, pat, 16);
    uint8_t adrs32[32], adrs32_sw[32];
    memcpy(adrs32, pat + 17, 32);
    memcpy(adrs32_sw, pat + 17, 32);

    /* SLH F, H, chain */
    pq_set_hw_hash(false); pq_slh_f(pk_seed, pat + 1, pat + 33, d_sw);
    pq_set_hw_hash(saved); pq_slh_f(pk_seed, pat + 1, pat + 33, d_hw);
    if (memcmp(d_sw, d_hw, 16) != 0) { return -101; }

    pq_set_hw_hash(false); pq_slh_h(pk_seed, pat + 1, pat + 33, pat + 50, d_sw);
    pq_set_hw_hash(saved); pq_slh_h(pk_seed, pat + 1, pat + 33, pat + 50, d_hw);
    if (memcmp(d_sw, d_hw, 16) != 0) { return -102; }

    pq_set_hw_hash(false); pq_slh_chain(pk_seed, pat + 1, 3, 7, pat + 33, d_sw);
    pq_set_hw_hash(saved); pq_slh_chain(pk_seed, pat + 1, 3, 7, pat + 33, d_hw);
    if (memcmp(d_sw, d_hw, 16) != 0) { return -103; }

    /* SHRINCS F, H, chain */
    pq_set_hw_hash(false); pq_shrincs_f(pk_seed, adrs32, pat + 50, d_sw);
    pq_set_hw_hash(saved); pq_shrincs_f(pk_seed, adrs32, pat + 50, d_hw);
    if (memcmp(d_sw, d_hw, 16) != 0) { return -104; }

    pq_set_hw_hash(false); pq_shrincs_h(pk_seed, adrs32, pat + 50, pat + 67, d_sw);
    pq_set_hw_hash(saved); pq_shrincs_h(pk_seed, adrs32, pat + 50, pat + 67, d_hw);
    if (memcmp(d_sw, d_hw, 16) != 0) { return -105; }

    pq_set_hw_hash(false); pq_shrincs_chain(pk_seed, adrs32_sw, 2, 11, pat + 50, d_sw);
    pq_set_hw_hash(saved); pq_shrincs_chain(pk_seed, adrs32,    2, 11, pat + 50, d_hw);
    if (memcmp(d_sw, d_hw, 16) != 0 || memcmp(adrs32_sw, adrs32, 32) != 0) { return -106; }

    /* prefix64_2 long payload (WOTS PK compression 560B & 1024B) */
    pq_set_hw_hash(false); pq_sha256_prefix64_2(pk_seed, pat + 1, 22, pat + 3, 560, d_sw, 16);
    pq_set_hw_hash(saved); pq_sha256_prefix64_2(pk_seed, pat + 1, 22, pat + 3, 560, d_hw, 16);
    if (memcmp(d_sw, d_hw, 16) != 0) { return -107; }

    pq_set_hw_hash(false); pq_sha256_prefix64_2(pk_seed, adrs32, 32, pat + 3, 1024, d_sw, 16);
    pq_set_hw_hash(saved); pq_sha256_prefix64_2(pk_seed, adrs32, 32, pat + 3, 1024, d_hw, 16);
    if (memcmp(d_sw, d_hw, 16) != 0) { return -108; }

    pq_set_hw_hash(saved);
    return 0;
}
