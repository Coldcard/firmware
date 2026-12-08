/*
 * pq_hash.h - Unified SHA-256 (STM32L4S5 HW HASH + Cifra SW), SHA-512, RNG, zeroize
 */
#ifndef PQBENCH_PQ_HASH_H
#define PQBENCH_PQ_HASH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "cifra/sha2.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Runtime hardware HASH peripheral toggle (STM32L4S5 only; always false on Unix). */
bool pq_hw_hash_available(void);
bool pq_hw_hash_enabled(void);
bool pq_set_hw_hash(bool enable);

/* Single-shot SHA-256 (uses STM32 HW HASH when enabled, else Cifra SW). */
void pq_sha256_raw_n(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_len);
void pq_sha256_raw(const uint8_t *in, size_t in_len, uint8_t out[32]);

/*
 * Fast scatter-gather SHA-256 over:
 *   pk_seed[16] || 0x00*48 || a[a_len] || b[b_len] [|| c[c_len]]
 * Zero heap allocation, zero extra large copy; streams directly to STM32 HASH->DIN
 * when HW hash is enabled.
 */
void pq_sha256_prefix64_2(const uint8_t pk_seed[16],
                          const uint8_t *a, size_t a_len,
                          const uint8_t *b, size_t b_len,
                          uint8_t *out, size_t out_len);

void pq_sha256_prefix64_3(const uint8_t pk_seed[16],
                          const uint8_t *a, size_t a_len,
                          const uint8_t *b, size_t b_len,
                          const uint8_t *c, size_t c_len,
                          uint8_t *out, size_t out_len);

/*
 * Clonable incremental SHA-256 context for SHRINCS.
 * - In HW mode: buffers up to 128 bytes inline so struct copy (`ctx = *hash_ctx`)
 *   is trivial and `final()` runs in a single bare-metal STM32 HASH call.
 *   Automatically spills to Cifra SW if a message exceeds 128 bytes.
 * - In SW mode: uses Cifra `cf_sha256_context` directly (preserving 64B midstate).
 */
typedef struct {
    cf_sha256_context sw;
    uint8_t buf[160];
    uint16_t buf_len;
    uint8_t use_hw;   /* 1 = HW buffering mode, 0 = Cifra SW mode */
    uint8_t pad;
} pq_sha256_ctx_t;

void pq_sha256_init(pq_sha256_ctx_t *ctx);
void pq_sha256_update(pq_sha256_ctx_t *ctx, const uint8_t *data, size_t len);
void pq_sha256_final_n(pq_sha256_ctx_t *ctx, uint8_t *out, size_t out_len);
void pq_sha256_final(pq_sha256_ctx_t *ctx, uint8_t out[32]);

/* Single-shot SHA-512 (Cifra SW). */
void pq_sha512_raw(const uint8_t *in, size_t in_len, uint8_t out[64]);

/* Non-elided secret zeroization & Coldcard TRNG wrapper. */
void pq_memzero(void *ptr, size_t len);
void pq_random_bytes(uint8_t *dst, size_t len);

/* Self-test: returns 0 on success, non-zero error code on failure. */
int pq_selftest_hash(void);

/* Microsecond/cycle helpers (DWT->CYCCNT on STM32, 0 on Unix). */
void pq_dwt_enable(void);
uint32_t pq_dwt_cycles(void);

#ifdef __cplusplus
}
#endif

#endif /* PQBENCH_PQ_HASH_H */
