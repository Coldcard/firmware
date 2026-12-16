/* Compat shim for shrincs/ and xmss/ expecting trezor-crypto sha2.h */
#ifndef PQBENCH_COMPAT_SHA2_H
#define PQBENCH_COMPAT_SHA2_H

#include "../pq_hash.h"

typedef pq_sha256_ctx_t SHA256_CTX;

static inline void sha256_Init(SHA256_CTX *ctx) {
    pq_sha256_init(ctx);
}

static inline void sha256_Update(SHA256_CTX *ctx, const uint8_t *data, size_t len) {
    pq_sha256_update(ctx, data, len);
}

static inline void sha256_Final(SHA256_CTX *ctx, uint8_t digest[32]) {
    pq_sha256_final(ctx, digest);
}

static inline void sha256_Raw(const uint8_t *data, size_t len, uint8_t digest[32]) {
    pq_sha256_raw(data, len, digest);
}

static inline void sha512_Raw(const uint8_t *data, size_t len, uint8_t digest[64]) {
    pq_sha512_raw(data, len, digest);
}

#endif
