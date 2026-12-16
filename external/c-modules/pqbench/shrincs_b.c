/*
 * shrincs_b.c - SHRINCS-B (W=256, L=16, HSF=141) compilation unit
 */
#define SHRINCS_B

#include <string.h>
#include "pq_hash.h"
#include "shrincs_dual.h"

/* Prefix internal symbols so SHRINCS-L and SHRINCS-B coexist cleanly */
#define setLayerAddress         sb_setLayerAddress
#define setTreeAddress          sb_setTreeAddress
#define setTypeAndClear         sb_setTypeAndClear
#define setKeyPairAddress       sb_setKeyPairAddress
#define setChainAddress         sb_setChainAddress
#define setHashAddress          sb_setHashAddress
#define setTreeHeight           sb_setTreeHeight
#define setTreeIndex            sb_setTreeIndex
#define sha256_add_to_ctx       sb_sha256_add_to_ctx
#define sha256_finalize         sb_sha256_finalize
#define sha256_finalize_32      sb_sha256_finalize_32
#define prf_msg                 sb_prf_msg
#define base_w                  sb_base_w
#define chain                   sb_chain
#define wots_pk_gen             sb_wots_pk_gen
#define wots_grind              sb_wots_grind
#define wots_digest             sb_wots_digest
#define wots_sign               sb_wots_sign
#define wots_pk_from_sig        sb_wots_pk_from_sig
#define uxmss_treehash          sb_uxmss_treehash
#define uxmss_root              sb_uxmss_root
#define uxmss_auth_path         sb_uxmss_auth_path
#define uxmss_pk_from_sig       sb_uxmss_pk_from_sig
#define uxmss_sign              sb_uxmss_sign
#define xmss_treehash           sb_xmss_treehash
#define xmss_root               sb_xmss_root
#define xmss_auth_path          sb_xmss_auth_path
#define xmss_pk_from_sig        sb_xmss_pk_from_sig
#define xmss_sign               sb_xmss_sign
#define extract_bits            sb_extract_bits
#define uint32_arr_have         sb_uint32_arr_have
#define pors_msg_to_indices     sb_pors_msg_to_indices
#define pors_octopus            sb_pors_octopus
#define pors_grind              sb_pors_grind
#define pors_sk_gen             sb_pors_sk_gen
#define pors_treehash           sb_pors_treehash
#define pors_auth_path          sb_pors_auth_path
#define pors_sign               sb_pors_sign
#define pors_pk_from_sig        sb_pors_pk_from_sig
#define generate_random_bytes   sb_generate_random_bytes
#define parse_idx               sb_parse_idx
#define shrincs_key_gen         sb_shrincs_key_gen
#define shrincs_restore         sb_shrincs_restore
#define shrincs_sign_stateful   sb_shrincs_sign_stateful
#define shrincs_sign_stateless  sb_shrincs_sign_stateless
#define shrincs_verify_stateful sb_shrincs_verify_stateful
#define shrincs_verify_stateless sb_shrincs_verify_stateless
#define shrincs_verify          sb_shrincs_verify

#include "shrincs/address.c"
#include "shrincs/hash.c"
#include "shrincs/wots_c.c"
#include "shrincs/uxmss.c"
#include "shrincs/xmss.c"
#include "shrincs/pors_fp.c"
#include "shrincs/shrincs.c"

void shrincs_b_uxmss_keygen(const uint8_t seed32[32], uint8_t sk_out[PQ_SHRINCS_SK_LEN], uint8_t pk_out[PQ_SHRINCS_PK_LEN]) {
    uint8_t sha512_buf[64];
    pq_sha512_raw(seed32, 32, sha512_buf);

    const uint8_t *sk_seed = sha512_buf;
    const uint8_t *sk_prf  = sha512_buf + N;
    const uint8_t *pk_seed = sha512_buf + 2 * N;

    uint8_t adrs[32] = {0};
    SHA256_CTX hash_ctx;
    sha256_Init(&hash_ctx);
    sha256_add_to_ctx(&hash_ctx, pk_seed, N);
    sha256_add_to_ctx(&hash_ctx, adrs, 32);
    sha256_add_to_ctx(&hash_ctx, adrs, 16);

    uint8_t pk_sf[N];
    uxmss_root(sk_seed, &hash_ctx, adrs, pk_sf);

    uint8_t pk_sl[N] = {0};
    setLayerAddress(adrs, 0);
    setTreeAddress(adrs, 0, 0);
    setTypeAndClear(adrs, ROOT);
    uint8_t pk_root[N];
    SHA256_CTX ctx = hash_ctx;
    sha256_add_to_ctx(&ctx, adrs, 32);
    sha256_add_to_ctx(&ctx, pk_sf, N);
    sha256_add_to_ctx(&ctx, pk_sl, N);
    sha256_finalize(&ctx, pk_root);

    memcpy(sk_out + 0 * N, sk_seed, N);
    memcpy(sk_out + 1 * N, sk_prf,  N);
    memcpy(sk_out + 2 * N, pk_sf,   N);
    memcpy(sk_out + 3 * N, pk_sl,   N);
    memcpy(sk_out + 4 * N, pk_seed, N);
    memcpy(sk_out + 5 * N, pk_root, N);

    memcpy(pk_out + 0 * N, pk_seed, N);
    memcpy(pk_out + 1 * N, pk_root, N);

    pq_memzero(sha512_buf, sizeof(sha512_buf));
}

uint32_t shrincs_b_sign_stateful(const uint8_t sk_in[PQ_SHRINCS_SK_LEN], uint32_t *q_inout,
                                 const uint8_t *msg, uint32_t msg_len, uint32_t swn,
                                 uint8_t *sig_out, uint32_t *sig_len_out) {
    SecretKey sk;
    memcpy(sk.seed,    sk_in + 0 * N, N);
    memcpy(sk.prf,     sk_in + 1 * N, N);
    memcpy(sk.sf,      sk_in + 2 * N, N);
    memcpy(sk.sl,      sk_in + 3 * N, N);
    memcpy(sk.pk.seed, sk_in + 4 * N, N);
    memcpy(sk.pk.root, sk_in + 5 * N, N);

    State st;
    st.q = *q_inout;
    st.valid = 1;

    uint32_t ok = shrincs_sign_stateful(msg, msg_len, &sk, &st, sig_out, swn, NULL, NULL);
    pq_memzero(&sk, sizeof(sk));
    if (!ok) {
        return 0;
    }
    *q_inout = st.q;
    *sig_len_out = PQ_SHRINCS_B_SF_SIG_LEN(st.q);
    return 1;
}

uint32_t shrincs_b_verify_stateful(const uint8_t pk_in[PQ_SHRINCS_PK_LEN],
                                   const uint8_t *msg, uint32_t msg_len,
                                   const uint8_t *sig, uint32_t sig_len, uint32_t swn) {
    PublicKey pk;
    memcpy(pk.seed, pk_in, N);
    memcpy(pk.root, pk_in + N, N);
    return shrincs_verify_stateful(msg, msg_len, sig, sig_len, &pk, swn);
}
