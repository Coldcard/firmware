/*
 * shrincs_l.c - SHRINCS-L (W=4, L=64, HSF=189) compilation unit
 */
#define SHRINCS_L

#include <string.h>
#include "pq_hash.h"
#include "shrincs_dual.h"

/* Prefix internal symbols so SHRINCS-L and SHRINCS-B coexist cleanly */
#define setLayerAddress         sl_setLayerAddress
#define setTreeAddress          sl_setTreeAddress
#define setTypeAndClear         sl_setTypeAndClear
#define setKeyPairAddress       sl_setKeyPairAddress
#define setChainAddress         sl_setChainAddress
#define setHashAddress          sl_setHashAddress
#define setTreeHeight           sl_setTreeHeight
#define setTreeIndex            sl_setTreeIndex
#define sha256_add_to_ctx       sl_sha256_add_to_ctx
#define sha256_finalize         sl_sha256_finalize
#define sha256_finalize_32      sl_sha256_finalize_32
#define prf_msg                 sl_prf_msg
#define base_w                  sl_base_w
#define chain                   sl_chain
#define wots_pk_gen             sl_wots_pk_gen
#define wots_grind              sl_wots_grind
#define wots_digest             sl_wots_digest
#define wots_sign               sl_wots_sign
#define wots_pk_from_sig        sl_wots_pk_from_sig
#define uxmss_treehash          sl_uxmss_treehash
#define uxmss_root              sl_uxmss_root
#define uxmss_auth_path         sl_uxmss_auth_path
#define uxmss_pk_from_sig       sl_uxmss_pk_from_sig
#define uxmss_sign              sl_uxmss_sign
#define xmss_treehash           sl_xmss_treehash
#define xmss_root               sl_xmss_root
#define xmss_auth_path          sl_xmss_auth_path
#define xmss_pk_from_sig        sl_xmss_pk_from_sig
#define xmss_sign               sl_xmss_sign
#define extract_bits            sl_extract_bits
#define uint32_arr_have         sl_uint32_arr_have
#define pors_msg_to_indices     sl_pors_msg_to_indices
#define pors_octopus            sl_pors_octopus
#define pors_grind              sl_pors_grind
#define pors_sk_gen             sl_pors_sk_gen
#define pors_treehash           sl_pors_treehash
#define pors_auth_path          sl_pors_auth_path
#define pors_sign               sl_pors_sign
#define pors_pk_from_sig        sl_pors_pk_from_sig
#define generate_random_bytes   sl_generate_random_bytes
#define parse_idx               sl_parse_idx
#define shrincs_key_gen         sl_shrincs_key_gen
#define shrincs_restore         sl_shrincs_restore
#define shrincs_sign_stateful   sl_shrincs_sign_stateful
#define shrincs_sign_stateless  sl_shrincs_sign_stateless
#define shrincs_verify_stateful sl_shrincs_verify_stateful
#define shrincs_verify_stateless sl_shrincs_verify_stateless
#define shrincs_verify          sl_shrincs_verify

#include "shrincs/address.c"
#include "shrincs/hash.c"
#include "shrincs/wots_c.c"
#include "shrincs/uxmss.c"
#include "shrincs/xmss.c"
#include "shrincs/pors_fp.c"
#include "shrincs/shrincs.c"

void shrincs_l_uxmss_keygen(const uint8_t seed32[32], uint8_t sk_out[PQ_SHRINCS_SK_LEN], uint8_t pk_out[PQ_SHRINCS_PK_LEN]) {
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

uint32_t shrincs_l_sign_stateful(const uint8_t sk_in[PQ_SHRINCS_SK_LEN], uint32_t *q_inout,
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
    *sig_len_out = PQ_SHRINCS_L_SF_SIG_LEN(st.q);
    return 1;
}

uint32_t shrincs_l_verify_stateful(const uint8_t pk_in[PQ_SHRINCS_PK_LEN],
                                   const uint8_t *msg, uint32_t msg_len,
                                   const uint8_t *sig, uint32_t sig_len, uint32_t swn) {
    PublicKey pk;
    memcpy(pk.seed, pk_in, N);
    memcpy(pk.root, pk_in + N, N);
    return shrincs_verify_stateful(msg, msg_len, sig, sig_len, &pk, swn);
}
