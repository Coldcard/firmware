#ifndef PQBENCH_SHRINCS_DUAL_H
#define PQBENCH_SHRINCS_DUAL_H

#include <stddef.h>
#include <stdint.h>

#define PQ_SHRINCS_N       16U
#define PQ_SHRINCS_SK_LEN  (PQ_SHRINCS_N * 6U) /* 96 bytes */
#define PQ_SHRINCS_PK_LEN  (PQ_SHRINCS_N * 2U) /* 32 bytes */

/* SHRINCS-L: W=4, L=64, HSF=189, default SWN=140 (or 96 without overgrinding) */
#define PQ_SHRINCS_L_HSF            189U
#define PQ_SHRINCS_L_WOTS_SIGN_LEN  (32U + 4U + 64U * 16U)
#define PQ_SHRINCS_L_SF_SIG_LEN(q)  (16U + PQ_SHRINCS_L_WOTS_SIGN_LEN + ((q) > 189U ? 189U : (q)) * 16U)

/* SHRINCS-B: W=256, L=16, HSF=141, default SWN=2040 */
#define PQ_SHRINCS_B_HSF            141U
#define PQ_SHRINCS_B_WOTS_SIGN_LEN  (32U + 4U + 16U * 16U)
#define PQ_SHRINCS_B_SF_SIG_LEN(q)  (16U + PQ_SHRINCS_B_WOTS_SIGN_LEN + ((q) > 141U ? 141U : (q)) * 16U)

void shrincs_l_uxmss_keygen(const uint8_t seed32[32], uint8_t sk_out[PQ_SHRINCS_SK_LEN], uint8_t pk_out[PQ_SHRINCS_PK_LEN]);
uint32_t shrincs_l_sign_stateful(const uint8_t sk_in[PQ_SHRINCS_SK_LEN], uint32_t *q_inout,
                                 const uint8_t *msg, uint32_t msg_len, uint32_t swn,
                                 uint8_t *sig_out, uint32_t *sig_len_out);
uint32_t shrincs_l_verify_stateful(const uint8_t pk_in[PQ_SHRINCS_PK_LEN],
                                   const uint8_t *msg, uint32_t msg_len,
                                   const uint8_t *sig, uint32_t sig_len, uint32_t swn);

void shrincs_b_uxmss_keygen(const uint8_t seed32[32], uint8_t sk_out[PQ_SHRINCS_SK_LEN], uint8_t pk_out[PQ_SHRINCS_PK_LEN]);
uint32_t shrincs_b_sign_stateful(const uint8_t sk_in[PQ_SHRINCS_SK_LEN], uint32_t *q_inout,
                                 const uint8_t *msg, uint32_t msg_len, uint32_t swn,
                                 uint8_t *sig_out, uint32_t *sig_len_out);
uint32_t shrincs_b_verify_stateful(const uint8_t pk_in[PQ_SHRINCS_PK_LEN],
                                   const uint8_t *msg, uint32_t msg_len,
                                   const uint8_t *sig, uint32_t sig_len, uint32_t swn);

#endif
