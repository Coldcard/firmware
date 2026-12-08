/*
 * modpqbench.c - MicroPython C module for Post-Quantum hash-based signature benchmarks
 *
 * Exposes all 5 Blockstream benchmark schemes:
 *   1. SLH-DSA-SHA2-128s  (7,856 B, stateless)
 *   2. SPHINCS+ 2^40      (5,776 B, stateless: h=45, d=5, hp=9, a=13, k=10, lg_w=4)
 *   3. UXMSS (SHRINCS-L)  (1,092+ B, stateful: w=4, L=64, swn=96 or swn=140)
 *   4. UXMSS (SHRINCS-B)  (324+ B, stateful: w=256, L=16, swn=2040)
 *   5. XMSS 2^10          (696 B, stateful: OID 0x000000ff, SHA2, h=10, w=16, n=16, WOTS+C)
 *
 * All large buffers (signatures, secret keys) are allocated on the MicroPython GC heap
 * via m_new()/m_del() to protect Coldcard's 16 KB C stack.
 */

#include <string.h>

#include "py/obj.h"
#include "py/runtime.h"

#include "pq_hash.h"
#include "shrincs_dual.h"
#include "slh_dsa/slh_dsa.h"
#include "slh_dsa/slh_param.h"
#include "xmss/params.h"
#include "xmss/xmss.h"
#include "xmss/xmss_core.h"

/* =========================================================================
 * Hardware HASH control & diagnostics
 * ========================================================================= */

STATIC mp_obj_t mod_pq_hw_hash_available(void) {
    return mp_obj_new_bool(pq_hw_hash_available());
}
STATIC MP_DEFINE_CONST_FUN_OBJ_0(mod_pq_hw_hash_available_obj, mod_pq_hw_hash_available);

STATIC mp_obj_t mod_pq_hw_hash(size_t n_args, const mp_obj_t *args) {
    if (n_args == 1) {
        pq_set_hw_hash(mp_obj_is_true(args[0]));
    }
    return mp_obj_new_bool(pq_hw_hash_enabled());
}
STATIC MP_DEFINE_CONST_FUN_OBJ_VAR_BETWEEN(mod_pq_hw_hash_obj, 0, 1, mod_pq_hw_hash);

STATIC mp_obj_t mod_pq_selftest(void) {
    int rc = pq_selftest_hash();
    return mp_obj_new_int(rc);
}
STATIC MP_DEFINE_CONST_FUN_OBJ_0(mod_pq_selftest_obj, mod_pq_selftest);

STATIC mp_obj_t mod_pq_dwt_enable(void) {
    pq_dwt_enable();
    return mp_const_none;
}
STATIC MP_DEFINE_CONST_FUN_OBJ_0(mod_pq_dwt_enable_obj, mod_pq_dwt_enable);

STATIC mp_obj_t mod_pq_dwt_cycles(void) {
    return mp_obj_new_int_from_uint(pq_dwt_cycles());
}
STATIC MP_DEFINE_CONST_FUN_OBJ_0(mod_pq_dwt_cycles_obj, mod_pq_dwt_cycles);

STATIC mp_obj_t mod_pq_sha256(mp_obj_t data_obj) {
    mp_buffer_info_t buf;
    mp_get_buffer_raise(data_obj, &buf, MP_BUFFER_READ);
    uint8_t digest[32];
    pq_sha256_raw((const uint8_t *)buf.buf, buf.len, digest);
    return mp_obj_new_bytes(digest, 32);
}
STATIC MP_DEFINE_CONST_FUN_OBJ_1(mod_pq_sha256_obj, mod_pq_sha256);

/* Micro-benchmark N SHA-256 calls of `msg_len` bytes; returns final digest. */
STATIC mp_obj_t mod_pq_sha256_bench(size_t n_args, const mp_obj_t *args) {
    mp_int_t iters_i = mp_obj_get_int(args[0]);
    if (iters_i <= 0 || (uint64_t)iters_i > UINT32_MAX) {
        mp_raise_ValueError(MP_ERROR_TEXT("1 <= iters <= 2^32-1"));
    }
    mp_int_t msg_len_i = (n_args >= 2) ? mp_obj_get_int(args[1]) : 112;
    if (msg_len_i < 0 || msg_len_i > 2048) {
        mp_raise_ValueError(MP_ERROR_TEXT("0 <= msg_len <= 2048"));
    }
    uint32_t iters = (uint32_t)iters_i;
    size_t msg_len = (size_t)msg_len_i;
    uint8_t *buf = m_new(uint8_t, msg_len > 32 ? msg_len : 32);
    memset(buf, 0x42, msg_len > 32 ? msg_len : 32);
    uint8_t digest[32] = {0};
    for (uint32_t i = 0; i < iters; i++) {
        pq_sha256_raw(buf, msg_len, digest);
        buf[0] ^= digest[0];
    }
    m_del(uint8_t, buf, msg_len > 32 ? msg_len : 32);
    return mp_obj_new_bytes(digest, 32);
}
STATIC MP_DEFINE_CONST_FUN_OBJ_VAR_BETWEEN(mod_pq_sha256_bench_obj, 1, 2, mod_pq_sha256_bench);

/* =========================================================================
 * 1 & 2. SLH-DSA-SHA2-128s & Reduced SPHINCS+ 2^40
 * ========================================================================= */

static void slh_make_param(slh_param_t *prm, bool is_standard) {
    *prm = slh_dsa_sha2_128s;
    if (!is_standard) {
        prm->alg_id = "SPHINCS+-2^40";
        prm->h = 45;
        prm->d = 5;
        prm->hp = 9;
        prm->a = 13;
        prm->k = 10;
        prm->lg_w = 4;
    }
}

/* slh_keygen(seed32[, is_standard=True]) -> (sk_64, pk_32) */
STATIC mp_obj_t mod_pq_slh_keygen(size_t n_args, const mp_obj_t *args) {
    mp_buffer_info_t seed_buf;
    mp_get_buffer_raise(args[0], &seed_buf, MP_BUFFER_READ);
    if (seed_buf.len != 32) {
        mp_raise_ValueError(MP_ERROR_TEXT("Expected 32-byte seed"));
    }
    bool is_standard = (n_args < 2) || mp_obj_is_true(args[1]);

    slh_param_t prm;
    slh_make_param(&prm, is_standard);

    uint8_t sha512_buf[64];
    pq_sha512_raw((const uint8_t *)seed_buf.buf, 32, sha512_buf);

    uint8_t sk[64];
    uint8_t pk[32];
    slh_keygen_internal(sk, pk, sha512_buf, sha512_buf + 16, sha512_buf + 32, &prm);
    pq_memzero(sha512_buf, sizeof(sha512_buf));

    mp_obj_t items[2] = {
        mp_obj_new_bytes(sk, sizeof(sk)),
        mp_obj_new_bytes(pk, sizeof(pk)),
    };
    pq_memzero(sk, sizeof(sk));
    return mp_obj_new_tuple(2, items);
}
STATIC MP_DEFINE_CONST_FUN_OBJ_VAR_BETWEEN(mod_pq_slh_keygen_obj, 1, 2, mod_pq_slh_keygen);

/* slh_sign(sk_64, msg[, is_standard=True]) -> sig_bytes */
STATIC mp_obj_t mod_pq_slh_sign(size_t n_args, const mp_obj_t *args) {
    mp_buffer_info_t sk_buf, msg_buf;
    mp_get_buffer_raise(args[0], &sk_buf, MP_BUFFER_READ);
    if (sk_buf.len != 64) {
        mp_raise_ValueError(MP_ERROR_TEXT("Expected 64-byte sk"));
    }
    mp_get_buffer_raise(args[1], &msg_buf, MP_BUFFER_READ);
    bool is_standard = (n_args < 3) || mp_obj_is_true(args[2]);

    slh_param_t prm;
    slh_make_param(&prm, is_standard);

    size_t sig_len = slh_sig_sz(&prm);
    uint8_t *sig = m_new(uint8_t, sig_len);

    size_t written = slh_sign(sig, (const uint8_t *)msg_buf.buf, msg_buf.len,
                              NULL, 0, (const uint8_t *)sk_buf.buf, NULL,
                              &prm, NULL, NULL);
    mp_obj_t sig_obj = mp_obj_new_bytes(sig, written);
    m_del(uint8_t, sig, sig_len);
    return sig_obj;
}
STATIC MP_DEFINE_CONST_FUN_OBJ_VAR_BETWEEN(mod_pq_slh_sign_obj, 2, 3, mod_pq_slh_sign);

/* slh_verify(pk_32, msg, sig[, is_standard=True]) -> bool */
STATIC mp_obj_t mod_pq_slh_verify(size_t n_args, const mp_obj_t *args) {
    mp_buffer_info_t pk_buf, msg_buf, sig_buf;
    mp_get_buffer_raise(args[0], &pk_buf, MP_BUFFER_READ);
    if (pk_buf.len != 32) {
        mp_raise_ValueError(MP_ERROR_TEXT("Expected 32-byte pk"));
    }
    mp_get_buffer_raise(args[1], &msg_buf, MP_BUFFER_READ);
    mp_get_buffer_raise(args[2], &sig_buf, MP_BUFFER_READ);
    bool is_standard = (n_args < 4) || mp_obj_is_true(args[3]);

    slh_param_t prm;
    slh_make_param(&prm, is_standard);

    int ok = slh_verify((const uint8_t *)msg_buf.buf, msg_buf.len,
                        (const uint8_t *)sig_buf.buf, sig_buf.len,
                        NULL, 0, (const uint8_t *)pk_buf.buf, &prm);
    return mp_obj_new_bool(ok == 1);
}
STATIC MP_DEFINE_CONST_FUN_OBJ_VAR_BETWEEN(mod_pq_slh_verify_obj, 3, 4, mod_pq_slh_verify);

/* =========================================================================
 * 3. UXMSS (SHRINCS-L: W=4, L=64, HSF=189, swn=96 or 140)
 * ========================================================================= */

/* shrincs_l_keygen(seed32) -> (sk_96, pk_32) */
STATIC mp_obj_t mod_pq_shrincs_l_keygen(mp_obj_t seed_obj) {
    mp_buffer_info_t seed_buf;
    mp_get_buffer_raise(seed_obj, &seed_buf, MP_BUFFER_READ);
    if (seed_buf.len != 32) {
        mp_raise_ValueError(MP_ERROR_TEXT("Expected 32-byte seed"));
    }
    uint8_t sk[PQ_SHRINCS_SK_LEN];
    uint8_t pk[PQ_SHRINCS_PK_LEN];
    shrincs_l_uxmss_keygen((const uint8_t *)seed_buf.buf, sk, pk);
    mp_obj_t items[2] = {
        mp_obj_new_bytes(sk, sizeof(sk)),
        mp_obj_new_bytes(pk, sizeof(pk)),
    };
    pq_memzero(sk, sizeof(sk));
    return mp_obj_new_tuple(2, items);
}
STATIC MP_DEFINE_CONST_FUN_OBJ_1(mod_pq_shrincs_l_keygen_obj, mod_pq_shrincs_l_keygen);

/* shrincs_l_sign(sk_96, q, msg[, swn=96]) -> (sig_bytes, new_q) */
STATIC mp_obj_t mod_pq_shrincs_l_sign(size_t n_args, const mp_obj_t *args) {
    mp_buffer_info_t sk_buf, msg_buf;
    mp_get_buffer_raise(args[0], &sk_buf, MP_BUFFER_READ);
    if (sk_buf.len != PQ_SHRINCS_SK_LEN) {
        mp_raise_ValueError(MP_ERROR_TEXT("Expected 96-byte sk"));
    }
    mp_int_t q_i = mp_obj_get_int(args[1]);
    if (q_i < 0 || q_i > (mp_int_t)PQ_SHRINCS_L_HSF) {
        mp_raise_ValueError(MP_ERROR_TEXT("State q out of range"));
    }
    uint32_t q = (uint32_t)q_i;
    mp_get_buffer_raise(args[2], &msg_buf, MP_BUFFER_READ);
    mp_int_t swn_i = (n_args >= 4) ? mp_obj_get_int(args[3]) : 96;
    if (swn_i != 96 && swn_i != 140) {
        mp_raise_ValueError(MP_ERROR_TEXT("Unsupported SHRINCS-L swn (expected 96 or 140)"));
    }
    uint32_t swn = (uint32_t)swn_i;

    size_t max_sig = PQ_SHRINCS_L_SF_SIG_LEN(q + 1);
    uint8_t *sig = m_new(uint8_t, max_sig);
    uint32_t sig_len = 0;

    uint32_t ok = shrincs_l_sign_stateful((const uint8_t *)sk_buf.buf, &q,
                                          (const uint8_t *)msg_buf.buf, (uint32_t)msg_buf.len,
                                          swn, sig, &sig_len);
    if (!ok) {
        m_del(uint8_t, sig, max_sig);
        mp_raise_ValueError(MP_ERROR_TEXT("SHRINCS-L sign failed"));
    }
    mp_obj_t sig_obj = mp_obj_new_bytes(sig, sig_len);
    m_del(uint8_t, sig, max_sig);

    mp_obj_t items[2] = { sig_obj, mp_obj_new_int_from_uint(q) };
    return mp_obj_new_tuple(2, items);
}
STATIC MP_DEFINE_CONST_FUN_OBJ_VAR_BETWEEN(mod_pq_shrincs_l_sign_obj, 3, 4, mod_pq_shrincs_l_sign);

/* shrincs_l_verify(pk_32, msg, sig[, swn=96]) -> bool */
STATIC mp_obj_t mod_pq_shrincs_l_verify(size_t n_args, const mp_obj_t *args) {
    mp_buffer_info_t pk_buf, msg_buf, sig_buf;
    mp_get_buffer_raise(args[0], &pk_buf, MP_BUFFER_READ);
    if (pk_buf.len != PQ_SHRINCS_PK_LEN) {
        mp_raise_ValueError(MP_ERROR_TEXT("Expected 32-byte pk"));
    }
    mp_get_buffer_raise(args[1], &msg_buf, MP_BUFFER_READ);
    mp_get_buffer_raise(args[2], &sig_buf, MP_BUFFER_READ);
    mp_int_t swn_i = (n_args >= 4) ? mp_obj_get_int(args[3]) : 96;
    if (swn_i != 96 && swn_i != 140) {
        mp_raise_ValueError(MP_ERROR_TEXT("Unsupported SHRINCS-L swn (expected 96 or 140)"));
    }
    uint32_t swn = (uint32_t)swn_i;

    uint32_t ok = shrincs_l_verify_stateful((const uint8_t *)pk_buf.buf,
                                            (const uint8_t *)msg_buf.buf, (uint32_t)msg_buf.len,
                                            (const uint8_t *)sig_buf.buf, (uint32_t)sig_buf.len,
                                            swn);
    return mp_obj_new_bool(ok != 0);
}
STATIC MP_DEFINE_CONST_FUN_OBJ_VAR_BETWEEN(mod_pq_shrincs_l_verify_obj, 3, 4, mod_pq_shrincs_l_verify);

/* =========================================================================
 * 4. UXMSS (SHRINCS-B: W=256, L=16, HSF=141, swn=2040)
 * ========================================================================= */

/* shrincs_b_keygen(seed32) -> (sk_96, pk_32) */
STATIC mp_obj_t mod_pq_shrincs_b_keygen(mp_obj_t seed_obj) {
    mp_buffer_info_t seed_buf;
    mp_get_buffer_raise(seed_obj, &seed_buf, MP_BUFFER_READ);
    if (seed_buf.len != 32) {
        mp_raise_ValueError(MP_ERROR_TEXT("Expected 32-byte seed"));
    }
    uint8_t sk[PQ_SHRINCS_SK_LEN];
    uint8_t pk[PQ_SHRINCS_PK_LEN];
    shrincs_b_uxmss_keygen((const uint8_t *)seed_buf.buf, sk, pk);
    mp_obj_t items[2] = {
        mp_obj_new_bytes(sk, sizeof(sk)),
        mp_obj_new_bytes(pk, sizeof(pk)),
    };
    pq_memzero(sk, sizeof(sk));
    return mp_obj_new_tuple(2, items);
}
STATIC MP_DEFINE_CONST_FUN_OBJ_1(mod_pq_shrincs_b_keygen_obj, mod_pq_shrincs_b_keygen);

/* shrincs_b_sign(sk_96, q, msg[, swn=2040]) -> (sig_bytes, new_q) */
STATIC mp_obj_t mod_pq_shrincs_b_sign(size_t n_args, const mp_obj_t *args) {
    mp_buffer_info_t sk_buf, msg_buf;
    mp_get_buffer_raise(args[0], &sk_buf, MP_BUFFER_READ);
    if (sk_buf.len != PQ_SHRINCS_SK_LEN) {
        mp_raise_ValueError(MP_ERROR_TEXT("Expected 96-byte sk"));
    }
    mp_int_t q_i = mp_obj_get_int(args[1]);
    if (q_i < 0 || q_i > (mp_int_t)PQ_SHRINCS_B_HSF) {
        mp_raise_ValueError(MP_ERROR_TEXT("State q out of range"));
    }
    uint32_t q = (uint32_t)q_i;
    mp_get_buffer_raise(args[2], &msg_buf, MP_BUFFER_READ);
    mp_int_t swn_i = (n_args >= 4) ? mp_obj_get_int(args[3]) : 2040;
    if (swn_i != 2040) {
        mp_raise_ValueError(MP_ERROR_TEXT("Unsupported SHRINCS-B swn (expected 2040)"));
    }
    uint32_t swn = (uint32_t)swn_i;

    size_t max_sig = PQ_SHRINCS_B_SF_SIG_LEN(q + 1);
    uint8_t *sig = m_new(uint8_t, max_sig);
    uint32_t sig_len = 0;

    uint32_t ok = shrincs_b_sign_stateful((const uint8_t *)sk_buf.buf, &q,
                                          (const uint8_t *)msg_buf.buf, (uint32_t)msg_buf.len,
                                          swn, sig, &sig_len);
    if (!ok) {
        m_del(uint8_t, sig, max_sig);
        mp_raise_ValueError(MP_ERROR_TEXT("SHRINCS-B sign failed"));
    }
    mp_obj_t sig_obj = mp_obj_new_bytes(sig, sig_len);
    m_del(uint8_t, sig, max_sig);

    mp_obj_t items[2] = { sig_obj, mp_obj_new_int_from_uint(q) };
    return mp_obj_new_tuple(2, items);
}
STATIC MP_DEFINE_CONST_FUN_OBJ_VAR_BETWEEN(mod_pq_shrincs_b_sign_obj, 3, 4, mod_pq_shrincs_b_sign);

/* shrincs_b_verify(pk_32, msg, sig[, swn=2040]) -> bool */
STATIC mp_obj_t mod_pq_shrincs_b_verify(size_t n_args, const mp_obj_t *args) {
    mp_buffer_info_t pk_buf, msg_buf, sig_buf;
    mp_get_buffer_raise(args[0], &pk_buf, MP_BUFFER_READ);
    if (pk_buf.len != PQ_SHRINCS_PK_LEN) {
        mp_raise_ValueError(MP_ERROR_TEXT("Expected 32-byte pk"));
    }
    mp_get_buffer_raise(args[1], &msg_buf, MP_BUFFER_READ);
    mp_get_buffer_raise(args[2], &sig_buf, MP_BUFFER_READ);
    mp_int_t swn_i = (n_args >= 4) ? mp_obj_get_int(args[3]) : 2040;
    if (swn_i != 2040) {
        mp_raise_ValueError(MP_ERROR_TEXT("Unsupported SHRINCS-B swn (expected 2040)"));
    }
    uint32_t swn = (uint32_t)swn_i;

    uint32_t ok = shrincs_b_verify_stateful((const uint8_t *)pk_buf.buf,
                                            (const uint8_t *)msg_buf.buf, (uint32_t)msg_buf.len,
                                            (const uint8_t *)sig_buf.buf, (uint32_t)sig_buf.len,
                                            swn);
    return mp_obj_new_bool(ok != 0);
}
STATIC MP_DEFINE_CONST_FUN_OBJ_VAR_BETWEEN(mod_pq_shrincs_b_verify_obj, 3, 4, mod_pq_shrincs_b_verify);

/* =========================================================================
 * 5. XMSS 2^10 (Blockstream OID 0x000000ff: SHA2, h=10, w=16, n=16, 696B sig)
 * ========================================================================= */

#define PQ_XMSS_DEFAULT_OID 0x000000ffU

/* xmss_keygen(seed32[, oid=0x000000ff]) -> (sk_bytes, pk_bytes) */
STATIC mp_obj_t mod_pq_xmss_keygen(size_t n_args, const mp_obj_t *args) {
    mp_buffer_info_t seed_buf;
    mp_get_buffer_raise(args[0], &seed_buf, MP_BUFFER_READ);
    if (seed_buf.len != 32) {
        mp_raise_ValueError(MP_ERROR_TEXT("Expected 32-byte seed"));
    }
    mp_int_t oid_i = (n_args >= 2) ? mp_obj_get_int(args[1]) : (mp_int_t)PQ_XMSS_DEFAULT_OID;
    if (oid_i != (mp_int_t)PQ_XMSS_DEFAULT_OID) {
        mp_raise_ValueError(MP_ERROR_TEXT("Only XMSS OID 0x000000ff is supported"));
    }
    uint32_t oid = PQ_XMSS_DEFAULT_OID;

    xmss_params params;
    if (xmss_parse_oid(&params, oid) != 0) {
        mp_raise_ValueError(MP_ERROR_TEXT("Invalid XMSS OID"));
    }

    uint8_t sha512_buf[64];
    pq_sha512_raw((const uint8_t *)seed_buf.buf, 32, sha512_buf);

    size_t sk_total = XMSS_OID_LEN + (size_t)params.sk_bytes;
    size_t pk_total = XMSS_OID_LEN + (size_t)params.pk_bytes;
    uint8_t *sk = m_new(uint8_t, sk_total);
    uint8_t *pk = m_new(uint8_t, pk_total);

    for (unsigned int i = 0; i < XMSS_OID_LEN; i++) {
        pk[XMSS_OID_LEN - i - 1] = (uint8_t)((oid >> (8 * i)) & 0xFFU);
        sk[XMSS_OID_LEN - i - 1] = (uint8_t)((oid >> (8 * i)) & 0xFFU);
    }

    xmssmt_core_seed_keypair(&params, pk + XMSS_OID_LEN, sk + XMSS_OID_LEN,
                             sha512_buf, NULL, NULL);
    pq_memzero(sha512_buf, sizeof(sha512_buf));

    mp_obj_t sk_obj = mp_obj_new_bytes(sk, sk_total);
    mp_obj_t pk_obj = mp_obj_new_bytes(pk, pk_total);

    pq_memzero(sk, sk_total);
    m_del(uint8_t, sk, sk_total);
    m_del(uint8_t, pk, pk_total);

    mp_obj_t items[2] = { sk_obj, pk_obj };
    return mp_obj_new_tuple(2, items);
}
STATIC MP_DEFINE_CONST_FUN_OBJ_VAR_BETWEEN(mod_pq_xmss_keygen_obj, 1, 2, mod_pq_xmss_keygen);

/* xmss_sign(sk_bytes, msg) -> (sig_bytes, updated_sk_bytes) */
STATIC mp_obj_t mod_pq_xmss_sign(mp_obj_t sk_obj_in, mp_obj_t msg_obj) {
    mp_buffer_info_t sk_buf, msg_buf;
    mp_get_buffer_raise(sk_obj_in, &sk_buf, MP_BUFFER_READ);
    mp_get_buffer_raise(msg_obj, &msg_buf, MP_BUFFER_READ);
    if (sk_buf.len < XMSS_OID_LEN) {
        mp_raise_ValueError(MP_ERROR_TEXT("Invalid XMSS sk"));
    }

    const uint8_t *sk_in = (const uint8_t *)sk_buf.buf;
    uint32_t oid = 0;
    for (unsigned int i = 0; i < XMSS_OID_LEN; i++) {
        oid |= (uint32_t)sk_in[XMSS_OID_LEN - i - 1] << (i * 8);
    }
    xmss_params params;
    if (oid != PQ_XMSS_DEFAULT_OID || xmss_parse_oid(&params, oid) != 0) {
        mp_raise_ValueError(MP_ERROR_TEXT("Unsupported OID in XMSS sk"));
    }
    if (sk_buf.len != XMSS_OID_LEN + (size_t)params.sk_bytes) {
        mp_raise_ValueError(MP_ERROR_TEXT("Invalid XMSS sk length"));
    }

    uint8_t *sk_copy = m_new(uint8_t, sk_buf.len);
    memcpy(sk_copy, sk_in, sk_buf.len);

    size_t sm_max = (size_t)params.sig_bytes + msg_buf.len;
    uint8_t *sm = m_new(uint8_t, sm_max);
    unsigned long long smlen = 0;

    int ret = xmss_core_sign(&params, sk_copy + XMSS_OID_LEN, sm, &smlen,
                             (const unsigned char *)msg_buf.buf, msg_buf.len,
                             NULL, NULL);
    if (ret != 0) {
        pq_memzero(sk_copy, sk_buf.len);
        m_del(uint8_t, sk_copy, sk_buf.len);
        m_del(uint8_t, sm, sm_max);
        mp_raise_ValueError(MP_ERROR_TEXT("XMSS sign failed"));
    }

    size_t sig_len = (size_t)smlen - msg_buf.len;
    mp_obj_t sig_obj = mp_obj_new_bytes(sm, sig_len);
    mp_obj_t updated_sk_obj = mp_obj_new_bytes(sk_copy, sk_buf.len);

    pq_memzero(sk_copy, sk_buf.len);
    m_del(uint8_t, sk_copy, sk_buf.len);
    m_del(uint8_t, sm, sm_max);

    mp_obj_t items[2] = { sig_obj, updated_sk_obj };
    return mp_obj_new_tuple(2, items);
}
STATIC MP_DEFINE_CONST_FUN_OBJ_2(mod_pq_xmss_sign_obj, mod_pq_xmss_sign);

/* xmss_verify(pk_bytes, msg, sig_bytes) -> bool */
STATIC mp_obj_t mod_pq_xmss_verify(mp_obj_t pk_obj, mp_obj_t msg_obj, mp_obj_t sig_obj) {
    mp_buffer_info_t pk_buf, msg_buf, sig_buf;
    mp_get_buffer_raise(pk_obj, &pk_buf, MP_BUFFER_READ);
    mp_get_buffer_raise(msg_obj, &msg_buf, MP_BUFFER_READ);
    mp_get_buffer_raise(sig_obj, &sig_buf, MP_BUFFER_READ);
    if (pk_buf.len < XMSS_OID_LEN) {
        mp_raise_ValueError(MP_ERROR_TEXT("Invalid XMSS pk"));
    }

    const uint8_t *pk_in = (const uint8_t *)pk_buf.buf;
    uint32_t oid = 0;
    for (unsigned int i = 0; i < XMSS_OID_LEN; i++) {
        oid |= (uint32_t)pk_in[XMSS_OID_LEN - i - 1] << (i * 8);
    }
    xmss_params params;
    if (oid != PQ_XMSS_DEFAULT_OID || xmss_parse_oid(&params, oid) != 0) {
        mp_raise_ValueError(MP_ERROR_TEXT("Unsupported OID in XMSS pk"));
    }
    if (pk_buf.len != XMSS_OID_LEN + (size_t)params.pk_bytes) {
        mp_raise_ValueError(MP_ERROR_TEXT("Invalid XMSS pk length"));
    }
    if (sig_buf.len != (size_t)params.sig_bytes) {
        return mp_const_false;
    }

    size_t sm_len = sig_buf.len + msg_buf.len;
    uint8_t *sm = m_new(uint8_t, sm_len);
    uint8_t *m_out = m_new(uint8_t, sm_len);
    memcpy(sm, sig_buf.buf, sig_buf.len);
    memcpy(sm + sig_buf.len, msg_buf.buf, msg_buf.len);

    unsigned long long mlen_out = 0;
    int ret = xmss_sign_open(m_out, &mlen_out, sm, sm_len, (const unsigned char *)pk_in);
    bool ok = (ret == 0) && ((size_t)mlen_out == msg_buf.len) &&
              (memcmp(m_out, msg_buf.buf, msg_buf.len) == 0);

    m_del(uint8_t, sm, sm_len);
    m_del(uint8_t, m_out, sm_len);
    return mp_obj_new_bool(ok);
}
STATIC MP_DEFINE_CONST_FUN_OBJ_3(mod_pq_xmss_verify_obj, mod_pq_xmss_verify);

/* =========================================================================
 * Module registration
 * ========================================================================= */

STATIC const mp_rom_map_elem_t pqbench_module_globals_table[] = {
    { MP_ROM_QSTR(MP_QSTR___name__),          MP_ROM_QSTR(MP_QSTR_pqbench) },
    { MP_ROM_QSTR(MP_QSTR_hw_hash_available), MP_ROM_PTR(&mod_pq_hw_hash_available_obj) },
    { MP_ROM_QSTR(MP_QSTR_hw_hash),           MP_ROM_PTR(&mod_pq_hw_hash_obj) },
    { MP_ROM_QSTR(MP_QSTR_selftest),          MP_ROM_PTR(&mod_pq_selftest_obj) },
    { MP_ROM_QSTR(MP_QSTR_dwt_enable),        MP_ROM_PTR(&mod_pq_dwt_enable_obj) },
    { MP_ROM_QSTR(MP_QSTR_dwt_cycles),        MP_ROM_PTR(&mod_pq_dwt_cycles_obj) },
    { MP_ROM_QSTR(MP_QSTR_sha256),            MP_ROM_PTR(&mod_pq_sha256_obj) },
    { MP_ROM_QSTR(MP_QSTR_sha256_bench),      MP_ROM_PTR(&mod_pq_sha256_bench_obj) },
    { MP_ROM_QSTR(MP_QSTR_slh_keygen),        MP_ROM_PTR(&mod_pq_slh_keygen_obj) },
    { MP_ROM_QSTR(MP_QSTR_slh_sign),          MP_ROM_PTR(&mod_pq_slh_sign_obj) },
    { MP_ROM_QSTR(MP_QSTR_slh_verify),        MP_ROM_PTR(&mod_pq_slh_verify_obj) },
    { MP_ROM_QSTR(MP_QSTR_shrincs_l_keygen),  MP_ROM_PTR(&mod_pq_shrincs_l_keygen_obj) },
    { MP_ROM_QSTR(MP_QSTR_shrincs_l_sign),    MP_ROM_PTR(&mod_pq_shrincs_l_sign_obj) },
    { MP_ROM_QSTR(MP_QSTR_shrincs_l_verify),  MP_ROM_PTR(&mod_pq_shrincs_l_verify_obj) },
    { MP_ROM_QSTR(MP_QSTR_shrincs_b_keygen),  MP_ROM_PTR(&mod_pq_shrincs_b_keygen_obj) },
    { MP_ROM_QSTR(MP_QSTR_shrincs_b_sign),    MP_ROM_PTR(&mod_pq_shrincs_b_sign_obj) },
    { MP_ROM_QSTR(MP_QSTR_shrincs_b_verify),  MP_ROM_PTR(&mod_pq_shrincs_b_verify_obj) },
    { MP_ROM_QSTR(MP_QSTR_xmss_keygen),       MP_ROM_PTR(&mod_pq_xmss_keygen_obj) },
    { MP_ROM_QSTR(MP_QSTR_xmss_sign),         MP_ROM_PTR(&mod_pq_xmss_sign_obj) },
    { MP_ROM_QSTR(MP_QSTR_xmss_verify),       MP_ROM_PTR(&mod_pq_xmss_verify_obj) },
};
STATIC MP_DEFINE_CONST_DICT(pqbench_module_globals, pqbench_module_globals_table);

const mp_obj_module_t pqbench_user_cmodule = {
    .base = { &mp_type_module },
    .globals = (mp_obj_dict_t *)&pqbench_module_globals,
};

#ifndef MODULE_PQBENCH_ENABLED
#define MODULE_PQBENCH_ENABLED 0
#endif

MP_REGISTER_MODULE(MP_QSTR_pqbench, pqbench_user_cmodule, MODULE_PQBENCH_ENABLED);
