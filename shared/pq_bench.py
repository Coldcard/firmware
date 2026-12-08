# (c) Copyright 2026 by Coinkite Inc.
#
# pq_bench.py - REPL benchmark harness for Blockstream PQ hash-based signature schemes
#
# Quick start in Coldcard REPL:
#   import pq_bench
#   pq_bench.selftest()        # Verify HW SHA-256 == SW SHA-256 + crypto verify + raw hash speedup
#   pq_bench.run(iters=3)      # Benchmark all schemes with HW SHA-256 enabled
#   pq_bench.compare(iters=1)  # Side-by-side HW vs SW SHA-256 speedup comparison
#   pq_bench.run(iters=3, include_swn140=True)  # Include SHRINCS-L swn=140 overgrinding
#
import gc
import ngu
import ubinascii
import utime
import pqbench

SEED = bytes(range(32))
MSG = b"Blockstream PQ benchmark on Coldcard STM32L4S5"

# Reference KATs for seed=bytes(range(32)), msg=b"abc"
# SLH-DSA-SHA2-128s independently cross-verified against pure-Python NIST FIPS 205.
# All 5 schemes verified against x86_64 pure-SW reference C.
KATS = (
    ("SLH-DSA-SHA2-128s", 7856,
     "a9d71862a3e5746b571be3d187b0041057973f774c8375a324f25aedd76cfda4",
     "713651365c9654f04bb1f096b6358a47180eeb037f5318ea6ca2c70e41ab3959"),
    ("SPHINCS+ 2^40", 5776,
     "a9d71862a3e5746b571be3d187b004106bed6b8ebbe70ed6efab5be956ea316c",
     "b28e0dfeada432a3d99928a4993ff6f29d639fae85afa8eed16d0a37f9527fb2"),
    ("UXMSS SHRINCS-L (swn=96)", 1092,
     "a9d71862a3e5746b571be3d187b0041021d36305852d53f072a05b4409259c60",
     "fb34bb09681cd15986d1fc047f83f7921a6897a8ff2cfdb172de6e72860040ac"),
    ("UXMSS SHRINCS-B", 324,
     "a9d71862a3e5746b571be3d187b004102c0b1e2605b2aa55b70984ed7884e429",
     "2e463a1cf7223fc3c82f0286e812cdc9407d44f4fe3d864f7cd21dfc98c193b4"),
    ("XMSS 2^10", 696,
     "000000ffc6c032f1b6f26395698d8ebc20931bf3a9d71862a3e5746b571be3d187b00410",
     "2c66bb3718db5b37f66ffbc59cf849155366c223bbcc7878705949651e2320fb"),
)


def _hex(b):
    return ubinascii.hexlify(b).decode()


def _sha256_hex(b):
    return _hex(ngu.hash.sha256s(b))


def verify_kats(hw=True):
    """Verify ALL 5 schemes bit-for-bit against x86_64 & NIST FIPS 205 KATs."""
    pqbench.hw_hash(hw)
    used_hw = pqbench.hw_hash()
    mode = "HW" if used_hw else "SW"
    print("\n=== Verifying All 5 Schemes Against Reference KATs (%s) ===" % mode)
    seed = bytes(range(32))
    msg = b"abc"

    def check(idx, pk, sig, ok_primary, ok_sw):
        name, exp_len, exp_pk, exp_sigh = KATS[idx]
        got_pk = _hex(pk)
        got_sigh = _sha256_hex(sig)
        assert len(sig) == exp_len, "%s len %d != %d" % (name, len(sig), exp_len)
        assert got_pk == exp_pk, "%s PK mismatch: %s != %s" % (name, got_pk, exp_pk)
        assert got_sigh == exp_sigh, "%s SIG mismatch: %s != %s" % (name, got_sigh, exp_sigh)
        assert ok_primary and ok_sw, "%s verify failed (primary=%s, sw=%s)" % (name, ok_primary, ok_sw)
        if used_hw:
            suffix = "PK+SIG exact KAT match + HW/SW cross-verify"
        else:
            suffix = "PK+SIG exact KAT match (SW only; HW skipped)"
        print("  [PASS] %-24s (%4d B) %s" % (name, len(sig), suffix))

    # 1. SLH-DSA-SHA2-128s
    sk, pk = pqbench.slh_keygen(seed, True)
    sig = pqbench.slh_sign(sk, msg, True)
    ok1 = pqbench.slh_verify(pk, msg, sig, True)
    ok2 = ok1
    if used_hw:
        pqbench.hw_hash(False)
        ok2 = pqbench.slh_verify(pk, msg, sig, True)
        pqbench.hw_hash(True)
    check(0, pk, sig, ok1, ok2)

    # 2. SPHINCS+ 2^40
    sk, pk = pqbench.slh_keygen(seed, False)
    sig = pqbench.slh_sign(sk, msg, False)
    ok1 = pqbench.slh_verify(pk, msg, sig, False)
    ok2 = ok1
    if used_hw:
        pqbench.hw_hash(False)
        ok2 = pqbench.slh_verify(pk, msg, sig, False)
        pqbench.hw_hash(True)
    check(1, pk, sig, ok1, ok2)

    # 3. UXMSS SHRINCS-L (swn=96)
    sk, pk = pqbench.shrincs_l_keygen(seed)
    sig, q = pqbench.shrincs_l_sign(sk, 0, msg, 96)
    assert q == 1
    ok1 = pqbench.shrincs_l_verify(pk, msg, sig, 96)
    ok2 = ok1
    if used_hw:
        pqbench.hw_hash(False)
        ok2 = pqbench.shrincs_l_verify(pk, msg, sig, 96)
        pqbench.hw_hash(True)
    check(2, pk, sig, ok1, ok2)

    # 4. UXMSS SHRINCS-B
    sk, pk = pqbench.shrincs_b_keygen(seed)
    sig, q = pqbench.shrincs_b_sign(sk, 0, msg, 2040)
    assert q == 1
    ok1 = pqbench.shrincs_b_verify(pk, msg, sig, 2040)
    ok2 = ok1
    if used_hw:
        pqbench.hw_hash(False)
        ok2 = pqbench.shrincs_b_verify(pk, msg, sig, 2040)
        pqbench.hw_hash(True)
    check(3, pk, sig, ok1, ok2)

    # 5. XMSS 2^10
    sk, pk = pqbench.xmss_keygen(seed)
    sig, _ = pqbench.xmss_sign(sk, msg)
    ok1 = pqbench.xmss_verify(pk, msg, sig)
    ok2 = ok1
    if used_hw:
        pqbench.hw_hash(False)
        ok2 = pqbench.xmss_verify(pk, msg, sig)
        pqbench.hw_hash(True)
    check(4, pk, sig, ok1, ok2)

    print("=== ALL 5 REFERENCE KATs PASSED BIT-FOR-BIT ===")


def _fmt_ms(ms):
    if ms >= 1000:
        return "%.3f s" % (ms / 1000.0)
    return "%d ms" % ms


def _time_iters(label, fn, iters):
    times = []
    out = None
    for i in range(iters):
        gc.collect()
        t0 = utime.ticks_ms()
        out = fn(i)
        dt = utime.ticks_diff(utime.ticks_ms(), t0)
        times.append(dt)
        print("  [%d/%d] %-34s %s" % (i + 1, iters, label, _fmt_ms(dt)))
    avg = sum(times) / len(times)
    return avg, min(times), max(times), out


def raw_hash_bench(iters=10000, msg_len=112):
    print("\n=== Raw SHA-256 micro-benchmark (%d x %d B) ===" % (iters, msg_len))
    pqbench.dwt_enable()
    results = {}
    modes = [True, False] if pqbench.hw_hash_available() else [False]
    for hw in modes:
        pqbench.hw_hash(hw)
        gc.collect()
        c0 = pqbench.dwt_cycles()
        t0_ms = utime.ticks_ms()
        t0_us = utime.ticks_us()
        digest = pqbench.sha256_bench(iters, msg_len)
        dt_us = utime.ticks_diff(utime.ticks_us(), t0_us)
        dt_ms = utime.ticks_diff(utime.ticks_ms(), t0_ms)
        c1 = pqbench.dwt_cycles()
        cycles = (c1 - c0) & 0xFFFFFFFF
        tag = "HW" if hw else "SW"
        # Use ticks_us for sub-500s runs (30-bit ticks_us wraps at ~536.87s), else ticks_ms
        if dt_ms < 500000 and dt_us > 0:
            hps = (iters * 1000000.0) / dt_us
            elapsed_us = dt_us
        else:
            hps = (iters * 1000.0) / dt_ms if dt_ms > 0 else 0.0
            elapsed_us = dt_ms * 1000
        # 32-bit DWT->CYCCNT at 120 MHz wraps every 35.79 s; guard with ticks_ms
        if cycles and 0 <= dt_ms < 35000:
            cph_str = "%.1f cyc/hash" % (cycles / iters)
        elif cycles:
            cph_str = "n/a (DWT wrap)"
        else:
            cph_str = "0.0 cyc/hash"
        print("  %s: %d ms | %.0f H/s | %s | digest=%s" % (
            tag, dt_ms, hps, cph_str, ubinascii.hexlify(digest[:8]).decode()))
        results[tag] = (elapsed_us, digest)
    if "HW" in results and "SW" in results:
        assert results["HW"][1] == results["SW"][1], "HW/SW SHA-256 digest mismatch!"
        speedup = results["SW"][0] / results["HW"][0]
        print("  => HW SHA-256 speedup: %.2fx (bit-exact MATCH)" % speedup)
        pqbench.hw_hash(True)
    return results


def selftest(full=False):
    print("=== PQ Hardware & Crypto Self-Test ===")
    print("hw_hash_available=%s, hw_hash_enabled=%s, mem_free=%d" % (
        pqbench.hw_hash_available(), pqbench.hw_hash(), gc.mem_free()))

    hw_enabled = pqbench.hw_hash()
    rc = pqbench.selftest()
    assert rc == 0, "pqbench.selftest() failed with rc=%d" % rc
    if hw_enabled:
        print("  [PASS] SHA-256 HW vs SW edge-case & FIPS 180-4 vectors")
    elif pqbench.hw_hash_available():
        print("  [PASS] SHA-256 SW edge-case & FIPS 180-4 vectors (HW disabled)")
    else:
        print("  [PASS] SHA-256 SW edge-case & FIPS 180-4 vectors (no HW)")

    raw_hash_bench(iters=5000, msg_len=112)

    # Verify HW and SW produce identical keys & valid signatures on SHRINCS-L (fast)
    st_seed = _seed_i(0, 0x10)
    if pqbench.hw_hash_available():
        pqbench.hw_hash(False)
        sk_sw, pk_sw = pqbench.shrincs_l_keygen(st_seed)
        sig_sw, q_sw = pqbench.shrincs_l_sign(sk_sw, 0, MSG, 96)

        pqbench.hw_hash(True)
        sk_hw, pk_hw = pqbench.shrincs_l_keygen(st_seed)
        sig_hw, q_hw = pqbench.shrincs_l_sign(sk_hw, 0, MSG, 96)

        assert sk_sw == sk_hw and pk_sw == pk_hw, "SHRINCS-L keygen HW != SW!"
        assert sig_sw == sig_hw and q_sw == q_hw == 1, "SHRINCS-L sign HW != SW!"
        assert pqbench.shrincs_l_verify(pk_hw, MSG, sig_hw, 96), "SHRINCS-L verify failed!"
        print("  [PASS] SHRINCS-L (swn=96) HW == SW bit-exact & verified (%d B)" % len(sig_hw))

        # SLH-DSA keygen HW vs SW check
        pqbench.hw_hash(False)
        slh_sk_sw, slh_pk_sw = pqbench.slh_keygen(st_seed, False)
        pqbench.hw_hash(True)
        slh_sk_hw, slh_pk_hw = pqbench.slh_keygen(st_seed, False)
        assert slh_sk_sw == slh_sk_hw and slh_pk_sw == slh_pk_hw, "SLH-DSA keygen HW != SW!"
        print("  [PASS] SPHINCS+ 2^40 keygen HW == SW bit-exact")

        if full:
            slh_sig_hw = pqbench.slh_sign(slh_sk_hw, MSG, False)
            assert pqbench.slh_verify(slh_pk_hw, MSG, slh_sig_hw, False)
            pqbench.hw_hash(False)
            assert pqbench.slh_verify(slh_pk_sw, MSG, slh_sig_hw, False)
            pqbench.hw_hash(True)
            print("  [PASS] SPHINCS+ 2^40 sign & cross-verify (%d B)" % len(slh_sig_hw))
    else:
        sk, pk = pqbench.shrincs_l_keygen(st_seed)
        sig, q = pqbench.shrincs_l_sign(sk, 0, MSG, 96)
        assert len(sig) == 1092 and q == 1 and pqbench.shrincs_l_verify(pk, MSG, sig, 96)
        print("  [PASS] SHRINCS-L (swn=96) verified (%d B)" % len(sig))

    print("=== ALL SELFTESTS PASSED ===")


def _seed_i(i, domain=0):
    b = bytearray(SEED)
    b[0] = (b[0] ^ domain) & 0xFF
    b[1] = (b[1] + (i & 0xFF)) & 0xFF
    b[2] = (b[2] + ((i >> 8) & 0xFF)) & 0xFF
    return bytes(b)


def _msg_i(i):
    return MSG + bytes([i & 0xFF])


def _shrincs_sig_trials(sig):
    """Extract grinding trial count (ctr + 1) from stateful SHRINCS sig (sl[16] || r[32] || ctr[4])."""
    ctr = (sig[48] << 24) | (sig[49] << 16) | (sig[50] << 8) | sig[51]
    return ctr + 1


def _bench_swn140_core(iters):
    """Shared deterministic SHRINCS-L (swn=140) workload with fresh leaf-0 key per sample."""
    times = []
    trials_list = []
    sig_len = 0
    for i in range(iters):
        gc.collect()
        sk, pk = pqbench.shrincs_l_keygen(_seed_i(i, 0x30))
        m = _msg_i(i)
        t0 = utime.ticks_ms()
        sig, q = pqbench.shrincs_l_sign(sk, 0, m, 140)
        dt = utime.ticks_diff(utime.ticks_ms(), t0)
        assert q == 1 and pqbench.shrincs_l_verify(pk, m, sig, 140), "swn=140 verify failed!"
        sig_len = len(sig)
        trials = _shrincs_sig_trials(sig)
        times.append(dt)
        trials_list.append(trials)
        avg = sum(times) / len(times)
        tot_ms = sum(times)
        tps = (sum(trials_list) * 1000.0 / tot_ms) if tot_ms > 0 else 0.0
        print("  [%3d/%d] %8s | %7.2fM trials | avg: %8s (%.0f trials/s)" % (
            i + 1, iters, _fmt_ms(dt), trials / 1000000.0, _fmt_ms(avg), tps))
    avg = sum(times) / len(times)
    tot_ms = sum(times)
    tot_trials = sum(trials_list)
    tps = (tot_trials * 1000.0 / tot_ms) if tot_ms > 0 else 0.0
    print("  => avg=%s  min=%s  max=%s  avg_trials=%.2fM  rate=%.0f trials/s" % (
        _fmt_ms(avg), _fmt_ms(min(times)), _fmt_ms(max(times)),
        (tot_trials / len(trials_list)) / 1000000.0, tps))
    return avg, sig_len, times


def run(iters=3, hw=True, include_swn140=False, include_xmss=True, include_shrincs_b=True):
    """
    Run Blockstream's PQ signature benchmark suite.
    """
    pqbench.hw_hash(hw)
    mode = "HW SHA-256" if pqbench.hw_hash() else "SW SHA-256"
    print("\n========================================================")
    print("  Coldcard PQ Benchmark | mode=%s | iters=%d" % (mode, iters))
    print("  mem_free=%d bytes" % gc.mem_free())
    print("========================================================")

    rows = []

    def record(name, sig_len, kg_ms, sg_ms):
        rows.append((name, sig_len, kg_ms, sg_ms))

    # 1. UXMSS (SHRINCS-L, swn=96) -- fresh deterministic leaf-0 key per sample (no OTS reuse)
    print("\n[1/5] UXMSS (SHRINCS-L, swn=96)")
    keys_l = []
    def _kg_l(i):
        kp = pqbench.shrincs_l_keygen(_seed_i(i, 0x20))
        keys_l.append(kp)
        return kp
    kg_avg, _, _, _ = _time_iters("SHRINCS-L KeyGen", _kg_l, iters)
    sg_avg, _, _, (sig_l, q_l) = _time_iters(
        "SHRINCS-L SigGen (swn=96)", lambda i: pqbench.shrincs_l_sign(keys_l[i][0], 0, _msg_i(i), 96), iters)
    assert q_l == 1 and pqbench.shrincs_l_verify(keys_l[-1][1], _msg_i(iters - 1), sig_l, 96), "SHRINCS-L verify failed!"
    record("UXMSS SHRINCS-L (swn=96)", len(sig_l), kg_avg, sg_avg)
    keys_l = None

    # 1b. UXMSS (SHRINCS-L, swn=140 overgrinding) -- shared workload with swn140_bench()
    if include_swn140:
        print("\n[1b/5] UXMSS (SHRINCS-L, swn=140 overgrinding)")
        sg140_avg, sig140_len, _ = _bench_swn140_core(iters)
        record("UXMSS SHRINCS-L (swn=140)", sig140_len, kg_avg, sg140_avg)

    # 2. UXMSS (SHRINCS-B, swn=2040) -- fresh deterministic leaf-0 key per sample (no OTS reuse)
    if include_shrincs_b:
        print("\n[2/5] UXMSS (SHRINCS-B, w=256)")
        keys_b = []
        def _kg_b(i):
            kp = pqbench.shrincs_b_keygen(_seed_i(i, 0x40))
            keys_b.append(kp)
            return kp
        kg_avg, _, _, _ = _time_iters("SHRINCS-B KeyGen", _kg_b, iters)
        sg_avg, _, _, (sig_b, q_b) = _time_iters(
            "SHRINCS-B SigGen", lambda i: pqbench.shrincs_b_sign(keys_b[i][0], 0, _msg_i(i), 2040), iters)
        assert q_b == 1 and pqbench.shrincs_b_verify(keys_b[-1][1], _msg_i(iters - 1), sig_b, 2040), "SHRINCS-B verify failed!"
        record("UXMSS SHRINCS-B", len(sig_b), kg_avg, sg_avg)
        keys_b = None

    # 3. SPHINCS+ 2^40 (reduced SLH-DSA)
    print("\n[3/5] SPHINCS+ 2^40 (reduced SLH-DSA)")
    kg_avg, _, _, (sk_40, pk_40) = _time_iters(
        "SPHINCS+ 2^40 KeyGen", lambda i: pqbench.slh_keygen(_seed_i(i, 0x50), False), iters)
    sg_avg, _, _, sig_40 = _time_iters(
        "SPHINCS+ 2^40 SigGen", lambda i: pqbench.slh_sign(sk_40, _msg_i(i), False), iters)
    assert pqbench.slh_verify(pk_40, _msg_i(iters - 1), sig_40, False), "SPHINCS+ 2^40 verify failed!"
    record("SPHINCS+ 2^40", len(sig_40), kg_avg, sg_avg)

    # 4. SLH-DSA-SHA2-128s (FIPS 205)
    print("\n[4/5] SLH-DSA-SHA2-128s (FIPS 205)")
    kg_avg, _, _, (sk_128, pk_128) = _time_iters(
        "SLH-DSA-128s KeyGen", lambda i: pqbench.slh_keygen(_seed_i(i, 0x60), True), iters)
    sg_avg, _, _, sig_128 = _time_iters(
        "SLH-DSA-128s SigGen", lambda i: pqbench.slh_sign(sk_128, _msg_i(i), True), iters)
    assert pqbench.slh_verify(pk_128, _msg_i(iters - 1), sig_128, True), "SLH-DSA-128s verify failed!"
    record("SLH-DSA-SHA2-128s", len(sig_128), kg_avg, sg_avg)

    # 5. XMSS 2^10 (OID 0x000000ff, 696 B) -- advance returned sk state on each signature
    if include_xmss:
        print("\n[5/5] XMSS 2^10 (OID 0x000000ff)")
        kg_avg, _, _, (sk_x, pk_x) = _time_iters(
            "XMSS 2^10 KeyGen", lambda i: pqbench.xmss_keygen(_seed_i(i, 0x70)), iters)
        xmss_state = [sk_x]
        def _sg_x(i):
            sig, next_sk = pqbench.xmss_sign(xmss_state[0], _msg_i(i))
            xmss_state[0] = next_sk
            return sig
        sg_avg, _, _, sig_x = _time_iters("XMSS 2^10 SigGen", _sg_x, iters)
        assert pqbench.xmss_verify(pk_x, _msg_i(iters - 1), sig_x), "XMSS verify failed!"
        record("XMSS 2^10", len(sig_x), kg_avg, sg_avg)

    # Print summary table
    print("\n==================================================================")
    print("  SUMMARY (%s, %d iter avg)" % (mode, iters))
    print("==================================================================")
    print("  %-26s %7s  %11s  %11s" % ("Scheme", "SigLen", "KeyGen", "SigGen"))
    print("  " + "-" * 62)
    for name, slen, kg, sg in rows:
        print("  %-26s %5d B  %11s  %11s" % (name, slen, _fmt_ms(kg), _fmt_ms(sg)))
    print("==================================================================")
    return rows


def compare(iters=1, include_xmss=True, include_shrincs_b=True):
    """Run HW SHA-256 vs SW SHA-256 side-by-side and print speedup factors."""
    if not pqbench.hw_hash_available():
        print("HW HASH not available on this platform; running SW only.")
        return run(iters=iters, hw=False, include_xmss=include_xmss, include_shrincs_b=include_shrincs_b)

    hw_rows = run(iters=iters, hw=True, include_swn140=False,
                  include_xmss=include_xmss, include_shrincs_b=include_shrincs_b)
    sw_rows = run(iters=iters, hw=False, include_swn140=False,
                  include_xmss=include_xmss, include_shrincs_b=include_shrincs_b)
    pqbench.hw_hash(True)

    print("\n============================================================================")
    print("  HW vs SW SHA-256 SPEEDUP (%d iter avg)" % iters)
    print("============================================================================")
    print("  %-24s %9s %9s %7s | %9s %9s %7s" % (
        "Scheme", "KG(HW)", "KG(SW)", "KG x", "SG(HW)", "SG(SW)", "SG x"))
    print("  " + "-" * 74)
    for (name, _, hkg, hsg), (_, _, skg, ssg) in zip(hw_rows, sw_rows):
        kg_x = (skg / hkg) if hkg > 0 else 0.0
        sg_x = (ssg / hsg) if hsg > 0 else 0.0
        print("  %-24s %9s %9s %6.2fx | %9s %9s %6.2fx" % (
            name, _fmt_ms(hkg), _fmt_ms(skg), kg_x, _fmt_ms(hsg), _fmt_ms(ssg), sg_x))
    print("============================================================================")


def swn140_bench(iters=10, hw=True):
    """Benchmark SHRINCS-L (swn=140 overgrinding) standalone over `iters` fresh leaf-0 keys/messages."""
    pqbench.hw_hash(hw)
    mode = "HW SHA-256" if pqbench.hw_hash() else "SW SHA-256"
    print("\n=== SHRINCS-L (swn=140) Benchmark (%s, %d iters) ===" % (mode, iters))
    _, _, times = _bench_swn140_core(iters)
    return times
