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
import ubinascii
import utime
import pqbench

SEED = bytes(range(32))
MSG = b"Blockstream PQ benchmark on Coldcard STM32L4S5"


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
        t0 = utime.ticks_us()
        digest = pqbench.sha256_bench(iters, msg_len)
        dt_us = utime.ticks_diff(utime.ticks_us(), t0)
        c1 = pqbench.dwt_cycles()
        cycles = (c1 - c0) & 0xFFFFFFFF
        tag = "HW" if hw else "SW"
        hps = (iters * 1000000.0) / dt_us if dt_us > 0 else 0.0
        cph = (cycles / iters) if cycles else 0.0
        print("  %s: %d ms | %.0f H/s | %.1f cyc/hash | digest=%s" % (
            tag, dt_us // 1000, hps, cph, ubinascii.hexlify(digest[:8]).decode()))
        results[tag] = (dt_us, digest)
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

    rc = pqbench.selftest()
    assert rc == 0, "pqbench.selftest() failed with rc=%d" % rc
    print("  [PASS] SHA-256 HW vs SW edge-case & FIPS 180-4 vectors")

    raw_hash_bench(iters=5000, msg_len=112)

    # Verify HW and SW produce identical keys & valid signatures on SHRINCS-L (fast)
    if pqbench.hw_hash_available():
        pqbench.hw_hash(False)
        sk_sw, pk_sw = pqbench.shrincs_l_keygen(SEED)
        sig_sw, q_sw = pqbench.shrincs_l_sign(sk_sw, 0, MSG, 96)

        pqbench.hw_hash(True)
        sk_hw, pk_hw = pqbench.shrincs_l_keygen(SEED)
        sig_hw, q_hw = pqbench.shrincs_l_sign(sk_hw, 0, MSG, 96)

        assert sk_sw == sk_hw and pk_sw == pk_hw, "SHRINCS-L keygen HW != SW!"
        assert sig_sw == sig_hw and q_sw == q_hw == 1, "SHRINCS-L sign HW != SW!"
        assert pqbench.shrincs_l_verify(pk_hw, MSG, sig_hw, 96), "SHRINCS-L verify failed!"
        print("  [PASS] SHRINCS-L (swn=96) HW == SW bit-exact & verified (%d B)" % len(sig_hw))

        # SLH-DSA keygen HW vs SW check
        pqbench.hw_hash(False)
        slh_sk_sw, slh_pk_sw = pqbench.slh_keygen(SEED, False)
        pqbench.hw_hash(True)
        slh_sk_hw, slh_pk_hw = pqbench.slh_keygen(SEED, False)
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
        sk, pk = pqbench.shrincs_l_keygen(SEED)
        sig, q = pqbench.shrincs_l_sign(sk, 0, MSG, 96)
        assert len(sig) == 1092 and q == 1 and pqbench.shrincs_l_verify(pk, MSG, sig, 96)
        print("  [PASS] SHRINCS-L (swn=96) verified (%d B)" % len(sig))

    print("=== ALL SELFTESTS PASSED ===")


def _seed_i(i):
    return bytes([(b + i) & 0xFF for b in SEED])


def _msg_i(i):
    return MSG + bytes([i & 0xFF])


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

    # 1. UXMSS (SHRINCS-L, swn=96) -- fastest first!
    print("\n[1/5] UXMSS (SHRINCS-L, swn=96)")
    kg_avg, _, _, (sk_l, pk_l) = _time_iters(
        "SHRINCS-L KeyGen", lambda i: pqbench.shrincs_l_keygen(_seed_i(i)), iters)
    sg_avg, _, _, (sig_l, q_l) = _time_iters(
        "SHRINCS-L SigGen (swn=96)", lambda i: pqbench.shrincs_l_sign(sk_l, 0, _msg_i(i), 96), iters)
    assert pqbench.shrincs_l_verify(pk_l, _msg_i(iters - 1), sig_l, 96), "SHRINCS-L verify failed!"
    record("UXMSS SHRINCS-L (swn=96)", len(sig_l), kg_avg, sg_avg)

    # 1b. UXMSS (SHRINCS-L, swn=140 overgrinding) -- optional (slow)
    if include_swn140:
        print("\n[1b/5] UXMSS (SHRINCS-L, swn=140 overgrinding)")
        sg140_avg, _, _, (sig_l140, _) = _time_iters(
            "SHRINCS-L SigGen (swn=140)", lambda i: pqbench.shrincs_l_sign(sk_l, 0, _msg_i(i), 140), iters)
        assert pqbench.shrincs_l_verify(pk_l, _msg_i(iters - 1), sig_l140, 140), "SHRINCS-L 140 verify failed!"
        record("UXMSS SHRINCS-L (swn=140)", len(sig_l140), kg_avg, sg140_avg)

    # 2. UXMSS (SHRINCS-B, swn=2040)
    if include_shrincs_b:
        print("\n[2/5] UXMSS (SHRINCS-B, w=256)")
        kg_avg, _, _, (sk_b, pk_b) = _time_iters(
            "SHRINCS-B KeyGen", lambda i: pqbench.shrincs_b_keygen(_seed_i(i)), iters)
        sg_avg, _, _, (sig_b, _) = _time_iters(
            "SHRINCS-B SigGen", lambda i: pqbench.shrincs_b_sign(sk_b, 0, _msg_i(i), 2040), iters)
        assert pqbench.shrincs_b_verify(pk_b, _msg_i(iters - 1), sig_b, 2040), "SHRINCS-B verify failed!"
        record("UXMSS SHRINCS-B", len(sig_b), kg_avg, sg_avg)

    # 3. SPHINCS+ 2^40 (reduced SLH-DSA)
    print("\n[3/5] SPHINCS+ 2^40 (reduced SLH-DSA)")
    kg_avg, _, _, (sk_40, pk_40) = _time_iters(
        "SPHINCS+ 2^40 KeyGen", lambda i: pqbench.slh_keygen(_seed_i(i), False), iters)
    sg_avg, _, _, sig_40 = _time_iters(
        "SPHINCS+ 2^40 SigGen", lambda i: pqbench.slh_sign(sk_40, _msg_i(i), False), iters)
    assert pqbench.slh_verify(pk_40, _msg_i(iters - 1), sig_40, False), "SPHINCS+ 2^40 verify failed!"
    record("SPHINCS+ 2^40", len(sig_40), kg_avg, sg_avg)

    # 4. SLH-DSA-SHA2-128s (FIPS 205)
    print("\n[4/5] SLH-DSA-SHA2-128s (FIPS 205)")
    kg_avg, _, _, (sk_128, pk_128) = _time_iters(
        "SLH-DSA-128s KeyGen", lambda i: pqbench.slh_keygen(_seed_i(i), True), iters)
    sg_avg, _, _, sig_128 = _time_iters(
        "SLH-DSA-128s SigGen", lambda i: pqbench.slh_sign(sk_128, _msg_i(i), True), iters)
    assert pqbench.slh_verify(pk_128, _msg_i(iters - 1), sig_128, True), "SLH-DSA-128s verify failed!"
    record("SLH-DSA-SHA2-128s", len(sig_128), kg_avg, sg_avg)

    # 5. XMSS 2^10 (OID 0x000000ff, 696 B)
    if include_xmss:
        print("\n[5/5] XMSS 2^10 (OID 0x000000ff)")
        kg_avg, _, _, (sk_x, pk_x) = _time_iters(
            "XMSS 2^10 KeyGen", lambda i: pqbench.xmss_keygen(_seed_i(i)), iters)
        sg_avg, _, _, (sig_x, _) = _time_iters(
            "XMSS 2^10 SigGen", lambda i: pqbench.xmss_sign(sk_x, _msg_i(i)), iters)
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
