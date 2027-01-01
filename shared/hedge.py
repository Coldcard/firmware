# (c) Copyright 2026 by Coinkite Inc. This file is covered by license found in COPYING-CC.
#
# hedge.py - Self-Hedging: the parts of a split secret do not rest on the RNG alone.
#
# A random value that hides a secret mixes that secret, and fresh entropy, into the noise:
#
#     output = noise XOR HKDF-SHA512(secret) XOR HKDF-SHA512(entropy)
#
# Any one good term is enough. With good noise the output is uniform and independent of the
# secret, exactly as before; if all device randomness is predictable, it is still a PRF of
# the secret. See docs/self-hedging.md.
#
SALT = b"coldcard/hedge/v1"

def hkdf(hmac_sha512, ikm, info, n):
    # HKDF-SHA512 of RFC 5869
    prk = hmac_sha512(SALT, ikm)
    okm, t = b"", b""
    while len(okm) < n:
        t = hmac_sha512(prk, t + info + bytes([len(okm) // 64 + 1]))
        okm += t
    return okm[:n]

def mix(hmac_sha512, purpose, context, secret, entropy, noise):
    # Pure core, testable off-device
    assert secret and entropy       # never fall back to bare noise
    n = len(noise)
    info = purpose + b"\0" + context + n.to_bytes(2, "big")
    a = hkdf(hmac_sha512, secret, info, n)
    b = hkdf(hmac_sha512, entropy, b"device-entropy\0" + info, n)
    return bytes(x ^ y ^ z for x, y, z in zip(noise, a, b))

def noise(n):
    # Device randomness: a function of its own so that tests can replace it
    import ngu
    return ngu.random.bytes(n)

def hedged_bytes(purpose, context, secret, entropy, n):
    # n random bytes to hide 'secret'
    # - entropy: from seed.generate_seed(), once per split
    import ngu
    return mix(ngu.hmac.hmac_sha512, purpose, context, secret, entropy, noise(n))

# EOF
