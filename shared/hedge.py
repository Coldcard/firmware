# (c) Copyright 2026 by Coinkite Inc. This file is covered by license found in COPYING-CC.
#
# hedge.py - Self-Hedging: no secret rests on the RNG alone.
#
# A value that protects a secret, or whose leak would expose it, mixes that secret in:
#
#     output = noise XOR HKDF-SHA512(salt=SALT, ikm=secret, info=purpose|0|context|n)
#
# With good noise the output is uniform and independent of the secret, exactly as before.
# With predictable noise it is still a PRF of the secret, so it does not give the secret
# away. HKDF uses HMAC-SHA512 in the same two shapes as BIP-32 and BIP-85.
# See docs/self-hedging.md.
#
SALT = b"coldcard/hedge/v1"

def mix(hmac_sha512, secret, purpose, context, noise):
    # Pure core, testable off-device. Without a secret the noise is returned unchanged.
    if not secret:
        return bytes(noise)
    n = len(noise)
    prk = hmac_sha512(SALT, secret)                          # HKDF-Extract
    info = purpose + b"\0" + context + n.to_bytes(2, "big")
    mask, t = b"", b""
    while len(mask) < n:                                     # HKDF-Expand
        t = hmac_sha512(prk, t + info + bytes([len(mask) // 64 + 1]))
        mask += t
    return bytes(a ^ b for a, b in zip(noise, mask))

def secret_in_effect():
    # Encoded secret in effect (temporary seed included), or None on a locked or blank device.
    from pincodes import pa
    from stash import SensitiveValues

    if not pa.is_successful() or not pa.has_secrets():
        return None
    if SensitiveValues._cache_secret:
        return bytearray(SensitiveValues._cache_secret)
    return pa.fetch()

def hedged_bytes(purpose, n, context=b"", secret=None):
    # n bytes of self-hedged randomness; secret defaults to the secret in effect
    import ngu
    from stash import blank_object

    own = secret is None
    if own:
        secret = secret_in_effect()
    try:
        return mix(ngu.hmac.hmac_sha512, secret, purpose, context, ngu.random.bytes(n))
    finally:
        if own and secret:
            blank_object(secret)

def hedged_keypair(purpose, context=b"", secret=None):
    # Ephemeral secp256k1 key pair with a self-hedged private key (RFC 6979 in spirit).
    # An out-of-range scalar (~2^-128) makes libsecp256k1 fail closed.
    import ngu
    return ngu.secp256k1.keypair(hedged_bytes(purpose, 32, context, secret))

# EOF
