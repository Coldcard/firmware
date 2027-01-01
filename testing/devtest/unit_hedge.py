# (c) Copyright 2026 by Coinkite Inc. This file is covered by license found in COPYING-CC.
#
# Self-Hedging on the device: ngu's HMAC-SHA512 must reproduce the host vectors of
# testing/test_hedge.py, and hedged_bytes() must behave.
#
import ngu
from ubinascii import hexlify as b2a_hex
from hedge import mix, hedged_bytes

secret = bytes(range(32))
entropy = bytes(range(32, 64))
mac = ngu.hmac.hmac_sha512

for purpose, context, n, expect in [
    (b'codex32-share', b'ms12nameaa', 26, b'6bc809b70964595d9683c5c5c9e7b2e67bd281493d5b4fe32d15'),
    (b'xor-part', b'1 of 3', 32, b'7ff4eded6f370ccc195e2a361c37bb447223464d10efb2397c757117e3b248fc'),
]:
    assert b2a_hex(mix(mac, purpose, context, secret, entropy, bytes(n))) == expect

# right sizes, fresh noise on every call
a = hedged_bytes(b'unit-test', b'ctx', secret, entropy, 40)
b = hedged_bytes(b'unit-test', b'ctx', secret, entropy, 40)
assert len(a) == 40 and a != b

# no silent fall back to bare noise
for args in ((b'', entropy), (None, entropy), (secret, None)):
    try:
        hedged_bytes(b'unit-test', b'ctx', *args, n=40)
    except AssertionError:
        pass
    else:
        raise RuntimeError('missing input accepted')

print('Hedge: OK')

# EOF
