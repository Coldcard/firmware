# (c) Copyright 2026 by Coinkite Inc. This file is covered by license found in COPYING-CC.
#
# Self-Hedging on the device: ngu's HMAC-SHA512 must reproduce the host vectors of
# testing/test_hedge.py, and the device helpers must behave.
#
import ngu
from ubinascii import hexlify as b2a_hex
from hedge import mix, hedged_bytes, hedged_keypair

secret = bytes(range(32))
mac = ngu.hmac.hmac_sha512

assert b2a_hex(mix(mac, secret, b'codex32-share', b'ms12nameaa', bytes(26))) == \
    b'7db97ed1cfb81e58aed7a17196b5f52590451321a3dfdcc47280'
assert b2a_hex(mix(mac, secret, b'backup-pw', b'', bytes(32))) == \
    b'93c49f7c7c8494a847e4a6f22f922031fc0fcb22e906ffb74b9887886cd74248'

# device helpers: right sizes, fresh noise on every call, valid key pairs
a = hedged_bytes(b'unit-test', 40, b'ctx')
b = hedged_bytes(b'unit-test', 40, b'ctx')
assert len(a) == 40 and a != b
assert len(hedged_bytes(b'unit-test', 0)) == 0
kp = hedged_keypair(b'unit-test', b'peer')
assert len(kp.pubkey().to_bytes()) == 33

print('Hedge: OK')

# EOF
