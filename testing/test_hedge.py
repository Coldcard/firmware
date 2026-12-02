# (c) Copyright 2026 by Coinkite Inc. This file is covered by license found in COPYING-CC.
#
# Self-Hedging (shared/hedge.py): pure-function tests, no simulator needed.
#
import hmac, os, sys
import pytest

sys.path.append('../shared')

from codex32 import CHARSET, IDX_ORDER, SECRET, Share, generate_share
from hedge import SALT, mix

# zero noise: the mask alone; secret = bytes(range(32))
VECTORS = [
    (b'codex32-share', b'ms12nameaa', 26,
     '7db97ed1cfb81e58aed7a17196b5f52590451321a3dfdcc47280'),
    (b'backup-pw', b'', 32,
     '93c49f7c7c8494a847e4a6f22f922031fc0fcb22e906ffb74b9887886cd74248'),
    (b'xor-part', b'1 of 3', 103,
     'ba0d15e7e2244f5f33ea87804d8d230de5df164df59c9528a763cdff07c27a8cedfe68cfa9138e411ff9603c'
     '58958aa918c4110aad943194439f1b6d22c19b6e87af211a1b65a955d3e0cf68c5764e7c3f0897dd808bc8c1'
     '2ef3c1a4402bcbc26ce9be5e6d61a9'),
]


def mac(key, msg):
    return hmac.digest(key, msg, 'sha512')


def hkdf(hash_name, salt, ikm, info, n):
    # RFC 5869, written independently of hedge.mix
    prk = hmac.digest(salt, ikm, hash_name)
    okm, t, i = b'', b'', 1
    while len(okm) < n:
        t = hmac.digest(prk, t + info + bytes([i]), hash_name)
        okm += t
        i += 1
    return okm[:n]


def test_reference_hkdf_rfc5869():
    # RFC 5869 A.1 proves the reference used below is HKDF
    okm = hkdf('sha256', bytes.fromhex('000102030405060708090a0b0c'), b'\x0b' * 22,
               bytes.fromhex('f0f1f2f3f4f5f6f7f8f9'), 42)
    assert okm.hex() == ('3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf'
                         '34007208d5b887185865')


@pytest.mark.parametrize('n', [0, 1, 5, 26, 64, 65, 103, 128, 515])
def test_mix_is_hkdf_xor_noise(n):
    secret, noise, ctx = os.urandom(32), os.urandom(n), os.urandom(9)
    info = b'purpose' + b'\0' + ctx + n.to_bytes(2, 'big')
    want = bytes(a ^ b for a, b in zip(noise, hkdf('sha512', SALT, secret, info, n)))
    assert mix(mac, secret, b'purpose', ctx, noise) == want


@pytest.mark.parametrize('purpose,context,n,expect', VECTORS)
def test_vectors(purpose, context, n, expect):
    assert mix(mac, bytes(range(32)), purpose, context, bytes(n)).hex() == expect


def test_no_secret_is_noise_only():
    noise = os.urandom(40)
    assert mix(mac, None, b'x', b'', noise) == noise
    assert mix(mac, b'', b'x', b'', noise) == noise


def test_separation():
    secret = os.urandom(64)
    base = mix(mac, secret, b'a', b'ctx', bytes(32))
    for args in ((secret, b'b', b'ctx'), (secret, b'a', b'ctx2'), (os.urandom(64), b'a', b'ctx')):
        assert mix(mac, *args, bytes(32)) != base
    # the length is bound too: a shorter mask is not a prefix of a longer one
    assert mix(mac, secret, b'a', b'ctx', bytes(64))[:32] != base
    # purpose and context cannot be shifted into each other
    assert mix(mac, secret, b'ab', b'c', bytes(32)) != mix(mac, secret, b'a', b'bc', bytes(32))


def test_good_noise_dominates():
    # output = noise xor mask: uniform noise gives a uniform output whatever the secret
    secret, noise = os.urandom(32), os.urandom(48)
    mask = mix(mac, secret, b'p', b'', bytes(48))
    assert mix(mac, secret, b'p', b'', noise) == bytes(a ^ b for a, b in zip(noise, mask))


@pytest.mark.parametrize('size', [16, 32, 64])
@pytest.mark.parametrize('threshold', [2, 3, 9])
@pytest.mark.parametrize('dead_rng', [False, True])
def test_codex32_split_recovers(size, threshold, dead_rng):
    # the Shamir split loop of actions.codex32_shamir_split, with the hedge
    seed = os.urandom(size)
    secret_share = Share.from_seed(seed, 'ms', 'name', SECRET, threshold)
    nchars = len(secret_share.payload)
    basis = [secret_share]
    for idx in IDX_ORDER[1:threshold]:
        header = ('ms1%dname%s' % (threshold, idx)).encode()
        noise = bytes(nchars) if dead_rng else os.urandom(nchars)
        rnd = mix(mac, seed, b'codex32-share', header, noise)
        payload = ''.join(CHARSET[b & 31] for b in rnd)
        basis.append(Share('ms', 'name', payload, idx, threshold))
    shares = basis[1:] + [generate_share(basis, i) for i in IDX_ORDER[threshold:10]]
    for combo in (shares[:threshold], shares[-threshold:]):
        assert generate_share(list(combo), SECRET).to_seed_and_pad() == (seed, 0)

# EOF
