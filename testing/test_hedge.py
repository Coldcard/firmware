# (c) Copyright 2026 by Coinkite Inc. This file is covered by license found in COPYING-CC.
#
# Self-Hedging (shared/hedge.py): pure-function tests, no simulator needed.
#
import hmac, os, sys
import pytest

sys.path.append('../shared')

from codex32 import CHARSET, IDX_ORDER, SECRET, Share, generate_share
from hedge import SALT, hkdf, mix

SECRET32 = bytes(range(32))
ENTROPY32 = bytes(range(32, 64))

# zero noise: both masks alone; same vectors in devtest/unit_hedge.py
VECTORS = [
    (b'codex32-share', b'ms12nameaa', 26, '6bc809b70964595d9683c5c5c9e7b2e67bd281493d5b4fe32d15'),
    (b'xor-part', b'1 of 3', 32, '7ff4eded6f370ccc195e2a361c37bb447223464d10efb2397c757117e3b248fc'),
    (b'codex32-share', b'cx19nameaq', 103, 'f0f3a1c70cd2a233d06cace6308d42091f9d5c10bc8484d1a14ff97aedb25d3a576fe70c3d7ce8e492b65754'
     'ac5efdc5f3e6abf9ab01ea2d3d17bad2802f58d793d351cb4991780b8b4928a8b61d59d1d91da66ed5af1aaf'
     '098da69e94a7814240b640b3a34ff9'),
]


def mac(key, msg):
    return hmac.digest(key, msg, 'sha512')


def rfc5869(hash_name, salt, ikm, info, n):
    # written independently of hedge.hkdf
    prk = hmac.digest(salt, ikm, hash_name)
    okm, t, i = b'', b'', 1
    while len(okm) < n:
        t = hmac.digest(prk, t + info + bytes([i]), hash_name)
        okm += t
        i += 1
    return okm[:n]


def xor(*args):
    out = bytes(len(args[0]))
    for a in args:
        assert len(a) == len(out)
        out = bytes(x ^ y for x, y in zip(out, a))
    return out


def test_reference_hkdf_rfc5869():
    # RFC 5869 A.1 proves the reference used below is HKDF
    okm = rfc5869('sha256', bytes(range(13)), b'\x0b' * 22, bytes(range(0xf0, 0xfa)), 42)
    assert okm.hex() == ('3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf'
                         '34007208d5b887185865')


@pytest.mark.parametrize('n', [0, 1, 5, 26, 64, 65, 103, 128, 515])
def test_mix_is_noise_xor_two_hkdf(n):
    secret, entropy, noise, ctx = (os.urandom(i) for i in (32, 32, n, 9))
    info = b'purpose' + b'\0' + ctx + n.to_bytes(2, 'big')
    a = rfc5869('sha512', SALT, secret, info, n)
    b = rfc5869('sha512', SALT, entropy, b'device-entropy' + b'\0' + info, n)
    assert hkdf(mac, secret, info, n) == a
    assert mix(mac, b'purpose', ctx, secret, entropy, noise) == xor(noise, a, b)


@pytest.mark.parametrize('purpose,context,n,expect', VECTORS)
def test_vectors(purpose, context, n, expect):
    assert mix(mac, purpose, context, SECRET32, ENTROPY32, bytes(n)).hex() == expect


@pytest.mark.parametrize('secret,entropy', [(None, ENTROPY32), (b'', ENTROPY32),
                                            (SECRET32, None), (SECRET32, b'')])
def test_missing_input_refused(secret, entropy):
    with pytest.raises(AssertionError):
        mix(mac, b'x', b'', secret, entropy, os.urandom(40))


def test_separation():
    base = (b'a', b'ctx', SECRET32, ENTROPY32, bytes(32))
    out = mix(mac, *base)
    # every input matters, with the other ones fixed and known
    for pos, other in enumerate((b'b', b'ctx2', os.urandom(32), os.urandom(32), os.urandom(32))):
        args = list(base)
        args[pos] = other
        assert mix(mac, *args) != out
    # the length is bound too: a shorter mask is not a prefix of a longer one
    assert mix(mac, b'a', b'ctx', SECRET32, ENTROPY32, bytes(64))[:32] != out
    # purpose and context cannot be shifted into each other
    assert mix(mac, b'ab', b'c', SECRET32, ENTROPY32, bytes(32)) \
        != mix(mac, b'a', b'bc', SECRET32, ENTROPY32, bytes(32))
    # the two masks do not cancel, even for equal inputs
    assert mix(mac, b'a', b'ctx', SECRET32, SECRET32, bytes(32)) != bytes(32)


@pytest.mark.parametrize('size', [16, 32, 64])
@pytest.mark.parametrize('threshold', [2, 3, 9])
@pytest.mark.parametrize('dead_rng', [False, True])
def test_codex32_split_recovers(size, threshold, dead_rng):
    # the Shamir split loop of actions.codex32_shamir_split
    seed = os.urandom(size)
    entropy = bytes([1] * 32) if dead_rng else os.urandom(32)
    secret_share = Share.from_seed(seed, 'ms', 'name', SECRET, threshold)
    nchars = len(secret_share.payload)
    basis = [secret_share]
    for idx in IDX_ORDER[1:threshold]:
        header = ('ms1%dname%s' % (threshold, idx)).encode()
        noise = bytes(nchars) if dead_rng else os.urandom(nchars)
        rnd = mix(mac, b'codex32-share', header, seed, entropy, noise)
        payload = ''.join(CHARSET[b & 31] for b in rnd)
        basis.append(Share('ms', 'name', payload, idx, threshold))
    shares = basis[1:] + [generate_share(basis, i) for i in IDX_ORDER[threshold:10]]
    for combo in (shares[:threshold], shares[-threshold:]):
        assert generate_share(list(combo), SECRET).to_seed_and_pad() == (seed, 0)

# EOF
