# Self-Hedging of Shamir Split and Seed XOR

COLDCARD can be used without trusting its random number generator at all. The
seed can come from dice alone (`Generate > Advanced > Dice Roll`), or be written
down by hand and imported. Signatures use RFC 6979, so their nonces are derived
from the key, never drawn from the RNG.

Splitting a seed needs random values too: the random shares of a Codex32 Shamir
Split, and the parts of a random Seed XOR split. They are the only thing that
hides the secret. If they came from the RNG alone, anyone able to predict the RNG
could recover the seed from a single derived share or part, whatever the
threshold.

Self-Hedging keeps the split independent of the RNG: the secret being split is
mixed into the values that hide it.

## Construction

Both splits use one helper, `shared/hedge.py`:

    output = noise
             XOR HKDF-SHA512(salt, ikm = secret,  info = tag)
             XOR HKDF-SHA512(salt, ikm = entropy, info = "device-entropy" || 0x00 || tag)

    salt = "coldcard/hedge/v1"
    tag  = purpose || 0x00 || context || length (2 bytes, big-endian)

- `noise` is the device RNG, as long as the output.
- `secret` is exactly what is being split.
- `entropy` is 32 bytes drawn once per split by the function that also makes the
  device's part of a new seed: a double SHA-256 over the TRNG and a fresh read of
  both secure elements (SE1 and SE2).
- `purpose` and `context` keep every value apart.

| Value | Purpose | Context |
|-------|---------|---------|
| Random shares of a Shamir Split | `codex32-share` | start of the share, up to its index: `ms12nameaa` |
| Parts of a random Seed XOR split | `xor-part` | part number, 0-based: `0 of 3` |

A Codex32 share takes the low five bits of each output byte as one character. A
Seed XOR part is the double SHA-256 of the output, cut to the seed's length.

Shares and parts keep their formats, and recovery does not change. The default
Seed XOR split is derived from the seed alone and was never affected.

## Why it is safe

Any one of the three terms is enough to hide the secret:

- **Good noise.** The output is uniform and independent of the secret, whatever
  the other two terms are. Every guarantee is exactly as before.
- **Predictable noise, good entropy.** An attacker has to guess 256 bits of
  entropy from the secure elements.
- **All device randomness predictable.** The output is a pseudorandom function of
  the secret: guessing it means guessing the secret, which the wallet's own
  addresses already allow an attacker to try.

Mixing the secret in costs nothing, because the output protects that same secret:
if the secret is ever compromised, its shares have nothing left to protect.

HKDF-SHA512 uses HMAC-SHA512 in the same two shapes as BIP-32 and BIP-85, and its
salt differs from theirs, so no output can coincide with a BIP-32 key or a BIP-85
child.

## Limits

- **Only the two splits are covered.** Backup passwords and the session keys of
  Key Teleport, Clone and USB encryption still rest on the device RNG.
- **Values meant to be independent of the seed** must not be hedged with it: new
  master seeds, temporary seeds, CCC key C and paper wallets.
- **A stuck RNG stops the split.** If the TRNG returns hardly any distinct bytes,
  the split fails with an error, as making a new seed does. Self-Hedging is there
  for the failures that such a check cannot see.
- **Seeds made on firmware with weak randomness** are neither weakened nor
  repaired. Move the funds to a new seed.
- **Malicious firmware** can ignore any rule, this one included.
