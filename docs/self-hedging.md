# Self-Hedging: no secret rests on the RNG alone

COLDCARD can be used without trusting its random number generator at all. The
seed can come from dice alone (`Generate > Advanced > Dice Roll`), or be written
down by hand and imported. Signatures use RFC 6979, so their nonces are derived
from the key, never drawn from the RNG.

Self-Hedging keeps that property for every value that protects the secret:

> When the device generates a value that protects a secret, or whose leak would
> expose it, the secret is mixed into the value.

The RNG still adds strength, but it is never the only thing standing between
an attacker and the secret.

## Construction

All Self-Hedged values come from one helper, `shared/hedge.py`:

    output = noise XOR HKDF-SHA512(salt = "coldcard/hedge/v1",
                                   ikm  = secret,
                                   info = purpose || 0x00 || context || length)

- `noise` is the device RNG (`ngu.random`).
- `secret` is the secret in effect: the bytes being split for Shamir Split and
  Seed XOR, otherwise the encoded secret of the active wallet, temporary seeds
  included. A blank or locked device has no secret and uses the noise alone.
- `purpose` and `context` keep every use apart: the share header, the Seed XOR
  part number, the content digest, the peer's public key.

With good noise, the output is uniform and independent of the secret: XOR with
the noise hides the HKDF output completely, so every guarantee is exactly as
before, including the information-theoretic one of Shamir's secret sharing.
With predictable noise, the output is still a pseudorandom function of the
secret: guessing it means guessing the secret.

## Why it is safe

HKDF-SHA512 uses HMAC-SHA512 in the same two shapes as BIP-32 and BIP-85:

- Its Extract step, `HMAC-SHA512(key = salt, msg = secret)`, has the shape of
  the BIP-32 master key and of the final step of BIP-85.
- Its Expand step, `HMAC-SHA512(key = PRK, msg = info ...)`, has the shape of
  BIP-32 child derivation.

COLDCARD already exports such values: every xpub carries a chain code taken
from an HMAC-SHA512 of the seed, and BIP-85 exports up to 64 bytes of it.

- The salt differs from BIP-32's `Bitcoin seed` and BIP-85's
  `bip-entropy-from-k`, so no Self-Hedged value can coincide with a BIP-32
  key or a BIP-85 child.
- Only when the noise is predictable does an output become a public function
  of the secret. Even then, the attacker gains nothing that the wallet's
  addresses do not already give.

## Where it applies

| Value | Purpose |
|-------|---------|
| Codex32 Shamir Split: the random shares | `codex32-share` |
| Seed XOR: parts of a random split (the default split needs no RNG) | `xor-part` |
| Backup password; 7z salt and IV of encrypted backups and notes | `backup-pw`, `7z-salt`, `7z-iv` |
| Key Teleport: sender key, 40-bit password, receiver key | `kt-send`, `kt-noid`, `kt-rx` |
| Clone: both session keys | `clone-tx`, `clone-rx` |
| USB encryption: session key | `usb-ecdh` |

## Where it deliberately does not apply

Self-Hedging couples a value to the secret. Coupling is free for a value that
protects that same secret: if the secret is ever compromised, the value has
nothing left to protect.

It is wrong for values promised to be *independent* of the seed: new master
seeds, temporary seeds, CCC key C and paper wallets. These keep device entropy
plus user entropy (dice, coin flips or key mashing) where the workflow
supports it. Values that do not protect the seed, such as 2FA codes and UX
randomness, are also left as they are.

## Notes

- **Backup password.** With predictable noise, a backup is encrypted under a
  password derived from the secret it contains. No attack is known on AES with
  such a key, and it is far stronger than a password an attacker could predict.
- **Seeds made on firmware with weak randomness.** Self-Hedging neither weakens
  nor repairs them. With good noise a weak secret weakens nothing; with
  predictable noise every value is exactly as strong as the secret, which its
  own addresses already expose. Move the funds to a new seed.
- **Malicious firmware** can ignore any rule, this one included. Self-Hedging
  protects against an RNG that fails, not against firmware that lies.
