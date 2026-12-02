# Change Log

This lists the new changes that have not yet been published in a normal release.

**In an attempt to avoid constant rebasing, please leave a blank line around
your addition and anything else already in this file.**

# Shared Improvements - Both Mk and Q

- Enhancement: Self-Hedging: no secret rests on the RNG alone. Codex32 Shamir
  Split shares, random Seed XOR parts, backup passwords (with 7z salt and IV),
  and the ephemeral keys of Key Teleport, Clone and USB encryption now mix the
  secret they protect into the device randomness (HKDF-SHA512), so a predictable
  RNG can no longer expose the seed through them. Formats are unchanged. See
  [Self-Hedging](../docs/self-hedging.md).

- Bugfix: Restore Backup now verifies whether a seed write succeeded after a bootloader
  AE_FAIL before aborting, avoiding a half-restored device with seed written but settings
  missing.

- Change: Restrict the Codex32 checksum calculator to MS1 shares and warn that
  completing a checksum locks in transcription errors.

- Bugfix: Show outputs to segwit v1+ witness programs other than 32 bytes long
  as their bech32m address, rather than as a raw script.

- Bugfix: Avoid recalculating the displayed addresses when returning from file
  export in Address Explorer, eliminating the unnecessary "Wait..." delay.


# Mk Specific Changes

## 5.6.? - 2026-10-??

- Bugfix: Fix awkwardly wrapped share labels when displaying Codex32 QR codes on Mk4 and Mk5.

- Bugfix: Shorten the Shamir Split share-count prompt on Mk4/Mk5 to fit the screen.

- Bugfix: HSM `min_pct_self_transfer` and `EQ_NUM_OWN_INS_OUTS` rules counted
  outputs as ours based on host-supplied PSBT key-path metadata, so a foreign
  output with forged derivation info could satisfy self-transfer requirements.
  Only outputs verified as change are counted now. Thanks to Swaplane for the report.



# Q Specific Changes

## 1.5.?Q - 2026-10-??

- tbd

