# Change Log

This lists the new changes that have not yet been published in a normal release.

**In an attempt to avoid constant rebasing, please leave a blank line around
your addition and anything else already in this file.**

# Shared Improvements - Both Mk and Q

- Bugfix: Reject multiple BIP-32 derivation entries on single-sig PSBT inputs
  and outputs, and warn when signing inputs mix derivation paths, preventing
  extra derivation entries or mixed inputs from silently bypassing Troublesome
  Change Outs warnings. Thanks to Endrik Andriansyah for reporting this.

- Bugfix: Continue checking unusual outputs, pure-consolidation sighash rules,
  and Troublesome Change Outs even when a PSBT's network fee cannot be
  calculated (for example, when a foreign input omits its UTXO).

- Bugfix: WIF Store message signatures are now silently invalidated under a Delta PIN.
- Bugfix: Do not treat P2SH-P2WSH outputs as bare P2SH multisig change when
  the redeem script is missing.
- Bugfix: Reject uncompressed public keys in SegWit change outputs.
- Bugfix: Wipe secrets when viewing or exporting WIF Store private keys in Delta Mode.
- Bugfix: Prevent hidden miner-fee inflation across signing passes by checking cached
  UTXO amounts and treating unproven SegWit inputs as unknown for fee calculation.
- Bugfix: Hobbled Mode and HSM Mode reject unregistered multisig wallets supplied
  by a PSBT, even when Trust PSBT is enabled.

- Enhancement: Added an option to forget remembered account numbers when clearing
  the address ownership cache.
- New Feature: Allow uncompressed WIF keys in WIF Store
- Bugfix: Restore Backup now verifies whether a seed write succeeded after a bootloader
  AE_FAIL before aborting, avoiding a half-restored device with seed written but settings
  missing.

- Change: Restrict the Codex32 checksum calculator to MS1 shares and warn that
  completing a checksum locks in transcription errors.

- Bugfix: Show outputs to segwit v1+ witness programs other than 32 bytes long
  as their bech32m address, rather than as a raw script.

- Bugfix: Avoid recalculating the displayed addresses when returning from file
  export in Address Explorer, eliminating the unnecessary "Wait..." delay.

- New Feature: SeedQR grid-section view for paper/metal transcription.
  Advanced/Tools → Danger Zone → Seed Functions → Export SeedQR → press (1) for QR sections.

- Enhancement: Choose BIP-85 Base64 password lengths from 21 to 86 characters.
  The default remains 21 characters, preserving existing passwords.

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

- Enhancement: `Delete All` Secure Notes & Passwords

