# Changelog

All notable changes to Saltcellar are recorded here, following
[Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/). Versions follow
[Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html).

Saltcellar was rebuilt from scratch in December 2026 and numbering restarted at
1.0.0. Release tags are `saltcellar-vX.Y.Z`. The earlier app's history
(lokey 0.0.1 – Saltcellar 1.1.0) is in this file on the tag `legacy-1.1.0-final`.

## [Unreleased]

## [1.0.0] - Unreleased

### Added

- A new vault format: XChaCha20-Poly1305 under a random data key, wrapped per
  slot by Argon2id keys (128 MiB, 3 passes); every header byte authenticated;
  bodies padded to 4 KiB so the file size hides the entry count.
- 256-bit recovery keys (52 characters).
- Import from Saltcellar 1.x vaults and backups (`.lokey`), merging only newer
  entries, with a report of what was added, replaced, kept and skipped.
- Release signatures with Ed25519 and ML-DSA-65 over `SHA256SUMS.txt`, and an
  in-app check of downloaded updates against the built-in key.
- A redesigned window, keyboard shortcuts and command palette.

### Removed

- The 1.x vault format as a working format (it is only imported), the HPKE inbox
  and the `hpke` dependency, and the lokey folder migration.
