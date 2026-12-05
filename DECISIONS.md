# DECISIONS.md — Saltcellar

Append-only. Decisions of the 1.x app are in this file on tag `legacy-1.1.0-final`.
The maintainer's instruction for the rebuild (2026-12-05): "full rebuild … do not
ask me anything, make decisions yourself … secure, privacy first, PQC compliant",
and "a complete new app, so we start from version 1.0.0".

## 2026-12-05 — Tauri 2 with a Rust core, not a pure-Rust GUI

**Decided:** Tauri 2.13 shell, all cryptography and file handling in `saltcellar-core`,
a plain HTML/CSS/JS page with no npm runtime dependencies.
**Rejected:** eframe/egui 0.38 (its README names screen-reader support on Windows and
macOS only), Slint 1.19 (GPL or Slint licence; accessibility coverage not documented),
iced 0.14 (last release a year old; accessibility not documented). A pure-Rust UI
would drop the web view and npm from the attack surface, but accessibility on all
three systems is required (UI-SPEC), and the web view delivers it today.

## 2026-12-05 — XChaCha20-Poly1305 for the vault, not AES-256-GCM

**Decided:** XChaCha20-Poly1305 with random 192-bit nonces.
**Rejected:** AES-256-GCM (1.x). Random 96-bit nonces are bounded per key and fatal on
reuse; XChaCha needs no nonce bookkeeping and is constant-time without AES-NI.

## 2026-12-05 — Post-quantum only in release signing; no X-Wing yet

**Decided:** the vault stays symmetric. ML-DSA-65 + Ed25519 sign releases, both required.
**Rejected:** adding sync, sharing or device pairing (the only places X-Wing would
belong) in 1.0.0: they add network and key-exchange surface the product promises not
to have. The slot table leaves room for a future X-Wing slot.
**Rejected:** ML-DSA alone (its crate is unaudited by its own README) and
libcrux-ml-dsa 0.0.12 (pre-release per its README).

## 2026-12-05 — No in-app updater; the app checks downloads instead

**Decided:** the installed app verifies a downloaded release against its built-in
hybrid key (Settings → Check a downloaded update). Releases are drafts until the
maintainer publishes them.
**Rejected:** tauri-plugin-updater: it needs network access and signs classically only.

## 2026-12-05 — Import 1.x backups; do not open 1.x vaults as working vaults

**Decided:** a read-only importer for `.lokey` v1–v3 (AES-GCM), into an unlocked
new vault, newer entry wins. Files with a non-empty HPKE inbox are refused with
instructions, so `hpke` is not carried.
**Rejected:** a CSV/.env importer (the maintainer's backup format was not described;
the 1.x app's own export is the documented backup). Add one if needed.

## 2026-12-05 — Release tags `saltcellar-vX.Y.Z`

**Decided:** the rebuild restarts at 1.0.0 with tags `saltcellar-v1.0.0` onward.
**Rejected:** reusing `v1.0.0` (it names the legacy app's release; deleting or moving a
published tag breaks every link and checksum made against it).

## 2026-12-05 — Recovery key 256 bits; Argon2id 128 MiB

**Decided:** recovery keys are 256 random bits (52 characters); default Argon2id
128 MiB, t=3, p=1, floor 64 MiB / t=2.
**Rejected:** 160-bit keys (1.x): about 80 bits after Grover. 64 MiB default (1.x): the
benchmark target (≤ 1 s unlock) leaves room for twice the memory.

## 2026-12-05 — UI redesigned to the framed-sheet desktop style

**Decided:** a tinted frame (sidebar, top bar, status strip) around one white sheet, system fonts, one teal accent; saffron is kept only in the mark, because the 1.x web-page look read as a website, not a desktop tool.
