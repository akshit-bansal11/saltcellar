# Saltcellar 1.0.0 — design

The rebuilt app, from scratch. The 1.x app is preserved as tag
`legacy-1.1.0-final` and branch `legacy`. Where this document and the code
disagree, the code is right and this file is a bug (record it in `DRIFT.md`).

## 1. What it is

A local-only desktop vault for passwords, environment keys and backup codes:
one key → value sheet per project, in one encrypted file on the person's own
computer. No account, no sync, no server, no network requests. Windows x64,
macOS universal, Linux x86_64.

## 2. Threat model

### Assets

1. The values in the vault, and the names of keys and projects.
2. The master password and the recovery key.
3. The integrity of the app the person runs (a malicious build gets everything).

### Adversaries and what stops them

| # | Adversary / scenario | Control | Residual risk |
|---|---|---|---|
| T1 | **Someone who copies the vault file** (stolen laptop without disk encryption, a backup on a lost USB stick, a synced folder) | Entries sealed with XChaCha20-Poly1305 under a random 256-bit data key; the data key sealed under Argon2id(password), 128 MiB, 3 passes. Each guess costs that memory and time. | A weak password still falls to offline guessing. The policy (15+ characters, leaked-list check) stops the worst choices only. |
| T2 | **Someone who edits the vault file** (downgrade the KDF cost, swap a salt, truncate, splice two files) | Every header byte is in the associated data: each slot's AAD is the fixed header + kind + salt; the body's AAD is every byte before it. KDF settings outside 64 MiB–1 GiB / t 2–10 / p 1–4 are refused before deriving. Unknown versions refused. | None known. Tests flip every byte of a real file and require it not to open. |
| T3 | **Guessing at the prompt** | 1 s backoff doubling to 30 s; 10 failures lock 15 min; counter shared by all windows. | Irrelevant to T1: anyone holding the file skips it. Stated as such in the app and in SECURITY.md. |
| T4 | **Old passwords and recovery keys** | A password change, recovery change or recovery use seals a **fresh data key**; old credentials open only old copies. `.bak` is overwritten after deletions and key changes. | Old exported backups still open with the credentials they had. Documented. |
| T5 | **Shoulder surfing and screen capture** | One value shown at a time, auto-hidden after 30 s and on lock; fixed mask (value length not even sent to the page); window excluded from capture on Windows and macOS (`contentProtected`). | Linux has no capture exclusion. A person behind you sees what you reveal. |
| T6 | **Clipboard** | Copies happen in Rust, never in the page. Windows: excluded from clipboard history, cloud clipboard and monitors. macOS: ConcealedType. Linux: KDE hint. Cleared after 30 s only if unchanged, and on exit. | macOS Universal Clipboard; non-KDE Linux clipboard managers. |
| T7 | **Someone at the unlocked computer** | Idle lock 5 min, Ctrl+L, lock on close. Export, password change, recovery change and "delete all" re-ask the master password. | They can read what is unlocked until it locks. |
| T8 | **Malicious update / tampered download** | No in-app updater and no network code. Releases ship `SHA256SUMS.txt` signed with **Ed25519 + ML-DSA-65** (both must verify), plus SLSA build provenance. The installed app checks a download against its built-in key ("Check a downloaded update"). | First install is trust-on-first-use (checksums + `gh attestation verify`). No OS code signing (costs money yearly); SmartScreen/Gatekeeper warn. |
| T9 | **Harvest now, decrypt later** — recording anything that leaves the device today to decrypt with a future quantum computer | Nothing leaves the device through public-key encryption: there is no sync, sharing or key exchange. The vault and backups are symmetric (256-bit keys, Grover leaves ~128 bits). The only public-key operation, release signing, is hybrid with ML-DSA-65. | A backup copied to a cloud folder is protected by the password's strength (T1), not by any public-key scheme. |
| T10 | **Memory disclosure** (crash dumps, swap) | Keys, the decrypted body and entries are `Zeroizing`/`ZeroizeOnDrop` in Rust; body buffers sized once so they are not reallocated; error messages never quote decrypted data. | Values sent to the web view (typed password, revealed value, generated password, new recovery key) live in WebView memory we cannot wipe. No `mlock`; swap and hibernation files are covered only by full-disk encryption. |
| T11 | **Supply chain** | Lockfile; `cargo deny` (advisories, licences, sources); Dependabot; actions pinned to SHAs; gitleaks over full history; the page has **zero npm runtime dependencies**. | Tauri's dependency tree is large; accepted advisories are listed in `deny.toml` with review dates. |
| T12 | **A crash or power cut mid-save** | Write to a temp file, fsync, keep the previous version as `.bak`, rename over the vault, fsync the folder (Unix). | None known. |

### Non-goals (explicit)

- Malware running as the user (keyloggers, screen readers, memory readers).
- A weak or reused master password against an offline attacker.
- Someone who holds a recovery key you wrote down.
- Rolling the vault back to an older copy: an attacker with write access to your
  files can put an old `vault.saltcellar` back. Detecting that needs a trusted
  monotonic counter the OS does not give a portable app.
- SSD remanence after rewrites; stolen-disk confidentiality of anything else
  (use BitLocker / FileVault / LUKS).
- Sync, sharing, browser autofill, username/URL fields, mobile.
- "Quantum-proof" or "unbreakable": neither claim is made anywhere.

## 3. Key hierarchy

```text
master password ──Argon2id(salt_p, 128 MiB, t=3, p=1)──▶ KEK_p ─┐
                                                                 ├─ each seals the same DEK (slot)
recovery key (256 random bits) ──Argon2id(salt_r, same)──▶ KEK_r ┘
DEK (256 random bits, from the OS RNG) ──XChaCha20-Poly1305──▶ entries
```

- A password change re-derives KEK_p under a new salt and seals a **new** DEK;
  the recovery slot (if any) gets a new recovery key, shown once.
- Slots are typed (1 password, 2 recovery); the format reserves the slot table
  for future kinds (e.g. a device slot sealed with X-Wing, §6).
- The recovery key is random, so Argon2id is not needed for its strength; it is
  used anyway so one audited code path derives every KEK.
- Defaults raise automatically: a password change re-seals at `KdfParams::DEFAULT`.

## 4. AEAD choice and nonces

**XChaCha20-Poly1305** (`chacha20poly1305` 0.11.0), not AES-256-GCM:

- 192-bit nonces drawn at random for every seal: no counter to persist, no
  collision risk at any human number of saves. GCM's 96-bit random nonce is
  bounded to ~2³² messages per key and fails catastrophically on reuse.
- Constant-time in software on every CPU; no dependence on AES-NI.
- Both are equally fine against quantum attack at 256-bit keys.

AES-256-GCM remains only inside the importer, to read 1.x files.

## 5. File format (`vault.saltcellar`, version 1)

All integers little-endian. Implemented in `crates/saltcellar-core/src/format.rs`.

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | magic `SALTCELR` |
| 8 | 2 | format version = 1 |
| 10 | 4 | Argon2id memory (KiB) |
| 14 | 4 | Argon2id passes |
| 18 | 4 | Argon2id lanes |
| 22 | 1 | slot count n ∈ {1, 2} |
| 23 | 89·n | slot: kind (1) · salt (16) · nonce (24) · sealed DEK (32 + 16 tag) |
| … | 24 | body nonce |
| … | 4 | body length L |
| … | L | body ciphertext + tag |

- **Slot AAD** = bytes 0–21 ‖ kind ‖ salt. **Body AAD** = every byte before the body nonce.
- Exactly one password slot, at most one recovery slot, no trailing bytes, file ≤ 64 MiB.
- **Body plaintext** = u32 length ‖ JSON `{"entries":[{project,key,value,updated}]}` ‖
  zero padding to a multiple of 4096 bytes (hides the entry count).
- Downgrade: there is no older version of this format. Any version ≠ 1 is refused;
  a lowered but in-bounds cost changes the AAD, so the slot fails to open.

### Files on disk

| Path | What |
|---|---|
| `<data>/saltcellar/vault.saltcellar` | the vault |
| `<data>/saltcellar/vault.saltcellar.bak` | the previous version |
| `<data>/saltcellar/vault.saltcellar.lock` | cross-process lock (empty) |
| `<data>/saltcellar/vault.saltcellar.lockout` | wrong-attempt counter |

`<data>` = `%LOCALAPPDATA%` (Windows), `~/Library/Application Support` (macOS),
`$XDG_DATA_HOME` or `~/.local/share` (Linux); `SALTCELLAR_DIR` overrides. Every
name differs from 1.x's `vault.lokey*` and `lockout.json`, so both coexist in
the same folder until the owner deletes the old files by hand.

## 6. Where post-quantum cryptography is used, and where it is not

| Place | PQ? | Why |
|---|---|---|
| Vault encryption | No PQ algorithm needed | Symmetric only. XChaCha20 with a 256-bit key keeps ~128-bit security against Grover; there is no public-key step to break with Shor. |
| Password / recovery KDF | No PQ algorithm needed | Argon2id is a memory-hard hash. Grover gives at most a square-root speedup on brute force, and memory-hardness limits quantum parallelism further. The recovery key is 256 bits (1.x used 160) so its ~128-bit post-Grover margin matches the cipher. |
| Backups (export / restore) | No PQ algorithm needed | A backup is the vault file: same symmetric protection. |
| Sync, sharing, device pairing, remote recovery | **Not built** | No public-key exchange exists, so there is nothing for harvest-now-decrypt-later to record. If added, it must use a hybrid KEM — **X-Wing** (ML-KEM-768 + X25519) — sealing the DEK into a new slot kind. Declined now: it would add network and key-exchange attack surface to a product whose promise is "nothing leaves this computer". |
| Release signing | **Yes: Ed25519 + ML-DSA-65 (FIPS 204)** | The one place public-key crypto exists. A forged signature would let an attacker ship a malicious build (T8). Hybrid AND-composition: Ed25519 stays secure if ML-DSA or its young, unaudited crate has a flaw; ML-DSA stays secure against a quantum forger. Both sign `"saltcellar release signature v1\0" ‖ SHA256SUMS.txt`. |
| OS code signing (Authenticode, Apple notarization) | No | Classical only, set by Microsoft and Apple, and paid yearly; not adopted (OPEN_ITEMS). |
| Tauri's built-in updater | Not used | Its signatures are classical only, and it needs network access, which the product forbids. |

## 7. Memory hygiene

- `Zeroizing<[u8; 32]>` for every key; `ZeroizeOnDrop` on the body and each entry;
  the session drops (and wipes) on lock, idle, stale and exit.
- Errors never carry secret data: decrypted-body parse failures map to a fixed
  sentence (serde's messages can quote input). `Entry`'s `Debug` redacts the value.
- No logging of any kind in the app; no panic message includes data.
- Not done: `mlock`/`VirtualLock` (swap is covered by full-disk encryption), and
  wiping WebView memory (impossible from Rust).

## 8. Atomic writes and concurrency

Take an exclusive OS lock on `vault.saltcellar.lock` → re-read → apply one change →
seal → write temp (0600 on Unix) → fsync → copy current to `.bak` → rename →
fsync folder → release. Two windows merge instead of overwriting; a window whose
password key no longer opens the file goes **stale** and locks.

## 9. Importer (Saltcellar 1.x)

Reads `vault.lokey` and `*.lokey` backups (format tag `lokey`, versions 1–3):
Argon2id with the file's own checked cost (1.x bounds: 19 MiB–1 GiB), AES-256-GCM
with the exact associated-data strings 1.x wrote. Imports into an unlocked vault;
an existing entry is replaced only by a newer one. A 1.x file whose HPKE inbox
still holds records is refused with instructions (open it once in 1.1.0 and
re-export), so no `hpke` dependency is carried. Tested only on synthetic
fixtures generated in the test; no real vault is ever read.

## 10. Crates

Versions read from the crates.io API on 2026-12-05. "Audit" is what the
project's own README says.

| Crate | Version | Licence | Audit / status | Used for | Rejected alternative |
|---|---|---|---|---|---|
| chacha20poly1305 | 0.11.0 | Apache-2.0 OR MIT | RustCrypto; README states no audit | vault AEAD | aes-gcm (96-bit nonces) |
| argon2 | 0.6.0 | MIT OR Apache-2.0 | RustCrypto; README states no audit | KDF | scrypt, PBKDF2 (not memory-hard / weaker) |
| aes-gcm | 0.11.1 | Apache-2.0 OR MIT | RustCrypto; README states no audit | importer only | — (1.x format) |
| ed25519-dalek | 3.0.0 | BSD-3-Clause | dalek; README states no audit | release signing | ring (C/asm, broader API) |
| ml-dsa | 0.1.2 | Apache-2.0 OR MIT | RustCrypto, FIPS 204 final; README: "never been independently audited" | release signing (hybrid) | libcrux-ml-dsa 0.0.12 (pre-release per its README), pqcrypto-mldsa (C bindings) |
| sha2 | 0.11.3 | MIT OR Apache-2.0 | RustCrypto | release checksums | — |
| getrandom | 0.4.3 | MIT OR Apache-2.0 | OS RNG directly | all randomness | rand (larger API) |
| zeroize | 1.9.2 | Apache-2.0 OR MIT | — | wiping | secrecy (zeroize plus redacted Debug done by hand; one crate fewer) |
| serde / serde_json | 1.0.229 / 1.0.154 | MIT OR Apache-2.0 | — | body and 1.x JSON | postcard (another format to review) |
| base64 | 0.23.1 | MIT OR Apache-2.0 | — | importer only | — |
| tauri / tauri-build | 2.13.0 / 2.8.0 | Apache-2.0 OR MIT | — | desktop shell | egui/eframe 0.38.0 (screen readers only on Windows/macOS per its README), slint 1.19.1 (GPL or Slint licence; accessibility coverage undocumented), iced 0.14.0 (last release a year old; accessibility undocumented) |
| arboard | 3.7.0 | MIT OR Apache-2.0 | — | clipboard (macOS, Linux) | objc2-app-kit (macOS only) |
| windows-sys | 0.61.2 (latest 0.101.0) | MIT OR Apache-2.0 | — | Windows clipboard, dialogs | windows (heavier); held at the version 1.x proved, Dependabot moves it |
| rfd | 0.18.0 | MIT | — | dialogs (macOS, Linux) | tauri-plugin-dialog (adds a page capability) |
| proptest | 1.12.0 | MIT OR Apache-2.0 | dev only | property tests | quickcheck |
| criterion | 0.8.2 | Apache-2.0 OR MIT | dev only | benchmarks | divan |
| tempfile | 3.27.0 | MIT OR Apache-2.0 | dev only | test folders | — |
| libfuzzer-sys | 0.4.13 | (MIT OR Apache-2.0) AND NCSA | fuzz only | fuzzing | afl |
| @playwright/test (npm, CI only) | 1.65.2 | Apache-2.0 | — | browser journeys over `ui/` with a fake Rust side | a WebDriver run of the real app through tauri-driver (deferred: OPEN_ITEMS) |
| @axe-core/playwright (npm, CI only) | 4.14.1 | MPL-2.0 | — | accessibility scan floor in the journeys | — |

FIPS 204 status: published final 13 August 2024 (https://csrc.nist.gov/pubs/fips/204/final).
X-Wing (for any future key exchange) is an IETF CFRG Internet-Draft, not yet an RFC.

The page uses **no npm packages**. Biome 2.6.10 and TypeScript 7.0.2 run in CI
through `npx` at exact versions, as linters only; Playwright and axe run the
journeys in `e2e/` from their own lockfile. Nothing from npm ships.

## 11. Pre-mortem: the five likeliest ways this ships broken

| # | Failure | Prevention |
|---|---|---|
| 1 | **The importer silently drops or mangles entries** from a real 1.x backup | Exact 1.x AAD strings tested against fixtures built with 1.x's construction; inbox files refused, not partially imported; per-import report (added / replaced / kept / skipped) shown; migration steps tell the owner to compare counts before deleting old files; old files never touched. |
| 2 | **A header edit opens a weakened vault** | Every byte authenticated; test flips each byte of a real file; in-bounds cost downgrade test; version test. |
| 3 | **A crash during save loses the vault** | temp + fsync + rename + `.bak`; fuzzed parser cannot panic on a damaged file; restore-from-backup path tested. |
| 4 | **Secrets leak through error text, logs or the clipboard** | No logging; fixed messages for decrypted-data errors (tested); value length not sent to the page; clipboard cleared only if unchanged; copy never via `navigator.clipboard`. |
| 5 | **A release ships unsigned or with a key the app can't verify** | Release job fails closed without the secret or with an empty public key, and verifies its own signature with the key built into the app before drafting; releases are drafts until published by hand. |

## 12. Efficiency targets

Decided for 1.0.0 (the owner may revise), measured by the `bench` CI job on
`ubuntu-22.04` runners and reported in the job summary:

| Target | Value | How CI measures it |
|---|---|---|
| Unlock (Argon2id 128 MiB + open 1,000 entries) | ≤ 1.0 s on a CI runner (≈ a mid-range laptop) | criterion `vault/unlock` |
| Save one change in a 1,000-entry vault | ≤ 50 ms | criterion `vault/save one entry` |
| Vault size supported | 64 MiB file cap; 1,000 entries benchmarked | file cap enforced in code |
| Memory ceiling | ≈ 128 MiB for Argon2id + the vault, below 300 MiB peak RSS for the core | `/usr/bin/time -v` peak RSS of the bench process |
