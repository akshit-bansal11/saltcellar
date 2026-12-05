# Security

Everything here is taken from the code in `crates/saltcellar-core` and `app`; where the code and this file disagree, the code is right and this file is a bug. The full threat model is [docs/DESIGN.md](docs/DESIGN.md#2-threat-model).

## What it protects against

- **Someone who copies the vault file.** `vault.saltcellar` holds your entries sealed with XChaCha20-Poly1305 under a random 256-bit data key. The data key is stored only sealed: under a key derived from the master password, and, if you made one, under a key derived from the recovery key. Both derivations are Argon2id at 128 MiB, 3 passes, 1 lane. A file asking for less than 64 MiB or 2 passes, or for more than 1 GiB, is refused before anything is derived.
- **Someone who edits the vault file.** Every byte of the header and key table is authenticated as associated data. An edited file fails to open; it never opens weakened.
- **Old passwords and recovery keys.** Changing the password, or making, replacing, removing or using a recovery key, seals a new data key. An old password or recovery key opens only copies made before the change.
- **Guessing at the prompt.** Wrong passwords and recovery keys wait 1 s, doubling to 30 s; 10 in a row lock for 15 minutes. This does not slow down someone who holds a copy of the file.
- **Quantum computers, as far as the design reaches.** The vault is symmetric only (256-bit keys keep about 128-bit strength against Grover's algorithm). Nothing leaves the device through public-key encryption. Release signatures are Ed25519 **and** ML-DSA-65; both must verify.
- **Tampered downloads.** Releases carry SHA-256 checksums signed as above, plus SLSA build provenance. The app checks a downloaded update with its built-in key (Settings → Check a downloaded update).
- **The clipboard.** Copies are made by the app's Rust side, cleared after 30 seconds only if unchanged, and cleared on exit. Windows: kept out of clipboard history and cloud clipboard. macOS: marked ConcealedType. Linux: KDE's hint.
- **Screenshots.** On Windows and macOS the window asks to be excluded from capture.
- **The network.** The app makes no network requests; its content security policy blocks them.
- **Secrets in memory, partly.** Keys and decrypted entries in Rust are wiped when dropped. Values the window shows (a typed password, a revealed value, a generated password, a new recovery key) live in web-view memory the app cannot wipe.

## What it does not protect against

- **Malware running as you**: it can record what you type, read the screen or the process's memory.
- **A weak or reused master password** against someone with a copy of the file.
- **Someone who finds your recovery key**: it opens the vault as fully as the password. Replace it in Settings if it may have been seen.
- **Someone at your unlocked computer**, until it locks.
- **Old copies**: a backup or `vault.saltcellar.bak` opens with the credentials it had. Delete old backups after changing them.
- **An older copy of the vault put back** by someone with write access to your files. Saltcellar cannot tell an older copy of its file from the current one.
- **macOS Universal Clipboard**, and screen capture on **Linux**.
- **SSD remanence and swap files**: use full-disk encryption (BitLocker, FileVault, LUKS).

## Known limits

- **No independent audit.** The primitives come from RustCrypto's `chacha20poly1305`, `argon2`, `ml-dsa`, `sha2` and dalek's `ed25519-dalek`; the `ml-dsa` crate states it has never been independently audited, which is one reason it is used only alongside Ed25519. How Saltcellar combines them has been reviewed only by its maintainers.
- **Not code-signed.** SmartScreen and Gatekeeper warn on first run.
- **macOS and Linux builds** pass CI but have not been run on real machines by the maintainer.

## Reporting

Open a [security advisory](https://github.com/akshit-bansal11/saltcellar/security/advisories/new); it reaches the maintainer privately. Please do not open a public issue for something exploitable.
