<p align="center"><img src="assets/logo.svg" width="96" alt="Saltcellar"></p>

# Saltcellar

Saltcellar keeps your passwords, environment keys and backup codes in one encrypted file on your own computer: Windows, macOS or Linux. One window, one file, no network.

There is no account, no sync and no server. The vault is a file on your disk, encrypted under a master password only you know. The cost is the cloud's benefit: nothing syncs to your phone, and if the disk dies, only a backup you made brings the vault back. It is a key → value sheet per project, with no username or URL fields and no browser autofill.

This is **Saltcellar 1.0.0, rebuilt from scratch** in 2026. The earlier app (1.0.0–1.1.0, 2025–2026) is kept as the tag [`legacy-1.1.0-final`](https://github.com/akshit-bansal11/saltcellar/tree/legacy-1.1.0-final). Its vaults and backups can be imported; see [Moving from Saltcellar 1.x](#moving-from-saltcellar-1x).

[![CI](https://github.com/akshit-bansal11/saltcellar/actions/workflows/ci.yml/badge.svg?branch=rebuild)](https://github.com/akshit-bansal11/saltcellar/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

## What protects your data, and against what

- **A copied vault file:** entries are sealed with **XChaCha20-Poly1305** under a random 256-bit data key. That key is sealed under a key derived from your master password with **Argon2id** (128 MiB, 3 passes), so every guess costs that much memory and time. A weak password is still the weak point; Saltcellar refuses passwords under 15 characters and ones found in leaked-password lists.
- **An edited vault file:** every byte of the header is authenticated. A file with a lowered cost, a swapped salt or any other change does not open.
- **Quantum computers:** the vault uses only symmetric cryptography with 256-bit keys, which a quantum computer weakens to roughly 128-bit strength, not to breakable. Nothing leaves the computer through public-key encryption, so there is nothing for someone to record now and decrypt later. Release files are signed with both **Ed25519 and ML-DSA-65** (FIPS 204), and both must verify. This is not a claim that anything is "quantum-proof": see [docs/DESIGN.md](docs/DESIGN.md#6-where-post-quantum-cryptography-is-used-and-where-it-is-not).
- **The clipboard and the screen:** copied values are cleared after 30 seconds and kept out of clipboard history where the system allows; one value is shown at a time; the window is hidden from screenshots on Windows and macOS.
- **Someone at an unlocked computer, partly:** the vault locks after 5 minutes idle and on close; exporting, changing the password and deleting everything ask for the password again.

What it does **not** protect against (malware on your computer, a weak password, a recovery key someone finds, an older copy put back in place) is in [SECURITY.md](SECURITY.md). **No independent security audit has been done.**

## Install

Download your system's file and `SHA256SUMS.txt` and `SHA256SUMS.txt.sig` from the [releases page](https://github.com/akshit-bansal11/saltcellar/releases). Release tags are named `saltcellar-v1.0.0` and later. No build is code-signed, so each system warns on the first run.

- **Windows 10/11 x64:** `Saltcellar-<version>.exe` is the whole app: no installer, no admin rights. SmartScreen asks first: **More info → Run anyway**.
- **macOS:** `Saltcellar-<version>-macos-universal.dmg`. Ad-hoc signed, not notarized: after the first refusal, open **System Settings → Privacy & Security → Open Anyway**.
- **Linux x86_64:** `Saltcellar-<version>-linux-x86_64.AppImage` (`chmod +x`, then run) or `Saltcellar-<version>-linux-amd64.deb` (`sudo apt install ./Saltcellar-<version>-linux-amd64.deb`). Needs WebKitGTK 4.1.

### Check the download

First install: compare the checksum, and check where it was built.

```text
sha256sum -c --ignore-missing SHA256SUMS.txt          # Linux
shasum -a 256 -c SHA256SUMS.txt --ignore-missing      # macOS
gh attestation verify <file> --repo akshit-bansal11/saltcellar
```

On Windows, in PowerShell: `(Get-FileHash .\Saltcellar-<version>.exe -Algorithm SHA256).Hash.ToLower()` must equal the line in `SHA256SUMS.txt`.

Later updates: in the app you already trust, **Settings → Check a downloaded update…** verifies the new file against the signed `SHA256SUMS.txt` with the Ed25519 and ML-DSA-65 key built into the app. Keep the three files in one folder.

## Use

- **First start:** choose a master password (15+ characters; a few random words work well), then a **recovery key** (recommended: 52 characters, shown once, which you type back to prove you saved it) or no recovery. There are no hints and no security questions.
- **Projects** keep the same key name apart: `DATABASE_URL` can exist in `web` and in `api`.
- **Keys:** add in the last row; show, copy, edit and delete on each row. Search filters the current project.
- **Generator** (Ctrl+G): 8–128 characters from the sets you choose, drawn from the system's random number generator.
- **Keyboard:** everything works from the keyboard; F1 lists the shortcuts, Ctrl+K opens the command palette. On a Mac use Cmd.
- **Backups:** Settings → Export backup… writes the encrypted vault file; it opens with the password (or recovery key) current when you exported. Restore from the first screen, on a computer with no vault.

### Where the vault lives

- Windows: `%LOCALAPPDATA%\saltcellar\vault.saltcellar` (for example `C:\Users\<you>\AppData\Local\saltcellar\vault.saltcellar`)
- macOS: `~/Library/Application Support/saltcellar/vault.saltcellar`
- Linux: `~/.local/share/saltcellar/vault.saltcellar` (or under `$XDG_DATA_HOME`)

Beside it: `vault.saltcellar.bak` (the previous version), `vault.saltcellar.lock` and `vault.saltcellar.lockout`. Set `SALTCELLAR_DIR` to keep them elsewhere.

## Moving from Saltcellar 1.x

1.x kept `vault.lokey` in the same folder. The new app never changes or deletes it.

1. Start Saltcellar 1.0.0 and create your new vault.
2. If `vault.lokey` is in the folder, the app offers **Import your Saltcellar 1.x vault**; otherwise use **Settings → Import a Saltcellar 1.x backup…** and choose your `.lokey` backup.
3. Type the master password that old vault or backup had. The app reports how many entries were added, replaced, kept and skipped.
4. Check your entries. Only then delete the old `vault.lokey`, `vault.lokey.bak`, `vault.lokey.lock` and `lockout.json` yourself.

## Develop

Rust stable (1.92+). On Linux, the WebKitGTK 4.1 and GTK development packages Tauri lists. The page is plain HTML, CSS and JavaScript in `ui/` with no build step.

```text
bash scripts/check.sh                     # the whole gate: format, lint, types, tests
cd app && cargo tauri build --no-bundle   # the app (needs tauri-cli)
```

CI runs the same gate, plus Windows and macOS tests, `cargo deny`, fuzzing, benchmarks and the builds. See [CONTRIBUTING.md](CONTRIBUTING.md) and [docs/DESIGN.md](docs/DESIGN.md).

## License

[MIT](LICENSE). Icons from [Lucide](https://lucide.dev) (ISC). The leaked-password list is derived from [SecLists](https://github.com/danielmiessler/SecLists) (MIT).
