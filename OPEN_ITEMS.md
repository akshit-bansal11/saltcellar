# OPEN_ITEMS.md — Saltcellar

Deferred, accepted or unprovisioned work. An entry is **deleted** when done, never struck through.

| Item | Why it is open | What closing it means | Opened |
| --- | --- | --- | --- |
| Release key pair not made | The secret must be made and held by the maintainer; `crates/saltcellar-core/release-key.pub` is empty, so builds say "no release key" and `release.yml` refuses to run | Follow `docs/RELEASING.md` "One-time" steps; commit the public key | 2026-12-05 |
| No window has run on a real desktop | CI drives the page in Chromium and WebKit against `e2e/fake-tauri.js`; nothing drives the real app with its Rust side | A manual pass of every screen in the CI build on Windows: create (with and without recovery), unlock, recover, add/edit/delete, generator, export, restore, import a 1.x backup, check a download, idle lock | 2026-12-05 |
| macOS and Linux builds never run on real hardware | CI only | A person runs the dmg, AppImage and deb | 2026-12-05 |
| Not code-signed or notarized | Authenticode and Apple Developer Program cost money yearly | Sign in `release.yml`; the maintainer decides | 2026-12-05 |
| No pre-commit hook (CI-SPEC CI-10) | The maintainer's machine runs no toolchain; a hook would have nothing to run | Add one if contributors with toolchains appear | 2026-12-05 |
| Accepted advisories in `deny.toml` | Tauri's Linux GTK stack and tauri-utils pull unmaintained crates | Re-check by 2027-03-05, or when Tauri drops them | 2026-12-05 |
| `site/` describes the 1.x app | The website was kept as-is; its copy names AES-256-GCM and the 1.x format | Update the site's copy when 1.0.0 is released | 2026-12-05 |
| No CSV/.env importer | Only 1.x `.lokey` files are imported | Add one if a backup in another format must come in | 2026-12-05 |
| `windows-sys` held at 0.61.2 (latest 0.101.0) | The version 1.x's clipboard and dialog code was proven on | Let Dependabot move it with a CI run on Windows | 2026-12-05 |
| Temporary "Start from a Saltcellar 1.x file (.lokey)" link on the setup screen | Added for the maintainer to move the 1.x vault into a new vault and re-export it as `.saltcellar`; Settings → Import already covers 1.x files | Delete `legacyStartFlow` and its link in `ui/gates.js` before the signed 1.0.0 release | 2026-12-05 |
