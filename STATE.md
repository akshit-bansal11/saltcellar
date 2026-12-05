# STATE.md — Saltcellar

Snapshot, rewritten in place. Last updated 2026-12-05 (redesign).

## Where it stands

- **Saltcellar 1.0.0, rebuilt from scratch**, on branch `rebuild`; pull request to `main` open, not merged. The 1.x app is tag `legacy-1.1.0-final` and branch `legacy`.
- Stack (detected and recorded in `TECH-STACK.md`): Rust workspace (`crates/saltcellar-core`, `crates/saltcellar-sign`, `app` on Tauri 2.13), plain-JS page in `ui/`. Design: `docs/DESIGN.md`.
- CI run 47518350227 on `rebuild` (4a15a2c): all 14 jobs green, including page journeys in Chromium and WebKit and the `screens` artifact (every screen at 1280×800 and 640×480, light and dark).
- UI redesigned to the framed-sheet desktop style (DECISIONS.md). Draft pre-release `saltcellar-v1.0.0-test.1` (unsigned) carries this build for the maintainer to test.
- `main`'s branch protection requires `gate (lint, types, tests)` (read from the GitHub API 2026-12-05); `ci.yml` has a job with that exact name.

## Measured (CI, ubuntu-22.04, run 47496835084)

| What | Result | Target |
| --- | --- | --- |
| Unlock, Argon2id 128 MiB, 1,000 entries | 273 ms | ≤ 1 s |
| Save one entry in 1,000 | 1.70 ms | ≤ 50 ms |
| Peak RSS of the benchmark process | 191 MB | < 300 MiB |
| Core tests | 82 unit/property + 4 known-answer, all pass | |
| Fuzzing, 60 s per target | parse_vault 16.9 M, parse_legacy 6.4 M, verify_release 22.9 M runs; no crash | |

## Not verified

- The page is driven in Chromium and WebKit by `e2e/` against a fake Rust side (`e2e/fake-tauri.js`); the real app with its Rust side has never been driven on a desktop.
- macOS and Linux builds not run on hardware.
- `release.yml` has never run: it needs the release key (`OPEN_ITEMS.md`).

## Housekeeping on CI

No Rust or Node toolchain runs on the maintainer's machine. After a `Cargo.toml` change or a format failure: `gh workflow run lockfile.yml --ref <branch>`. It commits the lockfile, `cargo fmt` and Biome's safe fixes. Its commit does not start CI; push again afterwards.
