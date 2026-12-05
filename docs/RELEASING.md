# Releasing

The release workflow builds the three platforms, writes `SHA256SUMS.txt`, signs it with Ed25519 + ML-DSA-65, attests provenance, and opens a **draft** release. It never publishes. It refuses to run without the signing key.

## One-time: make the release key pair

1. Open the latest green CI run of the branch you release from: `https://github.com/akshit-bansal11/saltcellar/actions/workflows/ci.yml`.
2. Under **Artifacts**, download `saltcellar-sign-Windows` and unzip it to a folder you control, for example `C:\Users\<you>\saltcellar-keys\`.
3. In PowerShell: `C:\Users\<you>\saltcellar-keys\saltcellar-sign.exe keygen C:\Users\<you>\saltcellar-keys`
   It writes `release-key.secret` (keep it secret: whoever has it can sign releases) and `release-key.pub`.
4. Store the secret in GitHub, from the file, never through chat:
   `gh secret set SALTCELLAR_SIGNING_KEY --repo akshit-bansal11/saltcellar < C:\Users\<you>\saltcellar-keys\release-key.secret`
   The secret is one line of hex starting `5343534b3100`, like `5343534b3100XXXXXXXX…` (140 characters).
5. Copy the contents of `release-key.pub` (hex, 3,980 characters, starting `5343504b3100`) into `crates/saltcellar-core/release-key.pub` in the repo and commit it. That is the key every later build trusts.
6. Keep an offline copy of `release-key.secret` (for example a USB stick in a drawer). If it is lost, a new key needs a new app release that users install by checksum, not by the in-app check.

## Each release

1. Bump `version` in `Cargo.toml` and `app/tauri.conf.json`, and give the `CHANGELOG.md` section its date.
2. Merge to `main`, then tag: `git tag -a saltcellar-v1.0.0 -m "Saltcellar 1.0.0"` and `git push origin saltcellar-v1.0.0`.
3. When the workflow finishes, read the draft at `https://github.com/akshit-bansal11/saltcellar/releases`, then publish it by hand.
