//! Reads Saltcellar 1.x vaults and backups (`vault.lokey`, `*.lokey`), so
//! their entries can be merged into a new vault. Read-only: nothing is ever
//! written in the old format, and the old file is never changed.
//!
//! A 1.x file is JSON. Version 3 seals a random data key with AES-256-GCM
//! under an Argon2id key from the master password, and the entries under
//! that data key. Versions 1 and 2 seal the entries directly under the
//! password's key. Associated data strings below are exactly what 1.x wrote.
//!
//! The 1.x "inbox", written only by its removed command line, needed HPKE to
//! open. It is not supported: a file whose inbox still holds records is
//! refused with a way forward, rather than imported with values missing.

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    Error, Result,
    crypto::{self, KEY_LEN},
    error::corrupt,
    vault::Entry,
};

const FORMAT: &str = "lokey";
const GCM_NONCE_LEN: usize = 12;

/// What an import did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ImportReport {
    pub added: usize,
    /// Replaced an entry here that was older than the one in the backup.
    pub replaced: usize,
    /// Left alone: the entry here was as new as the backup's, or newer.
    pub kept: usize,
    /// Names or values this version does not accept.
    pub skipped: usize,
}

#[derive(Deserialize)]
pub(crate) struct LegacyFile {
    format: String,
    version: u32,
    kdf: LegacyKdf,
    salt: String,
    #[serde(default)]
    key: Option<Sealed>,
    body: Sealed,
    #[serde(default)]
    inbox: Vec<String>,
}

#[derive(Deserialize)]
struct LegacyKdf {
    m_kib: u32,
    t: u32,
    p: u32,
}

#[derive(Deserialize)]
struct Sealed {
    nonce: String,
    ct: String,
}

/// The 1.x body. Its `secret_key` (the inbox key) and a v1 `deletion` check
/// are unknown fields here, skipped without being stored.
#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct LegacyBody {
    entries: Vec<Entry>,
}

/// Parses and checks a 1.x header without deriving any key.
pub(crate) fn parse_header(bytes: &[u8]) -> Result<LegacyFile> {
    let file: LegacyFile = serde_json::from_slice(bytes)
        .map_err(|_| corrupt("This file is not a Saltcellar 1.x vault or backup."))?;
    if file.format != FORMAT {
        return Err(corrupt(
            "This file is not a Saltcellar 1.x vault or backup.",
        ));
    }
    if !(1..=3).contains(&file.version) {
        return Err(corrupt(
            "This backup is from a newer Saltcellar 1.x format than the importer knows.",
        ));
    }
    if file.version == 3 && file.key.is_none() {
        return Err(corrupt("This backup has no data key."));
    }
    // The bounds 1.x itself enforced: below them is a downgraded file, above
    // them a file made to exhaust memory.
    let sane = (19 * 1024..=1024 * 1024).contains(&file.kdf.m_kib)
        && (1..=16).contains(&file.kdf.t)
        && (1..=8).contains(&file.kdf.p);
    if !sane {
        return Err(corrupt(
            "This backup has unsafe key-derivation settings, so it was not opened.",
        ));
    }
    if file.version < 3 && !file.inbox.is_empty() {
        return Err(Error::Unsupported(
            "This backup still holds values added by the old command line. Open it once in \
             Saltcellar 1.1.0 (the legacy release), export a new backup, and import that.",
        ));
    }
    Ok(file)
}

/// Opens a 1.x file with its master password and returns its entries.
pub(crate) fn open_legacy(bytes: &[u8], password: &str) -> Result<Vec<Entry>> {
    let file = parse_header(bytes)?;
    let salt = unb64(&file.salt)?;
    let kek = crypto::argon2id(
        password.as_bytes(),
        &salt,
        file.kdf.m_kib,
        file.kdf.t,
        file.kdf.p,
    )?;
    let params = format!("argon2id|{}|{}|{}", file.kdf.m_kib, file.kdf.t, file.kdf.p);
    let plain = match &file.key {
        Some(sealed_key) if file.version == 3 => {
            let aad = format!("{FORMAT}|3|password|{params}|{}", file.salt);
            let dek =
                gcm_open(&kek, sealed_key, aad.as_bytes())?.ok_or(Error::WrongBackupPassword)?;
            let dek: [u8; KEY_LEN] = dek
                .as_slice()
                .try_into()
                .map_err(|_| corrupt("This backup's data key has the wrong length."))?;
            let dek = Zeroizing::new(dek);
            gcm_open(&dek, &file.body, format!("{FORMAT}|3|body").as_bytes())?
                .ok_or_else(|| corrupt("This backup was modified or damaged."))?
        }
        _ => {
            let aad = format!("{FORMAT}|{}|{params}|{}", file.version, file.salt);
            gcm_open(&kek, &file.body, aad.as_bytes())?.ok_or(Error::WrongBackupPassword)?
        }
    };
    let mut body: LegacyBody = serde_json::from_slice(&plain)
        .map_err(|_| corrupt("This backup's contents are not readable."))?;
    Ok(std::mem::take(&mut body.entries))
}

fn gcm_open(
    key: &[u8; KEY_LEN],
    sealed: &Sealed,
    aad: &[u8],
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let nonce: [u8; GCM_NONCE_LEN] = unb64(&sealed.nonce)?
        .try_into()
        .map_err(|_| corrupt("This backup has a damaged nonce."))?;
    let ct = unb64(&sealed.ct)?;
    Ok(Aes256Gcm::new(&(*key).into())
        .decrypt(&Nonce::from(nonce), Payload { msg: &ct, aad })
        .ok()
        .map(Zeroizing::new))
}

fn unb64(text: &str) -> Result<Vec<u8>> {
    STANDARD
        .decode(text)
        .map_err(|_| corrupt("This backup contains invalid base64."))
}

#[cfg(test)]
mod tests {
    //! Every fixture here is synthetic: written by `legacy_file` from fake
    //! entries, in the exact layout 1.x produced. No real vault or backup is
    //! read by any test.

    use super::*;

    const PASSWORD: &str = "synthetic fixture password";
    /// The 1.x floor, used only to keep fixtures fast; it is not a setting
    /// the new vault can ever use.
    const M_KIB: u32 = 19 * 1024;

    fn seal(key: &[u8; KEY_LEN], plain: &[u8], aad: &str) -> serde_json::Value {
        let nonce: [u8; GCM_NONCE_LEN] = crypto::random();
        let ct = Aes256Gcm::new(&(*key).into())
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: plain,
                    aad: aad.as_bytes(),
                },
            )
            .unwrap();
        serde_json::json!({ "nonce": STANDARD.encode(nonce), "ct": STANDARD.encode(ct) })
    }

    fn fake_body() -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "secret_key": "",
            "entries": [
                { "project": "default", "key": "FAKE_TOKEN", "value": "not-a-real-secret-1", "updated": 100 },
                { "project": "web", "key": "DATABASE_URL", "value": "postgres://fake:fake@localhost/db", "updated": 200 },
                { "project": "web", "key": "bad=name", "value": "x", "updated": 300 }
            ]
        }))
        .unwrap()
    }

    /// A 1.x file of `version`, built the way 1.x built it.
    fn legacy_file(version: u32, inbox: &[&str]) -> Vec<u8> {
        let salt: [u8; 16] = crypto::random();
        let salt_b64 = STANDARD.encode(salt);
        let kek = crypto::argon2id(PASSWORD.as_bytes(), &salt, M_KIB, 3, 1).unwrap();
        let params = format!("argon2id|{M_KIB}|3|1");
        let mut file = serde_json::json!({
            "format": "lokey",
            "version": version,
            "kdf": { "m_kib": M_KIB, "t": 3, "p": 1 },
            "salt": salt_b64,
            "inbox": inbox,
        });
        if version == 3 {
            let dek: [u8; KEY_LEN] = crypto::random();
            file["key"] = seal(&kek, &dek, &format!("lokey|3|password|{params}|{salt_b64}"));
            file["body"] = seal(&dek, &fake_body(), "lokey|3|body");
        } else {
            file["body"] = seal(
                &kek,
                &fake_body(),
                &format!("lokey|{version}|{params}|{salt_b64}"),
            );
        }
        serde_json::to_vec(&file).unwrap()
    }

    #[test]
    fn a_v3_backup_opens_with_its_password() {
        let entries = open_legacy(&legacy_file(3, &[]), PASSWORD).unwrap();

        assert_eq!(entries.len(), 3);
        assert_eq!(entries[1].value, "postgres://fake:fake@localhost/db");
    }

    #[test]
    fn a_v2_file_without_an_inbox_opens() {
        let entries = open_legacy(&legacy_file(2, &[]), PASSWORD).unwrap();

        assert_eq!(entries[0].key, "FAKE_TOKEN");
    }

    #[test]
    fn a_wrong_password_is_reported_as_such() {
        assert!(matches!(
            open_legacy(&legacy_file(3, &[]), "not the password at all"),
            Err(Error::WrongBackupPassword)
        ));
    }

    #[test]
    fn an_old_file_with_inbox_records_is_refused_before_any_derivation() {
        let file = legacy_file(2, &["AAAA"]);

        assert!(matches!(parse_header(&file), Err(Error::Unsupported(_))));
    }

    #[test]
    fn an_edited_salt_or_cost_fails_to_open() {
        let mut file: serde_json::Value = serde_json::from_slice(&legacy_file(3, &[])).unwrap();
        file["kdf"]["t"] = 2.into();

        let opened = open_legacy(&serde_json::to_vec(&file).unwrap(), PASSWORD);

        assert!(matches!(opened, Err(Error::WrongBackupPassword)));
    }

    #[test]
    fn unsafe_settings_and_other_formats_are_refused() {
        let mut file: serde_json::Value = serde_json::from_slice(&legacy_file(3, &[])).unwrap();
        file["kdf"]["m_kib"] = 1024.into();
        assert!(parse_header(&serde_json::to_vec(&file).unwrap()).is_err());

        file["format"] = "something-else".into();
        assert!(parse_header(&serde_json::to_vec(&file).unwrap()).is_err());
        assert!(parse_header(b"not json").is_err());
    }

    #[test]
    fn importing_merges_and_skips_names_this_version_refuses() {
        let dir = tempfile::tempdir().unwrap();
        let backup = dir.path().join("backup.lokey");
        std::fs::write(&backup, legacy_file(3, &[])).unwrap();
        let store = crate::Store::at(dir.path().join("vault"));
        store.create("correct horse battery staple", false).unwrap();
        let mut session = store.unlock("correct horse battery staple").unwrap();
        session.put("web", "DATABASE_URL", "newer-here").unwrap();

        let report = session.import_legacy(&backup, PASSWORD).unwrap();

        assert_eq!(
            report,
            ImportReport {
                added: 1,
                replaced: 0,
                kept: 1,
                skipped: 1
            }
        );
        assert_eq!(
            session.get("web", "DATABASE_URL").unwrap().value,
            "newer-here"
        );
        assert_eq!(
            session.get("default", "FAKE_TOKEN").unwrap().value,
            "not-a-real-secret-1"
        );
    }
}
