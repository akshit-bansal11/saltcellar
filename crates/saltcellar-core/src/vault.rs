//! Vault operations. Everything starts from `Store::create`, `unlock`,
//! `recover` or `restore`, and runs on the returned `Session`.
//!
//! Key hierarchy: Argon2id turns the master password (and, if the owner made
//! one, the recovery key) into a key-encryption key. Each one seals the same
//! random 256-bit data key into its own slot; the data key seals the entries.
//! A password change seals a fresh data key, so an old password together with
//! an old copy of the file opens only that old copy.

use std::{fmt, path::Path};

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    Error, Result,
    crypto::{self, KEY_LEN, KdfParams, Key, SALT_LEN},
    error::corrupt,
    format::{Slot, SlotKind, VaultFile, slot_aad},
    import::{self, ImportReport},
    lockout, names, password,
    store::{History, Store, read_capped},
};

/// A recovery key as the owner writes it down. Shown once, never stored.
pub type RecoveryKey = Zeroizing<String>;

/// Bodies are padded to a multiple of this, so the file size says little
/// about how many entries the vault holds.
const PAD_TO: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChangeKind {
    Added,
    Replaced,
}

/// The decrypted entries. Zeroed when dropped.
#[derive(Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(crate) struct Body {
    pub entries: Vec<Entry>,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Entry {
    pub project: String,
    pub key: String,
    pub value: String,
    /// Unix seconds of the last change.
    pub updated: u64,
}

/// Never prints the value, so an entry can be debug-printed safely.
impl fmt::Debug for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Entry")
            .field("project", &self.project)
            .field("key", &self.key)
            .field("value", &"<redacted>")
            .field("updated", &self.updated)
            .finish()
    }
}

impl Store {
    /// Creates a new vault. With `recovery`, returns the recovery key that
    /// also opens it. Fails if a vault already exists.
    pub fn create(&self, master: &str, recovery: bool) -> Result<Option<RecoveryKey>> {
        password::check_new("master", master)?;
        let (kek, salt) = password_key(master, KdfParams::DEFAULT)?;
        let (file, _, recovery_key) =
            seal_new(KdfParams::DEFAULT, &kek, salt, &Body::default(), recovery)?;
        self.locked(|store| {
            if store.exists() {
                return Err(Error::VaultExists);
            }
            store.write(&file, History::Keep)
        })?;
        Ok(recovery_key)
    }

    /// Opens the vault with the master password. A wrong one counts toward
    /// the lockout and carries a `wait` the caller sleeps before answering,
    /// outside the file lock.
    pub fn unlock(&self, master: &str) -> Result<Session> {
        self.locked(|store| {
            let file = store.read()?;
            store.open_with(&file, master)
        })
    }

    /// Opens the vault with its recovery key and sets a new master password.
    /// Returns a new recovery key; the one used stops working.
    pub fn recover(&self, recovery_key: &str, new_master: &str) -> Result<(Session, RecoveryKey)> {
        password::check_new("master", new_master)?;
        let secret = crypto::parse_recovery_key(recovery_key).ok_or(Error::BadRecoveryKey)?;
        self.locked(|store| {
            lockout::check(store.dir())?;
            let file = store.read()?;
            let slot = file.slot(SlotKind::Recovery).ok_or(Error::NoRecovery)?;
            let rkek = crypto::derive_key(&secret[..], &slot.salt, file.kdf)?;
            let Some(dek) = unwrap_slot(&file, slot, &rkek)? else {
                return Err(lockout::fail(store.dir()));
            };
            lockout::clear(store.dir())?;
            let body = open_body(&file, &dek)?;

            let (kek, salt) = password_key(new_master, KdfParams::DEFAULT)?;
            let (file, dek, fresh) = seal_new(KdfParams::DEFAULT, &kek, salt, &body, true)?;
            store.write(&file, History::Forget)?;
            let fresh = fresh.ok_or_else(|| corrupt("No recovery key was made."))?;
            let session = Session {
                store: store.clone(),
                kek,
                dek,
                body,
            };
            Ok((session, fresh))
        })
    }

    /// Makes the backup at `backup` this computer's vault, if its master
    /// password opens it, and only when there is no vault here. The restored
    /// vault gets a new data key, and a new recovery key (returned) when the
    /// backup had one: a recovery key replaced since, perhaps because it
    /// leaked, never opens the restored vault.
    pub fn restore(&self, backup: &Path, master: &str) -> Result<(Session, Option<RecoveryKey>)> {
        let file = VaultFile::parse(&read_capped(backup)?)?;
        self.locked(|store| {
            if store.exists() {
                return Err(Error::VaultExists);
            }
            let mut session = store.open_with(&file, master)?;
            let salt = file
                .slot(SlotKind::Password)
                .map(|slot| slot.salt)
                .ok_or_else(|| corrupt("The backup has no password slot."))?;
            let recovery = file.slot(SlotKind::Recovery).is_some();
            let (fresh, dek, recovery_key) =
                seal_new(file.kdf, &session.kek, salt, &session.body, recovery)?;
            store.write(&fresh, History::Keep)?;
            session.dek = dek;
            Ok((session, recovery_key))
        })
    }

    fn open_with(&self, file: &VaultFile, master: &str) -> Result<Session> {
        lockout::check(self.dir())?;
        let slot = file
            .slot(SlotKind::Password)
            .ok_or_else(|| corrupt("The vault has no password slot."))?;
        let kek = crypto::derive_key(master.as_bytes(), &slot.salt, file.kdf)?;
        let Some(dek) = unwrap_slot(file, slot, &kek)? else {
            return Err(lockout::fail(self.dir()));
        };
        lockout::clear(self.dir())?;
        let body = open_body(file, &dek)?;
        Ok(Session {
            store: self.clone(),
            kek,
            dek,
            body,
        })
    }
}

/// An unlocked vault. Dropping it zeroes both keys and every value.
pub struct Session {
    store: Store,
    /// The master password's key-encryption key; it opens the password slot.
    kek: Key,
    dek: Key,
    body: Body,
}

impl Session {
    pub fn store(&self) -> &Store {
        &self.store
    }

    /// Every entry, in the order it was added.
    pub fn entries(&self) -> &[Entry] {
        &self.body.entries
    }

    /// Project names with their entry counts, `default` first, then by name.
    pub fn projects(&self) -> Vec<(String, usize)> {
        let mut projects: Vec<(String, usize)> = Vec::new();
        for entry in &self.body.entries {
            match projects
                .iter_mut()
                .find(|(name, _)| names::same(name, &entry.project))
            {
                Some((_, count)) => *count += 1,
                None => projects.push((entry.project.clone(), 1)),
            }
        }
        projects.sort_by_key(|(name, _)| {
            (
                !names::same(name, names::DEFAULT_PROJECT),
                name.to_lowercase(),
            )
        });
        projects
    }

    pub fn get(&self, project: &str, key: &str) -> Result<&Entry> {
        self.body
            .entries
            .iter()
            .find(|entry| names::same(&entry.project, project) && names::same(&entry.key, key))
            .ok_or_else(|| Error::NotFound {
                project: project.into(),
                key: key.into(),
            })
    }

    /// Re-reads the file, picking up changes made by another window.
    pub fn refresh(&mut self) -> Result<()> {
        let store = self.store.clone();
        store.locked(|store| self.reload(&store.read()?))
    }

    /// Adds or replaces a value.
    pub fn put(&mut self, project: &str, key: &str, value: &str) -> Result<ChangeKind> {
        names::check_name("project", project)?;
        names::check_name("key", key)?;
        names::check_value(value)?;
        let now = lockout::now();
        self.transact(History::Keep, |body| {
            Ok(upsert(&mut body.entries, project, key, value, now))
        })
    }

    pub fn delete_key(&mut self, project: &str, key: &str) -> Result<()> {
        self.transact(History::Forget, |body| {
            let before = body.entries.len();
            body.entries.retain(|entry| {
                !(names::same(&entry.project, project) && names::same(&entry.key, key))
            });
            if body.entries.len() == before {
                return Err(Error::NotFound {
                    project: project.into(),
                    key: key.into(),
                });
            }
            Ok(())
        })
    }

    /// Removes a project and every key in it. Returns how many keys went.
    pub fn delete_project(&mut self, project: &str) -> Result<usize> {
        self.transact(History::Forget, |body| {
            let before = body.entries.len();
            body.entries
                .retain(|entry| !names::same(&entry.project, project));
            match before - body.entries.len() {
                0 => Err(Error::NotFound {
                    project: project.into(),
                    key: "*".into(),
                }),
                removed => Ok(removed),
            }
        })
    }

    /// Removes every key in every project. The vault and its password stay.
    pub fn truncate(&mut self) -> Result<usize> {
        self.transact(History::Forget, |body| {
            let removed = body.entries.len();
            body.entries.clear();
            Ok(removed)
        })
    }

    /// Changes the master password and seals a new data key, at today's
    /// default cost. Other windows go `Stale`. When the vault has a recovery
    /// key, returns its replacement: the old one opens only older copies.
    pub fn change_master(&mut self, new_master: &str) -> Result<Option<RecoveryKey>> {
        password::check_new("master", new_master)?;
        let store = self.store.clone();
        store.locked(|store| {
            let file = store.read()?;
            self.reload(&file)?;
            let recovery = file.slot(SlotKind::Recovery).is_some();
            let (kek, salt) = password_key(new_master, KdfParams::DEFAULT)?;
            let (fresh, dek, recovery_key) =
                seal_new(KdfParams::DEFAULT, &kek, salt, &self.body, recovery)?;
            store.write(&fresh, History::Forget)?;
            self.kek = kek;
            self.dek = dek;
            Ok(recovery_key)
        })
    }

    /// Issues a new recovery key (`on`) or removes it. A new data key is
    /// sealed either way, so a previous recovery key opens nothing saved
    /// from now on.
    pub fn set_recovery(&mut self, on: bool) -> Result<Option<RecoveryKey>> {
        let store = self.store.clone();
        store.locked(|store| {
            let file = store.read()?;
            self.reload(&file)?;
            let salt = file
                .slot(SlotKind::Password)
                .map(|slot| slot.salt)
                .ok_or_else(|| corrupt("The vault has no password slot."))?;
            let (fresh, dek, recovery_key) = seal_new(file.kdf, &self.kek, salt, &self.body, on)?;
            store.write(&fresh, History::Forget)?;
            self.dek = dek;
            Ok(recovery_key)
        })
    }

    pub fn has_recovery(&self) -> bool {
        self.store
            .locked(Store::read)
            .is_ok_and(|file| file.slot(SlotKind::Recovery).is_some())
    }

    /// Asks for the master password again, before an action that takes a
    /// copy away or cannot be undone. A wrong one counts toward the lockout.
    pub fn verify_master(&self, master: &str) -> Result<()> {
        self.store.locked(|store| {
            lockout::check(store.dir())?;
            let file = store.read()?;
            let slot = file
                .slot(SlotKind::Password)
                .ok_or_else(|| corrupt("The vault has no password slot."))?;
            let kek = crypto::derive_key(master.as_bytes(), &slot.salt, file.kdf)?;
            if unwrap_slot(&file, slot, &kek)?.is_none() {
                return Err(lockout::fail(store.dir()));
            }
            lockout::clear(store.dir())
        })
    }

    /// Writes a backup to `dest`: the vault file as it is, still encrypted,
    /// opened later by the master password or recovery key current now.
    pub fn export(&mut self, dest: &Path) -> Result<()> {
        let store = self.store.clone();
        store.locked(|store| {
            self.reload(&store.read()?)?;
            store.copy_to(dest)
        })
    }

    /// Merges a Saltcellar 1.x vault or backup into this vault. An entry
    /// already here is replaced only by a newer one from the backup.
    pub fn import_legacy(&mut self, backup: &Path, backup_password: &str) -> Result<ImportReport> {
        let imported = import::open_legacy(&read_capped(backup)?, backup_password)?;
        self.transact(History::Keep, |body| {
            let mut report = ImportReport::default();
            for entry in imported.iter() {
                let valid = names::check_name("project", &entry.project).is_ok()
                    && names::check_name("key", &entry.key).is_ok()
                    && names::check_value(&entry.value).is_ok();
                let newer = body.entries.iter().find(|have| {
                    names::same(&have.project, &entry.project) && names::same(&have.key, &entry.key)
                });
                match newer {
                    _ if !valid => report.skipped += 1,
                    Some(have) if have.updated >= entry.updated => report.kept += 1,
                    _ => match upsert(
                        &mut body.entries,
                        &entry.project,
                        &entry.key,
                        &entry.value,
                        entry.updated,
                    ) {
                        ChangeKind::Added => report.added += 1,
                        ChangeKind::Replaced => report.replaced += 1,
                    },
                }
            }
            Ok(report)
        })
    }

    /// Lock, re-read, apply, write. `apply` sees the freshest body.
    fn transact<T>(
        &mut self,
        history: History,
        apply: impl FnOnce(&mut Body) -> Result<T>,
    ) -> Result<T> {
        let store = self.store.clone();
        store.locked(|store| {
            let mut file = store.read()?;
            self.reload(&file)?;
            let out = apply(&mut self.body)?;
            reseal(&self.dek, &self.body, &mut file)?;
            store.write(&file, history)?;
            Ok(out)
        })
    }

    /// Takes the data key and body from the file. `Stale` when the master
    /// password was changed elsewhere; a new recovery key made elsewhere is
    /// picked up silently.
    fn reload(&mut self, file: &VaultFile) -> Result<()> {
        let slot = file.slot(SlotKind::Password).ok_or(Error::Stale)?;
        let dek = unwrap_slot(file, slot, &self.kek)?.ok_or(Error::Stale)?;
        self.body = open_body(file, &dek)?;
        self.dek = dek;
        Ok(())
    }
}

/// The key for a master password under a fresh salt.
fn password_key(master: &str, kdf: KdfParams) -> Result<(Key, [u8; SALT_LEN])> {
    let salt: [u8; SALT_LEN] = crypto::random();
    Ok((crypto::derive_key(master.as_bytes(), &salt, kdf)?, salt))
}

/// A complete new file: a fresh data key, sealed under `kek` (whose salt is
/// `salt`) and, with `recovery`, under a fresh recovery key, which is returned.
fn seal_new(
    kdf: KdfParams,
    kek: &Key,
    salt: [u8; SALT_LEN],
    body: &Body,
    recovery: bool,
) -> Result<(VaultFile, Key, Option<RecoveryKey>)> {
    let dek = crypto::new_key();
    let mut slots = vec![wrap(kdf, SlotKind::Password, salt, kek, &dek)];
    let mut recovery_key = None;
    if recovery {
        let (secret, text) = crypto::new_recovery_key();
        let rsalt: [u8; SALT_LEN] = crypto::random();
        let rkek = crypto::derive_key(&secret[..], &rsalt, kdf)?;
        slots.push(wrap(kdf, SlotKind::Recovery, rsalt, &rkek, &dek));
        recovery_key = Some(text);
    }
    let mut file = VaultFile {
        kdf,
        slots,
        body_nonce: [0; crypto::NONCE_LEN],
        body: Vec::new(),
    };
    reseal(&dek, body, &mut file)?;
    Ok((file, dek, recovery_key))
}

fn wrap(kdf: KdfParams, kind: SlotKind, salt: [u8; SALT_LEN], kek: &Key, dek: &Key) -> Slot {
    let (nonce, ct) = crypto::seal(kek, &dek[..], &slot_aad(kdf, kind, &salt));
    let mut wrapped = [0u8; crate::format::WRAPPED_LEN];
    wrapped.copy_from_slice(&ct);
    Slot {
        kind,
        salt,
        nonce,
        wrapped,
    }
}

/// The data key in `slot`, if `kek` opens it. `None` means a wrong key or an
/// edited header; both are treated as a wrong password.
fn unwrap_slot(file: &VaultFile, slot: &Slot, kek: &Key) -> Result<Option<Key>> {
    let aad = slot_aad(file.kdf, slot.kind, &slot.salt);
    let Some(plain) = crypto::open(kek, &slot.nonce, &slot.wrapped, &aad) else {
        return Ok(None);
    };
    if plain.len() != KEY_LEN {
        return Err(corrupt("The vault's data key has the wrong length."));
    }
    let mut dek = Zeroizing::new([0u8; KEY_LEN]);
    dek.copy_from_slice(&plain);
    Ok(Some(dek))
}

/// Seals `body` into `file` under `dek`, bound to every byte before it.
fn reseal(dek: &Key, body: &Body, file: &mut VaultFile) -> Result<()> {
    let plain = pack(body)?;
    let (nonce, ct) = crypto::seal(dek, &plain, &file.prefix());
    file.body_nonce = nonce;
    file.body = ct;
    Ok(())
}

/// A slot opened but the body did not: the file was edited after it was written.
fn open_body(file: &VaultFile, dek: &Key) -> Result<Body> {
    let plain = crypto::open(dek, &file.body_nonce, &file.body, &file.prefix())
        .ok_or_else(|| corrupt("The vault file was modified or damaged, so it was not opened."))?;
    unpack(&plain)
}

/// Length, JSON, then zeros up to a multiple of `PAD_TO`. The buffer is
/// sized once, so it is never reallocated and copied while holding values.
fn pack(body: &Body) -> Result<Zeroizing<Vec<u8>>> {
    let json = Zeroizing::new(
        serde_json::to_vec(body).map_err(|_| corrupt("The vault could not be saved."))?,
    );
    let len = u32::try_from(json.len())
        .map_err(|_| Error::TooLarge("The vault is too large to save.".into()))?;
    let total = (4 + json.len()).div_ceil(PAD_TO) * PAD_TO;
    let mut out = Zeroizing::new(Vec::with_capacity(total));
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&json);
    out.resize(total, 0);
    Ok(out)
}

fn unpack(plain: &[u8]) -> Result<Body> {
    let unreadable = || corrupt("The vault's contents are not readable.");
    let len_bytes: [u8; 4] = plain
        .get(..4)
        .and_then(|b| b.try_into().ok())
        .ok_or_else(unreadable)?;
    let len = u32::from_le_bytes(len_bytes) as usize;
    let json = plain.get(4..4 + len).ok_or_else(unreadable)?;
    // The parser's own message can quote the input, which here is a value.
    serde_json::from_slice(json).map_err(|_| unreadable())
}

fn upsert(entries: &mut Vec<Entry>, project: &str, key: &str, value: &str, at: u64) -> ChangeKind {
    let existing = entries
        .iter_mut()
        .find(|entry| names::same(&entry.project, project) && names::same(&entry.key, key));
    match existing {
        Some(entry) => {
            entry.value.zeroize();
            entry.value = value.into();
            entry.key = key.into();
            entry.updated = at;
            ChangeKind::Replaced
        }
        None => {
            entries.push(Entry {
                project: project.into(),
                key: key.into(),
                value: value.into(),
                updated: at,
            });
            ChangeKind::Added
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use proptest::prelude::*;

    use super::*;

    const MASTER: &str = "correct horse battery staple";
    const OTHER: &str = "a different long passphrase";

    fn store() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path());
        (dir, store)
    }

    fn body_with(entries: &[(&str, &str, &str)]) -> Body {
        Body {
            entries: entries
                .iter()
                .map(|(project, key, value)| Entry {
                    project: (*project).into(),
                    key: (*key).into(),
                    value: (*value).into(),
                    updated: 1,
                })
                .collect(),
        }
    }

    #[test]
    fn create_put_lock_unlock_keeps_the_value() {
        let (_dir, store) = store();
        store.create(MASTER, false).unwrap();
        let mut session = store.unlock(MASTER).unwrap();
        session.put("web", "API_KEY", "sk-live-1").unwrap();
        drop(session);

        let session = store.unlock(MASTER).unwrap();

        assert_eq!(session.get("WEB", "api_key").unwrap().value, "sk-live-1");
    }

    #[test]
    fn a_wrong_password_counts_toward_the_lockout() {
        let (_dir, store) = store();
        store.create(MASTER, false).unwrap();

        let wrong = store.unlock(OTHER);

        assert!(matches!(
            wrong,
            Err(Error::WrongPassword {
                attempts_left: 9,
                ..
            })
        ));
        assert!(store.unlock(MASTER).is_ok());
    }

    #[test]
    fn the_file_never_holds_a_value_in_the_clear() {
        let (_dir, store) = store();
        store.create(MASTER, false).unwrap();
        let mut session = store.unlock(MASTER).unwrap();
        session
            .put("web", "TOKEN", "plain-text-marker-123")
            .unwrap();

        let bytes = fs::read(store.vault_path()).unwrap();

        assert!(!bytes.windows(21).any(|w| w == b"plain-text-marker-123"));
        assert!(!bytes.windows(5).any(|w| w == b"TOKEN"));
    }

    #[test]
    fn every_flipped_byte_of_the_file_stops_it_opening() {
        let (_dir, store) = store();
        store.create(MASTER, false).unwrap();
        let session = store.unlock(MASTER).unwrap();
        let file = store.locked(Store::read).unwrap();
        let good = file.encode();
        // One derivation, then every byte of the file flipped in turn.
        for index in 0..good.len() {
            let mut bad = good.clone();
            bad[index] ^= 0x01;
            let Ok(parsed) = VaultFile::parse(&bad) else {
                continue;
            };
            let opened = parsed
                .slot(SlotKind::Password)
                .and_then(|slot| unwrap_slot(&parsed, slot, &session.kek).ok().flatten())
                .and_then(|dek| open_body(&parsed, &dek).ok());
            assert!(
                opened.is_none(),
                "flipping byte {index} still opened the vault"
            );
        }
    }

    #[test]
    fn a_header_with_a_weaker_but_legal_cost_does_not_open() {
        let (_dir, store) = store();
        store.create(MASTER, false).unwrap();
        let mut bytes = fs::read(store.vault_path()).unwrap();
        // 128 MiB → 64 MiB: still inside the bounds, so only the AAD catches it.
        bytes[10..14].copy_from_slice(&(64u32 * 1024).to_le_bytes());
        fs::write(store.vault_path(), &bytes).unwrap();

        assert!(matches!(
            store.unlock(MASTER),
            Err(Error::WrongPassword { .. })
        ));
    }

    #[test]
    fn recovery_opens_and_issues_a_new_key_the_old_one_stops_working() {
        let (_dir, store) = store();
        let first = store.create(MASTER, true).unwrap().unwrap();

        let (_, second) = store.recover(&first, OTHER).unwrap();

        assert!(store.unlock(OTHER).is_ok());
        assert!(matches!(
            store.recover(&first, MASTER),
            Err(Error::WrongPassword { .. })
        ));
        assert!(store.recover(&second, MASTER).is_ok());
    }

    #[test]
    fn changing_the_password_leaves_an_old_copy_opening_only_the_old_contents() {
        let (dir, store) = store();
        store.create(MASTER, false).unwrap();
        let mut session = store.unlock(MASTER).unwrap();
        session.put("web", "A", "old").unwrap();
        let old_copy = dir.path().join("old.saltcellar");
        session.export(&old_copy).unwrap();

        session.change_master(OTHER).unwrap();
        session.put("web", "A", "new").unwrap();

        assert!(matches!(
            store.unlock(MASTER),
            Err(Error::WrongPassword { .. })
        ));
        let old = VaultFile::parse(&fs::read(&old_copy).unwrap()).unwrap();
        let slot = old.slot(SlotKind::Password).unwrap();
        let kek = crypto::derive_key(MASTER.as_bytes(), &slot.salt, old.kdf).unwrap();
        let dek = unwrap_slot(&old, slot, &kek).unwrap().unwrap();
        assert_eq!(open_body(&old, &dek).unwrap().entries[0].value, "old");
    }

    #[test]
    fn another_window_changing_the_password_makes_this_session_stale() {
        let (_dir, store) = store();
        store.create(MASTER, false).unwrap();
        let mut first = store.unlock(MASTER).unwrap();
        let mut second = store.unlock(MASTER).unwrap();

        second.change_master(OTHER).unwrap();

        assert!(matches!(first.put("web", "A", "x"), Err(Error::Stale)));
    }

    #[test]
    fn two_windows_merge_instead_of_overwriting() {
        let (_dir, store) = store();
        store.create(MASTER, false).unwrap();
        let mut first = store.unlock(MASTER).unwrap();
        let mut second = store.unlock(MASTER).unwrap();

        first.put("web", "A", "1").unwrap();
        second.put("web", "B", "2").unwrap();

        let session = store.unlock(MASTER).unwrap();
        assert_eq!(session.entries().len(), 2);
    }

    #[test]
    fn export_then_restore_on_an_empty_folder() {
        let (dir, store) = store();
        store.create(MASTER, true).unwrap();
        let mut session = store.unlock(MASTER).unwrap();
        session.put("web", "A", "1").unwrap();
        let backup = dir.path().join("backup.saltcellar");
        session.export(&backup).unwrap();

        let other_dir = tempfile::tempdir().unwrap();
        let (restored, recovery) = Store::at(other_dir.path())
            .restore(&backup, MASTER)
            .unwrap();

        assert_eq!(restored.get("web", "A").unwrap().value, "1");
        assert!(recovery.is_some());
        assert!(matches!(
            store.restore(&backup, MASTER),
            Err(Error::VaultExists)
        ));
    }

    #[test]
    fn deleting_and_truncating_rewrite_the_bak_file() {
        let (dir, store) = store();
        store.create(MASTER, false).unwrap();
        let mut session = store.unlock(MASTER).unwrap();
        session.put("web", "A", "1").unwrap();
        session.put("web", "B", "2").unwrap();

        session.delete_key("web", "a").unwrap();
        assert_eq!(
            fs::read(dir.path().join("vault.saltcellar.bak")).unwrap(),
            fs::read(store.vault_path()).unwrap()
        );
        assert_eq!(session.truncate().unwrap(), 1);
        assert!(session.entries().is_empty());
    }

    #[test]
    fn projects_count_entries_with_default_first() {
        let (_dir, store) = store();
        store.create(MASTER, false).unwrap();
        let mut session = store.unlock(MASTER).unwrap();
        session.put("zeta", "A", "1").unwrap();
        session.put("default", "B", "2").unwrap();
        session.put("alpha", "C", "3").unwrap();
        session.put("Alpha", "D", "4").unwrap();

        assert_eq!(
            session.projects(),
            vec![
                (String::from("default"), 1),
                (String::from("alpha"), 2),
                (String::from("zeta"), 1)
            ]
        );
    }

    #[test]
    fn a_body_parse_error_never_quotes_the_contents() {
        let mut plain = 20u32.to_le_bytes().to_vec();
        plain.extend_from_slice(br#"{"entries":"secret"}"#);

        let message = unpack(&plain).err().unwrap().to_string();

        assert!(!message.contains("secret"));
    }

    #[test]
    fn entry_debug_output_hides_the_value() {
        let printed = format!("{:?}", body_with(&[("web", "K", "sk-live-123")]).entries[0]);

        assert!(!printed.contains("sk-live-123"));
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        #[test]
        fn pack_unpack_round_trips_and_pads(entries in proptest::collection::vec(
            ("[a-z]{1,8}", "[A-Z_]{1,12}", ".{0,200}"), 0..30)) {
            let body = Body {
                entries: entries.iter().map(|(p, k, v)| Entry {
                    project: p.clone(), key: k.clone(), value: v.clone(), updated: 7,
                }).collect(),
            };
            let packed = pack(&body).unwrap();
            prop_assert_eq!(packed.len() % PAD_TO, 0);
            let back = unpack(&packed).unwrap();
            prop_assert_eq!(back.entries.len(), body.entries.len());
            for (a, b) in back.entries.iter().zip(body.entries.iter()) {
                prop_assert_eq!(&a.value, &b.value);
            }
        }

        #[test]
        fn reseal_open_round_trips_under_any_data_key(dek in any::<[u8; KEY_LEN]>(),
                                                      value in ".{0,500}") {
            let dek = Zeroizing::new(dek);
            let body = body_with(&[("p", "K", &value)]);
            let mut file = VaultFile {
                kdf: KdfParams::DEFAULT,
                slots: vec![wrap(KdfParams::DEFAULT, SlotKind::Password, [1; SALT_LEN], &dek, &dek)],
                body_nonce: [0; crypto::NONCE_LEN],
                body: Vec::new(),
            };
            reseal(&dek, &body, &mut file).unwrap();
            let parsed = VaultFile::parse(&file.encode()).unwrap();
            prop_assert_eq!(&open_body(&parsed, &dek).unwrap().entries[0].value, &value);
        }
    }
}
