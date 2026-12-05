//! Where the vault lives and how it is read and written.
//!
//! Two app windows are separate processes sharing one file. Every change is
//! "take the lock, re-read, change, write, release", so neither overwrites
//! the other's change. Writes go to a temporary file that is synced and then
//! renamed over the vault, so a crash leaves either the old vault or the new
//! one, never half of either.

use std::{
    env,
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

use crate::{
    Error, Result, crypto,
    format::{MAX_FILE_BYTES, VaultFile},
    lockout,
};

/// Every file the app writes is named after the vault, so none collides with
/// the `vault.lokey` and `lockout.json` that Saltcellar 1.x kept in the same
/// folder.
const VAULT: &str = "vault.saltcellar";
const BACKUP: &str = "vault.saltcellar.bak";
const LOCK: &str = "vault.saltcellar.lock";
/// What Saltcellar 1.x named its vault. Only ever read, to offer an import.
const LEGACY_VAULT: &str = "vault.lokey";
const DIR: &str = "saltcellar";
const DIR_VAR: &str = "SALTCELLAR_DIR";

/// `SALTCELLAR_DIR`, else `%LOCALAPPDATA%` on Windows (never Roaming, so
/// Windows never syncs the vault), `~/Library/Application Support` on macOS,
/// and the XDG data folder on Linux. `var` reads one environment variable, so
/// tests need not touch the real ones.
fn locate(var: impl Fn(&'static str) -> Option<OsString>) -> Option<PathBuf> {
    if let Some(dir) = var(DIR_VAR) {
        return Some(PathBuf::from(dir));
    }
    let base = var("LOCALAPPDATA")
        .map(PathBuf::from)
        .or_else(|| {
            cfg!(target_os = "macos")
                .then(|| var("HOME"))
                .flatten()
                .map(|home| PathBuf::from(home).join("Library/Application Support"))
        })
        .or_else(|| var("XDG_DATA_HOME").map(PathBuf::from))
        .or_else(|| var("HOME").map(|home| PathBuf::from(home).join(".local/share")))?;
    Some(base.join(DIR))
}

/// Whether the previous version may survive in `vault.saltcellar.bak`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum History {
    Keep,
    /// After a deletion or a key change the backup is overwritten too, so a
    /// deleted value, or a copy an old password opens, does not live on in it.
    Forget,
}

#[derive(Clone, Debug)]
pub struct Store {
    dir: PathBuf,
}

impl Store {
    pub fn open_default() -> Result<Self> {
        locate(env::var_os).map(Self::at).ok_or(Error::Unsupported(
            "Cannot find a data folder. Set SALTCELLAR_DIR to choose one.",
        ))
    }

    pub fn at(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn vault_path(&self) -> PathBuf {
        self.dir.join(VAULT)
    }

    pub fn exists(&self) -> bool {
        self.vault_path().is_file()
    }

    /// A Saltcellar 1.x vault in the same folder, if there is one. The app
    /// offers to import it; it is never written, moved or deleted.
    pub fn legacy_vault(&self) -> Option<PathBuf> {
        let path = self.dir.join(LEGACY_VAULT);
        path.is_file().then_some(path)
    }

    /// Cheap change detection for the app: one metadata call, no read.
    pub fn modified(&self) -> Option<SystemTime> {
        fs::metadata(self.vault_path())
            .and_then(|meta| meta.modified())
            .ok()
    }

    pub fn lockout_remaining(&self) -> Option<Duration> {
        lockout::remaining(&self.dir)
    }

    /// Runs `work` holding an exclusive lock on `vault.saltcellar.lock`. The
    /// lock is a separate file because the vault itself is replaced by rename.
    pub(crate) fn locked<T>(&self, work: impl FnOnce(&Self) -> Result<T>) -> Result<T> {
        if !self.dir.exists() {
            fs::create_dir_all(&self.dir)?;
            // A folder this app made is its owner's alone; one the user chose keeps its rights.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o700))?;
            }
        }
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.dir.join(LOCK))?;
        lock.lock()?;
        // Dropping the handle releases the lock, on every exit path.
        work(self)
    }

    pub(crate) fn read(&self) -> Result<VaultFile> {
        match read_capped(&self.vault_path()) {
            Ok(bytes) => VaultFile::parse(&bytes),
            Err(Error::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => {
                Err(Error::NoVault)
            }
            Err(err) => Err(err),
        }
    }

    /// Writes the vault, exactly as it is on disk, to `dest`: as encrypted as
    /// the vault itself.
    pub(crate) fn copy_to(&self, dest: &Path) -> Result<()> {
        let bytes = read_capped(&self.vault_path())?;
        let mut out = create_private(dest)?;
        out.write_all(&bytes)?;
        out.sync_all()?;
        Ok(())
    }

    pub(crate) fn write(&self, file: &VaultFile, history: History) -> Result<()> {
        let suffix: [u8; 8] = crypto::random();
        let temp = self.dir.join(format!(
            "{VAULT}.{}.tmp",
            suffix
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        ));
        let written = replace(
            &temp,
            &self.vault_path(),
            &self.dir.join(BACKUP),
            &file.encode(),
            history,
        );
        if written.is_err() {
            // Best effort: the temp file holds only ciphertext, but no litter.
            let _ = fs::remove_file(&temp);
        }
        Ok(written?)
    }
}

fn replace(
    temp: &Path,
    vault: &Path,
    backup: &Path,
    bytes: &[u8],
    history: History,
) -> std::io::Result<()> {
    let mut out = create_private(temp)?;
    out.write_all(bytes)?;
    out.sync_all()?;
    drop(out);
    if vault.is_file() {
        copy_durably(vault, backup)?;
    }
    fs::rename(temp, vault)?;
    // Best effort: some file systems (FUSE, SMB) refuse to sync a folder, and
    // the rename has already landed. SQLite ignores the same error.
    let _ = sync_dir(vault);
    if history == History::Forget {
        copy_durably(vault, backup)?;
    }
    Ok(())
}

fn copy_durably(from: &Path, to: &Path) -> std::io::Result<()> {
    fs::copy(from, to)?;
    OpenOptions::new().write(true).open(to)?.sync_all()
}

/// Reads a vault or backup file, refusing one too large to be a vault.
pub(crate) fn read_capped(path: &Path) -> Result<Vec<u8>> {
    if fs::metadata(path)?.len() > MAX_FILE_BYTES {
        return Err(Error::TooLarge(format!(
            "{} is larger than {} MiB, too large to be a vault.",
            path.display(),
            MAX_FILE_BYTES / (1024 * 1024)
        )));
    }
    Ok(fs::read(path)?)
}

/// A new file only its owner can read on Unix. On Windows the folder under
/// `%LOCALAPPDATA%` is already the user's alone.
fn create_private(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// On Unix a rename is durable only once its folder is synced as well.
#[cfg(unix)]
fn sync_dir(path: &Path) -> std::io::Result<()> {
    path.parent()
        .map_or(Ok(()), |dir| File::open(dir)?.sync_all())
}

#[cfg(not(unix))]
fn sync_dir(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars(
        pairs: &'static [(&'static str, &'static str)],
    ) -> impl Fn(&'static str) -> Option<OsString> {
        move |name| {
            pairs
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| OsString::from(value))
        }
    }

    #[test]
    fn the_override_wins() {
        let dir = locate(vars(&[("SALTCELLAR_DIR", "/x"), ("LOCALAPPDATA", "/y")]));

        assert_eq!(dir, Some(PathBuf::from("/x")));
    }

    #[test]
    fn windows_uses_local_app_data() {
        let dir = locate(vars(&[("LOCALAPPDATA", "/local"), ("HOME", "/home/a")]));

        assert_eq!(dir, Some(PathBuf::from("/local").join("saltcellar")));
    }

    #[test]
    fn no_folder_at_all_is_none() {
        assert_eq!(locate(vars(&[])), None);
    }

    #[test]
    fn a_file_over_the_cap_is_never_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("big");
        let file = File::create(&path).unwrap();
        file.set_len(MAX_FILE_BYTES + 1).unwrap();

        assert!(matches!(read_capped(&path), Err(Error::TooLarge(_))));
    }

    #[test]
    fn a_legacy_vault_is_found_but_not_touched() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path());
        assert_eq!(store.legacy_vault(), None);
        fs::write(dir.path().join("vault.lokey"), b"{}").unwrap();

        assert_eq!(store.legacy_vault(), Some(dir.path().join("vault.lokey")));
        assert!(!store.exists());
    }
}
