//! What crosses to the page. No value, key or password is ever in here except
//! where a field says so: a revealed value, a generated password, and a new
//! recovery key shown once.

use saltcellar_core::{Error, ImportReport, Session};
use serde::Serialize;

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub vault_path: String,
    pub exists: bool,
    pub unlocked: bool,
    pub lockout_secs: u64,
    pub recovery: bool,
    /// A Saltcellar 1.x vault in the same folder, offered for import.
    pub legacy_path: String,
    pub problem: String,
}

/// One entry, without its value. The value's length is not sent either: the
/// page shows the same mask for every hidden value.
#[derive(Clone, Serialize)]
pub struct Row {
    pub project: String,
    pub key: String,
    pub updated: u64,
}

#[derive(Clone, Serialize)]
pub struct Project {
    pub name: String,
    pub count: usize,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    pub rows: Vec<Row>,
    pub projects: Vec<Project>,
    pub has_recovery: bool,
    /// After a save: whether the key was new.
    pub saved: Option<bool>,
}

impl Snapshot {
    pub fn new(session: &Session) -> Self {
        Self {
            rows: session
                .entries()
                .iter()
                .map(|entry| Row {
                    project: entry.project.clone(),
                    key: entry.key.clone(),
                    updated: entry.updated,
                })
                .collect(),
            projects: session
                .projects()
                .into_iter()
                .map(|(name, count)| Project { name, count })
                .collect(),
            has_recovery: session.has_recovery(),
            saved: None,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Opened {
    pub snapshot: Snapshot,
    /// A new recovery key, shown once.
    pub recovery_key: Option<String>,
}

#[derive(Serialize)]
pub struct Generated {
    /// The generated password, shown before it is used.
    pub value: String,
    pub bits: u32,
}

#[derive(Serialize)]
pub struct Imported {
    pub snapshot: Snapshot,
    pub added: usize,
    pub replaced: usize,
    pub kept: usize,
    pub skipped: usize,
}

impl Imported {
    pub fn new(snapshot: Snapshot, report: ImportReport) -> Self {
        Self {
            snapshot,
            added: report.added,
            replaced: report.replaced,
            kept: report.kept,
            skipped: report.skipped,
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Failure {
    pub code: &'static str,
    pub message: String,
    pub wait_ms: u64,
}

impl Failure {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            wait_ms: 0,
        }
    }

    pub fn locked() -> Self {
        Self::new("locked", "The vault is locked. Unlock it to continue.")
    }

    pub fn io(message: impl Into<String>) -> Self {
        Self::new("io", message)
    }
}

impl From<Error> for Failure {
    fn from(err: Error) -> Self {
        let message = err.to_string();
        let code = match &err {
            Error::WrongPassword { wait, .. } => {
                return Self {
                    code: "wrong-password",
                    message,
                    wait_ms: u64::try_from(wait.as_millis()).unwrap_or(u64::MAX),
                };
            }
            Error::LockedOut { .. } => "locked-out",
            Error::Stale => "stale",
            Error::NoRecovery => "no-recovery",
            Error::BadRecoveryKey => "bad-recovery-key",
            Error::WrongBackupPassword => "wrong-backup-password",
            Error::NoVault => "no-vault",
            Error::VaultExists => "exists",
            Error::NotFound { .. } => "not-found",
            Error::InvalidName(_) => "invalid-name",
            Error::WeakPassword(_) => "weak-password",
            Error::TooLarge(_) => "too-large",
            Error::Corrupt(_) => "corrupt",
            Error::Unsupported(_) => "unsupported",
            Error::BadSignature(_) => "bad-signature",
            Error::NoReleaseKey => "no-release-key",
            Error::Io(_) => "io",
        };
        Self::new(code, message)
    }
}
