//! Saltcellar desktop app: a thin Tauri shell over `saltcellar-core`.
//!
//! The page never sees a key, a password-derived secret or the vault file.
//! It asks for one value at a time (`reveal`), and copying happens here, so a
//! copied value never passes through the page. A watcher thread notices when
//! another window changes the vault and pushes a fresh snapshot.
//!
//! The only secrets the page receives: a value the person asked to see, a
//! generated password (shown before use), and a new recovery key, once.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod dto;
mod file_dialog;

use std::{
    fs,
    path::PathBuf,
    sync::{Mutex, MutexGuard, mpsc},
    thread,
    time::{Duration, Instant, SystemTime},
};

use dto::{Failure, Generated, Imported, Opened, Snapshot, Status};
use file_dialog::Purpose;
use saltcellar_core::{
    ChangeKind, Charsets, Error, RecoveryKey, Session, Store, check_new_password, clipboard,
    generate_password, release,
};
use tauri::{AppHandle, Emitter, Manager, RunEvent, State, WebviewWindow};

/// The vault locks itself after this long without activity in the window.
const IDLE_LOCK: Duration = Duration::from_secs(5 * 60);
/// How often the watcher checks the vault's modified time: one metadata call.
const WATCH_EVERY: Duration = Duration::from_millis(250);
/// What the Save dialog suggests for a backup.
const BACKUP_NAME: &str = "saltcellar-backup.saltcellar";
/// A release file larger than this is not one of ours.
const MAX_DOWNLOAD_BYTES: u64 = 1024 * 1024 * 1024;
const SUMS: &str = "SHA256SUMS.txt";
const SUMS_SIG: &str = "SHA256SUMS.txt.sig";

struct Inner {
    store: Option<Store>,
    session: Option<Session>,
    /// The vault's modified time as of this process's last read or write.
    seen: Option<SystemTime>,
    last_active: Instant,
    /// Clipboard sequence of our last copy, cleared on exit if unchanged.
    copied: Option<u32>,
    /// A file chosen in a dialog, waiting for its password. Kept here so the
    /// page never hands this side a path to read.
    chosen: Option<PathBuf>,
}

struct AppState(Mutex<Inner>);

impl AppState {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        // A poisoned lock only means a command panicked; the data is intact.
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl Inner {
    fn store(&self) -> Result<&Store, Failure> {
        self.store.as_ref().ok_or_else(|| {
            Failure::new(
                "unsupported",
                "Saltcellar cannot find a folder for its data. Set SALTCELLAR_DIR to choose one.",
            )
        })
    }

    fn session(&mut self) -> Result<&mut Session, Failure> {
        self.last_active = Instant::now();
        self.session.as_mut().ok_or_else(Failure::locked)
    }

    fn mark_seen(&mut self) {
        self.seen = self.store.as_ref().and_then(Store::modified);
    }

    fn enter(&mut self, session: Session) -> Snapshot {
        let snapshot = Snapshot::new(&session);
        self.session = Some(session);
        self.last_active = Instant::now();
        self.mark_seen();
        snapshot
    }

    /// The chosen file stays chosen until its password works, so a typo does
    /// not send the person back to the file dialog.
    fn chosen(&self) -> Result<PathBuf, Failure> {
        self.chosen
            .clone()
            .ok_or_else(|| Failure::io("Choose a file first."))
    }
}

/// The backoff after a wrong password or recovery key is served before
/// answering, after the state lock is dropped, so the window stays responsive.
fn served<T>(result: Result<T, Failure>) -> Result<T, Failure> {
    if let Err(Failure { wait_ms, .. }) = &result {
        thread::sleep(Duration::from_millis(*wait_ms));
    }
    result
}

/// Asks for the master password again before anything that adds a way in,
/// takes a copy away, or cannot be undone.
fn verified(state: &State<'_, AppState>, master: &str) -> Result<(), Failure> {
    let result = state
        .lock()
        .session()
        .and_then(|session| Ok(session.verify_master(master)?));
    served(result)
}

fn shown(recovery_key: RecoveryKey) -> String {
    recovery_key.as_str().to_owned()
}

/// Runs `work` on the main thread, where native dialogs belong (macOS allows
/// them nowhere else), and waits for it.
fn on_main_thread<T: Send + 'static>(
    app: &AppHandle,
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, Failure> {
    let (sender, receiver) = mpsc::channel();
    app.run_on_main_thread(move || {
        let _ = sender.send(work());
    })
    .map_err(|err| Failure::io(err.to_string()))?;
    receiver
        .recv()
        .map_err(|_| Failure::io("The file dialog closed without an answer."))
}

#[tauri::command(async)]
fn status(state: State<'_, AppState>) -> Status {
    let inner = state.lock();
    match &inner.store {
        Some(store) => Status {
            vault_path: store.vault_path().display().to_string(),
            exists: store.exists(),
            unlocked: inner.session.is_some(),
            lockout_secs: store.lockout_remaining().map_or(0, |left| left.as_secs()),
            recovery: inner.session.as_ref().is_some_and(Session::has_recovery),
            legacy_path: store
                .legacy_vault()
                .map(|path| path.display().to_string())
                .unwrap_or_default(),
            problem: String::new(),
        },
        None => Status {
            problem:
                "Saltcellar cannot find a folder for its data. Set SALTCELLAR_DIR to choose one."
                    .into(),
            ..Status::default()
        },
    }
}

/// Checks a new password against the policy without deriving anything, so
/// the form can say what is wrong before a slow submit.
#[tauri::command]
fn check_password(password: String) -> Result<(), Failure> {
    Ok(check_new_password("master", &password)?)
}

#[tauri::command(async)]
fn create(state: State<'_, AppState>, master: String, recovery: bool) -> Result<Opened, Failure> {
    let mut inner = state.lock();
    let recovery_key = inner.store()?.create(&master, recovery)?;
    let session = inner.store()?.unlock(&master)?;
    Ok(Opened {
        snapshot: inner.enter(session),
        recovery_key: recovery_key.map(shown),
    })
}

#[tauri::command(async)]
fn unlock(state: State<'_, AppState>, master: String) -> Result<Snapshot, Failure> {
    let result = unlock_with(&mut state.lock(), &master);
    served(result)
}

fn unlock_with(inner: &mut Inner, master: &str) -> Result<Snapshot, Failure> {
    let session = inner.store()?.unlock(master)?;
    Ok(inner.enter(session))
}

/// Opens the vault with its recovery key and sets a new master password.
#[tauri::command(async)]
fn recover(
    state: State<'_, AppState>,
    recovery_key: String,
    new_master: String,
) -> Result<Opened, Failure> {
    let result = recover_with(&mut state.lock(), &recovery_key, &new_master);
    served(result)
}

fn recover_with(
    inner: &mut Inner,
    recovery_key: &str,
    new_master: &str,
) -> Result<Opened, Failure> {
    let (session, fresh) = inner.store()?.recover(recovery_key, new_master)?;
    Ok(Opened {
        snapshot: inner.enter(session),
        recovery_key: Some(shown(fresh)),
    })
}

/// Shows an Open dialog and remembers the file. `purpose` is `backup`,
/// `legacy` or `found-legacy` (the 1.x vault in the data folder, no dialog).
/// Returns the path to display, or `None` when cancelled.
#[tauri::command(async)]
fn choose_file(
    app: AppHandle,
    window: WebviewWindow,
    state: State<'_, AppState>,
    purpose: String,
) -> Result<Option<String>, Failure> {
    let chosen = match purpose.as_str() {
        "backup" => on_main_thread(&app, move || {
            file_dialog::choose(&window, Purpose::OpenBackup, "")
        })?,
        "legacy" => on_main_thread(&app, move || {
            file_dialog::choose(&window, Purpose::OpenLegacy, "")
        })?,
        "found-legacy" => state.lock().store()?.legacy_vault(),
        _ => return Err(Failure::io("Unknown kind of file.")),
    };
    let display = chosen.as_ref().map(|path| path.display().to_string());
    state.lock().chosen = chosen;
    Ok(display)
}

/// Restores the backup chosen in `choose_file`, if its password opens it.
#[tauri::command(async)]
fn restore(state: State<'_, AppState>, master: String) -> Result<Opened, Failure> {
    let result = restore_with(&mut state.lock(), &master);
    served(result)
}

fn restore_with(inner: &mut Inner, master: &str) -> Result<Opened, Failure> {
    let backup = inner.chosen()?;
    let (session, recovery_key) = inner.store()?.restore(&backup, master)?;
    inner.chosen = None;
    Ok(Opened {
        snapshot: inner.enter(session),
        recovery_key: recovery_key.map(shown),
    })
}

/// Merges the 1.x vault or backup chosen in `choose_file` into this vault.
#[tauri::command(async)]
fn import_legacy(state: State<'_, AppState>, backup_password: String) -> Result<Imported, Failure> {
    let mut inner = state.lock();
    let backup = inner.chosen()?;
    let session = inner.session()?;
    let report = session.import_legacy(&backup, &backup_password)?;
    let snapshot = Snapshot::new(session);
    inner.chosen = None;
    inner.mark_seen();
    Ok(Imported::new(snapshot, report))
}

/// Asks for the master password again, then where to save, then writes the
/// encrypted backup. Returns the path written, or `None` when cancelled.
#[tauri::command(async)]
fn export_backup(
    app: AppHandle,
    window: WebviewWindow,
    state: State<'_, AppState>,
    master: String,
) -> Result<Option<String>, Failure> {
    verified(&state, &master)?;
    let Some(dest) = on_main_thread(&app, move || {
        file_dialog::choose(&window, Purpose::SaveBackup, BACKUP_NAME)
    })?
    else {
        return Ok(None);
    };
    state.lock().session()?.export(&dest)?;
    Ok(Some(dest.display().to_string()))
}

/// Checks a downloaded release file against the signed `SHA256SUMS.txt`
/// beside it, with the release key built into this app. Needs no vault.
/// Returns the file name checked, or `None` when cancelled.
#[tauri::command(async)]
fn verify_download(app: AppHandle, window: WebviewWindow) -> Result<Option<String>, Failure> {
    let Some(path) = on_main_thread(&app, move || {
        file_dialog::choose(&window, Purpose::OpenDownload, "")
    })?
    else {
        return Ok(None);
    };
    let folder = path.parent().map(PathBuf::from).unwrap_or_default();
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let read = |path: PathBuf| -> Result<Vec<u8>, Failure> {
        let size = fs::metadata(&path)
            .map_err(|_| {
                Failure::io(format!(
                    "{} was not found next to the download.",
                    path.display()
                ))
            })?
            .len();
        if size > MAX_DOWNLOAD_BYTES {
            return Err(Failure::new(
                "bad-signature",
                "That file is too large to be a release.",
            ));
        }
        fs::read(&path).map_err(|err| Failure::io(err.to_string()))
    };
    let sums = read(folder.join(SUMS))?;
    let signature = read(folder.join(SUMS_SIG))?;
    let file = read(path)?;
    release::verify_download(&sums, &signature, &name, &file)?;
    Ok(Some(name))
}

#[tauri::command(async)]
fn lock(state: State<'_, AppState>) {
    state.lock().session = None;
}

#[tauri::command(async)]
fn touch(state: State<'_, AppState>) {
    state.lock().last_active = Instant::now();
}

#[tauri::command(async)]
fn reveal(state: State<'_, AppState>, project: String, key: String) -> Result<String, Failure> {
    let mut inner = state.lock();
    Ok(inner.session()?.get(&project, &key)?.value.clone())
}

/// Remembers our copy for the clear on exit and schedules the timed clear.
/// Returns the delay in seconds.
fn clear_later(inner: &mut Inner, sequence: u32) -> u64 {
    inner.copied = Some(sequence);
    thread::spawn(move || {
        thread::sleep(clipboard::CLEAR_AFTER);
        // A failure means another program holds the clipboard right now.
        let _ = clipboard::clear_if_unchanged(sequence);
    });
    clipboard::CLEAR_AFTER.as_secs()
}

/// Copies a saved value and schedules the clear.
#[tauri::command(async)]
fn copy(state: State<'_, AppState>, project: String, key: String) -> Result<u64, Failure> {
    let mut inner = state.lock();
    let sequence = clipboard::copy_secret(&inner.session()?.get(&project, &key)?.value)?;
    Ok(clear_later(&mut inner, sequence))
}

/// Copies text the page holds (a generated password, a selection, a new
/// recovery key) the same protected way. Only while unlocked.
#[tauri::command(async)]
fn copy_text(state: State<'_, AppState>, value: String) -> Result<u64, Failure> {
    let mut inner = state.lock();
    inner.session()?;
    let sequence = clipboard::copy_secret(&value)?;
    Ok(clear_later(&mut inner, sequence))
}

#[tauri::command(async)]
fn generate(
    state: State<'_, AppState>,
    length: usize,
    upper: bool,
    lower: bool,
    digits: bool,
    symbols: bool,
) -> Result<Generated, Failure> {
    state.lock().session()?;
    let sets = Charsets {
        upper,
        lower,
        digits,
        symbols,
    };
    let value = generate_password(length, sets)?;
    Ok(Generated {
        value: value.as_str().to_owned(),
        bits: sets.bits(length),
    })
}

#[tauri::command(async)]
fn save(
    state: State<'_, AppState>,
    project: String,
    key: String,
    value: String,
) -> Result<Snapshot, Failure> {
    let mut inner = state.lock();
    let session = inner.session()?;
    let kind = session.put(&project, &key, &value)?;
    let mut snapshot = Snapshot::new(session);
    snapshot.saved = Some(kind == ChangeKind::Added);
    inner.mark_seen();
    Ok(snapshot)
}

#[tauri::command(async)]
fn delete_key(
    state: State<'_, AppState>,
    project: String,
    key: String,
) -> Result<Snapshot, Failure> {
    mutate(&state, |session| session.delete_key(&project, &key))
}

#[tauri::command(async)]
fn delete_project(state: State<'_, AppState>, project: String) -> Result<Snapshot, Failure> {
    mutate(&state, |session| {
        session.delete_project(&project).map(|_| ())
    })
}

/// Deletes every key, and the `.bak` beside the vault. Re-asks the password.
#[tauri::command(async)]
fn truncate(state: State<'_, AppState>, master: String) -> Result<Snapshot, Failure> {
    verified(&state, &master)?;
    mutate(&state, |session| session.truncate().map(|_| ()))
}

/// Returns the replacement recovery key when the vault has one.
#[tauri::command(async)]
fn change_master(
    state: State<'_, AppState>,
    current_master: String,
    new_master: String,
) -> Result<Option<String>, Failure> {
    verified(&state, &current_master)?;
    let mut inner = state.lock();
    let changed = inner.session()?.change_master(&new_master);
    inner.mark_seen();
    Ok(changed?.map(shown))
}

/// Issues a new recovery key (`on`), returned once, or removes it.
#[tauri::command(async)]
fn set_recovery(
    state: State<'_, AppState>,
    master: String,
    on: bool,
) -> Result<Option<String>, Failure> {
    verified(&state, &master)?;
    let mut inner = state.lock();
    let changed = inner.session()?.set_recovery(on);
    inner.mark_seen();
    Ok(changed?.map(shown))
}

fn mutate(
    state: &State<'_, AppState>,
    change: impl FnOnce(&mut Session) -> saltcellar_core::Result<()>,
) -> Result<Snapshot, Failure> {
    let mut inner = state.lock();
    let session = inner.session()?;
    let outcome = change(session).map(|()| Snapshot::new(session));
    inner.mark_seen();
    outcome.map_err(Failure::from)
}

/// Pushes changes made by other windows, and locks after `IDLE_LOCK`.
fn watch(app: &AppHandle) {
    let mut reported = None;
    loop {
        thread::sleep(WATCH_EVERY);
        let state = app.state::<AppState>();
        let mut inner = state.lock();
        if inner.session.is_none() {
            continue;
        }
        if inner.last_active.elapsed() >= IDLE_LOCK {
            inner.session = None;
            let _ = app.emit("vault-locked", "idle");
            continue;
        }
        let modified = inner.store.as_ref().and_then(Store::modified);
        if modified == inner.seen {
            continue;
        }
        let Some(session) = inner.session.as_mut() else {
            continue;
        };
        match session.refresh() {
            Ok(()) => {
                let snapshot = Snapshot::new(session);
                inner.mark_seen();
                let _ = app.emit("vault-changed", snapshot);
            }
            Err(Error::Stale) => {
                inner.session = None;
                let _ = app.emit("vault-locked", "stale");
            }
            Err(Error::NoVault) => {
                inner.session = None;
                let _ = app.emit("vault-locked", "missing");
            }
            Err(other) => {
                // Probably a write in progress. Reported once per change.
                if reported != modified {
                    reported = modified;
                    let _ = app.emit("vault-error", other.to_string());
                }
            }
        }
    }
}

fn main() {
    let app = tauri::Builder::default()
        .manage(AppState(Mutex::new(Inner {
            store: Store::open_default().ok(),
            session: None,
            seen: None,
            last_active: Instant::now(),
            copied: None,
            chosen: None,
        })))
        .setup(|app| {
            let handle = app.handle().clone();
            thread::spawn(move || watch(&handle));
            Ok(())
        })
        // Every command the page can call, and what stands in front of it
        // (SECURITY-SPEC SEC-03). A new command gets a line here.
        //
        //   status, check_password, lock, touch   none: read no vault data
        //   choose_file                           none: only remembers a path
        //   verify_download                       none: reads only release files
        //   create                                refused when a vault exists
        //   unlock                                master password, lockout
        //   recover                               recovery key, lockout
        //   restore                               the backup's password, lockout;
        //                                         refused when a vault exists
        //   reveal, copy, copy_text, generate,    unlocked session
        //   save, delete_key, delete_project,
        //   import_legacy
        //   export_backup, change_master,         unlocked session and the
        //   set_recovery, truncate                master password asked again
        .invoke_handler(tauri::generate_handler![
            status,
            check_password,
            create,
            unlock,
            recover,
            choose_file,
            restore,
            import_legacy,
            export_backup,
            verify_download,
            lock,
            touch,
            reveal,
            copy,
            copy_text,
            generate,
            save,
            delete_key,
            delete_project,
            truncate,
            change_master,
            set_recovery,
        ])
        .build(tauri::generate_context!())
        .expect("Saltcellar failed to start");

    app.run(|handle, event| {
        if let RunEvent::Exit = event {
            let state = handle.state::<AppState>();
            let mut inner = state.lock();
            inner.session = None;
            // Do not leave a copied secret behind when the app closes.
            if let Some(sequence) = inner.copied.take() {
                let _ = clipboard::clear_if_unchanged(sequence);
            }
        }
    });
}
