//! The native Save and Open dialogs, called directly: the page keeps no
//! filesystem access, and the path chosen stays on this side.

use std::path::PathBuf;

use tauri::WebviewWindow;

/// What a dialog is for, which sets its file filter.
#[derive(Clone, Copy)]
pub enum Purpose {
    /// Where to save a backup of this vault.
    SaveBackup,
    /// A backup of this vault to restore.
    OpenBackup,
    /// A Saltcellar 1.x vault or backup to import.
    OpenLegacy,
    /// A downloaded release file to check.
    OpenDownload,
}

impl Purpose {
    /// Filter label and extension; `None` for any file.
    fn filter(self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::SaveBackup | Self::OpenBackup => Some(("Saltcellar backup", "saltcellar")),
            Self::OpenLegacy => Some(("Saltcellar 1.x backup", "lokey")),
            Self::OpenDownload => None,
        }
    }
}

/// `None` when the person cancels.
pub fn choose(window: &WebviewWindow, purpose: Purpose, suggested: &str) -> Option<PathBuf> {
    imp::run(window, purpose, suggested)
}

#[cfg(windows)]
mod imp {
    use std::{ffi::OsString, os::windows::ffi::OsStringExt, path::PathBuf, ptr};

    use tauri::WebviewWindow;
    use windows_sys::Win32::UI::Controls::Dialogs::{
        GetOpenFileNameW, GetSaveFileNameW, OFN_EXPLORER, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR,
        OFN_OVERWRITEPROMPT, OFN_PATHMUSTEXIST, OPENFILENAMEW,
    };

    use super::Purpose;

    /// Long paths are allowed on Windows 10 and later.
    const MAX_PATH_UNITS: usize = 32 * 1024;

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    pub fn run(window: &WebviewWindow, purpose: Purpose, initial: &str) -> Option<PathBuf> {
        let save = matches!(purpose, Purpose::SaveBackup);
        // "Label (*.ext)\0*.ext\0All files\0*.*\0\0"
        let filter_text = match purpose.filter() {
            Some((label, ext)) => format!("{label} (*.{ext})\0*.{ext}\0All files\0*.*\0\0"),
            None => "All files\0*.*\0\0".to_owned(),
        };
        let filter = wide(&filter_text);
        let extension = wide(&format!(
            "{}\0",
            purpose.filter().map_or("", |(_, ext)| ext)
        ));
        let mut buffer = vec![0u16; MAX_PATH_UNITS];
        for (slot, unit) in buffer.iter_mut().zip(initial.encode_utf16()) {
            *slot = unit;
        }
        // Owned by the app window, so the dialog is modal to it.
        let owner = window.hwnd().map_or(ptr::null_mut(), |hwnd| hwnd.0);

        // SAFETY: every field of OPENFILENAMEW is an integer, a pointer or an
        // optional function pointer, for all of which zero is valid.
        let mut dialog: OPENFILENAMEW = unsafe { std::mem::zeroed() };
        dialog.lStructSize = size_of::<OPENFILENAMEW>() as u32;
        dialog.hwndOwner = owner;
        dialog.lpstrFilter = filter.as_ptr();
        dialog.lpstrFile = buffer.as_mut_ptr();
        dialog.nMaxFile = MAX_PATH_UNITS as u32;
        if save {
            dialog.lpstrDefExt = extension.as_ptr();
        }
        dialog.Flags = OFN_EXPLORER
            | OFN_NOCHANGEDIR
            | OFN_PATHMUSTEXIST
            | if save {
                OFN_OVERWRITEPROMPT
            } else {
                OFN_FILEMUSTEXIST
            };

        // SAFETY: `dialog` points at buffers that outlive the call, and
        // `nMaxFile` is the length of `buffer`.
        let chosen = unsafe {
            if save {
                GetSaveFileNameW(&mut dialog)
            } else {
                GetOpenFileNameW(&mut dialog)
            }
        };
        if chosen == 0 {
            return None;
        }
        let len = buffer.iter().position(|&unit| unit == 0)?;
        Some(PathBuf::from(OsString::from_wide(&buffer[..len])))
    }
}

#[cfg(not(windows))]
mod imp {
    use std::path::PathBuf;

    use rfd::FileDialog;
    use tauri::WebviewWindow;

    use super::Purpose;

    pub fn run(window: &WebviewWindow, purpose: Purpose, initial: &str) -> Option<PathBuf> {
        // Owned by the app window, so the dialog is modal to it.
        let mut dialog = FileDialog::new().set_parent(window);
        if let Some((label, ext)) = purpose.filter() {
            dialog = dialog.add_filter(label, &[ext]);
        }
        // "All files" too: a file saved without its extension must still open.
        dialog = dialog.add_filter("All files", &["*"]);
        if matches!(purpose, Purpose::SaveBackup) {
            dialog.set_file_name(initial).save_file()
        } else {
            dialog.pick_file()
        }
    }
}
