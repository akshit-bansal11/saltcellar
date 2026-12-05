// The one place the page talks to the Rust side. Every command has a typed wrapper;
// nothing else in the page calls invoke or listen directly.

/**
 * @typedef {{ vaultPath: string, exists: boolean, unlocked: boolean, lockoutSecs: number,
 *   recovery: boolean, legacyPath: string, problem: string }} Status
 * @typedef {{ project: string, key: string, updated: number }} Row
 * @typedef {{ name: string, count: number }} Project
 * @typedef {{ rows: Row[], projects: Project[], hasRecovery: boolean, saved: boolean | null }} Snapshot
 * @typedef {{ snapshot: Snapshot, recoveryKey: string | null }} Opened
 * @typedef {{ value: string, bits: number }} Generated
 * @typedef {{ snapshot: Snapshot, added: number, replaced: number, kept: number,
 *   skipped: number }} Imported
 * @typedef {{ code: string, message: string, waitMs: number }} Failure
 * @typedef {"backup" | "legacy" | "found-legacy"} FilePurpose
 * @typedef {{ upper: boolean, lower: boolean, digits: boolean, symbols: boolean }} Charsets
 */

/**
 * @template T
 * @param {string} cmd
 * @param {Record<string, unknown>} [args]
 * @returns {Promise<T>}
 */
function call(cmd, args) {
  return window.__TAURI__.core.invoke(cmd, args);
}

/**
 * Normalises whatever a rejected invoke throws (a Failure object, an Error, a string).
 * @param {unknown} err
 * @returns {Failure}
 */
export function failureOf(err) {
  if (typeof err === "object" && err !== null) {
    const { code, message, waitMs } = /** @type {Record<string, unknown>} */ (err);
    if (typeof message === "string") {
      return {
        code: typeof code === "string" ? code : "",
        message,
        waitMs: typeof waitMs === "number" ? waitMs : 0,
      };
    }
  }
  return { code: "", message: typeof err === "string" ? err : "Something failed.", waitMs: 0 };
}

/**
 * @param {unknown} err
 * @returns {string}
 */
export function messageOf(err) {
  return failureOf(err).message;
}

/** @returns {Promise<Status>} */
export const status = () => call("status");
/**
 * @param {string} password
 * @returns {Promise<void>}
 */
export const checkPassword = (password) => call("check_password", { password });
/**
 * @param {string} master
 * @param {boolean} recovery
 * @returns {Promise<Opened>}
 */
export const create = (master, recovery) => call("create", { master, recovery });
/**
 * @param {string} master
 * @returns {Promise<Snapshot>}
 */
export const unlock = (master) => call("unlock", { master });
/**
 * @param {string} recoveryKey
 * @param {string} newMaster
 * @returns {Promise<Opened>}
 */
export const recover = (recoveryKey, newMaster) => call("recover", { recoveryKey, newMaster });
/**
 * @param {FilePurpose} purpose
 * @returns {Promise<string | null>}
 */
export const chooseFile = (purpose) => call("choose_file", { purpose });
/**
 * @param {string} master
 * @returns {Promise<Opened>}
 */
export const restore = (master) => call("restore", { master });
/**
 * @param {string} backupPassword
 * @returns {Promise<Imported>}
 */
export const importLegacy = (backupPassword) => call("import_legacy", { backupPassword });
/**
 * @param {string} master
 * @returns {Promise<string | null>}
 */
export const exportBackup = (master) => call("export_backup", { master });
/** @returns {Promise<string | null>} */
export const verifyDownload = () => call("verify_download");
/** @returns {Promise<void>} */
export const lock = () => call("lock");
/** @returns {Promise<void>} */
export const touch = () => call("touch");
/**
 * @param {string} project
 * @param {string} key
 * @returns {Promise<string>}
 */
export const reveal = (project, key) => call("reveal", { project, key });
/**
 * @param {string} project
 * @param {string} key
 * @returns {Promise<number>} seconds until the clipboard is cleared
 */
export const copy = (project, key) => call("copy", { project, key });
/**
 * @param {string} value
 * @returns {Promise<number>} seconds until the clipboard is cleared
 */
export const copyText = (value) => call("copy_text", { value });
/**
 * @param {number} length
 * @param {Charsets} sets
 * @returns {Promise<Generated>}
 */
export const generate = (length, sets) =>
  call("generate", {
    length,
    upper: sets.upper,
    lower: sets.lower,
    digits: sets.digits,
    symbols: sets.symbols,
  });
/**
 * @param {string} project
 * @param {string} key
 * @param {string} value
 * @returns {Promise<Snapshot>}
 */
export const save = (project, key, value) => call("save", { project, key, value });
/**
 * @param {string} project
 * @param {string} key
 * @returns {Promise<Snapshot>}
 */
export const deleteKey = (project, key) => call("delete_key", { project, key });
/**
 * @param {string} project
 * @returns {Promise<Snapshot>}
 */
export const deleteProject = (project) => call("delete_project", { project });
/**
 * @param {string} master
 * @returns {Promise<Snapshot>}
 */
export const truncate = (master) => call("truncate", { master });
/**
 * @param {string} currentMaster
 * @param {string} newMaster
 * @returns {Promise<string | null>} a replacement recovery key, when the vault has one
 */
export const changeMaster = (currentMaster, newMaster) =>
  call("change_master", { currentMaster, newMaster });
/**
 * @param {string} master
 * @param {boolean} on
 * @returns {Promise<string | null>} a new recovery key when turned on
 */
export const setRecovery = (master, on) => call("set_recovery", { master, on });

/**
 * @template T
 * @param {string} event
 * @param {(payload: T) => void} handler
 * @returns {Promise<() => void>}
 */
export function on(event, handler) {
  return window.__TAURI__.event.listen(event, (e) => handler(/** @type {T} */ (e.payload)));
}
