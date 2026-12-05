// Entry point: routes between screens, listens for events from the Rust side, and owns the
// page-wide keyboard, clipboard and activity handling.

import * as api from "./api.js";
import { dispatch } from "./commands.js";
import { closeAllDialogs, showRecoveryKey } from "./dialogs.js";
import { renderProblem, renderSetup, renderUnlock } from "./gates.js";
import { copyText, hooks, MOD, say, sayError, setHint, state, wipeSecrets } from "./state.js";
import { renderVault } from "./vault.js";

/** @type {Record<string, string>} */
const LOCK_NOTICES = {
  manual: "Locked.",
  idle: "Locked after 5 minutes without activity.",
  stale:
    "Another copy of Saltcellar changed the vault, so this window locked. Unlock it to see the latest.",
  missing:
    "The vault file is gone. If you moved it, put it back and unlock. Otherwise create a new vault.",
};

hooks.route = async () => {
  setHint("");
  try {
    const status = await api.status();
    state.status = status;
    if (status.problem) {
      renderProblem(status.problem);
      return;
    }
    if (!status.exists) {
      renderSetup();
      return;
    }
    // A reload of the page leaves the Rust side unlocked with nothing to show for it.
    if (status.unlocked && !state.snapshot) await api.lock();
    renderUnlock();
  } catch (err) {
    renderProblem(api.messageOf(err));
  }
};

hooks.enter = async (opened) => {
  state.lockNotice = "";
  state.project = "";
  state.filter = "";
  state.extraProjects.clear();
  state.legacyDismissed = false;
  state.snapshot = opened.snapshot;
  // Opening the vault resets the Rust side's idle clock.
  state.activeAt = Date.now();
  lastTouch = state.activeAt;
  try {
    state.status = await api.status();
  } catch (err) {
    sayError(api.messageOf(err));
  }
  renderVault();
  setHint(`Press ${MOD}+K for commands, F1 for shortcuts`);
  if (opened.recoveryKey) await showRecoveryKey(opened.recoveryKey);
};

/** @param {string} reason idle, stale, missing or manual */
async function lockedBecause(reason) {
  closeAllDialogs();
  wipeSecrets();
  state.lockNotice = LOCK_NOTICES[reason] ?? "The vault is locked.";
  await hooks.route();
  // The setup screen has no notice line; say it in the status bar instead.
  if (state.lockNotice) {
    say(state.lockNotice);
    state.lockNotice = "";
  }
}

hooks.lock = async () => {
  try {
    await api.lock();
  } catch (err) {
    sayError(api.messageOf(err));
    return;
  }
  await lockedBecause("manual");
};

// ---- Events from the Rust side ------------------------------------------------------------

/**
 * @template T
 * @param {string} event
 * @param {(payload: T) => void} handler
 */
function listen(event, handler) {
  api.on(event, handler).catch((err) => sayError(api.messageOf(err)));
}

listen(
  "vault-changed",
  /** @param {api.Snapshot} snapshot */ (snapshot) => {
    if (state.screen === "vault") hooks.applySnapshot(snapshot);
  },
);
listen(
  "vault-locked",
  /** @param {string} reason */ (reason) => {
    if (state.screen === "vault") void lockedBecause(reason);
  },
);
listen(
  "vault-error",
  /** @param {string} message */ (message) => {
    sayError(message);
  },
);

// ---- Keyboard, clipboard, activity --------------------------------------------------------

const ACTIVITY_EVERY_MS = 10_000;
let lastTouch = 0;

/** Tells the Rust side the person is here, at most once every 10 s. */
function activity() {
  if (state.screen !== "vault") return;
  const now = Date.now();
  if (now - lastTouch < ACTIVITY_EVERY_MS) return;
  lastTouch = now;
  void touch(now);
}

/** @param {number} now */
async function touch(now) {
  try {
    await api.touch();
    state.activeAt = now;
  } catch {
    // Nothing to show: the next activity tries again.
  }
}

document.addEventListener("keydown", (event) => {
  activity();
  dispatch(event);
});
document.addEventListener("pointerdown", activity, { passive: true });
document.addEventListener("wheel", activity, { passive: true });

/** @returns {string} the text the person has selected, in a field or on the page */
function selectedText() {
  const active = document.activeElement;
  if (active instanceof HTMLInputElement && active.type !== "password") {
    const { selectionStart: start, selectionEnd: end } = active;
    if (start !== null && end !== null && start !== end) return active.value.slice(start, end);
    return "";
  }
  return window.getSelection()?.toString() ?? "";
}

// Copy and cut go through the Rust side, which clears the clipboard after 30 s. The page
// never writes the clipboard itself.
document.addEventListener("copy", (event) => {
  if (state.screen !== "vault") return;
  event.preventDefault();
  const text = selectedText();
  if (text) void copyText(text, "the selection");
});
document.addEventListener("cut", (event) => {
  if (state.screen !== "vault") return;
  event.preventDefault();
  const text = selectedText();
  if (!text) return;
  void copyText(text, "the selection");
  const active = document.activeElement;
  if (active instanceof HTMLInputElement && active.type !== "password") {
    active.setRangeText("");
  }
});

void hooks.route();
