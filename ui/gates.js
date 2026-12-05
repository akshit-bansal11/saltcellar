// The screens shown while the vault is closed: setup, unlock, recovery and the problem screen.

import * as api from "./api.js";
import { askDialog } from "./dialogs.js";
import { alertLine, brand, field, h, run } from "./dom.js";
import { byId, hooks, say, sayError, state } from "./state.js";

/** @typedef {import("./dom.js").Child} Child */

/** @type {number | undefined} */
let countdownTimer;

function stopCountdown() {
  clearInterval(countdownTimer);
}

/**
 * @param {string} term
 * @param {...Child} details
 */
function fact(term, ...details) {
  return h("div", {}, h("dt", {}, term), h("dd", {}, ...details));
}

/** @returns {HTMLElement} what protects the vault, and where it is */
function facts() {
  const path = state.status?.vaultPath;
  return h(
    "dl",
    { class: "gate-facts" },
    fact("Encryption", "XChaCha20-Poly1305"),
    fact("Key derivation", "Argon2id, 128 MiB"),
    fact("Stored", "This computer only", path ? h("span", { class: "path" }, path) : null),
  );
}

/**
 * Puts a gate screen on screen and moves focus to its heading.
 * @param {string} title
 * @param {string} lede one sentence under the heading
 * @param {...Child} content
 */
function gate(title, lede, ...content) {
  stopCountdown();
  const heading = h("h1", { tabindex: "-1" }, title);
  byId("main").replaceChildren(
    h(
      "div",
      { class: "gate" },
      h("div", { class: "gate-brand" }, brand()),
      h(
        "div",
        { class: "gate-claim" },
        h(
          "p",
          { class: "gate-claim-lead" },
          "Keys for your projects, encrypted on this computer.",
        ),
        h("p", {}, "No account and no cloud. Saltcellar never connects to the internet."),
      ),
      h(
        "div",
        { class: "gate-main" },
        h("div", { class: "gate-form" }, heading, h("p", { class: "lede" }, lede), ...content),
      ),
      facts(),
    ),
  );
  document.title = `${title} – Saltcellar`;
  heading.focus();
  return heading;
}

/** @param {...HTMLButtonElement} buttons text buttons under a form */
function links(...buttons) {
  return h("div", { class: "form-links" }, ...buttons);
}

/**
 * @param {HTMLElement} line
 * @param {number} seconds
 */
function startCountdown(line, seconds) {
  stopCountdown();
  const end = Date.now() + seconds * 1000;
  const tick = () => {
    const left = Math.ceil((end - Date.now()) / 1000);
    if (left <= 0) {
      stopCountdown();
      line.textContent = "You can try again now.";
      return;
    }
    line.textContent = `Too many wrong attempts. You can try again in ${left} s.`;
  };
  tick();
  countdownTimer = window.setInterval(tick, 1000);
}

// ---- Problem ------------------------------------------------------------------------------

/** @param {string} message */
export function renderProblem(message) {
  state.screen = "problem";
  const retry = h("button", { type: "button", class: "btn btn-primary btn-wide" }, "Try again");
  retry.addEventListener("click", () => void hooks.route());
  gate(
    "Saltcellar cannot open its data",
    "The message below says what stopped it.",
    h("p", { class: "notice notice-negative", role: "alert" }, message),
    h("div", { class: "form-actions" }, retry),
  );
}

// ---- Unlock -------------------------------------------------------------------------------

export function renderUnlock() {
  state.screen = "unlock";
  const master = field({
    label: "Master password",
    type: "password",
    autocomplete: "current-password",
  });
  const error = alertLine();
  const wait = h("p", { class: "form-error", role: "status" });
  const submit = h("button", { type: "submit", class: "btn btn-primary btn-wide" }, "Unlock");
  const forgot = h("button", { type: "button", class: "link" }, "Forgot it? Use the recovery key");
  forgot.addEventListener("click", renderRecover);

  const notice = state.lockNotice
    ? h("p", { class: "notice", role: "status" }, state.lockNotice)
    : null;
  state.lockNotice = "";

  const refreshLockout = async () => {
    try {
      const status = await api.status();
      state.status = status;
      if (status.lockoutSecs > 0) startCountdown(wait, status.lockoutSecs);
    } catch (err) {
      error.textContent = api.messageOf(err);
    }
  };

  const form = h(
    "form",
    { novalidate: true },
    master.el,
    error,
    wait,
    h("div", { class: "form-actions" }, submit),
    links(forgot),
  );
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    const password = master.input.value;
    error.textContent = "";
    if (!password) {
      master.setError("Enter your master password.");
      master.input.focus();
      return;
    }
    master.setError("");
    master.clear();
    void run(
      submit,
      "Unlocking…",
      async () => {
        const snapshot = await api.unlock(password);
        await hooks.enter({ snapshot, recoveryKey: null });
      },
      (message) => {
        error.textContent = message;
        master.input.focus();
        void refreshLockout();
      },
    );
  });

  gate("Unlock your vault", "Enter the master password to open the vault.", notice, form);
  master.input.focus();
  if ((state.status?.lockoutSecs ?? 0) > 0) startCountdown(wait, state.status?.lockoutSecs ?? 0);
}

// ---- Recovery -----------------------------------------------------------------------------

function renderRecover() {
  state.screen = "unlock";
  const recoveryKey = field({
    label: "Recovery key",
    hint: "52 characters in groups of four. Spaces and dashes are fine, and you can paste it.",
    placeholder: "XXXX XXXX XXXX …",
  });
  const fresh = field({
    label: "New master password",
    type: "password",
    autocomplete: "new-password",
    policy: true,
    hint: "At least 15 characters. Saltcellar rejects passwords found in known leaks.",
  });
  const again = field({
    label: "Confirm new master password",
    type: "password",
    autocomplete: "new-password",
  });
  const error = alertLine();
  const submit = h(
    "button",
    { type: "submit", class: "btn btn-primary btn-wide" },
    "Recover vault",
  );
  const back = h("button", { type: "button", class: "link" }, "Back to unlock");
  back.addEventListener("click", renderUnlock);

  const form = h(
    "form",
    { novalidate: true },
    recoveryKey.el,
    fresh.el,
    again.el,
    error,
    h("div", { class: "form-actions" }, submit),
    links(back),
  );
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    error.textContent = "";
    const key = recoveryKey.input.value.trim();
    const password = fresh.input.value;
    if (!key) {
      recoveryKey.setError("Enter the recovery key.");
      recoveryKey.input.focus();
      return;
    }
    recoveryKey.setError("");
    if (!password) {
      fresh.setError("Enter a new master password.");
      fresh.input.focus();
      return;
    }
    if (password !== again.input.value) {
      again.setError("The two passwords do not match.");
      again.input.focus();
      return;
    }
    again.setError("");
    recoveryKey.clear();
    fresh.clear();
    again.clear();
    void run(
      submit,
      "Recovering…",
      async () => {
        const opened = await api.recover(key, password);
        await hooks.enter(opened);
      },
      (message) => {
        error.textContent = message;
        recoveryKey.input.focus();
      },
    );
  });

  gate(
    "Use your recovery key",
    "The recovery key opens the vault and sets a new master password. You then get a new recovery key.",
    form,
  );
  recoveryKey.input.focus();
}

// ---- Setup --------------------------------------------------------------------------------

async function restoreFlow() {
  /** @type {string | null} */
  let path;
  try {
    path = await api.chooseFile("backup");
  } catch (err) {
    sayError(api.messageOf(err));
    return;
  }
  if (!path) return;
  const out = { opened: /** @type {api.Opened | null} */ (null) };
  const ok = await askDialog({
    title: "Restore from a backup",
    intro: `File: ${path}`,
    fields: [
      {
        label: "Master password of the backup",
        type: "password",
        autocomplete: "current-password",
      },
    ],
    submitLabel: "Restore",
    busyLabel: "Restoring…",
    // The file stays chosen until its password works, so a retry needs no dialog.
    work: async ([password = ""]) => {
      out.opened = await api.restore(password);
    },
  });
  if (ok && out.opened) await hooks.enter(out.opened);
}

// TEMPORARY for the test build: start the new vault from a 1.x .lokey file, so it can be
// re-exported as a .saltcellar backup. Remove before the signed 1.0.0 release (OPEN_ITEMS.md).
async function legacyStartFlow() {
  /** @type {string | null} */
  let path;
  try {
    path = await api.chooseFile("legacy");
  } catch (err) {
    sayError(api.messageOf(err));
    return;
  }
  if (!path) return;
  const out = {
    created: /** @type {api.Opened | null} */ (null),
    report: /** @type {api.Imported | null} */ (null),
  };
  await askDialog({
    title: "Start from a Saltcellar 1.x file",
    intro: `File: ${path}. Saltcellar creates a new vault with a recovery key, then imports this file into it. The file itself is only read.`,
    fields: [
      { label: "Password of the 1.x file", type: "password", autocomplete: "current-password" },
      {
        label: "New master password",
        type: "password",
        autocomplete: "new-password",
        policy: true,
        hint: "At least 15 characters. Saltcellar rejects passwords found in known leaks.",
      },
      { label: "Confirm new master password", type: "password", autocomplete: "new-password" },
    ],
    submitLabel: "Create and import",
    busyLabel: "Working…",
    work: async ([old = "", fresh = "", again = ""]) => {
      if (!old) throw new Error("Enter the password of the 1.x file.");
      if (!out.created) {
        if (fresh !== again) throw new Error("The two new passwords do not match.");
        out.created = await api.create(fresh, true);
      }
      // The vault exists now; a retry only repeats the import.
      out.report = await api.importLegacy(old);
    },
  });
  const { created, report } = out;
  if (!created) return;
  await hooks.enter({
    snapshot: report?.snapshot ?? created.snapshot,
    recoveryKey: created.recoveryKey,
  });
  if (report) {
    say(
      `Imported: added ${report.added}, replaced ${report.replaced}, kept ${report.kept}, skipped ${report.skipped}.`,
    );
  } else {
    sayError(
      "The vault was created, but the import did not finish. Try again in Settings → Import.",
    );
  }
}

/**
 * @param {string} name
 * @param {string} title
 * @param {string} text
 * @param {boolean} checked
 */
function choice(name, title, text, checked) {
  const radio = h("input", { type: "radio", name, checked });
  return {
    radio,
    el: h(
      "label",
      { class: "choice" },
      radio,
      h("span", { class: "choice-text" }, h("strong", {}, title), h("span", {}, text)),
    ),
  };
}

export function renderSetup() {
  state.screen = "setup";
  const master = field({
    label: "Master password",
    type: "password",
    autocomplete: "new-password",
    policy: true,
    hint: "At least 15 characters. Saltcellar rejects passwords found in known leaks.",
  });
  const again = field({
    label: "Confirm master password",
    type: "password",
    autocomplete: "new-password",
  });
  const withKey = choice(
    "recovery",
    "Recovery key (recommended)",
    "You get one 52-character key to keep somewhere safe. It opens the vault if you forget the master password.",
    true,
  );
  const without = choice(
    "recovery",
    "No recovery",
    "If you forget the master password, nobody can open the vault, and its keys are lost.",
    false,
  );
  const error = alertLine();
  const submit = h("button", { type: "submit", class: "btn btn-primary btn-wide" }, "Create vault");
  const restore = h("button", { type: "button", class: "link" }, "Restore from a backup…");
  restore.addEventListener("click", () => void restoreFlow());
  const fromLegacy = h(
    "button",
    { type: "button", class: "link" },
    "Start from a Saltcellar 1.x file (.lokey)…",
  );
  fromLegacy.addEventListener("click", () => void legacyStartFlow());

  const legacy = state.status?.legacyPath
    ? h(
        "p",
        { class: "notice" },
        `An old Saltcellar 1.x vault was found at ${state.status.legacyPath}. After you create the new vault, you can import it.`,
      )
    : null;

  const form = h(
    "form",
    { novalidate: true },
    legacy,
    master.el,
    again.el,
    h(
      "fieldset",
      { class: "choices" },
      h("legend", {}, "If you forget the master password"),
      withKey.el,
      without.el,
    ),
    error,
    h("div", { class: "form-actions" }, submit),
    links(restore, fromLegacy),
  );
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    error.textContent = "";
    const password = master.input.value;
    if (!password) {
      master.setError("Enter a master password.");
      master.input.focus();
      return;
    }
    if (password !== again.input.value) {
      again.setError("The two passwords do not match.");
      again.input.focus();
      return;
    }
    again.setError("");
    const recovery = withKey.radio.checked;
    void run(
      submit,
      "Creating vault…",
      async () => {
        try {
          await api.checkPassword(password);
        } catch (err) {
          master.setError(api.messageOf(err));
          master.input.focus();
          return;
        }
        master.setError("");
        master.clear();
        again.clear();
        await hooks.enter(await api.create(password, recovery));
      },
      (message) => {
        error.textContent = message;
        master.input.focus();
      },
    );
  });

  gate(
    "Create your vault",
    "The master password encrypts everything in Saltcellar. Choose one you can remember: it is never stored, so it cannot be reset.",
    form,
  );
  master.input.focus();
}
