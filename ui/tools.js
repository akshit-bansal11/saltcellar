// The dialogs opened from the vault screen: generator, settings, shortcut list, command
// palette, and the 1.x import flow.

import * as api from "./api.js";
import { askDialog, modal, showRecoveryKey } from "./dialogs.js";
import { alertLine, button, h, uid } from "./dom.js";
import { copyText, hooks, MOD, projectNames, say, sayError, state } from "./state.js";

/**
 * @typedef {{ id: string, label: string, keys: string[], group: string, palette: boolean,
 *   match?: (event: KeyboardEvent) => boolean, run?: (event?: KeyboardEvent) => void }} Command
 */



/**
 * @param {string} key
 * @returns {string}
 */
function keyLabel(key) {
  if (key === "Mod") return MOD;
  return key;
}

/**
 * @param {string[]} keys
 * @returns {HTMLElement}
 */
function keyChips(keys) {
  return h(
    "span",
    { class: "chips" },
    ...keys.map((key) => h("kbd", {}, keyLabel(key))),
  );
}

/** @param {string} text */
function paragraph(text) {
  return h("p", {}, text);
}

// ---- Generator ----------------------------------------------------------------------------

/**
 * @param {number} bits
 * @returns {string}
 */
function strengthOf(bits) {
  if (bits < 50) return "weak";
  if (bits < 80) return "fair";
  if (bits < 112) return "strong";
  return "very strong";
}

/**
 * @param {number} n
 * @returns {number}
 */
function clampLength(n) {
  return Math.min(128, Math.max(8, Math.round(n)));
}

/**
 * @param {((value: string) => void) | null} onUse called with the password when the person
 *   chooses "Use as new value"
 */
export function openGenerator(onUse) {
  const m = modal("Password generator");
  let length = 20;
  let sequence = 0;
  const current = { value: "" };

  const range = h("input", { type: "range", min: "8", max: "128", value: "20" });
  const number = h("input", { type: "number", min: "8", max: "128", value: "20", inputmode: "numeric" });
  const output = h("output", { class: "gen-value" });
  const strength = h("p", { class: "gen-strength" });
  const meter = h("meter", { min: "0", max: "160", "aria-hidden": "true" });
  const error = alertLine();

  const setDefs = /** @type {const} */ ([
    ["upper", "Uppercase letters (A to Z)"],
    ["lower", "Lowercase letters (a to z)"],
    ["digits", "Digits (0 to 9)"],
    ["symbols", "Symbols"],
  ]);
  /** @type {Record<string, HTMLInputElement>} */
  const boxes = {};
  const charset = h("fieldset", { class: "gen-sets" }, h("legend", {}, "Characters"));
  for (const [id, label] of setDefs) {
    const box = h("input", { type: "checkbox", checked: true });
    boxes[id] = box;
    charset.append(h("label", { class: "check" }, box, h("span", {}, label)));
  }

  /** @returns {api.Charsets} */
  const sets = () => ({
    upper: boxes.upper?.checked ?? true,
    lower: boxes.lower?.checked ?? true,
    digits: boxes.digits?.checked ?? true,
    symbols: boxes.symbols?.checked ?? true,
  });

  async function refresh() {
    sequence += 1;
    const mine = sequence;
    try {
      const generated = await api.generate(length, sets());
      if (mine !== sequence || !m.dialog.isConnected) return;
      current.value = generated.value;
      output.textContent = generated.value;
      meter.value = generated.bits;
      strength.textContent = `Strength: ${generated.bits} bits, ${strengthOf(generated.bits)}.`;
      error.textContent = "";
    } catch (err) {
      error.textContent = api.messageOf(err);
    }
  }

  /** @param {number} next */
  function setLength(next) {
    length = clampLength(next);
    range.value = String(length);
    number.value = String(length);
  }

  range.addEventListener("input", () => {
    setLength(Number(range.value));
    void refresh();
  });
  number.addEventListener("input", () => {
    const typed = Number(number.value);
    if (Number.isInteger(typed) && typed >= 8 && typed <= 128) {
      length = typed;
      range.value = String(typed);
      void refresh();
    }
  });
  number.addEventListener("change", () => {
    setLength(Number(number.value) || length);
    void refresh();
  });
  for (const box of Object.values(boxes)) {
    box.addEventListener("change", () => {
      if (!Object.values(boxes).some((other) => other.checked)) {
        box.checked = true;
        error.textContent = "At least one set of characters must stay on.";
        return;
      }
      void refresh();
    });
  }

  const regenerate = button({ icon: "refresh", label: "Regenerate" });
  regenerate.addEventListener("click", () => void refresh());
  const copy = button({ icon: "copy", label: "Copy" });
  copy.addEventListener("click", () => {
    if (current.value) void copyText(current.value, "the password");
  });
  const close = h("button", { type: "button", class: "btn" }, "Close");
  close.addEventListener("click", () => m.close());
  const actions = h("div", { class: "dialog-actions" }, regenerate, copy);
  if (onUse) {
    const use = h("button", { type: "button", class: "btn btn-primary" }, "Use as new value");
    use.addEventListener("click", () => {
      onUse(current.value);
      m.close();
    });
    actions.append(use);
  }
  actions.append(close);

  m.body.append(
    output,
    h("div", { class: "gen-meter" }, meter, strength),
    h(
      "div",
      { class: "gen-length" },
      h("label", {}, h("span", { class: "field-label" }, "Length slider"), range),
      h("label", {}, h("span", { class: "field-label" }, "Length (8 to 128)"), number),
    ),
    charset,
    error,
    actions,
  );
  m.closed.then(() => {
    current.value = "";
    output.textContent = "";
  });
  regenerate.focus();
  void refresh();
}

// ---- Importing a 1.x vault ----------------------------------------------------------------

/**
 * @param {api.FilePurpose} purpose
 */
export async function importFlow(purpose) {
  /** @type {string | null} */
  let path;
  try {
    path = await api.chooseFile(purpose);
  } catch (err) {
    sayError(api.messageOf(err));
    return;
  }
  if (!path) return;
  const found = purpose === "found-legacy";
  const result = { report: /** @type {api.Imported | null} */ (null), tried: false };
  const ok = await askDialog({
    title: "Import a Saltcellar 1.x vault",
    intro: `File: ${path}. Keys you already have here are kept when they are newer.`,
    fields: [
      { label: "Password of the 1.x vault", type: "password", autocomplete: "current-password" },
    ],
    submitLabel: "Import",
    busyLabel: "Importing…",
    work: async ([password = ""]) => {
      if (result.tried && !found && !(await api.chooseFile(purpose))) {
        throw new Error("No file chosen.");
      }
      result.tried = true;
      try {
        result.report = await api.importLegacy(password);
      } catch (err) {
        const message = api.messageOf(err);
        throw new Error(found ? message : `${message} Saltcellar forgets the file after each try: you will choose it again.`);
      }
    },
  });
  const report = result.report;
  if (!ok || !report) return;
  state.legacyDismissed = true;
  hooks.applySnapshot(report.snapshot);
  say(
    `Imported: added ${report.added}, replaced ${report.replaced}, kept ${report.kept} (newer here), skipped ${report.skipped}.`,
  );
}

// ---- Settings -----------------------------------------------------------------------------

/**
 * @param {string} title
 * @param {...import("./dom.js").Child} children
 */
function section(title, ...children) {
  return h("section", { class: "set-section" }, h("h3", {}, title), ...children);
}

/**
 * @param {string} label
 * @param {() => void | Promise<void>} onClick
 * @param {string} [kind]
 */
function actionButton(label, onClick, kind) {
  const el = h("button", { type: "button", class: kind ? `btn btn-${kind}` : "btn" }, label);
  el.addEventListener("click", () => void onClick());
  return el;
}

/** @type {import("./dom.js").FieldSpec} */
const MASTER_FIELD = {
  label: "Master password",
  type: "password",
  autocomplete: "current-password",
};

async function changeMasterFlow() {
  const out = { key: /** @type {string | null} */ (null) };
  const ok = await askDialog({
    title: "Change master password",
    intro: "Your keys are encrypted again under the new password.",
    fields: [
      { label: "Current master password", type: "password", autocomplete: "current-password" },
      {
        label: "New master password",
        type: "password",
        autocomplete: "new-password",
        policy: true,
        hint: "At least 15 characters. Saltcellar rejects passwords found in known leaks.",
      },
      { label: "Confirm new master password", type: "password", autocomplete: "new-password" },
    ],
    submitLabel: "Change password",
    busyLabel: "Changing…",
    work: async ([current = "", next = "", again = ""]) => {
      if (!current) throw new Error("Enter your current master password.");
      if (next !== again) throw new Error("The new password and its confirmation do not match.");
      out.key = await api.changeMaster(current, next);
    },
  });
  if (!ok) return;
  say("Master password changed.");
  if (out.key) await showRecoveryKey(out.key);
}

/** @param {boolean} on */
async function recoveryFlow(on) {
  const out = { key: /** @type {string | null} */ (null) };
  const replacing = on && Boolean(state.snapshot?.hasRecovery);
  const ok = await askDialog({
    title: on ? (replacing ? "Replace recovery key" : "Turn on recovery key") : "Turn off recovery key",
    intro: on
      ? "You will get a new recovery key, shown once. Any older recovery key stops working."
      : "Without a recovery key, a forgotten master password cannot be recovered by anyone.",
    fields: [MASTER_FIELD],
    submitLabel: on ? "Create recovery key" : "Turn off recovery key",
    busyLabel: "Working…",
    danger: !on,
    work: async ([master = ""]) => {
      if (!master) throw new Error("Enter your master password.");
      out.key = await api.setRecovery(master, on);
    },
  });
  if (!ok) return;
  if (state.snapshot) state.snapshot.hasRecovery = on;
  say(on ? "Recovery key is on." : "Recovery key is off.");
  if (out.key) await showRecoveryKey(out.key);
}

async function exportFlow() {
  const out = { path: /** @type {string | null} */ (null) };
  const ok = await askDialog({
    title: "Export a backup",
    intro:
      "A backup is an encrypted copy of your vault. It opens with your current master password. Next you choose where to save it.",
    fields: [MASTER_FIELD],
    submitLabel: "Choose where to save",
    busyLabel: "Exporting…",
    work: async ([master = ""]) => {
      if (!master) throw new Error("Enter your master password.");
      out.path = await api.exportBackup(master);
    },
  });
  if (!ok) return;
  say(out.path ? `Backup saved to ${out.path}.` : "No backup was saved.");
}

async function truncateFlow() {
  const keys = state.snapshot?.rows.length ?? 0;
  const projects = state.snapshot?.projects.length ?? 0;
  const out = { snapshot: /** @type {api.Snapshot | null} */ (null) };
  const ok = await askDialog({
    title: "Delete all keys",
    intro: `This deletes all ${keys} ${keys === 1 ? "key" : "keys"} in ${projects} ${projects === 1 ? "project" : "projects"}, and the backup copy kept beside the vault. It cannot be undone. Export a backup first if you might need them.`,
    fields: [MASTER_FIELD],
    submitLabel: "Delete all keys",
    busyLabel: "Deleting…",
    danger: true,
    work: async ([master = ""]) => {
      if (!master) throw new Error("Enter your master password.");
      out.snapshot = await api.truncate(master);
    },
  });
  if (!ok || !out.snapshot) return;
  hooks.applySnapshot(out.snapshot);
  say("All keys deleted.");
}

/** @param {HTMLElement} resultBox */
async function verifyFlow(resultBox) {
  resultBox.textContent = "";
  try {
    const name = await api.verifyDownload();
    if (!name) return;
    const text = `Verified. ${name} matches the signed SHA256SUMS.txt, and both signatures (Ed25519 and ML-DSA-65) are valid.`;
    resultBox.textContent = text;
    say(text);
  } catch (err) {
    const failure = api.failureOf(err);
    const text =
      failure.code === "no-release-key"
        ? "This build of Saltcellar has no release key yet, so it cannot check downloads."
        : `Not verified. ${failure.message}`;
    resultBox.textContent = text;
    sayError(text);
  }
}

export function openSettings() {
  const m = modal("Settings", { wide: true });

  const recovery = h("div", { class: "set-actions" });
  const recoveryText = h("p", {});
  const paintRecovery = () => {
    const on = Boolean(state.snapshot?.hasRecovery);
    recoveryText.textContent = on
      ? "A recovery key is on. It opens the vault if you forget the master password."
      : "No recovery key. If you forget the master password, nothing can open the vault.";
    recovery.replaceChildren(
      ...(on
        ? [
            actionButton("Replace recovery key…", () => recoveryFlow(true).then(paintRecovery)),
            actionButton("Turn off recovery key…", () => recoveryFlow(false).then(paintRecovery)),
          ]
        : [actionButton("Turn on recovery key…", () => recoveryFlow(true).then(paintRecovery))]),
    );
  };
  paintRecovery();

  const verifyResult = h("p", { class: "verify-result", role: "status" });
  const done = h("button", { type: "button", class: "btn btn-primary" }, "Close");
  done.addEventListener("click", () => m.close());

  m.body.append(
    section(
      "Master password",
      paragraph("Change the password that opens the vault."),
      h("div", { class: "set-actions" }, actionButton("Change master password…", changeMasterFlow)),
    ),
    section("Recovery key", recoveryText, recovery),
    section(
      "Backups",
      paragraph(
        "A backup is an encrypted copy of the vault that opens with your master password. Importing a 1.x backup merges its keys into this vault.",
      ),
      h(
        "div",
        { class: "set-actions" },
        actionButton("Export backup…", exportFlow),
        actionButton("Import a Saltcellar 1.x backup…", () => importFlow("legacy")),
      ),
    ),
    section(
      "Check a downloaded update",
      paragraph(
        "Choose the downloaded file. Saltcellar checks it against SHA256SUMS.txt and SHA256SUMS.txt.sig in the same folder, using Ed25519 and ML-DSA-65 signatures and the release key built into this app. Nothing is sent anywhere.",
      ),
      h(
        "div",
        { class: "set-actions" },
        actionButton("Check a downloaded update…", () => verifyFlow(verifyResult)),
      ),
      verifyResult,
    ),
    section(
      "Delete everything",
      paragraph("Removes every key from the vault. This cannot be undone."),
      h("div", { class: "set-actions" }, actionButton("Delete all keys…", truncateFlow, "danger")),
    ),
    h("div", { class: "dialog-actions" }, done),
  );
  done.focus();
}

// ---- Shortcut list ------------------------------------------------------------------------

/**
 * @param {Command[]} commands
 */
export function openShortcuts(commands) {
  const m = modal("Keyboard shortcuts", { wide: true });
  /** @type {Map<string, Command[]>} */
  const groups = new Map();
  for (const command of commands) {
    if (command.keys.length === 0) continue;
    const list = groups.get(command.group) ?? [];
    list.push(command);
    groups.set(command.group, list);
  }
  const close = h("button", { type: "button", class: "btn btn-primary" }, "Close");
  close.addEventListener("click", () => m.close());
  const wrap = h("div", { class: "shortcut-groups" });
  for (const [group, list] of groups) {
    const headingId = uid("sg");
    wrap.append(
      h(
        "section",
        { "aria-labelledby": headingId },
        h("h3", { id: headingId }, group),
        h(
          "table",
          { class: "shortcut-table" },
          h(
            "tbody",
            {},
            ...list.map((command) =>
              h(
                "tr",
                {},
                h("th", { scope: "row" }, command.label),
                h("td", {}, keyChips(command.keys)),
              ),
            ),
          ),
        ),
      ),
    );
  }
  m.body.append(wrap, h("div", { class: "dialog-actions" }, close));
  close.focus();
}

// ---- Command palette ----------------------------------------------------------------------

/**
 * @param {Command[]} commands
 */
export async function openPalette(commands) {
  const m = modal("Command palette");
  const listId = uid("palette");
  /** @type {{ label: string, keys: string[], run: () => void }[]} */
  const items = [];
  for (const command of commands) {
    const run = command.run;
    if (command.palette && run) items.push({ label: command.label, keys: command.keys, run: () => run() });
  }
  for (const [index, name] of projectNames().entries()) {
    items.push({
      label: `Switch to project ${name}`,
      keys: [],
      run: () => hooks.switchProject(index),
    });
  }

  const input = h("input", {
    type: "text",
    role: "combobox",
    "aria-expanded": "true",
    "aria-controls": listId,
    "aria-autocomplete": "list",
    "aria-label": "Type a command",
    autocomplete: "off",
    spellcheck: "false",
    placeholder: "Type a command",
  });
  const list = h("ul", { role: "listbox", id: listId, class: "palette-list", "aria-label": "Commands" });
  /** @type {typeof items} */
  let shown = [];
  let active = 0;

  function paint() {
    const query = input.value.trim().toLowerCase();
    shown = items.filter((item) => item.label.toLowerCase().includes(query));
    active = Math.max(0, Math.min(active, shown.length - 1));
    if (shown.length === 0) {
      list.replaceChildren(h("li", { class: "palette-empty", role: "presentation" }, "No command matches."));
      input.removeAttribute("aria-activedescendant");
      return;
    }
    list.replaceChildren(
      ...shown.map((item, index) => {
        const option = h(
          "li",
          {
            role: "option",
            id: `${listId}-${index}`,
            class: "palette-item",
            "aria-selected": index === active ? "true" : "false",
          },
          h("span", {}, item.label),
          item.keys.length > 0 ? keyChips(item.keys) : null,
        );
        option.addEventListener("mousedown", (event) => event.preventDefault());
        option.addEventListener("click", () => choose(index));
        return option;
      }),
    );
    input.setAttribute("aria-activedescendant", `${listId}-${active}`);
    document.getElementById(`${listId}-${active}`)?.scrollIntoView({ block: "nearest" });
  }

  /** @param {number} index */
  async function choose(index) {
    const item = shown[index];
    if (!item) return;
    m.close();
    await m.closed;
    item.run();
  }

  input.addEventListener("input", () => {
    active = 0;
    paint();
  });
  input.addEventListener("keydown", (event) => {
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      if (shown.length === 0) return;
      active = (active + (event.key === "ArrowDown" ? 1 : shown.length - 1)) % shown.length;
      paint();
    } else if (event.key === "Enter") {
      event.preventDefault();
      void choose(active);
    }
  });

  m.body.append(input, list);
  paint();
  input.focus();
  await m.closed;
}

