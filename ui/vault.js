// The vault screen: projects, the table of keys, the add row, and everything a row can do.

import * as api from "./api.js";
import { askDialog, confirmDialog } from "./dialogs.js";
import { alertLine, button, h, icon, run } from "./dom.js";
import {
  byId,
  copyText,
  DEFAULT_PROJECT,
  dateOf,
  formatDate,
  hideRevealed,
  hooks,
  MASK,
  MOD,
  projectNames,
  REVEAL_MS,
  sameName,
  say,
  sayError,
  showValue,
  startClipboard,
  state,
} from "./state.js";
import { importFlow, openGenerator, openSettings } from "./tools.js";

/**
 * @typedef {{ nav: HTMLElement, heading: HTMLElement, meta: HTMLElement,
 *   deleteProject: HTMLButtonElement, banner: HTMLElement, search: HTMLInputElement,
 *   table: HTMLTableElement, tbody: HTMLTableSectionElement, empty: HTMLElement,
 *   addKey: HTMLInputElement, addValue: HTMLInputElement, addError: HTMLElement,
 *   editRow: HTMLTableRowElement | null }} View
 */

/** @type {View | null} */
let view = null;
/** The row that has the single tab stop (roving tabindex). */
let activeKey = "";

/** @returns {api.Row[]} every key of the current project */
function projectRows() {
  return (state.snapshot?.rows ?? []).filter((row) => sameName(row.project, state.project));
}

/** @returns {api.Row[]} the current project's keys that match the search */
function visibleRows() {
  const query = state.filter.trim().toLowerCase();
  return projectRows().filter((row) => row.key.toLowerCase().includes(query));
}

/**
 * @param {string} key
 * @returns {api.Row | undefined}
 */
function findRow(key) {
  return projectRows().find((row) => row.key === key);
}

/** @param {number} n */
function keysWord(n) {
  return `${n} ${n === 1 ? "key" : "keys"}`;
}

// ---- Value fields with a show/hide toggle -------------------------------------------------

/**
 * @param {HTMLInputElement} input
 * @param {string} name what the toggle is for, e.g. "value"
 * @returns {HTMLButtonElement}
 */
function revealToggle(input, name) {
  const toggle = h(
    "button",
    {
      type: "button",
      class: "btn btn-quiet btn-square toggle",
      "aria-label": `Show ${name}`,
      "aria-pressed": "false",
    },
    icon("eye"),
  );
  /** @type {number | undefined} */
  let timer;
  const hide = () => {
    clearTimeout(timer);
    input.type = "password";
    toggle.setAttribute("aria-pressed", "false");
    toggle.setAttribute("aria-label", `Show ${name}`);
    toggle.replaceChildren(icon("eye"));
  };
  toggle.addEventListener("click", () => {
    if (input.type === "password") {
      input.type = "text";
      toggle.setAttribute("aria-pressed", "true");
      toggle.setAttribute("aria-label", `Hide ${name}`);
      toggle.replaceChildren(icon("eye-off"));
      timer = window.setTimeout(hide, REVEAL_MS);
    } else {
      hide();
    }
  });
  return toggle;
}

// ---- Rows ---------------------------------------------------------------------------------

/**
 * @param {api.Row} row
 * @returns {boolean}
 */
function isRevealed(row) {
  const shown = state.revealed;
  return shown !== null && shown.project === row.project && shown.key === row.key;
}

/**
 * @param {api.Row} row
 * @returns {HTMLTableRowElement}
 */
function rowEl(row) {
  const shown = isRevealed(row);
  const tr = h("tr", { tabindex: "-1" });
  tr.dataset.key = row.key;
  const value = shown
    ? h("code", { class: "value" }, state.revealed?.value ?? "")
    : h(
        "span",
        { class: "mask" },
        h("span", { "aria-hidden": "true" }, MASK),
        h("span", { class: "sr" }, "Hidden"),
      );
  const when = h(
    "time",
    { datetime: row.updated > 0 ? dateOf(row.updated).toISOString() : null },
    formatDate(row.updated),
  );
  const remove = button({
    icon: "trash",
    label: "Delete",
    name: `Delete ${row.key}`,
    kind: "quiet",
    act: "delete",
  });
  remove.classList.add("btn-delete");
  tr.append(
    h("th", { scope: "row", class: "cell-key" }, row.key),
    h("td", { class: "cell-value" }, value),
    h("td", { class: "cell-when" }, when),
    h(
      "td",
      { class: "cell-actions" },
      h(
        "div",
        { class: "row-actions" },
        button({
          icon: shown ? "eye-off" : "eye",
          label: shown ? "Hide" : "Show",
          name: `${shown ? "Hide" : "Show"} value of ${row.key}`,
          kind: "quiet",
          act: "toggle",
        }),
        button({
          icon: "copy",
          label: "Copy",
          name: `Copy value of ${row.key}`,
          kind: "quiet",
          act: "copy",
        }),
        button({
          icon: "pencil",
          label: "Edit",
          name: `Edit ${row.key}`,
          kind: "quiet",
          act: "edit",
        }),
        remove,
      ),
    ),
  );
  return tr;
}

/**
 * The row while it is being edited. Its input keeps what was typed when the vault changes
 * elsewhere, because the same element is put back in place.
 * @param {api.Row} row
 * @param {string} current
 * @returns {HTMLTableRowElement}
 */
function editRowEl(row, current) {
  const input = h("input", {
    type: "password",
    autocomplete: "off",
    spellcheck: "false",
    autocapitalize: "off",
    "aria-label": `New value for ${row.key}`,
  });
  input.value = current;
  const error = alertLine("field-error");
  const save = h("button", { type: "button", class: "btn btn-primary" }, "Save");
  const cancel = h("button", { type: "button", class: "btn" }, "Cancel");
  const tr = h("tr", { class: "editing", tabindex: "-1" });
  tr.dataset.key = row.key;

  const finish = () => {
    input.value = "";
    state.editing = null;
    if (view) view.editRow = null;
  };
  const doCancel = () => {
    finish();
    paintRows();
    focusRow(row.key);
  };
  const doSave = () => {
    const next = input.value;
    if (!next) {
      error.textContent = `Enter a value for ${row.key}, or cancel and delete the key.`;
      input.focus();
      return;
    }
    void run(
      save,
      "Saving…",
      async () => {
        const snapshot = await api.save(row.project, row.key, next);
        finish();
        hooks.applySnapshot(snapshot);
        say(`Saved ${row.key}.`);
        focusRow(row.key);
      },
      (message) => {
        error.textContent = message;
      },
    );
  };
  save.addEventListener("click", doSave);
  cancel.addEventListener("click", doCancel);
  input.addEventListener("keydown", (event) => {
    if (event.key === "Enter") {
      event.preventDefault();
      doSave();
    } else if (event.key === "Escape") {
      event.preventDefault();
      event.stopPropagation();
      doCancel();
    }
  });
  tr.append(
    h("th", { scope: "row", class: "cell-key" }, row.key),
    h(
      "td",
      { class: "cell-value" },
      h("div", { class: "input-row" }, input, revealToggle(input, "the value being edited")),
      error,
    ),
    h("td", { class: "cell-when" }, h("time", {}, formatDate(row.updated))),
    h("td", { class: "cell-actions" }, h("div", { class: "row-actions" }, save, cancel)),
  );
  return tr;
}

/**
 * @typedef {{ node: HTMLElement | null, start: number | null, end: number | null,
 *   key: string, act: string }} Saved
 */

/** @returns {Saved | null} where focus is inside the table, so it can be put back */
function captureFocus() {
  const active = document.activeElement;
  if (!view || !(active instanceof HTMLElement) || !view.tbody.contains(active)) return null;
  const inEdit = view.editRow?.contains(active) ?? false;
  return {
    node: inEdit ? active : null,
    start: active instanceof HTMLInputElement ? active.selectionStart : null,
    end: active instanceof HTMLInputElement ? active.selectionEnd : null,
    key: active.closest("tr")?.dataset.key ?? "",
    act: active.dataset.act ?? "",
  };
}

/** @param {Saved | null} saved */
function restoreFocus(saved) {
  if (!saved || !view) return;
  if (saved.node) {
    saved.node.focus();
    if (saved.node instanceof HTMLInputElement && saved.start !== null && saved.end !== null) {
      saved.node.setSelectionRange(saved.start, saved.end);
    }
    return;
  }
  const tr = [...view.tbody.rows].find((candidate) => candidate.dataset.key === saved.key);
  const target = saved.act ? tr?.querySelector(`[data-act="${saved.act}"]`) : tr;
  if (target instanceof HTMLElement) target.focus();
  else if (tr) tr.focus();
}

/** @param {string} key */
function focusRow(key) {
  const tr = view ? [...view.tbody.rows].find((r) => r.dataset.key === key) : undefined;
  tr?.focus();
}

/** Gives the active row the only tab stops, for it and its buttons. */
function syncTabStops() {
  if (!view) return;
  const rows = [...view.tbody.rows];
  if (!rows.some((tr) => tr.dataset.key === activeKey)) activeKey = rows[0]?.dataset.key ?? "";
  for (const tr of rows) {
    if (tr === view.editRow) continue;
    const isActive = tr.dataset.key === activeKey;
    tr.tabIndex = isActive ? 0 : -1;
    for (const control of tr.querySelectorAll("button")) control.tabIndex = isActive ? 0 : -1;
  }
}

function paintRows() {
  if (!view) return;
  const saved = captureFocus();
  const all = projectRows();
  const rows = visibleRows();
  const editing = state.editing;
  const nodes = rows.map((row) => {
    if (
      editing &&
      view?.editRow &&
      row.key === editing.key &&
      sameName(row.project, editing.project)
    ) {
      return view.editRow;
    }
    return rowEl(row);
  });
  view.tbody.replaceChildren(...nodes);
  view.table.hidden = rows.length === 0;
  view.empty.replaceChildren();
  if (rows.length === 0) {
    if (all.length === 0) {
      const add = h("button", { type: "button", class: "btn btn-primary" }, "Add a key");
      add.addEventListener("click", () => view?.addKey.focus());
      view.empty.append(
        h("h2", {}, `No keys in ${state.project} yet`),
        h(
          "p",
          {},
          "Add a key name and its value below. Values are encrypted on this computer and hidden until you ask to see one.",
        ),
        add,
      );
    } else {
      const clear = h("button", { type: "button", class: "btn" }, "Clear search");
      clear.addEventListener("click", () => {
        state.filter = "";
        if (view) view.search.value = "";
        paintRows();
        view?.search.focus();
      });
      view.empty.append(
        h("h2", {}, "No key matches"),
        h("p", {}, `No key name in ${state.project} contains “${state.filter.trim()}”.`),
        clear,
      );
    }
  }
  view.empty.hidden = rows.length > 0;
  syncTabStops();
  restoreFocus(saved);
}

function paintProjects() {
  if (!view) return;
  const counts = new Map(
    (state.snapshot?.projects ?? []).map((p) => [p.name.toLowerCase(), p.count]),
  );
  const items = projectNames().map((name) => {
    const count = counts.get(name.toLowerCase()) ?? 0;
    const current = sameName(name, state.project);
    const item = h(
      "button",
      { type: "button", class: "project", "aria-current": current ? "true" : null },
      h("span", { class: "project-name" }, name),
      h("span", { class: "project-count", "aria-hidden": "true" }, String(count)),
      h("span", { class: "sr" }, ` ${keysWord(count)}`),
    );
    item.addEventListener("click", () => switchTo(name));
    return h("li", {}, item);
  });
  view.nav.replaceChildren(h("ul", { class: "project-list" }, ...items));
}

function paintHeader() {
  if (!view) return;
  view.heading.textContent = state.project;
  view.meta.textContent = keysWord(projectRows().length);
  view.deleteProject.hidden = sameName(state.project, DEFAULT_PROJECT);
  document.title = `${state.project} – Saltcellar`;
}

function paintBanner() {
  if (!view) return;
  const show = Boolean(state.status?.legacyPath) && !state.legacyDismissed;
  view.banner.hidden = !show;
  if (!show) {
    view.banner.replaceChildren();
    return;
  }
  const start = h(
    "button",
    { type: "button", class: "btn btn-primary" },
    "Import your Saltcellar 1.x vault",
  );
  start.addEventListener("click", () => void importFlow("found-legacy"));
  const later = h("button", { type: "button", class: "btn" }, "Not now");
  later.addEventListener("click", () => {
    state.legacyDismissed = true;
    paintBanner();
  });
  view.banner.replaceChildren(
    h(
      "p",
      {},
      "An older Saltcellar 1.x vault was found on this computer. Import its keys into this vault: keys you already have here are kept when they are newer.",
    ),
    h("div", { class: "banner-actions" }, start, later),
  );
}

function paintAll() {
  paintProjects();
  paintHeader();
  paintBanner();
  paintRows();
}

// ---- Switching and project actions --------------------------------------------------------

/** @param {string} name */
function switchTo(name) {
  if (!view || sameName(name, state.project)) return;
  hideRevealed();
  if (state.editing) {
    say(`Edit of ${state.editing.key} cancelled.`);
    state.editing = null;
    view.editRow = null;
  }
  state.project = projectNames().find((candidate) => sameName(candidate, name)) ?? name;
  state.filter = "";
  view.search.value = "";
  view.addError.textContent = "";
  activeKey = "";
  paintAll();
}

const PROJECT_NAME = /^[\p{L}\p{N}_\-./ @+:]+$/u;

async function newProjectFlow() {
  const ok = await askDialog({
    title: "New project",
    intro: "A project groups keys, such as one per app. It is saved when you add its first key.",
    fields: [
      {
        label: "Project name",
        hint: "Letters, digits, spaces and _ - . / @ + :",
      },
    ],
    submitLabel: "Create project",
    busyLabel: "Creating…",
    work: async ([raw = ""]) => {
      const name = raw.trim();
      if (!name) throw new Error("Enter a project name.");
      if (name.length > 128) throw new Error("A project name is at most 128 characters.");
      if (!PROJECT_NAME.test(name)) {
        throw new Error("A project name uses letters, digits, spaces and _ - . / @ + : only.");
      }
      if (!projectNames().some((existing) => sameName(existing, name))) {
        state.extraProjects.add(name);
      }
      switchTo(name);
      paintAll();
      say(`Project ${name} is ready. It is saved when you add its first key.`);
    },
  });
  if (ok) view?.addKey.focus();
}

async function deleteProjectFlow() {
  const name = state.project;
  const count = projectRows().length;
  if (count === 0) {
    state.extraProjects.delete(name);
    switchTo(projectNames()[0] ?? DEFAULT_PROJECT);
    paintAll();
    return;
  }
  const ok = await confirmDialog({
    title: `Delete project ${name}?`,
    message: `This deletes the project ${name} and its ${keysWord(count)}. It cannot be undone.`,
    confirmLabel: `Delete project and ${keysWord(count)}`,
    danger: true,
  });
  if (!ok) return;
  try {
    const snapshot = await api.deleteProject(name);
    hooks.applySnapshot(snapshot);
    say(`Deleted project ${name} and its ${keysWord(count)}.`);
  } catch (err) {
    sayError(api.messageOf(err));
  }
}

// ---- Row actions --------------------------------------------------------------------------

/** @param {api.Row} row */
async function copyRow(row) {
  try {
    const seconds = await api.copy(row.project, row.key);
    startClipboard(seconds);
    say(`Copied the value of ${row.key}. The clipboard clears in ${seconds} s.`);
  } catch (err) {
    sayError(api.messageOf(err));
  }
}

/** @param {api.Row} row */
async function startEdit(row) {
  if (!view) return;
  if (state.editing && state.editing.key === row.key) {
    view.editRow?.querySelector("input")?.focus();
    return;
  }
  try {
    const current = await api.reveal(row.project, row.key);
    hideRevealed();
    if (state.editing) say(`Edit of ${state.editing.key} cancelled.`);
    state.editing = { project: row.project, key: row.key };
    view.editRow = editRowEl(row, current);
    paintRows();
    view.editRow.querySelector("input")?.focus();
  } catch (err) {
    sayError(api.messageOf(err));
  }
}

/** @param {api.Row} row */
async function deleteRow(row) {
  const ok = await confirmDialog({
    title: `Delete ${row.key}?`,
    message: `This deletes ${row.key} from the project ${row.project}. It cannot be undone.`,
    confirmLabel: `Delete ${row.key}`,
    danger: true,
  });
  if (!ok) {
    focusRow(row.key);
    return;
  }
  const rows = visibleRows();
  const index = rows.findIndex((candidate) => candidate.key === row.key);
  const neighbour = rows[index + 1] ?? rows[index - 1];
  try {
    const snapshot = await api.deleteKey(row.project, row.key);
    hooks.applySnapshot(snapshot);
    say(`Deleted ${row.key}.`);
    if (neighbour) focusRow(neighbour.key);
    else view?.addKey.focus();
  } catch (err) {
    sayError(api.messageOf(err));
  }
}

/**
 * @param {string} name
 * @param {api.Row} row
 */
function act(name, row) {
  if (name === "toggle") {
    if (isRevealed(row)) hideRevealed();
    else void showValue(row.project, row.key, row.updated);
  } else if (name === "copy") void copyRow(row);
  else if (name === "edit") void startEdit(row);
  else if (name === "delete") void deleteRow(row);
}

/** @returns {boolean} whether the person has text selected on the page */
function hasSelection() {
  const active = document.activeElement;
  if (active instanceof HTMLInputElement && active.selectionStart !== active.selectionEnd) {
    return true;
  }
  return (window.getSelection()?.toString() ?? "") !== "";
}

/** @param {KeyboardEvent} event */
function onTableKey(event) {
  if (!view) return;
  const target = event.target;
  if (!(target instanceof HTMLElement)) return;
  if (target instanceof HTMLInputElement) return; // the edit row handles its own keys
  const tr = target.closest("tr");
  const rows = [...view.tbody.rows];
  const row = tr?.dataset.key ? findRow(tr.dataset.key) : undefined;
  const index = tr ? rows.indexOf(tr) : -1;
  const mod = event.ctrlKey || event.metaKey;

  if (event.key === "Escape") {
    event.preventDefault();
    hideRevealed();
    view.search.focus();
    return;
  }
  if (!tr || !row) return;
  if (!mod && !event.altKey && !event.shiftKey) {
    /** @type {number | null} */
    let to = null;
    if (event.key === "ArrowDown") to = Math.min(rows.length - 1, index + 1);
    else if (event.key === "ArrowUp") to = Math.max(0, index - 1);
    else if (event.key === "Home") to = 0;
    else if (event.key === "End") to = rows.length - 1;
    if (to !== null) {
      event.preventDefault();
      rows[to]?.focus();
      return;
    }
    if (event.key === "Enter" && target === tr) {
      event.preventDefault();
      act("toggle", row);
    } else if (event.key === "F2") {
      event.preventDefault();
      act("edit", row);
    } else if (event.key === "Delete") {
      event.preventDefault();
      act("delete", row);
    }
    return;
  }
  if (mod && !event.altKey && event.key.toLowerCase() === "c" && !hasSelection()) {
    event.preventDefault();
    if (event.shiftKey) void copyText(row.key, `the key name ${row.key}`);
    else void copyRow(row);
  }
}

// ---- Adding -------------------------------------------------------------------------------

async function submitAdd() {
  if (!view) return;
  const { addKey, addValue, addError } = view;
  const key = addKey.value.trim();
  const value = addValue.value;
  addValue.value = "";
  addError.textContent = "";
  if (!key) {
    addError.textContent = "Enter a key name.";
    addKey.focus();
    return;
  }
  if (!value) {
    addError.textContent = `Enter a value for ${key}.`;
    addValue.focus();
    return;
  }
  const project = state.project;
  if (projectRows().some((row) => sameName(row.key, key))) {
    const ok = await confirmDialog({
      title: `Replace ${key}?`,
      message: `${key} already exists in ${project}. Replacing it overwrites the saved value, and the old value cannot be restored.`,
      confirmLabel: `Replace ${key}`,
      danger: true,
    });
    if (!ok) {
      addValue.value = value;
      addValue.focus();
      return;
    }
  }
  const submit = document.getElementById("add-submit");
  if (!(submit instanceof HTMLButtonElement)) return;
  await run(
    submit,
    "Adding…",
    async () => {
      const snapshot = await api.save(project, key, value);
      addKey.value = "";
      hooks.applySnapshot(snapshot);
      say(snapshot.saved === false ? `Replaced ${key}.` : `Added ${key}.`);
      addKey.focus();
    },
    (message) => {
      addError.textContent = message;
      addKey.focus();
    },
  );
}

// ---- Screen -------------------------------------------------------------------------------

function ensureProject() {
  const names = projectNames();
  const match = names.find((name) => sameName(name, state.project));
  state.project = match ?? names[0] ?? DEFAULT_PROJECT;
}

/**
 * @param {string} label
 * @param {string} iconName
 * @param {string} shortcut
 * @param {() => void} onClick
 */
function barButton(label, iconName, shortcut, onClick) {
  const el = button({ icon: iconName, label, name: label });
  el.title = `${label} (${shortcut})`;
  el.addEventListener("click", onClick);
  return el;
}

export function renderVault() {
  state.screen = "vault";
  ensureProject();

  const heading = h("h1", { tabindex: "-1" });
  const meta = h("p", { class: "meta" });
  const deleteProject = button({ icon: "trash", label: "Delete project", kind: "quiet" });
  deleteProject.addEventListener("click", () => void deleteProjectFlow());
  const banner = h("section", { class: "banner", "aria-label": "Saltcellar 1.x vault found" });
  const nav = h("nav", { class: "projects", "aria-label": "Projects" });

  const newProject = button({ icon: "plus", label: "New project" });
  newProject.title = `New project (${MOD}+Shift+N)`;
  newProject.addEventListener("click", () => hooks.newProject());

  const search = h("input", {
    type: "search",
    autocomplete: "off",
    spellcheck: "false",
    placeholder: "Search key names",
  });
  search.addEventListener("input", () => {
    state.filter = search.value;
    paintRows();
  });
  search.addEventListener("keydown", (event) => {
    if (event.key === "ArrowDown") {
      const first = view?.tbody.rows[0];
      if (first) {
        event.preventDefault();
        first.focus();
      }
    }
  });

  const tbody = h("tbody");
  tbody.addEventListener("keydown", onTableKey);
  tbody.addEventListener("focusin", (event) => {
    const tr = event.target instanceof Element ? event.target.closest("tr") : null;
    if (tr?.dataset.key && tr.dataset.key !== activeKey && tr !== view?.editRow) {
      activeKey = tr.dataset.key;
      syncTabStops();
    }
  });
  tbody.addEventListener("click", (event) => {
    const target = event.target instanceof Element ? event.target : null;
    const control = target?.closest("button[data-act]");
    const key = control?.closest("tr")?.dataset.key;
    const row = key ? findRow(key) : undefined;
    if (control instanceof HTMLElement && row) act(control.dataset.act ?? "", row);
  });
  const table = h(
    "table",
    { class: "keys" },
    h("caption", { class: "sr" }, "Keys in the current project"),
    h(
      "thead",
      {},
      h(
        "tr",
        {},
        h("th", { scope: "col" }, "Key name"),
        h("th", { scope: "col" }, "Value"),
        h("th", { scope: "col" }, "Updated"),
        h("th", { scope: "col" }, h("span", { class: "sr" }, "Actions")),
      ),
    ),
    tbody,
  );
  const empty = h("div", { class: "empty" });

  const addKey = h("input", {
    type: "text",
    autocomplete: "off",
    spellcheck: "false",
    autocapitalize: "off",
    placeholder: "STRIPE_SECRET_KEY",
  });
  const addValue = h("input", {
    type: "password",
    autocomplete: "off",
    spellcheck: "false",
    autocapitalize: "off",
  });
  const addError = alertLine("field-error");
  const generate = button({ icon: "spark", label: "Generate", name: "Generate a password" });
  generate.title = `Generate a password (${MOD}+G)`;
  generate.addEventListener("click", () => hooks.openGenerator());
  const addForm = h(
    "form",
    { class: "add", "aria-label": "Add a key", novalidate: true },
    h(
      "div",
      { class: "field" },
      h("label", {}, h("span", { class: "field-label" }, "Key name"), addKey),
    ),
    h(
      "div",
      { class: "field field-value" },
      h("label", {}, h("span", { class: "field-label" }, "Value"), addValue),
      revealToggle(addValue, "the new value"),
    ),
    generate,
    h("button", { type: "submit", class: "btn btn-primary", id: "add-submit" }, "Add key"),
    addError,
  );
  addForm.addEventListener("submit", (event) => {
    event.preventDefault();
    void submitAdd();
  });

  const bar = h(
    "header",
    { class: "bar" },
    h("div", { class: "bar-title" }, heading, meta),
    h(
      "div",
      { class: "bar-actions" },
      deleteProject,
      barButton("Generator", "spark", `${MOD}+G`, () => hooks.openGenerator()),
      barButton("Settings", "settings", `${MOD}+,`, () => openSettings()),
      barButton("Lock", "lock", `${MOD}+L`, () => void hooks.lock()),
    ),
  );

  const brand = h(
    "div",
    { class: "brand" },
    h("span", { class: "brand-mark" }, icon("shield")),
    h("span", { class: "brand-name" }, "Saltcellar"),
  );

  const main = byId("main");
  main.replaceChildren(
    h(
      "div",
      { class: "vault" },
      h("aside", { class: "sidebar" }, brand, nav, newProject),
      h(
        "div",
        { class: "content" },
        bar,
        banner,
        h(
          "div",
          { class: "toolbar" },
          h(
            "label",
            { class: "search" },
            h("span", { class: "sr" }, "Search key names in this project"),
            icon("search"),
            search,
          ),
        ),
        h("div", { class: "table-wrap" }, table, empty),
        addForm,
      ),
    ),
  );

  view = {
    nav,
    heading,
    meta,
    deleteProject,
    banner,
    search,
    table,
    tbody,
    empty,
    addKey,
    addValue,
    addError,
    editRow: null,
  };
  activeKey = "";
  paintAll();
  heading.focus();
}

// ---- Hooks the rest of the page calls -----------------------------------------------------

hooks.paintReveal = () => paintRows();
hooks.focusAdd = () => view?.addKey.focus();
hooks.focusSearch = () => view?.search.focus();
hooks.newProject = () => void newProjectFlow();
hooks.switchProject = (index) => {
  const name = projectNames()[index];
  if (name) switchTo(name);
};
hooks.stepProject = (step) => {
  const names = projectNames();
  const at = names.findIndex((name) => sameName(name, state.project));
  const next = names[(at + step + names.length) % names.length];
  if (next) switchTo(next);
};
hooks.openGenerator = () => {
  openGenerator((value) => {
    if (!view) return;
    view.addValue.value = value;
    view.addValue.focus();
    say("Generated password placed in the value field.");
  });
};
hooks.applySnapshot = (snapshot) => {
  state.snapshot = snapshot;
  for (const project of snapshot.projects) {
    for (const extra of [...state.extraProjects]) {
      if (sameName(extra, project.name)) state.extraProjects.delete(extra);
    }
  }
  ensureProject();
  const shown = state.revealed;
  if (shown) {
    const row = snapshot.rows.find((r) => r.project === shown.project && r.key === shown.key);
    if (!row || row.updated !== shown.updated) hideRevealed();
  }
  const editing = state.editing;
  if (
    editing &&
    !snapshot.rows.some((r) => r.project === editing.project && r.key === editing.key)
  ) {
    say(`${editing.key} was removed elsewhere, so the edit was cancelled.`);
    state.editing = null;
    if (view) view.editRow = null;
  }
  if (state.screen === "vault" && view) paintAll();
};
