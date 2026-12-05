// An in-memory stand-in for the Rust side, injected before the page loads.
// It mirrors the command contract in app/src/main.rs and app/src/dto.rs (names,
// argument names, return shapes, failure codes). It holds no cryptography: the
// engine is tested in crates/saltcellar-core; this file only lets a browser
// drive the page. Tests reach it through window.__fake.
(() => {
  const MIN = 15;
  const RECOVERY = "ABCD-EFGH-JKMN-PQRS-TVWX-YZ01-2345-6789-ABCD-EFGH-JKMN-PQRS-TVW0";
  const fake = {
    exists: false,
    unlocked: false,
    master: "",
    recovery: false,
    /** @type {Map<string, {project: string, key: string, value: string, updated: number}>} */
    rows: new Map(),
    clipboard: "",
    /** @type {Map<string, Set<(e: {payload: unknown}) => void>>} */
    listeners: new Map(),
    calls: /** @type {string[]} */ ([]),
    emit(event, payload) {
      for (const cb of fake.listeners.get(event) ?? []) cb({ payload });
    },
  };
  window.__fake = fake;

  const fail = (code, message, waitMs = 0) => Promise.reject({ code, message, waitMs });
  const id = (project, key) => `${project.toLowerCase()}\u0000${key}`;
  const snapshot = (saved = null) => {
    const rows = [...fake.rows.values()]
      .map(({ project, key, updated }) => ({ project, key, updated }))
      .sort((a, b) => a.project.localeCompare(b.project) || a.key.localeCompare(b.key));
    const counts = new Map();
    for (const row of rows) counts.set(row.project, (counts.get(row.project) ?? 0) + 1);
    const projects = [...counts].map(([name, count]) => ({ name, count }));
    return { rows, projects, hasRecovery: fake.recovery, saved };
  };
  const weak = (password) => (password.length < MIN ? "Use at least 15 characters." : null);
  const needOpen = () => (fake.unlocked ? null : fail("no-vault", "The vault is locked."));
  const needMaster = (master) => {
    if (master === fake.master) return null;
    return fail("wrong-password", "That password is not right.");
  };

  const commands = {
    status: () => ({
      vaultPath: "/fake/saltcellar/vault.saltcellar",
      exists: fake.exists,
      unlocked: fake.unlocked,
      lockoutSecs: 0,
      recovery: fake.recovery,
      legacyPath: "",
      problem: "",
    }),
    check_password: ({ password }) => {
      const problem = weak(password);
      return problem ? fail("weak-password", problem) : null;
    },
    create: ({ master, recovery }) => {
      if (fake.exists) return fail("exists", "A vault already exists.");
      const problem = weak(master);
      if (problem) return fail("weak-password", problem);
      Object.assign(fake, { exists: true, unlocked: true, master, recovery });
      return { snapshot: snapshot(), recoveryKey: recovery ? RECOVERY : null };
    },
    unlock: ({ master }) => {
      if (master !== fake.master) {
        return fail("wrong-password", "That password is not right. Wait 1 s to try again.", 1000);
      }
      fake.unlocked = true;
      return snapshot();
    },
    recover: ({ recoveryKey, newMaster }) => {
      const clean = (text) => text.replace(/[\s-]/g, "").toUpperCase();
      if (!fake.recovery || clean(recoveryKey) !== clean(RECOVERY)) {
        return fail("bad-recovery-key", "That recovery key does not open this vault.");
      }
      const problem = weak(newMaster);
      if (problem) return fail("weak-password", problem);
      Object.assign(fake, { unlocked: true, master: newMaster });
      return { snapshot: snapshot(), recoveryKey: RECOVERY };
    },
    choose_file: () => null,
    restore: () => fail("io", "Choose a file first."),
    import_legacy: () => fail("io", "Choose a file first."),
    export_backup: ({ master }) =>
      needOpen() ?? needMaster(master) ?? "/fake/saltcellar-backup.saltcellar",
    verify_download: () => fail("no-release-key", "This build has no release key."),
    lock: () => {
      fake.unlocked = false;
    },
    touch: () => null,
    reveal: ({ project, key }) => {
      const locked = needOpen();
      if (locked) return locked;
      const row = fake.rows.get(id(project, key));
      return row ? row.value : fail("not-found", `${key} is not in ${project}.`);
    },
    copy: ({ project, key }) => {
      const row = fake.rows.get(id(project, key));
      if (!row) return fail("not-found", `${key} is not in ${project}.`);
      fake.clipboard = row.value;
      return 30;
    },
    copy_text: ({ value }) => {
      fake.clipboard = value;
      return 30;
    },
    generate: ({ length }) => ({
      value: "Xk7#".repeat(Math.ceil(length / 4)).slice(0, length),
      bits: Math.round(length * 6.5),
    }),
    save: ({ project, key, value }) => {
      const locked = needOpen();
      if (locked) return locked;
      if (!/^[A-Za-z0-9_.-]{1,128}$/.test(key)) {
        return fail("invalid-name", "Key names use letters, digits, _ . and -.");
      }
      const isNew = !fake.rows.has(id(project, key));
      const updated = Math.floor(Date.now() / 1000);
      fake.rows.set(id(project, key), { project, key, value, updated });
      return snapshot(isNew);
    },
    delete_key: ({ project, key }) => {
      fake.rows.delete(id(project, key));
      return snapshot();
    },
    delete_project: ({ project }) => {
      for (const [k, row] of fake.rows) {
        if (row.project.toLowerCase() === project.toLowerCase()) fake.rows.delete(k);
      }
      return snapshot();
    },
    truncate: ({ master }) => {
      const wrong = needMaster(master);
      if (wrong) return wrong;
      fake.rows.clear();
      return snapshot();
    },
    change_master: ({ currentMaster, newMaster }) => {
      const wrong = needMaster(currentMaster);
      if (wrong) return wrong;
      const problem = weak(newMaster);
      if (problem) return fail("weak-password", problem);
      fake.master = newMaster;
      return fake.recovery ? RECOVERY : null;
    },
    set_recovery: ({ master, on }) => {
      const wrong = needMaster(master);
      if (wrong) return wrong;
      fake.recovery = on;
      return on ? RECOVERY : null;
    },
  };

  window.__TAURI__ = {
    core: {
      invoke(cmd, args = {}) {
        fake.calls.push(cmd);
        const run = commands[cmd];
        if (!run) {
          return Promise.reject({ code: "io", message: `unknown command ${cmd}`, waitMs: 0 });
        }
        try {
          return Promise.resolve(run(args));
        } catch (err) {
          return Promise.reject(err);
        }
      },
    },
    event: {
      listen(event, cb) {
        if (!fake.listeners.has(event)) fake.listeners.set(event, new Set());
        fake.listeners.get(event).add(cb);
        return Promise.resolve(() => fake.listeners.get(event)?.delete(cb));
      },
    },
  };
})();
