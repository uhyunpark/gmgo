// A stand-in for window.__TAURI__ with the daemon's response shapes (captured from a real
// daemon). Injected before the app's scripts; tests drive it through window.__* hooks.
(() => {
  const now = Math.floor(Date.now() / 1000);
  const H = 3600,
    D = 86400;
  const secrets = [
    {
      name: "openai",
      kind: {
        type: "api",
        upstream: "",
        header: "authorization",
        prefix: "Bearer ",
        key_env: null,
        base_url_env: null,
      },
      note: "main key for side projects",
      account: "personal",
      url: "https://platform.openai.com/api-keys",
      expires_at: Math.floor(now / D) * D + D * 69,
      tags: ["llm"],
      projects: ["gmgo", "storefront", "side-app"],
      sources: {
        "project:gmgo": { by: "codex", at: now - D },
      },
      created_at: now - 90 * D,
      updated_at: now - H,
    },
    {
      name: "anthropic",
      kind: {
        type: "api",
        upstream: "",
        header: "authorization",
        prefix: "Bearer ",
        key_env: null,
        base_url_env: null,
      },
      account: "acme-org",
      tags: ["llm", "work"],
      projects: ["acme-api"],
      expires_at: Math.floor(now / D) * D + D * 6,
      created_at: now - 60 * D,
      updated_at: now - 600,
    },
    {
      name: "github",
      kind: {
        type: "api",
        upstream: "",
        header: "authorization",
        prefix: "Bearer ",
        key_env: null,
        base_url_env: null,
      },
      account: "personal",
      note: "fine-grained, repo:gmgo only",
      expires_at: Math.floor(now / D) * D - D * 2,
      url: "https://github.com/settings/personal-access-tokens",
      created_at: now - 50 * D,
      updated_at: now - 600,
    },
    {
      name: "db-prod",
      kind: { type: "env" },
      account: "acme",
      note: "prod postgres <b>not bold</b>",
      projects: ["acme-api"],
      created_at: now - 40 * D,
      updated_at: now - 3 * D,
      sources: { created: { by: "claude", at: now - 40 * D } },
    },
    {
      name: "stripe",
      kind: {
        type: "api",
        upstream: "",
        header: "authorization",
        prefix: "Bearer ",
        key_env: null,
        base_url_env: null,
      },
      created_at: now - 10 * D,
      updated_at: now - 10 * D,
    },
  ];
  let seq = 0;
  const ev = (ago, action, outcome, o = {}) => ({
    v: 2,
    seq: ++seq,
    ts: now - ago,
    action,
    outcome,
    ...o,
    prev: "0".repeat(64),
    hash: "0".repeat(64),
  });
  const audit = [
    ev(3 * D, "secret.update", "ok", { secret: "openai", actor: "gmgo app" }),
    ev(5 * H, "token.issue", "ok", {
      secret: "openai",
      actor: "claude (pid 4242)",
      detail: "claude-code: openai, 24h",
    }),
    ev(4 * H, "approval", "denied", {
      secret: "db-prod",
      actor: "python agent.py (pid 4242)",
      detail: "reveal: Show the value of db-prod",
    }),
    ...Array.from({ length: 12 }, (_, i) =>
      ev(2 * H + i * 60, "proxy", "200", {
        secret: "openai",
        token: "tok_1a2b3c4d",
        actor: "claude-code",
        detail: "POST /chat/completions",
      }),
    ),
    ev(H + 30, "proxy", "denied", {
      secret: "openai",
      token: "tok_1a2b3c4d",
      actor: "claude-code",
      detail: "DELETE /files/file-9x: not allowed by token rules",
    }),
    ev(1800, "proxy", "429", {
      secret: "anthropic",
      token: "tok_9z",
      actor: "codex",
      detail: "POST /v1/messages",
    }),
    ev(600, "proxy", "denied", { secret: "openai", detail: "GET /models: no token" }),
    ev(300, "secret.annotate", "ok", {
      secret: "openai",
      actor: "node /usr/local/bin/claude --resume (pid 4242), started by /bin/zsh",
      detail: 'added project "gmgo"',
    }),
    ev(200, "secret.import", "ok", {
      secret: "db-prod",
      actor: "gmgo app",
      detail: "from ~/work/acme-api/.env.local",
    }),
    ev(120, "secret.copy", "ok", { secret: "openai", actor: "gmgo app" }),
  ];
  const lastUsed = {
    openai: { at: now - 120, how: "copy", by: "gmgo app" },
    anthropic: { at: now - 1800, how: "proxy", by: "codex" },
    "db-prod": {
      at: now - D,
      how: "run",
      by: "/usr/local/bin/gmgo run --env PW=db-prod -- npm run migrate (pid 4242), started by node /usr/local/bin/claude",
    },
  };
  const tokens = [
    {
      id: "tok_1a2b3c4d",
      label: "claude-code",
      agent: "claude",
      hash: "x",
      scopes: ["openai", "anthropic"],
      created_at: now - 7200,
      expires_at: now + H * 20,
      rules: [{ methods: ["POST"], path: "/chat/completions" }],
    },
  ];
  const grants = [
    {
      id: "grant_9c1d",
      action: "run",
      secrets: ["db-prod"],
      agent_label: "claude",
      program: "claude",
      created_at: now - 600,
      expires_at: null,
    },
  ];
  const listeners = {};
  window.__calls = [];
  window.__mock = { secrets, tokens, grants, audit, ev };
  window.__state = { unlocked_until: null, remembered: 1, last_backup_at: null, unbacked: 5 };
  // vault/history.rs: Recently deleted, and earlier values by secret (no values but the
  // mock's own, which only reveal_earlier_value hands out).
  window.__deleted = window.__deleted || [];
  window.__earlier = window.__earlier || {};
  // away.rs: Allow all's window and what it let through.
  window.__away = window.__away || { until: null, started_at: null, ended_at: null, allowed: [] };
  // agents_scan (AgentsInfo). Everything found is connected unless a test says otherwise.
  window.__agents = {
    gmgo: "/Users/me/.cargo/bin/gmgo",
    agents: [
      { id: "claude-code", name: "Claude Code", connected: true, outdated: false, problem: null },
      { id: "codex", name: "Codex", connected: true, outdated: false, problem: null },
    ],
    manual: '"gmgo": { "command": "/Users/me/.cargo/bin/gmgo", "args": ["mcp"] }',
    manual_words: "Command /Users/me/.cargo/bin/gmgo, argument mcp, name gmgo.",
    problem: null,
    fix: null,
  };
  // Projects' folders on this Mac (the vault's table); side-app's folder is gone.
  window.__projectFolders = {
    "acme-api": ["/Users/me/work/acme-api"],
    gmgo: ["/Users/me/projects/gmgo"],
    storefront: ["/Users/me/code/storefront"],
    "side-app": ["/Users/me/code/side-app"],
  };
  window.__missingFolders = ["/Users/me/code/side-app"];
  const use = (folder, v, file, extra = {}) => ({
    folder: `/Users/me/${folder}`,
    var: v,
    file: `/Users/me/${folder}/${file}`,
    environment: null,
    bind: true,
    root: `/Users/me/${folder}`,
    ...extra,
  });
  window.__importPlan = {
    projects: [
      { root: "/Users/me/work/acme-api", name: "acme-api" },
      { root: "/Users/me/code/side-app", name: "side-app" },
    ],
    files: 4,
    skipped_lines: 1,
    already: 0,
    candidates: [
      {
        id: 0,
        name: "anthropic-acme-api",
        kind: "api",
        preview: "sk-ant-••••4c1e",
        uses: [use("work/acme-api", "ANTHROPIC_API_KEY", ".env")],
        existing: null,
        suggested: true,
      },
      {
        id: 1,
        name: "db-password",
        kind: "env",
        preview: "••••••••",
        uses: [use("work/acme-api", "DB_PASSWORD", ".env.local")],
        existing: null,
        suggested: true,
      },
      {
        id: 2,
        name: "openai",
        kind: "api",
        preview: "sk-proj-••••9f2a",
        uses: [use("code/side-app", "OPENAI_API_KEY", ".env")],
        existing: "openai",
        suggested: true,
      },
      {
        id: 3,
        name: "port",
        kind: "env",
        preview: "••••••••",
        uses: [use("work/acme-api", "PORT", ".env")],
        existing: null,
        suggested: false,
      },
    ],
  };
  // get_settings (SettingsView); the settings commands change and return it.
  window.__settings = {
    touch_id_secs: 600,
    clear_clipboard_secs: 30,
    end_sessions_on_screen_lock: false,
    check_updates: true,
    shortcut: "CmdOrCtrl+Alt+G",
    open_at_login: true,
    version: "0.1.0",
    data_dir: "~/.gmgo",
  };
  window.__TAURI__ = {
    core: {
      invoke: async (cmd, args) => {
        window.__calls.push([cmd, JSON.parse(JSON.stringify(args || {}))]);
        const st = window.__state;
        const up = {
          running: true,
          error: null,
          proxy_url: "http://127.0.0.1:7171",
          home: "/Users/me",
        };
        // __bootError: the vault didn't open; Try again opens it (and the page
        // reloads), unless __retryError says why it still can't.
        if (cmd === "boot")
          return window.__bootError && !sessionStorage.getItem("gmgoStarted")
            ? { ...up, running: false, proxy_url: null, error: window.__bootError }
            : up;
        if (cmd === "retry_start") {
          if (window.__retryError)
            return { ...up, running: false, proxy_url: null, error: window.__retryError };
          sessionStorage.setItem("gmgoStarted", "1");
          return up;
        }
        if (cmd === "pending_approvals") return window.__pending || [];
        if (cmd === "resolve_approval") {
          // Touch ID takes a moment (__resolveDelay ms).
          if (window.__resolveDelay) await new Promise((r) => setTimeout(r, window.__resolveDelay));
          return window.__resolveResult || { decision: "approved" };
        }
        if (cmd === "copy_secret") return 30;
        // update.rs: __update is the status; a check answers __updateFound (or throws __checkError).
        if (cmd === "update_status") return window.__update || { state: "none" };
        if (cmd === "check_for_update") {
          if (window.__checkError) throw window.__checkError;
          return window.__updateFound ?? null;
        }
        if (cmd === "install_update" || cmd === "restart_to_update") {
          if (window.__installError) throw window.__installError;
          return null;
        }
        if (cmd === "clipboard_status") return { name: null, clears_at: null };
        if (cmd === "clear_clipboard" || cmd === "hide_window" || cmd === "open_link") return null;
        if (cmd === "export_backup") return { path: "/Users/me/gmgo-backup.gmgo", secrets: 5 };
        if (cmd === "pick_backup")
          return {
            path: "/Users/me/Dropbox/gmgo-backup-2026-11-20.gmgo",
            secrets: 5,
            created_at: now - D * 3,
          };
        const set = window.__settings;
        if (cmd === "get_settings") return { ...set };
        if (cmd === "update_settings") {
          if (args.touchIdSecs != null) set.touch_id_secs = args.touchIdSecs;
          if (args.clearClipboardSecs != null) set.clear_clipboard_secs = args.clearClipboardSecs;
          if (args.endSessionsOnScreenLock != null)
            set.end_sessions_on_screen_lock = args.endSessionsOnScreenLock;
          if (args.checkUpdates != null) set.check_updates = args.checkUpdates;
          return { ...set };
        }
        if (cmd === "set_open_at_login") {
          set.open_at_login = args.on;
          return { ...set };
        }
        if (cmd === "set_shortcut") {
          if (window.__shortcutTaken) throw window.__shortcutTaken;
          set.shortcut = args.shortcut || "CmdOrCtrl+Alt+G";
          return { ...set };
        }
        if (cmd === "show_data_folder") return null;
        const folders = window.__projectFolders;
        const renamed = (from, to) => {
          for (const s of secrets)
            s.projects = (s.projects || []).map((p) => (p === from ? to : p));
        };
        if (cmd === "rename_project") {
          folders[args.to] = folders[args.name] || [];
          delete folders[args.name];
          renamed(args.name, args.to);
          return args.to;
        }
        if (cmd === "delete_project") {
          delete folders[args.name];
          for (const s of secrets) s.projects = (s.projects || []).filter((p) => p !== args.name);
          return null;
        }
        if (cmd === "remove_project_folder") {
          folders[args.name] = (folders[args.name] || []).filter((f) => f !== args.folder);
          return null;
        }
        if (cmd === "pick_new_project_folder") {
          // The folder picked (null: the picker was closed). The app keeps it
          // until Add; a folder that already belongs to a project picks that project.
          const name = window.__newProject === undefined ? "picked-folder" : window.__newProject;
          if (!name) return null;
          const folder = `/Users/me/code/${name}`;
          const living = Object.keys(folders).find((p) => folders[p].includes(folder));
          if (living) return { kind: "existing", name: living };
          const pick = (window.__folderPick?.pick || 0) + 1;
          window.__folderPick = { pick, folder };
          return { kind: "new", pick, folder, name };
        }
        if (cmd === "add_project_in_folder") {
          const picked = window.__folderPick;
          if (picked?.pick !== args.pick) throw "choose the folder again";
          // A name the vault refuses, once.
          const refused = window.__projectRefused;
          window.__projectRefused = null;
          if (refused) throw refused;
          folders[args.name] = [...(folders[args.name] || []), picked.folder];
          window.__folderPick = null;
          return args.name;
        }
        if (cmd === "choose_project_folder") {
          if (window.__folderRefused) throw window.__folderRefused;
          const picked = `/Users/me/code/${args.name}-moved`;
          const list = (folders[args.name] || []).filter((f) => f !== args.replace);
          folders[args.name] = [...list, picked];
          window.__missingFolders = window.__missingFolders.filter((f) => f !== args.replace);
          return picked;
        }
        if (cmd === "pick_import_folders") return ["/Users/me/work", "/Users/me/code"];
        // Previews only, as the app sends them: never a value.
        if (cmd === "scan_env_folders") {
          // A slow disk (__scanDelay), so a test can close the sheet while it
          // reads; the app then keeps nothing and answers "cancelled".
          const gen = window.__importGen || 0;
          if (window.__scanDelay) await new Promise((r) => setTimeout(r, window.__scanDelay));
          if ((window.__importGen || 0) !== gen) throw "cancelled";
          return window.__importPlan;
        }
        if (cmd === "import_env") {
          // What the daemon would answer for these picks: new names, the
          // names already holding a value, and each folder set up once.
          const picked = args.picks.map((p) => ({
            name: p.name,
            c: window.__importPlan.candidates.find((c) => c.id === p.id),
          }));
          return {
            created: picked.filter((x) => !x.c.existing).map((x) => x.name),
            reused: picked.filter((x) => x.c.existing).map((x) => x.c.existing),
            projects: [
              ...new Set(
                picked.flatMap((x) =>
                  x.c.uses
                    .map((u) => (args.projects || []).find((p) => p.root === u.root)?.name)
                    .filter(Boolean),
                ),
              ),
            ],
            notes: [],
          };
        }
        if (cmd === "cancel_import") {
          window.__importGen = (window.__importGen || 0) + 1;
          return null;
        }
        if (cmd === "agents_scan") return window.__agents;
        if (cmd === "agent_connect" || cmd === "agent_disconnect") {
          if (window.__connectDelay)
            await new Promise((res) => setTimeout(res, window.__connectDelay));
          const a = window.__agents.agents.find((x) => x.id === args.id);
          if (window.__agentError) throw window.__agentError;
          a.connected = cmd === "agent_connect";
          return window.__agents;
        }
        if (cmd === "import_backup") {
          if (window.__importError) throw window.__importError;
          return { added: ["gemini"], updated: [], skipped: ["openai", "anthropic"] };
        }
        // A command or op the mock doesn't know fails the test instead of passing quietly.
        if (cmd !== "gmgo") throw new Error(`mock: no command ${cmd}`);
        const r = args.request;
        const ok = (result) => ({ status: "ok", result });
        // As allow_all_until(): a window whose time ran out closes on the next look.
        const a = window.__away;
        if (a.until != null && a.until <= Date.now() / 1000)
          Object.assign(a, { ended_at: a.until, until: null });
        switch (r.op) {
          case "status":
            return ok({
              version: "0.1.0",
              proxy_url: "",
              keystore: "",
              approver: "",
              vault_path: "",
              secrets: secrets.length,
              tokens: tokens.length,
              last_backup_at: st.last_backup_at,
              unbacked_changes: st.unbacked,
              unlocked_until: st.unlocked_until,
              remembered_approvals: st.remembered,
              expiring_soon: 2,
              queued: (window.__queued || []).length,
              allow_all_until: window.__away.until,
              allowed_away: window.__away.allowed.length,
            });
          case "list_projects": {
            // Every project: those with folders here and those a secret names.
            const names = new Set([
              ...Object.keys(window.__projectFolders),
              ...secrets.flatMap((x) => x.projects || []),
            ]);
            return ok(
              [...names].sort().map((name) => {
                const f = window.__projectFolders[name] || [];
                return {
                  name,
                  folders: f,
                  missing: f.filter((x) => window.__missingFolders.includes(x)),
                  secrets: secrets.filter((x) => (x.projects || []).includes(name)).length,
                };
              }),
            );
          }
          case "list_secrets":
            return ok(secrets);
          case "last_used":
            return ok(lastUsed);
          case "list_tokens":
            return ok(tokens);
          case "list_queued":
            return ok(window.__queued || []);
          case "list_approvals":
            return ok(grants);
          case "audit_tail":
            if (window.__auditDelay)
              await new Promise((res) => setTimeout(res, window.__auditDelay));
            return ok(
              audit
                .filter((e) => !r.secret || e.secret === r.secret)
                .filter((e) => r.since == null || e.ts >= r.since)
                .slice(-r.limit),
            );
          case "audit_verify":
            return ok({
              ok: true,
              entries: audit.length,
              unkeyed: 0,
              broken_at: null,
              reason: null,
            });
          case "reveal":
            if (window.__revealDelay)
              await new Promise((res) => setTimeout(res, window.__revealDelay));
            return ok({ value: window.__revealValue ?? `value-of-${r.name}` });
          case "put_secret":
            // The vault refusing, once: a name taken meanwhile, a disk it can't write.
            if (window.__putRefused) {
              const message = window.__putRefused;
              window.__putRefused = null;
              return { status: "error", code: "invalid", message };
            }
            return ok({ outcome: secrets.some((s) => s.name === r.name) ? "updated" : "created" });
          case "update_secret_info": {
            if (window.__saveDelay) await new Promise((res) => setTimeout(res, window.__saveDelay));
            const x = secrets.find((y) => y.name === r.name);
            if (x && r.info.projects) x.projects = r.info.projects;
            return ok({});
          }
          case "remove_secret": {
            const i = secrets.findIndex((x) => x.name === r.name);
            if (i >= 0) {
              const [x] = secrets.splice(i, 1);
              const t = Math.floor(Date.now() / 1000);
              window.__deleted.unshift({
                id: `del_${x.name}`,
                name: x.name,
                kind: x.kind,
                deleted_at: t,
                purge_at: t + 30 * 86400,
              });
            }
            return ok({});
          }
          case "list_deleted":
            return ok(window.__deleted);
          case "list_same_values":
            return ok(window.__sameValues || []);
          case "restore_deleted": {
            const d = window.__deleted.find((x) => x.id === r.id);
            if (!d) return { status: "error", code: "invalid", message: "nothing deleted" };
            if (secrets.some((x) => x.name === d.name))
              return {
                status: "error",
                code: "invalid",
                message: `${d.name} exists again: rename or delete that one first`,
              };
            window.__deleted = window.__deleted.filter((x) => x.id !== r.id);
            secrets.push({
              name: d.name,
              kind: d.kind,
              created_at: d.deleted_at,
              updated_at: d.deleted_at,
            });
            return ok({ name: d.name });
          }
          case "purge_deleted":
            window.__deleted = window.__deleted.filter((x) => x.id !== r.id);
            return ok({});
          case "list_earlier_values":
            return ok((window.__earlier[r.name] || []).map(({ value, ...v }) => v));
          case "reveal_earlier_value":
            return ok({
              value: (window.__earlier[r.name] || []).find((x) => x.id === r.id)?.value,
            });
          case "restore_earlier_value":
            return ok({});
          case "revoke_token":
            return ok({});
          case "revoke_approval":
            return ok({});
          case "end_agent_access": {
            // As Grant::agent_program: the program, else the one process's name.
            const mine = (g) => (g.program ?? g.agent?.name) === r.agent;
            const t = tokens.filter((x) => x.agent === r.agent).length;
            const a = grants.filter(mine).length;
            for (let i = tokens.length - 1; i >= 0; i--)
              if (tokens[i].agent === r.agent) tokens.splice(i, 1);
            for (let i = grants.length - 1; i >= 0; i--) if (mine(grants[i])) grants.splice(i, 1);
            return ok({ tokens: t, approvals: a });
          }
          case "allow_all": {
            // Touch ID cancelled.
            if (window.__allowAllDenied)
              return { status: "error", code: "denied", message: "not approved" };
            const now = Math.floor(Date.now() / 1000);
            const a = window.__away;
            if (a.until == null) Object.assign(a, { started_at: now, ended_at: null, allowed: [] });
            a.until = now + r.secs;
            return ok(a);
          }
          case "end_allow_all": {
            const a = window.__away;
            if (a.until != null)
              Object.assign(a, { until: null, ended_at: Math.floor(Date.now() / 1000) });
            return ok(a);
          }
          case "away_report":
            return ok(window.__away);
          case "dismiss_away_report":
            window.__away = { until: null, started_at: null, ended_at: null, allowed: [] };
            return ok({});
          case "lock": {
            // As app_lock: the window hears gmgo://locked even when the Lock isn't saved.
            const forgot = st.remembered;
            const endedAllowAll = window.__away.until != null;
            if (endedAllowAll) window.__away.until = null;
            st.unlocked_until = null;
            st.remembered = 0;
            queueMicrotask(() => listeners["gmgo://locked"]?.({ payload: null }));
            if (window.__lockNotSaved)
              return {
                status: "error",
                code: "internal",
                message: `locked for now, but gmgo could not save the Lock (${window.__lockNotSaved})`,
              };
            return ok({ forgot, revoked_tokens: 0, ended_allow_all: endedAllowAll });
          }
          case "resolve_queued":
            window.__queued = [];
            return ok({ id: r.id, state: r.approve ? "approved" : "denied" });
          case "issue_token":
            return ok({
              token: "gmgo_xyz",
              record: {
                id: "tok_5e6f7a8b",
                label: r.label,
                hash: "x",
                scopes: r.scopes,
                created_at: Math.floor(Date.now() / 1000),
                expires_at: r.ttl_secs == null ? null : Math.floor(Date.now() / 1000) + r.ttl_secs,
                ...(r.rules?.length ? { rules: r.rules } : {}),
              },
              env: { OPENAI_API_KEY: "gmgo_xyz", OPENAI_BASE_URL: "http://127.0.0.1:7171/openai" },
            });
          default:
            throw new Error(`mock: no op ${r.op}`);
        }
      },
    },
    event: {
      listen: async (n, f) => {
        listeners[n] = f;
        return () => delete listeners[n];
      },
    },
  };
  window.__emit = (n, p) => listeners[n]?.({ payload: p });
})();
