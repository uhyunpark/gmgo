// The built app UI against a mock daemon: what each flow shows and what it sends.
// Run with `bun run test:ui`.
import assert from "node:assert/strict";
import { after, before, test as nodeTest } from "node:test";
import { launch, open, serve } from "./harness.js";

const now = Math.floor(Date.now() / 1000);
const claude = {
  type: "process",
  pid: 4242,
  command: "node /usr/local/bin/claude",
  parent: "zsh",
  agent: {
    pid: 4242,
    started: "Mon Nov 23 09:12:01 2026",
    command: "node /usr/local/bin/claude",
    name: "claude",
  },
};
// Shaped like the daemon's requests. A run that passes values is offered an hour for
// this one process; a proxy token, a day or Always for every session of the program.
const req = {
  id: "ap1",
  action: "run",
  title: "Give db-prod to `npm run migrate`",
  details: ["Command: npm run migrate", "Agents never see the values."],
  requester: claude,
  created_at: now,
  remember: {
    agent: "claude (pid 4242)",
    every_session: false,
    choices: [{ secs: 3600, label: "1 hour" }],
  },
};
const tokenReq = {
  id: "ap9",
  action: "issue_token",
  title: "Issue a proxy token for openai (api.openai.com, added by codex)",
  details: [
    "openai: the key goes to api.openai.com. openai was added by codex, not in the gmgo app.",
    "Token expires in 1 day.",
    "Any request is allowed (no rules).",
    "Reason, in the agent's words: claude-code",
  ],
  requester: claude,
  created_at: now,
  remember: {
    agent: "claude",
    every_session: true,
    choices: [
      { secs: 86400, label: "1 day" },
      { secs: 0, label: "Always" },
    ],
  },
};
const queuedInit = `window.__queued = [{ state: "waiting", queued_at: ${now - 300}, request: ${JSON.stringify({ ...req, id: "q1" })} }];`;

let browser;
let server;
before(async () => {
  [browser, server] = await Promise.all([launch(), serve()]);
});
after(async () => {
  await browser.close();
  server.close();
});

/** A test on a fresh page; console errors (CSP violations included) fail it. */
function test(name, fn, opts = {}) {
  nodeTest(name, async () => {
    const p = await open(browser, server, opts);
    try {
      await fn(p);
      assert.deepEqual(p.errors, [], "console errors");
    } finally {
      await p.context().close();
    }
  });
}

const calls = (p, cmd) =>
  p.evaluate((c) => window.__calls.filter((x) => x[0] === c).map((x) => x[1]), cmd);
const ops = (p, op) =>
  p.evaluate(
    (o) =>
      window.__calls
        .filter((x) => x[0] === "gmgo" && x[1].request.op === o)
        .map((x) => x[1].request),
    op,
  );
async function waitCall(p, cmd, n = 1) {
  await p.waitForFunction(
    ([c, k]) => window.__calls.filter((x) => x[0] === c).length >= k,
    [cmd, n],
    { timeout: 3000 },
  );
  return calls(p, cmd);
}
/** Every select, checkbox and radio on screen is drawn by the app (`gm-check`, `gm-switch`, `selectMenu`). */
async function noSystemControls(p, where) {
  const bare = await p.evaluate(() =>
    [...document.querySelectorAll("select, input[type=checkbox], input[type=radio]")]
      .filter((n) => n.tagName === "SELECT" || !n.closest(".gm-check, .gm-switch"))
      .map((n) => n.id || n.outerHTML.slice(0, 80)),
  );
  assert.deepEqual(bare, [], `system controls in ${where}`);
}
async function pickAccount(p, label) {
  await p.click("#f-account");
  await p.click(`#sheet .gm-select-list [role=option]:has-text("${label}")`);
}
async function waitOp(p, op, n = 1) {
  await p.waitForFunction(
    ([o, k]) => window.__calls.filter((x) => x[0] === "gmgo" && x[1].request.op === o).length >= k,
    [op, n],
    { timeout: 3000 },
  );
  return ops(p, op);
}
// The mock answers in microtasks, and those all run before the next task: after this,
// every answer to what the page has asked so far has landed (timers aside).
const settle = (p) => p.evaluate(() => new Promise((r) => setTimeout(r, 0)));
const emit = (p, name, payload) => p.evaluate(([n, x]) => window.__emit(n, x), [name, payload]);
const daysFromToday = (n) => {
  const d = new Date();
  return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() + n) / 1000;
};

test("copy from a table row", async (p) => {
  await p.hover("tr[data-name=openai]");
  await p.click("tr[data-name=openai] >> text=Copy");
  assert.deepEqual(await waitCall(p, "copy_secret"), [{ name: "openai" }]);
  assert.equal(await p.isHidden("#detail-col"), true, "copy must not open the panel");
});

test("the search box filters the list; / goes to it, Esc empties it", async (p) => {
  await p.keyboard.press("/");
  assert.equal(await p.evaluate(() => document.activeElement?.id), "list-search");
  await p.keyboard.type("acme");
  const rows = () => p.$$eval("#list-body tbody tr", (r) => r.map((x) => x.dataset.name));
  assert.deepEqual(await rows(), ["anthropic", "db-prod"]);
  assert.equal(await p.textContent('#list-tabs [data-kind="all"] .gm-filter-count'), "2");
  assert.equal(
    await p.isVisible("#list-body .attention-card"),
    false,
    "only matches while searching",
  );
  assert.equal(await p.evaluate(() => document.activeElement?.id), "list-search");
  await p.fill("#list-search", "zzz");
  assert.match(await p.textContent("#list-body"), /No secret matches “zzz”/);
  await p.keyboard.press("Escape");
  assert.equal(await p.inputValue("#list-search"), "");
  assert.equal((await rows()).length, 5);
  assert.equal(await p.isVisible(".list-search-clear"), false, "no × while empty");
  await p.keyboard.type("stripe");
  await p.click(".list-search-clear");
  assert.equal(await p.inputValue("#list-search"), "");
  assert.equal(await p.evaluate(() => document.activeElement?.id), "list-search");
  assert.equal((await rows()).length, 5);
});

test("the + in the corner opens New secret", async (p) => {
  await p.click("#new-secret-fab");
  await p.waitForSelector("#sheet #f-name");
  assert.equal(await p.textContent("#sheet-title"), "Add a secret");
});

test("quick search: Enter copies the first match and hides", async (p) => {
  await emit(p, "gmgo://quick-search");
  assert.equal(await p.evaluate(() => document.activeElement?.id), "palette-input");
  await p.keyboard.type("anthr");
  assert.equal(await p.textContent("#palette-0 .palette-name"), "anthropic");
  await p.keyboard.press("Enter");
  assert.equal((await waitCall(p, "hide_window")).length, 1);
  assert.deepEqual(await calls(p, "copy_secret"), [{ name: "anthropic" }]);
  assert.equal(await p.isHidden("#palette"), true);
});
test("quick search: Esc clears, then hides", async (p) => {
  await emit(p, "gmgo://quick-search");
  await settle(p);
  await p.keyboard.type("x");
  await p.keyboard.press("Escape");
  assert.equal(await p.inputValue("#palette-input"), "");
  assert.equal((await calls(p, "hide_window")).length, 0);
  await p.keyboard.press("Escape");
  assert.equal((await calls(p, "hide_window")).length, 1);
  assert.equal(await p.isHidden("#palette"), true);
});
test("exact name first", async (p) => {
  await p.evaluate(() => {
    window.__mock.secrets.push({
      name: "0-github",
      kind: { type: "env" },
      note: "github",
      created_at: 1,
      updated_at: 1,
    });
    window.__emit("gmgo://vault-changed");
  });
  await settle(p);
  await p.keyboard.press("Meta+k");
  await p.keyboard.type("github");
  assert.equal(await p.textContent("#palette-0 .palette-name"), "github");
});
test("edit details only → update_secret_info", async (p) => {
  await p.click("tr[data-name=openai]");
  await p.click("#detail-col >> text=Edit");
  await pickAccount(p, "New account…");
  await p.fill("#f-account-new", "work");
  await p.click("#sheet button[type=submit]");
  const [r] = await waitOp(p, "update_secret_info");
  await settle(p);
  const orig = await p.evaluate(() => window.__mock.secrets.find((s) => s.name === "openai"));
  assert.equal(r.name, "openai");
  assert.equal(r.info.account, "work");
  assert.equal(r.info.expires_at, orig.expires_at);
  assert.deepEqual(r.info.projects, orig.projects);
  assert.deepEqual(r.info.tags, ["llm"]);
  assert.equal((await ops(p, "put_secret")).length, 0);
  assert.equal(await p.isHidden("#sheet"), true);
});

test("replace value → put_secret with the stored kind, then the checklist", async (p) => {
  await p.click("tr[data-name=openai]");
  await p.click("#detail-col >> text=Edit");
  await p.fill("#f-value", "sk-new");
  await p.click("#sheet button[type=submit]");
  const [r] = await waitOp(p, "put_secret");
  await settle(p);
  const orig = await p.evaluate(() => window.__mock.secrets.find((s) => s.name === "openai"));
  assert.equal(r.value, "sk-new");
  assert.deepEqual(r.kind, orig.kind);
  assert.equal(await p.locator(".rotate-items label").count(), 3);
  await noSystemControls(p, "the rotate checklist");
});

test("add a password with 90 days expiry, in a project and a new one", async (p) => {
  await p.click("#new-secret");
  await p.click("#f-kind >> text=Password");
  await p.fill("#f-name", "wifi");
  await p.fill("#f-value", "hunter2");
  await p.click("[aria-label=Expires] >> text=90 days");
  await p.click("#f-project-add");
  await p.click("#sheet .gm-menu >> text=storefront");
  await p.click("#f-project-add");
  await p.click("#sheet .gm-menu >> text=New project…");
  await p.fill("#sheet .gm-menu input", "home-router");
  await p.keyboard.press("Enter");
  assert.deepEqual(await p.locator("#sheet .project-chips .chip").allTextContents(), [
    "storefront",
    "home-router",
  ]);
  await p.click("#sheet button[type=submit]");
  const [r] = await waitOp(p, "put_secret");
  assert.deepEqual(r.kind, { type: "env" });
  assert.equal(r.info.expires_at, daysFromToday(90));
  assert.deepEqual(r.info.projects, ["storefront", "home-router"]);
});

test("a key's type reads API key or Password, never a service gmgo guessed", async (p) => {
  const openai = await p.textContent("tr[data-name=openai] .gm-muted");
  assert.match(openai, /^API key/);
  assert.doesNotMatch(openai, /OpenAI/);
  assert.match(await p.textContent("tr[data-name=db-prod] .gm-muted"), /^Password/);
});

test("picking an account closes the menu, and the label gets no click to reopen it", async (p) => {
  await p.click("#new-secret");
  // WebKit hands a click in a <label> on to its control unless the click was
  // handled: the menu sits in one.
  await p.evaluate(() => {
    document.addEventListener("click", (e) => {
      if (e.target.closest?.("[role=option]")) window.__optionClickHandled = e.defaultPrevented;
    });
  });
  await p.click("#f-account");
  await p.click('#sheet .gm-select-list [role=option]:has-text("personal")');
  assert.equal(await p.locator("#sheet .gm-select-list").count(), 0);
  assert.equal(await p.evaluate(() => window.__optionClickHandled), true);
  assert.equal((await p.textContent("#f-account")).trim(), "personal");
});

test("add an API key: a name and a value, every field shown", async (p) => {
  await p.click("#new-secret");
  assert.equal(await p.getAttribute("#f-kind >> text=API key", "aria-pressed"), "true");
  for (const id of ["#f-tags", "#f-url", "#f-note"]) assert.equal(await p.isVisible(id), true);
  assert.equal(await p.locator("#f-type, #f-upstream, #f-header").count(), 0);
  await p.fill("#f-name", "anthropic");
  assert.match(await p.textContent("#f-name-hint"), /anthropic already exists/);
  await p.fill("#f-value", "sk-ant");
  await p.click("#sheet button[type=submit]");
  await settle(p);
  assert.equal((await ops(p, "put_secret")).length, 0, "saving would replace anthropic");
  await p.fill("#f-name", "my-api");
  await pickAccount(p, "New account…");
  assert.equal(await p.evaluate(() => document.activeElement?.id), "f-account-new");
  await p.fill("#f-account-new", "acme");
  await p.click("#sheet button[type=submit]");
  const [r] = await waitOp(p, "put_secret");
  assert.equal(r.name, "my-api");
  assert.deepEqual(r.kind, {
    type: "api",
    upstream: "",
    header: "authorization",
    prefix: "Bearer ",
  });
  assert.equal(r.info.account, "acme");
});

test("bad typed date is refused", async (p) => {
  await p.click("#new-secret");
  await p.fill("#f-name", "x");
  await p.fill("#f-value", "v");
  await p.click("[aria-label=Expires] >> text=Date");
  await p.fill("#f-expiry-date", "2027-02-30");
  await p.click("#sheet button[type=submit]");
  await settle(p);
  assert.equal((await ops(p, "put_secret")).length, 0);
});

test("lock clears the clipboard and the revealed value", async (p) => {
  await p.click("tr[data-name=openai]");
  await p.click("#detail-col [aria-label=Reveal]");
  await p.waitForSelector("#detail-col .gm-value code.revealed");
  assert.match(await p.textContent("#detail-col .gm-value code"), /value-of-openai/);
  await p.click("#st-lock [aria-label=Lock]");
  await waitOp(p, "lock");
  await settle(p);
  // app_lock clears the clipboard on the Rust side, so the page doesn't ask.
  assert.equal((await calls(p, "clear_clipboard")).length, 0);
  // It says what it ended: the mock has one remembered approval.
  assert.equal(await p.textContent("#toast"), "Locked: 1 approval forgotten");
  assert.doesNotMatch(await p.content(), /value-of-openai/);
});

test("a Lock the vault couldn't save is said, and the window still cleans up", async (p) => {
  await p.evaluate(() => {
    window.__lockNotSaved = "disk full";
    window.__emit("gmgo://clipboard", { name: "openai", clears_at: Date.now() / 1000 + 20 });
  });
  await p.click("tr[data-name=openai]");
  await p.click("#detail-col [aria-label=Reveal]");
  await p.waitForSelector("#detail-col .gm-value code.revealed");
  await p.click("#st-lock [aria-label=Lock]");
  await waitOp(p, "lock");
  await settle(p);
  assert.match(await p.textContent("#toast"), /could not save the Lock \(disk full\)/);
  assert.doesNotMatch(await p.content(), /value-of-openai/);
  assert.equal(await p.isHidden("#st-clip"), true);
});

test("menu-bar Lock or a locked screen hides a revealed value", async (p) => {
  await p.click("tr[data-name=openai]");
  await p.click("#detail-col [aria-label=Reveal]");
  await p.waitForSelector("#detail-col .gm-value code.revealed");
  assert.match(await p.textContent("#detail-col .gm-value code"), /value-of-openai/);
  await emit(p, "gmgo://locked");
  await settle(p);
  assert.doesNotMatch(await p.content(), /value-of-openai/);
});

test(
  "a revealed value goes on Lock even when the daemon doesn't answer",
  async (p) => {
    await p.click("tr[data-name=openai]");
    await p.click("#detail-col [aria-label=Reveal]");
    await p.waitForSelector("#detail-col .gm-value code.revealed");
    await p.evaluate(() => {
      window.__daemonGone = true;
      window.__emit("gmgo://locked");
    });
    await settle(p);
    assert.doesNotMatch(await p.content(), /value-of-openai/);
  },
  {
    init: `const invoke = window.__TAURI__.core.invoke;
      window.__TAURI__.core.invoke = async (cmd, args) => {
        if (window.__daemonGone && cmd === "gmgo") throw new Error("the daemon is gone");
        return invoke(cmd, args);
      };`,
  },
);

test(
  "Projects and Accounts fold, remember it, and keep the row being looked at",
  async (p) => {
    const rows = (g) => p.locator(`#nav-${g} .nav-item`).count();
    assert.equal(await p.getAttribute("#fold-projects", "aria-expanded"), "true");
    const all = await rows("projects");
    await p.click('#nav-projects .nav-item[title="acme-api"]');
    await p.click("#fold-projects");
    assert.equal(await p.getAttribute("#fold-projects", "aria-expanded"), "false");
    assert.equal(await p.textContent("#fold-projects .gm-group-count"), String(all));
    assert.deepEqual(await p.locator("#nav-projects .nav-item").allTextContents(), ["acme-api2"]);
    await p.click('.nav-item[title="All secrets"]');
    assert.equal(await rows("projects"), 0);
    await p.click("#fold-accounts");
    assert.equal(await rows("accounts"), 0);
    await p.reload();
    await p.waitForSelector("html[data-ready]", { state: "attached" });
    assert.equal(await p.getAttribute("#fold-projects", "aria-expanded"), "false");
    assert.equal(await rows("accounts"), 0);
    await p.click("#fold-projects");
    assert.equal(await rows("projects"), all);
  },
  { width: 1280 },
);

test("Settings rows say only their names; what more there is is in a tooltip", async (p) => {
  await p.click("#settings-button");
  await settle(p);
  assert.equal(await p.locator("#settings-page .gm-setting-hint").count(), 0);
  const tip = (name) =>
    p.getAttribute(`.gm-setting-text:has(.gm-setting-name:text-is("${name}"))`, "title");
  assert.equal(await tip("Open at login"), "Agents can use your keys only while gmgo runs.");
  assert.equal(await tip("Check for updates automatically"), null);
});

test("settings: ⌘, opens them and each choice goes to the app", async (p) => {
  await p.keyboard.press("Meta+Comma");
  await settle(p);
  assert.equal(await p.isVisible("#view-settings"), true);
  assert.equal(await p.textContent("#set-shortcut"), "⌥⌘G");
  const group = (label) => `[role=group][aria-label="${label}"]`;
  await p.click(`${group("Ask for Touch ID again after")} >> text=30 min`);
  await p.click(`${group("Clear clipboard after")} >> text=1 min`);
  await p.check("#set-end-sessions");
  await p.uncheck("#set-login");
  await p.click("text=Show in Finder");
  await waitCall(p, "show_data_folder");
  assert.deepEqual(await waitCall(p, "update_settings", 3), [
    { touchIdSecs: 1800 },
    { clearClipboardSecs: 60 },
    { endSessionsOnScreenLock: true },
  ]);
  await settle(p);
  assert.deepEqual(await calls(p, "set_open_at_login"), [{ on: false }]);
  assert.equal((await calls(p, "show_data_folder")).length, 1);
  assert.equal(
    await p.getAttribute(`${group("Ask for Touch ID again after")} >> text=30 min`, "aria-pressed"),
    "true",
  );
  // The lock's tooltip follows the setting once nothing is unlocked.
  await p.evaluate(() => {
    window.__state.remembered = 0;
    window.__emit("gmgo://vault-changed");
  });
  await settle(p);
  assert.match(await p.getAttribute("#st-lock", "title"), /not again for 30 minutes/);
});

test("settings: a new search shortcut is typed, not chosen", async (p) => {
  await p.keyboard.press("Meta+Comma");
  await settle(p);
  await p.click("#set-shortcut-change");
  assert.equal(await p.textContent("#set-shortcut"), "Type a shortcut");
  // One modifier would take ⌘K from every app; and ⌘K must not open search here.
  await p.keyboard.press("Meta+K");
  assert.equal(await p.isHidden("#palette"), true);
  assert.match(await p.textContent("#view-settings"), /at least two/);
  await p.keyboard.press("Control+Shift+Space");
  assert.deepEqual(await waitCall(p, "set_shortcut"), [{ shortcut: "Ctrl+Shift+Space" }]);
  await settle(p);
  assert.equal(await p.textContent("#set-shortcut"), "⌃⇧Space");

  // Another app holds it: the old one stays and the reason shows.
  await p.evaluate(() => (window.__shortcutTaken = "could not use Alt+Cmd+KeyJ: taken"));
  await p.click("#set-shortcut-change");
  await p.keyboard.press("Alt+Meta+J");
  await waitCall(p, "set_shortcut", 2);
  await settle(p);
  assert.equal(await p.textContent("#set-shortcut"), "⌃⇧Space");
  assert.match(await p.textContent("#view-settings .error-text"), /could not use/);
});

test("settings: while a shortcut is typed, Tab, Cancel and approvals still work", async (p) => {
  await p.keyboard.press("Meta+Comma");
  await settle(p);
  await p.click("#set-shortcut-change");
  assert.equal(await p.textContent("#set-shortcut"), "Type a shortcut");
  assert.equal(await p.evaluate(() => document.activeElement?.id), "set-shortcut-change");
  await p.keyboard.press("Enter");
  assert.equal(await p.textContent("#set-shortcut"), "⌥⌘G", "Enter pressed Cancel");
  assert.equal(await p.evaluate(() => document.activeElement?.id), "set-shortcut-change");
  await p.keyboard.press("Enter");
  await p.keyboard.press("Tab");
  assert.notEqual(await p.evaluate(() => document.activeElement?.id), "set-shortcut-change");
  // An approval comes up: Esc goes to it and denies, and the shortcut stays.
  await emit(p, "gmgo://approval-request", req);
  await p.keyboard.press("Escape");
  assert.deepEqual(await waitCall(p, "resolve_approval"), [
    { id: "ap1", approve: false, rememberSecs: null },
  ]);
  assert.equal(await p.textContent("#set-shortcut"), "⌥⌘G");
  assert.equal((await calls(p, "set_shortcut")).length, 0);
});

test(
  "projects: chips by name, a sidebar group with counts, a page per project",
  async (p) => {
    const cell = p.locator("tr[data-name=openai] .col-used");
    assert.deepEqual(await cell.locator(".is-project").allTextContents(), ["gmgo", "storefront"]);
    assert.equal(await cell.locator(".used-more").textContent(), "+1");
    // One an agent added is marked, as for tags.
    assert.match(await cell.locator(".is-project").first().getAttribute("class"), /gm-by-agent/);
    assert.doesNotMatch(await cell.textContent(), /~|\//, "no paths");
    assert.equal(await p.textContent('#nav-projects .nav-item[title="acme-api"] .gm-count'), "2");
    await p.click('#nav-projects .nav-item[title="acme-api"]');
    assert.equal(await p.textContent("#list-title"), "acme-api");
    const rows = () => p.$$eval("#list-body tr[data-name]", (r) => r.map((x) => x.dataset.name));
    assert.deepEqual(await rows(), ["anthropic", "db-prod"]);
    // The type tabs stay inside the project.
    await p.click("#list-tabs >> text=API keys");
    assert.equal(await p.textContent("#list-title"), "acme-api");
    assert.deepEqual(await rows(), ["anthropic"]);
    // Search finds a key by its project.
    await p.keyboard.press("Meta+k");
    await p.keyboard.type("storef");
    assert.equal(await p.textContent("#palette-0 .palette-name"), "openai");
  },
  { width: 1280 },
);

test("projects: Add puts a key in one, its x takes it out", async (p) => {
  await p.click("tr[data-name=anthropic]");
  await p.click("#detail-col .gm-menu-anchor button");
  const items = p.locator("#detail-col .gm-menu-item");
  assert.deepEqual(await items.allTextContents(), [
    "acme-api",
    "gmgo",
    "side-app",
    "storefront",
    "New project…",
  ]);
  await items.filter({ hasText: "gmgo" }).click();
  assert.deepEqual((await waitOp(p, "update_secret_info"))[0].info.projects, ["acme-api", "gmgo"]);
  await settle(p);
  assert.equal(await p.locator("#detail-col .gm-menu").count(), 0, "the menu closes");
  await p.click('#detail-col [aria-label="Take anthropic out of acme-api"]');
  assert.deepEqual((await waitOp(p, "update_secret_info", 2))[1].info.projects, ["gmgo"]);
  await settle(p);
  // A new one, typed in the menu: no folder.
  await p.click("#detail-col .gm-menu-anchor button");
  await p.click("#detail-col .gm-menu-item >> text=New project…");
  await p.fill("#detail-col .gm-menu input", "billing");
  await p.keyboard.press("Enter");
  assert.deepEqual((await waitOp(p, "update_secret_info", 3))[2].info.projects, [
    "gmgo",
    "billing",
  ]);
  await settle(p);
  // The project menu takes the arrow keys.
  await p.click("#detail-col .gm-menu-anchor button");
  await p.keyboard.press("ArrowDown");
  assert.equal(await p.evaluate(() => document.activeElement?.textContent), "billing");
  await p.keyboard.press("ArrowUp");
  await p.keyboard.press("ArrowUp");
  assert.equal(await p.evaluate(() => document.activeElement?.textContent), "New project…");
  await p.keyboard.press("Escape");
  // A chip opens its project: the way there when the sidebar is a rail.
  await p.click('#detail-col .chip.is-project:has-text("gmgo") >> span');
  assert.equal(await p.textContent("#list-title"), "gmgo");
});

test("New project… is typed, or named after the folder chosen", async (p) => {
  await p.click("tr[data-name=anthropic]");
  await p.click("#detail-col .gm-menu-anchor button");
  await p.click("#detail-col .gm-menu-item >> text=New project…");
  const form = "#detail-col .gm-menu-form";
  assert.equal(await p.evaluate(() => document.activeElement?.placeholder), "Project name");
  assert.equal(await p.isDisabled(`${form} >> text=Add`), true, "Add waits for a name");
  assert.equal(await p.isHidden(`${form} .gm-menu-path`), true);
  await p.click(`${form} >> text=Choose folder…`);
  await waitCall(p, "pick_new_project_folder");
  assert.equal(await p.inputValue(`${form} input`), "picked-folder");
  assert.equal(await p.textContent(`${form} .gm-menu-path`), "~/code/picked-folder");
  assert.equal(await p.isVisible(`${form} >> text=Change folder…`), true);
  // The name stays the person's to change; the folder never leaves the app.
  // A name refused keeps the folder: fixed, it adds without picking again.
  await p.evaluate(() => (window.__projectRefused = "invalid config: project name is too long"));
  await p.click(`${form} >> text=Add`);
  await waitCall(p, "add_project_in_folder");
  assert.equal(await p.textContent(`${form} .gm-menu-path`), "~/code/picked-folder");
  await p.fill(`${form} input`, "picked-api");
  await p.click(`${form} >> text=Add`);
  assert.deepEqual((await waitCall(p, "add_project_in_folder", 2))[1], {
    name: "picked-api",
    pick: 1,
  });
  assert.deepEqual((await waitOp(p, "update_secret_info"))[0].info.projects, [
    "acme-api",
    "picked-api",
  ]);
  await settle(p);
  // A folder that already belongs to a project picks that project, not a new name.
  await p.evaluate(() => (window.__newProject = "storefront"));
  await p.click("#new-secret");
  await p.click("#f-project-add");
  await p.click("#sheet .gm-menu >> text=New project…");
  await p.click("#sheet .gm-menu-form >> text=Choose folder…");
  await waitCall(p, "pick_new_project_folder", 2);
  await settle(p);
  assert.deepEqual(await p.locator("#sheet .project-chips .chip").allTextContents(), [
    "storefront",
  ]);
  assert.equal(await p.locator("#sheet .gm-menu").count(), 0);
  // Cancel closes the form and picks nothing.
  await p.click("#f-project-add");
  await p.click("#sheet .gm-menu >> text=New project…");
  await p.fill("#sheet .gm-menu-form input", "later");
  await p.click("#sheet .gm-menu-form >> text=Cancel");
  assert.equal(await p.locator("#sheet .gm-menu").count(), 0);
  assert.equal(await p.locator("#sheet .project-chips .chip").count(), 1);
});

test("Esc in the project menu closes the menu, not the sheet", async (p) => {
  await p.click("#new-secret");
  await p.click("#f-project-add");
  await p.keyboard.press("Escape");
  assert.equal(await p.isVisible("#sheet .gm-sheet"), true);
  assert.equal(await p.locator("#sheet .gm-menu").count(), 0);
  assert.equal(await p.evaluate(() => document.activeElement?.id), "f-project-add");
});

test(
  "a folder the app refuses for a project says why",
  async (p) => {
    await p.evaluate(() => {
      window.__folderRefused = "choose the project's own folder, not your home folder";
    });
    await p.click('#nav-projects .nav-item[title="side-app"]');
    await p.click("#list-body .project-gone >> text=Choose folder…");
    await waitCall(p, "choose_project_folder");
    await settle(p);
    assert.match(await p.textContent("#toast"), /not your home folder/);
  },
  { width: 1280 },
);

test(
  "projects: a folder gone is said, and choosing it again moves the project",
  async (p) => {
    const row = '#nav-projects .nav-item[title="side-app"]';
    assert.equal(await p.getAttribute(`${row} .gm-dot`, "aria-label"), "Folder not found");
    await p.click(row);
    assert.match(await p.textContent("#list-body .project-gone"), /Folder not found/);
    assert.doesNotMatch(await p.textContent("#list-body .project-gone"), /~|\//, "no path");
    await p.click("#list-body .project-gone >> text=Choose folder…");
    await waitCall(p, "choose_project_folder");
    await settle(p);
    assert.deepEqual(await calls(p, "choose_project_folder"), [
      { name: "side-app", replace: "/Users/me/code/side-app" },
    ]);
    assert.equal(await p.locator("#list-body .project-gone").count(), 0);
    assert.equal(await p.locator(`${row} .gm-dot`).count(), 0);
  },
  { width: 1280 },
);

test(
  "Edit project renames it, and deletes it on a second click",
  async (p) => {
    await p.click('#nav-projects .nav-item[title="storefront"]');
    await p.click("#project-edit");
    assert.equal(await p.textContent("#project-title"), "Edit project");
    // The one place a folder shows.
    assert.match(await p.textContent("#sheet .folder-path"), /~\/code\/storefront/);
    await p.fill("#project-name", "hb");
    await p.click("#sheet button[type=submit]");
    assert.deepEqual(await waitCall(p, "rename_project"), [{ name: "storefront", to: "hb" }]);
    await settle(p);
    assert.equal(await p.textContent("#list-title"), "hb");
    await p.click("#project-edit");
    await p.click("#project-delete");
    assert.equal(await p.textContent("#project-delete"), "Delete hb?");
    assert.equal((await calls(p, "delete_project")).length, 0);
    await p.click("#project-delete");
    assert.deepEqual(await waitCall(p, "delete_project"), [{ name: "hb" }]);
    await settle(p);
    assert.equal(await p.textContent("#list-title"), "Secrets", "back to every secret");
  },
  { width: 1280 },
);

test(
  "Edit project keeps a name being typed when a folder is added",
  async (p) => {
    await p.click('#nav-projects .nav-item[title="storefront"]');
    await p.click("#project-edit");
    await p.fill("#project-name", "hb-typed");
    await p.click("#sheet >> text=Add folder…");
    await waitCall(p, "choose_project_folder");
    await settle(p);
    assert.equal(await p.locator("#sheet .folder-row").count(), 2);
    assert.equal(await p.inputValue("#project-name"), "hb-typed");
    await p.focus("#project-delete");
    await p.keyboard.press("Enter");
    assert.equal(await p.evaluate(() => document.activeElement?.id), "project-delete");
  },
  { width: 1280 },
);

test("background refreshes keep keyboard focus", async (p) => {
  await p.focus('.nav-item[title="Activity"]');
  await emit(p, "gmgo://vault-changed", null);
  await settle(p);
  assert.equal(await p.evaluate(() => document.activeElement?.getAttribute("title")), "Activity");
  await p.click('.nav-item[title="Agent access"]');
  await settle(p);
  await p.focus(".access-row:not(.agent-row) >> text=Revoke");
  await emit(p, "gmgo://vault-changed", null);
  await settle(p);
  assert.equal(await p.evaluate(() => document.activeElement?.textContent), "Revoke");
});

test(
  "a project's ＋ starts a secret in it",
  async (p) => {
    await p.hover('.nav-row:has(.nav-item[title="gmgo"])');
    await p.click('[aria-label="New secret in gmgo"]');
    assert.deepEqual(await p.locator("#sheet .project-chips .chip").allTextContents(), ["gmgo"]);
  },
  { width: 1280 },
);

const picked =
  "Picked because ~/work/acme-api uses db-acme as $DATABASE_PASSWORD, set up by claude";
test(
  "approval: a secret the agent didn't name says why it is that one",
  async (p) => {
    assert.equal(
      await p.textContent("#approval .ap-picked"),
      "Picked because ~/work/acme-api uses db-acme as $DATABASE_PASSWORD, set up by claude",
    );
    assert.doesNotMatch(await p.textContent("#approval .gm-sheet-body"), /Picked because/);
  },
  {
    init: `window.__pending = [${JSON.stringify({
      ...req,
      title: "Give db-acme to `npm start`",
      picked: picked,
      details: ["Command: npm start", picked, "Agents never see the values."],
    })}];`,
  },
);

async function openImportSheet(p) {
  await p.click("#import-project");
  await p.click("#import-choose");
  await waitCall(p, "scan_env_folders");
  await settle(p);
  return p.locator("#sheet .import-row:not(.is-project)");
}

test("import: values already set up are left out and counted; none left says so", async (p) => {
  await p.evaluate(() => (window.__importPlan.already = 2));
  await p.click("#import-project");
  await p.click("#import-choose");
  await waitCall(p, "scan_env_folders");
  await settle(p);
  assert.match(await p.textContent("#sheet .import-source"), /· 2 already set up$/);
  // The folders chosen, as folders: a path from home, not a bare name like a tag.
  assert.deepEqual(await p.locator("#sheet .import-source .chip").allTextContents(), [
    "~/work",
    "~/code",
  ]);
  await p.click("#sheet [aria-label=Close]");
  await p.evaluate(() => {
    window.__importPlan.candidates = [];
    window.__importPlan.projects = [];
  });
  await p.click("#import-project");
  await p.click("#import-choose");
  await waitCall(p, "scan_env_folders", 2);
  await settle(p);
  const body = await p.textContent("#sheet .gm-sheet-body");
  assert.match(body, /Nothing new to import$/);
  assert.doesNotMatch(body, /already set up|\.env files/);
});

test("import from .env: grouped rows, keys checked, settings folded, only picks sent", async (p) => {
  await p.click("#import-project");
  assert.match(await p.textContent("#sheet .gm-sheet-body"), /Nothing leaves this Mac/);
  await p.click("#import-choose");
  await waitCall(p, "scan_env_folders");
  await settle(p);
  const rows = p.locator("#sheet .import-row:not(.is-project)");
  assert.equal(await rows.count(), 4);
  assert.deepEqual(await p.locator("#sheet .import-group").allTextContents(), [
    "Projects2",
    "Keys2",
    "Already in gmgo · add to project1",
    "Other values1",
  ]);
  assert.equal(await rows.nth(3).isVisible(), true, "other values are shown, not folded");
  assert.equal(await rows.nth(3).locator("input[type=checkbox]").isChecked(), false);
  assert.equal(await p.textContent("#import-go"), "Import 3");
  const first = await rows.nth(0).textContent();
  assert.match(first, /sk-ant-••••4c1e/);
  // The tile says the type; no words under the value read as the next row's.
  assert.doesNotMatch(first, /API key|Anthropic/);
  assert.equal(await rows.nth(0).locator(".gm-tile").getAttribute("title"), "API key");
  assert.match(first, /ANTHROPIC_API_KEY · acme-api/);
  assert.equal(await rows.nth(2).locator(".import-name").textContent(), "openai");
  // Rename one, and leave out the one already in the vault.
  await rows.nth(0).locator("input.input").fill("anthropic-work");
  await rows.nth(2).locator("input[type=checkbox]").uncheck();
  assert.equal(await p.textContent("#import-go"), "Import 2");
  // A project name emptied keeps the suggested one: none is sent for it.
  await p.locator("#import-projects input").nth(1).fill(" ");
  await p.click("#import-go");
  await waitCall(p, "import_env");
  await settle(p);
  assert.deepEqual(await calls(p, "import_env"), [
    {
      picks: [
        { id: 0, name: "anthropic-work" },
        { id: 1, name: "db-password" },
      ],
      projects: [{ root: "/Users/me/work/acme-api", name: "acme-api" }],
    },
  ]);
  const result = await p.textContent("#sheet .gm-fields");
  assert.match(result, /Added\s*anthropic-work, db-password/);
  assert.match(result, /Projects\s*acme-api/);
  // The .env files are the person's: the result says nothing about them.
  assert.doesNotMatch(await p.textContent("#sheet .gm-sheet-body"), /\.env/);
  await p.click("#sheet >> text=Done");
  assert.equal((await calls(p, "cancel_import")).length, 1, "closing forgets what was read");
});

test("import from .env: a name that can't be stored says why and stops Import", async (p) => {
  const rows = await openImportSheet(p);
  const name = rows.nth(0).locator("input.input");
  const why = rows.nth(0).locator(".import-where");
  await name.fill("openai");
  assert.equal(await why.textContent(), "openai already exists");
  assert.equal(await name.getAttribute("aria-invalid"), "true");
  await name.fill("Anthropic Work");
  assert.match(await why.textContent(), /^Lower-case letters/);
  await name.fill("db-password");
  assert.equal(await why.textContent(), "Another row has this name");
  await p.click("#import-go");
  assert.deepEqual(await calls(p, "import_env"), [], "nothing imported");
  assert.equal(await name.evaluate((n) => n === document.activeElement), true);
  // Leaving the other row out clears it; typing a name ticks its row.
  await rows.nth(1).locator("input[type=checkbox]").uncheck();
  assert.equal(await why.textContent(), "ANTHROPIC_API_KEY · acme-api");
  await rows.nth(0).locator("input[type=checkbox]").uncheck();
  await name.fill("anthropic-work");
  assert.equal(await rows.nth(0).locator("input[type=checkbox]").isChecked(), true);
});

test("import from .env: a group's box ticks all of it", async (p) => {
  await openImportSheet(p);
  await p.check("#import-all-other");
  assert.equal(await p.textContent("#import-go"), "Import 4");
  await p.uncheck("#import-all-keys");
  assert.equal(await p.textContent("#import-go"), "Import 2");
  await p.locator('#sheet .import-row[data-id="0"] input[type=checkbox]').check();
  assert.equal(
    await p.evaluate(() => document.getElementById("import-all-keys").indeterminate),
    true,
  );
});

test("import from .env: closing while it reads keeps nothing and says nothing", async (p) => {
  await p.evaluate(() => {
    window.__scanDelay = 500;
  });
  await p.click("#import-project");
  await p.click("#import-choose");
  await waitCall(p, "scan_env_folders");
  assert.equal(await p.textContent("#sheet .import-summary"), "Reading .env files…");
  assert.equal(await p.isDisabled("#import-go"), true);
  await p.click("#sheet >> text=Cancel");
  await p.waitForTimeout(700);
  assert.equal(await p.locator("#sheet .import-sheet").count(), 0, "the sheet stays closed");
  assert.equal(await p.isVisible("#toast"), false);
  assert.equal((await calls(p, "cancel_import")).length, 1);
  // Opened again while an earlier read is still out: that read lands nowhere.
  await p.click("#import-project");
  await p.click("#import-choose");
  await waitCall(p, "scan_env_folders", 2);
  await p.click("#sheet >> text=Cancel");
  await p.click("#import-project");
  await p.waitForTimeout(700);
  assert.equal(await p.textContent("#import-choose"), "Choose project folders…", "a fresh start");
  assert.equal(await p.isVisible("#toast"), false);
});

test(
  "import from .env: nothing found says what was read",
  async (p) => {
    await openImportSheet(p);
    const body = await p.textContent("#sheet .gm-sheet-body");
    assert.match(body, /Nothing to import/);
    assert.match(body, /3 \.env files read · 1 line skipped/);
    assert.equal(await p.textContent("#import-choose"), "Add another project…");
    assert.equal(await p.locator("#import-go").count(), 0);
  },
  { init: "window.__importPlan = { files: 3, skipped_lines: 1, candidates: [], projects: [] };" },
);

test(
  "Set up gmgo: the first step imports from projects or adds one key",
  async (p) => {
    const step = p.locator("#setup-card .step-row").first();
    assert.equal(await step.locator(".btn-primary").textContent(), "Import from project…");
    await step.getByRole("button", { name: "New secret", exact: true }).waitFor();
    await step.locator(".btn-primary").click();
    assert.equal(await p.textContent("#import-title"), "Import from project");
  },
  { init: "window.__mock.secrets.splice(0);" },
);

test("a late reveal never paints under another secret", async (p) => {
  await p.evaluate(() => (window.__revealDelay = 400));
  await p.click("tr[data-name=openai]");
  await p.click("#detail-col [aria-label=Reveal]");
  await p.click("[aria-label='Close details']");
  await p.click("tr[data-name=anthropic]");
  await p.waitForTimeout(600);
  assert.doesNotMatch(await p.content(), /value-of-/);
});

test("reveal is hidden when switching secrets", async (p) => {
  await p.click("tr[data-name=openai]");
  await p.click("#detail-col [aria-label=Reveal]");
  await p.waitForSelector("#detail-col .gm-value code.revealed");
  await p.click("[aria-label='Close details']");
  await p.click("tr[data-name=anthropic]");
  await p.click("[aria-label='Close details']");
  await p.click("tr[data-name=openai]");
  assert.doesNotMatch(await p.content(), /value-of-/);
});

test(
  "a key's activity comes 20 at a time, and Show older brings the next 20",
  async (p) => {
    await p.click("tr[data-name=openai]");
    await p.waitForSelector("#activity-older");
    assert.deepEqual(
      (await ops(p, "audit_tail")).filter((o) => o.secret === "openai").map((o) => o.limit),
      [20],
    );
    await p.click("#activity-older");
    const limits = (await waitOp(p, "audit_tail", 2))
      .filter((o) => o.secret === "openai")
      .map((o) => o.limit);
    assert.deepEqual(limits, [20, 40]);
    // 45 of its own: two pages and part of a third.
    await p.click("#activity-older");
    await waitOp(p, "audit_tail", 3);
    await settle(p);
    assert.equal(await p.locator("#activity-older").count(), 0);
  },
  {
    init: `{ const t = Math.floor(Date.now() / 1000);
      const own = window.__mock.audit.filter((e) => e.secret === "openai").length;
      for (let i = 0; i < 45 - own; i++)
        window.__mock.audit.unshift({ ts: t - 3600 * (i + 40), action: "proxy", outcome: "200", secret: "openai",
          actor: "claude", detail: "GET api.openai.com/v1/models/" + i, token: "tok_1a2b3c4d" }); }`,
  },
);

test("delete asks first, and the secret waits in Recently deleted until restored", async (p) => {
  const nav = '.nav-item[title="Recently deleted"]';
  assert.equal(await p.locator(nav).count(), 0, "no trash to visit while nothing is deleted");
  await p.click("tr[data-name=stripe]");
  await p.click("#detail-col >> text=Delete…");
  assert.equal((await ops(p, "remove_secret")).length, 0);
  assert.match(
    await p.textContent("#detail-col .danger-zone"),
    /Delete stripe\? It stays in Recently deleted for 30 days\./,
  );
  await p.click("#detail-col .danger-zone >> text=/^Delete$/");
  assert.deepEqual(await waitOp(p, "remove_secret"), [{ op: "remove_secret", name: "stripe" }]);
  await p.waitForSelector(nav);
  assert.equal(await p.textContent(`${nav} .gm-count`), "1");
  await p.click(nav);
  const row = "#trash-page .notice-row";
  assert.match(await p.textContent(row), /stripe.*API key · deleted just now/);
  await p.click(`${row} >> text=Restore`);
  assert.deepEqual(await waitOp(p, "restore_deleted"), [
    { op: "restore_deleted", id: "del_stripe" },
  ]);
  await p.waitForSelector("tr[data-name=stripe]");
  assert.equal(await p.locator(nav).count(), 0);
});

test("Delete now asks, then removes a deleted secret for good", async (p) => {
  await p.evaluate(() => {
    const t = Math.floor(Date.now() / 1000) - 2 * 86400;
    window.__deleted.push({
      id: "del_old",
      name: "staging-db",
      kind: { type: "env" },
      deleted_at: t,
      purge_at: t + 30 * 86400,
    });
    window.__emit("gmgo://vault-changed");
  });
  await p.click('.nav-item[title="Recently deleted"]');
  await p.click("#trash-page >> text=Delete now…");
  assert.equal((await ops(p, "purge_deleted")).length, 0);
  assert.match(await p.textContent("#trash-page"), /Delete staging-db for good\?/);
  await p.click("#trash-page >> text=/^Delete$/");
  assert.deepEqual(await waitOp(p, "purge_deleted"), [{ op: "purge_deleted", id: "del_old" }]);
  await p.waitForSelector("#trash-page >> text=Nothing deleted in the last 30 days.");
});

test(
  "an earlier value shows only when asked and can be put back",
  async (p) => {
    await p.click("tr[data-name=openai]");
    const section = "#earlier-values";
    await p.waitForSelector(section);
    assert.match(await p.textContent(section), /Earlier values.*Kept 30 days.*Replaced 3 days ago/);
    assert.doesNotMatch(await p.textContent(section), /sk-old-dummy/);
    await p.click(`${section} >> text=Reveal`);
    assert.deepEqual(await waitOp(p, "reveal_earlier_value"), [
      { op: "reveal_earlier_value", name: "openai", id: "val_1" },
    ]);
    assert.equal(await p.textContent(`${section} .earlier-value`), "sk-old-dummy");
    await p.click(`${section} >> text=Hide`);
    assert.equal(await p.locator(`${section} .earlier-value`).count(), 0);
    await p.click(`${section} >> text=Restore…`);
    assert.deepEqual(await waitOp(p, "restore_earlier_value"), [
      { op: "restore_earlier_value", name: "openai", id: "val_1" },
    ]);
  },
  {
    init: `{ const t = Math.floor(Date.now() / 1000) - 3 * 86400;
      window.__earlier = { openai: [{ id: "val_1", replaced_at: t, purge_at: t + 30 * 86400, value: "sk-old-dummy" }] }; }`,
  },
);

test("markup in a note stays text", async (p) => {
  await p.click("tr[data-name=db-prod]");
  assert.equal(await p.locator("#detail-col .note-text *").count(), 0);
  assert.match(await p.textContent("#detail-col .note-text"), /<b>not bold<\/b>/);
});

test("clipboard countdown and Clear", async (p) => {
  await emit(p, "gmgo://clipboard", {
    name: "openai",
    clears_at: Math.floor(Date.now() / 1000) + 20,
  });
  assert.match(await p.textContent("#st-clip"), /openai · \d+s/);
  await p.click("#st-clip [aria-label='Clear the clipboard']");
  assert.equal((await waitCall(p, "clear_clipboard")).length, 1);
  await settle(p);
  assert.equal(await p.isHidden("#st-clip"), true);
});

test("Account is a list of ours: each account with its dot, None, New account…", async (p) => {
  await p.click("tr[data-name=openai]");
  await p.click("#detail-col >> text=Edit");
  assert.equal(await p.textContent("#f-account"), "personal");
  assert.equal(await p.locator("#f-account .acct-dot").count(), 1);
  await p.click("#f-account");
  const list = "#sheet .gm-select-list";
  assert.deepEqual(await p.locator(`${list} [role=option]`).allTextContents(), [
    "None",
    "personal",
    "acme-org",
    "acme",
    "New account…",
  ]);
  assert.equal(await p.getAttribute(`${list} [aria-selected=true]`, "role"), "option");
  assert.equal(await p.evaluate(() => document.activeElement?.textContent), "personal");
  // The keyboard moves through it, and Esc closes the list, not the sheet.
  await p.keyboard.press("ArrowDown");
  assert.equal(await p.evaluate(() => document.activeElement?.textContent), "acme-org");
  await p.keyboard.press("Escape");
  assert.equal(await p.locator(list).count(), 0);
  assert.equal(await p.isVisible("#sheet .gm-sheet"), true);
  assert.equal(await p.evaluate(() => document.activeElement?.id), "f-account");
  await p.keyboard.press("ArrowDown");
  await p.keyboard.press("ArrowDown");
  await p.keyboard.press("Enter");
  assert.equal(await p.textContent("#f-account"), "acme-org");
  await p.click("#sheet button[type=submit]");
  assert.equal((await waitOp(p, "update_secret_info"))[0].info.account, "acme-org");
});

test("vault-changed doesn't rebuild an open edit", async (p) => {
  await p.click("tr[data-name=openai]");
  await p.click("#detail-col >> text=Edit");
  await pickAccount(p, "New account…");
  await p.fill("#f-account-new", "typing…");
  await p.evaluate(() => (window.__calls.length = 0));
  await emit(p, "gmgo://vault-changed");
  await settle(p);
  assert.equal((await ops(p, "list_secrets")).length, 0);
  assert.equal(await p.inputValue("#f-account-new"), "typing…");
});

test("backup: Settings saves and restores in sheets, with the right arguments", async (p) => {
  await p.click("#settings-button");
  await settle(p);
  assert.equal(await p.textContent("#backup-status"), "Never backed up");
  await p.click("#export-open");
  await p.fill("#export-pass", "correct horse battery");
  await p.fill("#export-pass2", "correct horse battery wrong");
  await p.click("#export-form button[type=submit]");
  assert.equal(await p.textContent("#toast"), "Passphrases don't match");
  await p.fill("#export-pass2", "correct horse battery");
  await p.click("#export-form button[type=submit]");
  assert.deepEqual(await waitCall(p, "export_backup"), [{ passphrase: "correct horse battery" }]);
  await settle(p);
  assert.equal(await p.locator("#export-form").count(), 0, "the sheet closes");
  await p.click("#import-pick");
  assert.match(await p.textContent("#import-file"), /gmgo-backup-2026-11-20\.gmgo · 5 secrets/);
  await p.fill("#import-pass", "pw");
  await p.click("#import-form button[type=submit]");
  await waitCall(p, "import_backup");
  await settle(p);
  assert.deepEqual(await calls(p, "import_backup"), [{ passphrase: "pw", overwrite: false }]);
  assert.equal(await p.locator("#import-form").count(), 0, "the sheet closes");
  assert.equal(await p.textContent("#toast"), "Restored: 1 secret added, 2 kept");
});

test("a restore that fails says why in its sheet and clears the passphrase", async (p) => {
  await p.evaluate(() => (window.__importError = "wrong passphrase"));
  await p.click("#settings-button");
  await settle(p);
  await p.click("#import-pick");
  assert.equal(await p.isHidden("#import-result"), true);
  await p.fill("#import-pass", "pw");
  await p.click("#import-form button[type=submit]");
  await p.waitForSelector("#import-result:has-text('wrong passphrase')");
  assert.equal(await p.inputValue("#import-pass"), "");
});

test("a backup sheet and its passphrases go on Lock", async (p) => {
  await p.click("#settings-button");
  await settle(p);
  await p.click("#export-open");
  await p.fill("#export-pass", "correct horse battery");
  await emit(p, "gmgo://locked", null);
  await settle(p);
  assert.equal(await p.locator("#export-form").count(), 0);
  assert.equal(await p.locator("input[type=password]").count(), 0);
});

test("Back up in Needs attention opens Settings at Backup", async (p) => {
  await p.click(".attention-card >> text=Back up");
  await settle(p);
  assert.equal(await p.isVisible("#view-settings"), true);
  assert.equal(await p.isVisible("#settings-backup"), true);
  assert.equal(await p.getAttribute("#settings-button", "aria-current"), "page");
});

test("a sheet keeps Tab inside, makes the page inert, and gives focus back", async (p) => {
  await p.focus("#new-secret");
  await p.keyboard.press("Enter");
  assert.equal(await p.evaluate(() => document.querySelector(".app")?.inert), true);
  const inSheet = () => p.evaluate(() => document.activeElement?.closest("#sheet") != null);
  for (let i = 0; i < 25; i++) {
    await p.keyboard.press("Tab");
    assert.equal(await inSheet(), true, `Tab ${i + 1}`);
  }
  await p.keyboard.press("Shift+Tab");
  assert.equal(await inSheet(), true);
  await p.keyboard.press("Escape");
  assert.equal(await p.evaluate(() => document.querySelector(".app")?.inert), false);
  assert.equal(await p.evaluate(() => document.activeElement?.id), "new-secret");
  // Search over the page, then back to where focus was.
  await p.focus('.nav-item[title="Activity"]');
  await p.keyboard.press("Meta+k");
  await p.keyboard.press("Escape");
  assert.equal(await p.evaluate(() => document.activeElement?.getAttribute("title")), "Activity");
});

test("controls name themselves once", async (p) => {
  await p.click("tr[data-name=openai]");
  // A project chip's name is the link; its x is a button beside it, not inside.
  assert.equal(await p.locator("#detail-col [role=link] button").count(), 0);
  assert.equal(await p.locator("#detail-col .chip.is-project [role=link]").count(), 3);
  await p.click('.nav-item[title="Agent access"]');
  await settle(p);
  await p.click("#new-token");
  await p.click("#sheet .disclosure");
  assert.equal(await p.getAttribute("#token-rules", "aria-label"), "Allowed requests");
});

test("the lock is one control: an open lock and the time left, then Locked", async (p) => {
  await p.evaluate(() => {
    window.__state.unlocked_until = Date.now() / 1000 + 300;
    window.__emit("gmgo://vault-changed");
  });
  await settle(p);
  assert.match(await p.textContent("#st-lock button"), /^[45]:\d\d$/);
  assert.match(await p.getAttribute("#st-lock", "title"), /1 approval remembered/);
  await p.click("#st-lock [aria-label=Lock]");
  await waitOp(p, "lock");
  await settle(p);
  assert.equal(await p.locator("#st-lock button").count(), 0);
  assert.equal(await p.getAttribute("#st-lock [role=img]", "aria-label"), "Locked");
});

test("Allow all: chosen in a sheet; the hourglass shows the time left and Lock ends it", async (p) => {
  await p.click('.nav-item[title="Agent access"]');
  await p.click("#allow-all");
  assert.equal(await p.textContent("#allow-all-form [type=submit]"), "Allow all for 4 hours");
  await p.click('#allow-all-form .gm-segmented button:has-text("8 hours")');
  assert.equal(await p.textContent("#allow-all-form [type=submit]"), "Allow all for 8 hours");
  await p.click("#allow-all-form [type=submit]");
  assert.deepEqual(await waitOp(p, "allow_all"), [{ op: "allow_all", secs: 8 * 3600 }]);
  await p.waitForSelector("#allow-all-card");
  assert.equal(await p.locator("#allow-all-form").count(), 0);
  assert.match(await p.textContent("#allow-all-card"), /All requests allowed until \d\d:\d\d/);
  assert.match(await p.textContent("#st-lock .is-allow-all"), /^[78]:\d\d$/);
  assert.match(await p.getAttribute("#st-lock", "title"), /Lock ends it/);
  await p.click("#st-lock [aria-label=Lock]");
  await waitOp(p, "lock");
  await p.waitForSelector("#st-lock [role=img]");
  assert.equal(await p.locator("#allow-all-card").count(), 0);
});

test("Allow all: a cancelled Touch ID leaves it off", async (p) => {
  await p.evaluate(() => {
    window.__allowAllDenied = true;
  });
  await p.click('.nav-item[title="Agent access"]');
  await p.click("#allow-all");
  await p.click("#allow-all-form [type=submit]");
  await waitOp(p, "allow_all");
  await settle(p);
  assert.equal(await p.locator("#allow-all-form").count(), 1);
  assert.equal(await p.locator("#allow-all-card, #st-lock .is-allow-all").count(), 0);
});

test(
  "Allow all: when its time runs out the hourglass goes and what it let through shows",
  async (p) => {
    await p.click('.nav-item[title="Agent access"]');
    await p.waitForSelector("#st-lock .is-allow-all");
    await p.waitForSelector("#away-card", { timeout: 5000 });
    assert.equal(await p.locator("#st-lock .is-allow-all, #allow-all-card").count(), 0);
    assert.equal(await p.locator("#away-card .notice-row").count(), 1);
  },
  {
    init: `{ const t = Math.floor(Date.now() / 1000);
    window.__away = { until: t + 2, started_at: t - 60, ended_at: null, allowed: [
      { at: t - 30, actor: "codex", action: "issue_token", title: "Issue a proxy token for stripe", secrets: ["stripe"] },
    ] }; }`,
  },
);

test(
  "Allow all: End now, then what it let through waits in Agent access and Notifications",
  async (p) => {
    await p.click('.nav-item[title="Agent access"]');
    assert.match(await p.textContent("#allow-all-card"), /2 so far/);
    await p.click('#allow-all-card button:has-text("End now")');
    await waitOp(p, "end_allow_all");
    await p.waitForSelector("#away-card");
    assert.equal(await p.locator("#away-card .notice-row").count(), 2);
    assert.match(await p.textContent("#away-card"), /Give db-prod to `npm run migrate`claude · /);
    await p.click('.nav-item[title="Notifications"]');
    await p.click(
      '#alerts-page .notice-row:has-text("2 requests allowed while you were away") button',
    );
    await p.waitForSelector("#away-card");
    await p.click('#away-card button:has-text("Done")');
    await waitOp(p, "dismiss_away_report");
    await settle(p);
    assert.equal(await p.locator("#away-card").count(), 0);
  },
  {
    init: `{ const t = Math.floor(Date.now() / 1000);
    window.__away = { until: t + 3600, started_at: t - 60, ended_at: null, allowed: [
      { at: t - 30, actor: "claude", action: "run", title: "Give db-prod to \`npm run migrate\`", secrets: ["db-prod"] },
      { at: t - 20, actor: "codex", action: "issue_token", title: "Issue a proxy token for stripe", secrets: ["stripe"] },
    ] }; }`,
  },
);

test("the brand row: the proxy's dot says its port and tokens; the gear opens Settings", async (p) => {
  assert.match(await p.getAttribute("#st-proxy", "aria-label"), /^Proxy on :\d+/);
  await p.click("#settings-button");
  assert.equal(await p.isVisible("#view-settings"), true);
  assert.equal(await p.getAttribute("#settings-button", "aria-current"), "page");
  await p.click('.nav-item[title="Activity"]');
  assert.equal(await p.getAttribute("#settings-button", "aria-current"), null);
});

test("⌘K and ⌘F open search from any view", async (p) => {
  await p.click('.nav-item[title="Activity"]');
  await p.keyboard.press("Meta+k");
  assert.equal(await p.evaluate(() => document.activeElement?.id), "palette-input");
  await p.keyboard.press("Escape");
  assert.equal(await p.isHidden("#palette"), true);
  await p.keyboard.press("Meta+f");
  assert.equal(await p.isVisible("#palette"), true);
});
// Accounts are in the wide sidebar only; the compact one hides them.
test(
  "type tabs work inside an account",
  async (p) => {
    const rows = () => p.$$eval("tbody tr", (r) => r.map((x) => x.dataset.name));
    await p.click("#list-tabs >> text=Passwords");
    assert.deepEqual(await rows(), ["db-prod"]);
    await p.click('.nav-item[title="acme-org"]');
    assert.equal(await p.textContent("#list-title"), "acme-org");
    assert.equal(await p.locator("tbody tr").count(), 0);
    await p.click("#list-tabs >> text=All");
    assert.deepEqual(await rows(), ["anthropic"]);
    assert.equal(await p.locator("th", { hasText: "Account" }).count(), 0);
    await p.click('.nav-item[title="All secrets"]');
    assert.equal((await rows()).length, 5);
  },
  { width: 1280 },
);

test(
  "the compact sidebar hides the account dots and projects",
  async (p) => {
    assert.equal(await p.isHidden("#nav-accounts"), true);
    assert.equal(await p.isHidden("#nav-projects"), true);
  },
  { width: 680 },
);
test(
  "the compact sidebar's All secrets icon goes back to the list",
  async (p) => {
    await p.click('.nav-item[title="Activity"]');
    await p.click('.nav-item[title="All secrets"]');
    assert.equal(await p.isVisible("#view-secrets"), true);
    assert.equal(await p.locator("tbody tr").count(), 5);
  },
  { width: 680 },
);
test(
  "compact sidebar: the lock icon locks",
  async (p) => {
    await p.click("#st-lock [aria-label=Lock]");
    assert.equal((await waitOp(p, "lock")).length, 1);
  },
  { width: 680 },
);

test("the Lock button survives the 1 s tick", async (p) => {
  await p.evaluate(() => (window.__lockBtn = document.querySelector("#st-lock button")));
  await p.waitForTimeout(1300);
  assert.equal(
    await p.evaluate(() => document.querySelector("#st-lock button") === window.__lockBtn),
    true,
  );
});

test("activity names actors briefly and never credits a tokenless call to you", async (p) => {
  await p.click('.nav-item[title="Activity"]');
  await settle(p);
  const subs = await p.$$eval(".gm-event-sub b", (b) => b.map((x) => x.textContent));
  assert.ok(subs.includes("No valid token"), subs.join(","));
  assert.ok(subs.includes("claude"), subs.join(","));
  assert.ok(!subs.some((s) => s.includes("(pid")), subs.join(","));
  assert.match(await p.textContent("#activity-page"), /Imported from a project/);
});

test(
  "activity opens on Today, a period chip asks from its start, and Show older brings 50 more",
  async (p) => {
    await p.click('.nav-item[title="Activity"]');
    await settle(p);
    const [first] = await ops(p, "audit_tail");
    const midnight = new Date();
    midnight.setHours(0, 0, 0, 0);
    assert.equal(first.since, midnight.getTime() / 1000);
    assert.equal(
      await p.getAttribute('#activity-range [data-range="today"]', "aria-pressed"),
      "true",
    );
    await p.click('#activity-range [data-range="all"]');
    await settle(p);
    assert.equal((await ops(p, "audit_tail")).at(-1).since, undefined);
    assert.equal(
      await p.evaluate(() => document.activeElement?.dataset.range),
      "all",
      "focus stays on the chip",
    );
    const rows = () => p.locator("#activity-page .gm-event").count();
    const before = await rows();
    await p.click("#activity-page-older");
    assert.ok((await rows()) > before);
    await p.click("#activity-actions >> text=Verify log");
    await waitOp(p, "audit_verify");
    await settle(p);
    assert.equal(await p.getAttribute("#activity-verify", "class"), "gm-sub ok-text");
  },
  {
    init: `for (let i = 0; i < 120; i++)
      window.__mock.audit.push(window.__mock.ev(60 + i, "proxy", "20" + (i % 10), { secret: "openai" }));`,
  },
);

test("a key's activity opens on All; Today asks from midnight", async (p) => {
  await p.click("tr[data-name=openai]");
  await waitOp(p, "audit_tail");
  assert.equal((await ops(p, "audit_tail")).at(-1).since, undefined);
  await p.click('#detail-range [data-range="today"]');
  await settle(p);
  const midnight = new Date();
  midnight.setHours(0, 0, 0, 0);
  assert.equal((await ops(p, "audit_tail")).at(-1).since, midnight.getTime() / 1000);
});

test("rows say which agent created a secret", async (p) => {
  assert.match(await p.textContent("tr[data-name=db-prod] .gm-muted"), /added by claude/);
});

test(
  "Projects stay one line: two, then +N naming the rest",
  async (p) => {
    const cell = p.locator("tr[data-name=openai] .col-used");
    assert.equal(await cell.locator(".chip:not(.used-more)").count(), 2);
    assert.equal(await cell.locator(".used-more").textContent(), "+2");
    assert.equal(await cell.locator(".used-more").getAttribute("title"), "side-app\nbilling");
    const rowHeight = (name) =>
      p.locator(`tr[data-name=${name}]`).evaluate((r) => r.getBoundingClientRect().height);
    assert.equal(await rowHeight("openai"), await rowHeight("stripe"));
  },
  {
    width: 1280,
    init: `window.__mock.secrets[0].projects.push("billing");`,
  },
);

test("Needs attention is compact: one line per notice", async (p) => {
  const rows = p.locator(".attention-card .notice-row");
  assert.ok((await rows.count()) >= 2);
  for (let i = 0; i < (await rows.count()); i++) {
    const h = await rows.nth(i).evaluate((r) => r.getBoundingClientRect().height);
    assert.ok(h <= 44, `row ${i} is ${h}px tall`);
  }
  // The title is a label: smaller than the rows it heads, and no icon of its own.
  const size = (sel) =>
    p
      .locator(sel)
      .first()
      .evaluate((e) => Number.parseFloat(getComputedStyle(e).fontSize));
  assert.ok(
    (await size(".attention-card .gm-card-title")) < (await size(".attention-card .notice-text")),
  );
  assert.equal(await p.locator(".attention-card .gm-card-title svg").count(), 0);
});

nodeTest("our CSS avoids what WebKit on macOS 12 lacks", async () => {
  const { readFile, readdir } = await import("node:fs/promises");
  const dir = new URL("../ui/", import.meta.url);
  for (const name of (await readdir(dir)).filter((f) => f.endsWith(".css"))) {
    const css = await readFile(new URL(name, dir), "utf8");
    assert.doesNotMatch(css, /color-mix\(/, `${name}: color-mix() needs Safari 16.2`);
    assert.doesNotMatch(css, /@media[^{]*[<>]=?/, `${name}: range media queries need Safari 16.4`);
  }
});

test("approval: Allow and durations wait 0.8 s, Deny is focused", async (p) => {
  await emit(p, "gmgo://approval-request", tokenReq);
  assert.equal(await p.isDisabled("#approval .gm-sheet-foot .btn-primary"), true);
  assert.equal(await p.isDisabled("#approval .gm-segmented >> text=1 day"), true);
  assert.equal(await p.evaluate(() => document.activeElement.textContent), "Deny");
  await p.waitForSelector("#approval .gm-sheet-foot .btn-primary:enabled");
  await p.click("#approval .gm-segmented >> text=1 day");
  assert.match(
    await p.textContent("#approval .gm-sheet-body .gm-hint"),
    /^every claude session, until tomorrow \d\d:\d\d$/,
  );
  // Always is 0 on the wire, and says when it ends.
  await p.click("#approval .gm-segmented >> text=Always");
  const hint = p.locator("#approval .gm-sheet-body .gm-hint");
  assert.equal(await hint.textContent(), "every claude session, until you Lock");
  assert.match(await hint.getAttribute("title"), /^Any claude session can get tokens/);
  await p.click("#approval .gm-sheet-foot .btn-primary");
  assert.deepEqual(await waitCall(p, "resolve_approval"), [
    { id: "ap9", approve: true, rememberSecs: 0 },
  ]);
  await settle(p);
  assert.equal(await p.isHidden("#approval"), true);
});

test("approval: names the agent behind gmgo run, not gmgo", async (p) => {
  const viaRun = {
    ...req,
    id: "ap-run",
    requester: {
      type: "process",
      pid: 5150,
      command: "/opt/gmgo/bin/gmgo run --env DATABASE_URL=… -- python migrate.py",
      parent: "/bin/zsh",
      agent: {
        pid: 4242,
        started: "Tue Nov 25 10:00:00 2026",
        command: "node /usr/local/bin/claude",
      },
    },
  };
  await emit(p, "gmgo://approval-request", viaRun);
  assert.equal(await p.textContent("#approval .ap-agent"), "claude");
  // gmgo's own run asks for what the title says: no second line for it.
  assert.doesNotMatch(await p.textContent("#approval"), /Asked through/);
  // Nor for the copy inside gmgo.app, which is called gmgo-cli.
  await emit(p, "gmgo://approval-done", "ap-run");
  await emit(p, "gmgo://approval-request", {
    ...viaRun,
    id: "ap-bundled",
    requester: {
      ...viaRun.requester,
      command:
        "/Applications/gmgo.app/Contents/MacOS/gmgo-cli run --env DATABASE_URL=… -- npm start",
    },
  });
  assert.equal(await p.textContent("#approval .ap-agent"), "claude");
  assert.doesNotMatch(await p.textContent("#approval"), /Asked through/);
  await emit(p, "gmgo://approval-done", "ap-bundled");
  // Any other process that asks is part of what is approved, so it shows.
  await emit(p, "gmgo://approval-done", "ap-run");
  await emit(p, "gmgo://approval-request", {
    ...viaRun,
    id: "ap-raw",
    requester: { ...viaRun.requester, command: "python3 -c import socket" },
  });
  assert.equal(await p.textContent("#approval .ap-details code"), "python3 -c import socket");
});

test("approval: names the agent as the daemon does", async (p) => {
  const cases = [
    ["node --max-old-space-size=4096 /usr/local/bin/claude", "claude"],
    ["python3 -m aider", "aider"],
    [
      "/Library/Frameworks/Python.framework/Versions/3.12/Resources/Python.app/Contents/MacOS/Python /usr/local/bin/aider",
      "aider",
    ],
    ["node22 --require=x ./agent.js", "agent.js"],
    // No program to name: the first word, as the daemon's label has it.
    ["python3.12 -W ignore agent.py", "python3.12"],
    ["npx some-tool", "npx"],
    ["bun run dev", "bun"],
    ["node /some/package/cli.js", "node"],
  ];
  for (const [i, [command, name]] of cases.entries()) {
    const agent = { pid: 4242, started: "x", command };
    await emit(p, "gmgo://approval-request", {
      ...req,
      id: `n${i}`,
      requester: { ...claude, command, agent },
    });
    assert.equal(await p.textContent("#approval .ap-agent"), name, command);
    await emit(p, "gmgo://approval-done", `n${i}`);
  }
});

test("approval: an agent is named as the daemon names it", async (p) => {
  // ps cuts a path at its spaces; the daemon finds the file and sends the name.
  const command = "/Users/me/Library/Application Support/Claude/claude-code/claude --resume";
  const agent = { pid: 4242, started: "x", command, name: "claude" };
  await emit(p, "gmgo://approval-request", { ...req, requester: { ...claude, command, agent } });
  assert.equal(await p.textContent("#approval .ap-agent"), "claude");
});

test(
  "start: a vault that didn't open says why in place of the lists, and Try again opens it",
  async (p) => {
    assert.equal(await p.textContent("#start-error .start-title"), "gmgo couldn't open your vault");
    assert.equal(
      await p.textContent("#start-error .start-why"),
      "The Keychain request was cancelled.",
    );
    await p.click("#start-retry");
    await p.waitForSelector("html[data-ready]", { state: "attached" });
    await p.waitForFunction(() => !document.getElementById("start-error"));
  },
  { init: `window.__bootError = "keystore error: keychain: User canceled the operation.";` },
);

test(
  "start: Try again that fails again says why and can be pressed again",
  async (p) => {
    await p.click("#start-retry");
    await p.waitForFunction(() =>
      document.querySelector("#start-error .start-why")?.textContent.includes("already running"),
    );
    assert.equal(await p.textContent("#start-error .start-title"), "gmgo couldn't start");
    assert.equal(await p.isEnabled("#start-retry"), true);
  },
  {
    init: `window.__bootError = "another gmgo daemon is already running"; window.__retryError = "another gmgo daemon is already running (it answers on /Users/me/.gmgo/gmgo.sock): quit it, then open gmgo again";`,
  },
);

test("approval: Allow without a duration is once", async (p) => {
  await emit(p, "gmgo://approval-request", req);
  assert.equal(await p.textContent("#approval .ap-agent"), "claude");
  await p.waitForSelector("#approval .gm-sheet-foot .btn-primary:enabled");
  await p.click("#approval .gm-sheet-foot .btn-primary");
  assert.deepEqual(await waitCall(p, "resolve_approval"), [
    { id: "ap1", approve: true, rememberSecs: null },
  ]);
});

test("approval: the person can give another key of the type asked for", async (p) => {
  await emit(p, "gmgo://approval-request", {
    ...tokenReq,
    title: "Issue a proxy token for openai",
    swappable: [{ asked: "openai", choices: ["openai-work", "stripe"] }],
  });
  await p.waitForSelector("#approval .gm-sheet-foot .btn-primary:enabled");
  const key = "#approval .ap-key";
  assert.equal((await p.textContent(key)).trim(), "openai");
  assert.equal(await p.isVisible("#approval >> text=claude asked for openai"), false);
  await p.click(key);
  await p.click('#approval .gm-select-list [role=option]:has-text("openai-work")');
  assert.equal((await p.textContent(key)).trim(), "openai-work");
  assert.equal(await p.isVisible("#approval >> text=claude asked for openai"), true);
  await p.click("#approval .gm-sheet-foot .btn-primary");
  assert.deepEqual(await waitCall(p, "resolve_approval"), [
    { id: "ap9", approve: true, rememberSecs: null, swap: { openai: "openai-work" } },
  ]);
});

test("approval: back to the key asked for sends no swap", async (p) => {
  await emit(p, "gmgo://approval-request", {
    ...tokenReq,
    swappable: [{ asked: "openai", choices: ["stripe"] }],
  });
  await p.waitForSelector("#approval .gm-sheet-foot .btn-primary:enabled");
  await p.click("#approval .ap-key");
  await p.click('#approval .gm-select-list [role=option]:has-text("stripe")');
  await p.click("#approval .ap-key");
  await p.click('#approval .gm-select-list [role=option]:has-text("openai")');
  await p.click("#approval .gm-sheet-foot .btn-primary");
  assert.deepEqual(await waitCall(p, "resolve_approval"), [
    { id: "ap9", approve: true, rememberSecs: null },
  ]);
});

test(
  "a queued request offers no other key: its answer can't carry one",
  async (p) => {
    await p.click('.nav-item[title="Agent access"]');
    await p.click(".queue-row >> text=Review");
    await p.waitForSelector("#approval .gm-sheet-foot .btn-primary");
    assert.equal(await p.locator("#approval .ap-key").count(), 0);
  },
  {
    init: `window.__queued = [{ state: "waiting", queued_at: ${now - 300}, request: ${JSON.stringify({ ...req, id: "q1", swappable: [{ asked: "db-prod", choices: ["staging-db"] }] })} }];`,
  },
);

test("approval: a run says the value goes to the command, never to the agent", async (p) => {
  await emit(p, "gmgo://approval-request", req);
  // The title already shows the whole command, so it isn't repeated below.
  assert.equal(await p.textContent("#approval h2 code"), "npm run migrate");
  assert.equal(await p.locator("#approval .ap-command").count(), 0);
  assert.equal(await p.getAttribute("#ap-title", "title"), null);
  assert.deepEqual(await p.locator("#approval .ap-details > *").allTextContents(), [
    "Agents never see the values.",
  ]);
  // The agent asked itself: no second command to show.
  assert.doesNotMatch(await p.textContent("#approval"), /Asked through|pid 4242/);
  assert.equal(await p.textContent("#approval .ap-who"), "claude");
  assert.match(
    await p.getAttribute("#approval .ap-who", "title"),
    /node \/usr\/local\/bin\/claude \(pid 4242\)/,
  );
});

test("approval: a token's lifetime, rules and where a key goes are on screen", async (p) => {
  await emit(p, "gmgo://approval-request", {
    ...tokenReq,
    action: "issue_token_to",
    title: "Issue a proxy token for stripe (api.stripe.com)",
    details: [
      "Address, from the agent: https://api.stripe.com.",
      "Token never expires.",
      "Any request is allowed (no rules).",
    ],
    remember: null,
  });
  const body = await p.textContent("#approval .ap-details");
  assert.match(body, /from the agent: https:\/\/api\.stripe\.com/);
  assert.match(body, /never expires/);
  assert.match(body, /\(no rules\)/);
});

test("approval: a token for every API key is approved once only", async (p) => {
  await emit(p, "gmgo://approval-request", {
    ...tokenReq,
    title: "Issue a proxy token for every API key",
    remember: null,
  });
  assert.equal(await p.locator("#approval .ap-allow").count(), 0);
});

test("approval: a command the title cuts short is shown in full", async (p) => {
  const long = `npm run migrate -- --env production --tenant ${"x".repeat(60)}`;
  await emit(p, "gmgo://approval-request", {
    ...req,
    title: `Give db-prod to \`${long.slice(0, 60)}…\``,
    details: [`Command: ${long}`, ...req.details.slice(1)],
  });
  assert.equal(await p.textContent("#approval .ap-command"), long);
});

test("approval: Esc denies", async (p) => {
  await emit(p, "gmgo://approval-request", req);
  await p.waitForSelector("#approval .gm-sheet-foot .btn-primary:enabled");
  await p.keyboard.press("Escape");
  assert.deepEqual(await waitCall(p, "resolve_approval"), [
    { id: "ap1", approve: false, rememberSecs: null },
  ]);
});

test("approval: nothing more is sent while an answer is on its way", async (p) => {
  await p.evaluate(() => (window.__resolveDelay = 1500));
  await emit(p, "gmgo://approval-request", req);
  await p.click("#approval >> text=Deny");
  await p.keyboard.press("Escape");
  // Past the 0.8 s after which Allow would otherwise come on.
  await p.waitForTimeout(900);
  assert.equal(await p.isDisabled("#approval .gm-sheet-foot .btn-primary"), true);
  assert.deepEqual(await calls(p, "resolve_approval"), [
    { id: "ap1", approve: false, rememberSecs: null },
  ]);
});

test("approval: failed Touch ID keeps the request", async (p) => {
  await p.evaluate(() => {
    window.__resolveResult = { decision: "denied", reason: "Touch ID cancelled" };
  });
  await emit(p, "gmgo://approval-request", req);
  await p.waitForSelector("#approval .gm-sheet-foot .btn-primary:enabled");
  await p.click("#approval .gm-sheet-foot .btn-primary");
  await waitCall(p, "resolve_approval");
  await settle(p);
  assert.equal(await p.isVisible("#approval >> text=Touch ID cancelled"), true);
});

test("approval: the next request starts at Once", async (p) => {
  await emit(p, "gmgo://approval-request", tokenReq);
  await emit(p, "gmgo://approval-request", { ...tokenReq, id: "ap10" });
  await p.waitForSelector("#approval .gm-sheet-foot .btn-primary:enabled");
  await p.click("#approval .gm-segmented >> text=1 day");
  await emit(p, "gmgo://approval-done", "ap9");
  assert.equal(
    await p.getAttribute("#approval .gm-segmented >> text=Once", "aria-pressed"),
    "true",
  );
  await p.waitForSelector("#approval .gm-sheet-foot .btn-primary:enabled");
  await p.click("#approval .gm-sheet-foot .btn-primary");
  assert.deepEqual(await waitCall(p, "resolve_approval"), [
    { id: "ap10", approve: true, rememberSecs: null },
  ]);
});

test("a second approval doesn't rebuild the first", async (p) => {
  await emit(p, "gmgo://approval-request", req);
  await p.waitForSelector("#approval .gm-sheet-foot .btn-primary:enabled");
  await p.evaluate(() => {
    window.__allow = document.querySelector("#approval .gm-sheet-foot .btn-primary");
  });
  await emit(p, "gmgo://approval-request", { ...req, id: "ap2" });
  assert.equal(await p.evaluate(() => document.contains(window.__allow)), true);
  assert.equal(await p.textContent("#approval .ap-more"), "1 more");
});

test(
  "queue: Review, a duration, Allow → resolve_queued",
  async (p) => {
    await p.click('.nav-item[title="Agent access"]');
    await settle(p);
    await p.click(".queue-row >> text=Review");
    await p.waitForSelector("#approval .gm-sheet-foot .btn-primary:enabled");
    assert.match(await p.textContent("#approval .ap-who"), /asked/);
    await p.click("#approval .gm-segmented >> text=1 hour");
    // One process, not every session: the hint names no program.
    assert.match(
      await p.textContent("#approval .gm-sheet-body .gm-hint"),
      /^until (tomorrow )?\d\d:\d\d$/,
    );
    await p.click("#approval .gm-sheet-foot .btn-primary");
    await waitOp(p, "resolve_queued");
    await settle(p);
    assert.deepEqual(await ops(p, "resolve_queued"), [
      { op: "resolve_queued", id: "q1", approve: true, remember_secs: 3600 },
    ]);
    assert.equal((await calls(p, "resolve_approval")).length, 0);
    assert.equal(await p.isHidden("#approval"), true);
    assert.equal(await p.locator(".queue-row").count(), 0);
  },
  { init: queuedInit },
);

test(
  "queue: Esc closes a review without deciding",
  async (p) => {
    await p.click('.nav-item[title="Agent access"]');
    await settle(p);
    await p.click(".queue-row >> text=Review");
    await p.keyboard.press("Escape");
    await settle(p);
    assert.equal(await p.isHidden("#approval"), true);
    assert.equal((await ops(p, "resolve_queued")).length, 0);
    assert.equal(await p.locator(".queue-row").count(), 1);
  },
  { init: queuedInit },
);

test(
  "queue: Deny on the row",
  async (p) => {
    await p.click('.nav-item[title="Agent access"]');
    await settle(p);
    await p.click(".queue-row >> text=Deny");
    assert.deepEqual(await waitOp(p, "resolve_queued"), [
      { op: "resolve_queued", id: "q1", approve: false, remember_secs: null },
    ]);
  },
  { init: queuedInit },
);

test(
  "queue: a live request takes over a review, which comes back after",
  async (p) => {
    await p.click('.nav-item[title="Agent access"]');
    await settle(p);
    await p.click(".queue-row >> text=Review");
    await emit(p, "gmgo://approval-request", tokenReq);
    assert.match(await p.textContent("#ap-title"), /Issue a proxy token for openai/);
    await p.keyboard.press("Escape");
    await waitCall(p, "resolve_approval");
    await settle(p);
    assert.deepEqual(await calls(p, "resolve_approval"), [
      { id: "ap9", approve: false, rememberSecs: null },
    ]);
    assert.match(await p.textContent("#ap-title"), /npm run migrate/);
  },
  { init: queuedInit },
);

test("new token: APIs, expiry and rules", async (p) => {
  await p.click('.nav-item[title="Agent access"]');
  await settle(p);
  await p.click("#new-token");
  await p.click("#sheet .chip-toggle >> text=openai");
  await p.click("#sheet [aria-label=Expires] >> text=1 hour");
  await p.click("#sheet .disclosure");
  await p.fill("#token-rules", "GET /models\nopenai:post,get /v1/**");
  await p.click("#sheet button[type=submit]");
  const [r] = await waitOp(p, "issue_token");
  await settle(p);
  assert.deepEqual(r.scopes, ["openai"]);
  assert.equal(r.ttl_secs, 3600);
  assert.deepEqual(r.rules, [
    { methods: ["GET"], path: "/models" },
    { secret: "openai", methods: ["POST", "GET"], path: "/v1/**" },
  ]);
  assert.match(await p.textContent("#sheet .issued-text"), /export OPENAI_API_KEY='gmgo_xyz'/);
});

test("a pressed segment or chip keeps keyboard focus", async (p) => {
  await p.click("#new-secret");
  await p.focus("[aria-label=Expires] >> text=90 days");
  await p.keyboard.press("Space");
  assert.equal(await p.evaluate(() => document.activeElement?.textContent), "90 days");
  assert.equal(
    await p.getAttribute("[aria-label=Expires] >> text=90 days", "aria-pressed"),
    "true",
  );
  await p.keyboard.press("Escape");
  await p.click('.nav-item[title="Agent access"]');
  await settle(p);
  await p.click("#new-token");
  await p.focus("#sheet .chip-toggle >> text=openai");
  await p.keyboard.press("Space");
  assert.equal(await p.evaluate(() => document.activeElement?.textContent), "openai");
  assert.equal(await p.getAttribute("#sheet .chip-toggle >> text=openai", "aria-pressed"), "true");
  await p.keyboard.press("Escape");
  await p.click("#settings-button");
  await settle(p);
  const segment = '[aria-label="Clear clipboard after"] >> text=1 min';
  await p.focus(segment);
  await p.keyboard.press("Space");
  await waitCall(p, "update_settings");
  await settle(p);
  assert.equal(await p.evaluate(() => document.activeElement?.textContent), "1 min");
});

test(
  "new token: a variable left out is said under the exports",
  async (p) => {
    await p.click('.nav-item[title="Agent access"]');
    await settle(p);
    await p.click("#new-token");
    await p.click("#sheet .chip-toggle >> text=openai");
    await p.click("#sheet button[type=submit]");
    await waitOp(p, "issue_token");
    await settle(p);
    assert.match(await p.textContent("#sheet .issued-left-out"), /two keys would set it/);
  },
  {
    init: `const invoke = window.__TAURI__.core.invoke;
      window.__TAURI__.core.invoke = async (cmd, args) => {
        const r = await invoke(cmd, args);
        if (cmd === "gmgo" && args.request.op === "issue_token")
          r.result.env_left_out = "ANTHROPIC_API_KEY: two keys would set it";
        return r;
      };`,
  },
);

test("new token: never expires and no rules", async (p) => {
  await p.click('.nav-item[title="Agent access"]');
  await settle(p);
  await p.click("#new-token");
  await p.click("#sheet .chip-toggle >> text=anthropic");
  await p.click("#sheet [aria-label=Expires] >> text=Never");
  await p.click("#sheet button[type=submit]");
  const [r] = await waitOp(p, "issue_token");
  assert.equal(r.ttl_secs, null);
  assert.deepEqual(r.rules, []);
});

test("Issue a token from the panel preselects the key", async (p) => {
  await p.click("tr[data-name=github]");
  await p.click("#detail-col >> text=Issue a token");
  await settle(p);
  assert.equal(await p.getAttribute("#sheet .chip-toggle >> text=github", "aria-pressed"), "true");
});

test(
  "a key's panel lists a token for every API key",
  async (p) => {
    await p.click("tr[data-name=github]");
    const lines = p.locator("#detail-col .token-line");
    assert.equal(await lines.count(), 1);
    assert.match(await lines.textContent(), /every-key/);
    assert.equal(await p.locator("#detail-col >> text=Issue a token").count(), 0);
  },
  {
    init: `window.__mock.tokens.push({ id: "tok_77", label: "every-key", hash: "x",
      scopes: ["*"], created_at: 1, expires_at: null });`,
  },
);

test("who has access: Revoke sends the right request per row", async (p) => {
  await p.click('.nav-item[title="Agent access"]');
  await settle(p);
  const rows = p.locator(".access-row:not(.agent-row, .is-group)");
  assert.equal(await rows.count(), 2);
  assert.match(
    await rows.nth(1).textContent(),
    /may run the same command with db-prod.*Until Lock/,
  );
  await rows.nth(0).locator("text=Revoke").click();
  assert.deepEqual(await waitOp(p, "revoke_token"), [{ op: "revoke_token", id: "tok_1a2b3c4d" }]);
  await settle(p);
  await p.locator(".access-row:not(.agent-row, .is-group)").nth(1).locator("text=Revoke").click();
  assert.deepEqual(await waitOp(p, "revoke_approval"), [
    { op: "revoke_approval", id: "grant_9c1d" },
  ]);
});

test("Add while the edit sheet is open gives a working form", async (p) => {
  await p.click("tr[data-name=openai]");
  await p.click("#detail-col >> text=Edit");
  // The overlay covers the button, but a keyboard user can still reach it with Tab.
  await p.evaluate(() => document.querySelector("#new-secret")?.click());
  assert.equal(await p.textContent("#sheet-title"), "Add a secret");
  await p.fill("#f-name", "wifi");
  await p.fill("#f-value", "hunter2");
  await p.click("#sheet button[type=submit]");
  const [r] = await waitOp(p, "put_secret");
  assert.equal(r.name, "wifi");
});

test(
  "a reopened review waits its own 0.8 s",
  async (p) => {
    await p.click('.nav-item[title="Agent access"]');
    await settle(p);
    await p.click(".queue-row >> text=Review");
    await p.waitForTimeout(300);
    await p.keyboard.press("Escape");
    await p.click(".queue-row >> text=Review");
    await p.waitForTimeout(600);
    assert.equal(await p.isDisabled("#approval .gm-sheet-foot .btn-primary"), true);
    await p.waitForTimeout(400);
    assert.equal(await p.isDisabled("#approval .gm-sheet-foot .btn-primary"), false);
  },
  { init: queuedInit },
);

test("search: Recently used first, arrows pick, ⌘↵ opens", async (p) => {
  await p.click('.nav-item[title="Search"]');
  assert.equal(await p.textContent(".palette-group"), "Recently used");
  assert.equal(await p.textContent("#palette-0 .palette-name"), "openai");
  await p.keyboard.press("ArrowDown");
  await p.keyboard.press("Enter");
  assert.deepEqual(await waitCall(p, "copy_secret"), [{ name: "anthropic" }]);
  await settle(p);
  assert.equal((await calls(p, "hide_window")).length, 0);
  await p.click('.nav-item[title="Search"]');
  await p.keyboard.type("db");
  await p.keyboard.press("Meta+Enter");
  await settle(p);
  assert.equal(await p.isHidden("#palette"), true);
  assert.equal(await p.textContent("#detail-col h2"), "db-prod");
});

test("Needs attention closes, and comes back only for something new", async (p) => {
  assert.equal(await p.locator(".attention-card").count(), 1);
  await p.click(".attention-card [aria-label=Dismiss]");
  assert.equal(await p.locator(".attention-card").count(), 0);
  await emit(p, "gmgo://vault-changed", null);
  await settle(p);
  assert.equal(await p.locator(".attention-card").count(), 0);
  await p.evaluate(() => {
    window.__mock.secrets.push({
      name: "stripe-old",
      kind: { type: "env" },
      expires_at: Math.floor(Date.now() / 1000) + 3 * 86400,
      created_at: 1,
      updated_at: 1,
    });
    window.__emit("gmgo://vault-changed");
  });
  await settle(p);
  const text = await p.textContent(".attention-card");
  assert.match(text, /stripe-old/);
  assert.doesNotMatch(text, /github/);
  await p.click('.nav-item[title="Notifications"]');
  await settle(p);
  assert.match(await p.textContent("#alerts-page"), /github expired/);
});

test(
  "Notifications gathers requests, expiring keys and backups",
  async (p) => {
    await p.click('.nav-item[title="Notifications"]');
    await settle(p);
    const rows = p.locator("#alerts-page .notice-row");
    assert.equal(await rows.count(), 4);
    assert.equal(await p.textContent('.nav-item[title="Notifications"] .gm-count'), "4");
    assert.match(await rows.nth(0).textContent(), /claude.*npm run migrate/);
    await rows.nth(0).locator("text=Review").click();
    assert.match(await p.textContent("#ap-title"), /npm run migrate/);
    await p.keyboard.press("Escape");
    // Two groups: what needs you, then what is only worth tidying.
    assert.deepEqual(await p.locator("#alerts-page .gm-section-head h3").allTextContents(), [
      "Needs you3",
      "Tidy up1",
    ]);
    // One action a row; a click elsewhere on it opens the key.
    const github = p.locator("#alerts-page .notice-row", { hasText: "github expired" });
    assert.deepEqual(await github.locator(".actions button").allTextContents(), ["Renew"]);
    assert.equal(await github.getByRole("button", { name: "Remind me later" }).count(), 0);
    await github.locator(".notice-text").click();
    await settle(p);
    assert.equal(await p.isVisible("#view-secrets"), true);
    assert.equal(await p.textContent("#detail-col h2"), "github");
  },
  { init: queuedInit },
);

test(
  "Tidy up names two keys with one value, and a key nobody used in 90 days",
  async (p) => {
    await p.click('.nav-item[title="Notifications"]');
    await settle(p);
    const tidy = p.locator("#alerts-page section", {
      has: p.locator("h3", { hasText: "Tidy up" }),
    });
    const same = tidy.locator(".notice-row", { hasText: "hold the same value" });
    // The one used last is kept; the other is the one to delete.
    assert.match(await same.textContent(), /openai and stripe hold the same value/);
    assert.match(await same.textContent(), /stripe never used/);
    const unused = tidy.locator(".notice-row", { hasText: "hasn't been used" });
    assert.match(await unused.textContent(), /github hasn't been used in \d+ days/);
    // Delete asks in the row first.
    await same.getByRole("button", { name: "Delete stripe…" }).click();
    assert.equal((await ops(p, "remove_secret")).length, 0);
    await same.locator("text=/^Delete$/").click();
    assert.deepEqual(await waitOp(p, "remove_secret"), [{ op: "remove_secret", name: "stripe" }]);
    // The × puts one off.
    await unused.getByRole("button", { name: "Remind me later" }).click();
    assert.equal(
      await p.locator("#alerts-page .notice-row", { hasText: "hasn't been used" }).count(),
      0,
    );
  },
  {
    init: `window.__sameValues = [["openai", "stripe"]];
      window.__mock.secrets.find((s) => s.name === "github").created_at = ${now} - 200 * 86400;`,
  },
);

test("an Always approval says since when", async (p) => {
  await p.click('.nav-item[title="Agent access"]');
  const left = 'section.gm-section:has(h3:text-is("Who has access")) .access-since';
  assert.match(await p.textContent(left), /^Until Locksince today$/);
});

test("the Notifications count is a badge until opened, then a plain count", async (p) => {
  const count = '.nav-item[title="Notifications"] .gm-count';
  const isNew = () =>
    p.evaluate((c) => document.querySelector(c).classList.contains("is-new"), count);
  assert.equal(await isNew(), true);
  await p.click('.nav-item[title="Notifications"]');
  await settle(p);
  assert.equal(await isNew(), false, "not new while open");
  await p.click('.nav-item[title="All secrets"]');
  assert.equal(await isNew(), false, "seen stays seen");
  assert.equal(await p.textContent(count), "3", "the count stays until each is dealt with");
  // Something it hasn't seen (here: forgetting what it saw) makes a badge again.
  await p.evaluate(() => localStorage.removeItem("gmgo.seen-notices"));
  await p.click('.nav-item[title="Activity"]');
  assert.equal(await isNew(), true);
});

test("no backup: Later hides the notice for a week, Settings keeps a dot", async (p) => {
  await p.click('.nav-item[title="Notifications"]');
  await settle(p);
  const backup = p.locator("#alerts-page .notice-row", { hasText: "aren't in a backup" });
  assert.equal(await backup.count(), 1);
  assert.equal(await p.textContent('.nav-item[title="Notifications"] .gm-count'), "3");
  await backup.getByRole("button", { name: "Later" }).click();
  assert.equal(await backup.count(), 0);
  assert.equal(await p.textContent('.nav-item[title="Notifications"] .gm-count'), "2");
  assert.equal(await p.getAttribute("#settings-button .gm-dot", "aria-label"), "Never backed up");
  const until = Number(await p.evaluate(() => localStorage.getItem("gmgo.backup-later")));
  const days = (until - Date.now() / 1000) / 86400;
  assert.ok(days > 6.9 && days <= 7, `later for ${days} days`);
});

test("closing Needs attention keeps the backup reminder in Notifications", async (p) => {
  await p.click(".attention-card .card-dismiss");
  assert.equal(await p.locator(".attention-card").count(), 0);
  await p.click('.nav-item[title="Notifications"]');
  await settle(p);
  assert.match(await p.textContent("#alerts-page"), /aren't in a backup/);
  assert.equal(await p.evaluate(() => localStorage.getItem("gmgo.backup-later")), null);
});

test("Add a secret marks what is required", async (p) => {
  await p.click("#new-secret");
  const tags = await p.$$eval("#sheet .req-tag", (t) =>
    t
      .filter((x) => x instanceof HTMLElement && x.offsetParent !== null)
      .map((x) => x.parentElement?.firstChild?.textContent),
  );
  assert.deepEqual(tags, ["Name", "Value"]);
  await p.click("#sheet button[type=submit]");
  await settle(p);
  assert.equal((await ops(p, "put_secret")).length, 0);
});

test("search ranks name matches before other fields", async (p) => {
  await p.keyboard.press("Meta+k");
  await p.keyboard.type("o");
  assert.equal(await p.textContent("#palette-0 .palette-name"), "openai");
});

test(
  "All secrets is one sidebar row: the types are the list's tabs, and the tab chosen stays",
  async (p) => {
    const rows = () => p.$$eval("tbody tr", (r) => r.map((x) => x.dataset.name));
    assert.equal(await p.locator('.gm-sidebar .nav-item[title="API keys"]').count(), 0);
    assert.equal(await p.locator('.gm-sidebar .nav-item[title="Passwords"]').count(), 0);
    assert.equal(await p.textContent('.nav-item[title="All secrets"] .gm-count'), "5");
    await p.click('#nav-projects .nav-item[title="acme-api"]');
    await p.click("#list-tabs >> text=Passwords");
    await p.click('.nav-item[title="All secrets"]');
    assert.equal(await p.textContent("#list-title"), "Secrets");
    assert.equal(await p.getAttribute("#list-tabs >> text=Passwords", "aria-pressed"), "true");
    assert.deepEqual(await rows(), ["db-prod"]);
    assert.equal(await p.getAttribute('.nav-item[title="All secrets"]', "aria-current"), "page");
  },
  { width: 1280 },
);

test("⌘N opens New secret", async (p) => {
  await p.keyboard.press("Meta+n");
  assert.equal(await p.textContent("#sheet-title"), "Add a secret");
});

test("⌘N from search closes search first", async (p) => {
  await p.keyboard.press("Meta+k");
  await p.keyboard.press("Meta+n");
  assert.equal(await p.isHidden("#palette"), true);
  assert.equal(await p.evaluate(() => document.activeElement?.closest("#sheet") != null), true);
});

test("a save that lands late leaves the next sheet open", async (p) => {
  await p.evaluate(() => (window.__saveDelay = 300));
  await p.click("tr[data-name=openai]");
  await p.click("#detail-col >> text=Edit");
  await p.click("#sheet button[type=submit]");
  await p.keyboard.press("Escape");
  await p.click("#new-secret");
  await p.waitForTimeout(400);
  assert.equal(await p.textContent("#sheet-title"), "Add a secret");
});

test("quick search leaves an open sheet as it was", async (p) => {
  await p.click("tr[data-name=openai]");
  await p.click("#detail-col >> text=Edit");
  await p.fill("#f-note", "half typed");
  await emit(p, "gmgo://quick-search");
  await p.keyboard.press("Escape");
  assert.equal(await p.isHidden("#palette"), true);
  assert.equal(await p.inputValue("#f-note"), "half typed");
});

test(
  "hovering a sidebar row shows its ＋",
  async (p) => {
    await p.hover('.nav-row:has(.nav-item[title="personal"])');
    await p.click('[aria-label="New secret in personal"]');
    assert.equal(await p.textContent("#sheet-title"), "Add a secret");
    assert.equal(await p.textContent("#f-account"), "personal");
    await p.keyboard.press("Escape");
    await p.hover('.nav-row:has(.nav-item[title="Agent access"])');
    await p.click('[aria-label="New token"]');
    assert.equal(await p.textContent("#token-title"), "New token for an agent");
    assert.equal(await p.isVisible("#view-agents"), true);
  },
  { width: 1280 },
);

test("the Add sheet checks a name as it is typed, and a refused save keeps the value", async (p) => {
  await p.click("#new-secret");
  await p.fill("#f-name", "Stripe Live");
  assert.equal(await p.textContent("#f-name-hint"), "Lower-case letters, digits, - and _ only");
  await p.fill("#f-value", "sk_live_dummy");
  await p.click("#sheet button[type=submit]");
  assert.equal((await ops(p, "put_secret")).length, 0, "nothing sent with a bad name");
  await p.fill("#f-name", "stripe-live");
  assert.equal(await p.isHidden("#f-name-hint"), true);
  await p.evaluate(() => (window.__putRefused = "stripe-live already exists"));
  await p.click("#sheet button[type=submit]");
  await waitOp(p, "put_secret");
  await settle(p);
  assert.equal(await p.inputValue("#f-value"), "sk_live_dummy", "no pasting again");
  await p.click("#sheet button[type=submit]");
  await waitOp(p, "put_secret", 2);
  await settle(p);
  assert.equal(await p.locator("#sheet .gm-sheet").count(), 0);
});

test(
  "a key's panel lists its agents' tokens to revoke, and issues none",
  async (p) => {
    // An agent's token for it, at the address the agent gave: listed, with Revoke.
    await p.click("tr[data-name=stripe]");
    const section = p.locator('#detail-col .gm-section:has(h3:text-is("Agent access"))');
    assert.match(await section.textContent(), /claude/);
    assert.equal(await section.getByRole("button", { name: "Revoke" }).count(), 1);
    assert.equal(await section.getByRole("button", { name: "Issue a token" }).count(), 0);
  },
  {
    init: `window.__mock.secrets.find((s) => s.name === "stripe").kind.upstream = "";
      Object.assign(window.__mock.tokens[0], {
        scopes: ["stripe"],
        address: { secret: "stripe", config: { upstream: "https://api.stripe.com" } },
      });`,
  },
);
test(
  "a swapped key shows as the key given, for the one asked",
  async (p) => {
    await p.click('.nav-item[title="Agent access"]');
    const section = 'section.gm-section:has(h3:text-is("Who has access"))';
    const rows = p.locator(`${section} .access-row:not(.is-group) .access-what`);
    assert.match(await rows.nth(0).textContent(), /^can call openai-work for openai, anthropic/);
    assert.match(await rows.nth(1).textContent(), /db-prod-replica for db-prod/);
  },
  {
    init: `Object.assign(window.__mock.tokens[0], { scopes: ["openai-work", "anthropic"], aliases: { openai: "openai-work" } });
      window.__mock.grants[0].swap = { "db-prod": "db-prod-replica" };`,
  },
);

test("Who has access puts a token and approvals under their agent, and End all ends them", async (p) => {
  await p.click('.nav-item[title="Agent access"]');
  const section = 'section.gm-section:has(h3:text-is("Who has access"))';
  // The agent is named once, on its group: not on each row.
  assert.deepEqual(
    await p.locator(`${section} .access-row.is-group .access-who`).allTextContents(),
    ["claude"],
  );
  const rows = p.locator(`${section} .access-row:not(.is-group)`);
  assert.deepEqual(await rows.locator(".access-who").allTextContents(), ["", ""]);
  assert.match(
    await rows.nth(0).locator(".access-what").textContent(),
    /^can call openai, anthropic/,
  );
  assert.match(
    await rows.nth(0).locator(".access-who").getAttribute("title"),
    /^Token claude-code/,
  );
  await p.click(`${section} .is-group >> text=End all`);
  assert.deepEqual(await waitOp(p, "end_agent_access"), [
    { op: "end_agent_access", agent: "claude" },
  ]);
  await p.waitForSelector(`${section} >> text=No agent has access right now.`);
  assert.match(await p.textContent("#toast"), /Ended claude's 1 token and 1 approval/);
});

test(
  "a few new secrets wait a week for a backup reminder; ten show it at once",
  async (p) => {
    const notice = () => p.locator("#alerts-page .notice-row", { hasText: "in a backup" });
    await p.click('.nav-item[title="Notifications"]');
    await settle(p);
    assert.equal(await notice().count(), 0, "two keys added today: not yet");
    assert.equal(
      await p.getAttribute("#settings-button .gm-dot", "aria-label"),
      "Never backed up",
      "the sidebar still marks it",
    );
    await p.evaluate(() => {
      const now = Math.floor(Date.now() / 1000);
      for (let i = 0; i < 8; i++)
        window.__mock.secrets.push({
          ...window.__mock.secrets[0],
          name: `bulk-${i}`,
          created_at: now - 60,
          updated_at: now - 60,
        });
      window.__state.unbacked = 10;
      window.__emit("gmgo://vault-changed");
    });
    await settle(p);
    await p.click('.nav-item[title="Activity"]');
    await p.click('.nav-item[title="Notifications"]');
    await settle(p);
    assert.match(await notice().textContent(), /10 secrets aren't in a backup/);
  },
  {
    init: `const now = Math.floor(Date.now() / 1000);
      window.__mock.secrets.splice(2);
      for (const s of window.__mock.secrets) { s.created_at = now - 3600; s.updated_at = now - 3600; }
      window.__state.unbacked = 2;`,
  },
);

test(
  "a remembered address shows where it lets the agent send the key",
  async (p) => {
    await p.click('.nav-item[title="Agent access"]');
    const rows = await p
      .locator('section.gm-section:has(h3:text-is("Who has access")) .access-what')
      .allTextContents();
    assert.ok(
      rows.some((r) => r === "may get tokens for stripe at api.stripe.com"),
      rows.join(" | "),
    );
  },
  {
    init: `Object.assign(window.__mock.grants[0], {
      action: "issue_token_to", secrets: ["stripe"], address: "https://api.stripe.com/v1",
    });`,
  },
);

test("no screen or sheet shows a system select, checkbox or radio", async (p) => {
  await p.click("tr[data-name=openai]");
  await noSystemControls(p, "Secrets and a secret's panel");
  await p.click("#detail-col >> text=Edit");
  await noSystemControls(p, "the Edit sheet");
  await p.keyboard.press("Escape");
  await p.click("#new-secret");
  await noSystemControls(p, "the Add sheet");
  await p.keyboard.press("Escape");
  await p.click("#import-project");
  await p.click("#import-choose");
  await waitCall(p, "scan_env_folders");
  await settle(p);
  await noSystemControls(p, "the import sheet");
  await p.click("#sheet >> text=Cancel");
  for (const view of ["Agent access", "Activity", "Notifications"]) {
    await p.click(`.nav-item[title="${view}"]`);
    await settle(p);
    await noSystemControls(p, view);
  }
  await p.click("#settings-button");
  await settle(p);
  await noSystemControls(p, "Settings");
  await p.click("#import-pick");
  await p.waitForSelector("#import-form");
  await noSystemControls(p, "the Restore sheet");
  await p.keyboard.press("Escape");
  await p.click('.nav-item[title="Agent access"]');
  await p.click("#new-token");
  await noSystemControls(p, "the New token sheet");
  await p.keyboard.press("Escape");
  // By a chip in a secret's panel: the compact sidebar has no project rows.
  await p.click('.nav-item[title="All secrets"]');
  await p.click("tr[data-name=openai]");
  await p.click('#detail-col .chip.is-project:has-text("gmgo") >> span');
  await p.click("#project-edit");
  await noSystemControls(p, "the Edit project sheet");
  await p.keyboard.press("Escape");
  await emit(p, "gmgo://approval-request", tokenReq);
  await p.waitForSelector("#approval .gm-sheet");
  await noSystemControls(p, "the approval sheet");
});

test("a revealed value shows whole, however long; Reveal and Hide are eye buttons", async (p) => {
  const url =
    "postgres://app_user:example-password@db-prod.internal.example.com:5432/app_production" +
    "?sslmode=require&application_name=api-server&connect_timeout=10";
  await p.evaluate((v) => (window.__revealValue = v), url);
  await p.click("tr[data-name=db-prod]");
  assert.equal(await p.textContent("#detail-col [aria-label=Reveal]"), "");
  await p.click("#detail-col [aria-label=Reveal]");
  await p.waitForSelector("#detail-col .gm-value.is-revealed");
  const code = "#detail-col .gm-value code";
  assert.equal(await p.textContent(code), url);
  const cut = await p.$eval(code, (c) => c.scrollWidth > c.clientWidth + 1);
  assert.equal(cut, false, "nothing is cut off");
  const lines = await p.$eval(code, (c) => Math.round(c.clientHeight / 20));
  assert.ok(lines > 1, `wrapped over ${lines} lines`);
  await p.click("#detail-col [aria-label=Hide]");
  assert.equal(await p.locator("#detail-col .gm-value.is-revealed").count(), 0);
});

test(
  "switching secrets never flashes an empty Activity",
  async (p) => {
    const activity = () => p.textContent('#detail-col .gm-section:has(h3:text-is("Activity"))');
    await p.click("tr[data-name=openai]");
    await settle(p);
    await p.evaluate(() => (window.__auditDelay = 400));
    await p.click('.gm-row:has(.gm-row-name:text-is("anthropic"))');
    assert.doesNotMatch(await activity(), /Nothing yet/, "loading, not empty");
    await p.waitForFunction(() =>
      document.querySelector("#detail-col .gm-events, #detail-col .gm-feed"),
    );
    // Back to one seen before: its last answer shows at once, while a fresh one loads.
    await p.click('.gm-row:has(.gm-row-name:text-is("openai"))');
    assert.match(await activity(), /claude-code|codex|You/);
    assert.doesNotMatch(await activity(), /Nothing yet/);
  },
  // Wide enough for the list beside the panel, as a Mac window is.
  { width: 1280 },
);

test("Import from project sits under New secret and opens the import", async (p) => {
  const top = await p.$$eval("#nav-top > *", (n) => n.map((x) => x.id || x.textContent?.trim()));
  assert.deepEqual(top.slice(0, 2), ["new-secret", "import-project"]);
  await p.click('.nav-item[title="Activity"]');
  await p.click("#import-project");
  assert.equal(await p.textContent("#import-title"), "Import from project");
  assert.equal(await p.textContent("#import-choose"), "Choose project folders…");
});

test("New secret opens Add a secret with no account, from another view", async (p) => {
  await p.click('.nav-item[title="Activity"]');
  await p.click("#new-secret");
  assert.equal(await p.textContent("#sheet-title"), "Add a secret");
  assert.equal(await p.textContent("#f-account"), "None");
});

test(
  "an empty vault: Set up gmgo offers the first secret, then the empty state does",
  async (p) => {
    // The mock's agents are connected already, so only the first step is left.
    assert.match(await p.textContent("#setup-card"), /Set up gmgo\s*1 of 2/);
    assert.equal(await p.locator(".empty-action").count(), 0, "step 1 says it already");
    // The card is only on All: another tab still says it is empty.
    await p.click("#list-body >> text=API keys");
    assert.equal(await p.locator("#setup-card").count(), 0);
    assert.equal(await p.locator("#list-body .empty").count(), 1);
    await p.click("#list-body >> text=All");
    await p.click("#setup-card >> text=New secret");
    assert.equal(await p.textContent("#sheet-title"), "Add a secret");
    await p.keyboard.press("Escape");
    // Closed, it stays closed, and the empty state offers the first secret instead.
    await p.click("#setup-card .card-dismiss");
    await emit(p, "gmgo://vault-changed");
    await settle(p);
    assert.equal(await p.locator("#setup-card").count(), 0);
    await p.click(".empty-action");
    assert.equal(await p.textContent("#sheet-title"), "Add a secret");
  },
  { init: "window.__mock.secrets.splice(0);" },
);

test(
  "Set up gmgo: done steps check off, the next one is primary, and it goes when both are done",
  async (p) => {
    const card = "#setup-card";
    assert.match(await p.textContent(card), /1 of 2/);
    assert.match(await p.textContent(card), /Gemini CLI and Cursor don't know gmgo yet/);
    assert.equal(await p.locator(`${card} .step-row.is-done`).count(), 1);
    assert.equal(await p.locator(`${card} .btn-primary`).textContent(), "Connect");
    // Needs attention doesn't say it a second time.
    assert.doesNotMatch((await p.locator(".attention-card").textContent()) || "", /know gmgo/);
    await p.locator(card).getByRole("button", { name: "Connect", exact: true }).click();
    assert.deepEqual(await waitCall(p, "agent_connect", 2), [{ id: "gemini" }, { id: "cursor" }]);
    await settle(p);
    assert.equal(await p.locator(card).count(), 0);
  },
  {
    init: `window.__agents.agents.push(
      { id: "gemini", name: "Gemini CLI", connected: false, outdated: false, problem: null },
      { id: "cursor", name: "Cursor", connected: false, outdated: false, problem: null });`,
  },
);

test(
  "the compact New secret button has its ＋ in the centre",
  async (p) => {
    const off = await p.evaluate(() => {
      const b = document.getElementById("new-secret")?.getBoundingClientRect();
      const i = document.querySelector("#new-secret svg")?.getBoundingClientRect();
      if (!b || !i) return null;
      return [i.x + i.width / 2 - (b.x + b.width / 2), i.y + i.height / 2 - (b.y + b.height / 2)];
    });
    assert.deepEqual(off, [0, 0]);
  },
  { width: 760 },
);

// No width: it runs at both, the rail's round buttons included.
test("the two add buttons sit 8px apart, and 8px above Search", async (p) => {
  const gaps = await p.evaluate(() => {
    const r = (s) => document.querySelector(s).getBoundingClientRect();
    const n = r("#new-secret");
    const i = r("#import-project");
    const s = r('.nav-item[title="Search"]');
    return [Math.round(i.top - n.bottom), Math.round(s.top - i.bottom)];
  });
  assert.deepEqual(gaps, [8, 8]);
});

test(
  "hover swaps a row's count for its ＋ only where there is a ＋",
  async (p) => {
    const opacity = (sel) => p.$eval(sel, (n) => Number(getComputedStyle(n).opacity));
    const all = '.nav-item[title="All secrets"]';
    await p.hover(all);
    await p.waitForTimeout(200);
    assert.equal(await opacity(`${all} .gm-count`), 1);
    const row = '.nav-row:has(.nav-item[title="personal"])';
    await p.hover(row);
    await p.waitForTimeout(200);
    assert.equal(await opacity(`${row} .gm-count`), 0);
    assert.equal(await opacity(`${row} .nav-actions`), 1);
  },
  { width: 1280 },
);

// After set-up: Needs attention, not Set up gmgo, speaks for these agents.
const agentsInit = `window.__agents.agents.push(
  { id: "gemini", name: "Gemini CLI", connected: false, outdated: false, problem: null },
  { id: "cursor", name: "Cursor", connected: false, outdated: false, problem: null },
);
localStorage.setItem("gmgo.setup-done", "1");`;

test(
  "agents that don't know gmgo: one notice, then Connect on Agent access",
  async (p) => {
    assert.match(
      await p.textContent(".attention-card"),
      /Gemini CLI and Cursor don't know gmgo yet/,
    );
    await p.click('.nav-item[title="Agent access"]');
    await settle(p);
    const row = (id) => p.locator(`.agent-row[data-agent=${id}]`);
    assert.equal(await p.locator(".agent-row").count(), 4);
    assert.match(await row("claude-code").textContent(), /Connected/);
    assert.match(await row("gemini").textContent(), /Not connected/);
    await row("gemini").getByRole("button", { name: "Connect", exact: true }).click();
    assert.deepEqual(await waitCall(p, "agent_connect"), [{ id: "gemini" }]);
    await settle(p);
    assert.match(await row("gemini").textContent(), /Connected/);
    assert.match(await p.textContent("#toast"), /Gemini CLI is connected/);
    // The toast goes; the row keeps saying it, since a session already running doesn't know gmgo.
    assert.match(await row("gemini").textContent(), /Restart it to use gmgo/);
    assert.doesNotMatch(await row("claude-code").textContent(), /Restart/);
    // One left, so no Connect all; the notice names only Cursor.
    assert.equal(await p.locator("#connect-all").count(), 0);
    await p.click('.nav-item[title="Notifications"]');
    await settle(p);
    assert.match(await p.textContent("#alerts-page"), /Cursor doesn't know gmgo yet/);
    await p
      .locator("#alerts-page .notice-row", { hasText: "Cursor" })
      .getByRole("button", { name: "Connect", exact: true })
      .click();
    assert.deepEqual(await waitCall(p, "agent_connect", 2), [{ id: "gemini" }, { id: "cursor" }]);
    await settle(p);
    assert.doesNotMatch(await p.textContent("#alerts-page"), /know gmgo/);
  },
  { init: agentsInit },
);

test(
  "Connect all, and a failure names the agent",
  async (p) => {
    await p.click('.nav-item[title="Agent access"]');
    await settle(p);
    await p.evaluate(() => {
      window.__agentError = "`gemini mcp add` failed: no permission";
    });
    await p.click("#connect-all");
    assert.equal((await waitCall(p, "agent_connect", 2)).length, 2);
    await settle(p);
    assert.match(await p.textContent("#toast"), /Cursor: `gemini mcp add` failed/);
    assert.match(await p.textContent(".agent-row[data-agent=gemini]"), /Not connected/);
  },
  { init: agentsInit },
);

test(
  "Connect all pressed twice connects each agent once",
  async (p) => {
    await p.evaluate(() => (window.__connectDelay = 100));
    await p.click('.nav-item[title="Agent access"]');
    await settle(p);
    await p.dblclick("#connect-all");
    await waitCall(p, "agent_connect", 2);
    await p.waitForTimeout(300);
    assert.equal((await calls(p, "agent_connect")).length, 2);
  },
  { init: agentsInit },
);

test("another agent: what to add, ready to copy", async (p) => {
  await p.click('.nav-item[title="Agent access"]');
  await settle(p);
  assert.doesNotMatch(await p.textContent("body"), /know gmgo yet/, "every agent is connected");
  assert.equal(await p.isHidden(".other-agent"), true);
  await p.click("text=Another agent?");
  assert.equal(
    await p.textContent(".other-agent .code-block"),
    '"gmgo": { "command": "/Users/me/.cargo/bin/gmgo", "args": ["mcp"] }',
  );
  assert.match(
    await p.textContent(".other-agent"),
    /Command \/Users\/me\/.cargo\/bin\/gmgo, argument mcp/,
  );
  // The copy icon sits in the code block's corner, not as a button under it.
  const code = await p.locator(".other-agent .code-block").boundingBox();
  const copy = await p.locator(".other-agent .code-copy").boundingBox();
  assert.ok(copy.x > code.x && copy.x + copy.width <= code.x + code.width, "inside, at the right");
  assert.ok(copy.y >= code.y && copy.y + copy.height <= code.y + code.height, "inside the block");
  assert.equal(await p.locator(".other-agent button", { hasText: "Copy" }).count(), 0);
  // Still open after the page refreshes itself.
  await emit(p, "gmgo://vault-changed");
  await settle(p);
  assert.equal(await p.isVisible(".other-agent"), true);
});

test(
  "without the gmgo command, Agent access says how to install it",
  async (p) => {
    await p.click('.nav-item[title="Agent access"]');
    await settle(p);
    assert.match(await p.textContent("#local-agents"), /Install the gmgo command/);
    assert.equal(await p.locator(".agent-row").count(), 0);
  },
  {
    init: `window.__agents = { gmgo: null, agents: [], manual: null, manual_words: null,
      problem: "Install the gmgo command to connect agents:", fix: "cargo install --path crates/gmgo-cli" };`,
  },
);

test(
  "without the gmgo command, Set up gmgo stays and says why",
  async (p) => {
    assert.match(await p.textContent("#setup-card"), /1 of 2/);
    assert.match(await p.textContent("#setup-card"), /Install the gmgo command/);
    assert.equal(await p.evaluate(() => localStorage.getItem("gmgo.setup-done")), null);
    await p.click("#setup-card >> text=Show how");
    assert.equal(await p.isVisible("#view-agents"), true);
  },
  {
    init: `window.__agents = { gmgo: null, agents: [], manual: null, manual_words: null,
      problem: "Install the gmgo command to connect agents:", fix: "cargo install --path crates/gmgo-cli" };`,
  },
);

test(
  "an agent set up for another gmgo offers Update",
  async (p) => {
    assert.match(await p.textContent(".attention-card"), /Codex uses another gmgo/);
    await p.click('.nav-item[title="Agent access"]');
    await settle(p);
    const row = p.locator(".agent-row[data-agent=codex]");
    assert.match(await row.textContent(), /Uses another gmgo/);
    await row.getByRole("button", { name: "Update", exact: true }).click();
    assert.deepEqual(await waitCall(p, "agent_connect"), [{ id: "codex" }]);
  },
  {
    init: `window.__agents.agents[1].outdated = true;
      const orig = window.__TAURI__.core.invoke;
      window.__TAURI__.core.invoke = async (cmd, args) => {
        const r = await orig(cmd, args);
        if (cmd === "agent_connect") window.__agents.agents[1].outdated = false;
        return r;
      };`,
  },
);

test(
  "run from the disk image, Agent access asks to move the app first",
  async (p) => {
    await p.click('.nav-item[title="Agent access"]');
    await settle(p);
    assert.match(await p.textContent("#local-agents"), /Move gmgo to Applications/);
    assert.equal(await p.locator("#local-agents .code-block").count(), 0);
  },
  {
    init: `window.__agents = { gmgo: null, agents: [], manual: null, manual_words: null,
      problem: "Move gmgo to Applications, then open it from there.", fix: null };`,
  },
);

test(
  "a type tab keeps All secrets marked in the sidebar",
  async (p) => {
    await p.click("#list-tabs >> text=Passwords");
    const current = await p.$$eval(".gm-sidebar .nav-item.active", (a) =>
      a.map((x) => x.getAttribute("title")),
    );
    assert.deepEqual(current, ["All secrets"]);
  },
  { width: 1280 },
);

test(
  "at the default window size the lists scroll, fade while there is more, and the foot is gone",
  async (p) => {
    const m = await p.evaluate(() => {
      const lists = document.querySelector(".gm-sidebar-lists");
      const side = document.querySelector(".gm-sidebar");
      return {
        listsScroll: lists.scrollHeight > lists.clientHeight,
        sideScroll: side.scrollHeight > side.clientHeight,
      };
    });
    assert.equal(m.listsScroll, true);
    assert.equal(m.sideScroll, false);
    assert.equal(await p.isHidden("#sidebar-foot"), true);
    const fades = () => p.$eval(".gm-sidebar-lists", (l) => l.classList.contains("has-more"));
    assert.equal(await fades(), true);
    await p.$eval(".gm-sidebar-lists", (l) => l.scrollTo(0, l.scrollHeight));
    await p.waitForFunction(
      () => !document.querySelector(".gm-sidebar-lists").classList.contains("has-more"),
    );
    await p.click('#nav-accounts .nav-item[title="acme"]');
    assert.equal(await p.textContent("#list-title"), "acme");
  },
  { width: 1200, height: 760 },
);

test(
  "with an update and a copied value showing, the foot fits the default window",
  async (p) => {
    await emit(p, "gmgo://update", { state: "available", version: "0.2.0" });
    await emit(p, "gmgo://clipboard", { name: "openai", clears_at: Date.now() / 1000 + 20 });
    const m = await p.evaluate(() => {
      const side = document.querySelector(".gm-sidebar");
      const bottom = (s) => document.querySelector(s).getBoundingClientRect().bottom;
      return {
        sideScroll: side.scrollHeight > side.clientHeight,
        clip: bottom("#st-clip"),
      };
    });
    assert.equal(m.sideScroll, false);
    assert.ok(m.clip <= 760, `the clipboard line ends at ${m.clip}`);
  },
  { width: 1200, height: 760 },
);

// No width: it runs at both, the rail's round button included.
test("an update: its pill installs, shows the progress, then restarts", async (p) => {
  assert.equal(await p.isHidden("#st-update"), true);
  await emit(p, "gmgo://update", { state: "available", version: "0.2.0" });
  const pill = "#update-button";
  assert.equal(await p.getAttribute(pill, "aria-label"), "Update to 0.2.0");
  await p.click(pill);
  assert.equal((await waitCall(p, "install_update")).length, 1);
  await emit(p, "gmgo://update", { state: "installing", version: "0.2.0", percent: 45 });
  assert.equal(await p.getAttribute(pill, "aria-label"), "Updating… 45%");
  assert.equal(await p.isDisabled(pill), true);
  await emit(p, "gmgo://update", { state: "ready", version: "0.2.0" });
  assert.equal(await p.getAttribute(pill, "aria-label"), "Restart to update");
  assert.equal(await p.getAttribute(pill, "title"), "Restart to update to 0.2.0");
  await p.click(pill);
  assert.equal((await waitCall(p, "restart_to_update")).length, 1);
});

test(
  "an update found before the window opened shows at once",
  async (p) => {
    assert.equal(await p.getAttribute("#update-button", "aria-label"), "Update to 0.2.0");
  },
  { init: 'window.__update = { state: "available", version: "0.2.0" };' },
);

test("a failed install says why and offers the update again", async (p) => {
  await emit(p, "gmgo://update", { state: "available", version: "0.2.0" });
  await p.evaluate(() => {
    window.__installError = "could not install gmgo 0.2.0: the signature did not match";
  });
  await p.click("#update-button");
  await p.waitForSelector("#toast:has-text('signature did not match')");
  assert.equal(await p.isDisabled("#update-button"), false);
});

test("Settings: the update check can be turned off, and run by hand", async (p) => {
  await p.click("#settings-button");
  await settle(p);
  assert.equal(await p.isChecked("#set-updates"), true);
  await p.click('label[for="set-updates"]');
  const [change] = await waitCall(p, "update_settings");
  assert.equal(change.checkUpdates, false);
  await p.click("#check-updates");
  await p.waitForSelector("#toast:has-text('gmgo is up to date')");
  await p.evaluate(() => {
    window.__updateFound = "0.2.0";
  });
  await p.click("#check-updates");
  await p.waitForSelector("#toast:has-text('gmgo 0.2.0 is available')");
  await p.evaluate(() => {
    window.__checkError = "could not check for updates: offline";
  });
  await p.click("#check-updates");
  await p.waitForSelector("#toast:has-text('offline')");
});

test("a note copies at once, without Touch ID, and its icon says so", async (p) => {
  await p.evaluate(() => {
    navigator.clipboard.writeText = async (t) => {
      window.__copied = t;
    };
  });
  await p.click("tr[data-name=openai]");
  await p.click('#detail-col [aria-label="Copy note"]');
  assert.equal(await p.evaluate(() => window.__copied), "main key for side projects");
  assert.equal(await p.getAttribute("#detail-col .note-copy", "title"), "Copied");
  assert.equal((await calls(p, "copy_secret")).length, 0);
});

test(
  "a row in the narrow list shows its status, and no time",
  async (p) => {
    await p.click("tr[data-name=anthropic]");
    const meta = (name) =>
      p.$$eval(`.gm-row:has(.gm-row-name:text-is("${name}")) .gm-row-meta`, (m) =>
        m.map((x) => x.textContent),
      );
    assert.deepEqual(await meta("anthropic"), ["6 days left"]);
    assert.deepEqual(await meta("github"), ["Expired"]);
    assert.deepEqual(await meta("db-prod"), []);
  },
  { width: 1280 },
);
