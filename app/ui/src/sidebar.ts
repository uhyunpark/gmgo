import { call, invoke } from "./api";
import { $, button, el, errorText, icon, toast, fill, type Child, type IconName } from "./dom";
import { clock, duration, mmss, nowSecs, plural } from "./format";
import { openEdit } from "./edit";
import { backupMissing, notices, unseen } from "./notices";
import { openPalette } from "./palette";
import { openTokenSheet } from "./agents";
import { dropImport, openImport } from "./import";
import { hideReveal } from "./secrets";
import { accounts, changed, loadStatus, loadTokens, state, type Filter, type View } from "./state";
import type { LockReport } from "./types";

export interface ViewOptions {
  filter?: Filter;
  scope?: string | null;
  quiet?: boolean;
  /** Settings: the section to scroll to. */
  section?: string;
}

interface NavItem {
  ic?: IconName;
  dot?: number;
  label: string;
  count?: number;
  /** The count holds something the person hasn't seen. */
  fresh?: boolean;
  kbd?: string;
  active?: boolean;
  attention?: string | null;
  add?: { label: string; onClick: () => void } | null;
  onClick: () => void;
}

const onShow: Partial<Record<View, (opts: ViewOptions) => unknown>> = {};
const onLeave: Partial<Record<View, () => void>> = {};

export function registerView(name: View, fn: (opts: ViewOptions) => unknown, leave?: () => void) {
  onShow[name] = fn;
  if (leave) onLeave[name] = leave;
}

export function showView(name: View, opts: ViewOptions = {}) {
  if (state.view !== name) onLeave[state.view]?.();
  state.view = name;
  for (const v of document.querySelectorAll<HTMLElement>(".view"))
    v.hidden = v.id !== `view-${name}`;
  if (name === "secrets" && opts.filter) {
    state.filter = opts.filter;
    state.selected = null;
    hideReveal();
  }
  renderSidebar();
  if (onShow[name]) onShow[name](opts);
}

function hoverAdd(add: NonNullable<NavItem["add"]>) {
  return el(
    "span",
    { class: "nav-actions" },
    button(null, {
      size: "sm",
      icon: "Plus",
      class: "nav-action",
      "aria-label": add.label,
      title: add.label,
      on: { click: add.onClick },
    }),
  );
}

function navItem(item: NavItem) {
  const link = navLink(item);
  return item.add ? el("div", { class: "nav-row" }, link, hoverAdd(item.add)) : link;
}

function navLink({ ic, dot, label, count, fresh, kbd, active, attention, onClick }: NavItem) {
  return el(
    "a",
    {
      href: "#",
      class: `nav-item${active ? " active" : ""}`,
      "aria-current": active ? "page" : null,
      title: label,
      on: {
        click: (e) => {
          e.preventDefault();
          onClick();
        },
      },
    },
    dot ? el("span", { class: `acct-dot is-c${dot}`, "aria-hidden": "true" }) : ic && icon(ic),
    el("span", { class: "gm-nav-label", text: label }),
    count ? el("span", { class: `gm-count${fresh ? " is-new" : ""}`, text: String(count) }) : null,
    kbd ? el("kbd", { class: "gm-nav-kbd", text: kbd }) : null,
    attention
      ? el("span", { class: "gm-dot", role: "img", title: attention, "aria-label": attention })
      : null,
  );
}

const compact = window.matchMedia("(max-width: 900px)");

const focusKey = (n: Element) => n.id || n.getAttribute("aria-label") || n.getAttribute("title");

/** fill(), then focus back on the same row: the sidebar redraws on refreshes a keyboard user doesn't see. */
function refill(nav: HTMLElement, ...children: Child[]) {
  const a = document.activeElement;
  const key = a && nav.contains(a) ? focusKey(a) : null;
  fill(nav, ...children);
  if (!key) return;
  for (const n of nav.querySelectorAll<HTMLElement>("a, button")) {
    if (focusKey(n) === key) return n.focus();
  }
}

function onAllSecrets() {
  const f = state.filter;
  return state.view === "secrets" && f.account == null && !f.project;
}

function topItems(): Child[] {
  const count = notices().length;
  const fresh = unseen();
  return [
    button("New secret", {
      icon: "Plus",
      id: "new-secret",
      class: "new-secret",
      title: "New secret (⌘N)",
      "aria-label": "New secret",
      on: { click: () => openEdit(null) },
    }),
    button("Import from project", {
      icon: "FolderInput",
      id: "import-project",
      class: "import-project",
      title: "Every key in your projects' folders at once",
      "aria-label": "Import from project",
      on: { click: openImport },
    }),
    navItem({ ic: "Search", label: "Search", kbd: "⌘K", onClick: () => openPalette() }),
    navItem({
      ic: "Bell",
      label: "Notifications",
      count,
      fresh: fresh > 0,
      // The compact sidebar has no count: its dot marks only what is new.
      attention: fresh ? `${plural(fresh, "new notification")}` : null,
      active: state.view === "alerts",
      onClick: () => showView("alerts"),
    }),
    navItem({
      ic: "Bot",
      label: "Agent access",
      active: state.view === "agents",
      add: {
        label: "New token",
        onClick: () => {
          showView("agents");
          openTokenSheet();
        },
      },
      onClick: () => showView("agents"),
    }),
    navItem({
      ic: "History",
      label: "Activity",
      active: state.view === "activity",
      onClick: () => showView("activity"),
    }),
    // Only while something waits there: an empty trash is nothing to visit.
    state.deleted.length || state.view === "trash"
      ? navItem({
          ic: "Trash2",
          label: "Recently deleted",
          count: state.deleted.length,
          active: state.view === "trash",
          onClick: () => showView("trash"),
        })
      : null,
  ];
}

function libraryItems(): Child[] {
  // API keys and Passwords are the list's tabs; the tab chosen stays, as it does for a project.
  return [
    navItem({
      ic: "Layers",
      label: "All secrets",
      count: state.secrets.length,
      active: onAllSecrets(),
      onClick: () => showView("secrets", { filter: { kind: state.filter.kind, account: null } }),
    }),
  ];
}

const FOLDED = "gmgo.folded";

function foldedGroups(): Set<string> {
  try {
    return new Set(JSON.parse(localStorage.getItem(FOLDED) || "[]"));
  } catch {
    return new Set();
  }
}

function toggleGroup(group: string) {
  const f = foldedGroups();
  if (!f.delete(group)) f.add(group);
  try {
    localStorage.setItem(FOLDED, JSON.stringify([...f]));
  } catch {}
  renderSidebar();
}

/** A folded group keeps the row being looked at: where you are doesn't leave the sidebar. */
function group(
  name: string,
  title: string,
  rows: { item: HTMLElement; active: boolean }[],
): Child[] {
  const open = !foldedGroups().has(name);
  return [
    el(
      "button",
      {
        type: "button",
        id: `fold-${name}`,
        class: "gm-group-label gm-group-toggle",
        "aria-expanded": String(open),
        on: { click: () => toggleGroup(name) },
      },
      icon(open ? "ChevronDown" : "ChevronRight", { size: 12 }),
      el("span", { text: title }),
      open ? null : el("span", { class: "gm-group-count", text: String(rows.length) }),
    ),
    rows.filter((r) => open || r.active).map((r) => r.item),
  ];
}

function projectItems(): Child[] {
  const onSecrets = state.view === "secrets";
  return group(
    "projects",
    "Projects",
    state.projects.map((p) => {
      const active = onSecrets && state.filter.project?.toLowerCase() === p.name.toLowerCase();
      const item = navItem({
        ic: "Folder",
        label: p.name,
        count: p.secrets,
        // A folder gone: agents there no longer find its keys.
        attention: p.missing.length ? "Folder not found" : null,
        active,
        add: {
          label: `New secret in ${p.name}`,
          onClick: () => openEdit(null, { project: p.name }),
        },
        onClick: () =>
          showView("secrets", {
            filter: { kind: state.filter.kind, account: null, project: p.name },
          }),
      });
      return { item, active };
    }),
  );
}

function accountItems(accts: Map<string, number>): Child[] {
  const onSecrets = state.view === "secrets";
  return group(
    "accounts",
    "Accounts",
    [...accts].map(([name, c]) => {
      const active = onSecrets && state.filter.account === name;
      const item = navItem({
        dot: c,
        label: name,
        count: state.secrets.filter((s) => s.account === name).length,
        active,
        add: { label: `New secret in ${name}`, onClick: () => openEdit(null, { account: name }) },
        onClick: () => showView("secrets", { filter: { kind: state.filter.kind, account: name } }),
      });
      return { item, active };
    }),
  );
}

export function renderSidebar() {
  refill($("nav-top"), ...topItems());
  refill($("nav-library"), ...libraryItems());
  $("nav-projects").hidden = !state.projects.length;
  refill($("nav-projects"), ...projectItems());
  const accts = accounts();
  $("nav-accounts").hidden = !accts.size;
  refill($("nav-accounts"), ...accountItems(accts));
  renderGear();
  fadeLists();
}

const gear = button(null, {
  size: "sm",
  icon: "Settings",
  id: "settings-button",
  class: "brand-button",
  "aria-label": "Settings",
  title: "Settings (⌘,)",
  on: { click: () => showView("settings") },
});
const gearDot = el("span", { class: "gm-dot", role: "img" });

function renderGear() {
  const on = state.view === "settings";
  gear.classList.toggle("is-active", on);
  if (on) gear.setAttribute("aria-current", "page");
  else gear.removeAttribute("aria-current");
  const why = backupMissing();
  gearDot.hidden = !why;
  gearDot.title = why || "";
  gearDot.setAttribute("aria-label", why || "");
}

/** The lists fade out at the bottom while more of them is below: a cut-off row alone doesn't say so. */
function fadeLists() {
  const box = document.querySelector<HTMLElement>(".gm-sidebar-lists");
  if (!box) return;
  box.classList.toggle("has-more", box.scrollTop + box.clientHeight < box.scrollHeight - 1);
}

/** The foot holds only what comes and goes: its line goes with the last of them. */
function renderFoot() {
  $("sidebar-foot").hidden = $("st-update").hidden && $("st-clip").hidden;
}

/** A newer gmgo: one small pill in the foot, the same through download and restart. */
export function renderUpdate() {
  const u = state.update;
  const box = $("st-update");
  box.hidden = u.state === "none";
  renderFoot();
  if (u.state === "none") {
    fill(box);
    return;
  }
  const label =
    u.state === "available"
      ? `Update to ${u.version}`
      : u.state === "ready"
        ? "Restart to update"
        : `Updating…${u.percent == null ? "" : ` ${u.percent}%`}`;
  const go = () =>
    invoke(u.state === "ready" ? "restart_to_update" : "install_update").catch((e) =>
      toast(errorText(e)),
    );
  fill(
    box,
    button(label, {
      size: "sm",
      icon: u.state === "ready" ? "RefreshCw" : "Download",
      id: "update-button",
      class: "update-button",
      "aria-label": label,
      // The rail shows the icon alone: the tooltip says what it does.
      title: u.state === "ready" ? `Restart to update to ${u.version}` : label,
      disabled: u.state === "installing",
      on: { click: go },
    }),
  );
}

/** A dot after the name: green while agents can reach their keys, red when they can't. */
export function renderProxy() {
  const b = state.boot;
  const dot = $("st-proxy");
  dot.classList.toggle("is-running", !!b?.running);
  let text: string;
  if (b?.running) {
    const port = b.proxy_url.split(":").pop();
    const tokens = state.tokens.length ? ` · ${plural(state.tokens.length, "token")}` : "";
    text = `Proxy on :${port}${tokens}`;
  } else {
    text = `Proxy not running: ${b?.error || "the gmgo daemon is not running."}`;
  }
  dot.title = text;
  dot.setAttribute("aria-label", text);
}

const LOCK_TITLE = "Lock: end every agent's access and ask for Touch ID again";

// The lock and the clipboard line are rebuilt only when their state flips; each second only the
// text changes, so a click or keyboard focus on Lock or Clear survives.
const lockLeft = el("span", { class: "num" });
const clipText = el("span", { class: "status-text num" });
let lockShown: string | null = null;
let clipShown: string | null = null;

/** The foot's icon is its line's only control in the compact sidebar; wider, a button says it. */
function besideItsButton() {
  return compact.matches ? {} : { tabindex: "-1", "aria-hidden": "true" };
}

/** "3:59" for hours and minutes left, "9:41" for minutes and seconds under an hour. */
function hmm(secs: number) {
  return secs >= 3600
    ? `${Math.floor(secs / 3600)}:${String(Math.floor((secs % 3600) / 60)).padStart(2, "0")}`
    : mmss(secs);
}

/**
 * One control, as in the menu bar: an open lock and the time left while something is open,
 * which locks on a click. While Allow all is on, an hourglass and its time left: Lock ends it.
 */
export function renderLock() {
  const t = nowSecs();
  const left = state.lock.until ? Math.floor(state.lock.until - t) : 0;
  const allowAll = state.lock.allowAll;
  if (allowAll != null && allowAll <= t) {
    // The daemon ends it on the next status; that redraw brings the away report.
    state.lock.allowAll = null;
    refreshLock();
  }
  const allowLeft = state.lock.allowAll ? state.lock.allowAll - t : 0;
  const unlocked = left > 0 || state.lock.grants > 0;
  if (!unlocked) state.lock.until = null;
  const mode = allowLeft > 0 ? "allow" : unlocked ? "open" : "locked";
  const after = duration(state.settings?.touch_id_secs ?? 600);
  const open = left > 0 ? `Touch ID isn't asked again for ${mmss(left)}` : null;
  const kept = state.lock.grants ? `${plural(state.lock.grants, "approval")} remembered` : null;
  if (mode !== lockShown) {
    lockShown = mode;
    fill(
      $("st-lock"),
      mode === "locked"
        ? el(
            "span",
            { class: "brand-button is-locked", role: "img", "aria-label": "Locked" },
            icon("Lock"),
          )
        : el(
            "button",
            {
              type: "button",
              class: `btn btn-secondary btn-sm brand-button ${mode === "allow" ? "is-allow-all" : "is-unlocked"}`,
              "aria-label": "Lock",
              on: { click: lock },
            },
            icon(mode === "allow" ? "Hourglass" : "LockOpen"),
            lockLeft,
          ),
    );
  }
  const shownLeft = mode === "allow" ? hmm(allowLeft) : left > 0 ? mmss(left) : "";
  lockLeft.textContent = shownLeft;
  lockLeft.hidden = !shownLeft;
  $("st-lock").title =
    mode === "allow"
      ? `All requests allowed until ${clock(state.lock.allowAll ?? 0)}. Lock ends it.`
      : unlocked
        ? [open, kept, LOCK_TITLE].filter(Boolean).join(". ")
        : `Locked. Copy and Reveal ask for Touch ID, then not again for ${after}.`;
}

async function clearClipboard() {
  try {
    await invoke("clear_clipboard");
  } catch (e) {
    toast(errorText(e));
    return;
  }
  setClip(null, null);
}

function renderClip() {
  const line = $("st-clip");
  const c = state.clip;
  const left = c.clearsAt ? c.clearsAt - nowSecs() : 0;
  const shown = !!c.name && left > 0;
  line.hidden = !shown;
  renderFoot();
  if (!shown) {
    clipShown = null;
    return;
  }
  if (clipShown !== c.name) {
    clipShown = c.name;
    fill(
      line,
      el(
        "button",
        {
          type: "button",
          class: "status-icon icon-muted",
          "aria-label": "Clear the clipboard",
          ...besideItsButton(),
          on: { click: clearClipboard },
        },
        icon("Copy"),
      ),
      clipText,
      el(
        "span",
        { class: "gm-aside" },
        button("Clear", { size: "sm", on: { click: clearClipboard } }),
      ),
    );
  }
  clipText.textContent = `${c.name} · ${left}s`;
  line.title = `The clipboard is wiped in ${left}s`;
}

export function tick() {
  renderLock();
  renderClip();
}

export function setClip(name: string | null, clearsAt: number | null) {
  state.clip = { name, clearsAt };
  renderClip();
}

export async function refreshLock() {
  try {
    await loadStatus();
  } catch {
    return;
  }
  renderLock();
  renderSidebar();
  if (state.view === "agents" && onShow.agents) onShow.agents({ quiet: true });
}

/**
 * The app clears the clipboard and a read import on Lock, even one it could not save
 * (that error says so). The window still cleans up when the app wasn't reached at all.
 */
async function lock() {
  try {
    const r = await call<LockReport>({ op: "lock" });
    const ended = [
      r.forgot ? `${plural(r.forgot, "approval")} forgotten` : null,
      r.revoked_tokens ? `${plural(r.revoked_tokens, "token")} ended` : null,
      r.ended_allow_all ? "Allow all ended" : null,
    ].filter(Boolean);
    toast(ended.length ? `Locked: ${ended.join(", ")}` : "Locked — Touch ID will be asked again");
  } catch (e) {
    toast(errorText(e));
    invoke("clear_clipboard").catch(() => {});
  }
  dropImport();
  hideReveal();
  setClip(null, null);
  await loadTokens().catch(() => {});
  await refreshLock();
  changed();
}

export function initSidebar() {
  compact.addEventListener("change", () => {
    lockShown = null;
    clipShown = null;
    renderSidebar();
    tick();
  });
  $("brand-mark").append(icon("Key", { size: 14 }));
  gear.append(gearDot);
  $("st-settings").replaceWith(gear);
  const lists = document.querySelector<HTMLElement>(".gm-sidebar-lists");
  lists?.addEventListener("scroll", fadeLists, { passive: true });
  window.addEventListener("resize", fadeLists);
  renderSidebar();
  renderProxy();
  tick();
}
