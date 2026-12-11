import { denyQueued } from "./agents";
import { openReview, titleNodes } from "./approval";
import { allowedText, awayCount } from "./away";
import { connectAll, outdated, unconnected } from "./connect";
import { $, button, el, fill, icon, stored, type Child, type IconName } from "./dom";
import { ago, DAY, dayLabel, expiry, nowSecs, plural } from "./format";
import { openLink, removeSecret, select } from "./secrets";
import { registerView, showView } from "./sidebar";
import {
  changed,
  loadDeleted,
  loadQueued,
  needsAttention,
  onChange,
  requesterName,
  secret,
  state,
  type Expiring,
} from "./state";
import type { Queued } from "./types";

export interface Notice {
  /** Stays the same while the situation does, so a dismissal holds until something changes. */
  key: string;
  icon: IconName;
  /** Red: a problem now. Amber: one soon. None: worth tidying. */
  tone: "" | "warning" | "critical";
  /** "needs": a problem or a request; "tidy": worth doing, never urgent. */
  group: "needs" | "tidy";
  text: Child;
  sub?: string;
  /** The one thing to do. */
  action?: () => HTMLButtonElement;
  /** A second choice, shown only where a caller asks for it (a queue's Deny). */
  secondary?: () => HTMLButtonElement;
  /** What a click on the row opens. */
  open?: () => void;
  /** "Remind me later" (the ×). None where putting it off makes no sense. */
  later?: () => void;
  cls?: string;
}

// Put off with the ×: hidden until then, here and on All secrets.
const LATER = "gmgo.later-notices";

function laterMap(): Record<string, number> {
  try {
    const v: unknown = JSON.parse(stored.get(LATER) ?? "{}");
    return v && typeof v === "object" ? (v as Record<string, number>) : {};
  } catch {
    return {};
  }
}

function putOff(key: string, secs: number) {
  const t = nowSecs();
  const kept = Object.fromEntries(Object.entries(laterMap()).filter(([, until]) => until > t));
  kept[key] = t + secs;
  stored.set(LATER, JSON.stringify(kept));
  changed();
}

const putOffUntil = (key: string) => laterMap()[key] ?? 0;

async function reloadQueue() {
  await loadQueued();
  changed();
}

export function queueNotice(q: Queued, reviewed: () => unknown = reloadQueue): Notice {
  const who = requesterName(q.request.requester, "An agent");
  return {
    key: `queue:${q.request.id}`,
    icon: "Clock",
    tone: "warning",
    text: [`${who} · `, ...titleNodes(q.request.title)],
    sub: `Waiting for you · asked ${ago(q.queued_at)}`,
    group: "needs",
    action: () => button("Review", { size: "sm", on: { click: () => openReview(q, reviewed) } }),
    secondary: () => button("Deny", { size: "sm", on: { click: () => denyQueued(q) } }),
    open: () => openReview(q, reviewed),
  };
}

function openSecret(name: string) {
  showView("secrets", { filter: { kind: "all", account: null } });
  select(name);
}

function expiryNotice(s: Expiring): Notice {
  const x = expiry(s.expires_at);
  const expired = x.status === "critical";
  return {
    key: `expiry:${s.name}:${s.expires_at}:${x.status}`,
    icon: expired ? "X" : "TriangleAlert",
    tone: expired ? "critical" : "warning",
    text: expired ? `${s.name} expired` : `${s.name} expires in ${x.text.replace(" left", "")}`,
    sub: expired ? `on ${x.left}` : x.left,
    group: "needs",
    action: () =>
      s.url
        ? button("Renew", {
            size: "sm",
            icon: "ExternalLink",
            on: { click: () => openLink(s.url ?? "") },
          })
        : button("Open", { size: "sm", on: { click: () => openSecret(s.name) } }),
    open: () => openSecret(s.name),
    // Expired is now: nothing to put off.
    later: expired ? undefined : () => putOff(`expiry:${s.name}:${s.expires_at}:${x.status}`, DAY),
  };
}

// A missing backup is a standing risk, not an event: Later hides it everywhere for a week,
// and the sidebar's Settings button keeps a dot meanwhile.
const BACKUP_LATER = "gmgo.backup-later";
const WEEK = 7 * DAY;

function backupLaterUntil() {
  return Number(stored.get(BACKUP_LATER)) || 0;
}

function backupLater() {
  stored.set(BACKUP_LATER, String(nowSecs() + WEEK));
  changed();
}

export function backupMissing(): string | null {
  const st = state.status;
  if (!st || st.secrets === 0) return null;
  if (st.last_backup_at == null) return "Never backed up";
  return st.unbacked_changes ? "Changed since your last backup" : null;
}

// Many secrets at once (a project imported) are worth a backup now; a few wait a week.
const BACKUP_MANY = 10;

function backupNotice(): Notice | null {
  const st = state.status;
  if (!st || !backupMissing() || nowSecs() < backupLaterUntil()) return null;
  const last = st.last_backup_at;
  const never = last == null;
  const waiting = state.secrets.filter((s) => last == null || s.updated_at > last);
  const oldest = Math.min(...waiting.map((s) => s.updated_at));
  if (waiting.length < BACKUP_MANY && !(waiting.length && nowSecs() - oldest >= WEEK)) return null;
  return {
    key: `backup:${st.last_backup_at ?? "never"}`,
    icon: "Archive",
    tone: "",
    text: never
      ? `${plural(st.secrets, "secret")} ${st.secrets === 1 ? "isn't" : "aren't"} in a backup`
      : `${plural(st.unbacked_changes, "secret")} changed since your last backup`,
    sub: never ? undefined : `Last backup ${ago(st.last_backup_at ?? 0)}`,
    group: "tidy",
    action: () =>
      button("Back up", {
        size: "sm",
        on: { click: () => showView("settings", { section: "backup" }) },
      }),
    open: () => showView("settings", { section: "backup" }),
    later: backupLater,
  };
}

export function agentNames(agents: { name: string }[]) {
  if (agents.length === 1) return agents[0].name;
  if (agents.length === 2) return `${agents[0].name} and ${agents[1].name}`;
  return `${agents[0].name} and ${agents.length - 1} more agents`;
}

function agentNotices(): Notice[] {
  const out: Notice[] = [];
  const todo = unconnected();
  if (todo.length)
    out.push({
      key: `agents:${todo
        .map((a) => a.id)
        .sort()
        .join(",")}`,
      icon: "Bot",
      tone: "",
      text: `${agentNames(todo)} ${todo.length === 1 ? "doesn't" : "don't"} know gmgo yet`,
      sub: "Connect so new sessions can ask you for keys",
      group: "needs",
      action: () => button("Connect", { size: "sm", on: { click: connectAll } }),
      open: () => showView("agents"),
      later: () =>
        putOff(
          `agents:${todo
            .map((a) => a.id)
            .sort()
            .join(",")}`,
          7 * DAY,
        ),
    });
  const old = outdated();
  if (old.length)
    out.push({
      key: `agents-old:${old
        .map((a) => a.id)
        .sort()
        .join(",")}`,
      icon: "Bot",
      tone: "warning",
      text: `${agentNames(old)} ${old.length === 1 ? "uses" : "use"} another gmgo`,
      sub: "Update so they reach this one",
      group: "needs",
      action: () => button("Update", { size: "sm", on: { click: connectAll } }),
      open: () => showView("agents"),
    });
  return out;
}

function awayNotice(): Notice | null {
  const n = awayCount();
  if (!n) return null;
  return {
    key: `away:${n}`,
    icon: "Hourglass",
    tone: "",
    text: allowedText(n),
    group: "needs",
    action: () => button("Review", { size: "sm", on: { click: () => showView("agents") } }),
    open: () => showView("agents"),
  };
}

/** Two keys holding one value: the less used one is the one to delete. */
function sameValueNotices(): Notice[] {
  const used = (n: string) => state.lastUsed[n]?.at ?? secret(n)?.created_at ?? 0;
  return state.sameValues.map((names) => {
    const [keep, ...rest] = [...names].sort((a, b) => used(b) - used(a));
    const drop = rest[rest.length - 1];
    const last = state.lastUsed[drop]?.at;
    const key = `same:${names.join(",")}`;
    return {
      key,
      icon: "Layers",
      tone: "",
      group: "tidy",
      text:
        names.length === 2
          ? `${keep} and ${drop} hold the same value`
          : `${names.join(", ")} hold the same value`,
      sub: last ? `${drop} last used ${ago(last)}` : `${drop} never used`,
      action: () => deleteButton(drop),
      open: () => openSecret(drop),
      later: () => putOff(key, 90 * DAY),
    } satisfies Notice;
  });
}

const UNUSED = 90 * DAY;

/** Keys not used in 90 days, or added that long ago and never used. */
function unusedNotices(): Notice[] {
  const t = nowSecs();
  return state.secrets
    .filter((s) => t - (state.lastUsed[s.name]?.at ?? s.created_at) >= UNUSED)
    .map((s) => {
      const since = state.lastUsed[s.name]?.at ?? s.created_at;
      const key = `unused:${s.name}:${since}`;
      return {
        key,
        icon: "History",
        tone: "",
        group: "tidy",
        text: `${s.name} hasn't been used in ${Math.floor((t - since) / DAY)} days`,
        sub: `Added ${dayLabel(s.created_at)}`,
        action: () => deleteButton(s.name, "Delete…"),
        open: () => openSecret(s.name),
        later: () => putOff(key, UNUSED),
      } satisfies Notice;
    });
}

/** Delete, asked first in the row itself; the secret waits in Recently deleted. */
function deleteButton(name: string, label = `Delete ${name}…`) {
  const b = button(label, {
    size: "sm",
    on: {
      click: () => {
        const box = b.parentElement;
        if (!box) return;
        fill(
          box,
          el("span", { class: "muted", text: `Delete ${name}?` }),
          button("Delete", {
            size: "sm",
            class: "is-danger",
            on: {
              click: async () => {
                await removeSecret(name);
                await loadDeleted().catch(() => {});
                changed();
              },
            },
          }),
          button("Keep", { size: "sm", on: { click: changed } }),
        );
      },
    },
  });
  return b;
}

export function notices(): Notice[] {
  const expiring = state.secrets
    .filter(needsAttention)
    .sort((a, b) => a.expires_at - b.expires_at)
    .map(expiryNotice);
  const backup = backupNotice();
  const away = awayNotice();
  const t = nowSecs();
  // Problems first, worst first; then what is only worth tidying.
  return [
    ...state.queued.map((q) => queueNotice(q)),
    ...expiring,
    ...agentNotices(),
    ...(away ? [away] : []),
    ...(backup ? [backup] : []),
    ...sameValueNotices(),
    ...unusedNotices(),
  ].filter((n) => putOffUntil(n.key) <= t);
}

// What the person has seen on Notifications. Something new turns the sidebar's count into a badge.
const SEEN = "gmgo.seen-notices";

function seen(): Set<string> {
  try {
    const v: unknown = JSON.parse(stored.get(SEEN) ?? "[]");
    return new Set(Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);
  } catch {
    return new Set();
  }
}

/** Notices the person hasn't seen; none while Notifications is open. */
export function unseen() {
  if (state.view === "alerts") return 0;
  const s = seen();
  return notices().filter((n) => !s.has(n.key)).length;
}

function markSeen(list: Notice[]) {
  const s = seen();
  if (list.every((n) => s.has(n.key))) return;
  stored.set(SEEN, JSON.stringify([...new Set([...s, ...list.map((n) => n.key)])].slice(-200)));
}

// Dismissals only hide the summary card on All secrets; Notifications lists everything.
const DISMISSED = "gmgo.dismissed-notices";

function dismissed(): Set<string> {
  try {
    const v: unknown = JSON.parse(stored.get(DISMISSED) ?? "[]");
    return new Set(Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);
  } catch {
    return new Set();
  }
}

export function dismiss(keys: string[]) {
  stored.set(DISMISSED, JSON.stringify([...new Set([...dismissed(), ...keys])].slice(-200)));
}

export function undismissed(): Notice[] {
  const d = dismissed();
  return notices().filter((n) => !d.has(n.key));
}

/** One action, then the × that puts it off; its place is kept when there is none, so actions line up. */
export function noticeRow(n: Notice, { secondary = false } = {}) {
  const later = n.later;
  return el(
    "div",
    {
      class: `notice-row${n.open ? " is-openable" : ""} ${n.cls ?? ""}`.trim(),
      on: n.open
        ? {
            click: (e: Event) => {
              // A button in the row does its own thing.
              if ((e.target as Element).closest("button")) return;
              n.open?.();
            },
          }
        : {},
    },
    el("span", { class: `notice-icon ${n.tone ? `is-${n.tone}` : ""}`.trim() }, icon(n.icon)),
    el(
      "div",
      { class: "notice-main" },
      el("div", { class: "notice-text" }, n.text),
      n.sub ? el("div", { class: "muted small", text: n.sub }) : null,
    ),
    el(
      "div",
      { class: "actions" },
      secondary && n.secondary ? n.secondary() : null,
      n.action ? n.action() : null,
    ),
    later
      ? button(null, {
          size: "sm",
          icon: "X",
          class: "notice-later",
          title: "Remind me later",
          "aria-label": "Remind me later",
          on: { click: later },
        })
      : el("span", { class: "notice-later", "aria-hidden": "true" }),
  );
}

function group(title: string, items: Notice[]) {
  if (!items.length) return null;
  return el(
    "section",
    { class: "gm-section" },
    el(
      "div",
      { class: "gm-section-head" },
      el("h3", {}, title, el("span", { class: "gm-count", text: String(items.length) })),
    ),
    el(
      "div",
      { class: "notice-rows" },
      items.map((n) => noticeRow(n)),
    ),
  );
}

function render() {
  const all = notices();
  markSeen(all);
  $("alerts-sub").textContent = all.length ? String(all.length) : "";
  fill(
    $("alerts-page"),
    all.length
      ? [
          group(
            "Needs you",
            all.filter((n) => n.group === "needs"),
          ),
          group(
            "Tidy up",
            all.filter((n) => n.group === "tidy"),
          ),
        ]
      : el("p", { class: "empty", text: "Nothing needs you right now." }),
  );
}

export function initNotices() {
  registerView("alerts", () => {
    loadQueued()
      .then(changed)
      .catch(() => {});
    render();
  });
  onChange(() => {
    if (state.view === "alerts") render();
  });
}
