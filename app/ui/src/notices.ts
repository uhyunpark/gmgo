import { denyQueued } from "./agents";
import { openReview, titleNodes } from "./approval";
import { allowedText, awayCount } from "./away";
import { connectAll, outdated, unconnected } from "./connect";
import { $, button, el, fill, icon, stored, type Child, type IconName } from "./dom";
import { ago, DAY, expiry, nowSecs, plural } from "./format";
import { openLink, select } from "./secrets";
import { registerView, showView } from "./sidebar";
import {
  changed,
  loadQueued,
  needsAttention,
  onChange,
  requesterName,
  state,
  type Expiring,
} from "./state";
import type { Queued } from "./types";

export interface Notice {
  /** Stays the same while the situation does, so a dismissal holds until something changes. */
  key: string;
  icon: IconName;
  tone: "" | "warning" | "critical";
  text: Child;
  sub?: string;
  actions: () => HTMLButtonElement[];
  cls?: string;
}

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
    actions: () => [
      button("Deny", { size: "sm", on: { click: () => denyQueued(q) } }),
      button("Review", {
        size: "sm",
        on: {
          click: () => openReview(q, reviewed),
        },
      }),
    ],
  };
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
    actions: () => [
      ...(s.url
        ? [
            button("Renew", {
              size: "sm",
              icon: "ExternalLink",
              on: { click: () => openLink(s.url ?? "") },
            }),
          ]
        : []),
      button("Open", {
        size: "sm",
        on: {
          click: () => {
            showView("secrets", { filter: { kind: "all", account: null } });
            select(s.name);
          },
        },
      }),
    ],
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
    actions: () => [
      button("Later", { size: "sm", title: "Remind me in a week", on: { click: backupLater } }),
      button("Back up", {
        size: "sm",
        on: { click: () => showView("settings", { section: "backup" }) },
      }),
    ],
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
      actions: () => [button("Connect", { size: "sm", on: { click: connectAll } })],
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
      actions: () => [button("Update", { size: "sm", on: { click: connectAll } })],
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
    actions: () => [button("Review", { size: "sm", on: { click: () => showView("agents") } })],
  };
}

export function notices(): Notice[] {
  const expiring = state.secrets
    .filter(needsAttention)
    .sort((a, b) => a.expires_at - b.expires_at)
    .map(expiryNotice);
  const backup = backupNotice();
  const away = awayNotice();
  return [
    ...(away ? [away] : []),
    ...state.queued.map((q) => queueNotice(q)),
    ...expiring,
    ...agentNotices(),
    ...(backup ? [backup] : []),
  ];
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

export function noticeRow(n: Notice) {
  return el(
    "div",
    { class: `notice-row ${n.cls ?? ""}`.trim() },
    el("span", { class: `notice-icon ${n.tone ? `is-${n.tone}` : ""}`.trim() }, icon(n.icon)),
    el(
      "div",
      { class: "notice-main" },
      el("div", { class: "notice-text" }, n.text),
      n.sub ? el("div", { class: "muted small", text: n.sub }) : null,
    ),
    el("div", { class: "actions" }, n.actions()),
  );
}

function render() {
  const all = notices();
  $("alerts-sub").textContent = all.length ? String(all.length) : "";
  fill(
    $("alerts-page"),
    all.length
      ? el("div", { class: "notice-rows" }, all.map(noticeRow))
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
