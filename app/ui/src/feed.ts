import { el, icon, type IconName } from "./dom";
import { clock, dayLabel, localDay } from "./format";
import { shortActor } from "./state";
import type { AuditEntry } from "./types";

interface Described {
  tile?: string;
  icon: IconName;
  title: HTMLElement[] | string;
  sub: string;
  badge?: [status: string, text: string];
}

/** Who did it. Proxy requests without a valid token carry no actor. */
function who(e: AuditEntry) {
  if (e.actor === "gmgo app") return "You";
  if (e.actor) return shortActor(e.actor);
  return e.action === "proxy" ? "No valid token" : "gmgo";
}

function code(text: string, inSentence = false) {
  return el("code", { class: inSentence ? "inline-code" : null, text, title: text });
}

function describe(e: AuditEntry): Described {
  const d = e.detail || "";
  const status = /^\d{3}$/.test(e.outcome) ? Number(e.outcome) : null;
  switch (e.action) {
    case "proxy":
      if (status != null) {
        return {
          tile: "is-api",
          icon: "Activity",
          title: [code(d)],
          sub: "through the proxy",
          // A badge always means an HTTP status; 429 asks to slow down, not a failure.
          badge: [status < 400 ? "good" : status === 429 ? "warning" : "critical", e.outcome],
        };
      }
      // The tile and the title already say it; a badge would say it a third time.
      return {
        tile: "is-critical",
        icon: e.outcome === "error" ? "TriangleAlert" : "X",
        title: [
          el("span", { text: e.outcome === "error" ? "Upstream error" : "Denied" }),
          code(d, true),
        ],
        sub: "through the proxy",
      };
    case "secret.copy":
      return { icon: "Copy", title: "Copied to the clipboard", sub: "" };
    case "secret.reveal":
      return { icon: "Eye", title: "Value shown", sub: "" };
    case "run.inject":
      return {
        tile: "is-api",
        icon: "Key",
        title: [code(d || "a command")],
        sub: "given to a command",
      };
    case "approval":
      if (e.outcome === "allowed") {
        return { tile: "is-good", icon: "ShieldCheck", title: "Approved", sub: d };
      }
      if (e.outcome === "denied") {
        return { tile: "is-critical", icon: "X", title: "Denied", sub: d };
      }
      return { icon: "Clock", title: `Approval ${e.outcome}`, sub: d };
    case "approval.queue":
      return { icon: "Clock", title: "Waiting for you", sub: d };
    case "agent.end":
      return { icon: "X", title: "Agent's access ended", sub: d };
    case "approval.forget":
      return { icon: "X", title: "Remembered approval forgotten", sub: d };
    case "secret.create":
      return { icon: "Plus", title: "Added", sub: d };
    case "secret.update":
      return { icon: "RefreshCw", title: "Value replaced", sub: d };
    case "secret.info":
      return { icon: "Pencil", title: "Details changed", sub: d };
    case "secret.import":
      return { icon: "Upload", title: "Imported from a project", sub: d };
    case "secret.capture":
      return { tile: "is-api", icon: "Plus", title: "Created by an API call", sub: d };
    case "secret.annotate":
      return { icon: "Tag", title: "Details added by an agent", sub: d };
    case "secret.bind":
      return { icon: "MapPin", title: "A folder uses it", sub: d };
    case "secret.unbind":
      return { icon: "MapPin", title: "A folder no longer uses it", sub: d };
    case "secret.restore":
      return { icon: "RefreshCw", title: "Restored from Recently deleted", sub: d };
    case "secret.purge":
      return { tile: "is-critical", icon: "Trash2", title: "Deleted for good", sub: d };
    case "secret.remove":
      return { tile: "is-critical", icon: "Trash2", title: "Deleted", sub: d };
    case "token.issue":
      return { tile: "is-good", icon: "Key", title: "Token issued", sub: d };
    case "token.revoke":
    case "token.prune":
      return { icon: "X", title: "Token revoked", sub: d };
    case "backup.export":
    case "backup.saved":
      return { icon: "Download", title: "Backed up", sub: d };
    case "backup.import":
      return { icon: "Upload", title: "Restored from a backup", sub: d };
    case "lock":
      return { icon: "Lock", title: "Locked", sub: d };
    case "allow_all": {
      const why = d.replace(/^all_[0-9a-f]+: /, "");
      return e.outcome === "start"
        ? { icon: "Hourglass", title: "Allow all on", sub: why }
        : { icon: "Hourglass", title: "Allow all ended", sub: why };
    }
    case "project.rename":
      return { icon: "Folder", title: "Project renamed", sub: d };
    case "project.delete":
      return { icon: "Folder", title: "Project deleted", sub: d };
    case "project.folder":
      return { icon: "Folder", title: "Project folder changed", sub: d };
    case "settings.change":
      return { icon: "Settings", title: "Settings changed", sub: d };
    case "daemon.start":
      return { icon: "CircleDot", title: "gmgo started", sub: d };
    default:
      return { icon: "History", title: e.action, sub: [e.outcome, d].filter(Boolean).join(" · ") };
  }
}

function sameKind(a: AuditEntry, b: AuditEntry) {
  return (
    a.action === "proxy" &&
    a.action === b.action &&
    a.outcome === b.outcome &&
    a.detail === b.detail &&
    a.actor === b.actor &&
    a.secret === b.secret &&
    localDay(a.ts) === localDay(b.ts)
  );
}

function eventRow(e: AuditEntry, times: number, { showSecret }: { showSecret: boolean }) {
  const x = describe(e);
  const title = Array.isArray(x.title) ? x.title : [el("span", { text: x.title })];
  if (times > 1) title.push(el("span", { class: "gm-times", text: `×${times}` }));
  const sub = [x.sub, showSecret && e.secret && !x.sub.includes(e.secret) ? e.secret : null]
    .filter(Boolean)
    .join(" · ");
  return el(
    "div",
    { class: "gm-event" },
    el("time", { text: clock(e.ts), datetime: new Date(e.ts * 1000).toISOString() }),
    el("span", { class: `gm-tile is-sm ${x.tile || ""}`.trim() }, icon(x.icon, { size: 14 })),
    el(
      "div",
      { class: "gm-event-main" },
      el("div", { class: "gm-event-title" }, title),
      el(
        "div",
        { class: "gm-event-sub" },
        el("b", { text: who(e), title: e.actor || null }),
        sub ? ` · ${sub}` : "",
      ),
    ),
    x.badge ? el("span", { class: `gm-badge is-${x.badge[0]}`, text: x.badge[1] }) : null,
  );
}

export function feed(entries: AuditEntry[], { showSecret = true }: { showSecret?: boolean } = {}) {
  const sorted = [...entries].sort((a, b) => b.ts - a.ts || b.seq - a.seq);
  const out = el("div", { class: "gm-feed" });
  let day: string | null = null;
  let list: HTMLDivElement | null = null;
  for (let i = 0; i < sorted.length; i++) {
    const e = sorted[i];
    let times = 1;
    while (i + 1 < sorted.length && sameKind(e, sorted[i + 1])) {
      times++;
      i++;
    }
    const d = localDay(e.ts);
    if (d !== day) {
      day = d;
      out.append(el("div", { class: "gm-day", text: dayLabel(e.ts) }));
      list = el("div", { class: "gm-events" });
      out.append(list);
    }
    // The first entry always starts a day.
    if (!list) throw new Error("feed: no day group");
    list.append(eventRow(e, times, { showSecret }));
  }
  return out;
}

export type Range = "today" | "7d" | "30d" | "all";
const RANGES: readonly (readonly [Range, string])[] = [
  ["today", "Today"],
  ["7d", "7 days"],
  ["30d", "30 days"],
  ["all", "All"],
];

/** When a range starts: local midnight, today or 6 or 29 days back. All has no start. */
export function rangeStart(r: Range) {
  if (r === "all") return null;
  const back = r === "today" ? 0 : r === "7d" ? 6 : 29;
  const d = new Date();
  return new Date(d.getFullYear(), d.getMonth(), d.getDate() - back).getTime() / 1000;
}

/** Chips that pick a range. After `pick` redraws, focus goes back to the chip pressed. */
export function rangeChips(id: string, current: Range, pick: (r: Range) => Promise<void> | void) {
  return el(
    "div",
    { class: "gm-filters range-chips", id, role: "group", "aria-label": "Period" },
    RANGES.map(([r, label]) =>
      el("button", {
        type: "button",
        class: `btn btn-sm${r === current ? " btn-primary" : ""}`,
        "aria-pressed": String(r === current),
        "data-range": r,
        text: label,
        on: {
          click: async () => {
            await pick(r);
            document.querySelector<HTMLElement>(`#${id} [data-range="${r}"]`)?.focus();
          },
        },
      }),
    ),
  );
}
