import { call } from "./api";
import { $, button, el, errorText, toast, fill } from "./dom";
import { feed, rangeChips, rangeStart, type Range } from "./feed";
import { nowSecs } from "./format";
import { registerView } from "./sidebar";
import type { AuditEntry, VerifyReport } from "./types";

/** The page asks for at most this many entries; past it, the summary says so. */
const CAP = 5000;
/** How many entries the list shows before Show older. */
const PAGE = 50;

let range: Range = "today";
let shown = PAGE;
let entries: AuditEntry[] = [];

function pad(n: number) {
  return String(n).padStart(2, "0");
}
function hourLabel(ts: number) {
  return `${pad(new Date(ts * 1000).getHours())}:00`;
}
function dateLabel(ts: number) {
  return new Date(ts * 1000).toLocaleDateString("en-US", { month: "short", day: "numeric" });
}

/** Where each bar starts: hours for Today, else days (several a bar for a long All). */
function bars(from: number) {
  const now = nowSecs();
  const d = new Date(from * 1000);
  if (range === "today") {
    const n = new Date().getHours() + 1;
    return {
      starts: Array.from({ length: n }, (_, i) =>
        Math.floor(new Date(d.getFullYear(), d.getMonth(), d.getDate(), i).getTime() / 1000),
      ),
      label: hourLabel,
    };
  }
  const day = (i: number) =>
    Math.floor(new Date(d.getFullYear(), d.getMonth(), d.getDate() + i).getTime() / 1000);
  let days = 0;
  while (day(days + 1) <= now) days++;
  days++;
  // A long All keeps to about 30 bars.
  const step = Math.max(1, Math.ceil(days / 30));
  return {
    starts: Array.from({ length: Math.ceil(days / step) }, (_, i) => day(i * step)),
    label: dateLabel,
  };
}

function summary() {
  const oldest = entries.length ? Math.min(...entries.map((e) => e.ts)) : nowSecs();
  const start = rangeStart(range) ?? oldest;
  const { starts, label } = bars(start);
  const calls = new Array<number>(starts.length).fill(0);
  for (const e of entries) {
    if (e.action !== "proxy" || !/^\d{3}$/.test(e.outcome) || e.ts < starts[0]) continue;
    let i = starts.length - 1;
    while (i > 0 && e.ts < starts[i]) i--;
    calls[i]++;
  }
  const total = calls.reduce((a, b) => a + b, 0);
  const denied = entries.filter((e) => e.outcome === "denied").length;
  const copied = entries.filter((e) => e.action === "secret.copy").length;
  const max = Math.max(1, ...calls);
  const peak = calls.indexOf(Math.max(...calls));
  const unit = range === "today" ? "hour" : "day";
  const box = el("div", {
    class: "gm-spark-bars",
    role: "img",
    "aria-label": `Proxy calls per ${unit}, from ${label(starts[0])}; ${calls[peak]} at the ${label(starts[peak])} peak`,
  });
  calls.forEach((v, i) => {
    const bar = el("span", {
      class: i === calls.length - 1 ? "is-now" : null,
      title: `${label(starts[i])} · ${v} ${v === 1 ? "call" : "calls"}`,
    });
    // The CSP allows stylesheets only, so the height is set through CSSOM.
    bar.style.height = `${Math.max(2, Math.round((v / max) * 28))}px`;
    box.append(bar);
  });
  return el(
    "div",
    { class: "gm-activity-sum" },
    el(
      "div",
      {},
      el("span", { class: "gm-stat-label", text: "Proxy calls" }),
      el(
        "div",
        { class: "gm-stat-row" },
        el("span", { class: "gm-stat-value", text: String(total) }),
        box,
      ),
    ),
    el(
      "div",
      {},
      el("span", { class: "gm-stat-label", text: "Denied" }),
      el("span", { class: `gm-stat-value${denied ? " is-critical" : ""}`, text: String(denied) }),
    ),
    el(
      "div",
      {},
      el("span", { class: "gm-stat-label", text: "Copied" }),
      el("span", { class: "gm-stat-value", text: String(copied) }),
    ),
  );
}

const EMPTY: Record<Range, string> = {
  today: "Nothing today.",
  "7d": "Nothing in the last 7 days.",
  "30d": "Nothing in the last 30 days.",
  all: "Nothing yet.",
};

function draw() {
  const newest = [...entries].sort((a, b) => b.ts - a.ts || b.seq - a.seq);
  fill(
    $("activity-page"),
    el(
      "div",
      { class: "activity-head" },
      rangeChips("activity-range", range, async (r) => {
        range = r;
        shown = PAGE;
        await show();
      }),
      // The daemon hands over at most CAP entries: a busy range can go back less far.
      entries.length >= CAP
        ? el("span", { class: "gm-hint", text: `From the latest ${CAP} entries` })
        : null,
    ),
    summary(),
    newest.length ? feed(newest.slice(0, shown)) : el("p", { class: "empty", text: EMPTY[range] }),
    newest.length > shown
      ? el(
          "div",
          { class: "actions" },
          button("Show older", {
            size: "sm",
            id: "activity-page-older",
            on: {
              click: () => {
                shown += PAGE;
                draw();
                document.getElementById("activity-page-older")?.focus();
              },
            },
          }),
        )
      : null,
  );
}

async function show() {
  const since = rangeStart(range);
  try {
    entries = await call<AuditEntry[]>({
      op: "audit_tail",
      limit: CAP,
      ...(since == null ? {} : { since }),
    });
  } catch (e) {
    toast(errorText(e));
    return;
  }
  draw();
}

async function verify() {
  const out = $("activity-verify");
  try {
    const r = await call<VerifyReport>({ op: "audit_verify" });
    out.classList.toggle("ok-text", r.ok);
    out.classList.toggle("error-text", !r.ok);
    out.textContent = r.ok
      ? `Log intact · ${r.entries} entries`
      : `Broken at entry ${r.broken_at}: ${r.reason}`;
  } catch (e) {
    toast(errorText(e));
  }
}

export function initActivity() {
  registerView("activity", show);
  fill(
    $("activity-actions"),
    button("Refresh", { size: "sm", on: { click: show } }),
    button("Verify log", { size: "sm", icon: "ShieldCheck", on: { click: verify } }),
  );
}
