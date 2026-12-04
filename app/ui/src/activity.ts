import { call } from "./api";
import { $, button, el, errorText, toast, fill } from "./dom";
import { feed } from "./feed";
import { nowSecs } from "./format";
import { registerView } from "./sidebar";
import type { AuditEntry, VerifyReport } from "./types";

const HOURS = 12;
const LIMIT = 300;

function hourLabel(ts: number) {
  return `${String(new Date(ts * 1000).getHours()).padStart(2, "0")}:00`;
}

function summary(entries: AuditEntry[]) {
  const now = nowSecs();
  const hourStart = now - (now % 3600);
  const from = hourStart - (HOURS - 1) * 3600;
  const recent = entries.filter((e) => e.ts >= from);
  const calls = new Array<number>(HOURS).fill(0);
  for (const e of recent) {
    if (e.action === "proxy" && /^\d{3}$/.test(e.outcome)) {
      calls[Math.min(HOURS - 1, Math.floor((e.ts - from) / 3600))]++;
    }
  }
  const total = calls.reduce((a, b) => a + b, 0);
  const denied = recent.filter((e) => e.outcome === "denied").length;
  const copied = recent.filter((e) => e.action === "secret.copy").length;
  const max = Math.max(1, ...calls);
  const peak = calls.indexOf(Math.max(...calls));
  const bars = el("div", {
    class: "gm-spark-bars",
    role: "img",
    "aria-label": `Proxy calls per hour, ${hourLabel(from)} to now; ${calls[peak]} at the ${hourLabel(from + peak * 3600)} peak`,
  });
  calls.forEach((v, i) => {
    const bar = el("span", {
      class: i === HOURS - 1 ? "is-now" : null,
      title: `${hourLabel(from + i * 3600)} · ${v} ${v === 1 ? "call" : "calls"}`,
    });
    // The CSP allows stylesheets only, so the height is set through CSSOM.
    bar.style.height = `${Math.max(2, Math.round((v / max) * 28))}px`;
    bars.append(bar);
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
        bars,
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

async function show() {
  let entries: AuditEntry[];
  try {
    entries = await call<AuditEntry[]>({ op: "audit_tail", limit: LIMIT });
  } catch (e) {
    toast(errorText(e));
    return;
  }
  fill(
    $("activity-page"),
    el(
      "div",
      { class: "gm-section" },
      el(
        "div",
        { class: "gm-section-head" },
        el("h3", { text: "Last 12 hours" }),
        // The daemon sends the latest entries, not a time span: a busy day can go back less.
        covers(entries)
          ? null
          : el("span", { class: "gm-hint", text: `From the latest ${LIMIT} entries` }),
      ),
      summary(entries),
    ),
    entries.length ? feed(entries) : el("p", { class: "empty", text: "Nothing yet." }),
  );
}

function covers(entries: AuditEntry[]) {
  if (entries.length < LIMIT) return true;
  const oldest = Math.min(...entries.map((e) => e.ts));
  return oldest <= nowSecs() - HOURS * 3600;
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
