import { call } from "./api";
import { button, el, errorText, segmented, toast } from "./dom";
import { clock, plural } from "./format";
import { closeSheet, closeSheetOf, openSheet } from "./sheet";
import { refreshLock } from "./sidebar";
import { changed, state } from "./state";
import type { AwayReport } from "./types";

const CHOICES = [
  [3600, "1 hour"],
  [4 * 3600, "4 hours"],
  [8 * 3600, "8 hours"],
] as const;

/** What Allow all let through, kept until the person reads it. */
let report: AwayReport | null = null;

export const allowAllOn = () => state.lock.allowAll != null;

/** What the top card shows, for Agent access to tell when to redraw. */
export const awayShown = () =>
  JSON.stringify([state.lock.allowAll, state.status?.allowed_away, report?.allowed.length]);

export async function loadAwayReport() {
  const st = state.status;
  report = st?.allowed_away ? await call<AwayReport>({ op: "away_report" }) : null;
}

/** Agent access redraws from the new status, the away report with it. */
async function settle() {
  await refreshLock();
  changed();
}

export function openAllowAll() {
  let secs: number = CHOICES[1][0];
  const submit = el("button", { type: "submit", class: "btn btn-primary" });
  const label = () => {
    submit.textContent = `Allow all for ${CHOICES.find(([s]) => s === secs)?.[1]}`;
  };
  label();
  const form: HTMLFormElement = el(
    "form",
    {
      class: "gm-sheet",
      id: "allow-all-form",
      role: "dialog",
      "aria-modal": "true",
      "aria-labelledby": "allow-all-title",
      on: {
        submit: async (ev: Event) => {
          ev.preventDefault();
          submit.disabled = true;
          try {
            await call({ op: "allow_all", secs });
            closeSheetOf(form);
            await settle();
          } catch (e) {
            toast(errorText(e));
          } finally {
            submit.disabled = false;
          }
        },
      },
    },
    el(
      "div",
      { class: "gm-sheet-head" },
      el("h2", { id: "allow-all-title", text: "Allow all requests" }),
      button(null, { size: "sm", icon: "X", "aria-label": "Close", on: { click: closeSheet } }),
    ),
    el(
      "div",
      { class: "gm-sheet-body" },
      el(
        "div",
        { class: "gm-field" },
        el("span", { text: "For" }),
        segmented("For", CHOICES, secs, (v) => {
          secs = v;
          label();
        }),
      ),
      el("p", {
        class: "flush gm-hint",
        text: "Agents use any key they ask for, passwords included, without asking you. Lock ends it.",
      }),
    ),
    el(
      "div",
      { class: "gm-sheet-foot" },
      button("Cancel", { on: { click: closeSheet } }),
      el("span", { class: "gm-spacer" }),
      submit,
    ),
  );
  openSheet(form);
  submit.focus();
}

async function endNow() {
  try {
    await call({ op: "end_allow_all" });
    toast("Allow all ended");
  } catch (e) {
    toast(errorText(e));
  }
  await settle();
}

async function done() {
  try {
    await call({ op: "dismiss_away_report" });
  } catch (e) {
    toast(errorText(e));
  }
  await settle();
}

/** Agent access's top card: Allow all while on, then what it let through. */
export function awayCard() {
  const until = state.lock.allowAll;
  const n = state.status?.allowed_away ?? 0;
  if (until != null)
    return el(
      "section",
      { class: "card gm-card attention-card", id: "allow-all-card" },
      el(
        "div",
        { class: "gm-card-body notice-rows is-compact" },
        el(
          "div",
          { class: "notice-row" },
          el(
            "div",
            { class: "notice-main" },
            el("div", { class: "notice-text", text: `All requests allowed until ${clock(until)}` }),
            el("div", { class: "muted small", text: `${n} so far` }),
          ),
          el("div", { class: "actions" }, button("End now", { size: "sm", on: { click: endNow } })),
        ),
      ),
    );
  if (!report?.allowed.length) return null;
  return el(
    "section",
    { class: "card gm-card attention-card", id: "away-card" },
    el(
      "header",
      { class: "gm-card-head" },
      el(
        "h2",
        { class: "gm-card-title" },
        "Allowed while you were away",
        el("span", { class: "attention-count", text: String(report.allowed.length) }),
      ),
      el("span", { class: "gm-spacer" }),
      button("Done", { size: "sm", on: { click: done } }),
    ),
    el(
      "div",
      { class: "gm-card-body notice-rows is-compact" },
      report.allowed.map((a) =>
        el(
          "div",
          { class: "notice-row" },
          el(
            "div",
            { class: "notice-main" },
            el("div", { class: "notice-text", text: a.title }),
            el("div", {
              class: "muted small",
              text: `${a.actor || "a terminal or script"} · ${clock(a.at)}`,
            }),
          ),
        ),
      ),
    ),
  );
}

export function awayCount() {
  return allowAllOn() ? 0 : (state.status?.allowed_away ?? 0);
}

export const allowedText = (n: number) => `${plural(n, "request")} allowed while you were away`;
