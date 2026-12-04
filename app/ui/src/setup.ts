import { connectAll, unconnected } from "./connect";
import { button, el, icon, stored } from "./dom";
import { openEdit } from "./edit";
import { openImport } from "./import";
import { agentNames } from "./notices";
import { showView } from "./sidebar";
import { state } from "./state";

// Set once both steps were done or the card was closed: it never comes back,
// and Needs attention takes over an agent that doesn't know gmgo.
const DONE = "gmgo.setup-done";

const finished = () => stored.get(DONE) === "1";
const finish = () => stored.set(DONE, "1");

interface Step {
  text: string;
  sub: string | null;
  done: boolean;
  action: string | null;
  run: () => unknown;
  also?: { action: string; run: () => unknown };
}

function steps(): Step[] {
  const todo = unconnected();
  // Until the scan of this Mac returns, the agent step waits without a button.
  const scanned = state.agents != null;
  // Without the gmgo command no agent can connect: Agent access says how to get it.
  const ready = !!state.agents?.gmgo;
  return [
    {
      text: "Add your keys",
      sub: "From your projects, or one at a time",
      done: state.secrets.length > 0,
      action: "Import from project…",
      run: openImport,
      also: { action: "New secret", run: () => openEdit(null) },
    },
    {
      text: "Connect your agents",
      sub:
        scanned && !ready
          ? (state.agents?.problem ?? null)
          : todo.length
            ? `${agentNames(todo)} ${todo.length === 1 ? "doesn't" : "don't"} know gmgo yet`
            : null,
      done: ready && !todo.length,
      action: !scanned ? null : ready ? "Connect" : "Show how",
      run: ready ? connectAll : () => showView("agents"),
    },
  ];
}

export function setupShowing() {
  if (finished()) return false;
  if (steps().every((s) => s.done)) {
    finish();
    return false;
  }
  return true;
}

export function setupCard(rerender: () => void) {
  if (!setupShowing()) return null;
  const all = steps();
  const next = all.findIndex((s) => !s.done);
  return el(
    "section",
    { class: "card gm-card setup-card", id: "setup-card" },
    el(
      "header",
      { class: "gm-card-head" },
      el(
        "h2",
        { class: "gm-card-title" },
        "Set up gmgo",
        el("span", {
          class: "attention-count",
          text: `${all.filter((s) => s.done).length} of ${all.length}`,
        }),
      ),
    ),
    el(
      "div",
      { class: "gm-card-body notice-rows is-compact" },
      all.map((s, i) =>
        el(
          "div",
          { class: `notice-row step-row${s.done ? " is-done" : ""}` },
          el(
            "span",
            { class: `step-mark${s.done ? " is-done" : ""}` },
            s.done ? icon("Check", { size: 12, label: "Done" }) : null,
          ),
          el(
            "div",
            { class: "notice-main" },
            el("div", { class: "notice-text", text: s.text }),
            s.done || !s.sub ? null : el("div", { class: "muted small", text: s.sub }),
          ),
          el(
            "div",
            { class: "actions" },
            s.done || !s.action
              ? null
              : button(s.action, {
                  size: "sm",
                  variant: i === next ? "primary" : "secondary",
                  on: { click: s.run },
                }),
            s.done || !s.also
              ? null
              : button(s.also.action, { size: "sm", on: { click: s.also.run } }),
          ),
        ),
      ),
    ),
    el("div", {
      class: "setup-foot",
      text: "Closing this window keeps gmgo running in the menu bar.",
    }),
    el(
      "button",
      {
        type: "button",
        class: "card-dismiss",
        "aria-label": "Dismiss",
        title: "Dismiss: settings and agents stay under Manage",
        on: {
          click: () => {
            finish();
            rerender();
          },
        },
      },
      icon("X", { size: 12 }),
    ),
  );
}
