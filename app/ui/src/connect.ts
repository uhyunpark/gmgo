import { invoke } from "./api";
import { $, button, copyIcon, disclosure, el, errorText, toast } from "./dom";
import { changed, state } from "./state";
import type { AgentsInfo, LocalAgent } from "./types";

const busy = new Set<string>();
/** "Another agent?" stays open while the section re-renders. */
let otherOpen = false;

export async function loadAgents() {
  state.agents = await invoke<AgentsInfo>("agents_scan");
}

export function unconnected(): LocalAgent[] {
  const info = state.agents;
  return info?.gmgo ? info.agents.filter((a) => !a.connected && !a.problem) : [];
}

export function outdated(): LocalAgent[] {
  const info = state.agents;
  return info?.gmgo ? info.agents.filter((a) => a.connected && a.outdated && !a.problem) : [];
}

// Connected or updated from this window: a running session of it doesn't know gmgo yet,
// and a toast is easy to miss.
const restart = new Set<string>();

async function change(a: LocalAgent, connect: boolean) {
  busy.add(a.id);
  changed();
  try {
    state.agents = await invoke<AgentsInfo>(connect ? "agent_connect" : "agent_disconnect", {
      id: a.id,
    });
    if (connect) restart.add(a.id);
    else restart.delete(a.id);
    return true;
  } catch (e) {
    toast(`${a.name}: ${errorText(e)}`);
    return false;
  } finally {
    busy.delete(a.id);
    changed();
  }
}

let connecting = false;

export async function connectAll() {
  if (connecting) return;
  connecting = true;
  const todo = [...unconnected(), ...outdated()];
  let done = 0;
  try {
    for (const a of todo) if (await change(a, true)) done++;
  } finally {
    connecting = false;
  }
  if (done === 1 && todo.length === 1)
    toast(`${todo[0].name} is connected. Restart it or start a new session.`);
  else if (done) toast(`${done} agents connected. Restart them or start new sessions.`);
}

function agentRow(a: LocalAgent) {
  const working = busy.has(a.id);
  const badge = (cls: string, text: string, title: string | null = null) =>
    el("span", { class: `gm-badge ${cls}`.trim(), text, title });
  const status = a.problem
    ? badge("is-critical", "Can't read its settings", a.problem)
    : a.outdated
      ? badge("is-warning", "Uses another gmgo", "Connect again to use this one")
      : a.connected
        ? badge("is-good", "Connected")
        : badge("", "Not connected");
  const action = a.outdated
    ? button("Update", {
        size: "sm",
        disabled: working,
        on: {
          click: async () => {
            if (await change(a, true))
              toast(`${a.name} is updated. Restart it or start a new session.`);
          },
        },
      })
    : a.connected
      ? button("Disconnect", {
          size: "sm",
          // Seen on hover or keyboard focus: the buttons always in view are the ones to press.
          class: "on-hover",
          disabled: working,
          on: { click: () => change(a, false) },
        })
      : button("Connect", {
          size: "sm",
          disabled: working || !!a.problem,
          on: {
            click: async () => {
              if (await change(a, true))
                toast(`${a.name} is connected. Restart it or start a new session.`);
            },
          },
        });
  return el(
    "div",
    { class: "access-row agent-row", "data-agent": a.id },
    el("span", { class: "access-who", text: a.name }),
    el(
      "span",
      { class: "access-what" },
      status,
      a.connected && restart.has(a.id)
        ? el("span", { class: "muted small", text: "Restart it to use gmgo" })
        : null,
    ),
    action,
  );
}

function copyBlock(text: string) {
  return el(
    "div",
    { class: "code-with-copy" },
    el("pre", { class: "code-block", text }),
    copyIcon(text, "code-copy"),
  );
}

function otherAgent(manual: string, words: string) {
  const box = el(
    "div",
    { class: "other-agent", hidden: !otherOpen },
    el("p", { class: "muted small flush", text: "Add this server to its MCP settings:" }),
    copyBlock(manual),
    el("p", { class: "muted small flush", text: words }),
  );
  const toggle = disclosure("Another agent?", box, {
    class: "agents-more",
    onToggle: (open) => {
      otherOpen = open;
    },
  });
  return [toggle, box];
}

export function agentsSection() {
  const info = state.agents;
  const todo = [...unconnected(), ...outdated()];
  let body: (HTMLElement | HTMLElement[])[];
  if (!info) body = [el("p", { class: "muted flush", text: "Looking for agents…" })];
  else if (!info.gmgo)
    body = [
      el("p", { class: "muted flush", text: info.problem ?? "" }),
      info.fix ? copyBlock(info.fix) : null,
    ].filter((n) => n !== null);
  else
    body = [
      info.agents.length
        ? el("div", {}, info.agents.map(agentRow))
        : el("p", { class: "muted flush", text: "No agents found on this Mac." }),
      otherAgent(info.manual ?? "", info.manual_words ?? ""),
    ];
  return el(
    "section",
    { class: "gm-section", id: "local-agents" },
    el(
      "div",
      { class: "gm-section-head" },
      el("h3", { text: "Your agents" }),
      todo.length > 1
        ? button("Connect all", { size: "sm", id: "connect-all", on: { click: connectAll } })
        : null,
    ),
    ...body,
  );
}

export function renderAgents() {
  const old = document.getElementById("local-agents");
  if (old && $("agents-page").contains(old)) old.replaceWith(agentsSection());
}
