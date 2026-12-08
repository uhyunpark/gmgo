import { call } from "./api";
import {
  $,
  button,
  copyText,
  disclosure,
  el,
  errorText,
  fill,
  icon,
  segmented,
  toast,
  type Child,
  type IconName,
} from "./dom";
import { ago, DAY, dayLabel, hostOf, plural, timeLeft } from "./format";
import { awayCard, awayShown, loadAwayReport, openAllowAll } from "./away";
import { agentsSection, loadAgents, renderAgents } from "./connect";
import { noticeRow, queueNotice } from "./notices";
import { closeSheet, openSheet } from "./sheet";
import { refreshLock, registerView, renderProxy, renderSidebar } from "./sidebar";
import { changed, loadQueued, loadTokens, onChange, shortActor, state } from "./state";
import type { ViewOptions } from "./sidebar";
import type { AccessRule, EndedAccess, Grant, IssueTokenResult, Queued, SecretMeta } from "./types";

let grants: Grant[] = [];

const TTL_CHOICES: [secs: number | null, label: string][] = [
  [3600, "1 hour"],
  [8 * 3600, "8 hours"],
  [DAY, "1 day"],
  [7 * DAY, "7 days"],
  [null, "Never"],
];

/** "[secret:]METHODS /path" lines → rule objects (the daemon validates them). */
function parseRules(text: string): AccessRule[] {
  return text
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean)
    .map((line) => {
      const sp = line.search(/\s/);
      if (sp < 0) return { methods: [], path: line };
      let head = line.slice(0, sp);
      const path = line.slice(sp).trim();
      let secret: string | null = null;
      const colon = head.indexOf(":");
      if (colon >= 0) {
        secret = head.slice(0, colon);
        head = head.slice(colon + 1);
      }
      const methods =
        head === "*" || head === ""
          ? []
          : head
              .split(",")
              .map((m) => m.trim().toUpperCase())
              .filter(Boolean);
      return secret ? { secret, methods, path } : { methods, path };
    });
}

function ruleText(r: AccessRule) {
  const methods = r.methods?.length ? r.methods.join(",") : "*";
  return `${r.secret ? `${r.secret}:` : ""}${methods} ${r.path}`;
}

/** "openai-work for openai" where the person gave another key than the one asked for. */
function givenFor(given: string, asked: string | undefined) {
  return asked && asked !== given ? `${given} for ${asked}` : given;
}

function grantText(g: Grant) {
  const secrets = g.secrets.map((s) => givenFor(g.swap?.[s] ?? s, s)).join(", ");
  switch (g.action) {
    case "issue_token":
      return `may get tokens for ${secrets}`;
    case "issue_token_to":
      return `may get tokens for ${secrets}${g.address ? ` at ${hostOf(g.address)}` : ""}`;
    case "run":
      return `may run the same command with ${secrets} again`;
    case "reveal":
      return `may read ${secrets} again`;
    case "copy":
      return `may copy ${secrets} again`;
    default:
      return `may ${g.action} ${secrets} again`;
  }
}

async function revoke(op: "revoke_token" | "revoke_approval", id: string) {
  try {
    await call({ op, id });
    await Promise.all([loadTokens(), loadGrants()]);
    renderLists();
    refreshLock();
    changed();
  } catch (e) {
    toast(errorText(e));
  }
}

export const revokeToken = (id: string) => revoke("revoke_token", id);

export async function denyQueued(q: Queued) {
  try {
    await call({ op: "resolve_queued", id: q.request.id, approve: false, remember_secs: null });
    toast("Denied");
    await loadQueued();
    renderLists();
    changed();
  } catch (e) {
    toast(errorText(e));
  }
}

function queueCard() {
  if (!state.queued.length) return null;
  return el(
    "section",
    { class: "card gm-card attention-card" },
    el(
      "header",
      { class: "gm-card-head" },
      el(
        "h2",
        { class: "gm-card-title" },
        "Waiting for you",
        el("span", { class: "attention-count", text: String(state.queued.length) }),
      ),
    ),
    el(
      "div",
      { class: "gm-card-body notice-rows is-compact" },
      state.queued.map((q) =>
        // The card's title says they wait for you; each row says only since when.
        noticeRow(
          { ...queueNotice(q, reviewed), sub: `asked ${ago(q.queued_at)}`, cls: "queue-row" },
          { secondary: true },
        ),
      ),
    ),
  );
}

async function reviewed() {
  await loadQueued();
  renderLists();
  refreshLock();
  changed();
}

function accessRow(
  ic: IconName,
  cls: string,
  who: string,
  title: string,
  what: Child,
  left: Child,
  onRevoke: () => void,
) {
  return el(
    "div",
    { class: "access-row" },
    el("span", { class: `access-icon ${cls}` }, icon(ic)),
    el("span", { class: "access-who", text: who, title }),
    el("span", { class: "access-what" }, what),
    el("span", { class: "access-left" }, left),
    button("Revoke", { size: "sm", on: { click: onRevoke } }),
  );
}

/** An Always approval says since when: Lock is the only end it has. */
function untilLock(since: number) {
  const day = dayLabel(since);
  return el(
    "span",
    { class: "access-since" },
    el("span", { text: "Until Lock" }),
    el("span", {
      class: "muted small",
      text: `since ${/^[TY]/.test(day) ? day.toLowerCase() : day}`,
    }),
  );
}

/** The agent program a grant was given to, as the daemon's `Grant::agent_program`. */
const grantAgent = (g: Grant) => g.program ?? g.agent?.name ?? null;

async function endAgent(agent: string) {
  try {
    const r = await call<EndedAccess>({ op: "end_agent_access", agent });
    const ended = [
      r.tokens ? plural(r.tokens, "token") : null,
      r.approvals ? plural(r.approvals, "approval") : null,
    ].filter(Boolean);
    toast(ended.length ? `Ended ${agent}'s ${ended.join(" and ")}` : `${agent} had nothing left`);
  } catch (e) {
    toast(errorText(e));
  }
  await Promise.all([loadTokens(), loadGrants()]);
  renderLists();
  refreshLock();
  renderProxy();
  changed();
}

function groupHead(agent: string) {
  return el(
    "div",
    { class: "access-row is-group" },
    el("span", { class: "access-icon" }, icon("Bot")),
    el("span", { class: "access-who", text: agent }),
    el("span", { class: "gm-spacer" }),
    button("End all", { size: "sm", on: { click: () => endAgent(agent) } }),
  );
}

function accessList() {
  const rows: { agent: string | null; row: HTMLElement }[] = [
    ...state.tokens.map((t) => {
      const rules = t.rules || [];
      return {
        agent: t.agent ?? null,
        // Under its agent's name, as its approvals are; a token issued by hand by its own.
        row: accessRow(
          "Key",
          "is-token",
          t.agent ? "" : t.label,
          `Token ${t.label} · ${t.id} · issued ${ago(t.created_at)}`,
          [
            `can call ${t.scopes
              .map((s) => {
                const asked = Object.entries(t.aliases ?? {}).find(([, g]) => g === s)?.[0];
                return givenFor(s, asked);
              })
              .join(", ")}`,
            rules.length === 1 ? el("span", { class: "chip", text: ruleText(rules[0]) }) : null,
            rules.length > 1
              ? el("span", {
                  class: "chip",
                  text: `${rules.length} rules`,
                  title: rules.map(ruleText).join("\n"),
                })
              : null,
          ],
          timeLeft(t.expires_at),
          () => revoke("revoke_token", t.id),
        ),
      };
    }),
    ...grants.map((g) => {
      const agent = grantAgent(g);
      return {
        agent,
        row: accessRow(
          "ShieldCheck",
          "is-grant",
          agent ? "" : shortActor(g.agent_label),
          g.agent_label,
          grantText(g),
          g.expires_at == null ? untilLock(g.created_at) : timeLeft(g.expires_at),
          () => revoke("revoke_approval", g.id),
        ),
      };
    }),
  ];
  if (!rows.length)
    return el("p", { class: "muted flush", text: "No agent has access right now." });
  const agents = [...new Set(rows.map((r) => r.agent).filter((a): a is string => !!a))].sort();
  return el(
    "div",
    {},
    agents.flatMap((a) => [groupHead(a), ...rows.filter((r) => r.agent === a).map((r) => r.row)]),
    rows.filter((r) => !r.agent).map((r) => r.row),
  );
}

async function loadGrants() {
  grants = await call<Grant[]>({ op: "list_approvals" });
}

/** What the page last drew, so the background refresh redraws only for news. */
let drawn = "";

function renderLists() {
  drawn = snapshot();
  fill(
    $("agents-page"),
    awayCard(),
    queueCard(),
    agentsSection(),
    el(
      "section",
      { class: "gm-section" },
      el(
        "div",
        { class: "gm-section-head" },
        el("h3", { text: "Who has access" }),
        el("span", { class: "gm-hint", text: "Lock ends all of it" }),
      ),
      accessList(),
    ),
  );
  renderSidebar();
}

/** A chip per API key, ticked while in `picked`. A press redraws the chip's insides only,
 * so keyboard focus stays on it. */
function apiChips(apis: SecretMeta[], picked: Set<string>) {
  const chip = (name: string) => {
    const b = el("button", {
      type: "button",
      class: "chip-toggle",
      on: {
        click: () => {
          if (picked.has(name)) picked.delete(name);
          else picked.add(name);
          draw();
        },
      },
    });
    const draw = () => {
      b.setAttribute("aria-pressed", String(picked.has(name)));
      fill(b, picked.has(name) ? icon("Check", { size: 14 }) : null, name);
    };
    draw();
    return b;
  };
  return el(
    "div",
    { class: "actions", role: "group", "aria-label": "APIs" },
    apis.length
      ? apis.map((s) => chip(s.name))
      : el("span", { class: "muted", text: "Add an API key first." }),
  );
}

function rulesField() {
  const rules = el("textarea", {
    id: "token-rules",
    class: "input",
    "aria-label": "Allowed requests",
    rows: "3",
    spellcheck: "false",
    placeholder: "GET /models\ngithub:POST /repos/me/app/issues",
  });
  const box = el(
    "div",
    { class: "gm-field", hidden: true },
    rules,
    el("span", {
      class: "gm-hint",
      text: "One per line. * matches inside one path segment, ** any number.",
    }),
  );
  const toggle = disclosure("Only allow some requests", box, {
    onToggle: (open) => open && rules.focus(),
  });
  return { rules, toggle, box };
}

function showIssued(body: HTMLElement, foot: HTMLElement, text: string, leftOut: string | null) {
  fill(
    body,
    el("p", { class: "flush text-ink-2", text: "Copy it now: it is shown only once." }),
    el("pre", { class: "code-block flush issued-text", text }),
    leftOut ? el("p", { class: "flush gm-hint issued-left-out", text: leftOut }) : null,
  );
  fill(
    foot,
    el("span", { class: "gm-spacer" }),
    button("Done", { on: { click: closeSheet } }),
    button("Copy", {
      variant: "primary",
      icon: "Copy",
      on: {
        click: async () => {
          if (await copyText(text)) toast("Copied");
        },
      },
    }),
  );
}

export function openTokenSheet(scope: string | null = null) {
  const apis = state.secrets.filter((s) => s.kind.type === "api");
  const picked = new Set<string>(scope ? [scope] : []);
  let ttl: number | null = DAY;
  const chips = apiChips(apis, picked);
  const ttlSeg = segmented("Expires", TTL_CHOICES, ttl, (secs) => {
    ttl = secs;
  });
  const label = el("input", { type: "text", id: "token-label", class: "input", value: "agent" });
  const { rules, toggle, box } = rulesField();
  const body = el(
    "div",
    { class: "gm-sheet-body" },
    el("div", { class: "gm-field" }, el("span", { text: "APIs" }), chips),
    el("div", { class: "gm-field" }, el("span", { text: "Expires" }), ttlSeg),
    el("label", { class: "gm-field" }, el("span", { text: "Name" }), label),
    toggle,
    box,
  );
  const submit = el("button", { type: "submit", class: "btn btn-primary" }, "Issue token");
  const foot = el(
    "div",
    { class: "gm-sheet-foot" },
    button("Cancel", { on: { click: closeSheet } }),
    el("span", { class: "gm-spacer" }),
    submit,
  );
  const issue = async (ev: SubmitEvent) => {
    ev.preventDefault();
    if (!picked.size) return toast("Pick at least one API");
    submit.disabled = true;
    try {
      const r = await call<IssueTokenResult>({
        op: "issue_token",
        label: label.value.trim() || "agent",
        scopes: apis.filter((s) => picked.has(s.name)).map((s) => s.name),
        ttl_secs: ttl,
        rules: parseRules(rules.value),
      });
      const lines = Object.entries(r.env).map(([k, v]) => `export ${k}='${v}'`);
      showIssued(body, foot, lines.length ? lines.join("\n") : r.token, r.env_left_out ?? null);
      await loadTokens();
      renderLists();
      renderProxy();
    } catch (e) {
      toast(errorText(e));
      submit.disabled = false;
    }
  };
  const form = el(
    "form",
    {
      class: "gm-sheet",
      role: "dialog",
      "aria-modal": "true",
      "aria-labelledby": "token-title",
      autocomplete: "off",
      on: { submit: issue },
    },
    el(
      "div",
      { class: "gm-sheet-head" },
      el("h2", { id: "token-title", text: "New token for an agent" }),
      button(null, { size: "sm", icon: "X", "aria-label": "Close", on: { click: closeSheet } }),
    ),
    body,
    foot,
  );
  openSheet(form);
  (chips.querySelector("button") || label).focus();
}

// What the page shows, its time labels included: those change while the data doesn't.
const snapshot = () =>
  JSON.stringify([
    state.tokens,
    grants,
    state.queued,
    [...state.tokens, ...grants].map((x) => timeLeft(x.expires_at)),
    state.queued.map((q) => ago(q.queued_at)),
    awayShown(),
  ]);

/** `quiet`: the 30 s background refresh, which shouldn't toast a passing error. */
async function show({ scope = null, quiet = false }: ViewOptions = {}) {
  // Agents are installed and connected outside gmgo, so look again on each visit.
  if (!quiet) loadAgents().then(changed, () => {});
  try {
    await Promise.all([loadTokens(), loadGrants(), loadQueued(), loadAwayReport()]);
  } catch (e) {
    if (!quiet) toast(errorText(e));
  }
  // The background refresh redraws only for news: a redraw drops keyboard focus.
  if (quiet && snapshot() === drawn) return;
  renderLists();
  if (scope) openTokenSheet(scope);
}

export function initAgents() {
  registerView("agents", show);
  onChange(() => {
    if (state.view === "agents") renderAgents();
  });
  $("new-token").prepend(icon("Plus"));
  $("new-token").addEventListener("click", () => openTokenSheet());
  $("allow-all").prepend(icon("Hourglass"));
  $("allow-all").addEventListener("click", openAllowAll);
}
