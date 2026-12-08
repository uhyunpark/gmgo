import { call, invoke } from "./api";
import {
  $,
  button,
  el,
  errorText,
  fill,
  icon,
  overlayHidden,
  overlayShown,
  segmented,
  selectMenu,
  toast,
} from "./dom";
import { ago, clock, nowSecs } from "./format";
import { refreshLock } from "./sidebar";
import { requesterName } from "./state";
import type { ApprovalRequest, Decision, Queued, Requester } from "./types";

/** The daemon's "Always": until Lock. */
const ALWAYS = 0;

let live: ApprovalRequest[] = [];
let review: Queued | null = null;
let onReviewed: (() => unknown) | null = null;

let shownId: string | null = null;
/** Bumped on every full render, so an old 0.8 s timer can't unlock a reopened request. */
let renderSeq = 0;
let chosen: number | null = null;
/** Keys given in place of those asked for, by the name asked. */
let swap: Record<string, string> = {};
let errorEl: HTMLParagraphElement | null = null;
/** Requests whose answer is on its way: Esc and the 0.8 s timer must not send a second one. */
const deciding = new Set<string>();
const countEl = el("span", { class: "ap-more" });

function requesterText(who: Requester) {
  if (who.type !== "process") return who.type === "gui" ? "gmgo app" : who.type;
  const pid = who.pid ? ` (pid ${who.pid})` : "";
  const parent = who.parent ? `\nstarted by ${who.parent}` : "";
  return `${who.command ?? "unknown process"}${pid}${parent}`;
}

function untilText(secs: number) {
  if (secs === ALWAYS) return "until you Lock";
  const end = nowSecs() + secs;
  const later = new Date(end * 1000).toDateString() !== new Date().toDateString();
  return `until ${later ? "tomorrow " : ""}${clock(end)}`;
}

/** Who and how long, on screen: the consent for an approval that may last until Lock. */
function scopeText(r: ApprovalRequest, secs: number) {
  const until = untilText(secs);
  return r.remember?.every_session ? `every ${r.remember.agent} session, ${until}` : until;
}

function rememberNote(r: ApprovalRequest, secs: number) {
  // A duration is chosen only from the request's own offer.
  if (!r.remember) throw new Error(`${r.id} offers no durations`);
  const who = r.remember.every_session ? `Any ${r.remember.agent} session` : r.remember.agent;
  const until = untilText(secs);
  if (r.action === "issue_token")
    return `${who} can get tokens for these APIs, with the same rules, ${until}, without asking. Lock ends it.`;
  return `${who} can send exactly this request again ${until}, without asking. Lock ends it.`;
}

export function titleNodes(title: string) {
  return title
    .split("`")
    .map((part, i) => (i % 2 ? el("code", { class: "inline-code", text: part }) : part));
}

export function approvalOpen() {
  return live.length > 0 || review != null;
}

export function setApprovals(list: ApprovalRequest[]) {
  live = list;
  render();
}

export function addApproval(r: ApprovalRequest) {
  if (!live.some((x) => x.id === r.id)) live.push(r);
  render();
}

export function dropApproval(id: string) {
  live = live.filter((x) => x.id !== id);
  render();
}

export function openReview(queued: Queued, done: () => unknown) {
  review = queued;
  onReviewed = done;
  render();
}

function closeReview() {
  review = null;
  onReviewed = null;
  render();
}

function current(): { r: ApprovalRequest; queued: Queued | null } | null {
  if (live.length) return { r: live[0], queued: null };
  if (review) return { r: review.request, queued: review };
  return null;
}

function moreText() {
  const more = live.length - 1;
  return more > 0 ? `${more} more` : "";
}

/**
 * The command, shown only when the title had to cut it short (the person
 * must read all of what will run), and every other detail line, in the
 * body: where a key goes, how long a token lasts, what rules bind it, who
 * gets a value. A tooltip is read past, not read.
 */
function details(r: ApprovalRequest) {
  let command: HTMLElement | null = null;
  const notes: string[] = [];
  for (const d of r.details) {
    // Shown under the title already.
    if (d === r.picked) continue;
    if (d.startsWith("Command: ")) {
      const cmd = d.slice(9);
      if (!r.title.includes(`\`${cmd}\``)) {
        command = el("pre", { class: "code-block flush ap-command", text: cmd });
      }
    } else {
      notes.push(d);
    }
  }
  return { command, notes };
}

/**
 * The process that sent the request when it isn't the agent itself (`gmgo run …`,
 * `gmgo mcp`): what it says it will run is part of what is approved.
 */
function viaCommand(who: Requester) {
  if (who.type !== "process" || !who.command || !who.agent) return null;
  if (who.command === who.agent.command) return null;
  // gmgo's own `run` and `mcp` ask for what the title already says. Inside
  // gmgo.app the command is gmgo-cli.
  const program = who.command.split(/\s+/)[0]?.split("/").pop();
  return program === "gmgo" || program === "gmgo-cli" ? null : who.command;
}

function head(r: ApprovalRequest, queued: Queued | null) {
  const who = requesterText(r.requester);
  return el(
    "div",
    { class: "ap-head" },
    el(
      "span",
      { class: "agent-mark" },
      icon(r.requester.type === "process" ? "Bot" : "ShieldCheck", { size: 20 }),
    ),
    el(
      "div",
      { class: "head-text" },
      // Who is asking decides the answer.
      el(
        "div",
        { id: "ap-who", class: "ap-who", title: who },
        el("span", { class: "ap-agent", text: requesterName(r.requester, who) }),
        queued ? ` · asked ${ago(queued.queued_at)}` : null,
      ),
      el("h2", { id: "ap-title" }, titleNodes(r.title)),
      // The requester didn't name this secret: say why it is this one.
      r.picked ? el("p", { class: "ap-picked", text: r.picked }) : null,
    ),
    countEl,
  );
}

function detailList(r: ApprovalRequest, notes: string[]) {
  const via = viaCommand(r.requester);
  if (!via && !notes.length) return null;
  return el(
    "div",
    { class: "ap-details" },
    via ? el("div", {}, "Asked through ", el("code", { class: "inline-code", text: via })) : null,
    notes.map((n) => el("div", { text: n })),
  );
}

function allowFor(r: ApprovalRequest) {
  const choices = r.remember?.choices ?? [];
  const hint = el("span", { class: "gm-hint", hidden: true });
  const segment = segmented<number | null>(
    "Allow for",
    [[null, "Once"], ...choices.map((c) => [c.secs, c.label] as const)],
    null,
    (secs) => {
      chosen = secs;
      hint.hidden = secs == null;
      hint.textContent = secs == null ? "" : scopeText(r, secs);
      hint.title = secs == null ? "" : rememberNote(r, secs);
    },
  );
  const row = choices.length
    ? el(
        "div",
        { class: "ap-allow" },
        el("span", { class: "ap-allow-label", text: "Allow" }),
        segment,
        hint,
      )
    : null;
  return { row, segment };
}

/** A Key row per key asked for that another of its type could stand in for. */
function keyRows(r: ApprovalRequest, queued: Queued | null) {
  if (queued || !r.swappable?.length) return { rows: [], buttons: [] as HTMLButtonElement[] };
  const agent = requesterName(r.requester, requesterText(r.requester));
  const made = r.swappable.map((o) => {
    const hint = el("span", {
      class: "gm-hint",
      hidden: true,
      text: `${agent} asked for ${o.asked}`,
    });
    const menu = selectMenu(
      [o.asked, ...o.choices].map((n) => ({ value: n, label: n })),
      o.asked,
      (v) => {
        if (v === o.asked) delete swap[o.asked];
        else swap[o.asked] = v;
        hint.hidden = v === o.asked;
      },
      { "aria-label": `Key for ${o.asked}`, class: "input gm-select-button ap-key" },
    );
    return {
      row: el(
        "div",
        { class: "ap-allow" },
        el("span", { class: "ap-allow-label", text: "Key" }),
        menu.root,
        hint,
      ),
      button: menu.button,
    };
  });
  return { rows: made.map((m) => m.row), buttons: made.map((m) => m.button) };
}

function render() {
  const ov = $("approval");
  const cur = current();
  if (!cur) {
    ov.hidden = true;
    ov.replaceChildren();
    shownId = null;
    overlayHidden("approval");
    return;
  }
  const { r, queued } = cur;
  // Another request arriving behind the one on screen only changes the count;
  // rebuilding would re-enable buttons in the middle of a Touch ID prompt.
  if (r.id === shownId && !ov.hidden) {
    countEl.textContent = moreText();
    return;
  }
  chosen = null;
  swap = {};
  const { command, notes } = details(r);
  const keys = keyRows(r, queued);
  const allow = allowFor(r);
  errorEl = el("p", { class: "error-text flush", role: "alert" });
  const deny = button("Deny", { on: { click: () => decide(false) } });
  const allowBtn = button("Allow", {
    variant: "primary",
    icon: "ShieldCheck",
    title: "Touch ID comes next",
    on: { click: () => decide(true) },
  });
  countEl.textContent = moreText();
  fill(
    ov,
    el(
      "div",
      {
        class: "gm-sheet",
        role: "alertdialog",
        "aria-modal": "true",
        "aria-labelledby": "ap-title",
        "aria-describedby": "ap-who",
      },
      head(r, queued),
      el(
        "div",
        { class: "gm-sheet-body" },
        command,
        detailList(r, notes),
        keys.rows,
        allow.row,
        errorEl,
      ),
      el("div", { class: "gm-sheet-foot" }, deny, el("span", { class: "gm-spacer" }), allowBtn),
    ),
  );
  ov.hidden = false;
  overlayShown("approval");
  deny.focus();
  // A request can replace the one on screen (its requester went away): a
  // click already on its way must not approve the new one. Deny stays
  // enabled and focused.
  shownId = r.id;
  const seq = ++renderSeq;
  const guarded = [allowBtn, ...keys.buttons, ...allow.segment.querySelectorAll("button")];
  for (const b of guarded) b.disabled = true;
  ov.classList.remove("fresh");
  void ov.offsetWidth;
  ov.classList.add("fresh");
  setTimeout(() => {
    if (seq !== renderSeq || deciding.has(r.id)) return;
    for (const b of guarded) b.disabled = false;
  }, 800);
}

export function dismiss() {
  const cur = current();
  if (!cur || deciding.has(cur.r.id)) return;
  if (live.length) decide(false);
  else if (review) closeReview();
}

async function decide(approve: boolean) {
  const cur = current();
  if (!cur || deciding.has(cur.r.id)) return;
  const { r, queued } = cur;
  deciding.add(r.id);
  // The request on screen can change while this one is answered: errors go to its own line.
  const err = errorEl;
  const btns = [...$("approval").querySelectorAll("button")];
  for (const b of btns) b.disabled = true;
  const secs = approve ? chosen : null;
  try {
    if (queued) {
      await call({ op: "resolve_queued", id: r.id, approve, remember_secs: secs });
      toast(approve ? "Approved: the agent's next try within 1 hour goes through" : "Denied");
      const done = onReviewed;
      closeReview();
      if (done) done();
      return;
    }
    const given = approve && Object.keys(swap).length ? { swap } : {};
    const d = await invoke<Decision>("resolve_approval", {
      id: r.id,
      approve,
      rememberSecs: secs,
      ...given,
    });
    if (approve && d.decision === "denied") {
      if (err) err.textContent = d.reason || "Authentication failed";
      for (const b of btns) b.disabled = false;
      return;
    }
    dropApproval(r.id);
  } catch (e) {
    if (queued) {
      if (err) err.textContent = errorText(e);
      for (const b of btns) b.disabled = false;
      return;
    }
    dropApproval(r.id);
    toast(errorText(e));
  } finally {
    deciding.delete(r.id);
    refreshLock();
  }
}
