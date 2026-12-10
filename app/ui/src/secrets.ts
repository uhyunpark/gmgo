import { revokeToken } from "./agents";
import { call, invoke } from "./api";
import { $, button, copyIcon, el, errorText, icon, toast, fill, type Child } from "./dom";
import { openEdit } from "./edit";
import { chooseProjectFolder, openProjectEdit } from "./projects";
import { ago, expiry, plural, shownFolder, until } from "./format";
import { feed, rangeChips, rangeStart, type Range } from "./feed";
import { dismiss, noticeRow, undismissed } from "./notices";
import { setupCard, setupShowing } from "./setup";
import { refreshLock, registerView, showView } from "./sidebar";
import {
  accountColor,
  addedBy,
  changed,
  refreshSecrets,
  inProject,
  matches,
  ofKind,
  project,
  secret,
  state,
  typeLabel,
  visibleSecrets,
  loadDeleted,
} from "./state";
import type { AuditEntry, EarlierView, NewProjectFolder, RevealResult, SecretMeta } from "./types";

const TABS = [
  ["all", "All"],
  ["api", "API keys"],
  ["password", "Passwords"],
] as const;

function tabs() {
  const f = state.filter;
  const q = state.query.trim().toLowerCase();
  const inAccount = state.secrets.filter(
    (s) =>
      (f.account == null || s.account === f.account) &&
      (!f.project || inProject(s, f.project)) &&
      matches(s, q),
  );
  return el(
    "div",
    { class: "gm-filters list-tabs", id: "list-tabs" },
    TABS.map(([kind, label]) =>
      el(
        "button",
        {
          type: "button",
          class: `btn btn-sm${f.kind === kind ? " btn-primary" : ""}`,
          "aria-pressed": String(f.kind === kind),
          "data-kind": kind,
          on: {
            click: () => {
              state.filter = { ...state.filter, kind };
              // The sidebar marks the same filter, so it re-renders too.
              changed();
              // The redraw replaced the tab that had focus.
              document.querySelector<HTMLElement>(`#list-tabs [data-kind="${kind}"]`)?.focus();
            },
          },
        },
        label,
        el("span", { class: "num gm-filter-count", text: String(ofKind(inAccount, kind)) }),
      ),
    ),
  );
}

let revealed: { name: string; value: string; timer: number } | null = null;

/** The selected secret's earlier values (null while they load), and one shown, as Reveal shows. */
let earlier: { name: string | null; list: EarlierView[] | null } = { name: null, list: null };
let earlierShown: { name: string; id: string; value: string; timer: number } | null = null;

/**
 * Activity of the selected secret, tagged with its name so a late reply is dropped. `entries`
 * is null while it loads: "Nothing yet." waits for an answer that says so. The last answer per
 * secret (`activitySeen`) shows at once when it is opened again.
 */
let detailActivity: { name: string | null; entries: AuditEntry[] | null } = {
  name: null,
  entries: null,
};
const activitySeen = new Map<string, AuditEntry[]>();

/** Forgets the value and takes it off the screen: a caller's own render may never come. */
export function hideReveal() {
  if (!revealed && !earlierShown) return;
  if (revealed) clearTimeout(revealed.timer);
  if (earlierShown) clearTimeout(earlierShown.timer);
  revealed = null;
  earlierShown = null;
  renderDetail();
}

async function loadEarlier() {
  const name = state.selected;
  if (!name) return;
  try {
    const list = await call<EarlierView[]>({ op: "list_earlier_values", name });
    if (state.selected !== name) return;
    earlier = { name, list };
  } catch {
    if (state.selected === name) earlier = { name, list: [] };
  }
  renderDetail();
}

async function revealEarlier(name: string, id: string) {
  try {
    const r = await call<RevealResult>({ op: "reveal_earlier_value", name, id });
    refreshLock();
    if (state.selected !== name) return;
    hideReveal();
    earlierShown = { name, id, value: r.value, timer: setTimeout(hideReveal, 30000) };
    renderDetail();
  } catch (e) {
    toast(errorText(e));
  }
}

async function restoreEarlier(name: string, id: string) {
  try {
    await call({ op: "restore_earlier_value", name, id });
    refreshLock();
    hideReveal();
    toast(`Put an earlier value of ${name} back`);
    await refreshSecrets();
    await loadEarlier();
    loadDetailActivity();
  } catch (e) {
    toast(errorText(e));
  }
}

/** Touch ID, then the value goes from the daemon straight to the clipboard. */
export async function copySecret(
  name: string,
  { hideAfter = false }: { hideAfter?: boolean } = {},
) {
  try {
    const secs = await invoke<number>("copy_secret", { name });
    toast(`Copied ${name} — clipboard clears in ${secs}s`);
    refreshLock();
    if (hideAfter) setTimeout(() => invoke("hide_window"), 600);
    return true;
  } catch (e) {
    toast(errorText(e));
    return false;
  }
}

export async function openLink(url: string) {
  try {
    await invoke("open_link", { url });
  } catch (e) {
    toast(errorText(e));
  }
}

async function reveal(name: string) {
  try {
    const r = await call<RevealResult>({ op: "reveal", name });
    refreshLock();
    if (state.selected !== name) return;
    hideReveal();
    revealed = {
      name,
      value: r.value,
      timer: setTimeout(hideReveal, 30000),
    };
    renderDetail();
  } catch (e) {
    toast(errorText(e));
  }
}

export async function removeSecret(name: string) {
  try {
    await call({ op: "remove_secret", name });
    toast(`Deleted ${name}`);
    if (state.selected === name) select(null);
    await loadDeleted().catch(() => {});
    await refreshSecrets();
  } catch (e) {
    toast(errorText(e));
  }
}

/** A key's activity loads a page at a time; "Show older" asks for one more. */
const ACTIVITY_PAGE = 20;
let activityLimit = ACTIVITY_PAGE;
/** A key's activity opens on All: one key's log is short, and Today is often empty. */
let activityRange: Range = "all";

export async function loadDetailActivity() {
  const name = state.selected;
  if (!name) return;
  loadEarlier();
  try {
    const since = rangeStart(activityRange);
    const entries = await call<AuditEntry[]>({
      op: "audit_tail",
      limit: activityLimit,
      secret: name,
      ...(since == null ? {} : { since }),
    });
    activitySeen.set(name, entries);
    if (state.selected !== name) return;
    detailActivity = { name, entries };
    renderDetail();
  } catch {
    if (state.selected === name) {
      detailActivity = { name, entries: [] };
      renderDetail();
    }
  }
}

export function select(name: string | null) {
  if (state.selected === name) return;
  hideReveal();
  state.selected = name;
  detailActivity = { name, entries: name ? (activitySeen.get(name) ?? null) : null };
  earlier = { name, list: null };
  activityLimit = ACTIVITY_PAGE;
  activityRange = "all";
  renderSecrets();
  if (name) {
    loadDetailActivity();
    $("detail-col").focus();
  }
}

function subLabel(s: SecretMeta) {
  const created = s.sources?.created;
  return created ? `${typeLabel(s)} · added by ${created.by}` : typeLabel(s);
}

function kindTile(s: SecretMeta, small = false) {
  const api = s.kind.type === "api";
  return el(
    "span",
    { class: `gm-tile${api ? " is-api" : ""}${small ? " is-sm" : ""}` },
    icon(api ? "Key" : "Lock", { label: api ? "API key" : "Password", size: small ? 14 : 16 }),
  );
}

function account(name: string | undefined) {
  return name
    ? el("span", { class: `gm-account is-c${accountColor(name)}`, text: name })
    : el("span", { class: "gm-muted", text: "–" });
}

function expiryBadge(s: SecretMeta) {
  if (s.expires_at == null) return el("span", { class: "gm-muted", text: "–" });
  const x = expiry(s.expires_at);
  return el("span", {
    class: `gm-badge${x.status ? ` is-${x.status}` : ""}`,
    text: x.text,
    title: x.left,
  });
}

export function projectChip(s: SecretMeta | null, name: string, ...extra: Child[]) {
  const by = addedBy(s, `project:${name}`);
  return el(
    "span",
    { class: by ? "chip is-project gm-by-agent" : "chip is-project", title: by },
    icon("Folder", { size: 12 }),
    el("span", { text: name }),
    ...extra,
  );
}

async function setProjects(s: SecretMeta, projects: string[]) {
  try {
    await call({
      op: "update_secret_info",
      name: s.name,
      info: {
        note: s.note ?? null,
        account: s.account ?? null,
        url: s.url ?? null,
        expires_at: s.expires_at ?? null,
        tags: s.tags || [],
        projects,
      },
    });
  } catch (e) {
    toast(errorText(e));
  }
  // Also after a failure: what is shown is what the vault holds.
  await refreshSecrets().catch((e) => toast(errorText(e)));
}

function projectsLine(s: SecretMeta) {
  const all = s.projects || [];
  if (!all.length) return el("span", { class: "gm-muted", text: "–" });
  const rest = all.slice(2);
  return el(
    "div",
    { class: "gm-chips used-line" },
    all.slice(0, 2).map((p) => projectChip(s, p)),
    rest.length
      ? el("span", { class: "chip used-more", text: `+${rest.length}`, title: rest.join("\n") })
      : null,
  );
}

function table(items: SecretMeta[]) {
  // Inside one account the column would repeat the page's title on every row.
  const byAccount = state.filter.account != null;
  const rows = items.map((s) => {
    const tr = el(
      "tr",
      {
        tabindex: "0",
        "data-name": s.name,
        on: {
          click: () => select(s.name),
          keydown: (e) => {
            if (e.key === "Enter" && e.target === tr) select(s.name);
          },
        },
      },
      el(
        "td",
        {},
        el(
          "div",
          { class: "gm-name-cell" },
          kindTile(s),
          el(
            "div",
            { class: "meta" },
            el("div", { class: "gm-row-name", text: s.name }),
            el("div", { class: "gm-muted", text: subLabel(s), title: addedBy(s, "created") }),
          ),
        ),
      ),
      byAccount ? null : el("td", {}, account(s.account)),
      el("td", { class: "col-used" }, projectsLine(s)),
      el("td", {}, expiryBadge(s)),
      el(
        "td",
        { class: "r" },
        el(
          "span",
          { class: "gm-row-actions" },
          button("Copy", {
            size: "sm",
            icon: "Copy",
            "aria-label": `Copy ${s.name}`,
            on: {
              click: (e) => {
                e.stopPropagation();
                copySecret(s.name);
              },
            },
          }),
        ),
      ),
    );
    return tr;
  });
  return el(
    "div",
    { class: "gm-table-wrap" },
    el(
      "table",
      { class: "gm-table" },
      el(
        "thead",
        {},
        el(
          "tr",
          {},
          el("th", { text: "Name" }),
          byAccount ? null : el("th", { text: "Account" }),
          el("th", { class: "col-used", text: "Projects" }),
          el("th", { text: "Expires" }),
          el("th", { class: "r" }, el("span", { class: "gm-sr", text: "Actions" })),
        ),
      ),
      el("tbody", {}, rows),
    ),
  );
}

function narrowList(items: SecretMeta[]) {
  return el(
    "ul",
    { class: "gm-list" },
    items.map((s) => {
      const x = expiry(s.expires_at);
      const selected = s.name === state.selected;
      return el(
        "li",
        {},
        el(
          "a",
          {
            href: "#",
            class: `gm-row${selected ? " is-selected" : ""}`,
            "aria-current": selected ? "true" : null,
            on: {
              click: (e) => {
                e.preventDefault();
                select(s.name);
              },
            },
          },
          kindTile(s, true),
          el(
            "div",
            { class: "gm-row-main" },
            el("div", { class: "gm-row-name", text: s.name }),
            el("div", {
              class: "gm-row-sub",
              text: [subLabel(s), s.account].filter(Boolean).join(" · "),
              title: addedBy(s, "created"),
            }),
          ),
          x.status === "warning" || x.status === "critical"
            ? el(
                "div",
                { class: "gm-row-meta" },
                el(
                  "span",
                  { class: `is-${x.status}` },
                  icon(x.status === "warning" ? "TriangleAlert" : "X", { size: 14 }),
                ),
                el("span", { text: x.text }),
              )
            : null,
        ),
      );
    }),
  );
}

function attentionCard() {
  // While Set up gmgo shows, its agent step says what this row would.
  const setup = setupShowing();
  const items = undismissed().filter((n) => !(setup && n.key.startsWith("agents:")));
  if (!items.length) return null;
  const shown = items.slice(0, 4);
  return el(
    "section",
    { class: "card gm-card attention-card" },
    el(
      "header",
      { class: "gm-card-head" },
      el(
        "h2",
        { class: "gm-card-title" },
        "Needs attention",
        el("span", { class: "attention-count", text: String(items.length) }),
      ),
      el("span", { class: "gm-spacer" }),
      items.length > shown.length
        ? button("See all", { size: "sm", on: { click: () => showView("alerts") } })
        : null,
    ),
    el(
      "div",
      { class: "gm-card-body notice-rows is-compact" },
      shown.map((n) => noticeRow(n)),
    ),
    el(
      "button",
      {
        type: "button",
        class: "card-dismiss",
        "aria-label": "Dismiss",
        title: "Dismiss: these stay in Notifications",
        on: {
          click: () => {
            dismiss(items.map((n) => n.key));
            renderSecrets();
          },
        },
      },
      icon("X", { size: 12 }),
    ),
  );
}

function folderGone(name: string, missing: string) {
  return el(
    "div",
    { class: "notice-rows project-gone" },
    el(
      "div",
      { class: "notice-row" },
      el("span", { class: "notice-icon is-warning" }, icon("TriangleAlert")),
      el(
        "div",
        { class: "notice-main" },
        el("div", { class: "notice-text", text: "Folder not found" }),
        el("div", {
          class: "muted small",
          text: "Agents there no longer find this project's keys.",
        }),
      ),
      el(
        "div",
        { class: "actions" },
        button("Choose folder…", {
          size: "sm",
          on: { click: () => chooseProjectFolder(name, missing) },
        }),
      ),
    ),
  );
}

/**
 * The page's search box is made once, so typing keeps its focus while the list
 * under it is drawn again.
 */
const searchInput = el("input", {
  type: "search",
  id: "list-search",
  placeholder: "Search secrets",
  "aria-label": "Search secrets",
  autocomplete: "off",
  spellcheck: "false",
}) as HTMLInputElement;
function setQuery(q: string) {
  searchInput.value = q;
  state.query = q;
  searchBox.classList.toggle("has-query", q !== "");
  renderSecrets();
}
searchInput.addEventListener("input", () => setQuery(searchInput.value));
searchInput.addEventListener("keydown", (e) => {
  if (e.key !== "Escape" || !searchInput.value) return;
  // The first Esc empties the box; only an empty one lets Esc close things.
  e.stopPropagation();
  setQuery("");
});
const searchBox = el(
  "label",
  { class: "input list-search" },
  icon("Search"),
  searchInput,
  el("kbd", { class: "gm-nav-kbd", text: "/" }),
  button(null, {
    size: "sm",
    icon: "X",
    class: "list-search-clear",
    "aria-label": "Clear search",
    title: "Clear search",
    on: {
      click: (e: Event) => {
        e.preventDefault();
        setQuery("");
        searchInput.focus();
      },
    },
  }),
);

export function focusSearch() {
  searchInput.focus();
  searchInput.select();
}

function emptyText() {
  const q = state.query.trim();
  if (q) return `No secret matches \u201c${q}\u201d.`;
  return state.secrets.length
    ? "Nothing here."
    : "Nothing stored yet. Add the API keys and passwords you'd otherwise lose track of.";
}

export function renderSecrets() {
  // A project gone (deleted, or its last key taken out): back to every secret.
  if (state.filter.project && !project(state.filter.project)) {
    state.filter = { ...state.filter, project: null };
  }
  const items = visibleSecrets();
  const f = state.filter;
  const shown = f.project ? project(f.project) : null;
  fill(
    $("list-head"),
    el("h1", { id: "list-title", text: shown?.name ?? f.account ?? "Secrets" }),
    shown
      ? [
          el("span", { class: "gm-spacer" }),
          button("Edit", {
            size: "sm",
            icon: "Pencil",
            id: "project-edit",
            on: { click: () => openProjectEdit(shown.name) },
          }),
        ]
      : null,
  );

  const view = $("view-secrets");
  const col = $("list-col");
  const hasDetail = !!state.selected;
  view.classList.toggle("has-detail", hasDetail);
  col.className = `gm-column list-col ${hasDetail ? "is-narrow" : "is-main"}`;

  const empty = () =>
    state.secrets.length
      ? el("p", { class: "empty", text: emptyText() })
      : f.kind === "all" && f.account == null && !f.project && setupShowing()
        ? null
        : el(
            "div",
            { class: "empty" },
            el("p", { class: "flush", text: emptyText() }),
            button("Add your first secret", {
              variant: "primary",
              icon: "Plus",
              class: "empty-action",
              on: { click: () => openEdit(null) },
            }),
          );
  const body = $("list-body");
  const typing = document.activeElement === searchInput;
  const caret = searchInput.selectionStart;
  if (hasDetail) {
    fill(body, searchBox, tabs(), items.length ? narrowList(items) : empty());
  } else {
    fill(
      body,
      el(
        "div",
        { class: "page" },
        searchBox,
        shown?.missing.length ? folderGone(shown.name, shown.missing[0]) : null,
        tabs(),
        f.kind === "all" && f.account == null && !f.project && !state.query.trim()
          ? [setupCard(renderSecrets), attentionCard()]
          : null,
        items.length ? table(items) : empty(),
      ),
    );
  }
  // Drawing the page again moves the box, which drops its focus.
  if (typing) {
    searchInput.focus();
    if (caret != null) searchInput.setSelectionRange(caret, caret);
  }
  renderDetail();
}

function field(label: string, ...value: Child[]) {
  return [el("dt", { text: label }), el("dd", {}, ...value)];
}

function agentNote(s: SecretMeta, key: string) {
  const by = addedBy(s, key);
  return by
    ? el("span", { class: "muted small agent-note", title: by }, icon("Bot", { size: 12 }), by)
    : null;
}

function valueBox(s: SecretMeta) {
  const r = revealed;
  const shown = r && r.name === s.name;
  return el(
    "div",
    { class: shown ? "gm-value is-revealed" : "gm-value" },
    el("code", {
      class: shown ? "revealed" : null,
      text: shown ? r.value : "••••••••••••••••••••",
      "aria-label": shown ? null : "Value hidden",
    }),
    shown
      ? button(null, {
          size: "sm",
          icon: "EyeOff",
          "aria-label": "Hide",
          title: "Hide",
          on: { click: hideReveal },
        })
      : button(null, {
          size: "sm",
          icon: "Eye",
          "aria-label": "Reveal",
          title: "Reveal",
          on: { click: () => reveal(s.name) },
        }),
    button("Copy", {
      size: "sm",
      variant: "primary",
      icon: "Copy",
      on: { click: () => copySecret(s.name) },
    }),
  );
}

function fields(s: SecretMeta) {
  const x = expiry(s.expires_at);
  const dl = el("dl", { class: "gm-fields" });
  dl.append(...field("Account", account(s.account), agentNote(s, "account")));
  dl.append(
    ...field(
      "Expires",
      el(
        "span",
        { class: "field-row" },
        s.expires_at == null
          ? el("span", { class: "muted", text: "Never" })
          : el("span", { class: `gm-badge${x.status ? ` is-${x.status}` : ""}`, text: x.text }),
        x.left ? el("span", { class: "muted", text: x.left }) : null,
        agentNote(s, "expires_at"),
      ),
    ),
  );
  const url = s.url;
  if (url) {
    dl.append(
      ...field(
        "Managed at",
        el(
          "button",
          {
            type: "button",
            class: "link-button",
            title: url,
            on: { click: () => openLink(url) },
          },
          el("span", { text: url.replace(/^https?:\/\//, "") }),
          icon("ExternalLink", { size: 14 }),
        ),
      ),
    );
  }
  if (s.tags?.length) {
    dl.append(
      ...field(
        "Tags",
        el(
          "div",
          { class: "gm-chips" },
          s.tags.map((t) => {
            const by = addedBy(s, `tag:${t}`);
            return el("span", { class: by ? "chip gm-by-agent" : "chip", title: by || t, text: t });
          }),
        ),
      ),
    );
  }
  // A note is not a secret: it copies at once, without Touch ID or the clipboard timer.
  if (s.note) {
    dl.append(
      ...field(
        "Note",
        el(
          "div",
          { class: "note-with-copy" },
          el("div", { class: "note-text", text: s.note }),
          copyIcon(s.note, "note-copy", "Copy note"),
        ),
      ),
    );
  }
  const created = s.sources?.created;
  dl.append(
    ...field(
      "Added",
      el("span", { text: ago(s.created_at) }),
      created ? el("span", { class: "muted", text: ` by ${created.by}` }) : null,
      s.updated_at > s.created_at
        ? el("span", { class: "muted", text: ` · changed ${ago(s.updated_at)}` })
        : null,
    ),
  );
  return dl;
}

export function projectMenu(anchor: HTMLElement, mine: string[], apply: (next: string[]) => void) {
  anchor.querySelector(".gm-menu")?.remove();
  const opener = anchor.querySelector<HTMLElement>("button");
  const has = (n: string) => mine.some((x) => x.toLowerCase() === n.toLowerCase());
  const close = (refocus = true) => {
    menu.remove();
    document.removeEventListener("pointerdown", outside, true);
    if (refocus && opener?.isConnected) opener.focus();
  };
  const outside = (e: Event) => {
    if (!anchor.contains(e.target as Node)) close(false);
  };
  const add = (n: string) => {
    close();
    if (!has(n)) apply([...mine, n]);
  };
  const item = (label: string, ic: "Folder" | "Plus", on: () => void, ticked = false) =>
    el(
      "button",
      { type: "button", class: "gm-menu-item", role: "menuitem", on: { click: on } },
      icon(ic),
      el("span", { text: label }),
      ticked ? icon("Check") : null,
    );
  // Typed, a project has a name only; with a folder chosen, agents in it find its keys.
  // The folder stays in the app: the window gets it to show, and names the project.
  const newProject = () => {
    let pick: number | null = null;
    let suggested = "";
    const name: HTMLInputElement = el("input", {
      type: "text",
      class: "input",
      spellcheck: "false",
      placeholder: "Project name",
      "aria-label": "Project name",
    });
    const path = el("div", { class: "gm-menu-path", hidden: true });
    const done = button("Add", {
      variant: "primary",
      disabled: true,
      on: { click: () => submit() },
    });
    const ready = () => {
      done.disabled = !name.value.trim();
    };
    const submit = async () => {
      const n = name.value.trim();
      if (!n) return;
      if (pick === null) return add(n);
      try {
        add(await invoke<string>("add_project_in_folder", { name: n, pick }));
      } catch (e) {
        toast(errorText(e));
      }
    };
    const choose = button("Choose folder…", {
      icon: "Folder",
      on: {
        click: async () => {
          let picked: NewProjectFolder | null = null;
          try {
            picked = await invoke<NewProjectFolder | null>("pick_new_project_folder");
          } catch (e) {
            toast(errorText(e));
          }
          if (!picked || !menu.isConnected) return;
          if (picked.kind === "existing") return add(picked.name);
          pick = picked.pick;
          const typed = name.value.trim();
          if (!typed || typed === suggested) name.value = picked.name;
          suggested = picked.name;
          path.textContent = shownFolder(picked.folder, state.boot?.home);
          path.title = picked.folder;
          path.hidden = false;
          fill(choose, icon("Folder"), "Change folder…");
          ready();
          name.focus();
          name.select();
        },
      },
    });
    name.addEventListener("input", ready);
    name.addEventListener("keydown", (e) => {
      if (e.key !== "Enter") return;
      e.preventDefault();
      submit();
    });
    fill(
      menu,
      el(
        "div",
        { class: "gm-menu-form" },
        el("div", { class: "gm-menu-form-row" }, name, choose),
        path,
        el(
          "div",
          { class: "gm-menu-actions" },
          button("Cancel", { on: { click: () => close() } }),
          done,
        ),
      ),
    );
    name.focus();
  };
  const menu = el(
    "div",
    { class: "popover gm-menu", role: "menu" },
    state.projects.map((p) => {
      const on = has(p.name);
      return item(
        p.name,
        "Folder",
        () => {
          close();
          apply(
            on ? mine.filter((x) => x.toLowerCase() !== p.name.toLowerCase()) : [...mine, p.name],
          );
        },
        on,
      );
    }),
    state.projects.length ? el("div", { class: "gm-menu-sep" }) : null,
    item("New project…", "Plus", newProject),
  );
  menu.addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      const items = [...menu.querySelectorAll<HTMLElement>(".gm-menu-item")];
      const at = items.indexOf(document.activeElement as HTMLElement);
      const step = e.key === "ArrowDown" ? 1 : -1;
      const next = items[(at + step + items.length) % items.length];
      if (next) {
        e.preventDefault();
        next.focus();
      }
      return;
    }
    if (e.key !== "Escape") return;
    // The menu only: in the Add sheet, Esc would close the sheet too.
    e.preventDefault();
    e.stopPropagation();
    close();
  });
  anchor.append(menu);
  document.addEventListener("pointerdown", outside, true);
  menu.querySelector<HTMLButtonElement>(".gm-menu-item")?.focus();
}

/** A chip in the panel opens its project: the way there where the sidebar is a rail. */
function openable(chip: HTMLElement, name: string) {
  const open = () => showView("secrets", { filter: { kind: "all", account: null, project: name } });
  chip.classList.add("is-link");
  chip.addEventListener("click", (e) => {
    if (!(e.target as Element).closest(".chip-remove")) open();
  });
  // The name is the link, its x a button beside it: a link holding a button is one control too many.
  const label = chip.querySelector<HTMLElement>(":scope > span");
  if (label) {
    label.tabIndex = 0;
    label.setAttribute("role", "link");
    label.addEventListener("keydown", (e) => {
      if (e.key === "Enter") open();
    });
  }
  return chip;
}

function projectsSection(s: SecretMeta) {
  const mine = s.projects || [];
  const anchor = el("span", { class: "gm-menu-anchor" });
  anchor.append(
    button("Add", {
      size: "sm",
      icon: "Plus",
      "aria-haspopup": "menu",
      on: { click: () => projectMenu(anchor, mine, (next) => setProjects(s, next)) },
    }),
  );
  return el(
    "div",
    { class: "gm-section" },
    el("div", { class: "gm-section-head" }, el("h3", { text: "Projects" }), anchor),
    mine.length
      ? el(
          "div",
          { class: "gm-chips" },
          mine.map((p) =>
            openable(
              projectChip(
                s,
                p,

                el(
                  "button",
                  {
                    type: "button",
                    class: "chip-remove",
                    "aria-label": `Take ${s.name} out of ${p}`,
                    title: "Remove",
                    on: {
                      click: () =>
                        setProjects(
                          s,
                          mine.filter((x) => x !== p),
                        ),
                    },
                  },
                  icon("X", { size: 12 }),
                ),
              ),
              p,
            ),
          ),
        )
      : null,
  );
}

function agentSection(s: SecretMeta) {
  if (s.kind.type !== "api") return null;
  const head = el("div", { class: "gm-section-head" }, el("h3", { text: "Agent access" }));
  const tokens = state.tokens.filter((t) => t.scopes.includes("*") || t.scopes.includes(s.name));
  return el(
    "div",
    { class: "gm-section" },
    head,
    el(
      "div",
      {},
      tokens.map((t) =>
        el(
          "div",
          { class: "token-line" },
          el("span", { class: "icon-agent" }, icon("Bot")),
          el(
            "div",
            { class: "main" },
            el("span", { text: t.agent ?? t.label, title: `Token ${t.label}` }),
            el("span", { class: "muted", text: ` · ${until(t.expires_at)}` }),
            t.rules?.length
              ? el("span", { class: "muted", text: ` · ${plural(t.rules.length, "rule")}` })
              : null,
          ),
          button("Revoke", { size: "sm", on: { click: () => revokeToken(t.id) } }),
        ),
      ),
    ),
    tokens.length
      ? null
      : el(
          "div",
          { class: "actions" },
          button("Issue a token", {
            size: "sm",
            icon: "Plus",
            on: { click: () => showView("agents", { scope: s.name }) },
          }),
        ),
  );
}

function activitySection(s: SecretMeta) {
  const entries = detailActivity.name === s.name ? detailActivity.entries : null;
  return el(
    "div",
    { class: "gm-section" },
    el(
      "div",
      { class: "gm-section-head" },
      el("h3", { text: "Activity" }),
      rangeChips("detail-range", activityRange, async (r) => {
        activityRange = r;
        activityLimit = ACTIVITY_PAGE;
        await loadDetailActivity();
      }),
    ),
    entries === null
      ? null
      : entries.length
        ? feed(entries, { showSecret: false })
        : el("p", {
            class: "muted flush",
            text: activityRange === "all" ? "Nothing yet." : "Nothing in this period.",
          }),
    // A full page may have more behind it.
    entries && entries.length >= activityLimit
      ? el(
          "div",
          { class: "actions" },
          button("Show older", {
            size: "sm",
            id: "activity-older",
            on: {
              click: () => {
                activityLimit += ACTIVITY_PAGE;
                loadDetailActivity();
              },
            },
          }),
        )
      : null,
  );
}

function earlierSection(s: SecretMeta) {
  const list = earlier.name === s.name ? earlier.list : null;
  if (!list?.length) return null;
  const row = (e: EarlierView) => {
    const shown = earlierShown?.name === s.name && earlierShown.id === e.id ? earlierShown : null;
    return el(
      "div",
      { class: "notice-row" },
      el(
        "div",
        { class: "notice-main" },
        el("div", { class: "notice-text", text: `Replaced ${ago(e.replaced_at)}` }),
        shown ? el("code", { class: "inline-code earlier-value", text: shown.value }) : null,
      ),
      el(
        "div",
        { class: "actions" },
        shown
          ? button("Hide", { size: "sm", on: { click: hideReveal } })
          : button("Reveal", { size: "sm", on: { click: () => revealEarlier(s.name, e.id) } }),
        button("Restore…", { size: "sm", on: { click: () => restoreEarlier(s.name, e.id) } }),
      ),
    );
  };
  return el(
    "div",
    { class: "gm-section", id: "earlier-values" },
    el(
      "div",
      { class: "gm-section-head" },
      el("h3", { text: "Earlier values" }),
      el("span", { class: "gm-hint", text: "Kept 30 days" }),
    ),
    el("div", { class: "notice-rows is-compact" }, list.map(row)),
  );
}

function dangerZone(s: SecretMeta) {
  const zone = el("div", { class: "danger-zone" });
  const ask = (): HTMLDivElement =>
    fill(
      zone,
      el("span", {
        class: "muted",
        text: `Delete ${s.name}? It stays in Recently deleted for 30 days.`,
      }),
      button("Delete", {
        size: "sm",
        class: "is-danger",
        on: { click: () => removeSecret(s.name) },
      }),
      button("Keep", { size: "sm", on: { click: idle } }),
    );
  const idle = () =>
    fill(
      zone,
      button("Delete…", { size: "sm", icon: "Trash2", class: "is-danger", on: { click: ask } }),
    );
  idle();
  return zone;
}

function renderDetail() {
  const col = $("detail-col");
  const s = state.selected ? secret(state.selected) : null;
  col.hidden = !s;
  if (!s) {
    col.replaceChildren();
    return;
  }
  const keepScroll = col.querySelector(".col-body")?.scrollTop || 0;
  fill(
    col,
    el(
      "header",
      { class: "gm-header" },
      kindTile(s, true),
      el("h2", { text: s.name }),
      el("span", { class: "gm-sub", text: typeLabel(s) }),
      el("span", { class: "gm-spacer" }),
      button("Edit", { size: "sm", icon: "Pencil", on: { click: () => openEdit(s) } }),
      button(null, {
        size: "sm",
        icon: "X",
        "aria-label": "Close details",
        title: "Close",
        on: { click: () => select(null) },
      }),
    ),
    el(
      "div",
      { class: "col-body" },
      el(
        "div",
        { class: "gm-panel" },
        valueBox(s),
        fields(s),
        projectsSection(s),
        agentSection(s),
        earlierSection(s),
        activitySection(s),
        dangerZone(s),
      ),
    ),
  );
  const body = col.querySelector(".col-body");
  if (!body) throw new Error("the details have no .col-body");
  body.scrollTop = keepScroll;
}

export function initSecrets() {
  registerView("secrets", () => renderSecrets());
  $("list-col").append(
    button(null, {
      variant: "primary",
      icon: "Plus",
      id: "new-secret-fab",
      class: "fab",
      "aria-label": "New secret",
      title: "New secret (\u2318N)",
      on: { click: () => openEdit(null) },
    }),
  );
}
