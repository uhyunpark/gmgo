import { invoke } from "./api";
import { button, checkBox, type Child, el, errorText, fill, icon, toast } from "./dom";
import { plural, shownFolder } from "./format";
import { closeSheet, openSheet } from "./sheet";
import { NAME, NAME_RULE, refreshSecrets, state } from "./state";
import type { ImportCandidate, ImportDone, ImportPlanView } from "./types";

/** Folders chosen, then what the app read there (previews only; values stay in the app). */
let folders: string[] = [];
let plan: ImportPlanView | null = null;
let done: ImportDone | null = null;
let scanning = false;
let busy = false;
let open = false;
// Moves on whenever the sheet opens or closes: an answer that comes back for an
// earlier sheet (closed while reading, then opened again) is dropped.
let session = 0;
const checked = new Map<number, boolean>();
const names = new Map<number, string>();
const projectNames = new Map<string, string>();

// Rows are built once per plan; typing and ticking update them in place, so the
// name being typed keeps its focus and the list its scroll position.
interface RowParts {
  box: HTMLInputElement;
  input: HTMLInputElement | null;
  where: HTMLElement;
}
const rows = new Map<number, RowParts>();
let heads: { box: HTMLInputElement; ids: number[] }[] = [];
let importBtn: HTMLButtonElement | null = null;

const candidates = () => plan?.candidates || [];
const nameOf = (c: ImportCandidate) => (names.get(c.id) ?? c.name).trim();

function kindLabel(c: ImportCandidate) {
  if (c.kind === "api") return "API key";
  return c.suggested ? "Password" : null;
}

/** Where a value was found, from the folder chosen down: "studio/engine". */
function foundIn(u: ImportCandidate["uses"][number]) {
  if (!u.root) return null;
  const base = u.root.split("/").pop() || u.root;
  return u.folder.startsWith(u.root) ? base + u.folder.slice(u.root.length) : base;
}

function picks() {
  return candidates().filter((c) => checked.get(c.id));
}

function nameError(c: ImportCandidate) {
  if (c.existing || !checked.get(c.id)) return null;
  const n = nameOf(c);
  if (!n) return "Needs a name";
  if (!NAME.test(n)) return NAME_RULE;
  if (state.secrets.some((s) => s.name === n)) return `${n} already exists`;
  const twin = candidates().some(
    (o) => o !== c && !o.existing && checked.get(o.id) && nameOf(o) === n,
  );
  return twin ? "Another row has this name" : null;
}

function check(id: string, label: string, onChange: (on: boolean) => void) {
  const made = checkBox({ id, "aria-label": label });
  made.box.addEventListener("change", () => onChange(made.box.checked));
  return made;
}

function fillWhere(c: ImportCandidate) {
  const r = rows.get(c.id);
  if (!r) return;
  const err = nameError(c);
  r.input?.setAttribute("aria-invalid", String(!!err));
  r.where.classList.toggle("is-error", !!err);
  if (err) {
    r.where.removeAttribute("title");
    fill(r.where, err);
    return;
  }
  const [first, ...rest] = c.uses;
  const at = (u: ImportCandidate["uses"][number]) =>
    [u.var, foundIn(u)].filter(Boolean).join(" · ");
  r.where.title = c.uses.map((u) => `${at(u)}${u.note ? ` (${u.note})` : ""}`).join("\n");
  fill(
    r.where,
    el("span", { class: "import-at", text: at(first) }),
    rest.length ? el("span", { class: "import-more", text: `+${rest.length}` }) : null,
  );
}

function refresh() {
  for (const c of candidates()) {
    const r = rows.get(c.id);
    if (!r) continue;
    r.box.checked = !!checked.get(c.id);
    fillWhere(c);
  }
  for (const h of heads) {
    const n = h.ids.filter((id) => checked.get(id)).length;
    h.box.checked = n > 0 && n === h.ids.length;
    h.box.indeterminate = n > 0 && n < h.ids.length;
  }
  if (importBtn) {
    const n = scanning ? 0 : picks().length;
    importBtn.disabled = n === 0 || busy;
    importBtn.textContent = n ? `Import ${n}` : "Import";
  }
}

function row(c: ImportCandidate) {
  const id = `import-check-${c.id}`;
  const { box, mark } = check(id, `Import ${c.existing ?? c.name}`, (on) => {
    checked.set(c.id, on);
    refresh();
  });
  const input: HTMLInputElement | null = c.existing
    ? null
    : el("input", {
        type: "text",
        class: "input",
        value: names.get(c.id) ?? c.name,
        spellcheck: "false",
        autocomplete: "off",
        "aria-label": "Name",
        on: {
          input: (e) => {
            names.set(c.id, (e.target as HTMLInputElement).value);
            checked.set(c.id, true);
            refresh();
          },
        },
      });
  const where = el("span", { class: "import-where" });
  rows.set(c.id, { box, input, where });
  const kind = kindLabel(c);
  return el(
    "div",
    { class: "import-row", "data-id": String(c.id) },
    mark,
    el(
      "label",
      {
        class: c.kind === "api" ? "gm-tile is-sm is-api" : "gm-tile is-sm",
        for: id,
        title: kind ?? "Setting",
      },
      icon(c.kind === "api" ? "Key" : "Lock", { size: 14 }),
    ),
    input ?? el("span", { class: "import-name", text: c.existing, title: c.existing }),
    el("code", { class: "import-value", text: c.preview }),
    where,
  );
}

interface Group {
  key: "keys" | "existing" | "other";
  label: string;
  rows: ImportCandidate[];
}

function group(g: Group) {
  if (!g.rows.length) return null;
  const count = el("span", { class: "import-count", text: String(g.rows.length) });
  const id = `import-all-${g.key}`;
  const { box, mark } = check(id, `Import all: ${g.label}`, (on) => {
    for (const c of g.rows) checked.set(c.id, on);
    refresh();
  });
  heads.push({ box, ids: g.rows.map((c) => c.id) });
  return el(
    "div",
    { class: "import-list" },
    el(
      "div",
      { class: "import-group", id: g.key === "keys" ? "import-keys" : null },
      mark,
      el("label", { for: id }, g.label, count),
    ),
    g.rows.map(row),
  );
}

function source(add: boolean, summary: string | null, why: string | null = null) {
  return el(
    "div",
    { class: "import-source" },
    folders.map((f) =>
      el(
        "span",
        { class: "chip", title: f },
        icon("Folder", { size: 12 }),
        shownFolder(f, state.boot?.home),
      ),
    ),
    add
      ? button("Add another project…", {
          size: "sm",
          id: "import-choose",
          disabled: scanning,
          on: { click: chooseFolders },
        })
      : null,
    summary ? el("span", { class: "import-summary", text: summary, title: why }) : null,
  );
}

function skeletonRow() {
  return el(
    "div",
    { class: "import-row is-loading", "aria-hidden": "true" },
    ["sk-check", "sk-tile", "sk-name", "sk-where", "sk-value"].map((k) =>
      el("span", { class: `skeleton ${k}` }),
    ),
  );
}

function filesRead(p: ImportPlanView, read = "") {
  const skipped = p.skipped_lines ? ` · ${plural(p.skipped_lines, "line")} skipped` : "";
  const already = p.already ? ` · ${p.already} already set up` : "";
  return `${plural(p.files, ".env file")}${read}${skipped}${already}`;
}

function some(xs: string[]) {
  return xs.length > 4 ? `${xs.slice(0, 3).join(", ")} and ${xs.length - 3} more` : xs.join(", ");
}

function result(d: ImportDone): Child[] {
  const field = (label: string, text: string, all: string[]) => [
    el("dt", { text: label }),
    el("dd", { text, title: all.length > 1 ? all.join("\n") : null }),
  ];
  if (!d.created.length && !d.reused.length && !d.projects.length) {
    return [el("p", { class: "flush", text: "Nothing imported." })];
  }
  return [
    el(
      "dl",
      { class: "gm-fields" },
      d.created.length ? field("Added", some(d.created), d.created) : null,
      d.reused.length ? field("Already in gmgo", some(d.reused), d.reused) : null,
      d.projects.length ? field("Projects", some(d.projects), d.projects) : null,
    ),
    d.notes.length
      ? el(
          "div",
          { class: "notice-rows" },
          d.notes.map((n) =>
            el(
              "div",
              { class: "notice-row" },
              el("span", { class: "notice-icon is-warning" }, icon("TriangleAlert")),
              el("div", { class: "notice-main", text: n }),
            ),
          ),
        )
      : null,
  ];
}

function body(): Child[] {
  if (done) return result(done);
  if (scanning) {
    return [
      source(true, "Reading .env files…"),
      el(
        "div",
        { class: "import-list", "aria-busy": "true" },
        skeletonRow(),
        skeletonRow(),
        skeletonRow(),
      ),
    ];
  }
  if (!plan) {
    const code = (t: string) => el("code", { class: "inline-code", text: t });
    return [
      el(
        "p",
        { class: "flush text-ink-2" },
        "Reads ",
        code(".env"),
        ", ",
        code(".env.*"),
        ", ",
        code(".dev.vars"),
        " and ",
        code(".envrc"),
        " files in the folders you choose and the folders inside them. Each folder you choose is one project. Nothing leaves this Mac.",
      ),
    ];
  }
  if (!plan.candidates.length && plan.already) {
    return [source(false, null), el("p", { class: "flush", text: "Nothing new to import" })];
  }
  if (!plan.candidates.length) {
    return [
      source(false, null),
      el(
        "div",
        {},
        el("p", { class: "flush", text: "Nothing to import" }),
        el("p", {
          class: "flush small text-ink-2",
          text: plan.files ? filesRead(plan, " read") : "No .env files in these folders",
        }),
      ),
    ];
  }
  const cs = plan.candidates;
  const groups: Group[] = [
    { key: "keys", label: "Keys", rows: cs.filter((c) => c.suggested && !c.existing) },
    {
      key: "existing",
      label: "Already in gmgo · add to project",
      rows: cs.filter((c) => c.existing),
    },
    // Shown, not folded: the guess can be wrong, and a key missed stays in the file.
    { key: "other", label: "Other values", rows: cs.filter((c) => !c.suggested && !c.existing) },
  ];
  const projectsGroup = plan.projects.length
    ? el(
        "div",
        { class: "import-list", id: "import-projects" },
        el(
          "div",
          { class: "import-group" },
          el(
            "span",
            { class: "import-group-label" },
            "Projects",
            el("span", { class: "import-count", text: String(plan.projects.length) }),
          ),
        ),
        plan.projects.map((p) => {
          const n = cs.filter((c) => c.uses.some((u) => u.root === p.root)).length;
          return el(
            "div",
            { class: "import-row is-project" },
            el("span", { class: "gm-tile is-sm" }, icon("Folder", { size: 14 })),
            el("input", {
              type: "text",
              class: "input",
              value: projectNames.get(p.root) ?? p.name,
              spellcheck: "false",
              "aria-label": "Project name",
              on: {
                input: (e) => {
                  projectNames.set(p.root, (e.target as HTMLInputElement).value);
                  refresh();
                },
              },
            }),
            el("span", { class: "import-kind", text: plural(n, "key") }),
            el(
              "span",
              { class: "import-where" },
              el(
                "span",
                { class: "chip", title: p.root },
                icon("Folder", { size: 12 }),
                shownFolder(p.root, state.boot?.home),
              ),
            ),
          );
        }),
      )
    : null;
  return [
    source(
      true,
      filesRead(plan),
      plan.skipped_lines
        ? "Multi-line values and values built from other variables aren't read"
        : null,
    ),
    projectsGroup,
    ...groups.map(group),
  ];
}

function foot(): Child[] {
  const cancel = button("Cancel", { on: { click: closeSheet } });
  const spacer = el("span", { class: "gm-spacer" });
  if (done) return [spacer, button("Done", { variant: "primary", on: { click: closeSheet } })];
  // The next step is the primary: choosing folders until there is something to import.
  const pick = (label: string) =>
    button(label, { variant: "primary", id: "import-choose", on: { click: chooseFolders } });
  if (!plan && !scanning) return [cancel, spacer, pick("Choose project folders…")];
  if (plan && !scanning && !plan.candidates.length)
    return [cancel, spacer, pick("Add another project…")];
  importBtn = button("Import", { variant: "primary", id: "import-go", on: { click: runImport } });
  return [cancel, spacer, importBtn];
}

let sheetEl: HTMLElement | null = null;

function render() {
  rows.clear();
  heads = [];
  importBtn = null;
  const parts = [
    el(
      "div",
      { class: "gm-sheet-head" },
      el("h2", { id: "import-title", text: "Import from project" }),
      button(null, { size: "sm", icon: "X", "aria-label": "Close", on: { click: closeSheet } }),
    ),
    el("div", { class: "gm-sheet-body" }, ...body()),
    el("div", { class: "gm-sheet-foot" }, ...foot()),
  ];
  if (open && sheetEl) {
    // Reopening the sheet would run its close: the app would drop what it read.
    fill(sheetEl, ...parts);
  } else {
    sheetEl = el(
      "div",
      {
        class: "gm-sheet is-wide import-sheet",
        role: "dialog",
        "aria-modal": "true",
        "aria-labelledby": "import-title",
      },
      ...parts,
    );
    open = true;
    // Closing forgets what was read: the values live in the app until then.
    openSheet(sheetEl, () => {
      open = false;
      session++;
      sheetEl = null;
      invoke("cancel_import").catch(() => {});
    });
  }
  refresh();
}

async function chooseFolders() {
  const mine = session;
  let picked: string[];
  try {
    picked = await invoke<string[]>("pick_import_folders");
  } catch (e) {
    if (mine === session) toast(errorText(e));
    return;
  }
  // Closed meanwhile, or nothing new chosen: keep what is shown.
  if (mine !== session || picked.length <= folders.length) return;
  const before = folders;
  folders = picked;
  scanning = true;
  render();
  let next: ImportPlanView | null = null;
  try {
    next = await invoke<ImportPlanView>("scan_env_folders");
  } catch (e) {
    if (mine === session) toast(errorText(e));
  }
  // Closed while reading: the app has dropped the plan; nothing to show.
  if (mine !== session) return;
  scanning = false;
  if (next) {
    plan = next;
    projectNames.clear();
    for (const p of plan.projects) projectNames.set(p.root, p.name);
    checked.clear();
    names.clear();
    for (const c of plan.candidates) checked.set(c.id, c.suggested);
  } else {
    // Unread: choosing the same folders again reads them.
    folders = before;
  }
  render();
}

async function runImport() {
  const bad = candidates().find((c) => nameError(c));
  const parts = bad && rows.get(bad.id);
  if (parts) {
    parts.input?.scrollIntoView({ block: "nearest" });
    parts.input?.focus();
    return;
  }
  const chosen = picks().map((c) => ({ id: c.id, name: nameOf(c) }));
  if (!chosen.length) return;
  const mine = session;
  busy = true;
  refresh();
  let r: ImportDone | null = null;
  try {
    r = await invoke<ImportDone>("import_env", {
      picks: chosen,
      // An emptied name keeps the suggested one: the daemon's, for that folder.
      projects: [...projectNames]
        .filter(([, name]) => name.trim())
        .map(([root, name]) => ({ root, name: name.trim() })),
    });
    await refreshSecrets();
  } catch (e) {
    if (mine === session) toast(errorText(e));
  }
  if (mine !== session) return;
  busy = false;
  if (r) done = r;
  render();
}

export function openImport() {
  session++;
  folders = [];
  plan = null;
  done = null;
  scanning = false;
  busy = false;
  checked.clear();
  names.clear();
  render();
}

export function dropImport() {
  if (open) closeSheet();
  folders = [];
  plan = null;
}
