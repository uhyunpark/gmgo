import { call } from "./api";
import {
  button,
  checkBox,
  el,
  errorText,
  icon,
  toast,
  fill,
  segmented,
  selectMenu,
  type Props,
  type SelectMenu,
} from "./dom";
import { daysFromToday, isoDate, parseIsoDate, relDays, utcDate } from "./format";
import { projectChip, projectMenu } from "./secrets";
import { closeSheet, closeSheetOf, openSheet } from "./sheet";
import { accounts, NAME, NAME_RULE, refreshSecrets, state } from "./state";
import type { PutSecretResult, SecretKind, SecretMeta } from "./types";

type ExpiryChoice = "never" | "90d" | "1y" | "date";

const EXPIRY_CHOICES: [ExpiryChoice, string][] = [
  ["never", "Never"],
  ["90d", "90 days"],
  ["1y", "1 year"],
  ["date", "Date"],
];

interface Fields {
  /** API key or Password; only the Add sheet has it. */
  kind: HTMLDivElement | null;
  name: HTMLInputElement;
  nameHint: HTMLSpanElement;
  value: HTMLInputElement;
  account: SelectMenu;
  accountName: HTMLInputElement;
  tags: HTMLInputElement;
  url: HTMLInputElement;
  note: HTMLTextAreaElement;
  projectChips: HTMLDivElement;
  expiryDate: HTMLInputElement;
}

interface EditForm {
  meta: SecretMeta | null;
  kind: "api" | "env";
  projects: string[];
  expiry: ExpiryChoice;
  f: Fields;
  original: { expires_at: number | null | undefined; iso: string };
}

let form: EditForm | null = null;

/** The open sheet's form. Only that sheet's controls call this, so there is one. */
function openForm(): EditForm {
  if (!form) throw new Error("no secret sheet is open");
  return form;
}

export function isEditing() {
  return !!form && !!form.meta;
}

function input(props: Props) {
  return el("input", { type: "text", class: "input", spellcheck: "false", ...props });
}

function labelText(text: string, required = false) {
  return el("span", {}, text, required ? el("span", { class: "req-tag", text: "Required" }) : null);
}

function labelled(
  text: string,
  control: HTMLElement,
  hint: string | HTMLElement | null = null,
  cls = "",
  required = false,
) {
  return el(
    "label",
    { class: `gm-field ${cls}`.trim() },
    labelText(text, required),
    control,
    typeof hint === "string" ? el("span", { class: "gm-hint", text: hint }) : hint,
  );
}

/** On the Add sheet, a taken name is said under the field; saving it would replace that secret. */
function checkName() {
  const fm = openForm();
  if (fm.meta) return true;
  const name = fm.f.name.value.trim();
  const problem =
    name && !NAME.test(name)
      ? NAME_RULE
      : state.secrets.some((s) => s.name === name)
        ? `${name} already exists. Give this key its own name.`
        : "";
  fm.f.nameHint.textContent = problem;
  fm.f.nameHint.hidden = !problem;
  return !problem;
}

function renderProjects() {
  const fm = openForm();
  fill(
    fm.f.projectChips,
    fm.projects.map((p, i) =>
      projectChip(
        fm.meta,
        p,
        el(
          "button",
          {
            type: "button",
            class: "chip-remove",
            "aria-label": `Remove ${p}`,
            on: {
              click: () => {
                openForm().projects.splice(i, 1);
                renderProjects();
              },
            },
          },
          icon("X", { size: 12 }),
        ),
      ),
    ),
  );
  fm.f.projectChips.hidden = !fm.projects.length;
}

function projectsField() {
  const fm = openForm();
  fm.f.projectChips = el("div", { class: "gm-chips project-chips" });
  const anchor = el("span", { class: "gm-menu-anchor" });
  anchor.append(
    button("Add", {
      size: "sm",
      icon: "Plus",
      id: "f-project-add",
      "aria-haspopup": "menu",
      on: {
        click: () =>
          projectMenu(anchor, fm.projects, (next) => {
            fm.projects = next;
            renderProjects();
          }),
      },
    }),
  );
  renderProjects();
  return el(
    "div",
    { class: "gm-field" },
    el("div", { class: "gm-field-head" }, el("span", { text: "Projects" }), anchor),
    fm.f.projectChips,
  );
}

function expiryPicker(current: number | null | undefined) {
  const fm = openForm();
  fm.expiry = current == null ? "never" : "date";
  const date = input({
    id: "f-expiry-date",
    value: isoDate(current),
    placeholder: "YYYY-MM-DD",
    "aria-label": "Expiry date",
    inputmode: "numeric",
    on: { input: () => renderExpiry() },
  });
  const preview = el("span", { class: "num muted" });
  const hint = el("span", { class: "gm-hint" });
  const seg = segmented("Expires", EXPIRY_CHOICES, fm.expiry, (v) => {
    openForm().expiry = v;
    renderExpiry();
    if (v === "date") date.focus();
  });
  const row = el("div", { class: "expiry-row" }, date, preview);
  fm.f.expiryDate = date;
  fm.original = { expires_at: current, iso: isoDate(current) };

  const renderExpiry = () => {
    const expiry = openForm().expiry;
    row.hidden = expiry !== "date";
    const ts = expiryValue();
    if (expiry === "date") {
      // A typed date is a number or undefined, never null.
      preview.textContent = !date.value.trim()
        ? ""
        : ts == null
          ? "Not a date"
          : `${utcDate(ts)} · ${relDays(ts)}`;
    }
    // 90d and 1y always give a date.
    hint.hidden = expiry === "never";
    hint.textContent =
      expiry === "date" || ts == null
        ? "gmgo reminds you 14 days before."
        : `${utcDate(ts)}. gmgo reminds you 14 days before.`;
  };
  renderExpiry();
  return el(
    "fieldset",
    { class: "gm-field plain" },
    el("legend", { text: "Expires" }),
    seg,
    row,
    hint,
  );
}

/** Unix seconds, null for never, or undefined when the typed date is not one. */
function expiryValue(): number | null | undefined {
  const fm = openForm();
  switch (fm.expiry) {
    case "never":
      return null;
    case "90d":
      return daysFromToday(90);
    case "1y":
      return daysFromToday(365);
    default: {
      const v = fm.f.expiryDate.value.trim();
      if (v === fm.original.iso && fm.original.expires_at != null) {
        return fm.original.expires_at;
      }
      return parseIsoDate(v) ?? undefined;
    }
  }
}

function typeField() {
  const fm = openForm();
  const seg = segmented(
    "Type",
    KINDS,
    fm.kind,
    (v) => {
      fm.kind = v;
    },
    { id: "f-kind" },
  );
  fm.f.kind = seg;
  return el("fieldset", { class: "gm-field plain" }, el("legend", { text: "Type" }), seg);
}

const KINDS: ["api" | "env", string][] = [
  ["api", "API key"],
  ["env", "Password"],
];

/** The form never asks for an address: an agent gives one with each request. */
function collectKind(): SecretKind {
  if (openForm().kind === "env") return { type: "env" };
  return { type: "api", upstream: "", header: "authorization", prefix: "Bearer " };
}

function valueField(meta: SecretMeta | null) {
  const f = openForm().f;
  f.value = el("input", {
    id: "f-value",
    type: "password",
    class: "input",
    autocomplete: "new-password",
    spellcheck: "false",
    required: !meta,
    placeholder: meta ? "Leave empty to keep the current value" : "Paste the key or password",
  });
  const show = button("Show", {
    size: "sm",
    icon: "Eye",
    on: {
      click: () => {
        const hidden = f.value.type === "password";
        f.value.type = hidden ? "text" : "password";
        // button() puts the label's text node after the icon.
        const text = show.lastChild;
        if (!text) throw new Error("Show has no label");
        text.textContent = hidden ? "Hide" : "Show";
      },
    },
  });
  return show;
}

const NEW_ACCOUNT = "\u0000new";

/** One of the accounts in use, or a new one typed in: a typo makes no second account. */
function accountField(current: string) {
  const f = openForm().f;
  const known = accounts();
  const typed = !!current && !known.has(current);
  f.accountName = input({
    id: "f-account-new",
    "aria-label": "New account",
    placeholder: "personal, work org…",
    value: typed ? current : "",
  });
  f.accountName.hidden = !typed;
  f.account = selectMenu(
    [
      { value: "", label: "None" },
      ...[...known].map(([a, c]) => ({ value: a, label: a, dot: c })),
      { value: NEW_ACCOUNT, label: "New account…", icon: "Plus", apart: true },
    ],
    typed ? NEW_ACCOUNT : current,
    (v) => {
      f.accountName.hidden = v !== NEW_ACCOUNT;
      if (v === NEW_ACCOUNT) f.accountName.focus();
    },
    { id: "f-account" },
  );
  return el("div", { class: "account-field" }, f.account.root, f.accountName);
}

export function openEdit(
  meta: SecretMeta | null = null,
  { account = null, project = null }: { account?: string | null; project?: string | null } = {},
) {
  // The inputs and the original expiry are filled in below, before anything reads them.
  form = {
    meta,
    projects: meta ? [...(meta.projects || [])] : project ? [project] : [],
    expiry: "never",
    kind: "api",
    f: { kind: null },
  } as EditForm;
  const f = form.f;
  const type = meta ? null : typeField();
  f.name = input({
    id: "f-name",
    required: true,
    readonly: !!meta,
    value: meta ? meta.name : "",
    placeholder: "e.g. openai, db-prod",
  });
  f.nameHint = el("span", { class: "gm-hint error-text", id: "f-name-hint", hidden: true });
  f.name.addEventListener("input", () => checkName());
  const show = valueField(meta);
  const accountBox = accountField(meta?.account || account || "");
  f.tags = input({
    id: "f-tags",
    value: (meta?.tags || []).join(", "),
    placeholder: "llm, work",
  });
  f.url = input({
    id: "f-url",
    value: meta?.url || "",
    placeholder: "https://… the page where you created it",
  });
  f.note = el(
    "textarea",
    {
      id: "f-note",
      class: "input note-input",
      rows: "2",
      placeholder: "What it's for, limits, who issued it…",
    },
    meta?.note || "",
  );

  const title = meta ? `Edit ${meta.name}` : "Add a secret";
  const sheet = el(
    "form",
    {
      class: "gm-sheet",
      role: "dialog",
      "aria-modal": "true",
      "aria-labelledby": "sheet-title",
      autocomplete: "off",
      on: { submit: save },
    },
    el(
      "div",
      { class: "gm-sheet-head" },
      el("h2", { id: "sheet-title", text: title }),
      button(null, { size: "sm", icon: "X", "aria-label": "Close", on: { click: closeSheet } }),
    ),
    el(
      "div",
      { class: "gm-sheet-body" },
      type,
      labelled("Name", f.name, f.nameHint, "", true),
      el(
        "label",
        { class: "gm-field" },
        labelText("Value", !meta),
        el("div", { class: "value-field" }, f.value, show),
      ),
      labelled("Account", accountBox),
      projectsField(),
      expiryPicker(meta ? meta.expires_at : null),
      labelled("Tags", f.tags, "Comma separated."),
      labelled("Managed at", f.url),
      labelled("Note", f.note),
    ),
    el(
      "div",
      { class: "gm-sheet-foot" },
      button("Cancel", { on: { click: closeSheet } }),
      el("span", { class: "gm-spacer" }),
      el("button", { type: "submit", class: "btn btn-primary" }, meta ? "Save changes" : "Save"),
    ),
  );
  // Opening a sheet closes the one before it; that close must not clear this form.
  const mine = form;
  openSheet(sheet, () => {
    if (form === mine) form = null;
  });
  const first = meta ? f.account.button : f.kind?.querySelector("button");
  if (!first) throw new Error("the Add sheet has no type");
  first.focus();
}

function accountValue() {
  const f = openForm().f;
  return f.account.value === NEW_ACCOUNT ? f.accountName.value.trim() : f.account.value;
}

function collectInfo() {
  const fm = openForm();
  const f = fm.f;
  return {
    note: f.note.value.trim() || null,
    account: accountValue() || null,
    url: f.url.value.trim() || null,
    expires_at: expiryValue(),
    tags: f.tags.value
      .split(",")
      .map((t) => t.trim())
      .filter(Boolean),
    projects: [...fm.projects],
  };
}

async function save(ev: SubmitEvent) {
  ev.preventDefault();
  const fm = openForm();
  const f = fm.f;
  const editing = fm.meta;
  const name = f.name.value.trim();
  if (!checkName()) {
    f.name.focus();
    return;
  }
  const info = collectInfo();
  if (info.expires_at === undefined) {
    toast("Expires: type a date as YYYY-MM-DD");
    f.expiryDate.focus();
    return;
  }
  const value = f.value.value;
  // save listens on the sheet's form, so that is the target.
  const sheet = ev.target as HTMLFormElement;
  const submit = sheet.querySelector<HTMLButtonElement>("button[type=submit]");
  if (!submit) throw new Error("the sheet has no submit button");
  submit.disabled = true;
  try {
    if (editing && !value) {
      await call({ op: "update_secret_info", name, info });
      toast(`Saved ${name}`);
      closeSheetOf(sheet);
    } else {
      const kind = editing ? editing.kind : collectKind();
      const r = await call<PutSecretResult>({ op: "put_secret", name, kind, value, info });
      toast(
        editing
          ? `Replaced the value of ${name}`
          : `${r.outcome === "created" ? "Added" : "Updated"} ${name}`,
      );
      if (closeSheetOf(sheet) && editing && info.projects.length) {
        showRotateChecklist(name, info.projects);
      }
    }
    f.value.value = "";
    await refreshSecrets();
  } catch (e) {
    // Refused (a name taken meanwhile, the vault unwritable): the value stays to try again.
    toast(errorText(e));
  } finally {
    submit.disabled = false;
  }
}

function showRotateChecklist(name: string, projects: string[]) {
  openSheet(
    el(
      "div",
      {
        class: "gm-sheet",
        role: "dialog",
        "aria-modal": "true",
        "aria-labelledby": "rotate-title",
      },
      el(
        "div",
        { class: "gm-sheet-head" },
        el("h2", { id: "rotate-title", text: `New value saved for ${name}` }),
      ),
      el(
        "div",
        { class: "gm-sheet-body" },
        el("p", { class: "flush text-ink-2", text: "Update it in these projects:" }),
        el(
          "div",
          { class: "rotate-items" },
          projects.map((p) => el("label", {}, checkBox().mark, el("span", { text: p }))),
        ),
      ),
      el(
        "div",
        { class: "gm-sheet-foot" },
        el("span", { class: "gm-spacer" }),
        button("Done", { variant: "primary", on: { click: closeSheet } }),
      ),
    ),
  );
}
