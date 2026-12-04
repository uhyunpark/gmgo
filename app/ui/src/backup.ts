import { invoke } from "./api";
import { button, checkBox, el, errorText, fill, toast } from "./dom";
import { ago, plural } from "./format";
import { closeSheet, closeSheetOf, openSheet } from "./sheet";
import { refreshLock } from "./sidebar";
import { refreshSecrets, state } from "./state";
import type { BackupInfo, ExportSummary, ImportReport } from "./types";

/** The backup sheet up now: passphrases don't stay in the window once gmgo locks. */
let shown: HTMLElement | null = null;

function status() {
  const st = state.status;
  if (!st) return [];
  const badge = (cls: string, text: string) => el("span", { class: `gm-badge ${cls}`, text });
  if (st.secrets === 0) return [el("span", { class: "muted", text: "Nothing to back up yet" })];
  if (st.last_backup_at == null) return [badge("is-warning", "Never backed up")];
  const n = st.unbacked_changes;
  return [
    n
      ? badge("is-warning", `${plural(n, "change")} not backed up`)
      : badge("is-good", `Backed up ${ago(st.last_backup_at)}`),
  ];
}

function renderStatus() {
  const box = document.getElementById("backup-status");
  if (box) fill(box, status());
}

function passField(id: string, label: string, autocomplete: string, hint?: string) {
  const input = el("input", {
    type: "password",
    id,
    class: "input",
    autocomplete,
    minlength: autocomplete === "new-password" ? "12" : null,
    required: "",
    placeholder: hint ? "At least 12 characters" : null,
  });
  return {
    input,
    field: el(
      "label",
      { class: "gm-field" },
      el("span", { text: label }),
      input,
      hint ? el("span", { class: "gm-hint", text: hint }) : null,
    ),
  };
}

function sheet(
  id: string,
  title: string,
  submit: HTMLButtonElement,
  onSubmit: (form: HTMLFormElement) => unknown,
  ...body: (Node | null)[]
) {
  const form: HTMLFormElement = el(
    "form",
    {
      class: "gm-sheet",
      id,
      role: "dialog",
      "aria-modal": "true",
      "aria-labelledby": `${id}-title`,
      autocomplete: "off",
      on: {
        submit: (ev: Event) => {
          ev.preventDefault();
          onSubmit(form);
        },
      },
    },
    el(
      "div",
      { class: "gm-sheet-head" },
      el("h2", { id: `${id}-title`, text: title }),
      button(null, { size: "sm", icon: "X", "aria-label": "Close", on: { click: closeSheet } }),
    ),
    el("div", { class: "gm-sheet-body" }, ...body),
    el(
      "div",
      { class: "gm-sheet-foot" },
      button("Cancel", { on: { click: closeSheet } }),
      el("span", { class: "gm-spacer" }),
      submit,
    ),
  );
  shown = form;
  openSheet(form, () => {
    shown = null;
  });
  return form;
}

function openSave() {
  const p1 = passField("export-pass", "Passphrase", "new-password", "Can't be recovered if lost.");
  const p2 = passField("export-pass2", "Repeat passphrase", "new-password");
  const submit = el("button", { type: "submit", class: "btn btn-primary" }, "Save backup…");
  sheet(
    "export-form",
    "Save a backup",
    submit,
    async (form) => {
      if (p1.input.value !== p2.input.value) return toast("Passphrases don't match");
      submit.disabled = true;
      try {
        const r = await invoke<ExportSummary | null>("export_backup", {
          passphrase: p1.input.value,
        });
        if (!r) return;
        closeSheetOf(form);
        toast(`Backed up ${plural(r.secrets, "secret")}`);
        await refreshLock();
        renderStatus();
      } catch (e) {
        toast(errorText(e));
      } finally {
        submit.disabled = false;
      }
    },
    p1.field,
    p2.field,
  );
  p1.input.focus();
}

function restored(r: ImportReport) {
  const parts = [
    r.added.length ? `${plural(r.added.length, "secret")} added` : null,
    r.updated.length ? `${r.updated.length} replaced` : null,
    r.skipped.length ? `${r.skipped.length} kept` : null,
  ].filter(Boolean);
  return r.added.length || r.updated.length
    ? `Restored: ${parts.join(", ")}`
    : `Nothing to restore: ${parts.join(", ")}`;
}

/** The app keeps which file was chosen in its dialog: the window can't name another. */
async function openRestore() {
  let info: BackupInfo | null;
  try {
    info = await invoke<BackupInfo | null>("pick_backup");
  } catch (e) {
    return toast(errorText(e));
  }
  if (!info) return;
  const pass = passField("import-pass", "Passphrase", "current-password");
  const { box: overwrite, mark } = checkBox({ id: "import-overwrite" });
  const result = el("p", { class: "error-text flush", id: "import-result", role: "status" });
  result.hidden = true;
  const submit = el("button", { type: "submit", class: "btn btn-primary" }, "Restore");
  sheet(
    "import-form",
    "Restore from a backup",
    submit,
    async (form) => {
      submit.disabled = true;
      try {
        const r = await invoke<ImportReport>("import_backup", {
          passphrase: pass.input.value,
          overwrite: overwrite.checked,
        });
        closeSheetOf(form);
        toast(restored(r));
        await refreshSecrets();
      } catch (e) {
        result.textContent = errorText(e);
        result.hidden = false;
        pass.input.value = "";
        pass.input.focus();
      } finally {
        submit.disabled = false;
      }
    },
    el("p", {
      class: "flush",
      id: "import-file",
      text: `${info.path.split("/").pop()} · ${plural(info.secrets, "secret")}, saved ${ago(info.created_at)}`,
    }),
    pass.field,
    el("label", { class: "inline-check" }, mark, "Replace secrets that already exist"),
    result,
  );
  pass.input.focus();
}

/** Settings' Save backup row: what is backed up, then Save. */
export function saveControl() {
  return [
    el("span", { class: "backup-status", id: "backup-status" }, status()),
    button("Save backup…", { size: "sm", id: "export-open", on: { click: openSave } }),
  ];
}

export function restoreControl() {
  return button("Choose backup file…", {
    size: "sm",
    id: "import-pick",
    on: { click: openRestore },
  });
}

export function clearPassphrases() {
  if (shown) closeSheetOf(shown);
}
