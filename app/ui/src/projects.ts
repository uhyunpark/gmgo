import { invoke } from "./api";
import { button, el, errorText, fill, icon, toast } from "./dom";
import { shownFolder } from "./format";
import { closeSheet, closeSheetOf, openSheet } from "./sheet";
import { project, refreshSecrets, state } from "./state";

const reload = () => refreshSecrets().catch((e) => toast(errorText(e)));

/**
 * A folder for project `name` from the native picker: added, or in place of
 * `replace` (the folder moved), its keys' set-up moving with it.
 */
export async function chooseProjectFolder(name: string, replace: string | null = null) {
  try {
    const folder = await invoke<string | null>("choose_project_folder", { name, replace });
    if (folder) await reload();
  } catch (e) {
    toast(errorText(e));
  }
}

let editing: string | null = null;
let sheetEl: HTMLElement | null = null;
let confirming = false;
/** Kept across redraws, so a name being typed survives Change… and Remove. */
let nameInput: HTMLInputElement | null = null;

export function openProjectEdit(name: string) {
  editing = name;
  confirming = false;
  sheetEl = null;
  nameInput = null;
  render();
}

function folderRow(name: string, folder: string, missing: boolean) {
  return el(
    "div",
    { class: "folder-row" },
    el(
      "span",
      { class: missing ? "folder-icon is-warning" : "folder-icon" },
      icon(missing ? "TriangleAlert" : "Folder"),
    ),
    el("span", {
      class: "folder-path",
      text: shownFolder(folder, state.boot?.home),
      title: folder,
    }),
    missing ? el("span", { class: "gm-badge is-warning", text: "Not found" }) : null,
    button("Change…", {
      size: "sm",
      on: { click: () => chooseProjectFolder(name, folder).then(render) },
    }),
    button(null, {
      size: "sm",
      icon: "X",
      "aria-label": `Remove ${shownFolder(folder, state.boot?.home)}`,
      title: "Remove",
      on: {
        click: async () => {
          try {
            await invoke("remove_project_folder", { name, folder });
          } catch (e) {
            toast(errorText(e));
          }
          await reload();
          render();
        },
      },
    }),
  );
}

function render() {
  const p = editing ? project(editing) : null;
  if (!p) {
    if (sheetEl) closeSheetOf(sheetEl);
    return;
  }
  nameInput ??= el("input", {
    type: "text",
    class: "input",
    id: "project-name",
    value: p.name,
    spellcheck: "false",
  });
  const name = nameInput;
  const save = async (e: Event) => {
    e.preventDefault();
    const sheet = sheetEl;
    const to = name.value.trim();
    if (to && to !== p.name) {
      try {
        await invoke("rename_project", { name: p.name, to });
      } catch (err) {
        toast(errorText(err));
        return;
      }
      if (state.filter.project === p.name) state.filter = { ...state.filter, project: to };
      await reload();
    }
    if (sheet) closeSheetOf(sheet);
  };
  const remove = button(confirming ? `Delete ${p.name}?` : "Delete project", {
    icon: "Trash2",
    class: "is-danger",
    id: "project-delete",
    on: {
      click: async () => {
        // A second click: the keys stay, only the project and its set-up go.
        if (!confirming) {
          confirming = true;
          render();
          return;
        }
        const sheet = sheetEl;
        try {
          await invoke("delete_project", { name: p.name });
        } catch (err) {
          toast(errorText(err));
          return;
        }
        if (sheet) closeSheetOf(sheet);
        await reload();
      },
    },
  });
  const parts = [
    el(
      "div",
      { class: "gm-sheet-head" },
      el("h2", { id: "project-title", text: "Edit project" }),
      button(null, { size: "sm", icon: "X", "aria-label": "Close", on: { click: closeSheet } }),
    ),
    el(
      "div",
      { class: "gm-sheet-body" },
      el("label", { class: "gm-field" }, el("span", { text: "Name" }), name),
      el(
        "div",
        { class: "gm-field" },
        el("span", { text: "Folders" }),
        el(
          "div",
          { class: "folder-rows" },
          p.folders.map((f) => folderRow(p.name, f, p.missing.includes(f))),
          el(
            "div",
            { class: "folder-add" },
            button("Add folder…", {
              size: "sm",
              icon: "Plus",
              on: { click: () => chooseProjectFolder(p.name).then(render) },
            }),
          ),
        ),
      ),
      el("p", {
        class: "gm-hint flush",
        text: "Agents in these folders and the folders inside them use this project's keys.",
      }),
    ),
    el(
      "div",
      { class: "gm-sheet-foot" },
      remove,
      el("span", { class: "gm-spacer" }),
      button("Cancel", { on: { click: closeSheet } }),
      button("Save", { variant: "primary", type: "submit" }),
    ),
  ];
  if (sheetEl?.isConnected) {
    const focused = document.activeElement?.id;
    fill(sheetEl, ...parts);
    if (focused) document.getElementById(focused)?.focus();
    return;
  }
  sheetEl = el(
    "form",
    {
      class: "gm-sheet",
      role: "dialog",
      "aria-modal": "true",
      "aria-labelledby": "project-title",
      on: { submit: save },
    },
    ...parts,
  );
  openSheet(sheetEl, () => {
    editing = null;
    sheetEl = null;
    nameInput = null;
  });
  name.focus();
}
