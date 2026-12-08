import { call } from "./api";
import { $, button, el, errorText, fill, icon, toast } from "./dom";
import { ago } from "./format";
import { registerView, renderSidebar, showView } from "./sidebar";
import { changed, loadDeleted, refreshSecrets, state } from "./state";
import type { DeletedView } from "./types";

async function reload() {
  try {
    await loadDeleted();
  } catch (e) {
    toast(errorText(e));
  }
  render();
  renderSidebar();
}

async function restore(d: DeletedView) {
  try {
    await call({ op: "restore_deleted", id: d.id });
    toast(`Restored ${d.name}`);
    await refreshSecrets();
  } catch (e) {
    toast(errorText(e));
  }
  await reload();
  if (!state.deleted.length) showView("secrets", { filter: { kind: "all", account: null } });
}

async function purge(d: DeletedView) {
  try {
    await call({ op: "purge_deleted", id: d.id });
    toast(`Deleted ${d.name} for good`);
  } catch (e) {
    toast(errorText(e));
  }
  await reload();
  changed();
}

function row(d: DeletedView) {
  const api = d.kind.type === "api";
  const actions = el("div", { class: "actions" });
  const idle = () =>
    fill(
      actions,
      button("Delete now…", { size: "sm", on: { click: ask } }),
      button("Restore", { size: "sm", on: { click: () => restore(d) } }),
    );
  const ask = () =>
    fill(
      actions,
      el("span", { class: "muted", text: `Delete ${d.name} for good?` }),
      button("Delete", { size: "sm", class: "is-danger", on: { click: () => purge(d) } }),
      button("Keep", { size: "sm", on: { click: idle } }),
    );
  idle();
  return el(
    "div",
    { class: "notice-row", "data-id": d.id },
    el(
      "span",
      { class: `gm-tile is-sm${api ? " is-api" : ""}` },
      icon(api ? "Key" : "Lock", { label: api ? "API key" : "Password", size: 14 }),
    ),
    el(
      "div",
      { class: "notice-main" },
      el("div", { class: "notice-text", text: d.name }),
      el("div", {
        class: "muted small",
        text: `${api ? "API key" : "Password"} · deleted ${ago(d.deleted_at)}`,
      }),
    ),
    actions,
  );
}

function render() {
  fill(
    $("trash-page"),
    state.deleted.length
      ? el("div", { class: "notice-rows" }, state.deleted.map(row))
      : el("p", { class: "empty", text: "Nothing deleted in the last 30 days." }),
  );
}

export function initTrash() {
  registerView("trash", reload);
}
