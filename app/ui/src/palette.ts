import { invoke } from "./api";
import { $, el, fill, icon, overlayHidden, overlayShown } from "./dom";
import { ago } from "./format";
import { copySecret, hideReveal, select } from "./secrets";
import { showView } from "./sidebar";
import { changed, loadSecrets, searchSecrets, state, typeLabel } from "./state";
import type { SecretMeta } from "./types";

const LIMIT = 8;

let quick = false;
let selected = 0;
let results: SecretMeta[] = [];

export function paletteOpen() {
  return !$("palette").hidden;
}

export function closePalette() {
  const ov = $("palette");
  ov.hidden = true;
  ov.replaceChildren();
  quick = false;
  overlayHidden("palette");
}

function input() {
  return $<HTMLInputElement>("palette-input");
}

function renderResults() {
  const q = input().value;
  results = searchSecrets(q).slice(0, LIMIT);
  if (selected >= results.length) selected = Math.max(0, results.length - 1);
  const list = $("palette-list");
  if (!results.length) {
    input().removeAttribute("aria-activedescendant");
    fill(
      list,
      el("li", {
        class: "palette-empty",
        text: state.secrets.length ? "Nothing matches." : "Nothing stored yet.",
      }),
    );
    return;
  }
  fill(
    list,
    !q.trim()
      ? el("li", { class: "palette-group", role: "presentation", text: "Recently used" })
      : null,
    results.map((s, i) => {
      const api = s.kind.type === "api";
      const used = state.lastUsed[s.name];
      return el(
        "li",
        {
          id: `palette-${i}`,
          role: "option",
          class: `palette-row${i === selected ? " is-selected" : ""}`,
          "aria-selected": String(i === selected),
          on: {
            mousemove: () => {
              if (selected !== i) {
                selected = i;
                renderResults();
              }
            },
            click: () => copy(s),
          },
        },
        el(
          "span",
          { class: `gm-tile is-sm${api ? " is-api" : ""}` },
          icon(api ? "Key" : "Lock", { size: 14 }),
        ),
        el(
          "div",
          { class: "palette-main" },
          el("div", { class: "palette-name", text: s.name }),
          el("div", {
            class: "palette-sub",
            text: [typeLabel(s), s.account, used ? `used ${ago(used.at)}` : null]
              .filter(Boolean)
              .join(" · "),
          }),
        ),
        i === selected
          ? el("span", { class: "palette-hint" }, icon("CornerDownLeft", { size: 14 }), "Copy")
          : null,
      );
    }),
  );
  input().setAttribute("aria-activedescendant", `palette-${selected}`);
}

function copy(s: SecretMeta) {
  const hide = quick;
  closePalette();
  copySecret(s.name, { hideAfter: hide });
}

function openDetails(s: SecretMeta) {
  closePalette();
  showView("secrets", { filter: { kind: "all", account: null } });
  select(s.name);
}

function onKey(e: KeyboardEvent) {
  const s = results[selected];
  if (e.key === "ArrowDown" || e.key === "ArrowUp") {
    e.preventDefault();
    if (!results.length) return;
    const step = e.key === "ArrowDown" ? 1 : -1;
    selected = (selected + step + results.length) % results.length;
    renderResults();
  } else if (e.key === "Enter") {
    e.preventDefault();
    if (!s) return;
    if (e.metaKey || e.ctrlKey) openDetails(s);
    else copy(s);
  } else if (e.key === "Escape") {
    e.preventDefault();
    e.stopPropagation();
    if (input().value) {
      input().value = "";
      selected = 0;
      renderResults();
    } else {
      const hide = quick;
      closePalette();
      if (hide) invoke("hide_window");
    }
  }
}

function kbd(text: string) {
  return el("kbd", { class: "gm-kbd", text });
}

export function openPalette({ quickMode = false }: { quickMode?: boolean } = {}) {
  quick = quickMode;
  selected = 0;
  const ov = $("palette");
  const field = el("input", {
    type: "text",
    id: "palette-input",
    class: "palette-input",
    placeholder: "Search secrets",
    "aria-label": "Search secrets",
    role: "combobox",
    "aria-controls": "palette-list",
    "aria-expanded": "true",
    autocomplete: "off",
    spellcheck: "false",
    on: {
      input: () => {
        selected = 0;
        renderResults();
      },
      keydown: onKey,
    },
  });
  fill(
    ov,
    el(
      "div",
      { class: "palette", role: "dialog", "aria-modal": "true", "aria-label": "Search" },
      el("div", { class: "palette-head" }, icon("Search", { size: 18 }), field),
      el("ul", { id: "palette-list", class: "palette-list", role: "listbox" }),
      el(
        "div",
        { class: "palette-foot" },
        el("span", {}, kbd("↑↓"), " Select"),
        el("span", {}, kbd("↵"), " Copy"),
        el("span", {}, kbd("⌘↵"), " Open"),
        el("span", {}, kbd("esc"), " Close"),
      ),
    ),
  );
  ov.hidden = false;
  overlayShown("palette");
  renderResults();
  field.focus();
}

/** An open sheet stays under quick search, with what was typed in it. */
export function startQuickSearch() {
  hideReveal();
  openPalette({ quickMode: true });
  loadSecrets()
    .then(() => {
      changed();
      if (paletteOpen()) renderResults();
    })
    .catch(() => {});
}

export function initPalette() {
  $("palette").addEventListener("mousedown", (e) => {
    if (e.target === $("palette")) closePalette();
  });
}
