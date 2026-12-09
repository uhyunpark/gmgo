// Every string from the vault (names, notes, projects) can come from an agent,
// so text goes in through textContent only: never innerHTML.
import { ICONS } from "../style/icons.js";

export type IconName = keyof typeof ICONS;

type Leaf = Node | string | number | null | undefined | false;
/** A child for el() and fill(). Arrays are flattened one level only (`.flat()`). */
export type Child = Leaf | readonly Leaf[];

type Handlers = { [K in keyof HTMLElementEventMap]?: (ev: HTMLElementEventMap[K]) => unknown };

export interface Props {
  on?: Handlers;
  [attr: string]: unknown;
}

export function $<T extends HTMLElement = HTMLElement>(id: string): T {
  const n = document.getElementById(id);
  if (!n) throw new Error(`index.html has no #${id}`);
  return n as T;
}

export function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  props: Props = {},
  ...children: Child[]
): HTMLElementTagNameMap[K] {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v == null || v === false) continue;
    if (k === "class") n.className = String(v);
    else if (k === "text") n.textContent = String(v);
    else if (k === "on") {
      for (const [ev, fn] of Object.entries(v as Record<string, EventListener>)) {
        n.addEventListener(ev, fn);
      }
    } else n.setAttribute(k, v === true ? "" : String(v));
  }
  append(n, children);
  return n;
}

export function fill<T extends ParentNode>(n: T, ...children: Child[]): T {
  n.replaceChildren();
  append(n, children);
  return n;
}

function append(n: ParentNode, children: Child[]) {
  for (const c of children.flat()) {
    if (c != null && c !== false) {
      n.append(c instanceof Node ? c : document.createTextNode(String(c)));
    }
  }
}

const SVG = "http://www.w3.org/2000/svg";

// icons.js is generated JSON-like data, so TypeScript infers loose arrays
// where each icon really is a list of [tag, attributes] pairs.
const SHAPES = ICONS as Record<IconName, [tag: string, attrs: Record<string, string>][]>;

/** A drawn box over a real checkbox, which keeps the keyboard and the label. */
export function checkBox(props: Props = {}) {
  const box: HTMLInputElement = el("input", { type: "checkbox", ...props });
  const mark = el(
    "span",
    { class: "gm-check" },
    box,
    el("span", { "aria-hidden": "true" }, icon("Check", { size: 12 })),
  );
  return { box, mark };
}

export interface SelectChoice {
  value: string;
  label: string;
  /** An account's colour (1 to 5): its dot before the label. */
  dot?: number;
  icon?: IconName;
  /** A separator line above it, for the choice that makes something new. */
  apart?: boolean;
}

export interface SelectMenu {
  root: HTMLSpanElement;
  button: HTMLButtonElement;
  readonly value: string;
}

/** A `<select>` opens the system's own menu, which WebKit gives a page no way to style. */
export function selectMenu(
  choices: SelectChoice[],
  value: string,
  change: (v: string) => void,
  props: Props = {},
): SelectMenu {
  let current = value;
  let list: HTMLDivElement | null = null;
  const lead = (c: SelectChoice | undefined) =>
    c?.dot
      ? el("span", { class: `acct-dot is-c${c.dot}`, "aria-hidden": "true" })
      : c?.icon
        ? icon(c.icon)
        : null;
  const text = el("span", { class: "gm-select-text" });
  const show = () => {
    const c = choices.find((x) => x.value === current);
    fill(text, lead(c), el("span", { text: c?.label ?? "" }));
  };
  const trigger = el(
    "button",
    {
      type: "button",
      class: "input gm-select-button",
      "aria-haspopup": "listbox",
      "aria-expanded": "false",
      ...props,
    },
    text,
    icon("ChevronDown", { size: 14 }),
  );
  const root = el("span", { class: "gm-select" }, trigger);
  const outside = (e: Event) => {
    if (!root.contains(e.target as Node)) close(false);
  };
  const close = (refocus = true) => {
    list?.remove();
    list = null;
    root.closest(".gm-sheet-body")?.classList.remove("is-menu-open");
    trigger.setAttribute("aria-expanded", "false");
    document.removeEventListener("pointerdown", outside, true);
    if (refocus) trigger.focus();
  };
  const pick = (v: string) => {
    close();
    if (v === current) return;
    current = v;
    show();
    change(v);
  };
  const open = () => {
    const items = choices.map((c) =>
      el(
        "button",
        {
          type: "button",
          class: "gm-menu-item",
          role: "option",
          "aria-selected": String(c.value === current),
          on: {
            click: (e: Event) => {
              // Inside a <label>, WebKit passes the click on to the label's
              // first control, the trigger, which would open the list again.
              e.preventDefault();
              pick(c.value);
            },
          },
        },
        lead(c) ?? el("span", { class: "gm-menu-blank", "aria-hidden": "true" }),
        el("span", { text: c.label }),
        c.value === current ? icon("Check") : null,
      ),
    );
    const menu = el(
      "div",
      { class: "popover gm-menu gm-select-list", role: "listbox" },
      choices.flatMap((c, i) => [c.apart ? el("div", { class: "gm-menu-sep" }) : null, items[i]]),
    );
    menu.addEventListener("keydown", (e) => {
      if (e.key === "ArrowDown" || e.key === "ArrowUp") {
        e.preventDefault();
        const at = items.indexOf(document.activeElement as HTMLButtonElement);
        const step = e.key === "ArrowDown" ? 1 : -1;
        items[(at + step + items.length) % items.length]?.focus();
      } else if (e.key === "Escape") {
        // The list only: in a sheet, Esc would close the sheet too.
        e.preventDefault();
        e.stopPropagation();
        close();
      } else if (e.key === "Tab") close();
    });
    list = menu;
    root.append(menu);
    // A sheet's body scrolls inside, which would cut the list off at its edge.
    root.closest(".gm-sheet-body")?.classList.add("is-menu-open");
    trigger.setAttribute("aria-expanded", "true");
    document.addEventListener("pointerdown", outside, true);
    (items.find((_, i) => choices[i]?.value === current) ?? items[0])?.focus();
  };
  trigger.addEventListener("click", () => (list ? close() : open()));
  trigger.addEventListener("keydown", (e) => {
    if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
    e.preventDefault();
    if (!list) open();
  });
  show();
  return {
    root,
    button: trigger,
    get value() {
      return current;
    },
  };
}

export function icon(
  name: IconName,
  { size = 16, label = null }: { size?: number; label?: string | null } = {},
) {
  const svg = document.createElementNS(SVG, "svg");
  const attrs = {
    width: size,
    height: size,
    viewBox: "0 0 24 24",
    fill: "none",
    stroke: "currentColor",
    "stroke-width": 2,
    "stroke-linecap": "round",
    "stroke-linejoin": "round",
    class: "gm-icon",
  };
  for (const [k, v] of Object.entries(attrs)) svg.setAttribute(k, String(v));
  if (label) {
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", label);
  } else {
    svg.setAttribute("aria-hidden", "true");
  }
  for (const [tag, a] of SHAPES[name] || []) {
    const n = document.createElementNS(SVG, tag);
    for (const [k, v] of Object.entries(a)) n.setAttribute(k, String(v));
    svg.append(n);
  }
  return svg;
}

interface ButtonOptions extends Props {
  variant?: "primary" | "secondary";
  size?: "sm" | null;
  icon?: IconName | null;
}

export function button(
  label: string | null,
  { variant = "secondary", size = null, icon: ic = null, ...props }: ButtonOptions = {},
) {
  const cls = [
    "btn",
    `btn-${variant}`,
    size === "sm" && "btn-sm",
    !label && "btn-icon",
    props.class,
  ]
    .filter(Boolean)
    .join(" ");
  return el("button", { type: "button", ...props, class: cls }, ic && icon(ic), label);
}

/** A press only moves `aria-pressed`: the buttons stay, so keyboard focus stays on the one pressed. */
export function segmented<T>(
  label: string,
  choices: readonly (readonly [value: T, text: string])[],
  value: T,
  pick: (v: T) => void,
  props: Props = {},
) {
  const press = (v: T) => {
    choices.forEach(([c], i) => {
      buttons[i].setAttribute("aria-pressed", String(c === v));
    });
  };
  const buttons = choices.map(([v, text]) =>
    el(
      "button",
      {
        type: "button",
        on: {
          click: () => {
            press(v);
            pick(v);
          },
        },
      },
      text,
    ),
  );
  press(value);
  return el(
    "div",
    { class: "gm-segmented", role: "group", "aria-label": label, ...props },
    buttons,
  );
}

export function disclosure(
  label: string,
  box: HTMLElement,
  { class: cls = "", onToggle }: { class?: string; onToggle?: (open: boolean) => void } = {},
) {
  const render = () => {
    toggle.setAttribute("aria-expanded", String(!box.hidden));
    fill(toggle, icon(box.hidden ? "ChevronRight" : "ChevronDown", { size: 14 }), label);
  };
  const toggle = el("button", {
    type: "button",
    class: `disclosure ${cls}`.trim(),
    on: {
      click: () => {
        box.hidden = !box.hidden;
        render();
        onToggle?.(!box.hidden);
      },
    },
  });
  render();
  return toggle;
}

/** The overlays, topmost first: an approval comes over search, search over a sheet. */
const OVERLAYS = ["approval", "palette", "sheet"];
const returnTo = new Map<string, HTMLElement>();
const FOCUSABLE =
  "a[href], button:not(:disabled), input:not(:disabled), select:not(:disabled), " +
  "textarea:not(:disabled), [tabindex]:not([tabindex='-1'])";

function topOverlay() {
  for (const id of OVERLAYS) {
    const n = document.getElementById(id);
    if (n && !n.hidden) return n;
  }
  return null;
}

function syncInert() {
  const app = document.querySelector<HTMLElement>(".app");
  if (app) app.inert = topOverlay() != null;
}

export function overlayShown(id: string) {
  const a = document.activeElement;
  if (!returnTo.has(id) && a instanceof HTMLElement && !$(id).contains(a)) returnTo.set(id, a);
  syncInert();
}

export function overlayHidden(id: string) {
  const back = returnTo.get(id);
  returnTo.delete(id);
  syncInert();
  const top = topOverlay();
  if (back?.isConnected && (!top || top.contains(back))) back.focus();
}

/**
 * Tab and Shift+Tab go round the top overlay. `inert` keeps the page behind out of reach
 * from Safari 15.5 on; the WebKit of an earlier macOS 12 ignores it.
 */
export function trapTab(e: KeyboardEvent) {
  const top = topOverlay();
  if (!top) return;
  const items = [...top.querySelectorAll<HTMLElement>(FOCUSABLE)].filter(
    (n) => n.getClientRects().length > 0,
  );
  const first = items[0];
  const last = items[items.length - 1];
  if (!first || !last) return;
  const a = document.activeElement;
  const inside = a != null && top.contains(a);
  if (e.shiftKey ? a === first || !inside : a === last || !inside) {
    e.preventDefault();
    (e.shiftKey ? last : first).focus();
  }
}

/**
 * localStorage, which a locked-down profile may refuse: a read then gives null, and a
 * write is lost, so what it remembers comes back to its default next time.
 */
export const stored = {
  get(key: string): string | null {
    try {
      return localStorage.getItem(key);
    } catch {
      return null;
    }
  },
  set(key: string, value: string) {
    try {
      localStorage.setItem(key, value);
    } catch {}
  },
};

/** Text the window shows anyway (exports, a settings line), never a secret's value. */
export async function copyText(text: string) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    toast("Copy failed — select the text and copy it");
    return false;
  }
}

/** A `Check` for 1.5s says it worked, with no toast. */
export function copyIcon(text: string, cls: string, label = "Copy") {
  const btn = button(null, {
    size: "sm",
    icon: "Copy",
    class: cls,
    title: label,
    "aria-label": label,
    on: {
      click: async () => {
        if (!(await copyText(text))) return;
        fill(btn, icon("Check"));
        btn.title = "Copied";
        setTimeout(() => {
          fill(btn, icon("Copy"));
          btn.title = label;
        }, 1500);
      },
    },
  });
  return btn;
}

let toastTimer: number | undefined;
export function toast(msg: string) {
  const t = $("toast");
  t.textContent = msg;
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (t.hidden = true), 3500);
}

export function banner(msg: string) {
  const b = $("banner");
  b.textContent = msg;
  b.hidden = !msg;
}

// Tauri rejects with plain strings, the daemon wrapper with Errors.
export function errorText(e: unknown) {
  const message = typeof e === "object" && e !== null && "message" in e ? e.message : undefined;
  return String(message ? message : e);
}
