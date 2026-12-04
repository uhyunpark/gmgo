import { invoke } from "./api";
import { approvalOpen } from "./approval";
import { restoreControl, saveControl } from "./backup";
import { $, button, el, errorText, fill, segmented, toast } from "./dom";
import { refreshLock, registerView, renderLock } from "./sidebar";
import { state } from "./state";
import type { SettingsView } from "./types";

async function checkNow(btn: HTMLButtonElement) {
  btn.disabled = true;
  try {
    const found = await invoke<string | null>("check_for_update");
    toast(found ? `gmgo ${found} is available` : "gmgo is up to date");
  } catch (e) {
    toast(errorText(e));
  } finally {
    btn.disabled = false;
  }
}

const TOUCH_ID: [number, string][] = [
  [300, "5 min"],
  [600, "10 min"],
  [1800, "30 min"],
  [3600, "1 hour"],
];
const CLIPBOARD: [number, string][] = [
  [15, "15 s"],
  [30, "30 s"],
  [60, "1 min"],
  [120, "2 min"],
];

let recording = false;
let shortcutError = "";

export async function loadSettings() {
  state.settings = await invoke<SettingsView>("get_settings");
  renderLock();
}

async function apply(cmd: string, args: Record<string, unknown>) {
  try {
    state.settings = await invoke<SettingsView>(cmd, args);
    // A switch or a segment already shows the choice; redrawing would drop keyboard focus.
    if (cmd === "set_shortcut") renderShortcut();
  } catch (e) {
    if (cmd === "set_shortcut") shortcutError = errorText(e);
    else toast(errorText(e));
    renderShortcut();
  }
  // A shorter Touch ID time also shortens the time already unlocked: show the new end.
  await refreshLock();
}

const SYMBOLS: [string[], string][] = [
  [["ctrl", "control"], "⌃"],
  [["alt", "option"], "⌥"],
  [["shift"], "⇧"],
  [
    ["cmd", "command", "super", "cmdorctrl", "cmdorcontrol", "commandorctrl", "commandorcontrol"],
    "⌘",
  ],
];
const KEYS: Record<string, string> = {
  Space: "Space",
  Comma: ",",
  Period: ".",
  Slash: "/",
  Semicolon: ";",
  Quote: "'",
  BracketLeft: "[",
  BracketRight: "]",
  Backslash: "\\",
  Backquote: "`",
  Minus: "-",
  Equal: "=",
  Enter: "↩",
  ArrowUp: "↑",
  ArrowDown: "↓",
  ArrowLeft: "←",
  ArrowRight: "→",
};

function shortcutLabel(spec: string) {
  const parts = spec.split("+");
  const key = parts.pop() || "";
  const mods = parts.map((p) => p.toLowerCase());
  const sym = SYMBOLS.filter(([names]) => mods.some((m) => names.includes(m)))
    .map(([, s]) => s)
    .join("");
  const name = /^Key[A-Z]$/.test(key)
    ? key.slice(3)
    : /^Digit\d$/.test(key)
      ? key.slice(5)
      : KEYS[key] || key;
  return sym + name;
}

/**
 * The shortcut a key press makes, in the form the app parses. `code` names the
 * key, not the character: on a Mac, ⌥G types "©".
 */
function specOf(e: KeyboardEvent): string | null {
  if (/^(Shift|Control|Alt|Meta|OS)(Left|Right)?$/.test(e.code) || !e.code) return null;
  const mods = [e.ctrlKey && "Ctrl", e.altKey && "Alt", e.shiftKey && "Shift", e.metaKey && "Cmd"];
  return [...mods.filter(Boolean), e.code].join("+");
}

function renderShortcut() {
  render();
  document.getElementById("set-shortcut-change")?.focus();
}

function onRecordKey(e: KeyboardEvent) {
  if (!recording) return;
  // An approval asks first: its keys (Esc denies) are its own.
  if (state.view !== "settings" || approvalOpen()) {
    recording = false;
    render();
    return;
  }
  const mods = e.metaKey || e.ctrlKey || e.altKey;
  // Tab still moves focus, and Enter or Space still press Cancel: no shortcut is one key.
  if (!mods && e.key === "Tab") return;
  if (!mods && !e.shiftKey && (e.key === "Enter" || e.key === " ")) return;
  // The app's own shortcuts (⌘K, ⌘N) must not fire while one is typed.
  e.preventDefault();
  e.stopImmediatePropagation();
  if (e.key === "Escape") {
    recording = false;
    renderShortcut();
    return;
  }
  const spec = specOf(e);
  if (!spec) return;
  if ([e.ctrlKey, e.altKey, e.shiftKey, e.metaKey].filter(Boolean).length < 2) {
    shortcutError = "Use at least two of ⌘ ⌥ ⌃ ⇧.";
    renderShortcut();
    return;
  }
  recording = false;
  shortcutError = "";
  apply("set_shortcut", { shortcut: spec });
}

function toggle(id: string, on: boolean, set: (on: boolean) => void) {
  const box: HTMLInputElement = el("input", { type: "checkbox", role: "switch", id });
  box.checked = on;
  box.addEventListener("change", () => set(box.checked));
  return el("span", { class: "gm-switch" }, box, el("span", { "aria-hidden": "true" }));
}

/** A row says its name; more goes in the tooltip (`tip`), and only an error shows under it. */
function row(
  label: string,
  tip: string | HTMLElement | null,
  forId: string | null,
  ...controls: (HTMLElement | null)[]
) {
  const text = el(
    forId ? "label" : "div",
    { class: "gm-setting-text", for: forId, title: typeof tip === "string" ? tip : null },
    el("span", { class: "gm-setting-name", text: label }),
    typeof tip === "string" ? null : tip,
  );
  return el(
    "div",
    { class: "gm-setting" },
    text,
    el("div", { class: "gm-setting-control" }, ...controls),
  );
}

function section(title: string, first: boolean, ...rows: (HTMLElement | null)[]) {
  return el(
    "section",
    { class: `flat-section${first ? " is-first" : ""}`, id: `settings-${title.toLowerCase()}` },
    el("h3", { text: title }),
    el("div", { class: "gm-settings" }, ...rows),
  );
}

function mono(text: string) {
  return el("span", { class: "gm-setting-value", text });
}

function render() {
  const s = state.settings;
  const page = $("settings-page");
  if (!s) {
    fill(
      page,
      el("p", { class: "muted", text: "Settings are not available while gmgo is not running." }),
    );
    return;
  }
  const proxy = (state.boot?.proxy_url || "").replace(/^https?:\/\//, "");
  fill(
    page,
    section(
      "General",
      true,
      row(
        "Open at login",
        "Agents can use your keys only while gmgo runs.",
        "set-login",
        toggle("set-login", s.open_at_login, (on) => apply("set_open_at_login", { on })),
      ),
      row(
        "Check for updates automatically",
        null,
        "set-updates",
        toggle("set-updates", s.check_updates, (on) =>
          apply("update_settings", { checkUpdates: on }),
        ),
      ),
      row(
        "Search shortcut",
        shortcutError
          ? el("span", { class: "gm-setting-hint error-text", text: shortcutError })
          : null,
        null,
        el("kbd", {
          class: `gm-kbd${recording ? " is-recording" : ""}`,
          id: "set-shortcut",
          text: recording ? "Type a shortcut" : shortcutLabel(s.shortcut),
        }),
        button(recording ? "Cancel" : "Change…", {
          size: "sm",
          id: "set-shortcut-change",
          on: {
            click: () => {
              recording = !recording;
              shortcutError = "";
              renderShortcut();
            },
          },
        }),
      ),
    ),
    section(
      "Security",
      false,
      row(
        "Ask for Touch ID again after",
        "For Copy and Reveal",
        null,
        segmented("Ask for Touch ID again after", TOUCH_ID, s.touch_id_secs, (v) =>
          apply("update_settings", { touchIdSecs: v }),
        ),
      ),
      row(
        "End agent sessions when the screen locks",
        "Approvals end, Always included, and their tokens with them",
        "set-end-sessions",
        toggle("set-end-sessions", s.end_sessions_on_screen_lock, (on) =>
          apply("update_settings", { endSessionsOnScreenLock: on }),
        ),
      ),
      row(
        "Clear clipboard after",
        null,
        null,
        segmented("Clear clipboard after", CLIPBOARD, s.clear_clipboard_secs, (v) =>
          apply("update_settings", { clearClipboardSecs: v }),
        ),
      ),
    ),
    section(
      "Backup",
      false,
      row("Save a backup", null, null, ...saveControl()),
      row("Restore from a backup", null, null, restoreControl()),
    ),
    section(
      "About",
      false,
      row(
        "Version",
        null,
        null,
        mono(s.version),
        button("Check for updates", {
          size: "sm",
          id: "check-updates",
          on: { click: (e) => checkNow(e.currentTarget as HTMLButtonElement) },
        }),
      ),
      proxy ? row("Proxy", null, null, mono(proxy)) : null,
      row(
        "Data",
        null,
        null,
        mono(s.data_dir),
        button("Show in Finder", {
          size: "sm",
          on: { click: () => invoke("show_data_folder").catch((e) => toast(errorText(e))) },
        }),
      ),
    ),
  );
}

export function initSettings() {
  window.addEventListener("keydown", onRecordKey, true);
  registerView("settings", async (opts) => {
    recording = false;
    shortcutError = "";
    render();
    try {
      await Promise.all([loadSettings(), refreshLock()]);
    } catch (e) {
      toast(errorText(e));
    }
    render();
    if (opts.section) document.getElementById(`settings-${opts.section}`)?.scrollIntoView();
  });
}
