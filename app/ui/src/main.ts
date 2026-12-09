import { initActivity } from "./activity";
import { initAgents } from "./agents";
import { invoke, listen } from "./api";
import { addApproval, approvalOpen, dismiss, dropApproval, setApprovals } from "./approval";
import { clearPassphrases } from "./backup";
import { loadAgents } from "./connect";
import { banner, button, el, errorText, trapTab } from "./dom";
import { isEditing, openEdit } from "./edit";
import { initNotices } from "./notices";
import { closePalette, initPalette, openPalette, paletteOpen, startQuickSearch } from "./palette";
import { focusSearch, hideReveal, initSecrets, loadDetailActivity, renderSecrets } from "./secrets";
import { initSettings, loadSettings } from "./settings";
import { dropImport } from "./import";
import {
  initSidebar,
  refreshLock,
  renderProxy,
  renderSidebar,
  setClip,
  showView,
  tick,
  renderUpdate,
} from "./sidebar";
import { closeSheet, sheetOpen } from "./sheet";
import {
  changed,
  loadDeleted,
  loadQueued,
  loadSameValues,
  loadSecrets,
  loadTokens,
  onChange,
  state,
} from "./state";
import { initTrash } from "./trash";
import type { ApprovalRequest, Boot, ClipboardInfo, UpdateStatus } from "./types";

// The stylesheets' colours switch on [data-theme] only, not on the media query.
const dark = window.matchMedia("(prefers-color-scheme: dark)");
function applyTheme() {
  document.documentElement.dataset.theme = dark.matches ? "dark" : "light";
}
applyTheme();
dark.addEventListener("change", applyTheme);

onChange(() => {
  renderSidebar();
  renderProxy();
  renderSecrets();
});

async function reload() {
  await Promise.all([
    loadSecrets(),
    loadTokens().catch(() => {}),
    loadQueued().catch(() => {}),
    loadDeleted().catch(() => {}),
    loadSameValues().catch(() => {}),
    refreshLock(),
  ]);
  renderSidebar();
  renderProxy();
  renderSecrets();
  loadDetailActivity();
}

document.addEventListener("keydown", (e) => {
  if (e.key === "Tab") trapTab(e);
  if (e.key === "Escape") {
    if (approvalOpen()) {
      e.preventDefault();
      dismiss();
    } else if (paletteOpen()) {
      e.preventDefault();
      closePalette();
    } else if (sheetOpen()) {
      e.preventDefault();
      closeSheet();
    }
  }
  const key = e.key.toLowerCase();
  if ((e.metaKey || e.ctrlKey) && key === "n" && !approvalOpen() && !sheetOpen()) {
    e.preventDefault();
    closePalette();
    openEdit(null);
  }
  if ((e.metaKey || e.ctrlKey) && key === "," && !approvalOpen() && !sheetOpen()) {
    e.preventDefault();
    closePalette();
    showView("settings");
  }
  const typing = (e.target as Element | null)?.closest?.(
    "input, textarea, select, [contenteditable]",
  );
  if (
    e.key === "/" &&
    !e.metaKey &&
    !e.ctrlKey &&
    !e.altKey &&
    !typing &&
    state.view === "secrets" &&
    !approvalOpen() &&
    !sheetOpen() &&
    !paletteOpen()
  ) {
    e.preventDefault();
    focusSearch();
  }
  if ((e.metaKey || e.ctrlKey) && (key === "k" || key === "f") && !approvalOpen()) {
    e.preventDefault();
    if (paletteOpen()) closePalette();
    else openPalette();
  }
});

function startReason(error: string | null) {
  if (!error) return "The gmgo daemon is not running.";
  if (/keychain/i.test(error) && /cancel/i.test(error))
    return "The Keychain request was cancelled.";
  return error;
}

/**
 * The vault didn't open: say why in place of the lists, which would read as
 * a vault with no keys, and let the person try again without quitting.
 */
function startError(error: string | null) {
  const keychain = /keychain/i.test(error ?? "");
  const why = el("p", { class: "start-why", text: startReason(error) });
  const retry = button("Try again", {
    variant: "primary",
    id: "start-retry",
    on: {
      click: async () => {
        retry.disabled = true;
        try {
          const b = await invoke<Boot>("retry_start");
          if (b.running) return location.reload();
          why.textContent = startReason(b.error);
        } catch (e) {
          why.textContent = errorText(e);
        }
        retry.disabled = false;
      },
    },
  });
  document.body.append(
    el(
      "div",
      { class: "start-error", id: "start-error", role: "alert" },
      el("h1", {
        class: "start-title",
        text: keychain ? "gmgo couldn't open your vault" : "gmgo couldn't start",
      }),
      why,
      retry,
    ),
  );
}

async function boot() {
  initSecrets();
  initPalette();
  initNotices();
  initAgents();
  initActivity();
  initTrash();
  initSettings();
  initSidebar();

  const b = await invoke<Boot>("boot");
  state.boot = b;
  renderProxy();
  if (!b.running) startError(b.error);
  // In the background: it starts a login shell to find the agents.
  const agents = loadAgents().then(changed, () => {});
  let settings: Promise<unknown> = Promise.resolve();

  await listen<ApprovalRequest>("gmgo://approval-request", (ev) => addApproval(ev.payload));
  await listen<string>("gmgo://approval-done", (ev) => {
    dropApproval(ev.payload);
    reload().catch(() => {});
  });
  await listen("gmgo://quick-search", startQuickSearch);
  await listen<ClipboardInfo>("gmgo://clipboard", (ev) =>
    setClip(ev.payload.name, ev.payload.clears_at),
  );
  await listen("gmgo://show-queue", () => showView("agents"));
  // A Lock (window or menu bar) or the screen locking: the app has closed the
  // Touch ID window and cleared the clipboard.
  await listen("gmgo://locked", () => {
    hideReveal();
    dropImport();
    clearPassphrases();
    setClip(null, null);
    reload().catch(() => {});
  });
  await listen("gmgo://vault-changed", () => {
    // Don't swap the details from under an open edit; the save reloads.
    if (sheetOpen() && isEditing()) {
      refreshLock();
      return;
    }
    reload().catch(() => {});
  });
  await listen<UpdateStatus>("gmgo://update", (ev) => {
    state.update = ev.payload;
    renderUpdate();
  });
  state.update = await invoke<UpdateStatus>("update_status");
  renderUpdate();
  const c = await invoke<ClipboardInfo>("clipboard_status");
  setClip(c.name, c.clears_at);
  setApprovals(await invoke<ApprovalRequest[]>("pending_approvals"));

  showView("secrets");
  if (b.running) {
    await reload().catch((e) => banner(errorText(e)));
    settings = loadSettings().catch(() => {});
    // Secrets may be added from the CLI while the window is open.
    window.addEventListener("focus", () => {
      if (!(sheetOpen() && isEditing())) reload().catch(() => {});
    });
    setInterval(() => {
      if (!document.hidden) refreshLock();
    }, 30000);
  }
  setInterval(tick, 1000);
  await Promise.all([agents, settings]);
}

boot()
  .catch((e) => banner(`gmgo failed to start: ${errorText(e)}`))
  // The UI tests start once everything boot asked for has answered.
  .finally(() => {
    document.documentElement.dataset.ready = "true";
  });
