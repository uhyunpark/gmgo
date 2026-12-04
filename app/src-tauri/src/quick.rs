//! Quick access: the menu-bar item, the search shortcut and copying a secret.
//! A copy goes through Touch ID, then straight from the daemon to the system
//! clipboard (never through the webview), and is cleared after the time set
//! in Settings if it is still there.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use gmgo_core::proto::{ErrorCode, ListSecretsResult, Request, Response, RevealResult};
use gmgo_core::settings::Settings;
use gmgo_daemon::approval::Requester;
use gmgo_daemon::state::locked;
use gmgo_daemon::Daemon;
use tauri::image::Image;
use tauri::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem, Submenu};
use tauri::tray::TrayIconBuilder;
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_clipboard_manager::ClipboardExt;
use zeroize::Zeroizing;

use crate::AppState;

pub const EVENT_QUICK_SEARCH: &str = "gmgo://quick-search";
pub const EVENT_VAULT_CHANGED: &str = "gmgo://vault-changed";
/// A lock (menu bar, window) or the screen locking: hide a revealed value.
pub const EVENT_LOCKED: &str = "gmgo://locked";
pub const EVENT_SHOW_QUEUE: &str = "gmgo://show-queue";
const TRAY_ID: &str = "gmgo";
pub const DEFAULT_SHORTCUT: &str = "CmdOrCtrl+Alt+G";
const RECENT_ITEMS: usize = 5;

/// Our last copy on the clipboard, so we only ever clear our own.
#[derive(Default)]
pub struct ClipboardState {
    last: Mutex<Option<Copied>>,
    copies: AtomicU64,
}

struct Copied {
    gen: u64,
    name: String,
    mark: Mark,
    clears_at: u64,
}

/// How we tell that the clipboard still holds our copy.
enum Mark {
    /// macOS: the pasteboard's change count after our write. Reading it,
    /// unlike the contents, neither brings up macOS's paste alert nor copies
    /// the value back into this process every second.
    Count(isize),
    /// Elsewhere: the value itself.
    Value(Zeroizing<String>),
}

#[cfg(target_os = "macos")]
fn change_count() -> Option<isize> {
    Some(objc2_app_kit::NSPasteboard::generalPasteboard().changeCount())
}

#[cfg(not(target_os = "macos"))]
fn change_count() -> Option<isize> {
    None
}

#[cfg(target_os = "macos")]
fn clear_pasteboard_if(count: isize) {
    let pasteboard = objc2_app_kit::NSPasteboard::generalPasteboard();
    if pasteboard.changeCount() == count {
        pasteboard.clearContents();
    }
}

#[cfg(not(target_os = "macos"))]
fn clear_pasteboard_if(_count: isize) {}

/// `write_secret` marks the copy for clipboard history apps to skip
/// (`org.nspasteboard.ConcealedType` on macOS).
fn put_on_clipboard(app: &AppHandle, value: &str) -> Result<Mark, String> {
    app.clipboard()
        .write_secret(value)
        .map_err(|e| format!("clipboard: {e}"))?;
    Ok(match change_count() {
        Some(n) => Mark::Count(n),
        None => Mark::Value(Zeroizing::new(value.to_owned())),
    })
}

fn still_ours(app: &AppHandle, mark: &Mark) -> bool {
    match mark {
        Mark::Count(n) => change_count() == Some(*n),
        Mark::Value(v) => app
            .clipboard()
            .read_text()
            .ok()
            .map(Zeroizing::new)
            .is_some_and(|t| *t == **v),
    }
}

/// Sent to the window as `gmgo://clipboard`; `name: None` = nothing of ours on the clipboard.
#[derive(Clone, serde::Serialize)]
pub struct ClipboardInfo {
    pub name: Option<String>,
    pub clears_at: Option<u64>,
}

pub const EVENT_CLIPBOARD: &str = "gmgo://clipboard";

/// Moves on with every title change, so a flash's reset leaves a newer
/// title (a countdown, another flash) alone.
static TITLE_GEN: AtomicU64 = AtomicU64::new(0);

fn tray_title(app: &AppHandle, text: Option<&str>) -> u64 {
    let gen = TITLE_GEN.fetch_add(1, Ordering::Relaxed) + 1;
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        // The title shows next to the menu-bar icon on macOS.
        let _ = tray.set_title(text);
        let _ = tray.set_tooltip(Some(match text {
            Some(t) => format!("gmgo — {t}"),
            None => "gmgo".to_string(),
        }));
    }
    gen
}

fn notify_window(app: &AppHandle, info: ClipboardInfo) {
    let _ = app.emit(EVENT_CLIPBOARD, info);
}

/// Forget our copy (and wipe the clipboard if it still holds it). `generation`
/// limits this to one particular copy. Returns true if something was ours.
fn clear_if_ours(app: &AppHandle, generation: Option<u64>) -> bool {
    let state = app.state::<ClipboardState>();
    let mut last = locked(&state.last);
    let Some(c) = last.as_ref() else {
        return false;
    };
    if generation.is_some_and(|g| g != c.gen) {
        return false; // a newer copy replaced ours; its own timer handles it
    }
    if still_ours(app, &c.mark) {
        let _ = app.clipboard().clear();
    }
    *last = None;
    drop(last);
    notify_window(
        app,
        ClipboardInfo {
            name: None,
            clears_at: None,
        },
    );
    true
}

pub fn clear_now(app: &AppHandle) {
    if clear_if_ours(app, None) {
        tray_title(app, None);
    }
}

/// By `RunEvent::Exit` the clipboard plugin has let go of the clipboard
/// (plugins see the event first) and panics if used, so this clears the
/// pasteboard itself. Off macOS our copy goes with the process serving it.
pub fn clear_at_exit(app: &AppHandle) {
    let Some(state) = app.try_state::<ClipboardState>() else {
        return;
    };
    let last = locked(&state.last).take();
    if let Some(Copied {
        mark: Mark::Count(n),
        ..
    }) = last
    {
        clear_pasteboard_if(n);
    }
}

fn start_countdown(app: AppHandle, gen: u64, name: String) {
    tauri::async_runtime::spawn(async move {
        loop {
            let (left, still_ours) = {
                let state = app.state::<ClipboardState>();
                let last = locked(&state.last);
                match last.as_ref() {
                    Some(c) if c.gen == gen => (
                        c.clears_at.saturating_sub(gmgo_core::now()),
                        still_ours(&app, &c.mark),
                    ),
                    _ => return,
                }
            };
            if !still_ours {
                clear_if_ours(&app, Some(gen));
                tray_title(&app, None);
                return;
            }
            if left == 0 {
                break;
            }
            tray_title(&app, Some(&format!("{name} {left}s")));
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        if clear_if_ours(&app, Some(gen)) {
            tray_title(&app, Some("clipboard cleared"));
            tokio::time::sleep(Duration::from_millis(1500)).await;
            if locked(&app.state::<ClipboardState>().last).is_none() {
                tray_title(&app, None);
            }
        }
    });
}

pub async fn copy_to_clipboard(
    app: &AppHandle,
    daemon: &Daemon,
    name: &str,
) -> Result<u64, String> {
    let r: RevealResult = daemon
        .handle(
            Request::Reveal {
                name: name.to_string(),
                copy: true,
            },
            Requester::Gui,
        )
        .await
        .into_result()
        .map_err(|(_, m)| m)?;
    let secs = daemon.settings().clear_clipboard_secs;
    let clears_at = gmgo_core::now() + secs;
    let state = app.state::<ClipboardState>();
    let gen = state.copies.fetch_add(1, Ordering::Relaxed);
    {
        // Written and recorded under one lock: of two copies racing, the one
        // left on the clipboard is the one recorded, so its timer clears it.
        let mut last = locked(&state.last);
        let mark = put_on_clipboard(app, r.value.as_str())?;
        *last = Some(Copied {
            gen,
            name: name.to_string(),
            mark,
            clears_at,
        });
    }
    notify_window(
        app,
        ClipboardInfo {
            name: Some(name.to_string()),
            clears_at: Some(clears_at),
        },
    );
    start_countdown(app.clone(), gen, name.to_string());
    Ok(secs)
}

/// What gmgo currently has on the clipboard (for the window after a reload).
#[tauri::command]
pub fn clipboard_status(app: AppHandle) -> ClipboardInfo {
    let state = app.state::<ClipboardState>();
    let last = locked(&state.last);
    match last.as_ref() {
        Some(c) => ClipboardInfo {
            name: Some(c.name.clone()),
            clears_at: Some(c.clears_at),
        },
        None => ClipboardInfo {
            name: None,
            clears_at: None,
        },
    }
}

/// Off the main thread: reading the clipboard there can deadlock on Linux.
#[tauri::command]
pub async fn clear_clipboard(app: AppHandle) {
    clear_now(&app);
}

#[tauri::command]
pub async fn copy_secret(
    app: AppHandle,
    state: State<'_, AppState>,
    name: String,
) -> Result<u64, String> {
    let daemon = state.daemon()?;
    copy_to_clipboard(&app, &daemon, &name).await
}

#[tauri::command]
pub fn hide_window(app: AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.hide();
    }
}

pub fn show_window(app: &AppHandle) {
    // macOS does not always let a background app activate itself; unhide the
    // app first, then raise the window above others for a moment.
    #[cfg(target_os = "macos")]
    let _ = app.show();
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_always_on_top(true);
        let _ = w.set_focus();
        let _ = w.set_always_on_top(false);
    }
}

async fn secret_list(daemon: &Daemon) -> ListSecretsResult {
    daemon
        .handle(Request::ListSecrets, Requester::Internal)
        .await
        .into_result()
        .unwrap_or_default()
}

/// Something Lock would end: the app's Touch ID window, an agent's
/// remembered approval (as in the window's sidebar), or Allow all.
fn unlocked(d: &Daemon) -> bool {
    d.unlocked_until().is_some() || !d.grants().is_empty() || d.allow_all_until().is_some()
}

const ALLOW_ALL_MENU_SECS: u64 = 4 * 3600;

/// The key in the app's green while something is unlocked; a template
/// image, drawn in the menu bar's own colour, once everything asks again.
fn tray_icon(app: &AppHandle, unlocked: bool) {
    let Some(tray) = app.tray_by_id(TRAY_ID) else {
        return;
    };
    let bytes: &[u8] = if unlocked {
        include_bytes!("../icons/tray-unlocked.png")
    } else {
        include_bytes!("../icons/tray-locked.png")
    };
    match Image::from_bytes(bytes) {
        Ok(icon) => {
            let _ = tray.set_icon(Some(icon));
            let _ = tray.set_icon_as_template(!unlocked);
        }
        Err(e) => tracing::warn!("menu-bar icon: {e}"),
    }
}

fn build_menu(
    app: &AppHandle,
    secrets: &ListSecretsResult,
    recent: &[String],
    waiting: usize,
    unlocked: bool,
    allow_all: bool,
    shortcut: &str,
) -> tauri::Result<Menu<tauri::Wry>> {
    // One item says the state and ends it: "Lock" while there is something to
    // end, a ticked "Locked" once there isn't.
    let lock_item = CheckMenuItem::with_id(
        app,
        "lock",
        if unlocked { "Lock" } else { "Locked" },
        unlocked,
        !unlocked,
        None::<&str>,
    )?;
    let review = (waiting > 0)
        .then(|| {
            let text = match waiting {
                1 => "Review 1 waiting request…".to_string(),
                n => format!("Review {n} waiting requests…"),
            };
            MenuItem::with_id(app, "review", text, true, None::<&str>)
        })
        .transpose()?;
    let away = if allow_all {
        MenuItem::with_id(app, "end-allow-all", "End Allow all", true, None::<&str>)?
    } else {
        MenuItem::with_id(
            app,
            "allow-all",
            "Allow all for 4 hours…",
            true,
            None::<&str>,
        )?
    };
    let open = MenuItem::with_id(app, "open", "Open gmgo", true, None::<&str>)?;
    let copy = Submenu::with_id(app, "copy", "Copy Secret", true)?;
    copy.append(&MenuItem::with_id(
        app,
        "search",
        "Search…",
        true,
        Some(shortcut),
    )?)?;
    // Short however many secrets there are: the ones copied last, and Search
    // for the rest. Before the first copy, the first few A to Z.
    let mut shown: Vec<_> = recent
        .iter()
        .filter_map(|n| secrets.iter().find(|m| &m.name == n))
        .take(RECENT_ITEMS)
        .collect();
    let any_recent = !shown.is_empty();
    if !any_recent {
        shown = secrets.iter().take(RECENT_ITEMS).collect();
    }
    if !shown.is_empty() {
        copy.append(&PredefinedMenuItem::separator(app)?)?;
    }
    if any_recent {
        copy.append(&MenuItem::with_id(
            app,
            "recent",
            "Recent",
            false,
            None::<&str>,
        )?)?;
    }
    for m in shown {
        let label = match &m.info.account {
            Some(a) => format!("{} · {a}", m.name),
            None => m.name.clone(),
        };
        // Menu labels mark a keyboard mnemonic with `&` (`&&` is a literal one), so
        // an account like "R&D" would lose its ampersand.
        let label = label.replace('&', "&&");
        copy.append(&MenuItem::with_id(
            app,
            format!("copy:{}", m.name),
            label,
            true,
            None::<&str>,
        )?)?;
    }
    let sep_top = PredefinedMenuItem::separator(app)?;
    let sep = PredefinedMenuItem::separator(app)?;
    let quit = MenuItem::with_id(app, "quit", "Quit gmgo", true, Some("CmdOrCtrl+Q"))?;
    let mut items: Vec<&dyn tauri::menu::IsMenuItem<tauri::Wry>> =
        vec![&lock_item, &away, &sep_top];
    if let Some(r) = &review {
        items.push(r);
    }
    items.extend([
        &open as &dyn tauri::menu::IsMenuItem<tauri::Wry>,
        &copy,
        &sep,
        &quit,
    ]);
    Menu::with_items(app, &items)
}

fn flash_tray(app: &AppHandle, text: &str) {
    flash_tray_for(app, text, Duration::from_secs(3));
}

fn flash_tray_for(app: &AppHandle, text: &str, how_long: Duration) {
    let gen = tray_title(app, Some(text));
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(how_long).await;
        if TITLE_GEN.load(Ordering::Relaxed) == gen {
            tray_title(&app, None);
        }
    });
}

pub fn hint_menu_bar_once(app: &AppHandle) {
    let Ok(d) = app.state::<AppState>().daemon() else {
        return;
    };
    let s = d.settings();
    if s.menu_bar_hint_shown {
        return;
    }
    flash_tray_for(app, "Still running here", Duration::from_secs(5));
    if let Err(e) = d.set_settings(Settings {
        menu_bar_hint_shown: true,
        ..s
    }) {
        tracing::warn!("could not save that the menu-bar hint was shown: {e}");
    }
}

pub fn setup_tray(app: &tauri::App) -> tauri::Result<()> {
    let handle = app.handle().clone();
    let menu = build_menu(&handle, &vec![], &[], 0, false, false, DEFAULT_SHORTCUT)?;
    let tray = TrayIconBuilder::with_id(TRAY_ID)
        .menu(&menu)
        .tooltip("gmgo");
    tray.on_menu_event(move |app, ev| {
        let id = ev.id().as_ref().to_string();
        let d_for_menu = app.state::<AppState>().daemon().ok();
        match id.as_str() {
            "open" => show_window(app),
            "review" => {
                show_window(app);
                let _ = app.emit(EVENT_SHOW_QUEUE, ());
            }
            "search" => quick_search(app),
            "lock" => {
                if let Some(d) = &d_for_menu {
                    // The icon shows the Lock; only a Lock the vault couldn't
                    // save needs words (the window's Lock says why).
                    if crate::app_lock(app, d, None).not_saved.is_some() {
                        flash_tray_for(app, "locked, not saved", Duration::from_secs(8));
                    }
                    tray_icon(app, unlocked(d));
                }
            }
            "allow-all" => {
                if let Some(d) = d_for_menu.clone() {
                    let app = app.clone();
                    tauri::async_runtime::spawn(async move {
                        let r = d
                            .handle(
                                Request::AllowAll {
                                    secs: ALLOW_ALL_MENU_SECS,
                                },
                                Requester::Gui,
                            )
                            .await;
                        // A cancelled Touch ID needs no words.
                        if let Response::Error { code, message } = r {
                            if !matches!(code, ErrorCode::Denied) {
                                flash_tray(&app, &message);
                            }
                        }
                        tray_icon(&app, unlocked(&d));
                    });
                }
            }
            "end-allow-all" => {
                if let Some(d) = d_for_menu.clone() {
                    let app = app.clone();
                    tauri::async_runtime::spawn(async move {
                        d.handle(Request::EndAllowAll, Requester::Gui).await;
                        tray_icon(&app, unlocked(&d));
                    });
                }
            }
            "quit" => {
                clear_now(app);
                app.exit(0);
            }
            other => {
                if let (Some(name), Some(d)) = (other.strip_prefix("copy:"), d_for_menu.clone()) {
                    let (app, name) = (app.clone(), name.to_string());
                    tauri::async_runtime::spawn(async move {
                        match copy_to_clipboard(&app, &d, &name).await {
                            Ok(_) => {} // the countdown shows in the menu bar
                            Err(e) => flash_tray(&app, &e),
                        }
                    });
                }
            }
        }
    })
    .build(app)?;
    tray_icon(&handle, false);
    Ok(())
}

/// Keep the Copy Secret submenu, the lock item, the queue item and the window in sync
/// with the daemon (the CLI and agents can change things at any time).
pub fn sync_tray(handle: AppHandle, d: Arc<Daemon>) {
    {
        tauri::async_runtime::spawn(async move {
            let (mut menu_sig, mut data_sig) = (None::<String>, None::<String>);
            let mut last_waiting = 0;
            loop {
                let list = secret_list(&d).await;
                let waiting = d.queued_waiting();
                let allow_all = d.allow_all_until().is_some();
                if !allow_all {
                    let put_off = locked(&handle.state::<AppState>().put_off_lock).take();
                    if let Some(why) = put_off {
                        crate::app_lock(&handle, &d, Some(&why));
                    }
                }
                let open = unlocked(&d);
                let shortcut = shortcut_of(&d.settings());
                let recent = d.recent_copies();
                let menu_now = list
                    .iter()
                    .map(|m| format!("{}|{}", m.name, m.info.account.as_deref().unwrap_or("")))
                    .chain([
                        format!("recent {}", recent.join(",")),
                        format!("waiting {waiting} unlocked {open} allow_all {allow_all}"),
                        shortcut.clone(),
                    ])
                    .collect::<Vec<_>>()
                    .join("\n");
                let data_now = list
                    .iter()
                    .map(|m| format!("{}|{}", m.name, m.updated_at))
                    .chain([format!("waiting {waiting}")])
                    .collect::<Vec<_>>()
                    .join("\n");
                if menu_sig.as_deref() != Some(menu_now.as_str()) {
                    if let (Ok(menu), Some(tray)) = (
                        build_menu(&handle, &list, &recent, waiting, open, allow_all, &shortcut),
                        handle.tray_by_id(TRAY_ID),
                    ) {
                        let _ = tray.set_menu(Some(menu));
                    }
                    tray_icon(&handle, open);
                    menu_sig = Some(menu_now);
                }
                if waiting > last_waiting {
                    flash_tray(&handle, &format!("{waiting} waiting"));
                }
                last_waiting = waiting;
                if data_sig.as_deref() != Some(data_now.as_str()) {
                    if data_sig.is_some() {
                        let _ = handle.emit(EVENT_VAULT_CHANGED, ());
                    }
                    data_sig = Some(data_now);
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        });
    }
}

pub fn shortcut_of(s: &Settings) -> String {
    s.shortcut
        .clone()
        .unwrap_or_else(|| DEFAULT_SHORTCUT.to_string())
}

#[derive(Default)]
pub struct ShortcutState(Mutex<Option<String>>);

pub fn quick_search(app: &AppHandle) {
    show_window(app);
    let _ = app.emit(EVENT_QUICK_SEARCH, ());
}

pub fn setup_shortcut(app: &tauri::App) {
    use tauri_plugin_global_shortcut::ShortcutState as Pressed;
    app.manage(ShortcutState::default());
    // Only gmgo's one shortcut is registered, so any event is ours.
    let plugin = tauri_plugin_global_shortcut::Builder::new()
        .with_handler(move |app, _, event| {
            if event.state() == Pressed::Pressed {
                quick_search(app);
            }
        })
        .build();
    if let Err(e) = app.handle().plugin(plugin) {
        tracing::warn!("global shortcut plugin: {e}");
        return;
    }
    // The person's own shortcut replaces it once the vault is open.
    if let Err(e) = swap_shortcut(app.handle(), DEFAULT_SHORTCUT) {
        tracing::warn!("{e}; change it in Settings");
    }
}

/// The new shortcut is registered first, so one another app holds leaves
/// the old one working.
pub fn swap_shortcut(app: &AppHandle, spec: &str) -> Result<(), String> {
    use tauri_plugin_global_shortcut::{GlobalShortcut, Modifiers, Shortcut};
    let new: Shortcut = spec
        .parse()
        .map_err(|e| format!("{spec} is not a shortcut: {e}"))?;
    // One modifier alone (⌘C, ⇧A) would take a key from every other app.
    let mods = [
        Modifiers::SUPER,
        Modifiers::CONTROL,
        Modifiers::ALT,
        Modifiers::SHIFT,
    ];
    if mods.iter().filter(|m| new.mods.contains(**m)).count() < 2 {
        return Err("use at least two of ⌘, ⌥, ⌃ and ⇧".into());
    }
    let state = app.state::<ShortcutState>();
    let mut current = locked(&state.0);
    let old = current.as_deref().and_then(|s| s.parse::<Shortcut>().ok());
    if old.is_some_and(|o| o.id() == new.id()) {
        return Ok(());
    }
    // `global_shortcut()` panics when the plugin failed to start (see
    // `setup_shortcut`); then there is nothing to register with.
    let shortcuts = app
        .try_state::<GlobalShortcut<tauri::Wry>>()
        .ok_or("global shortcuts are unavailable in this session")?;
    shortcuts
        .register(new)
        .map_err(|e| format!("could not use {spec}: {e} (another app may use it)"))?;
    if let Some(o) = old {
        let _ = shortcuts.unregister(o);
    }
    *current = Some(spec.to_string());
    Ok(())
}
