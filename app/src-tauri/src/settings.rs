//! The Settings page. The vault keeps the settings (changed through the
//! daemon, which records each change); macOS keeps whether gmgo opens at
//! login, so that is read from it rather than stored twice.

use gmgo_core::settings::Settings;
use gmgo_daemon::Daemon;
use serde::Serialize;
use tauri::{AppHandle, State};
use tauri_plugin_autostart::ManagerExt;

use crate::AppState;

/// Passed when macOS opens gmgo at login: start in the menu bar, windowless.
pub const AUTOSTART_ARG: &str = "--autostart";

#[derive(Serialize)]
pub struct SettingsView {
    touch_id_secs: u64,
    clear_clipboard_secs: u64,
    end_sessions_on_screen_lock: bool,
    check_updates: bool,
    shortcut: String,
    open_at_login: bool,
    version: &'static str,
    data_dir: String,
}

fn view(app: &AppHandle, s: Settings) -> SettingsView {
    let dir = gmgo_core::paths::Paths::from_env().home;
    let data_dir = match std::env::var_os("HOME").map(std::path::PathBuf::from) {
        Some(home) => match dir.strip_prefix(&home) {
            Ok(rest) => format!("~/{}", rest.display()),
            Err(_) => dir.display().to_string(),
        },
        None => dir.display().to_string(),
    };
    SettingsView {
        touch_id_secs: s.touch_id_secs,
        clear_clipboard_secs: s.clear_clipboard_secs,
        end_sessions_on_screen_lock: s.end_sessions_on_screen_lock,
        check_updates: s.check_updates,
        shortcut: crate::quick::shortcut_of(&s),
        open_at_login: app.autolaunch().is_enabled().unwrap_or(false),
        version: env!("CARGO_PKG_VERSION"),
        data_dir,
    }
}

/// Whether this is an app bundle that stays where it is. A build run from a
/// folder (`tauri dev`), the disk image or a translocated copy is gone by
/// the next login, so no login item may point at it.
fn installed() -> bool {
    std::env::current_exe()
        .and_then(|e| e.canonicalize())
        .is_ok_and(|exe| {
            exe.parent()
                .is_some_and(|dir| dir.ends_with("Contents/MacOS"))
                && !crate::agents::goes_away(&exe)
        })
}

/// gmgo opens at login unless the person turns that off: the first launch of
/// the installed app turns it on, once. A launch from anywhere else leaves
/// the flag unset, so the later launch from Applications still turns it on.
pub fn open_at_login_once(app: &AppHandle, d: &Daemon) {
    let s = d.settings();
    if s.login_item_offered || !installed() {
        return;
    }
    if let Err(e) = app.autolaunch().enable() {
        tracing::warn!("could not turn on Open at login: {e}");
        return;
    }
    if let Err(e) = d.set_settings(Settings {
        login_item_offered: true,
        ..s
    }) {
        tracing::warn!("could not save that Open at login was turned on: {e}");
    }
}

#[tauri::command]
pub async fn get_settings(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<SettingsView, String> {
    Ok(view(&app, state.daemon()?.settings()))
}

/// Change the settings the page shows as choices; `None` keeps a value.
#[tauri::command]
pub async fn update_settings(
    app: AppHandle,
    state: State<'_, AppState>,
    touch_id_secs: Option<u64>,
    clear_clipboard_secs: Option<u64>,
    end_sessions_on_screen_lock: Option<bool>,
    check_updates: Option<bool>,
) -> Result<SettingsView, String> {
    let d = state.daemon()?;
    let old = d.settings();
    let new = Settings {
        touch_id_secs: touch_id_secs.unwrap_or(old.touch_id_secs),
        clear_clipboard_secs: clear_clipboard_secs.unwrap_or(old.clear_clipboard_secs),
        end_sessions_on_screen_lock: end_sessions_on_screen_lock
            .unwrap_or(old.end_sessions_on_screen_lock),
        check_updates: check_updates.unwrap_or(old.check_updates),
        ..old
    };
    Ok(view(&app, d.set_settings(new)?))
}

#[tauri::command]
pub async fn set_open_at_login(
    app: AppHandle,
    state: State<'_, AppState>,
    on: bool,
) -> Result<SettingsView, String> {
    let d = state.daemon()?;
    if on && !installed() {
        return Err("move gmgo to Applications and open it from there first".into());
    }
    let launcher = app.autolaunch();
    if on {
        launcher.enable()
    } else {
        launcher.disable()
    }
    .map_err(|e| format!("could not change Open at login: {e}"))?;
    Ok(view(&app, d.settings()))
}

/// Change the search shortcut (`None`: back to the default). It is saved
/// only once it is registered, so a shortcut another app holds changes nothing.
#[tauri::command]
pub async fn set_shortcut(
    app: AppHandle,
    state: State<'_, AppState>,
    shortcut: Option<String>,
) -> Result<SettingsView, String> {
    let d = state.daemon()?;
    let new = Settings {
        shortcut: shortcut.filter(|s| s != crate::quick::DEFAULT_SHORTCUT),
        ..d.settings()
    };
    new.validate().map_err(|e| e.to_string())?;
    crate::quick::swap_shortcut(&app, &crate::quick::shortcut_of(&new))?;
    Ok(view(&app, d.set_settings(new)?))
}

#[tauri::command]
pub fn show_data_folder(app: AppHandle) -> Result<(), String> {
    use tauri_plugin_opener::OpenerExt;
    app.opener()
        .reveal_item_in_dir(gmgo_core::paths::Paths::from_env().home)
        .map_err(|e| e.to_string())
}
