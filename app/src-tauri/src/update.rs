//! Updates. gmgo asks the release feed (`plugins.updater` in tauri.conf.json)
//! once a day whether a newer build is out; the window offers it, the person
//! installs it with one click, and gmgo restarts when they say so. Until then
//! the old build keeps running, and the new one opens next time. The plugin
//! installs only a build signed with the key whose public half is in the
//! config.

use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use gmgo_daemon::state::locked;
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_updater::{Update, UpdaterExt};

use crate::AppState;

pub const EVENT: &str = "gmgo://update";
/// Long enough that a start at login doesn't wait on the network.
const FIRST_CHECK: Duration = Duration::from_secs(60);
/// The clock that `sleep` uses stops while the Mac sleeps, so the day is
/// measured in wall time, looked at every hour.
const TICK: Duration = Duration::from_secs(60 * 60);
const DAY: Duration = Duration::from_secs(24 * 60 * 60);
/// How long a restart waits for the proxy and the socket to close.
const STOP_WAIT: Duration = Duration::from_secs(5);

#[derive(Clone, Default, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum UpdateStatus {
    #[default]
    None,
    Available {
        version: String,
    },
    Installing {
        version: String,
        percent: Option<u8>,
    },
    Ready {
        version: String,
    },
}

#[derive(Default)]
pub struct UpdateState {
    status: Mutex<UpdateStatus>,
    found: Mutex<Option<Update>>,
    last_check: Mutex<Option<SystemTime>>,
}

fn set_status(app: &AppHandle, status: UpdateStatus) {
    *locked(&app.state::<UpdateState>().status) = status.clone();
    let _ = app.emit(EVENT, status);
}

/// Look for a newer build. `Ok(None)`: this one is the newest. A build being
/// installed, or installed and waiting for the restart, stays as it is.
async fn check(app: &AppHandle) -> Result<Option<String>, String> {
    let found = app
        .updater()
        .map_err(|e| e.to_string())?
        .check()
        .await
        .map_err(|e| e.to_string())?;
    let state = app.state::<UpdateState>();
    *locked(&state.last_check) = Some(SystemTime::now());
    let Some(update) = found else {
        return Ok(None);
    };
    let version = update.version.clone();
    let busy = matches!(
        *locked(&state.status),
        UpdateStatus::Installing { .. } | UpdateStatus::Ready { .. }
    );
    if !busy {
        *locked(&state.found) = Some(update);
        set_status(
            app,
            UpdateStatus::Available {
                version: version.clone(),
            },
        );
    }
    Ok(Some(version))
}

fn wanted(app: &AppHandle) -> bool {
    let state = app.state::<UpdateState>();
    let due = locked(&state.last_check)
        .and_then(|t| t.elapsed().ok())
        .is_none_or(|since| since >= DAY);
    // Without the vault there are no settings: the default is to look.
    let on = app
        .try_state::<AppState>()
        .and_then(|s| s.daemon().ok())
        .is_none_or(|d| d.settings().check_updates);
    due && on
}

/// The daily look. It stays quiet when it fails (offline, the feed not
/// reachable): only the Settings button says why.
pub fn watch(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(FIRST_CHECK).await;
        loop {
            if wanted(&app) {
                let _ = check(&app).await;
            }
            tokio::time::sleep(TICK).await;
        }
    });
}

#[tauri::command]
pub fn update_status(state: State<'_, UpdateState>) -> UpdateStatus {
    locked(&state.status).clone()
}

/// Settings' Check for updates: the version found, or `None` when this is
/// the newest.
#[tauri::command]
pub async fn check_for_update(app: AppHandle) -> Result<Option<String>, String> {
    check(&app)
        .await
        .map_err(|e| format!("could not check for updates: {e}"))
}

#[tauri::command]
pub async fn install_update(app: AppHandle, state: State<'_, UpdateState>) -> Result<(), String> {
    if matches!(*locked(&state.status), UpdateStatus::Installing { .. }) {
        return Ok(());
    }
    let update = locked(&state.found)
        .clone()
        .ok_or("no update to install: check for updates first")?;
    let version = update.version.clone();
    set_status(
        &app,
        UpdateStatus::Installing {
            version: version.clone(),
            percent: None,
        },
    );
    let mut received: u64 = 0;
    let mut shown = None;
    let progress = |chunk: usize, total: Option<u64>| {
        received += chunk as u64;
        let Some(total) = total.filter(|t| *t > 0) else {
            return;
        };
        let percent = u8::try_from((received * 100 / total).min(100)).unwrap_or(100);
        if shown != Some(percent) {
            shown = Some(percent);
            set_status(
                &app,
                UpdateStatus::Installing {
                    version: version.clone(),
                    percent: Some(percent),
                },
            );
        }
    };
    match update.download_and_install(progress, || {}).await {
        Ok(()) => {
            set_status(&app, UpdateStatus::Ready { version });
            Ok(())
        }
        Err(e) => {
            set_status(
                &app,
                UpdateStatus::Available {
                    version: version.clone(),
                },
            );
            Err(format!("could not install gmgo {version}: {e}"))
        }
    }
}

/// Open the installed build now. The proxy and the socket close first, so
/// the new gmgo finds them free; then the app quits as at ⌘Q and opens
/// again with its window, even if it first started at login.
#[tauri::command]
pub async fn restart_to_update(
    app: AppHandle,
    update: State<'_, UpdateState>,
    state: State<'_, AppState>,
) -> Result<(), String> {
    if !matches!(*locked(&update.status), UpdateStatus::Ready { .. }) {
        return Err("no update is installed yet".into());
    }
    if let Some(done) = state.stop_serving() {
        let _ = tokio::time::timeout(STOP_WAIT, done).await;
    }
    crate::quick::clear_now(&app);
    crate::on_exit(&app);
    let mut env = app.env();
    env.args_os
        .retain(|a| a.as_os_str() != crate::settings::AUTOSTART_ARG);
    let handle = app.clone();
    app.run_on_main_thread(move || {
        handle.cleanup_before_exit();
        tauri::process::restart(&env);
    })
    .map_err(|e| format!("could not restart gmgo: {e}"))
}
