//! The gmgo desktop app. It *is* the daemon: on launch it opens the vault
//! (master key from the macOS Keychain), starts the proxy and the socket,
//! and stays in the tray/menu bar so agents keep working when the window
//! is closed.

mod agents;
mod approver;
mod backup;
mod import;
mod projects;
mod quick;
mod screen;
mod settings;
mod update;

use std::sync::{Arc, Mutex};

use gmgo_core::paths::Paths;
use gmgo_core::proto::{ErrorCode, LockReport, Request, Response};
use gmgo_daemon::approval::{ApprovalRequest, Decision, Requester, WithTimeout};
use gmgo_daemon::state::locked;
use gmgo_daemon::{Config, Daemon};
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent};

use approver::AppApprover;

const APPROVAL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);
/// The LaunchAgent's label for Open at login (tauri.conf.json's identifier).
const APP_ID: &str = "dev.gmgo.desktop";

pub(crate) struct AppState {
    /// Empty while the vault couldn't be opened; `retry_start` fills it.
    daemon: Mutex<Option<Arc<Daemon>>>,
    approver: Arc<AppApprover>,
    error: Mutex<Option<String>>,
    /// Why the proxy and the socket are not up although the vault opened:
    /// another daemon took them after `start_daemon` checked.
    serve_error: Arc<Mutex<Option<String>>>,
    folder_pick: Mutex<projects::FolderPick>,
    serving: Mutex<Option<Serving>>,
    /// A screen lock that would have ended agents' sessions, put off while
    /// Allow all was on: it applies once Allow all ends.
    put_off_lock: Mutex<Option<String>>,
}

/// The proxy and the socket, served until `stop` is sent (or dropped).
pub(crate) struct Serving {
    stop: tokio::sync::oneshot::Sender<()>,
    done: tauri::async_runtime::JoinHandle<()>,
}

impl AppState {
    pub(crate) fn daemon(&self) -> Result<Arc<Daemon>, String> {
        locked(&self.daemon).clone().ok_or_else(|| {
            locked(&self.error)
                .clone()
                .unwrap_or_else(|| "daemon not running".into())
        })
    }

    pub(crate) fn folder_pick(&self) -> std::sync::MutexGuard<'_, projects::FolderPick> {
        self.folder_pick
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Close the proxy and the socket; the handle finishes once they are.
    pub(crate) fn stop_serving(&self) -> Option<tauri::async_runtime::JoinHandle<()>> {
        let serving = locked(&self.serving).take()?;
        let _ = serving.stop.send(());
        Some(serving.done)
    }
}

/// End the work session, and with it what the app holds: our copy on the
/// clipboard and the .env values read for an import. `screen` says why when
/// the screen locked or the Mac slept rather than the person asking. Then
/// agents' sessions end only with "End agent sessions when the screen locks"
/// on, and not before Allow all ends; the Touch ID window closes either way.
/// The clean-up happens even when the vault could not record the Lock
/// ([`LockReport::not_saved`]).
pub(crate) fn app_lock(app: &AppHandle, d: &Daemon, screen: Option<&str>) -> LockReport {
    let report = match screen {
        None => {
            *locked(&app.state::<AppState>().put_off_lock) = None;
            d.lock_by(&Requester::Gui, None)
        }
        // Allow all is for the person being away: a locked screen or a
        // sleeping Mac is what it was turned on for, so the Lock waits for
        // it to end.
        Some(why) if d.settings().end_sessions_on_screen_lock && d.allow_all_until().is_some() => {
            *locked(&app.state::<AppState>().put_off_lock) = Some(why.to_string());
            d.close_unlock_window();
            LockReport::default()
        }
        Some(why) if d.settings().end_sessions_on_screen_lock => {
            d.lock_by(&Requester::Gui, Some(why))
        }
        Some(_) => {
            d.close_unlock_window();
            LockReport::default()
        }
    };
    if let Some(e) = &report.not_saved {
        tracing::warn!("locked, but the vault could not save the Lock: {e}");
    }
    quick::clear_now(app);
    import::clear(app);
    let _ = app.emit(quick::EVENT_LOCKED, ());
    report
}

/// What to tell the person when the Lock held only in memory: a restart
/// brings back what it ended (the daemon's answer to a Lock request says
/// the same).
fn lock_not_saved(d: &Daemon, e: &str) -> String {
    format!(
        "locked for now, but gmgo could not save the Lock ({e}): remembered approvals and \
         session tokens come back when gmgo restarts. Fix that ({}), then Lock again.",
        d.config().paths.vault().display()
    )
}

#[derive(Serialize)]
struct Boot {
    running: bool,
    error: Option<String>,
    proxy_url: Option<String>,
    /// To show folders as `~/…`.
    home: Option<String>,
}

#[tauri::command]
fn boot(state: State<'_, AppState>) -> Boot {
    let serve_error = locked(&state.serve_error).clone();
    let daemon = locked(&state.daemon).clone();
    let running = daemon.is_some() && serve_error.is_none();
    Boot {
        running,
        error: locked(&state.error).clone().or(serve_error),
        proxy_url: daemon.filter(|_| running).map(|d| d.proxy_url()),
        home: std::env::var("HOME").ok(),
    }
}

/// Open the vault again after it couldn't be (a Keychain prompt cancelled,
/// another gmgo that has since quit). The Keychain prompt can wait for the
/// person, so this runs off the async threads.
#[tauri::command]
async fn retry_start(app: AppHandle, state: State<'_, AppState>) -> Result<Boot, String> {
    if locked(&state.daemon).is_none() {
        *locked(&state.serve_error) = None;
        let (approver, serve_error) = (state.approver.clone(), state.serve_error.clone());
        let started =
            tauri::async_runtime::spawn_blocking(move || start_daemon(approver, serve_error))
                .await
                .map_err(|e| e.to_string())?;
        match started {
            Ok((d, s)) => {
                *locked(&state.error) = None;
                *locked(&state.serving) = Some(s);
                *locked(&state.daemon) = Some(d.clone());
                daemon_started(&app, &d);
            }
            Err(e) => {
                tracing::error!("{e}");
                *locked(&state.error) = Some(e);
            }
        }
    }
    Ok(boot(state))
}

/// What runs once the vault is open, at launch or after `retry_start`.
fn daemon_started(app: &AppHandle, d: &Arc<Daemon>) {
    screen::watch(app.clone(), d.clone());
    settings::open_at_login_once(app, d);
    quick::sync_tray(app.clone(), d.clone());
    if let Err(e) = quick::swap_shortcut(app, &quick::shortcut_of(&d.settings())) {
        tracing::warn!("{e}; change it in Settings");
    }
}

/// The window's vault requests go through the same handler as the socket,
/// tagged as coming from the app (so they ask for Touch ID, not a popup).
#[tauri::command]
async fn gmgo(
    app: AppHandle,
    state: State<'_, AppState>,
    request: Request,
) -> Result<Response, String> {
    let d = state.daemon()?;
    if matches!(request, Request::Lock) {
        let report = app_lock(&app, &d, None);
        return Ok(match &report.not_saved {
            None => Response::ok(&report),
            Some(e) => Response::err(ErrorCode::Internal, lock_not_saved(&d, e)),
        });
    }
    if !window_may_send(&request) {
        return Ok(Response::err(
            ErrorCode::Invalid,
            "the app window does not send this request",
        ));
    }
    Ok(d.handle(request, Requester::Gui).await)
}

/// Exactly the requests app/ui/src sends. The window shows names and notes
/// agents wrote, so it gets no more than it uses: as the app, a run's values
/// or a sealed backup with a passphrase of its choosing would be one Touch
/// ID away, and a binding would need no approval at all. Backups have
/// their own commands, which keep the file and the values out of the window.
fn window_may_send(r: &Request) -> bool {
    matches!(
        r,
        Request::Status
            | Request::ListSecrets
            | Request::ListProjects
            | Request::ListTokens
            | Request::ListApprovals
            | Request::ListQueued
            | Request::LastUsed
            | Request::AuditTail { .. }
            | Request::AuditVerify
            | Request::PutSecret { .. }
            | Request::UpdateSecretInfo { .. }
            | Request::RemoveSecret { .. }
            | Request::Reveal { .. }
            | Request::IssueToken { .. }
            | Request::RevokeToken { .. }
            | Request::RevokeApproval { .. }
            | Request::EndAgentAccess { .. }
            | Request::ListDeleted
            | Request::ListSameValues
            | Request::RestoreDeleted { .. }
            | Request::PurgeDeleted { .. }
            | Request::ListEarlierValues { .. }
            | Request::RevealEarlierValue { .. }
            | Request::RestoreEarlierValue { .. }
            | Request::ResolveQueued { .. }
            | Request::AllowAll { .. }
            | Request::EndAllowAll
            | Request::AwayReport
            | Request::DismissAwayReport
    )
}

#[tauri::command]
fn open_link(app: tauri::AppHandle, url: String) -> Result<(), String> {
    use tauri_plugin_opener::OpenerExt;
    let lower = url.to_ascii_lowercase();
    if !(lower.starts_with("https://") || lower.starts_with("http://")) {
        return Err("only http(s) links can be opened".into());
    }
    app.opener()
        .open_url(url, None::<&str>)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn pending_approvals(state: State<'_, AppState>) -> Vec<ApprovalRequest> {
    state.approver.pending()
}

#[tauri::command]
async fn resolve_approval(
    state: State<'_, AppState>,
    id: String,
    approve: bool,
    remember_secs: Option<u64>,
    swap: Option<gmgo_daemon::approval::Swap>,
) -> Result<Decision, String> {
    let approver = state.approver.clone();
    approver
        .resolve(&id, approve, remember_secs, swap.unwrap_or_default())
        .await
}

fn start_daemon(
    approver: Arc<AppApprover>,
    serve_error: Arc<Mutex<Option<String>>>,
) -> Result<(Arc<Daemon>, Serving), String> {
    let paths = Paths::from_env();
    let mut cfg = Config::new(paths.clone());
    if let Some(port) = std::env::var("GMGO_PORT").ok().and_then(|p| p.parse().ok()) {
        cfg.proxy_addr.set_port(port);
    }
    // Before the vault opens: a daemon already running (`gmgo daemon`, maybe
    // on another port) has it open, and both would write it. Checked here,
    // synchronously, so the window can say why.
    let socket = paths.socket();
    if std::os::unix::net::UnixStream::connect(&socket).is_ok() {
        return Err(format!(
            "another gmgo daemon is already running (it answers on {}): quit it, then open \
             gmgo again",
            socket.display()
        ));
    }
    let addr = cfg.proxy_addr;
    drop(std::net::TcpListener::bind(addr).map_err(|e| {
        format!("cannot listen on {addr}: {e} (is `gmgo daemon` already running?)")
    })?);
    let keystore = gmgo_platform::default_keystore(&paths);
    let daemon = Daemon::open(
        cfg,
        keystore.as_ref(),
        Arc::new(WithTimeout(approver, APPROVAL_TIMEOUT)),
    )
    .map_err(|e| format!("could not open the vault: {e:#}"))?;

    let d = daemon.clone();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let done = tauri::async_runtime::spawn(async move {
        let shutdown = async {
            let _ = stopped.await;
        };
        // `serve` fails only while binding, which the checks above make
        // unlikely, and right away, before the window asks `boot`.
        if let Err(e) = gmgo_daemon::serve(d, shutdown).await {
            let e = format!("gmgo daemon stopped: {e:#}");
            tracing::error!("{e}");
            *locked(&serve_error) = Some(e);
        }
    });
    Ok((daemon, Serving { stop, done }))
}

#[allow(
    clippy::exit,
    reason = "tauri::generate_context! exits the process if building the context panics"
)]
pub fn run() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            // The updater logs an error for each failed daily check (offline, no
            // release yet); the window reports the checks the person asks for.
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "warn,tauri_plugin_updater=off".into()),
        )
        .try_init();

    tauri::Builder::default()
        // A second gmgo (another copy of the app, or the same one opened
        // again) would find the vault already open: it brings this one's
        // window forward and quits instead.
        .plugin(tauri_plugin_single_instance::init(|app, args, _cwd| {
            if !args.iter().any(|a| a == settings::AUTOSTART_ARG) {
                quick::show_window(app);
            }
        }))
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(
            tauri_plugin_autostart::Builder::new()
                .app_name(APP_ID)
                .arg(settings::AUTOSTART_ARG)
                .build(),
        )
        .plugin(tauri_plugin_updater::Builder::new().build())
        .setup(|app| {
            let approver = Arc::new(AppApprover::new(app.handle().clone()));
            let serve_error = Arc::new(Mutex::new(None));
            let (daemon, serving, error) = match start_daemon(approver.clone(), serve_error.clone())
            {
                Ok((d, s)) => (Some(d), Some(s), None),
                Err(e) => {
                    tracing::error!("{e}");
                    (None, None, Some(e))
                }
            };
            app.manage(quick::ClipboardState::default());
            app.manage(backup::PickedBackup::default());
            app.manage(import::ImportState::default());
            app.manage(update::UpdateState::default());
            quick::setup_tray(app)?;
            quick::setup_shortcut(app);
            if let Some(d) = &daemon {
                daemon_started(app.handle(), d);
            }
            app.manage(AppState {
                daemon: Mutex::new(daemon),
                approver,
                error: Mutex::new(error),
                serve_error,
                folder_pick: Mutex::default(),
                serving: Mutex::new(serving),
                put_off_lock: Mutex::default(),
            });
            update::watch(app.handle().clone());
            // The window starts hidden (tauri.conf.json) so that opening at
            // login leaves gmgo in the menu bar.
            if !std::env::args().any(|a| a == settings::AUTOSTART_ARG) {
                quick::show_window(app.handle());
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            // Closing the window keeps gmgo (and the proxy) running in the tray.
            if let WindowEvent::CloseRequested { api, .. } = event {
                let _ = window.hide();
                api.prevent_close();
                quick::hint_menu_bar_once(window.app_handle());
            }
        })
        .invoke_handler(tauri::generate_handler![
            boot,
            retry_start,
            gmgo,
            pending_approvals,
            resolve_approval,
            open_link,
            quick::copy_secret,
            quick::clipboard_status,
            quick::clear_clipboard,
            quick::hide_window,
            backup::export_backup,
            backup::pick_backup,
            backup::import_backup,
            agents::agents_scan,
            agents::agent_connect,
            agents::agent_disconnect,
            settings::get_settings,
            settings::update_settings,
            settings::set_open_at_login,
            settings::set_shortcut,
            settings::show_data_folder,
            import::pick_import_folders,
            import::scan_env_folders,
            import::import_env,
            import::cancel_import,
            projects::rename_project,
            projects::delete_project,
            projects::remove_project_folder,
            projects::choose_project_folder,
            projects::pick_new_project_folder,
            projects::add_project_in_folder,
            update::update_status,
            update::check_for_update,
            update::install_update,
            update::restart_to_update
        ])
        .build(tauri::generate_context!())
        .expect("error while building gmgo")
        .run(|app, event| match event {
            // Every way out (the menu bar, ⌘Q, the Dock, logging out) ends
            // the countdown that would clear our copy from the clipboard.
            // ExitRequested comes while the clipboard plugin still works,
            // but a way out may skip it, so Exit clears too.
            tauri::RunEvent::ExitRequested { .. } => quick::clear_now(app),
            tauri::RunEvent::Exit => on_exit(app),
            // Opening gmgo while it runs windowless (started at login, or
            // the window closed) shows the window.
            #[cfg(target_os = "macos")]
            tauri::RunEvent::Reopen { .. } => quick::show_window(app),
            _ => {}
        });
}

pub(crate) fn on_exit(app: &AppHandle) {
    quick::clear_at_exit(app);
    let Some(state) = app.try_state::<AppState>() else {
        return;
    };
    // `serve` would remove the socket at a shutdown that never comes. A
    // socket another daemon kept (serve failed) is that daemon's.
    let served = locked(&state.serve_error).is_none();
    let daemon = locked(&state.daemon).clone();
    if let Some(d) = daemon.filter(|_| served) {
        let _ = std::fs::remove_file(d.config().paths.socket());
    }
}
