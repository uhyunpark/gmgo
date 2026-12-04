//! Import from .env files: the person picks folders in a native dialog, the
//! app reads the credential files in them, and the daemon plans and stores
//! what they keep. Values stay in this process; the window gets previews.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use gmgo_daemon::import::{EnvFile, ImportDone, ImportPlan, ImportPlanView, Pick, ProjectName};
use gmgo_daemon::state::locked;
use tauri::{AppHandle, Manager, State};
use tauri_plugin_dialog::DialogExt;
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use crate::AppState;

/// The folders picked and the last plan, values included, until the person
/// imports, cancels or locks.
#[derive(Default)]
pub struct ImportState {
    folders: Mutex<Vec<PathBuf>>,
    plan: Mutex<Option<ImportPlan>>,
    /// Moves on at every clear, so a dialog or a scan still running then
    /// doesn't keep what it brings back after Cancel or Lock.
    generation: AtomicU64,
}

pub fn clear(app: &AppHandle) {
    if let Some(s) = app.try_state::<ImportState>() {
        // Before taking the locks: a scan that stores its plan after this
        // sees the change, and one that stored it before is cleared here.
        s.generation.fetch_add(1, Ordering::SeqCst);
        locked(&s.folders).clear();
        *locked(&s.plan) = None;
    }
}

/// Only folders chosen here are ever read.
#[tauri::command]
pub async fn pick_import_folders(
    app: AppHandle,
    import: State<'_, ImportState>,
) -> Result<Vec<String>, String> {
    let started = import.generation.load(Ordering::SeqCst);
    let (tx, rx) = oneshot::channel();
    app.dialog()
        .file()
        .set_title("Choose project folders")
        .pick_folders(move |p| {
            let _ = tx.send(p);
        });
    let picked: Vec<PathBuf> = rx
        .await
        .ok()
        .flatten()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|p| p.into_path().ok())
        .collect();
    let mut folders = locked(&import.folders);
    if import.generation.load(Ordering::SeqCst) != started {
        return Ok(Vec::new());
    }
    for p in picked {
        let p = PathBuf::from(gmgo_core::bindings::canonical_folder(&p));
        if !folders.contains(&p) {
            folders.push(p);
        }
    }
    Ok(folders
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect())
}

#[tauri::command]
pub async fn scan_env_folders(
    state: State<'_, AppState>,
    import: State<'_, ImportState>,
) -> Result<ImportPlanView, String> {
    let daemon = state.daemon()?;
    let started = import.generation.load(Ordering::SeqCst);
    let folders = locked(&import.folders).clone();
    if folders.is_empty() {
        return Err("choose a folder first".into());
    }
    // Walking folders is disk work: off the runtime the proxy shares.
    let files = tauri::async_runtime::spawn_blocking(move || {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for f in &folders {
            for path in gmgo_core::dotenv::find_files(f) {
                if !seen.insert(path.clone()) {
                    continue;
                }
                // Each folder chosen is a project. One chosen inside another
                // is its own: a file goes with the nearest.
                let chosen = folders
                    .iter()
                    .filter(|c| path.starts_with(c))
                    .max_by_key(|c| c.components().count())
                    .unwrap_or(f)
                    .clone();
                // Not UTF-8 or unreadable: not a .env file gmgo can take.
                if let Ok(text) = std::fs::read_to_string(&path) {
                    out.push(EnvFile {
                        path,
                        chosen,
                        text: Zeroizing::new(text),
                    });
                }
            }
        }
        out
    })
    .await
    .map_err(|e| e.to_string())?;
    let plan = daemon.plan_env_import(files);
    let view = plan.view();
    let mut slot = locked(&import.plan);
    if import.generation.load(Ordering::SeqCst) != started {
        return Err("cancelled".into());
    }
    *slot = Some(plan);
    Ok(view)
}

#[tauri::command]
pub async fn import_env(
    state: State<'_, AppState>,
    import: State<'_, ImportState>,
    picks: Vec<Pick>,
    projects: Vec<ProjectName>,
) -> Result<ImportDone, String> {
    let daemon = state.daemon()?;
    let plan = locked(&import.plan)
        .take()
        .ok_or("nothing read: choose folders again")?;
    locked(&import.folders).clear();
    Ok(daemon.apply_env_import(plan, picks, projects).await)
}

#[tauri::command]
pub fn cancel_import(app: AppHandle) {
    clear(&app);
}
