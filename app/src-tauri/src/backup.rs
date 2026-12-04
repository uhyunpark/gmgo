//! The file dialog runs first (cancel = nothing happens), then the daemon
//! asks for Touch ID, then the file is written. Plain values never reach the
//! webview: only the sealed backup crosses into this module.

use std::path::PathBuf;
use std::sync::Mutex;

use gmgo_core::backup::BackupFile;
use gmgo_core::proto::{ExportBackupResult, ImportBackupResult, Request};
use gmgo_daemon::approval::Requester;
use gmgo_daemon::state::locked;
use serde::Serialize;
use tauri::{AppHandle, State};
use tauri_plugin_dialog::DialogExt;
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use crate::AppState;

#[derive(Serialize)]
pub struct ExportSummary {
    path: String,
    secrets: usize,
}

#[derive(Serialize)]
pub struct BackupInfo {
    path: String,
    secrets: usize,
    created_at: u64,
}

async fn save_dialog(app: &AppHandle, default_name: String) -> Option<PathBuf> {
    let (tx, rx) = oneshot::channel();
    app.dialog()
        .file()
        .set_title("Save gmgo backup")
        .set_file_name(default_name)
        .add_filter("gmgo backup", &["gmgo"])
        .save_file(move |p| {
            let _ = tx.send(p);
        });
    rx.await.ok().flatten().and_then(|p| p.into_path().ok())
}

async fn open_dialog(app: &AppHandle) -> Option<PathBuf> {
    let (tx, rx) = oneshot::channel();
    app.dialog()
        .file()
        .set_title("Choose a gmgo backup")
        .add_filter("gmgo backup", &["gmgo", "json"])
        .pick_file(move |p| {
            let _ = tx.send(p);
        });
    rx.await.ok().flatten().and_then(|p| p.into_path().ok())
}

fn read_backup(path: &std::path::Path) -> Result<BackupFile, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    serde_json::from_str(&text).map_err(|_| "this file is not a gmgo backup".to_string())
}

/// Returns `None` if the user cancelled the save dialog.
#[tauri::command]
pub async fn export_backup(
    app: AppHandle,
    state: State<'_, AppState>,
    passphrase: String,
) -> Result<Option<ExportSummary>, String> {
    let passphrase = Zeroizing::new(passphrase);
    gmgo_core::backup::check_passphrase(&passphrase).map_err(|e| e.to_string())?;
    let daemon = state.daemon()?;
    let name = format!(
        "gmgo-backup-{}.gmgo",
        gmgo_core::time::format_date(gmgo_core::now())
    );
    let Some(path) = save_dialog(&app, name).await else {
        return Ok(None);
    };
    let r: ExportBackupResult = daemon
        .handle(Request::ExportBackup { passphrase }, Requester::Gui)
        .await
        .into_result()
        .map_err(|(_, m)| m)?;
    let mut bytes = serde_json::to_vec_pretty(&r.backup).map_err(|e| e.to_string())?;
    bytes.push(b'\n');
    gmgo_core::paths::write_private_atomic(&path, &bytes)
        .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    let written = daemon
        .handle(
            Request::BackupWritten {
                created_at: r.backup.created_at,
            },
            Requester::Gui,
        )
        .await
        .into_result::<serde_json::Value>();
    if let Err((_, e)) = written {
        tracing::warn!("the backup was saved, but the reminder to make one stays: {e}");
    }
    Ok(Some(ExportSummary {
        path: path.display().to_string(),
        secrets: r.backup.secrets,
    }))
}

/// The file the user picked in the open dialog: the only one
/// `import_backup` reads, so the webview cannot name another path.
#[derive(Default)]
pub struct PickedBackup(Mutex<Option<PathBuf>>);

#[tauri::command]
pub async fn pick_backup(
    app: AppHandle,
    picked: State<'_, PickedBackup>,
) -> Result<Option<BackupInfo>, String> {
    let Some(path) = open_dialog(&app).await else {
        return Ok(None);
    };
    let b = read_backup(&path)?;
    *locked(&picked.0) = Some(path.clone());
    Ok(Some(BackupInfo {
        path: path.display().to_string(),
        secrets: b.secrets,
        created_at: b.created_at,
    }))
}

/// Restores the file `pick_backup` chose; the window names no path. The
/// pick stays for another try after a wrong passphrase.
#[tauri::command]
pub async fn import_backup(
    state: State<'_, AppState>,
    picked: State<'_, PickedBackup>,
    passphrase: String,
    overwrite: bool,
) -> Result<ImportBackupResult, String> {
    let passphrase = Zeroizing::new(passphrase);
    let chosen = locked(&picked.0)
        .clone()
        .ok_or("choose the backup file again")?;
    let backup = read_backup(&chosen)?;
    let done = state
        .daemon()?
        .handle(
            Request::ImportBackup {
                backup,
                passphrase,
                overwrite,
            },
            Requester::Gui,
        )
        .await
        .into_result()
        .map_err(|(_, m)| m)?;
    locked(&picked.0).take();
    Ok(done)
}
