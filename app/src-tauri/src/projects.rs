//! Only these commands change a project, and a new folder for one comes
//! from the native picker, never from the window.

use gmgo_core::bindings::{canonical_folder, is_within};
use gmgo_core::projects::suggest_name;
use serde::Serialize;
use tauri::AppHandle;
use tauri::State;
use tauri_plugin_dialog::DialogExt;
use tokio::sync::oneshot;

use crate::AppState;

#[tauri::command]
pub async fn rename_project(
    state: State<'_, AppState>,
    name: String,
    to: String,
) -> Result<String, String> {
    state
        .daemon()?
        .rename_project(&name, &to)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn delete_project(state: State<'_, AppState>, name: String) -> Result<(), String> {
    state
        .daemon()?
        .delete_project(&name)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn remove_project_folder(
    state: State<'_, AppState>,
    name: String,
    folder: String,
) -> Result<(), String> {
    state
        .daemon()?
        .remove_project_folder(&name, &folder)
        .map_err(|e| e.to_string())
}

/// The folder the person picks, links resolved; `None` when they closed
/// the picker.
async fn pick_folder(app: &AppHandle, title: String) -> Result<Option<String>, String> {
    let (tx, rx) = oneshot::channel();
    app.dialog().file().set_title(title).pick_folder(move |p| {
        let _ = tx.send(p);
    });
    let Some(picked) = rx.await.ok().flatten().and_then(|p| p.into_path().ok()) else {
        return Ok(None);
    };
    let folder = canonical_folder(&picked);
    // A project there would take in every folder under home, as an agent's
    // binding there would.
    let home = gmgo_core::projects::home();
    if folder == "/" || home.is_some_and(|h| is_within(&h, &folder)) {
        return Err(
            "a project can't live in your home folder or a folder above it: choose the \
             project's own folder"
                .into(),
        );
    }
    Ok(Some(folder))
}

/// Choose a folder for project `name`: added to it, or in place of
/// `replace` (the folder moved), whose bindings move with it. `None` when
/// the person closed the picker.
#[tauri::command]
pub async fn choose_project_folder(
    app: AppHandle,
    state: State<'_, AppState>,
    name: String,
    replace: Option<String>,
) -> Result<Option<String>, String> {
    let daemon = state.daemon()?;
    let Some(folder) = pick_folder(&app, format!("Choose the folder of {name}")).await? else {
        return Ok(None);
    };
    match replace {
        Some(from) => daemon
            .move_project_folder(&name, &from, &folder)
            .map_err(|e| e.to_string())?,
        None => {
            daemon
                .add_project_folder(&name, &folder)
                .map_err(|e| e.to_string())?;
        }
    }
    Ok(Some(folder))
}

/// A folder picked for a new project, kept here until Add: the window
/// names the project, never its folder.
#[derive(Default)]
pub(crate) struct FolderPick {
    last: u64,
    folder: Option<(u64, String)>,
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NewProjectFolder {
    /// The folder is this project's, or inside one of its folders.
    Existing { name: String },
    /// `name` is a suggestion: after the folder (with its parent, or a
    /// number, when that name is taken).
    New {
        pick: u64,
        folder: String,
        name: String,
    },
}

/// The folder of a new project, picked by the person; `None` when they
/// closed the picker.
#[tauri::command]
pub async fn pick_new_project_folder(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<Option<NewProjectFolder>, String> {
    let daemon = state.daemon()?;
    let Some(folder) = pick_folder(&app, "Choose the project's folder".into()).await? else {
        return Ok(None);
    };
    let projects = daemon.projects();
    // As the vault suggests a name (`Vault::suggest_project_name`): the
    // project whose folder holds this one, the deepest, comes first.
    let living = projects
        .iter()
        .flat_map(|p| p.folders.iter().map(move |f| (&p.name, f)))
        .filter(|(_, f)| is_within(&folder, f))
        .max_by_key(|(_, f)| f.len())
        .map(|(name, _)| name.clone());
    if let Some(name) = living {
        return Ok(Some(NewProjectFolder::Existing { name }));
    }
    let name = suggest_name(&folder, |n| {
        projects.iter().any(|p| p.name.eq_ignore_ascii_case(n))
    });
    let mut picks = state.folder_pick();
    picks.last += 1;
    let pick = picks.last;
    picks.folder = Some((pick, folder.clone()));
    Ok(Some(NewProjectFolder::New { pick, folder, name }))
}

/// Project `name` (made if new) in the folder of `pick`. Returns its name.
#[tauri::command]
pub async fn add_project_in_folder(
    state: State<'_, AppState>,
    name: String,
    pick: u64,
) -> Result<String, String> {
    let daemon = state.daemon()?;
    // Kept until the project is made, so a name refused can be fixed and
    // added again without picking again.
    let folder = match &state.folder_pick().folder {
        Some((id, folder)) if *id == pick => folder.clone(),
        _ => return Err("choose the folder again".into()),
    };
    // Adding a folder takes it from the project that had it, and a project
    // left with none is gone: a new name must not do that unasked.
    if let Some(other) = daemon
        .projects()
        .into_iter()
        .find(|p| !p.name.eq_ignore_ascii_case(&name) && p.folders.contains(&folder))
    {
        return Err(format!("{folder} is already {}'s folder", other.name));
    }
    let name = daemon
        .add_project_folder(&name, &folder)
        .map_err(|e| e.to_string())?;
    let mut picks = state.folder_pick();
    if picks.folder.as_ref().is_some_and(|(id, _)| *id == pick) {
        picks.folder = None;
    }
    Ok(name)
}
