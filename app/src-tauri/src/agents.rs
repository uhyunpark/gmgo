use std::path::PathBuf;
use std::sync::OnceLock;

use gmgo_platform::agents::{
    login_shell_path, manual_entry, manual_words, AgentStatus, Agents, Search,
};
use serde::Serialize;

#[derive(Serialize, Default)]
pub struct AgentsInfo {
    gmgo: Option<String>,
    agents: Vec<AgentStatus>,
    manual: Option<String>,
    manual_words: Option<String>,
    problem: Option<String>,
    fix: Option<String>,
}

fn home() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_default()
}

/// Commands as the user's terminal finds them. Looked up once: it starts a
/// login shell, and installing an agent while the app runs is rare.
fn search() -> &'static Search {
    static SEARCH: OnceLock<Search> = OnceLock::new();
    SEARCH.get_or_init(|| Search::new(&home(), login_shell_path().as_deref()))
}

/// The disk image, or the copy macOS runs an app from until it is moved out
/// of Downloads: both paths go away, so nothing may point at them.
pub(crate) fn goes_away(path: &std::path::Path) -> bool {
    let at = path.to_string_lossy();
    at.starts_with("/Volumes/") || at.contains("/AppTranslocation/")
}

/// The gmgo command agents should run, by full path: an agent started from
/// the Dock may not have the terminal's PATH and would not find a bare `gmgo`.
/// The released app carries its own copy (bundle > externalBin), so agents
/// keep working with whatever version the app is. A development build has
/// none, and registering one under `target/` would break on the next
/// `cargo clean`, so it uses the installed command.
fn gmgo() -> Result<PathBuf, (String, Option<String>)> {
    let exe = std::env::current_exe().and_then(|e| e.canonicalize());
    if let Some(dir) = exe.as_ref().ok().and_then(|e| e.parent()) {
        let bundled = dir.join("gmgo-cli");
        if dir.ends_with("Contents/MacOS") && bundled.is_file() {
            if goes_away(&bundled) {
                return Err((
                    "Move gmgo to Applications, then open it from there.".into(),
                    None,
                ));
            }
            return Ok(bundled);
        }
    }
    search()
        .find("gmgo")
        .map(|p| p.canonicalize().unwrap_or(p))
        .ok_or_else(|| {
            (
                "Install the gmgo command to connect agents:".into(),
                Some("cargo install --path crates/gmgo-cli".into()),
            )
        })
}

fn info() -> AgentsInfo {
    let gmgo = match gmgo() {
        Ok(g) => g,
        Err((problem, fix)) => {
            return AgentsInfo {
                problem: Some(problem),
                fix,
                ..AgentsInfo::default()
            }
        }
    };
    let agents = Agents::new(home(), search().clone(), gmgo.clone()).scan();
    AgentsInfo {
        manual: Some(manual_entry(&gmgo)),
        manual_words: Some(manual_words(&gmgo)),
        gmgo: Some(gmgo.to_string_lossy().into_owned()),
        agents,
        problem: None,
        fix: None,
    }
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn agents_scan() -> Result<AgentsInfo, String> {
    blocking(info).await
}

#[tauri::command]
pub async fn agent_connect(id: String) -> Result<AgentsInfo, String> {
    change(id, true).await
}

#[tauri::command]
pub async fn agent_disconnect(id: String) -> Result<AgentsInfo, String> {
    change(id, false).await
}

async fn change(id: String, connect: bool) -> Result<AgentsInfo, String> {
    blocking(move || {
        let gmgo = gmgo().map_err(|(problem, _)| problem)?;
        let agents = Agents::new(home(), search().clone(), gmgo);
        if connect {
            agents.connect(&id)?;
        } else {
            agents.disconnect(&id)?;
        }
        Ok(info())
    })
    .await?
}
