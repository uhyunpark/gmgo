//! OS integration for gmgo.
//!
//! * [`default_keystore`] – macOS Keychain on macOS, a 0600 file elsewhere.
//! * [`authenticate`]     – Touch ID / login password prompt (macOS
//!   LocalAuthentication). It needs the person's finger or password, which
//!   no program running as the same user can give.
//! * [`describe_process`] – best-effort "who is asking" for approval prompts.

pub mod agents;

use gmgo_core::keystore::{FileKeyStore, KeyStore};
use gmgo_core::paths::Paths;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::KeychainKeyStore;

/// The keystore gmgo should use on this OS. `GMGO_KEYSTORE=file` forces the
/// file keystore (useful for tests and CI on macOS).
pub fn default_keystore(paths: &Paths) -> Box<dyn KeyStore> {
    let force_file = std::env::var("GMGO_KEYSTORE").is_ok_and(|v| v == "file");
    #[cfg(target_os = "macos")]
    if !force_file {
        return Box::new(KeychainKeyStore::new(paths));
    }
    let _ = force_file;
    Box::new(FileKeyStore::new(paths.key_file()))
}

/// Whether [`authenticate`] can show a system prompt on this machine.
pub fn authentication_available() -> bool {
    #[cfg(target_os = "macos")]
    {
        macos::can_authenticate()
    }
    #[cfg(not(target_os = "macos"))]
    {
        false
    }
}

/// Ask the OS to verify the device owner (Touch ID, falling back to the login
/// password). Blocks until the user answers. `reason` is shown in the prompt
/// ("gmgo wants to ...").
///
/// Returns `Ok(true)` if verified, `Ok(false)` if the user cancelled or
/// failed, `Err` if no authentication mechanism is available.
pub fn authenticate(reason: &str) -> Result<bool, String> {
    #[cfg(target_os = "macos")]
    {
        macos::authenticate(reason)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = reason;
        Err("system authentication (Touch ID) is only implemented on macOS".into())
    }
}

/// `ps` by absolute path, never whatever `ps` comes first on `PATH`: the
/// pids and start times it reports decide which approval applies.
fn ps_path() -> &'static str {
    if std::path::Path::new("/bin/ps").exists() {
        "/bin/ps"
    } else {
        "/usr/bin/ps"
    }
}

/// Best effort: the command line of `pid` (via `ps`), for approval prompts.
pub fn describe_process(pid: u32) -> Option<String> {
    // `-ww`: without it ps cuts the line to the terminal's width (79
    // columns when it has none), and the agent's name is in that line.
    let out = std::process::Command::new(ps_path())
        .args(["-ww", "-o", "command=", "-p", &pid.to_string()])
        .output()
        .ok()?;
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() {
        return None;
    }
    // Keep prompts readable.
    Some(gmgo_core::text::clip(&s, 200))
}

/// Parent pid of `pid`, best effort (to show e.g. "claude → gmgo run psql").
pub fn parent_pid(pid: u32) -> Option<u32> {
    let out = std::process::Command::new(ps_path())
        .args(["-o", "ppid=", "-p", &pid.to_string()])
        .output()
        .ok()?;
    String::from_utf8_lossy(&out.stdout).trim().parse().ok()
}

/// One process, as `ps` reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcInfo {
    pub pid: u32,
    pub ppid: u32,
    /// Start time as printed by `ps -o lstart` (with the pid, identifies the
    /// process even if the pid is later reused).
    pub started: String,
    pub command: String,
}

pub fn proc_info(pid: u32) -> Option<ProcInfo> {
    let out = std::process::Command::new(ps_path())
        .env("LC_ALL", "C")
        .args([
            "-ww",
            "-o",
            "ppid=,lstart=,command=",
            "-p",
            &pid.to_string(),
        ])
        .output()
        .ok()?;
    let line = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let mut it = line.split_whitespace();
    let ppid: u32 = it.next()?.parse().ok()?;
    // lstart is five fields: "Mon Nov 23 09:31:00 2026".
    let started: Vec<&str> = it.by_ref().take(5).collect();
    if started.len() != 5 {
        return None;
    }
    let command: String = it.collect::<Vec<_>>().join(" ");
    Some(ProcInfo {
        pid,
        ppid,
        started: started.join(" "),
        command,
    })
}

/// Processes that only pass a command along: skipped when looking for the agent.
fn is_launcher(command: &str) -> bool {
    let first = command.split_whitespace().next().unwrap_or("");
    let base = first
        .rsplit('/')
        .next()
        .unwrap_or(first)
        .trim_start_matches('-');
    matches!(
        base,
        "sh" | "bash"
            | "zsh"
            | "fish"
            | "dash"
            | "ksh"
            | "tcsh"
            | "csh"
            | "env"
            | "nohup"
            | "timeout"
            | "xargs"
            | "sudo"
            | "gmgo"
            | "login"
    )
}

/// Processes many unrelated commands share: terminal emulators,
/// multiplexers, IDE hosts, session managers. Anything can get a command
/// run under them (`open -a Terminal x.command`, a new tmux window), so
/// they never count as "the agent".
fn is_shared_host(command: &str) -> bool {
    let first = command.split_whitespace().next().unwrap_or("");
    let base = first
        .rsplit('/')
        .next()
        .unwrap_or(first)
        .to_ascii_lowercase();
    let base = base.trim_end_matches(':');
    matches!(
        base,
        "terminal"
            | "iterm2"
            | "alacritty"
            | "kitty"
            | "wezterm"
            | "wezterm-gui"
            | "warp"
            | "stable"
            | "hyper"
            | "ghostty"
            | "tabby"
            | "xterm"
            | "gnome-terminal-server"
            | "kgx"
            | "ptyxis"
            | "konsole"
            | "tilix"
            | "terminator"
            | "foot"
            | "rio"
            | "contour"
            | "wave"
            | "zed"
            | "windsurf"
            | "nova"
            | "xcode"
            | "tmux"
            | "screen"
            | "zellij"
            | "sshd"
            | "launchd"
            | "systemd"
            | "init"
    ) || command.contains("Code Helper")
        || command.contains("Cursor Helper")
        || command.contains("Windsurf Helper")
        || command.contains("/Visual Studio Code.app/")
        || command.contains("/JetBrains/")
        || command.contains(".app/Contents/MacOS/idea")
}

/// The process that is "the agent" behind `pid`: the nearest ancestor that is
/// not a shell or launcher (e.g. `claude`, `codex`, `python agent.py`).
/// Queued requests, and approvals remembered "for 1 hour" (a reveal, a copy,
/// or a program with no name), are tied to this process; a proxy token or run
/// remembered for "1 day" or "Always" to its program. `None` when that
/// ancestor is a terminal, multiplexer or IDE host: those run many unrelated
/// commands.
pub fn find_agent(pid: u32) -> Option<ProcInfo> {
    let mut cur = proc_info(pid)?;
    for _ in 0..16 {
        if cur.ppid <= 1 {
            return None;
        }
        let parent = proc_info(cur.ppid)?;
        if !is_launcher(&parent.command) {
            return (!is_shared_host(&parent.command)).then_some(parent);
        }
        cur = parent;
    }
    None
}

#[cfg(test)]
mod tests {
    #[test]
    fn proc_info_of_self() {
        let me = super::proc_info(std::process::id()).unwrap();
        assert_eq!(me.pid, std::process::id());
        assert!(me.ppid > 0);
        assert_eq!(me.started.split_whitespace().count(), 5);
        assert!(super::is_launcher("/bin/bash -c foo"));
        assert!(super::is_launcher("-zsh"));
        assert!(!super::is_launcher("node /usr/local/bin/claude"));
        assert!(super::is_shared_host(
            "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal"
        ));
        assert!(super::is_shared_host("tmux: server"));
        assert!(super::is_shared_host(
            "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)"
        ));
        assert!(super::is_shared_host(
            "/Applications/Zed.app/Contents/MacOS/zed"
        ));
        assert!(super::is_shared_host(
            "/Applications/Xcode.app/Contents/MacOS/Xcode"
        ));
        assert!(!super::is_shared_host("node /usr/local/bin/claude"));
        assert!(!super::is_shared_host("/opt/homebrew/bin/codex"));
    }

    #[test]
    fn long_command_lines_are_read_whole() {
        let padding = "x".repeat(300);
        // Two commands, so sh stays itself: with one it may exec `sleep` in
        // its place, and the long argument is gone from the command line.
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", "sleep 5; true", &padding])
            .spawn()
            .unwrap();
        // Right after spawn the child may not have exec'd yet, and macOS ps
        // then shows only "(sh)": wait for the command line to be there.
        let mut command = String::new();
        for _ in 0..50 {
            command = super::proc_info(child.id()).unwrap().command;
            if command.ends_with(&padding) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let _ = child.kill();
        let _ = child.wait();
        assert!(command.ends_with(&padding), "{command}");
    }

    #[test]
    fn describes_self() {
        let d = super::describe_process(std::process::id());
        assert!(d.is_some());
    }
}
