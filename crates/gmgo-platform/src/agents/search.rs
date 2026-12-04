//! Finding programs the way the user's terminal would.

use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Where installers put agent commands, searched after `PATH`.
const USUAL_DIRS: &[&str] = &[
    "~/.local/bin",
    "~/.claude/local",
    "~/.bun/bin",
    "~/.npm-global/bin",
    "~/.volta/bin",
    "~/.cargo/bin",
    "~/.opencode/bin",
    "/opt/homebrew/bin",
    "/usr/local/bin",
    "/usr/bin",
    "/bin",
];

#[derive(Debug, Clone)]
pub struct Search {
    dirs: Vec<PathBuf>,
}

impl Search {
    /// `path` is a `PATH` value: the terminal's, or [`login_shell_path`] in the app.
    pub fn new(home: &Path, path: Option<&OsStr>) -> Self {
        let mut dirs: Vec<PathBuf> = path
            .map(|p| std::env::split_paths(p).collect())
            .unwrap_or_default();
        for d in USUAL_DIRS {
            let d = match d.strip_prefix("~/") {
                Some(rest) => home.join(rest),
                None => PathBuf::from(d),
            };
            if !dirs.contains(&d) {
                dirs.push(d);
            }
        }
        Self { dirs }
    }

    /// Only these directories (tests, which must not find what the machine has).
    #[cfg(test)]
    pub(crate) fn only(dirs: Vec<PathBuf>) -> Self {
        Self { dirs }
    }

    pub fn find(&self, name: &str) -> Option<PathBuf> {
        use std::os::unix::fs::PermissionsExt;
        self.dirs.iter().map(|d| d.join(name)).find(|p| {
            p.metadata()
                .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
    }

    /// `PATH` for running an agent's own command: most are Node scripts that
    /// start with `#!/usr/bin/env node`, so node must be found as well.
    pub fn path_var(&self) -> OsString {
        std::env::join_paths(&self.dirs).unwrap_or_default()
    }
}

/// The `PATH` the user's shell sets up. An app opened from the Dock gets
/// launchd's minimal one, while npm, bun, Homebrew and the agents' own
/// installers add their directories in the shell's startup files.
pub fn login_shell_path() -> Option<OsString> {
    const MARK: &str = "__gmgo_path__";
    let shell = std::env::var_os("SHELL").unwrap_or_else(|| "/bin/zsh".into());
    // -i reads ~/.zshrc, where most installers add themselves. The markers
    // keep whatever the startup files print out of the result.
    let script = format!("printf '\\n{MARK}%s{MARK}\\n' \"$PATH\"");
    let mut child = Command::new(shell)
        .args(["-l", "-i", "-c", &script])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut out = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = out.read_to_string(&mut s);
        s
    });
    // A startup file that waits for input or hangs must not hang the app.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
    let text = reader.join().ok()?;
    let start = text.find(MARK)? + MARK.len();
    let len = text[start..].find(MARK)?;
    Some(OsString::from(&text[start..start + len]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_login_shell_path() {
        let path = login_shell_path().expect("a PATH from the shell");
        assert!(
            std::env::split_paths(&path).any(|d| d.is_absolute()),
            "{path:?}"
        );
    }

    #[test]
    fn finds_executables_in_path_then_usual_places() {
        use std::os::unix::fs::PermissionsExt;
        let home = tempfile::tempdir().unwrap();
        let bin = home.path().join(".local/bin");
        std::fs::create_dir_all(&bin).unwrap();
        let tool = bin.join("codex");
        std::fs::write(&tool, "#!/bin/sh\n").unwrap();
        let s = Search::new(home.path(), None);
        assert_eq!(s.find("codex"), None, "not executable yet");
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(s.find("codex"), Some(tool));
        assert!(s.find("no-such-agent").is_none());
    }
}
