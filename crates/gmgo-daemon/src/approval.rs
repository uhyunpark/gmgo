//! Human approval for sensitive operations.
//!
//! The daemon never decides on its own to release a value, mint a token or
//! overwrite a secret. It builds an [`ApprovalRequest`] describing
//! *who* is asking and *what for*, and hands it to an [`Approver`]:
//!
//! * the Tauri app shows a popup and then requires Touch ID;
//! * [`SystemAuthApprover`] shows the macOS Touch ID / password sheet directly
//!   (headless `gmgo daemon` on a Mac);
//! * [`TtyApprover`] asks on the terminal the daemon runs in (Linux/dev);
//! * [`DenyAll`] / [`AutoApprove`] for locked-down use and tests.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::text::clip;
use gmgo_core::text::escape_hidden;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Requester {
    /// A process on the local socket (CLI, script, agent).
    Process {
        pid: Option<u32>,
        command: Option<String>,
        parent: Option<String>,
        /// The agent process behind the request (nearest non-shell
        /// ancestor). Remembered approvals cover it, or every process of
        /// its program for a proxy token or a run.
        #[serde(default)]
        agent: Option<AgentInfo>,
    },
    /// The user clicking in the gmgo app.
    Gui,
    /// gmgo itself: the app's own background calls, and tests.
    Internal,
}

/// Identifies an agent process across requests (pid + start time, so a
/// reused pid does not inherit an approval).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AgentInfo {
    pub pid: u32,
    pub started: String,
    pub command: String,
}

/// Sent with its [`AgentInfo::name`], so the app names an agent as the
/// daemon does: working the name out needs the file system ([`whole_path`]).
impl Serialize for AgentInfo {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Out<'a> {
            pid: u32,
            started: &'a str,
            command: &'a str,
            name: String,
        }
        Out {
            pid: self.pid,
            started: &self.started,
            command: &self.command,
            name: self.name(),
        }
        .serialize(s)
    }
}

/// Runtimes whose script or module is the program: `node /path/to/claude`.
/// Matched without case or version ([`is_interpreter`]): `python3.12`, and
/// macOS's framework `Python`.
const INTERPRETERS: &[&str] = &[
    "node", "nodejs", "python", "pypy", "bun", "deno", "ruby", "perl", "php",
];
/// Commands that start whatever package or project script they are given
/// (`npx tool`, `uv run app.py`, `pnpm dlx x`): a grant for one of them
/// would cover everything they start.
const RUNNERS: &[&str] = &[
    "npx",
    "pnpx",
    "bunx",
    "uvx",
    "pipx",
    "uv",
    "npm",
    "pnpm",
    "yarn",
    "poetry",
    "pdm",
    "rye",
    "hatch",
    "conda",
    "mamba",
    "micromamba",
    "pixi",
    "corepack",
    "nix",
];
/// Interpreter flags whose value is the next word (`-W ignore`, `-r
/// ts-node/register`): that word is not the program, so name none.
const VALUE_FLAGS: &[&str] = &[
    "-W",
    "-X",
    "-r",
    "--require",
    "--import",
    "--loader",
    "--experimental-loader",
    "--env-file",
    "--input-type",
    "-C",
    "--conditions",
    "--title",
    "--inspect-port",
    "-I",
    "-E",
    "--check-hash-based-pycs",
];
/// Entry points that many unrelated programs share.
const GENERIC: &[&str] = &[
    "cli.js",
    "cli.mjs",
    "cli.cjs",
    "cli.ts",
    "index.js",
    "index.mjs",
    "index.ts",
    "main.js",
    "main.ts",
    "main.py",
    "__main__.py",
    "cli.py",
    "app.py",
    "run.py",
];

/// `python3.12`, `Python`, `node22`: an interpreter, whatever its case or
/// version suffix.
fn is_interpreter(word: &str) -> bool {
    let w = word.to_ascii_lowercase();
    INTERPRETERS.contains(&w.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.'))
}

fn base_name(word: &str) -> &str {
    word.rsplit('/').next().unwrap_or(word)
}

/// The path that starts at `words[i]`, and the index of the word after it.
/// `ps` joins argv with spaces, so `/Users/me/Library/Application
/// Support/Agent/agent` arrives as two words, and the first alone would name
/// every program under that folder `Application`. An absolute path that is
/// not a file is joined with the next words until it is one.
fn whole_path(words: &[&str], i: usize) -> Option<(String, usize)> {
    let first = *words.get(i)?;
    if first.starts_with('/') && !std::path::Path::new(first).is_file() {
        let mut path = first.to_string();
        for (j, w) in words.iter().enumerate().skip(i + 1).take(8) {
            path.push(' ');
            path.push_str(w);
            if std::path::Path::new(&path).is_file() {
                return Some((path, j + 1));
            }
        }
    }
    Some((first.to_string(), i + 1))
}

impl AgentInfo {
    pub fn label(&self) -> String {
        format!("{} (pid {})", self.name(), self.pid)
    }

    /// The program's name: `claude`, `codex`, `aider` for `python3 -m
    /// aider`. `None` when the command line shows none (a bare interpreter,
    /// inline code, only flags, a runner such as `npx` or `bun run`, a
    /// flag's value where the script would be, an entry point like
    /// `cli.js`): "1 day" and "Always" cover every process by this name, so
    /// a guess would cover unrelated ones.
    pub fn program(&self) -> Option<String> {
        let words: Vec<&str> = self.command.split_whitespace().collect();
        let (path, mut i) = whole_path(&words, 0)?;
        let first = base_name(&path);
        let script;
        let name = if is_interpreter(first) {
            loop {
                let w = *words.get(i)?;
                match w {
                    "-m" => break *words.get(i + 1)?,
                    "-c" | "-e" | "--eval" | "-p" | "--print" => return None,
                    w if VALUE_FLAGS.contains(&w) => return None,
                    w if w.starts_with('-') => i += 1,
                    // A subcommand (`bun run`, `deno task`), not a script.
                    w if !w.contains(['/', '.']) => return None,
                    _ => {
                        script = whole_path(&words, i)?.0;
                        break base_name(&script);
                    }
                }
            }
        } else {
            first
        };
        let ok = !name.is_empty()
            && !name.starts_with('-')
            && !is_interpreter(name)
            && !RUNNERS.contains(&name)
            && !GENERIC.contains(&name);
        ok.then(|| clip(&escape_hidden(name), 40))
    }

    /// The program's name, or else the first word of its command line.
    pub fn name(&self) -> String {
        self.program().unwrap_or_else(|| {
            let words: Vec<&str> = self.command.split_whitespace().collect();
            let first = whole_path(&words, 0).map(|(p, _)| p).unwrap_or_default();
            clip(&escape_hidden(base_name(&first)), 40)
        })
    }
}

impl Requester {
    /// Who to credit for metadata a process adds: the agent's name, else "a
    /// terminal or script". `None` for the user in the app.
    pub fn added_by(&self) -> Option<String> {
        match self {
            Requester::Process { agent, .. } => Some(
                agent
                    .as_ref()
                    .map(AgentInfo::name)
                    .unwrap_or_else(|| "a terminal or script".into()),
            ),
            Requester::Gui | Requester::Internal => None,
        }
    }

    pub fn pid(&self) -> Option<u32> {
        match self {
            Requester::Process { pid, .. } => *pid,
            _ => None,
        }
    }

    pub fn agent(&self) -> Option<&AgentInfo> {
        match self {
            Requester::Process { agent, .. } => agent.as_ref(),
            _ => None,
        }
    }

    pub fn label(&self) -> String {
        match self {
            Requester::Process {
                pid,
                command,
                parent,
                ..
            } => {
                let cmd = clip(
                    &escape_hidden(command.as_deref().unwrap_or("unknown process")),
                    100,
                );
                let pid = pid.map(|p| format!(" (pid {p})")).unwrap_or_default();
                match parent {
                    Some(p) => format!("{cmd}{pid}, started by {}", clip(&escape_hidden(p), 60)),
                    None => format!("{cmd}{pid}"),
                }
            }
            Requester::Gui => "gmgo app".into(),
            Requester::Internal => "gmgo".into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalRequest {
    pub id: String,
    /// Machine-readable action, e.g. `reveal`, `issue_token`, `run`, `overwrite_secret`, `remove_secret`.
    pub action: String,
    /// One line, e.g. "Release db-pass to `psql -h prod`".
    pub title: String,
    /// Extra lines shown under the title.
    pub details: Vec<String>,
    pub requester: Requester,
    pub created_at: u64,
    /// Set when the user may approve this kind of request for a while
    /// ("1 day" or "Always" for a proxy token or a run from a named program,
    /// "1 hour" for a reveal, a copy, or a program with no name); `None` =
    /// approve once only.
    #[serde(default)]
    pub remember: Option<RememberOffer>,
    /// How gmgo chose a secret the requester didn't name ("picked for
    /// ~/work/api, which uses it as $ANTHROPIC_API_KEY"). The app shows it
    /// under the title; it is in `details` too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub picked: Option<String>,
    /// Keys the person may give in place of the ones asked for: other keys
    /// of the same type. Only on a request asked now, never a queued one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub swappable: Vec<SwapOffer>,
}

/// The name a requester asked for → the key the person gave instead.
pub type Swap = std::collections::BTreeMap<String, String>;

/// A key asked for and the keys that may stand in for it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwapOffer {
    pub asked: String,
    pub choices: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RememberOffer {
    /// Who the remembered approval would cover: the program ("claude") or
    /// one process of it ("claude (pid 4242)").
    pub agent: String,
    /// The approval would cover every session of the program, not one
    /// process; the app says so next to the duration.
    #[serde(default)]
    pub every_session: bool,
    /// The durations the user can pick, shortest first ("Always" last).
    pub choices: Vec<RememberChoice>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RememberChoice {
    pub secs: u64,
    /// Shown as a choice next to "Once", e.g. "1 day".
    pub label: String,
}

impl RememberOffer {
    /// Was `secs` one of the offered choices? Anything else is refused, so a
    /// client cannot pick its own duration.
    pub fn allows(&self, secs: u64) -> bool {
        self.choices.iter().any(|c| c.secs == secs)
    }
}

impl ApprovalRequest {
    /// The OS authentication sheet's text when the app has shown the request
    /// in full: what is asked and by which agent, in a line. The command,
    /// its details and the process are in the app's own prompt, and a long
    /// command line only buries them in the system sheet.
    pub fn short_reason(&self) -> String {
        let title = clip(&self.title, 90);
        match self.requester.added_by() {
            Some(who) => format!("{title}, for {who}"),
            None => title,
        }
    }

    /// Text used for the OS authentication sheet ("gmgo wants to ..."). It
    /// carries the details too (token lifetime, rules, destination,
    /// command): with the Touch ID-only approver it is all the user sees.
    pub fn reason(&self) -> String {
        let mut r = self.title.clone();
        if !self.details.is_empty() {
            r.push_str(" — ");
            r.push_str(&clip(&self.details.join("; "), 400));
        }
        if !matches!(self.requester, Requester::Gui) {
            r.push_str(&format!(" — requested by {}", self.requester.label()));
        }
        r
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", content = "reason", rename_all = "snake_case")]
pub enum Decision {
    Approved,
    /// Approved, and the same agent (or its program, when the offer covers
    /// every session) may repeat this for `secs` seconds, or until Lock for
    /// 0: one of the offered [`RememberChoice`]s.
    ApprovedFor(u64),
    Denied(String),
    /// Nobody answered in time (the user is away). Agent requests are
    /// queued instead of denied.
    NoAnswer,
    /// Approved with keys the person swapped in ([`ApprovalRequest::swappable`]);
    /// `secs` as in [`Decision::ApprovedFor`], or `None` for once.
    Swapped {
        secs: Option<u64>,
        swap: Swap,
    },
}

impl Decision {
    pub fn is_approved(&self) -> bool {
        matches!(
            self,
            Decision::Approved | Decision::ApprovedFor(_) | Decision::Swapped { .. }
        )
    }
}

#[async_trait]
pub trait Approver: Send + Sync {
    async fn approve(&self, req: ApprovalRequest) -> Decision;
    fn describe(&self) -> String;
}

/// Wrap an approver with a timeout ([`Decision::NoAnswer`] when it fires).
pub struct WithTimeout<A>(pub A, pub Duration);

#[async_trait]
impl<A: Approver> Approver for WithTimeout<A> {
    async fn approve(&self, req: ApprovalRequest) -> Decision {
        match tokio::time::timeout(self.1, self.0.approve(req)).await {
            Ok(d) => d,
            Err(_) => Decision::NoAnswer,
        }
    }
    fn describe(&self) -> String {
        format!("{} (timeout {}s)", self.0.describe(), self.1.as_secs())
    }
}

#[async_trait]
impl<T: Approver + ?Sized> Approver for Arc<T> {
    async fn approve(&self, req: ApprovalRequest) -> Decision {
        (**self).approve(req).await
    }
    fn describe(&self) -> String {
        (**self).describe()
    }
}

pub struct DenyAll;

#[async_trait]
impl Approver for DenyAll {
    async fn approve(&self, _req: ApprovalRequest) -> Decision {
        Decision::Denied("approvals are disabled on this daemon".into())
    }
    fn describe(&self) -> String {
        "deny-all".into()
    }
}

/// Approves everything. **Only for tests** – it removes the human boundary.
pub struct AutoApprove;

#[async_trait]
impl Approver for AutoApprove {
    async fn approve(&self, _req: ApprovalRequest) -> Decision {
        Decision::Approved
    }
    fn describe(&self) -> String {
        "auto-approve (INSECURE, testing only)".into()
    }
}

/// Touch ID / login password via the OS (macOS LocalAuthentication).
pub struct SystemAuthApprover;

#[async_trait]
impl Approver for SystemAuthApprover {
    async fn approve(&self, req: ApprovalRequest) -> Decision {
        let reason = req.reason();
        match tokio::task::spawn_blocking(move || gmgo_platform::authenticate(&reason)).await {
            Ok(Ok(true)) => Decision::Approved,
            Ok(Ok(false)) => Decision::Denied("authentication cancelled or failed".into()),
            Ok(Err(e)) => Decision::Denied(e),
            Err(e) => Decision::Denied(format!("authentication task failed: {e}")),
        }
    }
    fn describe(&self) -> String {
        "system authentication (Touch ID / password)".into()
    }
}

/// Asks `[y/N]` on the daemon's own stdin. Development / Linux only: any
/// process of the same user that can write to that terminal could answer.
pub struct TtyApprover {
    lock: tokio::sync::Mutex<()>,
}

impl TtyApprover {
    pub fn new() -> Self {
        Self {
            lock: tokio::sync::Mutex::new(()),
        }
    }
}

impl Default for TtyApprover {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Approver for TtyApprover {
    async fn approve(&self, req: ApprovalRequest) -> Decision {
        let _guard = self.lock.lock().await;
        let answer = tokio::task::spawn_blocking(move || {
            use std::io::{BufRead, Write};
            let mut err = std::io::stderr();
            let _ = writeln!(err, "\n=== gmgo approval request ===");
            let _ = writeln!(err, "{}", req.title);
            for d in &req.details {
                let _ = writeln!(err, "  {d}");
            }
            let _ = writeln!(err, "  requested by: {}", req.requester.label());
            match req
                .remember
                .as_ref()
                .and_then(|r| Some((r, r.choices.first()?)))
            {
                Some((r, c)) => {
                    let _ = write!(
                        err,
                        "Approve? [y = once / h = {} for {} / N] ",
                        c.label.to_lowercase(),
                        r.agent
                    );
                }
                None => {
                    let _ = write!(err, "Approve? [y/N] ");
                }
            }
            let _ = err.flush();
            let mut line = String::new();
            let _ = std::io::stdin().lock().read_line(&mut line);
            match line.trim().to_ascii_lowercase().as_str() {
                "y" | "yes" => Decision::Approved,
                "h" => match req.remember.as_ref().and_then(|r| r.choices.first()) {
                    Some(c) => Decision::ApprovedFor(c.secs),
                    None => Decision::Approved,
                },
                _ => Decision::Denied("denied on terminal".into()),
            }
        })
        .await
        .unwrap_or_else(|_| Decision::Denied("terminal prompt failed".into()));
        answer
    }
    fn describe(&self) -> String {
        "terminal prompt (development only)".into()
    }
}

#[cfg(test)]
mod tests {
    use super::AgentInfo;

    fn program(command: &str) -> Option<String> {
        AgentInfo {
            pid: 1,
            started: String::new(),
            command: command.into(),
        }
        .program()
    }

    #[test]
    fn a_program_is_named_only_when_the_command_shows_one() {
        assert_eq!(
            program("node /usr/local/bin/claude --resume").as_deref(),
            Some("claude")
        );
        assert_eq!(
            program("node --max-old-space-size=4096 /usr/local/bin/claude").as_deref(),
            Some("claude")
        );
        assert_eq!(program("/opt/homebrew/bin/codex").as_deref(), Some("codex"));
        assert_eq!(program("python3 -m aider").as_deref(), Some("aider"));
        assert_eq!(program("python agent.py").as_deref(), Some("agent.py"));
        // Versioned or capitalised interpreters are interpreters too.
        assert_eq!(program("python3.12 agent.py").as_deref(), Some("agent.py"));
        assert_eq!(
            program(
                "/Library/Frameworks/Python.framework/Versions/3.12/Resources/Python.app/Contents/MacOS/Python /usr/local/bin/aider"
            )
            .as_deref(),
            Some("aider")
        );
        assert_eq!(program("python3 -Wignore a.py").as_deref(), Some("a.py"));
        assert_eq!(
            program("node22 --require=x ./agent.js").as_deref(),
            Some("agent.js")
        );
        for none in [
            "python",
            "python3.12",
            "Python",
            "/usr/local/bin/node22",
            "python3 -c print(1)",
            "node -e x",
            "node --inspect",
            "",
            "-zsh",
            // Runners start whatever they are given.
            "npx some-tool",
            "/opt/homebrew/bin/uvx tool",
            "bunx tool",
            "pnpm dlx tool",
            "uv run agent.py",
            "bun run dev",
            "deno run -A agent.ts",
            "deno task start",
            "node /usr/local/lib/node_modules/.bin/npx tool",
            // The word after these flags is their value, not the script.
            "python3 -W ignore agent.py",
            "python3 -X utf8 agent.py",
            "node -r ts-node/register agent.ts",
            "node --import ./hook.mjs agent.mjs",
            "ruby -I ./lib agent.rb",
            // Entry points many programs share.
            "node /some/package/cli.js",
            "python3 /srv/app/main.py",
        ] {
            assert_eq!(program(none), None, "{none:?}");
        }
    }

    #[test]
    fn a_path_with_spaces_names_its_own_program() {
        let dir = tempfile::tempdir().unwrap();
        let support = dir.path().join("Application Support");
        for (folder, file) in [
            ("Agent", "agent"),
            ("Unrelated", "tool"),
            ("Scripts", "agent.mjs"),
        ] {
            std::fs::create_dir_all(support.join(folder)).unwrap();
            std::fs::write(support.join(folder).join(file), "").unwrap();
        }
        let at = |rest: &str| format!("{}/{rest}", support.display());
        assert_eq!(
            program(&format!("{} --resume", at("Agent/agent"))).as_deref(),
            Some("agent")
        );
        assert_eq!(program(&at("Unrelated/tool")).as_deref(), Some("tool"));
        assert_eq!(
            program(&format!("node {} --x", at("Scripts/agent.mjs"))).as_deref(),
            Some("agent.mjs")
        );
        let agent = super::AgentInfo {
            pid: 1,
            started: String::new(),
            command: at("Gone/agent"),
        };
        // A path that names no file stays split at its spaces, as `ps` printed it.
        assert_eq!(agent.name(), "Application");
        let sent = serde_json::to_value(&agent).unwrap();
        assert_eq!(sent["name"], "Application");
    }
}
