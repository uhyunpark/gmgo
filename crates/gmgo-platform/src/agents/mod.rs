//! The coding agents on this machine, and registering gmgo's MCP server with
//! them so that every new session knows gmgo is there.
//!
//! An agent with its own `mcp add` command is registered through it (it knows
//! its config best, and may rewrite the file at any moment). For the others
//! gmgo edits the agent's JSON settings, keeping comments and other entries.
//! Each agent is one entry in [`AGENTS`].

mod files;
mod search;

use std::path::{Path, PathBuf};
use std::process::Command;

use jsonc_parser::cst::CstInputValue;
use serde::Serialize;

pub use search::{login_shell_path, Search};

use files::{object, string, strings};

/// The name gmgo registers under in every agent.
pub const SERVER: &str = "gmgo";

pub struct Agent {
    pub id: &'static str,
    pub name: &'static str,
    /// For an agent gmgo edits the file of: any of these existing means it
    /// is installed (`~/` paths, app bundles), …
    paths: &'static [&'static str],
    /// … or any of these commands being found.
    commands: &'static [&'static str],
    how: How,
}

enum How {
    /// The agent's own command adds and removes servers; gmgo only reads its
    /// config to see whether it is there.
    Cli {
        bin: &'static str,
        /// Arguments before the server name.
        add: &'static [&'static str],
        /// Whether the command comes after `--`.
        dash_dash: bool,
        remove: &'static [&'static str],
        config: Config,
    },
    /// gmgo edits this JSON or JSONC file (under the home directory), where
    /// servers are an object at `keys`.
    File {
        file: &'static str,
        keys: &'static [&'static str],
        shape: Shape,
    },
    /// opencode has two config generations in the same file; see `opencode_*`.
    OpenCode,
}

enum Config {
    Json {
        file: &'static str,
        keys: &'static [&'static str],
    },
    /// Servers as `[table.name]` tables in a TOML file.
    Toml {
        file: &'static str,
        table: &'static str,
    },
}

/// How an agent spells a stdio server.
#[derive(Clone, Copy)]
enum Shape {
    /// `{ "command": …, "args": [ … ] }`, the format most agents copied.
    Standard,
    /// The same with `"type": "stdio"` (Cursor's reference marks it required).
    Typed,
    /// GitHub Copilot, whose reference also requires `tools`.
    Copilot,
}

// Sources, read 2026-11-24: each agent's MCP docs or source (Claude Code,
// Codex `codex-rs/cli/src/mcp_cmd.rs`, Gemini CLI `packages/cli/src/commands/mcp`,
// VS Code's mcp-configuration reference, Copilot CLI reference, Zed
// `docs/src/ai/mcp.md`, opencode `mcp-servers.mdx`, the MCP spec repo for
// Claude Desktop) or, for Cursor and Windsurf, their docs pages.
pub static AGENTS: &[Agent] = &[
    Agent {
        id: "claude-code",
        name: "Claude Code",
        paths: &[],
        commands: &[],
        how: How::Cli {
            bin: "claude",
            add: &["mcp", "add", "--scope", "user"],
            dash_dash: true,
            remove: &["mcp", "remove", "--scope", "user"],
            config: Config::Json {
                file: ".claude.json",
                keys: &["mcpServers"],
            },
        },
    },
    Agent {
        id: "codex",
        name: "Codex",
        paths: &[],
        commands: &[],
        // No scope flag: it always writes the global config.
        how: How::Cli {
            bin: "codex",
            add: &["mcp", "add"],
            dash_dash: true,
            remove: &["mcp", "remove"],
            config: Config::Toml {
                file: ".codex/config.toml",
                table: "mcp_servers",
            },
        },
    },
    Agent {
        id: "gemini",
        name: "Gemini CLI",
        paths: &[],
        commands: &[],
        // Both commands default to the project scope, hence `--scope user`.
        how: How::Cli {
            bin: "gemini",
            add: &["mcp", "add", "--scope", "user"],
            dash_dash: false,
            remove: &["mcp", "remove", "--scope", "user"],
            config: Config::Json {
                file: ".gemini/settings.json",
                keys: &["mcpServers"],
            },
        },
    },
    Agent {
        id: "cursor",
        name: "Cursor",
        paths: &["/Applications/Cursor.app"],
        commands: &["cursor-agent"],
        how: How::File {
            file: ".cursor/mcp.json",
            keys: &["mcpServers"],
            shape: Shape::Typed,
        },
    },
    Agent {
        id: "claude-desktop",
        name: "Claude Desktop",
        paths: &["/Applications/Claude.app"],
        commands: &[],
        how: How::File {
            file: "Library/Application Support/Claude/claude_desktop_config.json",
            keys: &["mcpServers"],
            shape: Shape::Standard,
        },
    },
    // VS Code's default Copilot harness reads the Copilot CLI's file; its
    // own mcp.json belongs to the harness that goes away in February 2027.
    Agent {
        id: "copilot",
        name: "GitHub Copilot",
        paths: &["/Applications/Visual Studio Code.app"],
        commands: &["copilot"],
        how: How::File {
            file: ".copilot/mcp-config.json",
            keys: &["mcpServers"],
            shape: Shape::Copilot,
        },
    },
    Agent {
        id: "windsurf",
        name: "Windsurf",
        paths: &["/Applications/Windsurf.app", "~/.codeium/windsurf"],
        commands: &[],
        how: How::File {
            file: ".codeium/windsurf/mcp_config.json",
            keys: &["mcpServers"],
            shape: Shape::Standard,
        },
    },
    Agent {
        id: "zed",
        name: "Zed",
        paths: &["/Applications/Zed.app"],
        commands: &["zed"],
        how: How::File {
            file: ".config/zed/settings.json",
            keys: &["context_servers"],
            shape: Shape::Standard,
        },
    },
    Agent {
        id: "opencode",
        name: "opencode",
        paths: &[],
        commands: &["opencode"],
        how: How::OpenCode,
    },
];

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AgentStatus {
    pub id: &'static str,
    pub name: &'static str,
    pub connected: bool,
    /// Connected, but to another gmgo than this one (the app was moved, or
    /// the agent was set up by hand): connecting again fixes it.
    pub outdated: bool,
    /// Why gmgo could not tell, e.g. a settings file it cannot parse.
    pub problem: Option<String>,
}

/// What [`Agents`] works with: whose home, where commands are, which gmgo.
pub struct Agents {
    home: PathBuf,
    search: Search,
    gmgo: PathBuf,
    /// Where absolute paths such as `/Applications/…` start.
    root: PathBuf,
}

impl Agents {
    pub fn new(home: PathBuf, search: Search, gmgo: PathBuf) -> Self {
        Self {
            home,
            search,
            gmgo,
            root: PathBuf::from("/"),
        }
    }

    fn path(&self, p: &str) -> PathBuf {
        match p.strip_prefix("~/") {
            Some(rest) => self.home.join(rest),
            None => match p.strip_prefix('/') {
                Some(abs) => self.root.join(abs),
                None => self.home.join(p),
            },
        }
    }

    fn installed(&self, a: &Agent) -> bool {
        match &a.how {
            // Connecting goes through the command, so a leftover config
            // directory without it doesn't count.
            How::Cli { bin, .. } => self.search.find(bin).is_some(),
            How::File { .. } | How::OpenCode => {
                a.paths.iter().any(|p| self.path(p).exists())
                    || a.commands.iter().any(|c| self.search.find(c).is_some())
            }
        }
    }

    /// The agents found on this machine, and whether each knows gmgo.
    pub fn scan(&self) -> Vec<AgentStatus> {
        let ours = self.gmgo.to_string_lossy();
        AGENTS
            .iter()
            .filter(|a| self.installed(a))
            .map(|a| {
                let (command, problem) = match self.registered_command(a) {
                    Ok(c) => (c, None),
                    Err(e) => (None, Some(e)),
                };
                AgentStatus {
                    id: a.id,
                    name: a.name,
                    connected: command.is_some(),
                    outdated: command.as_deref().is_some_and(|c| c != ours),
                    problem,
                }
            })
            .collect()
    }

    fn registered(&self, a: &Agent) -> Result<bool, String> {
        Ok(self.registered_command(a)?.is_some())
    }

    /// The command gmgo is registered with, if it is.
    fn registered_command(&self, a: &Agent) -> Result<Option<String>, String> {
        match &a.how {
            How::Cli {
                config: Config::Json { file, keys },
                ..
            }
            | How::File { file, keys, .. } => files::json_command(&self.path(file), keys, SERVER),
            How::Cli {
                config: Config::Toml { file, table },
                ..
            } => toml_command(&self.path(file), table, SERVER),
            How::OpenCode => {
                let f = self.opencode_file();
                match files::json_command(&f, &["mcp"], SERVER)? {
                    Some(c) => Ok(Some(c)),
                    None => files::json_command(&f, &["mcp", "servers"], SERVER),
                }
            }
        }
    }

    /// `opencode.json`, or `opencode.jsonc` when only that exists (the
    /// order opencode's own `mcp add` uses).
    fn opencode_file(&self) -> PathBuf {
        let json = self.home.join(".config/opencode/opencode.json");
        let jsonc = json.with_extension("jsonc");
        if !json.exists() && jsonc.exists() {
            jsonc
        } else {
            json
        }
    }

    fn agent(id: &str) -> Result<&'static Agent, String> {
        AGENTS
            .iter()
            .find(|a| a.id == id)
            .ok_or_else(|| format!("unknown agent {id:?}"))
    }

    /// Where gmgo's entry lives for an agent: the command that manages it,
    /// or the settings file gmgo edits.
    pub fn changed_by(&self, id: &str) -> Result<String, String> {
        let a = Self::agent(id)?;
        Ok(match &a.how {
            How::Cli { bin, add, .. } => format!("`{bin} {} {SERVER}`", add.join(" ")),
            How::File { file, .. } => self.path(file).display().to_string(),
            How::OpenCode => self.opencode_file().display().to_string(),
        })
    }

    /// Register gmgo with an agent, replacing an earlier registration (which
    /// may point at another gmgo, or at a bare `gmgo` the agent cannot find).
    pub fn connect(&self, id: &str) -> Result<(), String> {
        let a = Self::agent(id)?;
        let gmgo = self.gmgo.to_string_lossy();
        match &a.how {
            How::Cli {
                bin,
                add,
                dash_dash,
                remove,
                ..
            } => {
                let bin = self.command(bin)?;
                if self.registered(a).unwrap_or(false) {
                    self.run(&bin, remove, &[SERVER])?;
                }
                let mut args = vec![SERVER];
                if *dash_dash {
                    args.push("--");
                }
                args.extend([gmgo.as_ref(), "mcp"]);
                self.run(&bin, add, &args)
            }
            How::File { file, keys, shape } => {
                files::json_set(&self.path(file), keys, SERVER, entry(*shape, &gmgo))
            }
            How::OpenCode => {
                let f = self.opencode_file();
                let command = ("command", strings(&[&gmgo, "mcp"]));
                // A file opencode 2 wrote keeps servers under `mcp.servers`;
                // opencode 1 would read that key as a server, so only follow
                // it there. opencode 2 also reads the older form.
                if files::json_has(&f, &["mcp"], "servers")? {
                    let v = object(vec![("type", string("local")), command]);
                    files::json_set(&f, &["mcp", "servers"], SERVER, v)
                } else {
                    let enabled = ("enabled", CstInputValue::Bool(true));
                    let v = object(vec![("type", string("local")), command, enabled]);
                    files::json_set(&f, &["mcp"], SERVER, v)
                }
            }
        }
    }

    pub fn disconnect(&self, id: &str) -> Result<(), String> {
        let a = Self::agent(id)?;
        match &a.how {
            How::Cli { bin, remove, .. } => {
                if !self.registered(a).unwrap_or(true) {
                    return Ok(());
                }
                let bin = self.command(bin)?;
                self.run(&bin, remove, &[SERVER])
            }
            How::File { file, keys, .. } => files::json_remove(&self.path(file), keys, SERVER),
            How::OpenCode => {
                let f = self.opencode_file();
                files::json_remove(&f, &["mcp", "servers"], SERVER)?;
                files::json_remove(&f, &["mcp"], SERVER)
            }
        }
    }

    fn command(&self, bin: &str) -> Result<PathBuf, String> {
        self.search
            .find(bin)
            .ok_or_else(|| format!("cannot find the `{bin}` command"))
    }

    fn run(&self, bin: &Path, first: &[&str], rest: &[&str]) -> Result<(), String> {
        let out = Command::new(bin)
            .args(first)
            .args(rest)
            .env("PATH", self.search.path_var())
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(|e| format!("cannot run {}: {e}", bin.display()))?;
        if out.status.success() {
            return Ok(());
        }
        let msg = String::from_utf8_lossy(if out.stderr.is_empty() {
            &out.stdout
        } else {
            &out.stderr
        });
        let name = bin.file_name().unwrap_or_default().to_string_lossy();
        Err(format!(
            "`{name} {}` failed: {}",
            first.join(" "),
            msg.trim()
        ))
    }
}

fn entry(shape: Shape, gmgo: &str) -> CstInputValue {
    let command = ("command", string(gmgo));
    let args = ("args", strings(&["mcp"]));
    match shape {
        Shape::Standard => object(vec![command, args]),
        Shape::Typed => object(vec![("type", string("stdio")), command, args]),
        Shape::Copilot => object(vec![
            ("type", string("stdio")),
            command,
            args,
            ("tools", strings(&["*"])),
        ]),
    }
}

/// The `command` of the `[table.name]` table in a TOML file, if there is
/// one. Reading line by line is enough for what an agent's own `mcp add`
/// writes: one `key = value` per line.
fn toml_command(path: &Path, table: &str, name: &str) -> Result<Option<String>, String> {
    let Some(text) = files::read(path)? else {
        return Ok(None);
    };
    let headers = [format!("[{table}.{name}]"), format!("[{table}.\"{name}\"]")];
    let mut lines = text.lines().map(str::trim);
    if !lines.any(|l| headers.iter().any(|h| h == l)) {
        return Ok(None);
    }
    for line in lines.take_while(|l| !l.starts_with('[')) {
        if let Some(v) = line.strip_prefix("command").map(str::trim_start) {
            if let Some(v) = v.strip_prefix('=').map(str::trim) {
                let v = v
                    .strip_prefix('"')
                    .and_then(|v| v.strip_suffix('"'))
                    .unwrap_or(v);
                return Ok(Some(v.replace("\\\"", "\"").replace("\\\\", "\\")));
            }
        }
    }
    Ok(Some(String::new()))
}

/// For an agent gmgo doesn't know: the entry most agents' MCP settings take.
pub fn manual_entry(gmgo: &Path) -> String {
    let gmgo = serde_json::to_string(&gmgo.to_string_lossy()).unwrap_or_default();
    format!("\"{SERVER}\": {{ \"command\": {gmgo}, \"args\": [\"mcp\"] }}")
}

/// The same, in words, for an agent with another format or its own `mcp add`.
pub fn manual_words(gmgo: &Path) -> String {
    format!("Command {}, argument mcp, name {SERVER}.", gmgo.display())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    struct Fake {
        home: tempfile::TempDir,
        bin: PathBuf,
    }

    impl Fake {
        fn new() -> Self {
            let home = tempfile::tempdir().unwrap();
            let bin = home.path().join("bin");
            std::fs::create_dir_all(&bin).unwrap();
            Self { home, bin }
        }

        fn agents(&self) -> Agents {
            let search = Search::only(vec![self.bin.clone()]);
            let mut a = Agents::new(self.home.path().into(), search, "/opt/gm go/gmgo".into());
            a.root = self.home.path().join("root");
            a
        }

        /// A stand-in for an agent's own command: logs its arguments and
        /// edits the file the real one would.
        fn command(&self, name: &str, add: &str, remove: &str) -> PathBuf {
            let log = self.home.path().join(format!("{name}.log"));
            let script = format!(
                "#!/bin/sh\nprintf '%s|' \"$@\" >> '{log}'\necho >> '{log}'\ncase \"$2\" in\n  add) {add} ;;\n  remove) {remove} ;;\nesac\n",
                log = log.display()
            );
            let p = self.bin.join(name);
            std::fs::write(&p, script).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            log
        }

        fn file(&self, rel: &str) -> PathBuf {
            self.home.path().join(rel)
        }
    }

    #[test]
    fn finds_only_installed_agents() {
        let f = Fake::new();
        assert!(f.agents().scan().is_empty());
        std::fs::create_dir_all(f.file(".codeium/windsurf")).unwrap();
        let found = f.agents().scan();
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].id, found[0].connected), ("windsurf", false));
    }

    #[test]
    fn file_agent_connects_and_disconnects() {
        let f = Fake::new();
        std::fs::create_dir_all(f.file("root/Applications/Cursor.app")).unwrap();
        let a = f.agents();
        a.connect("cursor").unwrap();
        let text = std::fs::read_to_string(f.file(".cursor/mcp.json")).unwrap();
        assert!(text.contains("\"type\": \"stdio\""), "{text}");
        assert!(text.contains("\"command\": \"/opt/gm go/gmgo\""), "{text}");
        assert!(text.contains("\"args\": [\"mcp\"]"), "{text}");
        assert!(a.scan()[0].connected);
        a.disconnect("cursor").unwrap();
        assert!(!a.scan()[0].connected);
    }

    #[test]
    fn shapes_differ_per_agent() {
        let f = Fake::new();
        std::fs::create_dir_all(f.file("root/Applications/Visual Studio Code.app")).unwrap();
        f.agents().connect("copilot").unwrap();
        let text = std::fs::read_to_string(f.file(".copilot/mcp-config.json")).unwrap();
        assert!(text.contains("\"tools\": [\"*\"]"), "{text}");
        f.agents().connect("zed").unwrap();
        assert!(f
            .agents()
            .scan()
            .iter()
            .any(|a| a.id == "copilot" && a.connected));
        let text = std::fs::read_to_string(f.file(".config/zed/settings.json")).unwrap();
        assert!(text.contains("\"context_servers\""), "{text}");
    }

    #[test]
    fn opencode_follows_the_files_generation() {
        let f = Fake::new();
        f.command("opencode", "true", "true");
        let a = f.agents();
        a.connect("opencode").unwrap();
        let json = f.file(".config/opencode/opencode.json");
        let text = std::fs::read_to_string(&json).unwrap();
        assert!(
            text.contains("\"enabled\": true") && text.contains("\"local\""),
            "{text}"
        );
        assert!(a.scan()[0].connected);
        a.disconnect("opencode").unwrap();
        assert!(!a.scan()[0].connected);

        // A config opencode 2 wrote: gmgo goes next to its servers, as a .jsonc.
        std::fs::remove_file(&json).unwrap();
        let jsonc = f.file(".config/opencode/opencode.jsonc");
        std::fs::write(
            &jsonc,
            "{\n  // v2\n  \"mcp\": { \"servers\": { \"x\": {} } }\n}\n",
        )
        .unwrap();
        a.connect("opencode").unwrap();
        assert!(!json.exists());
        let text = std::fs::read_to_string(&jsonc).unwrap();
        assert!(
            text.contains("// v2") && !text.contains("enabled"),
            "{text}"
        );
        assert!(files::json_has(&jsonc, &["mcp", "servers"], "gmgo").unwrap());
        assert!(a.scan()[0].connected);
    }

    #[test]
    fn cli_agent_goes_through_its_own_command() {
        let f = Fake::new();
        let cfg = f.file(".claude.json");
        let log = f.command(
            "claude",
            &format!(
                "printf '{{\"mcpServers\":{{\"gmgo\":{{}}}}}}' > '{}'",
                cfg.display()
            ),
            &format!("printf '{{}}' > '{}'", cfg.display()),
        );
        let a = f.agents();
        let found = a.scan();
        assert_eq!((found[0].id, found[0].connected), ("claude-code", false));
        a.connect("claude-code").unwrap();
        assert!(a.scan()[0].connected);
        // Connecting again replaces the entry: remove, then add.
        a.connect("claude-code").unwrap();
        let calls = std::fs::read_to_string(&log).unwrap();
        let add = "mcp|add|--scope|user|gmgo|--|/opt/gm go/gmgo|mcp|";
        let remove = "mcp|remove|--scope|user|gmgo|";
        assert_eq!(calls.lines().collect::<Vec<_>>(), [add, remove, add]);
        a.disconnect("claude-code").unwrap();
        assert!(!a.scan()[0].connected);
    }

    #[test]
    fn a_failing_command_reports_its_message() {
        let f = Fake::new();
        f.command("codex", "echo 'no such flag' >&2; exit 2", "true");
        let e = f.agents().connect("codex").unwrap_err();
        assert!(
            e.contains("codex mcp add") && e.contains("no such flag"),
            "{e}"
        );
    }

    #[test]
    fn a_config_dir_without_the_command_is_not_an_agent() {
        let f = Fake::new();
        std::fs::create_dir_all(f.file(".codex")).unwrap();
        assert!(f.agents().scan().is_empty());
    }

    #[test]
    fn toml_tables_are_recognised() {
        let f = Fake::new();
        f.command("codex", "true", "true");
        std::fs::create_dir_all(f.file(".codex")).unwrap();
        std::fs::write(
            f.file(".codex/config.toml"),
            "model = \"x\"\n\n[mcp_servers.gmgo]\ncommand = \"/opt/gm go/gmgo\"\nargs = [\"mcp\"]\n",
        )
        .unwrap();
        let found = f.agents().scan();
        assert!(found[0].connected && !found[0].outdated, "{found:?}");
        // Set up by hand with a bare name, or for a gmgo that has moved.
        std::fs::write(
            f.file(".codex/config.toml"),
            "[mcp_servers.\"gmgo\"]\ncommand = \"gmgo\"\n[other]\ncommand = \"/opt/gm go/gmgo\"\n",
        )
        .unwrap();
        let found = f.agents().scan();
        assert!(found[0].connected && found[0].outdated, "{found:?}");
    }

    #[test]
    fn a_registration_for_another_gmgo_is_outdated() {
        let f = Fake::new();
        std::fs::create_dir_all(f.file("root/Applications/Cursor.app")).unwrap();
        std::fs::create_dir_all(f.file(".cursor")).unwrap();
        std::fs::write(
            f.file(".cursor/mcp.json"),
            r#"{ "mcpServers": { "gmgo": { "command": "gmgo", "args": ["mcp"] } } }"#,
        )
        .unwrap();
        let a = f.agents();
        assert!(a.scan()[0].outdated);
        a.connect("cursor").unwrap();
        let found = a.scan();
        assert!(found[0].connected && !found[0].outdated);
    }

    #[test]
    fn unknown_agent() {
        assert!(Fake::new().agents().connect("nope").is_err());
    }

    #[test]
    fn manual_entry_escapes_the_path() {
        assert_eq!(
            manual_entry(Path::new("/Users/a \"b\"/gmgo")),
            r#""gmgo": { "command": "/Users/a \"b\"/gmgo", "args": ["mcp"] }"#
        );
    }
}
