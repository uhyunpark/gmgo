//! Command-line arguments (clap).

use anyhow::{anyhow, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use gmgo_core::model::SecretInfo;
use gmgo_daemon::state::DEFAULT_PORT;

#[derive(Parser)]
#[command(
    name = "gmgo",
    version,
    about = "Your local vault for API keys and passwords. AI agents can use them without ever seeing them."
)]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub(crate) cmd: Cmd,
}

#[derive(Subcommand)]
pub(crate) enum Cmd {
    /// Run the daemon (proxy + socket) in the foreground. The gmgo app does this for you.
    Daemon(DaemonArgs),
    /// Show daemon status.
    Status,
    /// Manage secrets.
    #[command(subcommand)]
    Secret(SecretCmd),
    /// Manage agent credential tokens.
    #[command(subcommand)]
    Token(TokenCmd),
    /// Run a command with secrets injected (asks for approval).
    ///
    /// When its output is captured (by an agent or a pipe), a value that shows
    /// up in it verbatim is replaced with [REDACTED-by-gmgo].
    ///
    ///   gmgo run --env PGPASSWORD=db-pass -- psql -h prod
    ///   gmgo run --env 'DATABASE_URL=postgres://app:{db-pass}@prod/app' -- python migrate.py
    ///   gmgo run --file KEYPAIR=solana -- sh -c 'solana balance --keypair "$KEYPAIR"'
    ///   gmgo run --proxy openai -- python agent.py
    #[command(verbatim_doc_comment)]
    Run(RunArgs),
    /// Restore an encrypted backup. Exporting one happens in the gmgo app
    /// (Settings, Backup), where you choose the passphrase.
    #[command(subcommand)]
    Backup(BackupCmd),
    /// Show the audit log.
    Audit {
        #[arg(long, default_value_t = 30)]
        limit: usize,
        /// Only entries about this secret.
        #[arg(long)]
        secret: Option<String>,
        /// Check that nobody edited the log, instead of printing entries.
        #[arg(long)]
        verify: bool,
        #[arg(long)]
        json: bool,
    },
    /// Record which projects use a secret, add tags, or fill in an empty
    /// account or expiry. Adds only and needs no approval: this is how
    /// agents keep a key's projects current. A project is a name, usually
    /// its folder's; a new name makes a project.
    ///
    ///   gmgo annotate openai --project storefront
    ///   gmgo annotate openai --project acme-api --tag llm
    ///   gmgo annotate openai --remove-project acme-api
    #[command(verbatim_doc_comment)]
    Annotate(AnnotateArgs),
    /// Which secret this folder, and the folders below it, use for a
    /// variable. `gmgo run --env VAR` here then needs no secret name, and
    /// agents working here are told which key the project uses. The nearest
    /// folder wins. Adding one where none applies needs no approval;
    /// changing one asks.
    ///
    ///   gmgo use ANTHROPIC_API_KEY=anthropic-acme   # this folder uses it
    ///   gmgo use                                    # what applies here
    ///   gmgo use --remove ANTHROPIC_API_KEY
    ///   gmgo use DB_PASSWORD=db-acme --folder ~/work/acme-api
    #[command(verbatim_doc_comment)]
    Use {
        /// VAR=secret
        binding: Option<String>,
        /// Forget what this folder uses as VAR.
        #[arg(long, value_name = "VAR", conflicts_with = "binding")]
        remove: Option<String>,
        /// The folder (default: the current one).
        #[arg(long)]
        folder: Option<std::path::PathBuf>,
    },
    /// End the work session: ask for Touch ID again, forget remembered
    /// approvals and revoke the session tokens agents got.
    Lock,
    /// Show remembered approvals and agent requests waiting for you; deny a
    /// waiting request or forget an approval. Approving a waiting request
    /// happens in the gmgo app.
    ///
    ///   gmgo approvals                    # what is remembered / waiting
    ///   gmgo approvals --deny apr_1a2b
    ///   gmgo approvals --forget grant_1a2b
    #[command(verbatim_doc_comment)]
    Approvals {
        /// Forget a remembered approval (grant_… id).
        #[arg(long, value_name = "ID")]
        forget: Option<String>,
        /// Deny a waiting request (apr_… id).
        #[arg(long, value_name = "ID", conflicts_with = "forget")]
        deny: Option<String>,
    },
    /// Run an MCP server on stdio for AI agents (never returns secret values).
    /// `gmgo agents connect` registers it with the agents on this machine.
    Mcp,
    /// The coding agents on this machine (Claude Code, Codex, Gemini CLI,
    /// Cursor…) and whether each knows gmgo.
    ///
    ///   gmgo agents                    list them
    ///   gmgo agents connect            connect every one that isn't yet
    ///   gmgo agents connect codex      connect one
    ///   gmgo agents disconnect codex
    #[command(verbatim_doc_comment)]
    Agents {
        #[command(subcommand)]
        cmd: Option<AgentsCmd>,
    },
}

#[derive(Subcommand)]
pub(crate) enum AgentsCmd {
    /// Register gmgo's MCP server with these agents (default: all found).
    Connect { ids: Vec<String> },
    /// Remove gmgo's MCP server from these agents.
    Disconnect {
        #[arg(required = true)]
        ids: Vec<String>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum ApproverKind {
    /// Touch ID / password via macOS (default on macOS).
    System,
    /// Prompt on this terminal (default elsewhere when interactive).
    Tty,
    /// Refuse every approval.
    Deny,
    /// Approve everything. Removes the human boundary — tests only.
    InsecureAuto,
}

#[derive(Args)]
pub(crate) struct DaemonArgs {
    #[arg(long, env = "GMGO_PORT", default_value_t = DEFAULT_PORT)]
    pub(crate) port: u16,
    #[arg(long, value_enum)]
    pub(crate) approver: Option<ApproverKind>,
    /// Allow http://127.0.0.1 upstreams (local services, testing).
    #[arg(long)]
    pub(crate) allow_insecure_loopback: bool,
    /// Seconds to wait for an approval before denying. An agent's request
    /// waits in the queue instead (`gmgo approvals`).
    #[arg(long, default_value_t = 120)]
    pub(crate) approval_timeout: u64,
}

#[derive(Subcommand)]
pub(crate) enum SecretCmd {
    /// Store a secret: an API key, or a password with --plain. The value is
    /// read from a hidden prompt or stdin. A key has no address: an agent
    /// gives the API's address when it asks for access.
    ///
    ///   gmgo secret add openai --account personal
    ///   gmgo secret add db-pass --plain --note "prod postgres"
    #[command(verbatim_doc_comment)]
    Add {
        name: String,
        /// A password or any other secret (not proxied; scripts get it via `gmgo run --env`).
        #[arg(long, visible_alias = "plain")]
        env: bool,
        /// Replace a secret that already has this name: its value, its type
        /// and the details given. Without it, an existing name is refused: another key gets another
        /// name, and `gmgo secret rotate` replaces only the value.
        #[arg(long)]
        overwrite: bool,
        #[command(flatten)]
        info: InfoArgs,
    },
    /// Change a secret's note, account, link, expiry, tags or projects. Asks for
    /// approval unless run from the app; agents add projects and tags with
    /// `gmgo annotate`. Without flags it shows the secret's details.
    ///
    ///   gmgo secret edit openai --account personal --expires 2027-01-31 --tag llm
    ///   gmgo secret edit openai --project storefront --remove-project old-app
    ///   gmgo secret edit openai --note ""        # clear the note
    #[command(verbatim_doc_comment)]
    Edit {
        name: String,
        #[command(flatten)]
        info: InfoArgs,
        /// Remove a tag (repeatable).
        #[arg(long = "untag")]
        untag: Vec<String>,
        /// Take the secret out of a project (repeatable). Its set-up in the
        /// project's folders goes too.
        #[arg(long = "remove-project", value_name = "NAME")]
        remove_projects: Vec<String>,
    },
    /// Replace a secret's value (e.g. a rotated API key), keeping its settings and info.
    ///
    ///   gmgo secret rotate github --expires 2027-03-01
    #[command(verbatim_doc_comment)]
    Rotate {
        name: String,
        /// The new key's expiry: YYYY-MM-DD (`never` clears it). Without it the old date stays.
        #[arg(long)]
        expires: Option<String>,
    },
    /// List secrets (names and configuration, never values).
    #[command(alias = "ls")]
    List {
        /// Filter by name, note, account, tag or project.
        filter: Option<String>,
        /// Only secrets that expire within N days (or already expired).
        #[arg(long)]
        expiring: Option<u64>,
        #[arg(long)]
        json: bool,
    },
    /// Print a secret's value (asks for approval).
    Show { name: String },
    /// Delete a secret (asks for approval).
    #[command(alias = "rm")]
    Remove { name: String },
}

#[derive(Args, Default)]
pub(crate) struct InfoArgs {
    /// Free-form note.
    #[arg(long)]
    pub(crate) note: Option<String>,
    /// Account / organization / project the key belongs to.
    #[arg(long)]
    pub(crate) account: Option<String>,
    /// Where the key is managed (dashboard link).
    #[arg(long)]
    pub(crate) url: Option<String>,
    /// When the key expires: YYYY-MM-DD (`never` clears it).
    #[arg(long)]
    pub(crate) expires: Option<String>,
    /// Tag (repeatable).
    #[arg(long = "tag")]
    pub(crate) tags: Vec<String>,
    /// A project that uses the secret, by name (repeatable); a new name
    /// makes a project.
    #[arg(long = "project", value_name = "NAME")]
    pub(crate) projects: Vec<String>,
}

impl InfoArgs {
    pub(crate) fn is_empty(&self) -> bool {
        self.note.is_none()
            && self.account.is_none()
            && self.url.is_none()
            && self.expires.is_none()
            && self.tags.is_empty()
            && self.projects.is_empty()
    }

    /// Apply the given flags on top of `base`. Empty strings clear a field.
    pub(crate) fn apply(self, mut base: SecretInfo) -> Result<SecretInfo> {
        if let Some(n) = self.note {
            base.note = Some(n);
        }
        if let Some(a) = self.account {
            base.account = Some(a);
        }
        if let Some(u) = self.url {
            base.url = Some(u);
        }
        if let Some(e) = self.expires {
            base.expires_at = match e.trim() {
                "" | "never" | "none" => None,
                d => Some(
                    gmgo_core::time::parse_date(d)
                        .ok_or_else(|| anyhow!("bad date {d:?}: use YYYY-MM-DD"))?,
                ),
            };
        }
        base.tags.extend(self.tags);
        base.projects.extend(self.projects);
        Ok(base)
    }
}

#[derive(Subcommand)]
pub(crate) enum BackupCmd {
    /// Restore secrets from a backup file. Existing secrets are kept unless --overwrite.
    Import {
        file: std::path::PathBuf,
        /// Replace existing secrets with the backup's version (asks for approval).
        #[arg(long)]
        overwrite: bool,
        #[arg(long)]
        passphrase_stdin: bool,
    },
}

#[derive(Subcommand)]
pub(crate) enum TokenCmd {
    /// Issue a token an agent can use in place of real keys (asks for approval).
    /// A key has no address: each call names the API's host after the key,
    /// as in http://127.0.0.1:7171/openai/api.openai.com/v1/models.
    ///
    ///   eval "$(gmgo token issue -s openai --upstream https://api.openai.com/v1 --ttl 8h --export)"
    ///   gmgo token issue -s github --allow "GET /repos/me/app/**"
    #[command(verbatim_doc_comment)]
    Issue {
        /// Secret(s) the token may use. `*` = all api secrets.
        #[arg(long = "scope", short, required = true)]
        scopes: Vec<String>,
        /// The API's base URL, to put its address through gmgo in the
        /// exported base URL variable. Nothing is saved.
        #[arg(long, value_name = "URL")]
        upstream: Option<String>,
        /// Only allow matching requests: "[secret:]METHODS /path/pattern" (repeatable).
        /// `*` matches within a path segment, `**` any number of segments.
        #[arg(long = "allow", short = 'a')]
        allow: Vec<String>,
        #[arg(long, default_value = "agent")]
        label: String,
        /// Lifetime: 30m, 8h, 7d, or `never`.
        #[arg(long, default_value = "24h")]
        ttl: String,
        /// Print `export VAR=...` lines for the SDK env vars.
        #[arg(long, conflicts_with = "json")]
        export: bool,
        #[arg(long)]
        json: bool,
    },
    #[command(alias = "ls")]
    List {
        #[arg(long)]
        json: bool,
    },
    Revoke {
        id: String,
    },
}

#[derive(Args)]
pub(crate) struct RunArgs {
    /// Inject an env secret: `NAME` (as $NAME uppercased) or `VAR=name`. To build a
    /// connection string, put `{name}` where the value goes:
    /// 'DATABASE_URL=postgres://app:{db-pass}@localhost/app'. `VAR` alone (upper
    /// case) takes the secret this folder uses as $VAR (`gmgo use`); an API key
    /// that way goes through the proxy.
    #[arg(long = "env", short = 'e')]
    pub(crate) env: Vec<String>,
    /// Hand an env secret over as a file, for programs that read a key from a
    /// path: `NAME` (path in $NAME_FILE uppercased) or `VAR=name`. The file is
    /// a pipe that exists while the command runs; the value never touches disk.
    #[arg(long = "file", short = 'f')]
    pub(crate) file: Vec<String>,
    /// Give the command proxy access to an api secret via a short-lived token.
    #[arg(long = "proxy", short = 'p')]
    pub(crate) proxy: Vec<String>,
    /// The API the command calls: its base URL through gmgo goes in the
    /// command's base URL variable. Each call names the host; nothing is saved.
    #[arg(long, value_name = "URL")]
    pub(crate) upstream: Option<String>,
    /// Limit that proxy access: "[secret:]METHODS /path/pattern" (repeatable).
    #[arg(long = "allow", short = 'a')]
    pub(crate) allow: Vec<String>,
    /// Lifetime of the proxy token, 12h at most (revoked when the command
    /// exits anyway).
    #[arg(long, default_value = "12h")]
    pub(crate) ttl: String,
    #[arg(last = true, required = true)]
    pub(crate) command: Vec<String>,
}

#[derive(Args)]
pub(crate) struct AnnotateArgs {
    pub(crate) name: String,
    /// A project that uses the secret, by name (repeatable).
    #[arg(long = "project", value_name = "NAME")]
    pub(crate) projects: Vec<String>,
    /// Take the secret out of a project you added it to (repeatable).
    #[arg(long = "remove-project", value_name = "NAME")]
    pub(crate) remove_projects: Vec<String>,
    /// Add a tag (repeatable).
    #[arg(long = "tag")]
    pub(crate) tags: Vec<String>,
    /// Remove a tag you added (repeatable).
    #[arg(long = "untag")]
    pub(crate) untags: Vec<String>,
    /// Account / organization; only filled in if the secret has none.
    #[arg(long)]
    pub(crate) account: Option<String>,
    /// Expiry YYYY-MM-DD; only filled in if the secret has none.
    #[arg(long)]
    pub(crate) expires: Option<String>,
    #[arg(long)]
    pub(crate) json: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn info_args_with_only_projects_are_not_empty() {
        let a = InfoArgs {
            projects: vec!["storefront".into()],
            ..Default::default()
        };
        assert!(!a.is_empty());
        assert_eq!(
            a.apply(SecretInfo::default()).unwrap().projects,
            vec!["storefront".to_string()]
        );
    }
}
