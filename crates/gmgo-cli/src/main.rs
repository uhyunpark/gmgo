//! `gmgo` – a local vault for API keys and passwords that agents use
//! without seeing them.

#![allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "a command line tool's output is what it prints"
)]

mod agents;
mod annotate;
mod approvals;
mod audit;
mod backup;
mod cli;
mod client;
mod daemon;
mod fmt;
mod folder;
mod mcp;
mod run;
mod secret;
mod status;
mod token;

use anyhow::Result;
use clap::Parser;
use gmgo_core::paths::Paths;
use gmgo_core::proto::*;

use crate::backup::backup_cmd;
use crate::cli::*;
use crate::daemon::run_daemon;
use crate::run::run_cmd;
use crate::secret::secret_cmd;
use crate::token::token_cmd;
use client::Client;

fn main() {
    let cli = Cli::parse();
    if let Err(e) = real_main(cli) {
        eprintln!("gmgo: {e:#}");
        let pending = e.downcast_ref::<client::Pending>().is_some();
        std::process::exit(if pending {
            client::Pending::EXIT_CODE
        } else {
            1
        });
    }
}

fn real_main(cli: Cli) -> Result<()> {
    let paths = Paths::from_env();
    let client = Client::new(paths.socket());
    match cli.cmd {
        Cmd::Daemon(args) => run_daemon(paths, args),
        Cmd::Status => status::status_cmd(&client),
        Cmd::Secret(c) => secret_cmd(&client, c),
        Cmd::Token(c) => token_cmd(&client, c),
        Cmd::Run(a) => run_cmd(&client, a),
        Cmd::Backup(c) => backup_cmd(&client, c),
        Cmd::Lock => {
            let r: LockReport = client.call(&Request::Lock)?;
            println!(
                "locked: forgot {} remembered approvals, revoked {} session tokens{}",
                r.forgot,
                r.revoked_tokens,
                if r.ended_allow_all {
                    ", ended Allow all"
                } else {
                    ""
                }
            );
            Ok(())
        }
        Cmd::Approvals { forget, deny } => approvals::approvals_cmd(&client, forget, deny),
        Cmd::Mcp => {
            // Agents are told to run this very binary, by full path.
            let gmgo = std::env::current_exe()
                .and_then(|p| p.canonicalize())
                .map(|p| gmgo_core::text::shell_quote(&p.to_string_lossy()))
                .unwrap_or_else(|_| "gmgo".into());
            let stdin = std::io::stdin();
            mcp::serve(&client, &gmgo, stdin.lock(), std::io::stdout().lock())?;
            Ok(())
        }
        Cmd::Audit {
            limit,
            secret,
            verify,
            json,
        } => audit::audit_cmd(&client, limit, secret, verify, json),
        Cmd::Use {
            binding,
            remove,
            folder,
        } => folder::use_cmd(&client, binding, remove, folder),
        Cmd::Agents { cmd } => agents::agents_cmd(cmd),
        Cmd::Annotate(a) => annotate::annotate_cmd(&client, a),
    }
}
