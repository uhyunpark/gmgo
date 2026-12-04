//! Folders as bindings name them: absolute and with symlinks resolved, so
//! `/tmp/app` and `/private/tmp/app` (macOS) are one folder.

use std::path::PathBuf;

use anyhow::{anyhow, Result};
use gmgo_core::bindings::{canonical_folder as canonical, shown_folder, Resolved};
use gmgo_core::proto::{BindResult, Request};

use crate::client::Client;

pub(crate) fn here() -> Option<String> {
    std::env::current_dir().ok().map(|d| canonical(&d))
}

/// `gmgo use`: list, add or remove what a folder uses as a variable.
pub(crate) fn use_cmd(
    client: &Client,
    binding: Option<String>,
    remove: Option<String>,
    folder: Option<PathBuf>,
) -> Result<()> {
    let folder = match folder {
        Some(f) => canonical(&f),
        None => here().ok_or_else(|| anyhow!("can't tell which folder this is"))?,
    };
    let home = gmgo_core::projects::home();
    let shown = |f: &str| shown_folder(f, home.as_deref());
    if let Some(var) = remove {
        let _: serde_json::Value = client.call(&Request::Unbind {
            folder: folder.clone(),
            var: var.clone(),
        })?;
        println!("{} no longer uses anything as ${var}", shown(&folder));
        return Ok(());
    }
    if let Some(b) = binding {
        let (var, secret) = b.split_once('=').ok_or_else(|| {
            anyhow!("write it as VAR=secret, e.g. ANTHROPIC_API_KEY=anthropic-acme")
        })?;
        let r: BindResult = client.call(&Request::Bind {
            folder,
            var: var.trim().to_string(),
            secret: secret.trim().to_string(),
        })?;
        match r.replaced {
            Some(old) => println!(
                "{} uses {} as ${} (was {old})",
                shown(&r.folder),
                r.secret,
                r.var
            ),
            None => println!("{} uses {} as ${}", shown(&r.folder), r.secret, r.var),
        }
        println!("run there with: gmgo run --env {} -- <command>", r.var);
        return Ok(());
    }
    let all: Vec<Resolved> = client.call(&Request::FolderBindings {
        folder: folder.clone(),
    })?;
    if all.is_empty() {
        println!(
            "{} uses nothing yet. Set one up: gmgo use ANTHROPIC_API_KEY=anthropic",
            shown(&folder)
        );
    }
    for r in all {
        let by = r
            .binding
            .by
            .as_ref()
            .map(|s| format!(", set up by {}", s.by))
            .unwrap_or_default();
        let from = if r.folder == folder {
            String::new()
        } else {
            format!(" (from {})", shown(&r.folder))
        };
        println!("{:<24} {}{from}{by}", r.var, r.binding.secret);
    }
    Ok(())
}
