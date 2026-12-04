//! `gmgo backup …`: encrypted backup files.

use std::io::IsTerminal;

use anyhow::{bail, Context, Result};
use gmgo_core::proto::*;
use zeroize::Zeroizing;

use crate::cli::*;
use crate::client::Client;

pub(crate) fn read_passphrase(from_stdin: bool, confirm: bool) -> Result<Zeroizing<String>> {
    if from_stdin || !std::io::stdin().is_terminal() {
        let mut line = Zeroizing::new(String::new());
        std::io::stdin().read_line(&mut line)?;
        return Ok(Zeroizing::new(
            line.trim_end_matches(['\n', '\r']).to_string(),
        ));
    }
    let p = Zeroizing::new(rpassword::prompt_password("backup passphrase: ")?);
    if confirm {
        if p.chars().count() < gmgo_core::backup::MIN_PASSPHRASE_CHARS {
            bail!(
                "use at least {} characters (a few random words work well)",
                gmgo_core::backup::MIN_PASSPHRASE_CHARS
            );
        }
        let again = Zeroizing::new(rpassword::prompt_password("repeat passphrase: ")?);
        if *again != *p {
            bail!("passphrases do not match");
        }
    }
    Ok(p)
}

pub(crate) fn backup_cmd(client: &Client, c: BackupCmd) -> Result<()> {
    match c {
        BackupCmd::Import {
            file,
            overwrite,
            passphrase_stdin,
        } => {
            let text = std::fs::read_to_string(&file)
                .with_context(|| format!("reading {}", file.display()))?;
            let backup: gmgo_core::backup::BackupFile = serde_json::from_str(&text)
                .context("this does not look like a gmgo backup file")?;
            eprintln!(
                "{}: {} secrets, made {}",
                file.display(),
                backup.secrets,
                gmgo_core::time::format_date(backup.created_at)
            );
            let passphrase = read_passphrase(passphrase_stdin, false)?;
            let r: ImportBackupResult = client.call(&Request::ImportBackup {
                backup,
                passphrase,
                overwrite,
            })?;
            if r.added.is_empty() && r.updated.is_empty() {
                println!(
                    "nothing to restore — all {} secrets are already here",
                    r.skipped.len()
                );
            } else {
                println!(
                    "restored: {} added, {} replaced, {} kept",
                    r.added.len(),
                    r.updated.len(),
                    r.skipped.len()
                );
            }
            for (label, names) in [
                ("added", &r.added),
                ("replaced", &r.updated),
                ("kept", &r.skipped),
            ] {
                if !names.is_empty() {
                    println!("  {label:<9} {}", names.join(", "));
                }
            }
            if !overwrite && !r.skipped.is_empty() {
                eprintln!(
                    "(existing secrets were kept; use --overwrite to take the backup's version)"
                );
            }
            Ok(())
        }
    }
}
