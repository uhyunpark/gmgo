//! `gmgo status`: what the daemon is doing and what needs attention.

use anyhow::Result;
use gmgo_core::proto::*;

use crate::client::Client;
use crate::fmt::fmt_time;

pub(crate) fn status_cmd(client: &Client) -> Result<()> {
    let s: StatusInfo = client.call(&Request::Status)?;
    println!("gmgo {}", s.version);
    println!("  proxy     {}", s.proxy_url);
    println!("  vault     {}", s.vault_path);
    println!("  keystore  {}", s.keystore);
    println!("  approver  {}", s.approver);
    println!("  secrets   {}", s.secrets);
    println!("  tokens    {}", s.tokens);
    if s.unlocked_until.is_some() || s.remembered_approvals > 0 {
        let mut parts = vec![];
        if s.unlocked_until.is_some() {
            parts.push("app copy/reveal".to_string());
        }
        if s.remembered_approvals > 0 {
            parts.push(format!("{} remembered approval(s)", s.remembered_approvals));
        }
        println!(
            "  unlocked  {} — `gmgo lock` to ask again",
            parts.join(", ")
        );
    }
    if s.queued > 0 {
        println!(
            "  waiting   {} agent request(s) — approve in the gmgo app, or `gmgo approvals`",
            s.queued
        );
    }
    if s.expiring_soon > 0 {
        println!(
            "  expiring  {} key(s) within 14 days — gmgo secret ls --expiring 14",
            s.expiring_soon
        );
    }
    match s.last_backup_at {
        Some(t) => println!(
            "  backup    {} ({} changed since)",
            fmt_time(t),
            s.unbacked_changes
        ),
        None if s.secrets > 0 => {
            println!("  backup    NEVER — export one from the gmgo app (Backup tab)")
        }
        None => println!("  backup    -"),
    }
    Ok(())
}
