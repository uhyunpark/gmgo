//! `gmgo audit`: tail the log or check its keyed chain.

use anyhow::{bail, Result};
use gmgo_core::proto::*;
use gmgo_core::text::escape_hidden;

use crate::client::Client;
use crate::fmt::fmt_time;

pub(crate) fn audit_cmd(
    client: &Client,
    limit: usize,
    secret: Option<String>,
    verify: bool,
    json: bool,
) -> Result<()> {
    if verify {
        let r: AuditVerifyResult = client.call(&Request::AuditVerify)?;
        if r.ok {
            println!("audit log OK ({} entries)", r.entries);
            if r.unkeyed > 0 {
                println!(
                        "note: the first {} entries predate keyed MACs; they are in order but could have been rewritten",
                        r.unkeyed
                    );
            }
            return Ok(());
        }
        bail!(
            "audit log BROKEN at entry {}: {}",
            r.broken_at.unwrap_or(0),
            r.reason.unwrap_or_default()
        );
    }
    let entries: AuditTailResult = client.call(&Request::AuditTail {
        limit,
        secret,
        since: None,
    })?;
    if json {
        println!("{}", serde_json::to_string_pretty(&entries)?);
        return Ok(());
    }
    for e in entries {
        let ev = e.event;
        let mut line = format!(
            "{:>5}  {}  {:<15} {:<8}",
            e.seq,
            fmt_time(e.ts),
            ev.action,
            ev.outcome
        );
        for (k, v) in [
            ("secret", ev.secret),
            ("token", ev.token),
            ("by", ev.actor),
            ("", ev.detail),
        ] {
            if let Some(v) = v {
                line.push_str(&if k.is_empty() {
                    format!(" {v}")
                } else {
                    format!(" {k}={v}")
                });
            }
        }
        // The log holds text agents wrote (labels, command lines):
        // never let it drive the terminal.
        println!("{}", escape_hidden(&line));
    }
    Ok(())
}
