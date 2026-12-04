//! `gmgo approvals`: remembered approvals and waiting requests.

use anyhow::Result;
use gmgo_core::now;
use gmgo_core::proto::*;
use gmgo_core::text::escape_hidden;
use gmgo_core::time::human_duration;

use crate::client::Client;
use crate::fmt::fmt_time;

pub(crate) fn print_approvals(client: &Client) -> Result<()> {
    let strs = |v: &serde_json::Value| {
        v.as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str())
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_default()
    };
    let queued: Vec<serde_json::Value> = client.call(&Request::ListQueued)?;
    let waiting: Vec<_> = queued.iter().filter(|q| q["state"] == "waiting").collect();
    if !waiting.is_empty() {
        println!("Waiting for you (approve in the gmgo app, or gmgo approvals --deny ID):");
        for q in waiting {
            let r = &q["request"];
            println!(
                "  {:<14} {}  ({})",
                r["id"].as_str().unwrap_or(""),
                escape_hidden(r["title"].as_str().unwrap_or("")),
                fmt_time(q["queued_at"].as_u64().unwrap_or(0)),
            );
            for d in r["details"].as_array().into_iter().flatten() {
                println!("  {:<14} {}", "", escape_hidden(d.as_str().unwrap_or("")));
            }
        }
        println!();
    }
    let list: Vec<serde_json::Value> = client.call(&Request::ListApprovals)?;
    if list.is_empty() {
        println!("no remembered approvals — agents are asked every time");
    }
    for g in list {
        let until = match g["expires_at"].as_u64() {
            Some(t) => {
                let left = t.saturating_sub(now());
                format!("{} left", human_duration(left - left % 60))
            }
            None => "until Lock".into(),
        };
        println!(
            "{:<18} {:<26} {:<12} {}  ({until})",
            g["id"].as_str().unwrap_or(""),
            g["agent_label"].as_str().unwrap_or(""),
            g["action"].as_str().unwrap_or(""),
            strs(&g["secrets"]),
        );
    }
    Ok(())
}

pub(crate) fn approvals_cmd(
    client: &Client,
    forget: Option<String>,
    deny: Option<String>,
) -> Result<()> {
    if let Some(id) = forget {
        let _: serde_json::Value = client.call(&Request::RevokeApproval { id: id.clone() })?;
        println!("forgot {id}");
        return Ok(());
    }
    if let Some(id) = deny {
        let _: serde_json::Value = client.call(&Request::ResolveQueued {
            id: id.clone(),
            approve: false,
            remember_secs: None,
        })?;
        println!("denied {id}");
        return Ok(());
    }
    print_approvals(client)
}
