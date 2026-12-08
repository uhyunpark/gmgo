//! `gmgo secret …`: add, edit, rotate, list, show, remove.

use std::io::{IsTerminal, Read};

use anyhow::{anyhow, bail, Result};
use gmgo_core::annotate;
use gmgo_core::model::{ApiConfig, SecretInfo, SecretKind, SecretMeta};
use gmgo_core::now;
use gmgo_core::proto::*;
use zeroize::Zeroizing;

use crate::cli::*;
use crate::client::Client;
use crate::fmt::fmt_time;

pub(crate) fn read_value(name: &str) -> Result<Zeroizing<String>> {
    let v = if std::io::stdin().is_terminal() {
        Zeroizing::new(rpassword::prompt_password(format!("value for {name}: "))?)
    } else {
        let mut s = Zeroizing::new(String::new());
        std::io::stdin().read_to_string(&mut s)?;
        Zeroizing::new(s.trim_end_matches(['\n', '\r']).to_string())
    };
    if v.is_empty() {
        bail!("empty value");
    }
    Ok(v)
}

pub(crate) fn find_secret(client: &Client, name: &str) -> Result<SecretMeta> {
    let list: Vec<SecretMeta> = client.call(&Request::ListSecrets)?;
    list.into_iter()
        .find(|m| m.name == name)
        .ok_or_else(|| anyhow!("secret {name:?} not found"))
}

/// "expires 2027-01-31 (in 69d)", "EXPIRED 2026-01-01", "expires 2026-11-29 (in 5d!)".
pub(crate) fn expiry_label(at: u64) -> String {
    let date = gmgo_core::time::format_date(at);
    let n = now();
    if at <= n {
        format!("EXPIRED {date}")
    } else {
        let days = (at - n).div_ceil(86_400);
        if days <= 14 {
            format!("expires {date} (in {days}d!)")
        } else {
            format!("expires {date} (in {days}d)")
        }
    }
}

pub(crate) fn print_secret_details(m: &SecretMeta) {
    println!("{}  ({})", m.name, describe_kind(&m.kind));
    let row = |k: &str, v: Option<String>| {
        if let Some(v) = v {
            println!("  {k:<9} {v}");
        }
    };
    // "(via claude, 2026-11-23)" after what an agent added.
    let via = |key: &str| {
        m.info
            .sources
            .get(key)
            .map(|s| format!("  (via {}, {})", s.by, gmgo_core::time::format_date(s.at)))
            .unwrap_or_default()
    };
    row(
        "account",
        m.info
            .account
            .as_ref()
            .map(|a| format!("{a}{}", via(annotate::SRC_ACCOUNT))),
    );
    row("url", m.info.url.clone());
    row(
        "expiry",
        m.info
            .expires_at
            .map(|e| format!("{}{}", expiry_label(e), via(annotate::SRC_EXPIRES))),
    );
    let listed = |items: &[String], key: fn(&str) -> String| {
        (!items.is_empty()).then(|| {
            items
                .iter()
                .map(|t| format!("{t}{}", via(&key(t)).replace("  (", " (")))
                .collect::<Vec<_>>()
                .join(", ")
        })
    };
    row("tags", listed(&m.info.tags, annotate::src_tag));
    row("projects", listed(&m.info.projects, annotate::src_project));
    row("note", m.info.note.clone());
    row(
        "added",
        Some(format!(
            "{}{}",
            gmgo_core::time::format_date(m.created_at),
            m.info
                .sources
                .get(annotate::SRC_CREATED)
                .map(|s| format!("  (by {}, not in the app)", s.by))
                .unwrap_or_default()
        )),
    );
    row("updated", Some(fmt_time(m.updated_at)));
}

pub(crate) fn describe_kind(k: &SecretKind) -> String {
    match k {
        SecretKind::Env => "password/other".into(),
        SecretKind::Api(_) => "api key".into(),
    }
}

pub(crate) fn secret_cmd(client: &Client, c: SecretCmd) -> Result<()> {
    match c {
        SecretCmd::Add {
            name,
            env,
            overwrite,
            info,
        } => {
            gmgo_core::model::validate_name(&name)?;
            let kind = if env {
                SecretKind::Env
            } else {
                SecretKind::Api(ApiConfig::bare())
            };
            let list: Vec<SecretMeta> = client.call(&Request::ListSecrets)?;
            let current = list.iter().find(|m| m.name == name);
            // No info flags → keep whatever an existing secret already has.
            let info = if info.is_empty() {
                None
            } else {
                Some(info.apply(SecretInfo::default())?)
            };
            // A second key under the same name would replace the first after
            // one approval; everything refers to a key by its name, so another
            // key gets its own.
            if let (Some(m), false) = (current, overwrite) {
                let account = info.as_ref().and_then(|i| i.account.as_deref());
                let other = gmgo_core::model::suggest_name(&name, account, |n| {
                    list.iter().any(|m| m.name == n)
                });
                let whose = m
                    .info
                    .account
                    .as_deref()
                    .map(|a| format!(" (account {a})"))
                    .unwrap_or_default();
                bail!(
                    "{name}{whose} already exists.\n\
                     For another key, give it its own name: gmgo secret add {other} …\n\
                     To replace this one's value: gmgo secret rotate {name}\n\
                     To replace it entirely: add --overwrite"
                );
            }
            let value = read_value(&name)?;
            let r: PutSecretResult = client.call(&Request::PutSecret {
                name: name.clone(),
                kind: kind.clone(),
                value,
                info,
            })?;
            println!(
                "{} {name} ({})",
                match r.outcome {
                    gmgo_core::vault::PutOutcome::Created => "added",
                    _ => "updated",
                },
                describe_kind(&kind)
            );
            Ok(())
        }
        SecretCmd::Edit {
            name,
            info,
            untag,
            remove_projects,
        } => {
            let current = find_secret(client, &name)?;
            if info.is_empty() && untag.is_empty() && remove_projects.is_empty() {
                print_secret_details(&current);
                return Ok(());
            }
            let mut next = info.apply(current.info)?;
            let untag: Vec<String> = untag.iter().map(|t| t.trim().to_lowercase()).collect();
            next.tags.retain(|t| !untag.contains(&t.to_lowercase()));
            next.projects.retain(|p| {
                !remove_projects
                    .iter()
                    .any(|r| r.trim().eq_ignore_ascii_case(p))
            });
            let m: SecretMeta = client.call(&Request::UpdateSecretInfo { name, info: next })?;
            print_secret_details(&m);
            Ok(())
        }
        SecretCmd::Rotate { name, expires } => {
            let current = find_secret(client, &name)?;
            // In the same request, so the one approval shows the new date too.
            let info = match &expires {
                Some(e) => Some(
                    InfoArgs {
                        expires: Some(e.clone()),
                        ..Default::default()
                    }
                    .apply(current.info.clone())?,
                ),
                None => None,
            };
            let new_expiry = info.as_ref().map(|i| i.expires_at);
            let value = read_value(&name)?;
            let _: PutSecretResult = client.call(&Request::PutSecret {
                name: name.clone(),
                kind: current.kind,
                value,
                info,
            })?;
            println!("rotated {name} (settings and info kept)");
            match (new_expiry, current.info.expires_at) {
                (Some(Some(e)), _) => println!("expires {}", gmgo_core::time::format_date(e)),
                (Some(None), _) => println!("no expiry"),
                // A new key usually comes with a new date; keeping the old
                // one silently would raise a false alarm, or none.
                (None, Some(e)) => println!(
                    "expiry unchanged: {}. If the new key has another, run: gmgo secret edit {name} --expires YYYY-MM-DD",
                    gmgo_core::time::format_date(e)
                ),
                (None, None) => {}
            }
            // Folders set up with `gmgo use` get the new value from gmgo; a
            // copy kept elsewhere (a deployment, CI) does not.
            if !current.info.projects.is_empty() {
                println!(
                    "used by {}: update any copy kept outside gmgo (a deployment, CI)",
                    current.info.projects.join(", ")
                );
            }
            Ok(())
        }
        SecretCmd::List {
            filter,
            expiring,
            json,
        } => {
            let mut list: Vec<SecretMeta> = client.call(&Request::ListSecrets)?;
            if let Some(f) = filter {
                let f = f.to_lowercase();
                list.retain(|m| {
                    m.name.contains(&f)
                        || m.info
                            .note
                            .as_deref()
                            .is_some_and(|n| n.to_lowercase().contains(&f))
                        || m.info
                            .account
                            .as_deref()
                            .is_some_and(|a| a.to_lowercase().contains(&f))
                        || m.info.tags.iter().any(|t| t.contains(&f))
                        || m.info
                            .projects
                            .iter()
                            .any(|p| p.to_lowercase().contains(&f))
                });
            }
            if let Some(days) = expiring {
                let limit = now().saturating_add(days.saturating_mul(86_400));
                list.retain(|m| m.info.expires_at.is_some_and(|e| e <= limit));
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&list)?);
                return Ok(());
            }
            if list.is_empty() {
                println!("nothing stored yet — try: gmgo secret add openai   or   gmgo secret add <name> --plain");
            }
            for m in list {
                let mut extra: Vec<String> = vec![];
                if let Some(a) = &m.info.account {
                    extra.push(a.clone());
                }
                extra.extend(m.info.tags.iter().map(|t| format!("#{t}")));
                match m.info.projects.as_slice() {
                    [] => {}
                    [one] => extra.push(format!("in {one}")),
                    all => extra.push(format!("in {} projects", all.len())),
                }
                if let Some(e) = m.info.expires_at {
                    extra.push(expiry_label(e));
                }
                if let Some(n) = &m.info.note {
                    extra.push(format!("“{}”", n.lines().next().unwrap_or("")));
                }
                println!(
                    "{:<20} {:<42} {}",
                    m.name,
                    describe_kind(&m.kind),
                    if extra.is_empty() {
                        format!("updated {}", fmt_time(m.updated_at))
                    } else {
                        extra.join(" · ")
                    }
                );
            }
            Ok(())
        }
        SecretCmd::Show { name } => {
            let r: RevealResult = client.call(&Request::Reveal { name, copy: false })?;
            println!("{}", r.value.as_str());
            Ok(())
        }
        SecretCmd::Remove { name } => {
            let _: serde_json::Value =
                client.call(&Request::RemoveSecret { name: name.clone() })?;
            println!("removed {name}: kept 30 days in the app's Recently deleted");
            Ok(())
        }
    }
}
