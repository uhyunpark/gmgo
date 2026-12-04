//! `gmgo token …`: proxy tokens for agents.

use anyhow::{bail, Context, Result};
use gmgo_core::model::TokenRecord;
use gmgo_core::now;
use gmgo_core::proto::*;
use gmgo_core::text::{escape_hidden, shell_quote};
use gmgo_core::time::human_duration;

use crate::cli::*;
use crate::client::Client;

/// `30m`, `8h`, `7d`, `90s`, `3600`, `never`.
pub(crate) fn parse_ttl(s: &str) -> Result<Option<u64>> {
    if s == "never" {
        return Ok(None);
    }
    let (num, mult) = match s.chars().last() {
        Some('s') => (&s[..s.len() - 1], 1),
        Some('m') => (&s[..s.len() - 1], 60),
        Some('h') => (&s[..s.len() - 1], 3600),
        Some('d') => (&s[..s.len() - 1], 86400),
        _ => (s, 1),
    };
    let n: u64 = num
        .parse()
        .with_context(|| format!("bad duration {s:?} (use e.g. 30m, 8h, 7d, never)"))?;
    match n.checked_mul(mult) {
        Some(0) => bail!("a lifetime of {s:?} would end at once; for none, use `never`"),
        Some(secs) => Ok(Some(secs)),
        None => bail!("{s:?} is too long; for no end, use `never`"),
    }
}

pub(crate) fn token_cmd(client: &Client, c: TokenCmd) -> Result<()> {
    match c {
        TokenCmd::Issue {
            scopes,
            upstream,
            allow,
            label,
            ttl,
            export,
            json,
        } => {
            let ttl_secs = parse_ttl(&ttl)?;
            let rules = parse_rules(&allow)?;
            let r: IssueTokenResult = client.call(&Request::IssueToken {
                label,
                scopes,
                ttl_secs,
                rules,
                address: upstream.map(|upstream| ApiAddress {
                    upstream,
                    header: None,
                }),
            })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&r)?);
            } else if export {
                for (k, v) in &r.env {
                    println!("export {k}={}", shell_quote(v));
                }
                if let Some(why) = &r.env_left_out {
                    eprintln!("# {why}");
                }
                if r.env.is_empty() {
                    println!("export GMGO_TOKEN={}", shell_quote(&r.token));
                }
            } else {
                println!("{}", r.token.as_str());
                eprintln!(
                    "id {}  scopes {}  {}",
                    r.record.id,
                    r.record.scopes.join(","),
                    expiry(&r.record)
                );
                for (k, v) in &r.env {
                    eprintln!("  {k}={v}");
                }
                if let Some(why) = &r.env_left_out {
                    eprintln!("  {why}");
                }
            }
            Ok(())
        }
        TokenCmd::List { json } => {
            let list: Vec<TokenRecord> = client.call(&Request::ListTokens)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&list)?);
                return Ok(());
            }
            if list.is_empty() {
                println!("no tokens");
            }
            for t in list {
                println!(
                    "{:<14} {:<24} scopes={:<20} {}",
                    t.id,
                    escape_hidden(&t.label),
                    t.scopes.join(","),
                    expiry(&t)
                );
                for r in &t.rules {
                    println!("{:<14} allow {r}", "");
                }
            }
            Ok(())
        }
        TokenCmd::Revoke { id } => {
            let _: serde_json::Value = client.call(&Request::RevokeToken { id: id.clone() })?;
            println!("revoked {id}");
            Ok(())
        }
    }
}

pub(crate) fn parse_rules(allow: &[String]) -> Result<Vec<gmgo_core::rules::AccessRule>> {
    allow
        .iter()
        .map(|a| gmgo_core::rules::AccessRule::parse(a).map_err(Into::into))
        .collect()
}

pub(crate) fn expiry(t: &TokenRecord) -> String {
    match t.expires_at {
        None => "never expires".into(),
        Some(e) if e <= now() => "expired".into(),
        Some(e) => format!("expires in {}", human_duration(e - now())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ttl() {
        assert_eq!(parse_ttl("30m").unwrap(), Some(1800));
        assert_eq!(parse_ttl("8h").unwrap(), Some(28800));
        assert_eq!(parse_ttl("7d").unwrap(), Some(604800));
        assert_eq!(parse_ttl("45").unwrap(), Some(45));
        assert_eq!(parse_ttl("never").unwrap(), None);
        assert!(parse_ttl("soon").is_err());
        for bad in ["0", "0s", "0d", "99999999999999999d"] {
            assert!(parse_ttl(bad).is_err(), "{bad}");
        }
    }
}
