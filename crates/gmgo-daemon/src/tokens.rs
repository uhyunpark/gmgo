//! Proxy tokens: issuing one asks the user (or a remembered approval covers it).

use gmgo_core::audit::AuditEvent;
use gmgo_core::now;
use gmgo_core::proto::*;
use gmgo_core::rules::AccessRule;
use gmgo_core::time::human_duration;
use gmgo_core::vault::NewToken;

use crate::approval::Requester;
use crate::gate::{given_names, given_rules, Approved, Ask};
use crate::state::{describe_clashes, err, invalid, Daemon};
use crate::text::through_proxy;

impl Daemon {
    pub(crate) async fn issue_token(
        &self,
        label: String,
        scopes: Vec<String>,
        ttl_secs: Option<u64>,
        rules: Vec<AccessRule>,
        address: Option<ApiAddress>,
        who: Requester,
    ) -> Response {
        if let Err(e) = self.vault().validate_scopes(&scopes) {
            return err(e);
        }
        // Only to write the base URL into the variables returned: where a
        // key goes is the host each call names.
        if let Some(a) = &address {
            if let Err(r) = check_address(a, self.config().allow_insecure_loopback) {
                return r;
            }
        }
        let host = address
            .as_ref()
            .and_then(|a| through_proxy(&a.upstream))
            .map(|(h, _)| h);
        // Named secrets that would point one variable at two keys are refused
        // before anyone is asked; a `*` token leaves those variables out.
        let clashes = self.env_clashes(&self.vault(), &scopes, host.as_deref());
        if !clashes.is_empty() && !scopes.iter().any(|s| s == "*") {
            return invalid(format!(
                "{}, and a program reads one value per variable. Ask for one of them per token.",
                describe_clashes(&clashes)
            ));
        }
        if let Err(e) = gmgo_core::rules::validate_rules(&rules, &scopes) {
            return err(e);
        }
        // The label is the requester's own words: checked, and kept
        // out of the title so it cannot pose as gmgo's summary.
        if let Err(e) = gmgo_core::text::check_display(&label, "token label", 120, false) {
            return err(e);
        }
        let ttl = ttl_secs
            .map(|s| format!("expires in {}", human_duration(s)))
            .unwrap_or_else(|| "never expires".into());
        let mut details = Vec::new();
        if scopes.iter().any(|s| s == "*") {
            details.push("*: every API key in gmgo, including keys added later.".to_string());
        }
        details.push(format!("Token {ttl}."));
        details.extend(rule_lines(&rules, &scopes));
        details.push(format!("Reason, in the agent's words: {label}"));
        let shown: Vec<String> = scopes
            .iter()
            .map(|s| {
                if s == "*" {
                    "every API key".to_string()
                } else {
                    s.clone()
                }
            })
            .collect();
        let ask = Ask::new(
            "issue_token",
            format!("Issue a proxy token for {}", shown.join(", ")),
            details,
            &scopes,
        )
        .queueable(serde_json::json!({ "rules": rules, "ttl": ttl_secs }))
        .rules(&rules)
        .swappable();
        let (approved, swap) = match self.approve_with(ask, &who).await {
            Ok(a) => a,
            Err(r) => return r,
        };
        // The token holds the keys given; the agent goes on calling the names
        // it asked for (its path, its variables), which the proxy maps.
        let given = given_names(&scopes, &swap);
        let given_rules = given_rules(&rules, &swap);
        // Under a remembered approval the token lives as long as asked (the
        // prompt said so), never past the approval's end or a day, and Lock
        // revokes it; the next one comes without asking.
        let (ttl_secs, ends_on_lock) = match approved.until() {
            None => (ttl_secs, false),
            Some(until) => {
                let left = until.saturating_sub(now()).max(60);
                let ttl = ttl_secs.unwrap_or(left).min(left);
                (Some(ttl), true)
            }
        };
        let issued = self.vault_mut().issue_token(NewToken {
            ttl_secs,
            rules: given_rules.clone(),
            ends_on_lock,
            agent: who.agent().and_then(|a| a.program()),
            aliases: swap.clone(),
            ..NewToken::new(label.clone(), given.clone())
        });
        match issued {
            Ok(t) => {
                if matches!(approved, Approved::Away { .. }) {
                    self.note_away_token(&t.record.id);
                }
                self.audit(
                    AuditEvent::new("token.issue", "ok")
                        .token(&t.record.id)
                        .actor(who.label())
                        .detail(format!(
                            "scopes={} label={label}{}",
                            given.join(","),
                            rules_suffix(&given_rules)
                        )),
                );
                let env = self.proxy_env(&self.vault(), &scopes, &t.token, address.as_ref());
                let env_left_out = (!clashes.is_empty()).then(|| {
                    format!(
                        "{}, so they are left out. Call each at {}/<name>/<host>/… with the token.",
                        describe_clashes(&clashes),
                        self.proxy_url()
                    )
                });
                Response::ok(&IssueTokenResult {
                    token: t.token,
                    record: t.record,
                    env,
                    env_left_out,
                })
            }
            Err(e) => err(e),
        }
    }
}

/// An address a requester gives: a base URL that validates (https, a host,
/// no user@), else the refusal.
pub(crate) fn check_address(a: &ApiAddress, allow_insecure_loopback: bool) -> Result<(), Response> {
    let cfg = a.config();
    if !cfg.has_address() {
        return Err(invalid("`upstream` is empty"));
    }
    cfg.validate(allow_insecure_loopback).map_err(err)
}

/// How a key goes to the address a requester gives: in the header it names,
/// else the one gmgo knows for that host, else `Authorization: Bearer`.
pub(crate) fn call_config(a: &ApiAddress) -> gmgo_core::model::ApiConfig {
    let given = a.header.as_deref().is_some_and(|h| !h.trim().is_empty());
    let mut cfg = a.config();
    let host = through_proxy(&cfg.upstream).map(|(h, _)| h);
    if let (false, Some(p)) = (
        given,
        host.as_deref().and_then(gmgo_core::presets::for_host),
    ) {
        cfg.header = p.header.into();
        cfg.prefix = p.prefix.into();
    }
    cfg
}

/// The prompt's line on where the agent asked to send a key.
pub(crate) fn address_line(cfg: &gmgo_core::model::ApiConfig) -> String {
    format!(
        "Address, from the agent: {}{}.",
        cfg.upstream,
        if cfg.header == "authorization" {
            String::new()
        } else {
            format!(" ({} header)", cfg.header)
        }
    )
}

/// What a token may do, per secret, for the approval prompt: a rule
/// restricts only the secrets it applies to, so say which stay unrestricted.
pub(crate) fn rule_lines(rules: &[AccessRule], scopes: &[String]) -> Vec<String> {
    if rules.is_empty() {
        return vec!["Any request is allowed (no rules).".into()];
    }
    let mut names: Vec<String> = scopes.iter().filter(|s| *s != "*").cloned().collect();
    if scopes.iter().any(|s| s == "*") {
        for r in rules {
            if let Some(s) = &r.secret {
                if !names.contains(s) {
                    names.push(s.clone());
                }
            }
        }
    }
    let mut v: Vec<String> = names
        .iter()
        .map(|name| {
            let allowed: Vec<String> = rules
                .iter()
                .filter(|r| r.applies_to(name))
                .map(|r| r.to_string())
                .collect();
            if allowed.is_empty() {
                format!("{name}: any request (no rule names it)")
            } else {
                format!("{name}: only {}", allowed.join("; "))
            }
        })
        .collect();
    if scopes.iter().any(|s| s == "*") {
        let general: Vec<String> = rules
            .iter()
            .filter(|r| r.secret.is_none())
            .map(|r| r.to_string())
            .collect();
        v.push(if general.is_empty() {
            "every other API: any request".into()
        } else {
            format!("every other API: only {}", general.join("; "))
        });
    }
    v
}

pub(crate) fn rules_suffix(rules: &[gmgo_core::rules::AccessRule]) -> String {
    if rules.is_empty() {
        String::new()
    } else {
        format!(
            " allow=[{}]",
            rules
                .iter()
                .map(|r| r.to_string())
                .collect::<Vec<_>>()
                .join("; ")
        )
    }
}
