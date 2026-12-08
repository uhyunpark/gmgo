//! `gmgo run`: resolve env secrets and mint a run-scoped proxy token after
//! the user approves.

use std::collections::BTreeMap;

use gmgo_core::audit::AuditEvent;
use gmgo_core::model::{
    default_env_name, validate_env_name, validate_name, SecretKind, TokenProcess,
};
use gmgo_core::proto::*;
use gmgo_core::time::human_duration;
use gmgo_core::vault::NewToken;
use gmgo_core::{now, Error};
use zeroize::Zeroizing;

use crate::approval::Requester;
use crate::gate::{given_names, given_rules, Approved, Ask};
use crate::state::{describe_clashes, err, invalid, Daemon};
use crate::text::{clip, shell_words};
use crate::tokens::{rule_lines, rules_suffix};

/// Default and longest lifetime of the token minted by `gmgo run --proxy`.
pub const RUN_TOKEN_TTL: u64 = 12 * 3600;

/// The fields of [`Request::PrepareRun`].
pub(crate) struct RunSpec {
    pub env: Vec<EnvBinding>,
    pub files: Vec<EnvBinding>,
    pub proxy: Vec<String>,
    pub command: Vec<String>,
    pub ttl_secs: Option<u64>,
    pub rules: Vec<gmgo_core::rules::AccessRule>,
    /// Where the command runs, for `env` entries that name no secret.
    pub cwd: Option<String>,
    /// The API the command calls, to write its base URL through gmgo into
    /// the command's variables.
    pub address: Option<ApiAddress>,
}

/// A run's secrets once `--env VAR` without a name is resolved, and the
/// line that says what was picked.
struct Unnamed {
    env: Vec<EnvBinding>,
    proxy: Vec<String>,
    picked: Option<String>,
}

impl Daemon {
    /// Replace `env` entries that name no secret with the secret the folder
    /// uses for that variable: a password stays in `env`, an API key moves to
    /// `proxy` (the proxy sets the variable its SDK reads). Also returns the
    /// line that says what was picked and who set that up.
    fn resolve_unnamed(
        &self,
        env: Vec<EnvBinding>,
        mut proxy: Vec<String>,
        cwd: Option<&str>,
    ) -> Result<Unnamed, Response> {
        let unnamed = |b: &EnvBinding| b.secret.is_empty() && b.template.is_none();
        if !env.iter().any(unnamed) {
            return Ok(Unnamed {
                env,
                proxy,
                picked: None,
            });
        }
        let Some(folder) = cwd else {
            return Err(invalid(
                "--env VAR without a secret needs the folder the command runs in",
            ));
        };
        let folder = gmgo_core::bindings::normalize_folder(folder).map_err(err)?;
        let home = self.config.home.as_deref();
        let mut out = Vec::new();
        let mut picked = Vec::new();
        let v = self.vault();
        for b in env {
            if !unnamed(&b) {
                out.push(b);
                continue;
            }
            let Some(r) = v.resolve(&folder, &b.var) else {
                return Err(invalid(format!(
                    "no secret is set up as ${var} for {shown}: name one (--env {var}=name), \
                     or set one up for this folder with `gmgo use {var}=name`",
                    var = b.var,
                    shown = gmgo_core::bindings::shown_folder(&folder, home)
                )));
            };
            picked.push(format!(
                "Picked because {} uses {} as ${}, {}",
                gmgo_core::bindings::shown_folder(&r.folder, home),
                r.binding.secret,
                b.var,
                crate::bind::set_up_by(r.binding.by.as_ref())
            ));
            match v.secret(&r.binding.secret).map(|s| &s.meta.kind) {
                // An API key goes through the proxy; only a password's
                // value reaches the command.
                Some(SecretKind::Api(_)) => {
                    if !proxy.contains(&r.binding.secret) {
                        proxy.push(r.binding.secret);
                    }
                }
                _ => out.push(EnvBinding {
                    var: b.var,
                    secret: r.binding.secret,
                    template: None,
                }),
            }
        }
        Ok(Unnamed {
            env: out,
            proxy,
            picked: Some(picked.join("; ")),
        })
    }

    pub(crate) async fn prepare_run(&self, run: RunSpec, who: &Requester) -> Response {
        let RunSpec {
            env,
            files,
            proxy,
            command,
            ttl_secs,
            rules,
            cwd,
            address,
        } = run;
        // `--env VAR` with no secret: the one this folder uses as $VAR. It is
        // resolved first, so the checks, the prompt, a remembered approval and
        // the audit log all see the secret, not the variable.
        let Unnamed { env, proxy, picked } = match self.resolve_unnamed(env, proxy, cwd.as_deref())
        {
            Ok(r) => r,
            Err(r) => return r,
        };
        if env.is_empty() && files.is_empty() && proxy.is_empty() {
            return invalid("nothing to inject: pass --env, --file and/or --proxy");
        }
        if command.is_empty() {
            return invalid("no command given");
        }
        // Only to write the base URL into the command's variables: where a
        // key goes is the host each call names.
        if let Some(a) = &address {
            if let Err(r) = crate::tokens::check_address(a, self.config().allow_insecure_loopback) {
                return r;
            }
        }
        let host = address
            .as_ref()
            .and_then(|a| crate::text::through_proxy(&a.upstream))
            .map(|(h, _)| h);
        // Validate everything before bothering the user.
        {
            let v = self.vault();
            let mut vars = std::collections::BTreeSet::new();
            for b in env.iter().chain(&files) {
                if let Err(e) = validate_env_name(&b.var) {
                    return err(e);
                }
                if !vars.insert(b.var.as_str()) {
                    return invalid(format!("${} is set twice", b.var));
                }
                if let Some(t) = &b.template {
                    if t.len() > MAX_TEMPLATE_LEN {
                        return invalid(format!(
                            "the text for ${} is longer than {MAX_TEMPLATE_LEN} bytes",
                            b.var
                        ));
                    }
                    if b.secrets().is_empty() {
                        return invalid(format!(
                            "the text for ${} names no secret: put {{name}} where the value goes, \
                             e.g. {}=postgres://app:{{db-pass}}@host/db",
                            b.var, b.var
                        ));
                    }
                }
                // An API key named here goes to the command itself, for a
                // command that needs the key (uploading it to a host).
                for name in b.secrets() {
                    if v.secret(&name).is_none() {
                        return err(Error::SecretNotFound(name));
                    }
                }
            }
            if let Err(e) = v.validate_scopes(&proxy) {
                if !proxy.is_empty() {
                    return err(e);
                }
            }
            // The program gets one value per variable: two keys that set the
            // same one would leave it using whichever came last.
            let clashes = self.env_clashes(&v, &proxy, host.as_deref());
            if !clashes.is_empty() {
                return invalid(format!(
                    "{}, and the program reads one value per variable. Pass one of them to --proxy.",
                    describe_clashes(&clashes)
                ));
            }
            if !rules.is_empty() && proxy.is_empty() {
                return invalid("--allow rules only apply to --proxy access");
            }
            if let Err(e) = gmgo_core::rules::validate_rules(&rules, &proxy) {
                return err(e);
            }
        }

        let cmdline = shell_words(&command);
        let mut details = vec![format!("Command: {cmdline}")];
        // A run's proxy token never outlives RUN_TOKEN_TTL; the CLI revokes it
        // when the command exits, and Lock revokes it too.
        let run_ttl = ttl_secs.unwrap_or(RUN_TOKEN_TTL).clamp(60, RUN_TOKEN_TTL);
        if !proxy.is_empty() {
            details.push(format!(
                "Proxy access (no key exposed): {}, token expires in {} at most",
                proxy.join(", "),
                human_duration(run_ttl)
            ));
            details.extend(rule_lines(&rules, &proxy));
        }
        let mut names: Vec<String> = Vec::new();
        for name in env.iter().chain(&files).flat_map(EnvBinding::secrets) {
            if !names.contains(&name) {
                names.push(name);
            }
        }
        // The values go to the command: say so, or it reads as handing them
        // to the agent that asked.
        let given = names.join(", ");
        let title = if given.is_empty() {
            format!("Run `{}` with {}", clip(&cmdline, 60), proxy.join(", "))
        } else {
            details.insert(1, "Agents never see the values.".into());
            format!("Give {given} to `{}`", clip(&cmdline, 60))
        };
        names.extend(proxy.iter().cloned());
        let mut run_secrets: Vec<String> = names.clone();
        run_secrets.sort();
        run_secrets.dedup();
        if let Some(p) = &picked {
            details.insert(1, p.clone());
        }
        // Remembered, it covers this exact command with these secrets.
        let ask = Ask::new("run", title, details, &run_secrets)
            .picked(picked)
            .queueable(serde_json::json!({
                "env": env,
                "files": files,
                "proxy": proxy,
                "command": command,
                "ttl": run_ttl,
                "rules": rules,
            }))
            .swappable();
        let (approved, swap) = match self.approve_with(ask, who).await {
            Ok(a) => a,
            Err(r) => return r,
        };
        // A key the person swapped in gives its value under the variable,
        // and its proxy token answers to the name the command calls.
        let key = |name: &str| swap.get(name).cloned().unwrap_or_else(|| name.to_string());
        let run_ttl = match approved.until() {
            Some(until) => run_ttl.min(until.saturating_sub(now()).max(60)),
            None => run_ttl,
        };

        let mut out: BTreeMap<String, Zeroizing<String>> = BTreeMap::new();
        let mut file_values: BTreeMap<String, Zeroizing<String>> = BTreeMap::new();
        let mut mask: Vec<Zeroizing<String>> = Vec::new();
        {
            let v = self.vault();
            for (bindings, to) in [(&env, &mut out), (&files, &mut file_values)] {
                for b in bindings {
                    let value = match &b.template {
                        Some(t) => {
                            for name in b.secrets() {
                                if let Some(r) = v.secret(&key(&name)) {
                                    mask.push(r.value.clone());
                                }
                            }
                            render_template(t, |name| {
                                v.secret(&key(name)).map(|r| r.value.as_str())
                            })
                        }
                        None => v.secret(&key(&b.secret)).map(|r| r.value.clone()),
                    };
                    match value {
                        Some(value) => {
                            to.insert(b.var.clone(), value);
                        }
                        // Deleted while the user was deciding.
                        None => return err(Error::SecretNotFound(b.secrets().join(", "))),
                    }
                }
            }
        }
        let mut token_id = None;
        if !proxy.is_empty() {
            // `gmgo run` revokes its token when the command ends; this ends it
            // too when `gmgo run` is killed before it can.
            let ends_with = match who.pid() {
                Some(pid) => tokio::task::spawn_blocking(move || gmgo_platform::proc_info(pid))
                    .await
                    .ok()
                    .flatten()
                    .map(|p| TokenProcess {
                        pid,
                        started: p.started,
                    }),
                None => None,
            };
            let label = format!("run: {}", clip(&cmdline, 80));
            let issued = self.vault_mut().issue_token(NewToken {
                ttl_secs: Some(run_ttl),
                rules: given_rules(&rules, &swap),
                ends_on_lock: true,
                agent: who.agent().and_then(|a| a.program()),
                ends_with,
                aliases: swap
                    .iter()
                    .filter(|(a, _)| proxy.contains(a))
                    .map(|(a, g)| (a.clone(), g.clone()))
                    .collect(),
                ..NewToken::new(label.clone(), given_names(&proxy, &swap))
            });
            match issued {
                Ok(t) => {
                    if matches!(approved, Approved::Away { .. }) {
                        self.note_away_token(&t.record.id);
                    }
                    for (k, val) in
                        self.proxy_env(&self.vault(), &proxy, &t.token, address.as_ref())
                    {
                        out.insert(k, Zeroizing::new(val));
                    }
                    self.audit(
                        AuditEvent::new("token.issue", "ok")
                            .token(&t.record.id)
                            .actor(who.label())
                            .detail(format!(
                                "scopes={} label={label}{}",
                                given_names(&proxy, &swap).join(","),
                                rules_suffix(&given_rules(&rules, &swap))
                            )),
                    );
                    token_id = Some(t.record.id);
                }
                Err(e) => return err(e),
            }
        }
        let injected = env
            .iter()
            .map(|b| (b, ""))
            .chain(files.iter().map(|b| (b, "file ")));
        for (b, how) in injected {
            for name in b.secrets() {
                // Credited to the key whose value went, the one swapped in.
                let given = key(&name);
                let asked = if given == name {
                    String::new()
                } else {
                    format!(" (asked for {name})")
                };
                self.audit(
                    AuditEvent::new("run.inject", "ok")
                        .secret(&given)
                        .actor(who.label())
                        .detail(format!(
                            "{how}${} for {}{asked}",
                            b.var,
                            clip(&cmdline, 120)
                        )),
                );
            }
        }
        Response::ok(&PrepareRunResult {
            env: out,
            files: file_values,
            mask,
            token_id,
            by_agent: who.agent().is_some(),
        })
    }
}

/// Parse `NAME`, `VAR=name` or `VAR=text with {name}` as used by `gmgo run --env`.
pub fn parse_env_binding(s: &str) -> EnvBinding {
    match s.split_once('=') {
        // A secret name has no braces, so braces mean text around values.
        Some((var, text)) if text.contains('{') => EnvBinding {
            var: var.to_string(),
            secret: String::new(),
            template: Some(text.to_string()),
        },
        Some((var, secret)) => EnvBinding {
            var: var.to_string(),
            secret: secret.to_string(),
            template: None,
        },
        // A variable rather than a secret name (those are lower case): the
        // secret the folder uses for it, found by the daemon.
        None if validate_name(s).is_err() && validate_env_name(s).is_ok() => EnvBinding {
            var: s.to_string(),
            secret: String::new(),
            template: None,
        },
        None => EnvBinding {
            var: default_env_name(s),
            secret: s.to_string(),
            template: None,
        },
    }
}

/// Parse `NAME` / `VAR=name` as used by `gmgo run --file`. The default
/// variable ends in `_FILE`, the usual name for a variable that holds a path.
pub fn parse_file_binding(s: &str) -> EnvBinding {
    let mut b = parse_env_binding(s);
    if !s.contains('=') {
        b.var.push_str("_FILE");
    }
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_binding() {
        assert_eq!(
            parse_env_binding("db-pass"),
            EnvBinding {
                var: "DB_PASS".into(),
                secret: "db-pass".into(),
                template: None,
            }
        );
        assert_eq!(
            parse_env_binding("PGPASSWORD=db"),
            EnvBinding {
                var: "PGPASSWORD".into(),
                secret: "db".into(),
                template: None,
            }
        );
        assert_eq!(
            parse_file_binding("solana-devnet").var,
            "SOLANA_DEVNET_FILE"
        );
        assert_eq!(parse_file_binding("KEYPAIR=solana").var, "KEYPAIR");
        let t = parse_env_binding("DATABASE_URL=postgres://app:{db}@h/x=1");
        assert_eq!(t.var, "DATABASE_URL");
        assert_eq!(t.template.as_deref(), Some("postgres://app:{db}@h/x=1"));
        assert_eq!(t.secrets(), vec!["db"]);
    }
}
