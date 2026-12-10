//! Daemon state and the request dispatcher shared by the socket and the app.
//!
//! The handlers live next to their topic: [`crate::gate`] (approvals,
//! remembered approvals, the queue), [`crate::secrets`], [`crate::tokens`],
//! [`crate::run`], [`crate::bind`], [`crate::capture`], [`crate::backups`],
//! and for the app only [`crate::import`] and [`crate::projects`].

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock};

use gmgo_core::audit::{self, AuditEvent, AuditLog};
use gmgo_core::backup::KdfParams;
use gmgo_core::keystore::KeyStore;
use gmgo_core::model::SecretKind;
use gmgo_core::paths::Paths;
use gmgo_core::proto::*;
use gmgo_core::settings::Settings;
use gmgo_core::vault::Vault;
use gmgo_core::{now, Error};

use crate::access::{Grant, Queue};
use crate::approval::{Approver, Requester};

pub use crate::gate::{REMEMBER_SECS, UNTIL_LOCK};
use crate::run::RunSpec;
pub use crate::run::{parse_env_binding, parse_file_binding};

pub const DEFAULT_PORT: u16 = 7171;

#[derive(Debug, Clone)]
pub struct Config {
    pub paths: Paths,
    pub proxy_addr: SocketAddr,
    /// Allow `http://127.0.0.1` / `localhost` upstreams (tests, local services).
    pub allow_insecure_loopback: bool,
    /// Key-derivation cost for backups (tests lower it).
    pub backup_kdf: KdfParams,
    /// The home folder, links resolved ([`gmgo_core::projects::home`]):
    /// nothing outside the app sets up a folder at or above it, and paths
    /// under it show as `~/…`. Tests give their own.
    pub home: Option<String>,
    pub remember_secs: u64,
}

impl Config {
    pub fn new(paths: Paths) -> Self {
        Self {
            paths,
            proxy_addr: SocketAddr::from(([127, 0, 0, 1], DEFAULT_PORT)),
            allow_insecure_loopback: false,
            backup_kdf: KdfParams::DEFAULT,
            home: gmgo_core::projects::home(),
            remember_secs: REMEMBER_SECS,
        }
    }
}

pub struct Daemon {
    pub(crate) config: Config,
    pub(crate) vault: RwLock<Vault>,
    pub(crate) audit: Mutex<AuditLog>,
    pub(crate) approver: Arc<dyn Approver>,
    pub(crate) grants: Mutex<Vec<Grant>>,
    /// Held from reading the grants to writing them to the vault (and while
    /// a removed secret's grants go), so an older list never overwrites a
    /// newer one. Never taken while `grants` or the vault is held.
    pub(crate) saving: Mutex<()>,
    pub(crate) queue: Mutex<Queue>,
    pub(crate) audit_ok: std::sync::atomic::AtomicBool,
    /// Last use per secret, kept current from audit events.
    pub(crate) last_used: Mutex<BTreeMap<String, LastUse>>,
    /// When each secret was last copied, kept apart from `last_used`: a
    /// proxy call after a copy must not push it out of the menu bar's Recent.
    pub(crate) last_copied: Mutex<BTreeMap<String, u64>>,
    /// One backup import at a time (each may use up to 256 MiB to open the file).
    pub(crate) importing: tokio::sync::Mutex<()>,
    pub(crate) gui_unlocked_until: Mutex<u64>,
    pub(crate) away: Mutex<crate::away::Away>,
    pub(crate) keystore: String,
    pub(crate) http: reqwest::Client,
}

/// Note a use of a secret (or several, comma-joined) from an audit entry,
/// and a copy among the copies too.
fn record_use(
    last: &mut BTreeMap<String, LastUse>,
    copied: &mut BTreeMap<String, u64>,
    entry: &audit::AuditEntry,
) {
    if let (Some(names), Some(u)) = (
        entry.event.secret.as_deref(),
        LastUse::from_event(&entry.event, entry.ts),
    ) {
        for name in names.split(',') {
            if u.how == "copy" {
                copied.insert(name.to_string(), u.at);
            }
            last.insert(name.to_string(), u.clone());
        }
    }
}

/// Lock a mutex, keeping its data even if a thread panicked while holding
/// it (the daemon must stay up; every guarded value is valid between calls).
pub fn locked<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

pub(crate) fn code_for(e: &Error) -> ErrorCode {
    match e {
        Error::SecretNotFound(_) | Error::TokenNotFound(_) => ErrorCode::NotFound,
        Error::InvalidName(_) | Error::InvalidConfig(_) | Error::Backup(_) => ErrorCode::Invalid,
        _ => ErrorCode::Internal,
    }
}

pub(crate) fn err(e: Error) -> Response {
    Response::err(code_for(&e), e.to_string())
}

pub(crate) fn invalid(msg: impl Into<String>) -> Response {
    Response::err(ErrorCode::Invalid, msg)
}

impl Daemon {
    pub fn open(
        config: Config,
        keystore: &dyn KeyStore,
        approver: Arc<dyn Approver>,
    ) -> anyhow::Result<Arc<Self>> {
        config.paths.ensure_home()?;
        let vault_exists = config.paths.vault().exists();
        let gmgo_core::keystore::LoadedKey { key, created } = keystore.load_or_create()?;
        // A key but no vault: the vault was moved or lost, and an empty one
        // would hide that. Starting over must be a deliberate choice.
        if !created && !vault_exists {
            anyhow::bail!(
                "{} is missing but a master key already exists ({}). Restore the vault file; \
                 or, to start over with an empty vault, {} and start gmgo again.",
                config.paths.vault().display(),
                keystore.describe(),
                keystore.reset_hint()
            );
        }
        let audit_key = audit::AuditKey::derive(&key);
        let mut vault = Vault::open_or_create(config.paths.vault(), key)?;
        // Never in the way of opening: what could not be converted stays as
        // it was, and the next start tries again.
        if let Err(e) = vault.migrate_projects(config.home.as_deref()) {
            tracing::warn!("could not turn places into projects yet: {e}");
        }
        // "1 day" and "Always" approvals outlive a restart.
        let grants = vault
            .saved_approvals(now())
            .into_iter()
            .filter_map(Grant::from_saved)
            .collect();
        let audit = AuditLog::open(config.paths.audit_log(), audit_key)?;
        let http = reqwest::Client::builder()
            .user_agent(concat!("gmgo/", env!("CARGO_PKG_VERSION")))
            // Never follow redirects: a 30x to another host would otherwise
            // receive the real key.
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        let d = Arc::new(Self {
            config,
            vault: RwLock::new(vault),
            audit: Mutex::new(audit),
            approver,
            grants: Mutex::new(grants),
            saving: Mutex::new(()),
            queue: Mutex::new(Queue::default()),
            audit_ok: std::sync::atomic::AtomicBool::new(true),
            last_used: Mutex::new(BTreeMap::new()),
            last_copied: Mutex::new(BTreeMap::new()),
            importing: tokio::sync::Mutex::new(()),
            gui_unlocked_until: Mutex::new(0),
            away: Mutex::new(Default::default()),
            keystore: keystore.describe(),
            http,
        });
        if let Ok(entries) = locked(&d.audit).entries() {
            let (mut last, mut copied) = (locked(&d.last_used), locked(&d.last_copied));
            for e in &entries {
                record_use(&mut last, &mut copied, e);
            }
        }
        d.audit(AuditEvent::new("daemon.start", "ok").detail(d.approver.describe()));
        Ok(d)
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn proxy_url(&self) -> String {
        format!("http://{}", self.config.proxy_addr)
    }

    pub(crate) fn vault(&self) -> std::sync::RwLockReadGuard<'_, Vault> {
        self.vault.read().unwrap_or_else(|p| p.into_inner())
    }

    pub(crate) fn vault_mut(&self) -> std::sync::RwLockWriteGuard<'_, Vault> {
        self.vault.write().unwrap_or_else(|p| p.into_inner())
    }

    /// Append to the audit log. Returns false (and remembers it, see
    /// [`Daemon::audit_ok`]) if the entry could not be written.
    pub fn audit(&self, ev: AuditEvent) -> bool {
        let mut log = locked(&self.audit);
        let ok = match log.append(ev) {
            Ok(entry) => {
                record_use(
                    &mut locked(&self.last_used),
                    &mut locked(&self.last_copied),
                    &entry,
                );
                true
            }
            Err(e) => {
                tracing::error!("audit log write failed: {e}");
                false
            }
        };
        self.audit_ok.store(ok, std::sync::atomic::Ordering::SeqCst);
        ok
    }

    /// Whether the last audit append worked. While it fails, gmgo refuses
    /// approvals and proxying: nothing sensitive happens unrecorded.
    pub fn audit_ok(&self) -> bool {
        self.audit_ok.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub fn prune_expired(&self) {
        // Bound first, so the vault's lock is not held while the audit log
        // is written.
        let pruned = self.vault_mut().prune_expired();
        match pruned {
            Ok(0) => {}
            Ok(n) => {
                let _ =
                    self.audit(AuditEvent::new("token.prune", "ok").detail(format!("{n} expired")));
            }
            Err(e) => tracing::warn!("prune failed: {e}"),
        }
    }

    /// Revoke the tokens whose process is gone: a `gmgo run` killed before it
    /// could revoke its own. Runs `ps`, so call it off the async threads.
    pub fn end_orphaned_tokens(&self) {
        let owned: Vec<_> = self
            .vault()
            .list_tokens()
            .into_iter()
            .filter_map(|t| t.ends_with.map(|p| (t.id, p)))
            .collect();
        for (id, owner) in owned {
            if !process_gone(&owner) {
                continue;
            }
            let res = self.vault_mut().revoke_token(&id);
            match res {
                Ok(()) => {
                    self.audit(
                        AuditEvent::new("token.revoke", "ok")
                            .token(&id)
                            .detail("its gmgo run ended"),
                    );
                }
                // Revoked meanwhile.
                Err(gmgo_core::Error::TokenNotFound(_)) => {}
                Err(e) => tracing::warn!("cannot revoke {id}: {e}"),
            }
        }
    }

    /// The secrets copied, newest first: the menu bar's Recent. Read from
    /// the audit log at start, so a restart keeps them; a name may be one
    /// since deleted.
    pub fn recent_copies(&self) -> Vec<String> {
        let copied = locked(&self.last_copied);
        let mut v: Vec<(&String, &u64)> = copied.iter().collect();
        v.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
        v.into_iter().map(|(name, _)| name.clone()).collect()
    }

    /// Active remembered approvals (expired ones are dropped).
    pub fn grants(&self) -> Vec<Grant> {
        let mut g = locked(&self.grants);
        let t = now();
        g.retain(|x| x.live(t));
        g.clone()
    }

    /// End what one agent program holds: its proxy tokens and its remembered
    /// approvals, each store saved once, with one audit line.
    fn end_agent_access(&self, agent: &str, who: &Requester) -> Response {
        let approvals = {
            let mut g = locked(&self.grants);
            let before = g.len();
            g.retain(|x| x.agent_program().as_deref() != Some(agent));
            before - g.len()
        };
        let saved = if approvals > 0 {
            self.save_grants()
        } else {
            Ok(())
        };
        let tokens = self.vault_mut().revoke_agent_tokens(agent);
        let ended = EndedAccess {
            tokens: tokens.as_ref().map(Vec::len).unwrap_or(0),
            approvals,
        };
        let failed = saved.err().or(tokens.err().map(|e| e.to_string()));
        self.audit(
            AuditEvent::new("agent.end", if failed.is_none() { "ok" } else { "error" })
                .actor(who.label())
                .detail(format!(
                    "{agent}: revoked {} tokens, forgot {} remembered approvals",
                    ended.tokens, ended.approvals
                )),
        );
        match failed {
            None => Response::ok(&ended),
            Some(e) => Response::err(
                ErrorCode::Internal,
                format!(
                    "ended for now, but gmgo could not save that ({e}): it comes back when gmgo \
                     restarts. Fix that, then end it again or Lock."
                ),
            ),
        }
    }

    /// When the app's unlock window ends, if it is open.
    pub fn unlocked_until(&self) -> Option<u64> {
        let u = *locked(&self.gui_unlocked_until);
        (u > now()).then_some(u)
    }

    /// Close the app's unlock window, so Copy and Reveal ask for Touch ID
    /// again (the screen locked or the Mac slept). Agents are not affected.
    pub fn close_unlock_window(&self) {
        *locked(&self.gui_unlocked_until) = 0;
    }

    pub fn settings(&self) -> Settings {
        self.vault().settings()
    }

    /// Change the app's settings. Only the app calls this: it is not a
    /// [`Request`], so nothing on the socket can loosen them.
    pub fn set_settings(&self, new: Settings) -> Result<Settings, String> {
        let old = self.settings();
        self.vault_mut()
            .set_settings(new.clone())
            .map_err(|e| e.to_string())?;
        let mut until = locked(&self.gui_unlocked_until);
        *until = (*until).min(now() + new.touch_id_secs);
        drop(until);
        let changes = settings_changes(&old, &new);
        if !changes.is_empty() {
            self.audit(
                AuditEvent::new("settings.change", "ok")
                    .actor(Requester::Gui.label())
                    .detail(changes.join("; ")),
            );
        }
        Ok(new)
    }

    /// [`Self::lock`], recorded in the audit log with who locked and why. A
    /// lock nobody asked for (`why`: the screen locked) is recorded only
    /// when it ended something.
    pub fn lock_by(&self, who: &Requester, why: Option<&str>) -> LockReport {
        let r = self.lock();
        if why.is_some()
            && r.forgot + r.revoked_tokens == 0
            && !r.ended_allow_all
            && r.not_saved.is_none()
        {
            return r;
        }
        let why = why.map(|w| format!("{w}: ")).unwrap_or_default();
        let (outcome, not_saved) = match &r.not_saved {
            Some(e) => (
                "error",
                format!("; not saved, so a restart brings them back: {e}"),
            ),
            None => ("ok", String::new()),
        };
        self.audit(
            AuditEvent::new("lock", outcome)
                .actor(who.label())
                .detail(format!(
                    "{why}forgot {} remembered approvals, revoked {} session tokens{not_saved}",
                    r.forgot, r.revoked_tokens
                )),
        );
        r
    }

    pub fn queued_waiting(&self) -> usize {
        let mut q = locked(&self.queue);
        q.prune(now());
        q.waiting_count()
    }

    /// End the work session: close the app's unlock window, forget every
    /// remembered approval ("Always" included) and unused queue approval,
    /// and revoke the session tokens agents got.
    /// It holds in memory even when the vault cannot be saved; the report
    /// then says why ([`LockReport::not_saved`]), since a restart would
    /// bring back what was saved before.
    pub fn lock(&self) -> LockReport {
        *locked(&self.gui_unlocked_until) = 0;
        let ended_allow_all = self.end_allow_all(&Requester::Internal, "Lock").is_some();
        let grants = {
            let mut g = locked(&self.grants);
            let n = g.len();
            g.clear();
            n
        };
        let mut not_saved = Vec::new();
        if let Err(e) = self.save_grants() {
            not_saved.push(e);
        }
        let queued = locked(&self.queue).drop_approved();
        let revoked_tokens = {
            let mut v = self.vault_mut();
            let session = v.list_tokens().iter().filter(|t| t.ends_on_lock).count();
            match v.revoke_session_tokens() {
                Ok(n) => n,
                // Gone from memory all the same: the proxy refuses them now.
                Err(e) => {
                    tracing::error!("saving revoked session tokens failed: {e}");
                    not_saved.push(e.to_string());
                    session
                }
            }
        };
        LockReport {
            forgot: grants + queued,
            revoked_tokens,
            ended_allow_all,
            not_saved: (!not_saved.is_empty()).then(|| not_saved.join("; ")),
        }
    }

    /// Keep the program-wide approvals in the vault as they are now, so a
    /// restart neither forgets one nor brings back one that Lock or the user
    /// ended.
    pub(crate) fn save_grants(&self) -> Result<(), String> {
        let _saving = locked(&self.saving);
        let t = now();
        let kept: Vec<_> = locked(&self.grants)
            .iter()
            .filter(|g| g.live(t))
            .filter_map(Grant::saved)
            .collect();
        self.vault_mut().set_saved_approvals(kept).map_err(|e| {
            tracing::error!("saving remembered approvals failed: {e}");
            e.to_string()
        })
    }

    /// Variables more than one secret in `scopes` sets (`OPENAI_API_KEY`
    /// for two keys called at the OpenAI host), each with those secrets. A
    /// program reads one value per variable, so it could reach only one.
    pub(crate) fn env_clashes(
        &self,
        vault: &Vault,
        scopes: &[String],
        host: Option<&str>,
    ) -> BTreeMap<String, Vec<String>> {
        let mut by_var: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for n in api_names(vault, scopes) {
            let (key, base) = vault.proxy_vars(&n, host);
            for var in [key, base] {
                by_var.entry(var).or_default().push(n.clone());
            }
        }
        by_var.retain(|_, s| s.len() > 1);
        by_var
    }

    /// Env vars a program needs to call through the proxy with `token`: each
    /// key's variable, and, when the requester named the API (`address`),
    /// its base URL through gmgo (`…/openai/api.openai.com/v1`). Variables
    /// more than one key sets are left out: pointing one at whichever came
    /// last would use that key without saying so.
    pub(crate) fn proxy_env(
        &self,
        vault: &Vault,
        scopes: &[String],
        token: &str,
        address: Option<&ApiAddress>,
    ) -> BTreeMap<String, String> {
        let at = address.and_then(|a| crate::text::through_proxy(&a.upstream));
        let host = at.as_ref().map(|(h, _)| h.as_str());
        let clashes = self.env_clashes(vault, scopes, host);
        let mut env = BTreeMap::new();
        for n in api_names(vault, scopes) {
            let (key, base) = vault.proxy_vars(&n, host);
            if !clashes.contains_key(&key) {
                env.insert(key, token.to_string());
            }
            if let Some((h, path)) = &at {
                if !clashes.contains_key(&base) {
                    env.insert(base, format!("{}/{n}/{h}{path}", self.proxy_url()));
                }
            }
        }
        env
    }

    pub async fn handle(&self, req: Request, who: Requester) -> Response {
        match req {
            Request::Status => {
                let v = self.vault();
                Response::ok(&StatusInfo {
                    version: env!("CARGO_PKG_VERSION").into(),
                    proxy_url: self.proxy_url(),
                    keystore: self.keystore.clone(),
                    approver: self.approver.describe(),
                    vault_path: v.path().display().to_string(),
                    secrets: v.list_secrets().len(),
                    tokens: v.list_tokens().len(),
                    last_backup_at: v.last_backup_at(),
                    unbacked_changes: v.changed_since_backup(),
                    unlocked_until: self.unlocked_until(),
                    remembered_approvals: self.grants().len(),
                    expiring_soon: v
                        .list_secrets()
                        .iter()
                        .filter(|m| m.info.expires_at.is_some_and(|e| e <= now() + 14 * 86_400))
                        .count(),
                    queued: self.queued_waiting(),
                    allow_all_until: self.allow_all_until(),
                    allowed_away: self.allowed_away_count(),
                })
            }

            Request::AllowAll { secs } => self.start_allow_all(secs, &who).await,

            Request::EndAgentAccess { agent } => self.end_agent_access(&agent, &who),

            Request::ListDeleted => self.list_deleted(&who),
            Request::ListSameValues => self.list_same_values(&who),
            Request::RestoreDeleted { id } => self.restore_deleted(&id, &who),
            Request::PurgeDeleted { id } => self.purge_deleted(&id, &who),
            Request::ListEarlierValues { name } => self.list_earlier(&name, &who),
            Request::RevealEarlierValue { name, id } => self.reveal_earlier(name, id, who).await,
            Request::RestoreEarlierValue { name, id } => self.restore_earlier(name, id, who).await,

            Request::EndAllowAll => {
                self.end_allow_all(&who, "ended");
                Response::ok(&self.away_report())
            }

            Request::AwayReport => Response::ok(&self.away_report()),

            Request::DismissAwayReport => self.dismiss_away_report(&who),

            Request::ListSecrets => {
                // The app lists every few seconds: deleted and earlier values
                // go on time while gmgo runs, not only when it starts.
                if self.vault().has_expired() {
                    if let Err(e) = self.vault_mut().purge_expired_and_save() {
                        tracing::warn!("could not save the purge of old values: {e}");
                    }
                }
                Response::ok(&self.vault().list_secrets())
            }

            Request::ListProjects => Response::ok(&self.vault().list_projects()),

            Request::PutSecret {
                name,
                kind,
                value,
                info,
            } => self.put_secret(name, kind, value, info, who).await,

            Request::UpdateSecretInfo { name, info } => {
                self.update_secret_info(name, info, who).await
            }

            Request::AnnotateSecret { name, annotation } => {
                self.annotate_secret(name, annotation, who).await
            }

            Request::CreateSecretFromApi(req) => self.create_secret_from_api(req, who).await,

            Request::RemoveSecret { name } => self.remove_secret(name, who).await,

            Request::Reveal { name, copy } => self.reveal(name, copy, who).await,

            Request::IssueToken {
                label,
                scopes,
                ttl_secs,
                rules,
                address,
            } => {
                self.issue_token(label, scopes, ttl_secs, rules, address, who)
                    .await
            }

            Request::ListTokens => Response::ok(&self.vault().list_tokens()),

            Request::ListApprovals => Response::ok(&self.grants()),

            Request::RevokeApproval { id } => {
                let removed = {
                    let mut g = locked(&self.grants);
                    let before = g.len();
                    g.retain(|x| x.id != id);
                    before != g.len()
                };
                if !removed {
                    return Response::err(
                        ErrorCode::NotFound,
                        format!("no remembered approval {id:?}"),
                    );
                }
                let saved = self.save_grants();
                self.audit(
                    AuditEvent::new(
                        "approval.forget",
                        if saved.is_ok() { "ok" } else { "error" },
                    )
                    .actor(who.label())
                    .detail(id),
                );
                match saved {
                    Ok(()) => Response::ok(&serde_json::json!({})),
                    Err(e) => Response::err(
                        ErrorCode::Internal,
                        format!(
                            "forgotten for now, but gmgo could not save that ({e}): it comes back \
                             when gmgo restarts. Fix that, then forget it again or Lock."
                        ),
                    ),
                }
            }

            Request::ListQueued => {
                let mut q = locked(&self.queue);
                q.prune(now());
                Response::ok(&q.list())
            }

            Request::ResolveQueued {
                id,
                approve,
                remember_secs,
            } => self.resolve_queued(&id, approve, remember_secs, &who).await,

            Request::Lock => {
                let r = self.lock_by(&who, None);
                match &r.not_saved {
                    None => Response::ok(&r),
                    Some(e) => Response::err(
                        ErrorCode::Internal,
                        format!(
                            "locked for now, but gmgo could not save the Lock ({e}): remembered \
                             approvals and session tokens come back when gmgo restarts. Fix \
                             that ({}), then Lock again.",
                            self.config.paths.vault().display()
                        ),
                    ),
                }
            }

            Request::RevokeToken { id } => {
                let res = self.vault_mut().revoke_token(&id);
                match res {
                    Ok(()) => {
                        self.audit(
                            AuditEvent::new("token.revoke", "ok")
                                .token(&id)
                                .actor(who.label()),
                        );
                        Response::ok(&serde_json::json!({}))
                    }
                    Err(e) => err(e),
                }
            }

            Request::PrepareRun {
                env,
                files,
                proxy,
                command,
                ttl_secs,
                rules,
                cwd,
                address,
            } => {
                let run = RunSpec {
                    env,
                    files,
                    proxy,
                    command,
                    ttl_secs,
                    rules,
                    cwd,
                    address,
                };
                self.prepare_run(run, &who).await
            }

            Request::Bind {
                folder,
                var,
                secret,
            } => self.bind(folder, var, secret, who).await,
            Request::Unbind { folder, var } => self.unbind(folder, var, who).await,
            Request::FolderBindings { folder } => self.folder_bindings(folder),

            Request::ExportBackup { passphrase } => self.export_backup(passphrase, &who).await,

            Request::BackupWritten { created_at } => {
                let at = created_at.min(now());
                let res = self.vault_mut().mark_backed_up(at);
                match res {
                    Ok(()) => {
                        self.audit(AuditEvent::new("backup.saved", "ok").actor(who.label()));
                        Response::ok(&serde_json::json!({}))
                    }
                    Err(e) => err(e),
                }
            }

            Request::ImportBackup {
                backup,
                passphrase,
                overwrite,
            } => {
                self.import_backup(backup, passphrase, overwrite, &who)
                    .await
            }

            Request::AuditTail {
                limit,
                secret,
                since,
            } => {
                let log = locked(&self.audit);
                let limit = limit.min(10_000);
                let entries = log.entries().map(|all| {
                    let mut kept: Vec<_> = all
                        .into_iter()
                        .filter(|e| since.is_none_or(|t| e.ts >= t))
                        .filter(|e| {
                            secret.as_deref().is_none_or(|name| {
                                e.event
                                    .secret
                                    .as_deref()
                                    .is_some_and(|s| s.split(',').any(|x| x == name))
                            })
                        })
                        .collect();
                    let start = kept.len().saturating_sub(limit);
                    kept.split_off(start)
                });
                match entries {
                    Ok(t) => Response::ok(&t),
                    Err(e) => err(e),
                }
            }

            Request::LastUsed => Response::ok(&*locked(&self.last_used)),

            Request::AuditVerify => match locked(&self.audit).verify() {
                Ok(r) => Response::ok(&r),
                Err(e) => err(e),
            },
        }
    }
}

/// The API keys a token's scopes name; `*` is every API key.
fn api_names(vault: &Vault, scopes: &[String]) -> Vec<String> {
    if scopes.iter().any(|s| s == "*") {
        vault
            .list_secrets()
            .into_iter()
            .filter(|m| matches!(m.kind, SecretKind::Api(_)))
            .map(|m| m.name)
            .collect()
    } else {
        scopes.to_vec()
    }
}

/// "anthropic and anthropic-acme both set ANTHROPIC_API_KEY and
/// ANTHROPIC_BASE_URL", one clause per group of secrets.
pub(crate) fn describe_clashes(clashes: &BTreeMap<String, Vec<String>>) -> String {
    let mut groups: BTreeMap<&Vec<String>, Vec<&str>> = BTreeMap::new();
    for (var, names) in clashes {
        groups.entry(names).or_default().push(var);
    }
    let and = |items: Vec<&str>| match items.as_slice() {
        [one] => one.to_string(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
        [] => String::new(),
    };
    groups
        .into_iter()
        .map(|(names, vars)| {
            let who = and(names.iter().map(String::as_str).collect());
            let verb = if names.len() == 2 {
                "both set"
            } else {
                "all set"
            };
            format!("{who} {verb} {}", and(vars))
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// One line per changed setting, for the audit log.
fn settings_changes(old: &Settings, new: &Settings) -> Vec<String> {
    let secs = gmgo_core::time::duration_words;
    let on = |b: bool| if b { "on" } else { "off" };
    let mut out = Vec::new();
    if old.touch_id_secs != new.touch_id_secs {
        out.push(format!(
            "Touch ID again after {} (was {})",
            secs(new.touch_id_secs),
            secs(old.touch_id_secs)
        ));
    }
    if old.clear_clipboard_secs != new.clear_clipboard_secs {
        out.push(format!(
            "clear clipboard after {} (was {})",
            secs(new.clear_clipboard_secs),
            secs(old.clear_clipboard_secs)
        ));
    }
    if old.end_sessions_on_screen_lock != new.end_sessions_on_screen_lock {
        out.push(format!(
            "end agent sessions when the screen locks: {}",
            on(new.end_sessions_on_screen_lock)
        ));
    }
    if old.shortcut != new.shortcut {
        out.push(format!(
            "search shortcut: {}",
            new.shortcut.as_deref().unwrap_or("default")
        ));
    }
    out
}

/// Whether a token's process has ended: no process has its pid, or another
/// one does. When `ps` can't tell, it is still running.
fn process_gone(owner: &gmgo_core::model::TokenProcess) -> bool {
    let Ok(pid) = libc::pid_t::try_from(owner.pid) else {
        return true;
    };
    // SAFETY: signal 0 only checks that the process exists; nothing is sent.
    if unsafe { libc::kill(pid, 0) } != 0 {
        return std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
    }
    gmgo_platform::proc_info(owner.pid).is_some_and(|p| p.started != owner.started)
}
