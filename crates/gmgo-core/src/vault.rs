//! The vault: secrets and credential tokens, kept decrypted in memory and
//! persisted as a single sealed file.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::annotate::{AnnotateReport, Annotation};
use crate::approvals::SavedApproval;
use crate::bindings::{self, Binding, Bindings, Resolved, UsedAs};
use crate::crypto::{self, MasterKey, Sealed};
use crate::model::{
    validate_name, SecretInfo, SecretKind, SecretMeta, SecretRecord, Source, TokenProcess,
    TokenRecord,
};
use crate::projects::Project;
use crate::settings::Settings;
use crate::{now, Error, Result};

mod history;
mod projects;

pub use history::{DeletedView, EarlierView, KEEP_SECS};

pub const TOKEN_PREFIX: &str = "gmgo_";
/// `gmgo_` + 43 chars of base64url (32 random bytes).
pub const TOKEN_LEN: usize = TOKEN_PREFIX.len() + 43;

#[derive(Clone, Default, Serialize, Deserialize)]
struct VaultData {
    #[serde(default)]
    secrets: BTreeMap<String, SecretRecord>,
    #[serde(default)]
    tokens: BTreeMap<String, TokenRecord>,
    #[serde(default)]
    last_backup_at: Option<u64>,
    #[serde(default)]
    settings: Settings,
    #[serde(default)]
    bindings: Bindings,
    /// Projects' folders on this Mac, by name; secrets name projects in
    /// their records. Never in a backup, like bindings.
    #[serde(default)]
    projects: BTreeMap<String, Project>,
    /// Format version. 1: places are migrated to projects
    /// (`Vault::migrate_projects`).
    #[serde(default)]
    schema: u32,
    /// Approvals kept past a restart ("1 day", "Always"). Never in a backup.
    #[serde(default)]
    approvals: Vec<SavedApproval>,
    /// Secrets deleted in the last [`KEEP_SECS`]. Never in a backup.
    #[serde(default)]
    deleted: Vec<history::DeletedSecret>,
    /// Values secrets had before, by secret, newest first, kept
    /// [`KEEP_SECS`]. Never in a backup.
    #[serde(default)]
    earlier: BTreeMap<String, Vec<history::EarlierValue>>,
}

pub struct Vault {
    path: PathBuf,
    key: MasterKey,
    data: VaultData,
    /// The last save failed: the file is behind what is in memory, so a
    /// change that leaves memory as it is (Lock again) must still write.
    unsaved: AtomicBool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportReport {
    pub added: Vec<String>,
    /// Existing secrets replaced by the backup's version.
    pub updated: Vec<String>,
    /// Existing secrets left alone (backup has them too, overwrite was off).
    pub skipped: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PutOutcome {
    Created,
    Updated,
}

/// What a new token is for. `NewToken::new(label, scopes)` for one that
/// never expires, with no rules, kept past Lock.
#[derive(Debug, Clone, Default)]
pub struct NewToken {
    pub label: String,
    pub scopes: Vec<String>,
    pub ttl_secs: Option<u64>,
    pub rules: Vec<crate::rules::AccessRule>,
    /// Issued for an agent's work session: Lock revokes it.
    pub ends_on_lock: bool,
    /// The agent program it is issued to, when gmgo can name one.
    pub agent: Option<String>,
    /// The process it ends with.
    pub ends_with: Option<TokenProcess>,
    /// Asked name → key given, when the person swapped a key.
    pub aliases: BTreeMap<String, String>,
}

impl NewToken {
    pub fn new(label: impl Into<String>, scopes: Vec<String>) -> Self {
        Self {
            label: label.into(),
            scopes,
            ..Self::default()
        }
    }
}

/// Returned once when a token is issued; the plaintext is never stored.
pub struct IssuedToken {
    pub token: Zeroizing<String>,
    pub record: TokenRecord,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TokenError {
    #[error("malformed or unknown gmgo token")]
    Unknown,
    #[error("gmgo token {0} has expired")]
    Expired(String),
    #[error("gmgo token {id} is not allowed to use {secret:?}")]
    OutOfScope { id: String, secret: String },
}

/// Info from a backup file goes through the same checks as an edit; who
/// added which entry is not taken from the file.
fn imported_info(info: &SecretInfo) -> Result<SecretInfo> {
    let mut info = info.clone();
    info.sources.clear();
    info.normalized()
}

/// A user edit of `info`: client-sent `sources` are ignored; the stored
/// ones are kept for entries that did not change (an account or expiry the
/// user retyped becomes theirs). Places from before projects are only read,
/// to be migrated: the stored ones stay, whatever a client sends.
fn with_kept_sources(mut info: SecretInfo, old: Option<&SecretInfo>) -> Result<SecretInfo> {
    info.sources = old.map(|o| o.sources.clone()).unwrap_or_default();
    info.used_in = old.map(|o| o.used_in.clone()).unwrap_or_default();
    let mut info = info.normalized()?;
    if let Some(o) = old {
        if info.account != o.account {
            info.sources.remove(crate::annotate::SRC_ACCOUNT);
        }
        if info.expires_at != o.expires_at {
            info.sources.remove(crate::annotate::SRC_EXPIRES);
        }
    }
    Ok(info)
}

pub fn hash_token(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

/// Cheap syntactic check, used by the proxy to find tokens in headers.
pub fn looks_like_token(s: &str) -> bool {
    s.len() == TOKEN_LEN
        && s.starts_with(TOKEN_PREFIX)
        && s[TOKEN_PREFIX.len()..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

impl Vault {
    pub fn open_or_create(path: impl Into<PathBuf>, key: MasterKey) -> Result<Self> {
        let path = path.into();
        let data = match std::fs::read(&path) {
            Ok(bytes) => {
                let sealed: Sealed = serde_json::from_slice(&bytes)?;
                let plain = crypto::open(&key, &sealed)?;
                serde_json::from_slice(&plain)?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let v = Self {
                    path: path.clone(),
                    key: key.clone(),
                    unsaved: AtomicBool::new(false),
                    // Nothing from before projects to turn into them.
                    data: VaultData {
                        schema: 1,
                        ..Default::default()
                    },
                };
                v.save()?;
                return Ok(v);
            }
            Err(e) => return Err(e.into()),
        };
        let mut v = Self {
            path,
            key,
            data,
            unsaved: AtomicBool::new(false),
        };
        // A key from a vault that kept an address with it loses the address,
        // and what was kept past its time goes.
        let purged = v.purge_expired();
        if v.drop_key_addresses() || purged {
            // A failed save is retried by the next one ([`Self::unsaved`]);
            // in memory the keys have no address either way.
            let _ = v.save();
        }
        Ok(v)
    }

    /// Make every API key [`SecretKind::kept`]; whether any changed.
    fn drop_key_addresses(&mut self) -> bool {
        let mut changed = false;
        for r in self.data.secrets.values_mut() {
            let kept = r.meta.kind.clone().kept();
            if r.meta.kind != kept {
                r.meta.kind = kept;
                changed = true;
            }
        }
        changed
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn save(&self) -> Result<()> {
        let res = self.write();
        self.unsaved.store(res.is_err(), Ordering::SeqCst);
        res
    }

    /// Save a change made since `before`, or put memory back to `before`
    /// if the file can't be written: the caller is told the change failed,
    /// so the next save of something else must not write it after all.
    /// (Lock, a revoke and a delete keep their change in memory instead,
    /// with [`Self::unsaved`]: access they end stays ended.)
    fn save_or_undo(&mut self, before: VaultData) -> Result<()> {
        let res = self.save();
        if res.is_err() {
            self.data = before;
        }
        res
    }

    /// Whether the file is behind memory because the last save failed.
    pub fn unsaved(&self) -> bool {
        self.unsaved.load(Ordering::SeqCst)
    }

    fn write(&self) -> Result<()> {
        let plain = Zeroizing::new(serde_json::to_vec(&self.data)?);
        let sealed = crypto::seal(&self.key, &plain)?;
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        crate::paths::write_private_atomic(&self.path, &serde_json::to_vec_pretty(&sealed)?)?;
        Ok(())
    }

    pub fn list_secrets(&self) -> Vec<SecretMeta> {
        self.data
            .secrets
            .values()
            .map(|r| {
                let mut m = r.meta.clone();
                m.used_as = self.used_as(&m.name);
                m
            })
            .collect()
    }

    fn used_as(&self, secret: &str) -> Vec<UsedAs> {
        let mut out = Vec::new();
        for (folder, vars) in &self.data.bindings {
            for (var, b) in vars {
                if b.secret == secret {
                    out.push(UsedAs {
                        folder: folder.clone(),
                        var: var.clone(),
                        by: b.by.clone(),
                    });
                }
            }
        }
        out
    }

    pub fn resolve(&self, folder: &str, var: &str) -> Option<Resolved> {
        bindings::resolve(&self.data.bindings, folder, var)
    }

    pub fn resolve_all(&self, folder: &str) -> BTreeMap<String, Resolved> {
        bindings::resolve_all(&self.data.bindings, folder)
    }

    /// Record that `folder` uses `secret` as `$var`; returns the binding it
    /// replaced there. Who may do this is the daemon's to check.
    pub fn bind(
        &mut self,
        folder: &str,
        var: &str,
        secret: &str,
        by: Option<Source>,
    ) -> Result<Option<Binding>> {
        let before = self.data.clone();
        let folder = self.check_bind(folder, var, secret)?;
        let old = self.data.bindings.entry(folder).or_default().insert(
            var.to_string(),
            Binding {
                secret: secret.to_string(),
                by,
            },
        );
        self.save_or_undo(before)?;
        Ok(old)
    }

    /// What [`Self::bind`] checks, without storing: the folder as it would
    /// be kept, or why it can't be.
    pub fn check_bind(&self, folder: &str, var: &str, secret: &str) -> Result<String> {
        let folder = bindings::normalize_folder(folder)?;
        crate::model::validate_env_name(var)?;
        // Any secret, under any variable: `gmgo run --env VAR` there hands a
        // password to the command and sends an API key through the proxy,
        // under that variable (`Self::proxy_vars`).
        if !self.data.secrets.contains_key(secret) {
            return Err(Error::SecretNotFound(secret.to_string()));
        }
        Ok(folder)
    }

    /// What `folder` itself (not a folder above it) uses as `$var`.
    pub fn binding_at(&self, folder: &str, var: &str) -> Option<&Binding> {
        self.data.bindings.get(folder).and_then(|v| v.get(var))
    }

    /// Forget what `folder` (exactly) uses as `$var`.
    pub fn unbind(&mut self, folder: &str, var: &str) -> Result<Binding> {
        let before = self.data.clone();
        let folder = bindings::normalize_folder(folder)?;
        let vars = self.data.bindings.get_mut(&folder);
        let old = vars.and_then(|v| v.remove(var)).ok_or_else(|| {
            Error::InvalidConfig(format!("{folder} has no secret set up as ${var}"))
        })?;
        self.data.bindings.retain(|_, v| !v.is_empty());
        self.save_or_undo(before)?;
        Ok(old)
    }

    pub fn secret(&self, name: &str) -> Option<&SecretRecord> {
        self.data.secrets.get(name)
    }

    /// The secret that already holds exactly this value, if any (an import
    /// reuses it instead of storing the value twice).
    /// Names that hold the same value, two or more to a group, by name.
    pub fn same_values(&self) -> Vec<Vec<String>> {
        let mut groups: Vec<Vec<String>> = Vec::new();
        let records: Vec<&SecretRecord> = self.data.secrets.values().collect();
        for (i, r) in records.iter().enumerate() {
            if groups.iter().any(|g| g.contains(&r.meta.name)) {
                continue;
            }
            let mut g: Vec<String> = records[i..]
                .iter()
                .filter(|o| o.value == r.value)
                .map(|o| o.meta.name.clone())
                .collect();
            if g.len() > 1 {
                g.sort();
                groups.push(g);
            }
        }
        groups
    }

    pub fn find_by_value(&self, value: &str) -> Option<String> {
        self.data
            .secrets
            .values()
            .find(|r| r.value.as_str() == value)
            .map(|r| r.meta.name.clone())
    }

    pub fn contains_secret(&self, name: &str) -> bool {
        self.data.secrets.contains_key(name)
    }

    /// Insert or replace a secret and persist. `info: None` keeps the
    /// existing info when replacing (e.g. rotating a key's value).
    pub fn put_secret(
        &mut self,
        name: &str,
        kind: SecretKind,
        value: Zeroizing<String>,
        info: Option<SecretInfo>,
    ) -> Result<PutOutcome> {
        self.put_secret_by(name, kind, value, info, None)
    }

    /// [`Self::put_secret`], recording that `created_by` (an agent or a
    /// script, not the user in the app) added the secret if it is new.
    pub fn put_secret_by(
        &mut self,
        name: &str,
        kind: SecretKind,
        value: Zeroizing<String>,
        info: Option<SecretInfo>,
        created_by: Option<&str>,
    ) -> Result<PutOutcome> {
        let before = self.data.clone();
        validate_name(name)?;
        let kind = kind.kept();
        if value.is_empty() {
            return Err(Error::InvalidConfig("secret value is empty".into()));
        }
        let old_info = self.data.secrets.get(name).map(|r| r.meta.info.clone());
        let info = info
            .map(|mut i| {
                self.canonical_projects(&mut i);
                with_kept_sources(i, old_info.as_ref())
            })
            .transpose()?;
        if let (Some(i), Some(old)) = (&info, &old_info) {
            self.drop_left_projects(name, old, i);
        }
        if let Some(old) = self.data.secrets.get(name) {
            if old.value != value {
                let kept = old.value.clone();
                self.keep_earlier(name, kept);
            }
        }
        let t = now();
        let (outcome, created_at, info) = match self.data.secrets.get(name) {
            Some(old) => (
                PutOutcome::Updated,
                old.meta.created_at,
                info.unwrap_or_else(|| old.meta.info.clone()),
            ),
            None => {
                let mut info = info.unwrap_or_default();
                if let Some(by) = created_by {
                    info.sources.insert(
                        crate::annotate::SRC_CREATED.into(),
                        Source {
                            by: by.to_string(),
                            at: t,
                        },
                    );
                }
                (PutOutcome::Created, t, info)
            }
        };
        self.data.secrets.insert(
            name.to_string(),
            SecretRecord {
                meta: SecretMeta {
                    name: name.to_string(),
                    kind,
                    info,
                    created_at,
                    updated_at: t,
                    used_as: Vec::new(),
                },
                value,
            },
        );
        self.save_or_undo(before)?;
        Ok(outcome)
    }

    /// Replace a secret's descriptive info (not its value or kind). This is
    /// the user's edit: which entries an agent added is kept for entries
    /// that stay the same, and dropped for ones the user changed.
    pub fn update_info(&mut self, name: &str, mut info: SecretInfo) -> Result<SecretMeta> {
        let before = self.data.clone();
        let old_info = self.data.secrets.get(name).map(|r| r.meta.info.clone());
        self.canonical_projects(&mut info);
        let info = with_kept_sources(info, old_info.as_ref())?;
        if let Some(old) = &old_info {
            self.drop_left_projects(name, old, &info);
        }
        let rec = self
            .data
            .secrets
            .get_mut(name)
            .ok_or_else(|| Error::SecretNotFound(name.to_string()))?;
        if rec.meta.info != info {
            rec.meta.info = info;
            rec.meta.updated_at = now();
        }
        let meta = rec.meta.clone();
        self.save_or_undo(before)?;
        Ok(meta)
    }

    /// Apply an agent's additions under the rules in [`crate::annotate`]:
    /// add projects and tags, fill in an empty account or expiry, remove
    /// only what `by` added. `by` is the agent's name (`None`: the user, who
    /// may remove anything).
    pub fn annotate(
        &mut self,
        name: &str,
        ann: &Annotation,
        by: Option<&str>,
    ) -> Result<(SecretMeta, AnnotateReport)> {
        let before = self.data.clone();
        use crate::annotate::{clean_text, src_project, src_tag, SRC_ACCOUNT, SRC_EXPIRES};
        let secret = name;

        let old = &self
            .data
            .secrets
            .get(name)
            .ok_or_else(|| Error::SecretNotFound(name.to_string()))?
            .meta
            .info;
        let t = now();
        let mut info = old.clone();
        let mut rep = AnnotateReport::default();
        let source = |by: &str| Source {
            by: by.to_string(),
            at: t,
        };

        if let Some(a) = &ann.account {
            let a = clean_text(a, "account", 100)?;
            match &info.account {
                None => {
                    if let Some(b) = by {
                        info.sources.insert(SRC_ACCOUNT.into(), source(b));
                    }
                    rep.applied.push(format!("account set to {a:?}"));
                    info.account = Some(a);
                }
                Some(cur) if cur.eq_ignore_ascii_case(&a) => {
                    rep.skipped.push(format!("account is already {cur:?}"))
                }
                Some(cur) => rep.skipped.push(format!(
                    "account is already {cur:?}; only the user can change it"
                )),
            }
        }

        if let Some(e) = ann.expires_at {
            let e = e - e % 86_400;
            if e.saturating_add(86_400) <= t || e > t + 10 * 365 * 86_400 {
                return Err(Error::InvalidConfig(
                    "expiry must be a date from today up to 10 years ahead".into(),
                ));
            }
            match info.expires_at {
                None => {
                    if let Some(b) = by {
                        info.sources.insert(SRC_EXPIRES.into(), source(b));
                    }
                    info.expires_at = Some(e);
                    rep.applied
                        .push(format!("expiry set to {}", crate::time::format_date(e)));
                }
                Some(cur) if cur == e => rep.skipped.push(format!(
                    "expiry is already {}",
                    crate::time::format_date(cur)
                )),
                Some(cur) => rep.skipped.push(format!(
                    "expiry is already {}; only the user can change it",
                    crate::time::format_date(cur)
                )),
            }
        }

        // Only what this agent added may be taken back (the user: anything).
        let may_remove = |info: &SecretInfo, key: &str| match by {
            None => true,
            Some(b) => info.sources.get(key).is_some_and(|s| s.by == b),
        };

        for tag in &ann.remove_tags {
            let tag = tag.trim().to_lowercase();
            if !info.tags.contains(&tag) {
                rep.skipped.push(format!("tag {tag:?} is not there"));
            } else if !may_remove(&info, &src_tag(&tag)) {
                rep.skipped.push(format!(
                    "tag {tag:?} was not added by you; only the user can remove it"
                ));
            } else {
                info.tags.retain(|x| x != &tag);
                rep.applied.push(format!("removed tag {tag:?}"));
            }
        }
        for tag in &ann.add_tags {
            let tag = clean_text(tag, "tag", 32)?.to_lowercase();
            if tag.contains(',') || tag.contains(' ') {
                return Err(Error::InvalidConfig(format!(
                    "tag {tag:?} must be one word (no spaces or commas)"
                )));
            }
            if info.tags.contains(&tag) {
                rep.skipped.push(format!("tag {tag:?} is already there"));
                continue;
            }
            if let Some(b) = by {
                info.sources.insert(src_tag(&tag), source(b));
            }
            rep.applied.push(format!("added tag {tag:?}"));
            info.tags.push(tag);
        }

        let old = info.clone();
        for name in &ann.remove_projects {
            let name = crate::projects::check_name(name)?;
            let found = info
                .projects
                .iter()
                .find(|x| x.eq_ignore_ascii_case(&name))
                .cloned();
            match found {
                None => rep.skipped.push(format!("project {name:?} is not there")),
                Some(x) if !may_remove(&info, &src_project(&x)) => rep.skipped.push(format!(
                    "project {x:?} was not added by you; only the user can remove it"
                )),
                Some(x) => {
                    info.projects.retain(|y| y != &x);
                    info.sources.remove(&src_project(&x));
                    rep.applied.push(format!("removed project {x:?}"));
                }
            }
        }
        for name in &ann.add_projects {
            // A name an agent gives is shown like its tags: no links, nothing key-like.
            let name = crate::projects::check_name(&clean_text(
                name,
                "project name",
                crate::projects::MAX_NAME,
            )?)?;
            let name = self.project_name(&name).unwrap_or(name);
            let src = by.map(source);
            if projects::add_member(&mut info, &name, src.as_ref()) {
                rep.applied.push(format!("added project {name:?}"));
            } else if projects::in_project(&info, &name) {
                rep.skipped
                    .push(format!("project {name:?} is already there"));
            } else {
                return Err(projects::too_many(secret));
            }
        }

        let info = info.normalized()?;
        // Leaving a project also drops what was set up for this key in its
        // folders, as the app's × does.
        self.drop_left_projects(name, &old, &info);
        let rec = self.data.secrets.get_mut(name).expect("checked above");
        let changed = rec.meta.info != info;
        if changed {
            rec.meta.info = info;
            rec.meta.updated_at = t;
        }
        let meta = rec.meta.clone();
        if changed {
            self.save_or_undo(before)?;
        }
        Ok((meta, rep))
    }

    /// Delete a secret: it waits in Recently deleted for [`KEEP_SECS`],
    /// with the folders that used it, for [`Self::restore_deleted`].
    pub fn remove_secret(&mut self, name: &str) -> Result<()> {
        let record = self
            .data
            .secrets
            .remove(name)
            .ok_or_else(|| Error::SecretNotFound(name.to_string()))?;
        // A folder must not go on naming a secret that is gone (or one added
        // later under the same name).
        let mut used = Vec::new();
        for (folder, vars) in self.data.bindings.iter_mut() {
            vars.retain(|var, b| {
                if b.secret == name {
                    used.push((folder.clone(), var.clone(), b.clone()));
                }
                b.secret != name
            });
        }
        self.data.deleted.push(history::DeletedSecret {
            id: history::new_id("del"),
            record,
            deleted_at: now(),
            bindings: used,
            earlier: self.data.earlier.remove(name).unwrap_or_default(),
        });
        self.data.bindings.retain(|_, v| !v.is_empty());
        // Nor may an agent keep an approval for it, or a token: either would
        // reach a secret added later under this name (by anyone, unasked).
        self.data.approvals.retain(|a| {
            !a.secrets.iter().any(|s| s == name) && !a.swap.values().any(|s| s == name)
        });
        for t in self.data.tokens.values_mut() {
            t.scopes.retain(|s| s != name);
            t.aliases.retain(|_, given| given != name);
        }
        self.data.tokens.retain(|_, t| !t.scopes.is_empty());
        self.save()
    }

    /// All secrets with values, for [`crate::backup::seal`].
    pub fn export_secrets(&self) -> Vec<SecretRecord> {
        self.data.secrets.values().cloned().collect()
    }

    pub fn last_backup_at(&self) -> Option<u64> {
        self.data.last_backup_at
    }

    /// Secrets created or changed since the last backup (all, if never backed up).
    pub fn changed_since_backup(&self) -> usize {
        match self.data.last_backup_at {
            None => self.data.secrets.len(),
            Some(t) => self
                .data
                .secrets
                .values()
                .filter(|r| r.meta.updated_at >= t)
                .count(),
        }
    }

    /// The app's settings, with anything outside the choices replaced by the default.
    pub fn settings(&self) -> Settings {
        self.data.settings.clone().normalized()
    }

    pub fn saved_approvals(&self, t: u64) -> Vec<SavedApproval> {
        self.data
            .approvals
            .iter()
            .filter(|a| a.live(t))
            .cloned()
            .collect()
    }

    /// Replace the kept approvals with the daemon's list after a change.
    pub fn set_saved_approvals(&mut self, list: Vec<SavedApproval>) -> Result<()> {
        if self.data.approvals == list && !self.unsaved() {
            return Ok(());
        }
        self.data.approvals = list;
        self.save()
    }

    pub fn set_settings(&mut self, settings: Settings) -> Result<()> {
        let before = self.data.clone();
        settings.validate()?;
        self.data.settings = settings;
        self.save_or_undo(before)
    }

    pub fn mark_backed_up(&mut self, at: u64) -> Result<()> {
        let before = self.data.clone();
        // A change counts from `updated_at >= last_backup_at`, in whole
        // seconds: one past the backup's own second, whose saves the backup
        // most likely holds.
        self.data.last_backup_at = Some(at.saturating_add(1));
        self.save_or_undo(before)
    }

    /// Validate `records` and work out what importing them would do.
    pub fn plan_import(&self, records: &[SecretRecord], overwrite: bool) -> Result<ImportReport> {
        let mut report = ImportReport::default();
        let mut seen = std::collections::BTreeSet::new();
        for r in records {
            validate_name(&r.meta.name)?;
            let info = imported_info(&r.meta.info)?;
            let kind = r.meta.kind.clone().kept();
            if r.value.is_empty() {
                return Err(Error::InvalidConfig(format!(
                    "{:?} has an empty value",
                    r.meta.name
                )));
            }
            if !seen.insert(r.meta.name.clone()) {
                return Err(Error::InvalidConfig(format!(
                    "{:?} appears twice in the backup",
                    r.meta.name
                )));
            }
            match self.data.secrets.get(&r.meta.name) {
                None => report.added.push(r.meta.name.clone()),
                Some(cur)
                    if cur.value == r.value && cur.meta.kind == kind && cur.meta.info == info =>
                {
                    report.skipped.push(r.meta.name.clone())
                }
                Some(_) if overwrite => report.updated.push(r.meta.name.clone()),
                Some(_) => report.skipped.push(r.meta.name.clone()),
            }
        }
        Ok(report)
    }

    /// Apply an import planned with [`Vault::plan_import`] (re-validated here).
    /// Places from a backup made before projects become projects and a note,
    /// as in [`Vault::migrate_projects`].
    pub fn import(
        &mut self,
        records: Vec<SecretRecord>,
        overwrite: bool,
        home: Option<&str>,
    ) -> Result<ImportReport> {
        let before = self.data.clone();
        let report = self.plan_import(&records, overwrite)?;
        for mut r in records {
            let n = r.meta.name.clone();
            if report.added.contains(&n) || report.updated.contains(&n) {
                self.canonical_projects(&mut r.meta.info);
                r.meta.info = imported_info(&r.meta.info)?;
                r.meta.kind = r.meta.kind.kept();
                // Bindings live in the vault, not in records.
                r.meta.used_as.clear();
                self.data.secrets.insert(n.clone(), r);
                self.migrate_places(&n, home);
            }
        }
        if !report.added.is_empty() || !report.updated.is_empty() {
            self.save_or_undo(before)?;
        }
        Ok(report)
    }

    pub fn issue_token(&mut self, spec: NewToken) -> Result<IssuedToken> {
        let NewToken {
            label,
            scopes,
            ttl_secs,
            rules,
            ends_on_lock,
            agent,
            ends_with,
            aliases,
        } = spec;
        let before = self.data.clone();
        self.validate_scopes(&scopes)?;
        if let Some(given) = aliases.values().find(|g| !scopes.contains(g)) {
            return Err(Error::InvalidConfig(format!(
                "{given} is given in place of another key but is not one of the token's keys"
            )));
        }
        crate::rules::validate_rules(&rules, &scopes)?;
        let token = Zeroizing::new(format!(
            "{TOKEN_PREFIX}{}",
            B64URL.encode(crypto::random_bytes::<32>())
        ));
        let id = format!("tok_{}", hex::encode(crypto::random_bytes::<4>()));
        let t = now();
        let record = TokenRecord {
            id: id.clone(),
            label,
            hash: hash_token(&token),
            scopes,
            created_at: t,
            expires_at: ttl_secs.map(|s| t.saturating_add(s)),
            rules,
            ends_on_lock,
            agent,
            ends_with,
            aliases,
        };
        self.data.tokens.insert(id, record.clone());
        self.save_or_undo(before)?;
        Ok(IssuedToken { token, record })
    }

    /// Every scope must be `*` (every API key, later ones too) or an
    /// existing API key.
    pub fn validate_scopes(&self, scopes: &[String]) -> Result<()> {
        if scopes.is_empty() {
            return Err(Error::InvalidConfig(
                "a token needs at least one scope".into(),
            ));
        }
        for s in scopes {
            if s == "*" {
                continue;
            }
            validate_name(s)?;
            match self.data.secrets.get(s) {
                Some(r) if matches!(r.meta.kind, SecretKind::Api(_)) => {}
                Some(_) => {
                    return Err(Error::InvalidConfig(format!(
                        "{s:?} is an env secret; tokens only work for api secrets (use `gmgo run --env`)"
                    )))
                }
                None => return Err(Error::SecretNotFound(s.clone())),
            }
        }
        Ok(())
    }

    /// The variables a program reads key `name` from, through the proxy:
    /// those of the API gmgo knows at `host` (`OPENAI_API_KEY`), else the one
    /// a folder already uses the key under, else ones made from the key's name
    /// (`my-api` → `MY_API_KEY` and `MY_API_BASE_URL`).
    pub fn proxy_vars(&self, name: &str, host: Option<&str>) -> (String, String) {
        // A folder that already uses the key under a variable keeps getting it there.
        let bound = self
            .data
            .bindings
            .values()
            .flat_map(|vars| vars.iter())
            .find(|(_, b)| b.secret == name)
            .map(|(var, _)| var.clone());
        if let Some(p) = host.and_then(crate::presets::for_host) {
            return (
                bound.unwrap_or_else(|| p.key_env.to_string()),
                p.base_url_env.to_string(),
            );
        }
        let stem_of = |v: &str| {
            v.strip_suffix("_API_KEY")
                .or_else(|| v.strip_suffix("_KEY"))
                .unwrap_or(v)
                .to_string()
        };
        match bound {
            Some(var) => {
                let stem = stem_of(&var);
                (var, format!("{stem}_BASE_URL"))
            }
            None => {
                let base = crate::model::default_env_name(name);
                let key = if base.ends_with("KEY") {
                    base.clone()
                } else if base.ends_with("_API") {
                    format!("{base}_KEY")
                } else {
                    format!("{base}_API_KEY")
                };
                (key, format!("{}_BASE_URL", stem_of(&base)))
            }
        }
    }

    pub fn list_tokens(&self) -> Vec<TokenRecord> {
        self.data.tokens.values().cloned().collect()
    }

    pub fn revoke_token(&mut self, id: &str) -> Result<()> {
        self.data
            .tokens
            .remove(id)
            .ok_or_else(|| Error::TokenNotFound(id.to_string()))?;
        self.save()
    }

    /// Revoke every token issued to one agent program, with one save.
    /// Returns the ids revoked.
    pub fn revoke_agent_tokens(&mut self, agent: &str) -> Result<Vec<String>> {
        let ids: Vec<String> = self
            .data
            .tokens
            .iter()
            .filter(|(_, t)| t.agent.as_deref() == Some(agent))
            .map(|(id, _)| id.clone())
            .collect();
        if ids.is_empty() {
            return Ok(ids);
        }
        self.data.tokens.retain(|id, _| !ids.contains(id));
        self.save()?;
        Ok(ids)
    }

    /// Lock: revoke every token issued for a work session. Returns how many.
    pub fn revoke_session_tokens(&mut self) -> Result<usize> {
        let before = self.data.tokens.len();
        self.data.tokens.retain(|_, t| !t.ends_on_lock);
        let n = before - self.data.tokens.len();
        if n > 0 || self.unsaved() {
            self.save()?;
        }
        Ok(n)
    }

    pub fn prune_expired(&mut self) -> Result<usize> {
        let t = now();
        let before = self.data.tokens.len();
        self.data.tokens.retain(|_, r| !r.is_expired(t));
        let removed = before - self.data.tokens.len();
        if removed > 0 {
            self.save()?;
        }
        Ok(removed)
    }

    pub fn authorize(
        &self,
        token: &str,
        secret: &str,
    ) -> std::result::Result<&TokenRecord, TokenError> {
        if !looks_like_token(token) {
            return Err(TokenError::Unknown);
        }
        let h = hash_token(token);
        let rec = self
            .data
            .tokens
            .values()
            .find(|r| r.hash == h)
            .ok_or(TokenError::Unknown)?;
        if rec.is_expired(now()) {
            return Err(TokenError::Expired(rec.id.clone()));
        }
        if !rec.allows(rec.resolve(secret)) {
            return Err(TokenError::OutOfScope {
                id: rec.id.clone(),
                secret: secret.to_string(),
            });
        }
        Ok(rec)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ApiConfig;

    fn api() -> SecretKind {
        SecretKind::Api(ApiConfig::bare())
    }

    /// A token for `secret`.
    fn to(label: &str, secret: &str) -> NewToken {
        NewToken::new(label, vec![secret.into()])
    }

    fn v(s: &str) -> Zeroizing<String> {
        Zeroizing::new(s.to_string())
    }

    #[test]
    fn bindings_name_live_secrets_and_stay_out_of_records() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault =
            Vault::open_or_create(dir.path().join("vault.json"), MasterKey::generate()).unwrap();
        vault
            .put_secret("anthropic-acme", api(), v("sk-ant-x"), None)
            .unwrap();
        vault
            .put_secret("db", SecretKind::Env, v("pw"), None)
            .unwrap();

        assert!(vault
            .bind("/w/acme", "ANTHROPIC_API_KEY", "nope", None)
            .is_err());
        assert!(vault.bind("relative", "DB_PASSWORD", "db", None).is_err());
        vault
            .bind("/w/acme/", "ANTHROPIC_API_KEY", "anthropic-acme", None)
            .unwrap();
        vault
            .bind("/w/acme", "DATABASE_PASSWORD", "db", None)
            .unwrap();
        let r = vault.resolve("/w/acme/web", "ANTHROPIC_API_KEY").unwrap();
        assert_eq!(
            (r.folder.as_str(), r.binding.secret.as_str()),
            ("/w/acme", "anthropic-acme")
        );

        let listed = vault.list_secrets();
        let acme = listed.iter().find(|m| m.name == "anthropic-acme").unwrap();
        assert_eq!(acme.used_as.len(), 1);
        // Records, and so backups, never carry them.
        assert!(vault
            .export_secrets()
            .iter()
            .all(|r| r.meta.used_as.is_empty()));
        assert!(!serde_json::to_string(&vault.data.secrets)
            .unwrap()
            .contains("used_as"));

        // Deleting a secret drops what pointed at it.
        vault.remove_secret("db").unwrap();
        assert!(vault.resolve("/w/acme", "DATABASE_PASSWORD").is_none());
        vault.unbind("/w/acme", "ANTHROPIC_API_KEY").unwrap();
        assert!(vault.data.bindings.is_empty());
    }

    #[test]
    fn settings_are_kept_and_default_when_missing() {
        let bare: VaultData = serde_json::from_str(r#"{"secrets": {}, "tokens": {}}"#).unwrap();
        assert_eq!(bare.settings, Settings::default());

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.json");
        let key = MasterKey::generate();
        let mut vault = Vault::open_or_create(&path, key.clone()).unwrap();
        let mine = Settings {
            touch_id_secs: 300,
            end_sessions_on_screen_lock: true,
            ..Settings::default()
        };
        vault.set_settings(mine.clone()).unwrap();
        assert!(vault
            .set_settings(Settings {
                touch_id_secs: 1,
                ..Settings::default()
            })
            .is_err());
        drop(vault);
        assert_eq!(Vault::open_or_create(&path, key).unwrap().settings(), mine);
    }

    #[test]
    fn a_key_is_read_as_its_api_does_or_as_named_after_it() {
        let dir = tempfile::tempdir().unwrap();
        let vault =
            Vault::open_or_create(dir.path().join("vault.json"), MasterKey::generate()).unwrap();
        assert_eq!(
            vault.proxy_vars("work-key", Some("api.anthropic.com")),
            ("ANTHROPIC_API_KEY".into(), "ANTHROPIC_BASE_URL".into())
        );
        assert_eq!(
            vault.proxy_vars("my-api", Some("api.example.com")),
            ("MY_API_KEY".into(), "MY_API_BASE_URL".into())
        );
        assert_eq!(
            vault.proxy_vars("my-api", None),
            ("MY_API_KEY".into(), "MY_API_BASE_URL".into())
        );
    }

    #[test]
    fn agent_project_names_are_checked_and_leaving_drops_set_ups() {
        use crate::annotate::Annotation;
        let dir = tempfile::tempdir().unwrap();
        let mut vault =
            Vault::open_or_create(dir.path().join("vault.json"), MasterKey::generate()).unwrap();
        vault
            .put_secret("db", SecretKind::Env, v("pw"), None)
            .unwrap();
        let add = |names: &[&str]| Annotation {
            add_projects: names.iter().map(|n| n.to_string()).collect(),
            ..Default::default()
        };
        for bad in ["https://evil.example", "sk-ant-abcdefghijklmnopqrstuv"] {
            assert!(
                vault.annotate("db", &add(&[bad]), Some("claude")).is_err(),
                "{bad}"
            );
        }
        vault
            .annotate("db", &add(&["app"]), Some("claude"))
            .unwrap();
        let folder = dir.path().join("app");
        std::fs::create_dir(&folder).unwrap();
        let folder = folder.to_string_lossy().into_owned();
        vault.add_project_folder("app", &folder).unwrap();
        vault.bind(&folder, "DB_PASSWORD", "db", None).unwrap();
        let remove = Annotation {
            remove_projects: vec!["app".into()],
            ..Default::default()
        };
        vault.annotate("db", &remove, Some("claude")).unwrap();
        assert!(vault.binding_at(&folder, "DB_PASSWORD").is_none());
    }

    #[test]
    fn agents_add_and_fill_in_but_never_overwrite() {
        use crate::annotate::Annotation;
        let dir = tempfile::tempdir().unwrap();
        let mut vault =
            Vault::open_or_create(dir.path().join("vault.json"), MasterKey::generate()).unwrap();
        vault
            .put_secret("openai", api(), v("sk-proj-supersecretvalue"), None)
            .unwrap();
        let user_info = SecretInfo {
            account: Some("personal".into()),
            tags: vec!["llm".into()],
            projects: vec!["storefront".into()],
            ..Default::default()
        };
        vault.update_info("openai", user_info).unwrap();

        let ann = Annotation {
            account: Some("acme".into()),
            expires_at: Some(now() + 90 * 86_400),
            add_tags: vec!["Prod".into(), "llm".into()],
            add_projects: vec!["acme-api".into(), "Storefront".into()],
            ..Default::default()
        };
        let (meta, rep) = vault.annotate("openai", &ann, Some("claude")).unwrap();
        // The user's account stays; expiry was empty so it is filled in.
        assert_eq!(meta.info.account.as_deref(), Some("personal"));
        assert!(meta.info.expires_at.is_some());
        assert_eq!(meta.info.tags, vec!["llm", "prod"]);
        assert_eq!(meta.info.projects, vec!["storefront", "acme-api"]);
        assert_eq!(rep.applied.len(), 3, "{rep:?}");
        assert_eq!(rep.skipped.len(), 3, "{rep:?}");
        let by = |k: &str| meta.info.sources.get(k).map(|s| s.by.as_str());
        assert_eq!(by("expires_at"), Some("claude"));
        assert_eq!(by("tag:prod"), Some("claude"));
        assert_eq!(by("project:acme-api"), Some("claude"));
        assert_eq!(by("project:storefront"), None);
        assert_eq!(by("account"), None);

        // An agent can take back only what it added.
        let undo = Annotation {
            remove_tags: vec!["llm".into(), "prod".into()],
            remove_projects: vec!["storefront".into(), "ACME-API".into()],
            ..Default::default()
        };
        let (_, rep) = vault.annotate("openai", &undo, Some("codex")).unwrap();
        assert!(rep.applied.is_empty(), "{rep:?}");
        let (meta, rep) = vault.annotate("openai", &undo, Some("claude")).unwrap();
        assert_eq!(rep.applied.len(), 2, "{rep:?}");
        assert_eq!(meta.info.tags, vec!["llm"]);
        assert_eq!(meta.info.projects, vec!["storefront"]);

        // Never a value, never a link.
        for bad in [
            Annotation {
                account: Some("sk-proj-supersecretvalue".into()),
                ..Default::default()
            },
            Annotation {
                add_tags: vec!["ghp_0123456789abcdefABCDEF".into()],
                ..Default::default()
            },
            Annotation {
                account: Some("see https://evil.example".into()),
                ..Default::default()
            },
            Annotation {
                expires_at: Some(1),
                ..Default::default()
            },
        ] {
            assert!(
                vault.annotate("openai", &bad, Some("claude")).is_err(),
                "{bad:?}"
            );
        }

        // A user edit keeps the provenance of entries it leaves alone, drops
        // it for entries the user retyped, and ignores client-sent sources.
        vault
            .annotate(
                "openai",
                &Annotation {
                    add_projects: vec!["side-app".into()],
                    ..Default::default()
                },
                Some("claude"),
            )
            .unwrap();
        let mut edit = vault.secret("openai").unwrap().meta.info.clone();
        edit.expires_at = Some(now() + 30 * 86_400);
        edit.sources.insert(
            "project:storefront".into(),
            Source {
                by: "forged".into(),
                at: 0,
            },
        );
        let meta = vault.update_info("openai", edit).unwrap();
        assert!(!meta.info.sources.contains_key("expires_at"));
        assert_eq!(
            meta.info
                .sources
                .get("project:side-app")
                .map(|s| s.by.as_str()),
            Some("claude")
        );
        assert!(!meta.info.sources.contains_key("project:storefront"));
    }

    #[test]
    fn an_edit_keeps_the_old_places_whatever_it_sends() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault =
            Vault::open_or_create(dir.path().join("vault.json"), MasterKey::generate()).unwrap();
        vault
            .put_secret("db", SecretKind::Env, v("pw"), None)
            .unwrap();
        vault.data.secrets.get_mut("db").unwrap().meta.info.used_in =
            vec!["vercel: app (production)".into()];
        let sent = SecretInfo {
            note: Some("prod".into()),
            used_in: vec!["something new".into()],
            ..Default::default()
        };
        let meta = vault.update_info("db", sent.clone()).unwrap();
        assert_eq!(meta.info.used_in, vec!["vercel: app (production)"]);
        vault
            .put_secret("fresh", SecretKind::Env, v("pw"), Some(sent))
            .unwrap();
        assert!(vault.secret("fresh").unwrap().meta.info.used_in.is_empty());
    }

    #[test]
    fn imported_info_is_checked_and_not_credited() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault =
            Vault::open_or_create(dir.path().join("vault.json"), MasterKey::generate()).unwrap();
        let mut rec = SecretRecord {
            meta: SecretMeta {
                name: "db".into(),
                kind: SecretKind::Env,
                info: SecretInfo {
                    used_in: vec!["prod".into()],
                    ..Default::default()
                },
                created_at: 1,
                updated_at: 1,
                used_as: Vec::new(),
            },
            value: v("pw"),
        };
        rec.meta.info.sources.insert(
            "place:prod".into(),
            Source {
                by: "forged".into(),
                at: 0,
            },
        );
        let report = vault.import(vec![rec.clone()], false, None).unwrap();
        assert_eq!(report.added, vec!["db"]);
        assert!(vault.secret("db").unwrap().meta.info.sources.is_empty());

        rec.meta.name = "db2".into();
        rec.meta.info.note = Some("\u{1b}[2Kfake".into());
        assert!(vault.plan_import(&[rec], false).is_err());
    }

    #[test]
    fn persist_and_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let key = MasterKey::generate();
        let path = dir.path().join("vault.json");
        {
            let mut vault = Vault::open_or_create(&path, key.clone()).unwrap();
            assert_eq!(
                vault.put_secret("openai", api(), v("sk-1"), None).unwrap(),
                PutOutcome::Created
            );
            assert_eq!(
                vault.put_secret("openai", api(), v("sk-2"), None).unwrap(),
                PutOutcome::Updated
            );
            vault
                .put_secret(
                    "db",
                    SecretKind::Env,
                    v("pw"),
                    Some(SecretInfo {
                        note: Some("prod".into()),
                        ..Default::default()
                    }),
                )
                .unwrap();
        }
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(
            !raw.contains("sk-2") && !raw.contains("openai"),
            "vault file must be opaque"
        );

        let vault = Vault::open_or_create(&path, key).unwrap();
        assert_eq!(vault.secret("openai").unwrap().value.as_str(), "sk-2");
        assert_eq!(vault.list_secrets().len(), 2);

        assert!(Vault::open_or_create(&path, MasterKey::generate()).is_err());
    }

    #[test]
    fn info_kept_on_rotation_and_editable() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault =
            Vault::open_or_create(dir.path().join("v.json"), MasterKey::generate()).unwrap();
        let info = SecretInfo {
            account: Some("acme".into()),
            tags: vec!["work".into()],
            ..Default::default()
        };
        vault
            .put_secret("k", api(), v("old"), Some(info.clone()))
            .unwrap();
        vault.put_secret("k", api(), v("new"), None).unwrap();
        assert_eq!(
            vault.secret("k").unwrap().meta.info,
            info,
            "rotation keeps info"
        );
        assert_eq!(vault.secret("k").unwrap().value.as_str(), "new");

        let m = vault
            .update_info(
                "k",
                SecretInfo {
                    note: Some("rotated".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(m.info.note.as_deref(), Some("rotated"));
        assert_eq!(m.info.account, None);
        assert_eq!(vault.secret("k").unwrap().value.as_str(), "new");
        assert!(vault.update_info("missing", SecretInfo::default()).is_err());
    }

    #[test]
    fn backup_tracking_and_import() {
        let dir = tempfile::tempdir().unwrap();
        let mut a =
            Vault::open_or_create(dir.path().join("a.json"), MasterKey::generate()).unwrap();
        a.put_secret("one", SecretKind::Env, v("1"), None).unwrap();
        a.put_secret("two", api(), v("2"), None).unwrap();
        assert_eq!(a.changed_since_backup(), 2);
        a.mark_backed_up(now()).unwrap();
        assert_eq!(a.changed_since_backup(), 0);

        let exported = a.export_secrets();
        let mut b =
            Vault::open_or_create(dir.path().join("b.json"), MasterKey::generate()).unwrap();
        b.put_secret("two", api(), v("local"), None).unwrap();

        let plan = b.plan_import(&exported, false).unwrap();
        assert_eq!(plan.added, vec!["one".to_string()]);
        assert_eq!(plan.skipped, vec!["two".to_string()]);

        let r = b.import(exported.clone(), false, None).unwrap();
        assert_eq!(r.added.len(), 1);
        assert_eq!(b.secret("two").unwrap().value.as_str(), "local");

        let r = b.import(exported.clone(), true, None).unwrap();
        assert_eq!(r.updated, vec!["two".to_string()]);
        assert_eq!(b.secret("two").unwrap().value.as_str(), "2");
        assert_eq!(
            b.secret("one").unwrap().meta.created_at,
            exported[0].meta.created_at
        );

        // Identical secrets are not reported as updates.
        let r = b.import(exported.clone(), true, None).unwrap();
        assert!(r.added.is_empty() && r.updated.is_empty() && r.skipped.len() == 2);

        let mut bad = exported.clone();
        bad[0].meta.name = "../x".into();
        assert!(b.plan_import(&bad, true).is_err());
    }

    #[test]
    fn a_change_that_could_not_be_saved_is_not_kept() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.json");
        let key = MasterKey::generate();
        let mut vault = Vault::open_or_create(&path, key.clone()).unwrap();
        vault
            .put_secret("kept", SecretKind::Env, v("pw"), None)
            .unwrap();
        // A folder where the file goes: every save fails.
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir_all(path.join("x")).unwrap();
        assert!(vault
            .put_secret("lost", SecretKind::Env, v("pw"), None)
            .is_err());
        assert!(!vault.contains_secret("lost"));
        assert!(vault
            .update_info(
                "kept",
                SecretInfo {
                    note: Some("lost too".into()),
                    ..Default::default()
                }
            )
            .is_err());
        assert_eq!(vault.secret("kept").unwrap().meta.info.note, None);
        // Once saving works again, what failed does not come back with it.
        std::fs::remove_dir_all(&path).unwrap();
        vault.mark_backed_up(now()).unwrap();
        let reopened = Vault::open_or_create(&path, key).unwrap();
        assert!(reopened.contains_secret("kept") && !reopened.contains_secret("lost"));
    }

    #[test]
    fn deleting_a_secret_ends_its_tokens() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault =
            Vault::open_or_create(dir.path().join("v.json"), MasterKey::generate()).unwrap();
        for n in ["github", "openai"] {
            vault.put_secret(n, api(), v("sk-old"), None).unwrap();
        }
        let only = vault.issue_token(to("a", "github")).unwrap();
        let other = vault.issue_token(to("b", "openai")).unwrap();
        vault.remove_secret("github").unwrap();
        vault
            .put_secret("github", api(), v("sk-new"), None)
            .unwrap();
        assert_eq!(
            vault.authorize(&only.token, "github"),
            Err(TokenError::Unknown)
        );
        assert!(vault.authorize(&other.token, "openai").is_ok());
    }

    #[test]
    fn tokens() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault =
            Vault::open_or_create(dir.path().join("v.json"), MasterKey::generate()).unwrap();
        vault.put_secret("openai", api(), v("sk"), None).unwrap();
        vault.put_secret("other", api(), v("sk"), None).unwrap();
        vault
            .put_secret("db", SecretKind::Env, v("pw"), None)
            .unwrap();

        assert!(vault
            .issue_token(NewToken::new("x", vec!["db".into()]))
            .is_err());
        assert!(vault
            .issue_token(NewToken::new("x", vec!["missing".into()]))
            .is_err());
        assert!(vault.issue_token(NewToken::new("x", vec![])).is_err());

        let t = vault
            .issue_token(NewToken {
                ttl_secs: Some(3600),
                ..to("agent", "openai")
            })
            .unwrap();
        assert!(looks_like_token(&t.token));
        assert_eq!(t.token.len(), TOKEN_LEN);
        assert!(!serde_json::to_string(&vault.list_tokens())
            .unwrap()
            .contains(t.token.as_str()));

        assert_eq!(vault.authorize(&t.token, "openai").unwrap().id, t.record.id);
        assert!(matches!(
            vault.authorize(&t.token, "other"),
            Err(TokenError::OutOfScope { .. })
        ));
        assert_eq!(
            vault.authorize("gmgo_nope", "openai"),
            Err(TokenError::Unknown)
        );

        let star = vault
            .issue_token(NewToken::new("all", vec!["*".into()]))
            .unwrap();
        assert!(vault.authorize(&star.token, "other").is_ok());

        let expired = vault
            .issue_token(NewToken {
                ttl_secs: Some(0),
                ..to("old", "openai")
            })
            .unwrap();
        assert!(matches!(
            vault.authorize(&expired.token, "openai"),
            Err(TokenError::Expired(_))
        ));
        assert_eq!(vault.prune_expired().unwrap(), 1);

        vault.revoke_token(&t.record.id).unwrap();
        assert_eq!(
            vault.authorize(&t.token, "openai"),
            Err(TokenError::Unknown)
        );
    }
}
