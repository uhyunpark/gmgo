//! Local IPC protocol: one JSON [`Request`] per line in, one JSON
//! [`Response`] per line out, over a 0600 Unix socket (`~/.gmgo/gmgo.sock`).
//!
//! Requests marked *approval* below make the daemon ask the user (Touch ID
//! popup in the app) before doing anything.

use std::collections::BTreeMap;
use std::fmt;

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use zeroize::Zeroizing;

pub use crate::annotate::AnnotateReport;
use crate::annotate::Annotation;
use crate::audit::{AuditEntry, VerifyReport};
use crate::backup::BackupFile;
use crate::model::{SecretInfo, SecretKind, SecretMeta, TokenRecord};
use crate::rules::AccessRule;
use crate::vault::{ImportReport, PutOutcome};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    Status,
    /// Names and details only, never values.
    ListSecrets,
    /// Creating a new secret needs no approval; *overwriting* one does: it
    /// replaces the value and may change the secret's type, and the prompt
    /// shows both.
    PutSecret {
        name: String,
        kind: SecretKind,
        value: Zeroizing<String>,
        /// `None` keeps the existing info when overwriting (key rotation).
        #[serde(default)]
        info: Option<SecretInfo>,
    },
    /// Replace a secret's details (note, account, link, expiry, tags, projects).
    /// The app saves directly; any other caller needs approval for the changes.
    UpdateSecretInfo {
        name: String,
        info: SecretInfo,
    },
    /// Agent-safe additions to a secret's info (see [`crate::annotate`]):
    /// add projects and tags, fill in an empty account or expiry, take
    /// back what the same agent added. Metadata only, so no approval; the
    /// app marks who added each entry. Returns an [`AnnotateReport`].
    AnnotateSecret {
        name: String,
        annotation: Annotation,
    },
    /// *approval* – call an API with an API-key secret and store one field
    /// of the JSON answer as a new secret, so a key the call creates never
    /// reaches the requester. Returns a [`CreateFromApiResult`].
    CreateSecretFromApi(CreateFromApi),
    /// *approval*
    RemoveSecret {
        name: String,
    },
    /// *approval* – returns the plaintext value. `copy` only changes the
    /// wording of the prompt / audit entry ("copy to clipboard").
    Reveal {
        name: String,
        #[serde(default)]
        copy: bool,
    },
    /// *approval*
    IssueToken {
        label: String,
        scopes: Vec<String>,
        #[serde(default)]
        ttl_secs: Option<u64>,
        /// Optional method/path allow-list, see [`crate::rules`].
        #[serde(default)]
        rules: Vec<AccessRule>,
        /// The API the agent will call, only to put its base URL through
        /// gmgo in the returned variables. Each call names its own host;
        /// nothing is saved.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        address: Option<ApiAddress>,
    },
    ListTokens,
    /// Remembered approvals: "1 day" and "Always" ones, and "1 hour" ones
    /// tied to one agent process (metadata only).
    ListApprovals,
    /// Forget one remembered approval (only reduces access, no approval).
    RevokeApproval {
        id: String,
    },
    /// Agent requests nobody answered in time, waiting for the user.
    ListQueued,
    /// The user's answer to a queued request. Approving always asks for a
    /// fresh Touch ID; `remember_secs` must be one of the offered choices.
    ResolveQueued {
        id: String,
        approve: bool,
        #[serde(default)]
        remember_secs: Option<u64>,
    },
    /// End the work session: close the app's unlock window, forget all
    /// remembered approvals and unused queue approvals, revoke session tokens.
    Lock,
    /// *approval*, from the app only: until `secs` from now (one of
    /// [`ALLOW_ALL_CHOICES`]), every agent's proxy token and run is approved
    /// without asking. Reveal, copy and changes still ask.
    AllowAll {
        secs: u64,
    },
    /// End Allow all now: the tokens it gave end with it.
    EndAllowAll,
    /// What Allow all let through, kept until dismissed.
    AwayReport,
    DismissAwayReport,
    /// Revoking only reduces access, so no approval.
    RevokeToken {
        id: String,
    },
    /// From the app only: names that hold the same value, by group.
    ListSameValues,
    /// From the app only: secrets deleted in the last 30 days, newest first.
    ListDeleted,
    /// From the app only: put a deleted secret back.
    RestoreDeleted {
        id: String,
    },
    /// From the app only: remove a deleted secret for good.
    PurgeDeleted {
        id: String,
    },
    /// From the app only: when a secret's earlier values were replaced.
    ListEarlierValues {
        name: String,
    },
    /// *approval*, from the app only, as Reveal asks.
    RevealEarlierValue {
        name: String,
        id: String,
    },
    /// *approval*, from the app only: make an earlier value current again.
    RestoreEarlierValue {
        name: String,
        id: String,
    },
    /// End everything one agent program (`claude`) holds: its proxy tokens
    /// and its remembered approvals, in one go. Its waiting requests stay.
    EndAgentAccess {
        agent: String,
    },
    /// *approval* – resolve `env` secrets and/or mint a short-lived proxy
    /// token for the `proxy` keys, for `gmgo run`.
    PrepareRun {
        #[serde(default)]
        env: Vec<EnvBinding>,
        /// Env secrets the command reads from a file: `var` gets the file's path.
        #[serde(default)]
        files: Vec<EnvBinding>,
        #[serde(default)]
        proxy: Vec<String>,
        command: Vec<String>,
        #[serde(default)]
        ttl_secs: Option<u64>,
        /// Method/path allow-list for the run's proxy token.
        #[serde(default)]
        rules: Vec<AccessRule>,
        /// Where the command runs: an `env` entry with a variable and no
        /// secret takes the secret this folder uses for that variable.
        #[serde(default)]
        cwd: Option<String>,
        /// The API the command calls, only to put its base URL through gmgo
        /// in the command's variables. Nothing is saved.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        address: Option<ApiAddress>,
    },
    /// Record that `folder` (and the folders below it) uses `secret` as
    /// `$var`. Agents may add one only where none applies yet.
    Bind {
        folder: String,
        var: String,
        secret: String,
    },
    Unbind {
        folder: String,
        var: String,
    },
    /// What applies in `folder`: one entry per variable, nearest folder first.
    FolderBindings {
        folder: String,
    },
    /// Every project, its folders here and which of them are gone. Changing
    /// one is the app's alone: those are not requests.
    ListProjects,
    /// *approval* – returns all secrets sealed with `passphrase` (Argon2id).
    /// Values never leave the daemon unencrypted.
    ExportBackup {
        passphrase: Zeroizing<String>,
    },
    /// The client saved the backup file; clears the "not backed up" reminder.
    BackupWritten {
        created_at: u64,
    },
    /// *approval* – restore secrets from a backup. Existing secrets are
    /// kept unless `overwrite`.
    ImportBackup {
        backup: BackupFile,
        passphrase: Zeroizing<String>,
        #[serde(default)]
        overwrite: bool,
    },
    AuditTail {
        #[serde(default = "default_tail")]
        limit: usize,
        /// Only entries about this secret (its activity).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        secret: Option<String>,
        /// Only entries at or after this Unix time.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        since: Option<u64>,
    },
    /// When each secret was last used (proxied, injected, copied, revealed),
    /// and by whom. From the audit log; values are never involved.
    LastUsed,
    AuditVerify,
}

fn default_tail() -> usize {
    50
}

/// The most `keep` fields a [`CreateFromApi`] may return.
pub const MAX_KEEP: usize = 10;

/// What [`Request::CreateSecretFromApi`] calls and keeps.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CreateFromApi {
    pub name: String,
    /// Where the value is in the answer, as a dot path: `result.value`,
    /// `api_key.value`, `keys.0.secret`.
    pub field: String,
    #[serde(default)]
    pub store_as: StoreAs,
    /// The API-key secret that authenticates the call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    /// Where to send `via` for this call, which gmgo makes itself: a key
    /// has no address of its own. Nothing is saved on either key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<ApiAddress>,
    #[serde(default = "default_method")]
    pub method: String,
    /// Path (and query) after `via`'s base URL.
    #[serde(default)]
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<serde_json::Value>,
    /// Fields returned to the requester, such as the new key's id. Plain
    /// values only, and never one that holds the stored value.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keep: Vec<String>,
    /// Shown in the approval: why the requester makes the call.
    #[serde(default)]
    pub reason: String,
    /// Take `field` from an answer saved earlier (a password-type secret)
    /// instead of calling again: no call, no approval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_saved: Option<String>,
}

fn default_method() -> String {
    "POST".into()
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreAs {
    /// An API key used through the proxy.
    #[default]
    ApiKey,
    /// A password or other secret, handed to commands by `gmgo run`.
    Password,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CreateFromApiResult {
    pub name: String,
    /// The API's HTTP status; absent with `from_saved`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// The `keep` fields, by path.
    #[serde(default)]
    pub kept: BTreeMap<String, serde_json::Value>,
    /// Every field in the answer, by path, without values.
    #[serde(default)]
    pub fields: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvBinding {
    /// Environment variable to set in the child, e.g. `DB_PASSWORD`.
    pub var: String,
    /// Secret name, e.g. `db-pass`. Empty when `template` is set.
    #[serde(default)]
    pub secret: String,
    /// Text with `{name}` placeholders, e.g. `postgres://app:{db-pass}@host/db`.
    /// Building a connection string this way needs no `sh -c`, so the approval
    /// shows the program that runs rather than a line of shell.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<String>,
}

/// Longest template accepted: a connection string or URL, not a document.
pub const MAX_TEMPLATE_LEN: usize = 2048;

impl EnvBinding {
    /// The secrets this binding reads, without repeats.
    pub fn secrets(&self) -> Vec<String> {
        match &self.template {
            Some(t) => {
                let mut names: Vec<String> = Vec::new();
                for (_, name) in placeholders(t) {
                    if !names.iter().any(|n| n == name) {
                        names.push(name.to_string());
                    }
                }
                names
            }
            None => vec![self.secret.clone()],
        }
    }
}

/// Each `{name}` in `t` whose inside is a valid secret name, with its byte
/// range. Other braces (JSON, shell) are plain text.
fn placeholders(t: &str) -> Vec<(std::ops::Range<usize>, &str)> {
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(open) = t[i..].find('{').map(|o| i + o) {
        match t[open + 1..].find('}').map(|c| open + 1 + c) {
            Some(close) if crate::model::validate_name(&t[open + 1..close]).is_ok() => {
                out.push((open..close + 1, &t[open + 1..close]));
                i = close + 1;
            }
            _ => i = open + 1,
        }
    }
    out
}

/// `t` with each `{name}` replaced by `value(name)`; `None` if one is missing.
pub fn render_template<'a>(
    t: &str,
    value: impl Fn(&str) -> Option<&'a str>,
) -> Option<Zeroizing<String>> {
    let found = placeholders(t);
    let mut parts = Vec::with_capacity(found.len());
    for (range, name) in &found {
        parts.push((range.clone(), value(name)?));
    }
    // Sized up front so no partial copy of a value is left in a freed buffer.
    let len = t.len() + parts.iter().map(|(_, v)| v.len()).sum::<usize>();
    let mut out = Zeroizing::new(String::with_capacity(len));
    let mut at = 0;
    for (range, v) in parts {
        out.push_str(&t[at..range.start]);
        out.push_str(v);
        at = range.end;
    }
    out.push_str(&t[at..]);
    Some(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    Denied,
    /// Nobody answered; the request waits in the queue. Send it again later.
    Pending,
    NotFound,
    Invalid,
    Internal,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Response {
    Ok { result: serde_json::Value },
    Error { code: ErrorCode, message: String },
}

impl Response {
    pub fn ok<T: Serialize>(v: &T) -> Self {
        match serde_json::to_value(v) {
            Ok(result) => Response::Ok { result },
            Err(e) => Response::err(ErrorCode::Internal, e.to_string()),
        }
    }
    pub fn err(code: ErrorCode, message: impl Into<String>) -> Self {
        Response::Error {
            code,
            message: message.into(),
        }
    }
    pub fn into_result<T: DeserializeOwned>(self) -> Result<T, (ErrorCode, String)> {
        match self {
            Response::Ok { result } => {
                serde_json::from_value(result).map_err(|e| (ErrorCode::Internal, e.to_string()))
            }
            Response::Error { code, message } => Err((code, message)),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusInfo {
    pub version: String,
    pub proxy_url: String,
    pub keystore: String,
    pub approver: String,
    pub vault_path: String,
    pub secrets: usize,
    pub tokens: usize,
    #[serde(default)]
    pub last_backup_at: Option<u64>,
    /// Secrets created/changed since the last backup.
    #[serde(default)]
    pub unbacked_changes: usize,
    /// While set, copy/reveal in the app need no new Touch ID.
    #[serde(default)]
    pub unlocked_until: Option<u64>,
    #[serde(default)]
    pub remembered_approvals: usize,
    /// Secrets whose key expires within 14 days (or already expired).
    #[serde(default)]
    pub expiring_soon: usize,
    /// Agent requests waiting in the queue for the user.
    #[serde(default)]
    pub queued: usize,
    /// While set, Allow all is on until then.
    #[serde(default)]
    pub allow_all_until: Option<u64>,
    /// Requests Allow all let through, not yet dismissed.
    #[serde(default)]
    pub allowed_away: usize,
}

/// How long Allow all can be on: 1, 4 or 8 hours.
pub const ALLOW_ALL_CHOICES: &[u64] = &[3600, 4 * 3600, 8 * 3600];

/// One request Allow all let through.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AwayEntry {
    pub at: u64,
    /// The agent's name, or "a terminal or script".
    pub actor: String,
    pub action: String,
    /// The prompt's title it would have had ("Give db-prod to `npm run migrate`").
    pub title: String,
    pub secrets: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AwayReport {
    /// While Allow all is on, when it ends.
    pub until: Option<u64>,
    pub started_at: Option<u64>,
    pub ended_at: Option<u64>,
    pub allowed: Vec<AwayEntry>,
}

/// What [`Request::EndAgentAccess`] ended.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EndedAccess {
    pub tokens: usize,
    pub approvals: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LockReport {
    /// Remembered approvals and unused queue approvals.
    pub forgot: usize,
    /// Session tokens agents got for their work.
    pub revoked_tokens: usize,
    /// Allow all was on, and this ended it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ended_allow_all: bool,
    /// Why the vault could not record the Lock: it holds while gmgo runs,
    /// but what it ended comes back when gmgo restarts, unless a later Lock
    /// saves.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_saved: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PutSecretResult {
    pub outcome: PutOutcome,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevealResult {
    pub value: Zeroizing<String>,
}

/// An API's address as an agent gives it: where gmgo sends a call it makes
/// itself, or the base URL it puts through gmgo in a program's variables.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiAddress {
    /// Base URL, e.g. `https://api.example.com/v1`.
    pub upstream: String,
    /// The header that carries the key; `authorization` with `Bearer ` if
    /// absent, no prefix for any other.
    #[serde(default)]
    pub header: Option<String>,
}

impl ApiAddress {
    pub fn config(&self) -> crate::model::ApiConfig {
        let header = self
            .header
            .as_deref()
            .map(str::trim)
            .filter(|h| !h.is_empty())
            .unwrap_or("authorization")
            .to_ascii_lowercase();
        let prefix = if header == "authorization" {
            "Bearer "
        } else {
            ""
        };
        crate::model::ApiConfig {
            upstream: self.upstream.trim().trim_end_matches('/').to_string(),
            header,
            prefix: prefix.into(),
            key_env: None,
            base_url_env: None,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct IssueTokenResult {
    pub token: Zeroizing<String>,
    pub record: TokenRecord,
    /// Ready-to-export env vars, e.g. `OPENAI_API_KEY` / `OPENAI_BASE_URL`.
    pub env: BTreeMap<String, String>,
    /// Variables left out of `env` because more than one secret sets them
    /// (two keys of a `*` token, both read as `ANTHROPIC_API_KEY`), and why.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_left_out: Option<String>,
}

// Not derived: `env` repeats the token, as the key variable, in a plain
// String that `{:?}` would print. Only the variable names show.
impl fmt::Debug for IssueTokenResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            token,
            record,
            env,
            env_left_out,
        } = self;
        f.debug_struct("IssueTokenResult")
            .field("token", token)
            .field("record", record)
            .field("env", &env.keys().collect::<Vec<_>>())
            .field("env_left_out", env_left_out)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrepareRunResult {
    pub env: BTreeMap<String, Zeroizing<String>>,
    /// Values for `files`, by variable. The CLI serves each as a file.
    #[serde(default)]
    pub files: BTreeMap<String, Zeroizing<String>>,
    /// The values inside templated variables, so the CLI can mask a value
    /// that shows up on its own in the output.
    #[serde(default)]
    pub mask: Vec<Zeroizing<String>>,
    /// Token minted for the `proxy` keys; revoke it when the child exits.
    pub token_id: Option<String>,
    /// An agent asked. Its output is scrubbed even when it is a terminal:
    /// agents run commands in pseudo-terminals too.
    #[serde(default)]
    pub by_agent: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportBackupResult {
    pub backup: BackupFile,
}

pub type ImportBackupResult = ImportReport;
pub type ListSecretsResult = Vec<SecretMeta>;
pub type AuditTailResult = Vec<AuditEntry>;
pub type LastUsedResult = BTreeMap<String, LastUse>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastUse {
    pub at: u64,
    /// `proxy`, `run`, `copy` or `reveal`.
    pub how: String,
    /// The audit actor: a token label for proxy calls, else the requester.
    pub by: String,
}

impl LastUse {
    /// A use of `secret`s recorded by this audit event, if it is one.
    pub fn from_event(ev: &crate::audit::AuditEvent, at: u64) -> Option<Self> {
        let how = match (ev.action.as_str(), ev.outcome.as_str()) {
            ("proxy", o) if !o.is_empty() && o.bytes().all(|b| b.is_ascii_digit()) => "proxy",
            ("run.inject", "ok") => "run",
            ("secret.copy", "ok") => "copy",
            ("secret.reveal", "ok") => "reveal",
            _ => return None,
        };
        Some(Self {
            at,
            how: how.into(),
            by: ev.actor.clone().unwrap_or_default(),
        })
    }
}
pub type AuditVerifyResult = VerifyReport;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_format() {
        let r: Request = serde_json::from_str(r#"{"op":"reveal","name":"db"}"#).unwrap();
        assert!(matches!(r, Request::Reveal { name, copy: false } if name == "db"));
        let r: Request = serde_json::from_str(r#"{"op":"audit_tail"}"#).unwrap();
        assert!(matches!(
            r,
            Request::AuditTail {
                limit: 50,
                secret: None,
                since: None
            }
        ));
        let r: Request = serde_json::from_str(
            r#"{"op":"put_secret","name":"db","kind":{"type":"env"},"value":"x"}"#,
        )
        .unwrap();
        assert!(matches!(r, Request::PutSecret { .. }));
        let s = serde_json::to_string(&Response::err(ErrorCode::Denied, "no")).unwrap();
        assert_eq!(s, r#"{"status":"error","code":"denied","message":"no"}"#);
    }

    #[test]
    fn debug_hides_values_tokens_and_passphrases() {
        // Zeroizing's Debug hides what it holds (zeroize 1.9.1 and later);
        // this keeps a derived Debug from printing one again.
        const VALUE: &str = "dummy-value-7f3a9c";
        const PASS: &str = "dummy-passphrase-2b8e41";
        let secret = || Zeroizing::new(VALUE.to_string());
        let pass = || Zeroizing::new(PASS.to_string());
        let backup = crate::backup::seal(vec![], PASS, crate::backup::KdfParams::TESTING).unwrap();
        let token = IssueTokenResult {
            token: secret(),
            record: serde_json::from_value(serde_json::json!({
                "id": "tok_1", "label": "t", "hash": "h", "scopes": ["db"], "created_at": 1
            }))
            .unwrap(),
            env: [("DB_API_KEY".to_string(), VALUE.to_string())].into(),
            env_left_out: None,
        };
        let shown = [
            format!(
                "{:?}",
                Request::PutSecret {
                    name: "db".into(),
                    kind: SecretKind::Env,
                    value: secret(),
                    info: None,
                }
            ),
            format!("{:?}", Request::ExportBackup { passphrase: pass() }),
            format!(
                "{:?}",
                Request::ImportBackup {
                    backup,
                    passphrase: pass(),
                    overwrite: true,
                }
            ),
            format!("{:?}", RevealResult { value: secret() }),
            format!("{token:?}"),
            format!(
                "{:?}",
                PrepareRunResult {
                    env: [("DB_PASSWORD".to_string(), secret())].into(),
                    files: [("DB_KEY_FILE".to_string(), secret())].into(),
                    mask: vec![secret()],
                    token_id: None,
                    by_agent: false,
                }
            ),
        ];
        for s in &shown {
            assert!(!s.contains(VALUE) && !s.contains(PASS), "{s}");
        }
        // The rest still shows, so a log line says what was asked.
        assert!(shown[0].contains(r#"name: "db""#), "{}", shown[0]);
        assert!(shown[2].contains("overwrite: true"), "{}", shown[2]);
        assert!(shown[4].contains("DB_API_KEY"), "{}", shown[4]);
        assert!(shown[5].contains("DB_PASSWORD"), "{}", shown[5]);
    }

    #[test]
    fn templates() {
        let b = EnvBinding {
            var: "DATABASE_URL".into(),
            secret: String::new(),
            template: Some(
                r#"postgres://{db-user}:{db-pass}@h/{db-pass}?x={"a":1}&y={Not_A_Name}"#.into(),
            ),
        };
        assert_eq!(b.secrets(), vec!["db-user", "db-pass"]);
        let out = render_template(b.template.as_deref().unwrap(), |n| match n {
            "db-user" => Some("app"),
            "db-pass" => Some("p@ss"),
            _ => None,
        })
        .unwrap();
        assert_eq!(
            out.as_str(),
            r#"postgres://app:p@ss@h/p@ss?x={"a":1}&y={Not_A_Name}"#
        );
        assert!(render_template("{missing}", |_| None).is_none());
        assert_eq!(
            render_template("no braces", |_| None).unwrap().as_str(),
            "no braces"
        );
        let plain = EnvBinding {
            var: "PW".into(),
            secret: "db".into(),
            template: None,
        };
        assert_eq!(plain.secrets(), vec!["db"]);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BindResult {
    pub folder: String,
    pub var: String,
    pub secret: String,
    /// The secret this folder used as `var` before, if another.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaced: Option<String>,
}
