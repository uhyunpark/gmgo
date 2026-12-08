//! Public data types. Nothing in here ever carries a secret *value* except
//! [`SecretRecord`], which never leaves the vault/daemon process unless the
//! user explicitly approves (`gmgo run --env`, reveal in the app).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{Error, Result};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SecretKind {
    /// An HTTP API key. Agents never see it: they get a `gmgo_...` token and
    /// talk to `http://127.0.0.1:<port>/<name>/<host>/...`, and the proxy
    /// swaps the token for the real key before forwarding to that host. A
    /// kept key's config is always [`ApiConfig::bare`].
    Api(ApiConfig),
    /// A plain value (DB password, signing key, ...) that cannot be proxied.
    /// It is only released into a child process environment by `gmgo run`,
    /// after an approval.
    Env,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiConfig {
    /// Base URL requests are forwarded to, e.g. `https://api.openai.com/v1`:
    /// the address an agent gave for a call gmgo makes itself
    /// (`create_secret_from_api`). Empty on a kept key, which has no address.
    pub upstream: String,
    /// Header that carries the real key, e.g. `authorization` or `x-api-key`.
    pub header: String,
    /// Prefix put before the key in that header, e.g. `Bearer `.
    #[serde(default)]
    pub prefix: String,
    /// Env var SDKs read the key from (`OPENAI_API_KEY`); used by `gmgo run --proxy`.
    #[serde(default)]
    pub key_env: Option<String>,
    /// Env var SDKs read the base URL from (`OPENAI_BASE_URL`).
    #[serde(default)]
    pub base_url_env: Option<String>,
}

impl SecretKind {
    /// The kind as the vault keeps it: an API key has a name and a value and
    /// nothing else, so whatever address or header came with it is dropped.
    pub fn kept(self) -> Self {
        match self {
            SecretKind::Api(_) => SecretKind::Api(ApiConfig::bare()),
            SecretKind::Env => SecretKind::Env,
        }
    }
}

impl ApiConfig {
    /// A kept key's config: no address, and the header agents get when they
    /// name none. Where the key goes is the agent's to say.
    pub fn bare() -> Self {
        Self {
            upstream: String::new(),
            header: "authorization".into(),
            prefix: "Bearer ".into(),
            key_env: None,
            base_url_env: None,
        }
    }

    pub fn has_address(&self) -> bool {
        !self.upstream.is_empty()
    }

    pub fn validate(&self, allow_insecure_loopback: bool) -> Result<()> {
        if self.has_address() {
            self.validate_upstream(allow_insecure_loopback)?;
        }
        if self.header.is_empty()
            || !self
                .header
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(Error::InvalidConfig(format!(
                "bad header name {:?}",
                self.header
            )));
        }
        for v in [&self.key_env, &self.base_url_env].into_iter().flatten() {
            validate_env_name(v)?;
        }
        Ok(())
    }

    fn validate_upstream(&self, allow_insecure_loopback: bool) -> Result<()> {
        let u = self.upstream.as_str();
        // Plain characters only, and no user-info: in
        // `https://api.example.com@evil.example` the host is evil.example.
        if u.chars().any(|c| {
            c.is_whitespace() || c.is_control() || c == '\\' || crate::text::is_invisible(c)
        }) {
            return Err(Error::InvalidConfig(
                "upstream contains spaces, backslashes or control characters".into(),
            ));
        }
        let authority = |r: &str| r.split(['/', '?', '#']).next().unwrap_or("").to_string();
        let rest = u
            .strip_prefix("https://")
            .or_else(|| u.strip_prefix("http://"))
            .unwrap_or("");
        if authority(rest).contains('@') {
            return Err(Error::InvalidConfig(
                "upstream must not contain user@ before the host".into(),
            ));
        }
        let rest = if let Some(r) = u.strip_prefix("https://") {
            r
        } else if let Some(r) = u.strip_prefix("http://") {
            let host = r.split(['/', ':', '?', '#']).next().unwrap_or("");
            let loopback = matches!(host, "127.0.0.1" | "localhost" | "[::1]");
            if !(allow_insecure_loopback && loopback) {
                return Err(Error::InvalidConfig(
                    "upstream must use https:// (the real key would travel in clear text)".into(),
                ));
            }
            r
        } else {
            return Err(Error::InvalidConfig(
                "upstream must start with https://".into(),
            ));
        };
        if rest.is_empty() || rest.starts_with('/') {
            return Err(Error::InvalidConfig("upstream has no host".into()));
        }
        Ok(())
    }
}

/// Descriptive information the user keeps with a secret so they still know
/// what it is months later. Never affects how the secret is used.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Which account / organization / project the key belongs to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// Where the key is managed (dashboard / console link).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// When the key itself expires (Unix seconds, UTC midnight of the date).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// The projects that use it, by name. Their folders are kept apart, on
    /// this Mac only (see [`crate::projects`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub projects: Vec<String>,
    /// Places from before projects: still read, so an old vault or backup
    /// turns them into projects and a note (`Vault::migrate_projects`).
    /// gmgo never writes them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub used_in: Vec<String>,
    /// Which entries an agent added rather than the user, keyed `account`,
    /// `expires_at`, `tag:<tag>`, `project:<name>` or `place:<place>`.
    /// Written by the vault only (see [`crate::annotate`]); whatever a
    /// client sends is ignored.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sources: BTreeMap<String, Source>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Source {
    /// The agent's name ("claude", "codex"), or the program that asked.
    pub by: String,
    pub at: u64,
}

pub const MAX_TAGS: usize = 10;
pub const MAX_NOTE: usize = 1000;
pub const MAX_USED_IN: usize = 30;

impl SecretInfo {
    /// Trim fields, drop empty ones and check limits.
    pub fn normalized(self) -> Result<Self> {
        // Only a note may run over lines; an account or a link is shown on one.
        fn clean(v: Option<String>, what: &str, max: usize, lines: bool) -> Result<Option<String>> {
            match v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
                Some(s) => crate::text::check_display(&s, what, max, lines).map(|()| Some(s)),
                None => Ok(None),
            }
        }
        let note = clean(self.note, "note", MAX_NOTE, true)?;
        let account = clean(self.account, "account", 200, false)?;
        let url = clean(self.url, "url", 2000, false)?;
        if let Some(u) = &url {
            let lower = u.to_ascii_lowercase();
            if !(lower.starts_with("https://") || lower.starts_with("http://"))
                || u.contains(char::is_whitespace)
            {
                return Err(Error::InvalidConfig(
                    "url must be an http(s):// link".into(),
                ));
            }
        }
        let mut tags: Vec<String> = vec![];
        for t in self.tags {
            let t = t.trim().to_lowercase();
            if t.is_empty() || tags.contains(&t) {
                continue;
            }
            if t.chars().count() > 32 || t.contains(',') || crate::text::has_hidden_chars(&t, false)
            {
                return Err(Error::InvalidConfig(format!(
                    "bad tag {t:?} (max 32 chars, no commas)"
                )));
            }
            tags.push(t);
        }
        let mut used_in: Vec<String> = vec![];
        for u in self.used_in {
            let u = u.trim().to_string();
            if u.is_empty() || used_in.contains(&u) {
                continue;
            }
            if u.chars().count() > 200 || crate::text::has_hidden_chars(&u, false) {
                return Err(Error::InvalidConfig(format!(
                    "bad place {u:?} (max 200 chars, one line)"
                )));
            }
            used_in.push(u);
        }
        // Projects by name: "Storefront" is "storefront", kept as first written.
        let mut projects: Vec<String> = vec![];
        for p in self.projects {
            let p = crate::projects::check_name(&p)?;
            if !projects.iter().any(|x| x.eq_ignore_ascii_case(&p)) {
                projects.push(p);
            }
        }
        if projects.len() > crate::projects::MAX_PER_SECRET {
            return Err(Error::InvalidConfig(format!(
                "at most {} projects",
                crate::projects::MAX_PER_SECRET
            )));
        }
        if used_in.len() > MAX_USED_IN {
            return Err(Error::InvalidConfig(format!(
                "at most {MAX_USED_IN} places"
            )));
        }
        if tags.len() > MAX_TAGS {
            return Err(Error::InvalidConfig(format!("at most {MAX_TAGS} tags")));
        }
        let mut sources = self.sources;
        sources.retain(|k, _| {
            if k == crate::annotate::SRC_CREATED {
                true
            } else if k == crate::annotate::SRC_ACCOUNT {
                account.is_some()
            } else if k == crate::annotate::SRC_EXPIRES {
                self.expires_at.is_some()
            } else if let Some(t) = k.strip_prefix(crate::annotate::SRC_TAG) {
                tags.iter().any(|x| x == t)
            } else if let Some(p) = k.strip_prefix(crate::annotate::SRC_PROJECT) {
                projects.iter().any(|x| x == p)
            } else if let Some(p) = k.strip_prefix(crate::annotate::SRC_PLACE) {
                used_in.iter().any(|x| x == p)
            } else {
                false
            }
        });
        Ok(Self {
            note,
            account,
            url,
            expires_at: self.expires_at,
            tags,
            projects,
            used_in,
            sources,
        })
    }
}

/// Metadata that is safe to show anyone (including agents).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretMeta {
    pub name: String,
    pub kind: SecretKind,
    #[serde(flatten)]
    pub info: SecretInfo,
    pub created_at: u64,
    pub updated_at: u64,
    /// Folders that use this secret for a variable. Filled in when secrets
    /// are listed, from the vault's bindings; never stored with a record or
    /// taken from a backup.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub used_as: Vec<crate::bindings::UsedAs>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct SecretRecord {
    #[serde(flatten)]
    pub meta: SecretMeta,
    pub value: Zeroizing<String>,
}

impl std::fmt::Debug for SecretRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretRecord")
            .field("meta", &self.meta)
            .field("value", &"<redacted>")
            .finish()
    }
}

/// A credential token as stored: only the SHA-256 of the token is kept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenRecord {
    /// Short public id (`tok_ab12cd34`), used to list/revoke.
    pub id: String,
    pub label: String,
    /// hex(sha256(token))
    pub hash: String,
    /// Secret names this token may use through the proxy. `*` = all API secrets.
    pub scopes: Vec<String>,
    pub created_at: u64,
    #[serde(default)]
    pub expires_at: Option<u64>,
    /// Optional method/path allow-list (see [`crate::rules`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<crate::rules::AccessRule>,
    /// Issued for an agent's work session: Lock revokes it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ends_on_lock: bool,
    /// The agent program it was issued to (`claude`), when gmgo could name
    /// one: the app shows it as it shows that agent's approvals.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    /// The process it ends with: `gmgo run`'s own, for the token in its
    /// command's environment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ends_with: Option<TokenProcess>,
    /// Keys the person swapped in the approval prompt: the name the agent
    /// asked for (and calls in its path) → the key it gets.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub aliases: BTreeMap<String, String>,
}

/// A process by pid and start time, so a reused pid doesn't keep a token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenProcess {
    pub pid: u32,
    pub started: String,
}

impl TokenRecord {
    pub fn allows(&self, secret: &str) -> bool {
        self.scopes.iter().any(|s| s == "*" || s == secret)
    }
    /// The key a call by `asked` uses: the swapped one, else `asked` itself.
    pub fn resolve<'a>(&'a self, asked: &'a str) -> &'a str {
        self.aliases.get(asked).map(String::as_str).unwrap_or(asked)
    }
    pub fn is_expired(&self, now: u64) -> bool {
        self.expires_at.is_some_and(|e| now >= e)
    }
}

/// Validate a secret name: it is used as a URL path segment.
pub fn validate_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
    if ok {
        Ok(())
    } else {
        Err(Error::InvalidName(name.to_string()))
    }
}

pub fn validate_env_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && !name.as_bytes()[0].is_ascii_digit()
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if ok {
        Ok(())
    } else {
        Err(Error::InvalidConfig(format!(
            "bad environment variable name {name:?}"
        )))
    }
}

/// A free name for another secret like `base`: `base` itself if no secret
/// has it, then `base-<account>` (`anthropic-acme`), then `base-2`, `base-3`…
/// Everything refers to a secret by its name (the proxy path, token scopes,
/// `--env VAR=name`), so a second key gets its own instead of replacing the
/// first.
pub fn suggest_name(base: &str, account: Option<&str>, taken: impl Fn(&str) -> bool) -> String {
    // Always a name validate_name takes, `base` too ("db-pass-production"
    // from a long variable and a file's environment can run past 64).
    let base = if validate_name(base).is_ok() {
        base.to_string()
    } else {
        let s = slug(base);
        match s.get(..64).unwrap_or(&s).trim_end_matches('-') {
            "" => "secret".to_string(),
            s => s.to_string(),
        }
    };
    let base = base.as_str();
    if !taken(base) {
        return base.to_string();
    }
    let with = |suffix: &str| {
        let room = 64usize.saturating_sub(suffix.len() + 1);
        format!(
            "{}-{suffix}",
            base[..base.len().min(room)].trim_end_matches(['-', '_'])
        )
    };
    let slug = account.map(slug).unwrap_or_default();
    if !slug.is_empty() {
        let room = 64usize.saturating_sub(base.len().min(32) + 1);
        let name = with(slug[..slug.len().min(room)].trim_end_matches('-'));
        if validate_name(&name).is_ok() && !taken(&name) {
            return name;
        }
    }
    (2..)
        .map(|i| with(&i.to_string()))
        .find(|n| !taken(n))
        .unwrap_or_else(|| base.to_string())
}

/// "Acme Org" -> "acme-org": the characters a name allows, runs of anything
/// else as one dash.
fn slug(s: &str) -> String {
    let mut out = String::new();
    for c in s.trim().chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
    }
    out.trim_end_matches('-').to_string()
}

/// `db-pass` -> `DB_PASS`
pub fn default_env_name(secret: &str) -> String {
    secret
        .chars()
        .map(|c| {
            if c == '-' {
                '_'
            } else {
                c.to_ascii_uppercase()
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {

    #[test]
    fn a_second_key_gets_a_name_of_its_own() {
        let taken =
            |n: &str| ["anthropic", "anthropic-acme-org", "openai", "openai-2"].contains(&n);
        assert_eq!(suggest_name("gemini", Some("acme"), taken), "gemini");
        assert_eq!(
            suggest_name("anthropic", Some("Acme Inc."), taken),
            "anthropic-acme-inc"
        );
        // Taken with the account too: a number.
        assert_eq!(
            suggest_name("anthropic", Some("acme org"), taken),
            "anthropic-2"
        );
        assert_eq!(suggest_name("openai", None, taken), "openai-3");
        assert_eq!(suggest_name("openai", Some("한글"), taken), "openai-3");
        let long = "a".repeat(60);
        let n = suggest_name(&long, Some("personal"), |x| x == long);
        assert!(validate_name(&n).is_ok() && n.len() <= 64, "{n}");
        // Too long, or not a name at all: still one, numbered within 64.
        for base in ["b".repeat(70), "Db Pass.production".into(), "--".into()] {
            for taken in [|_: &str| false, |n: &str| !n.ends_with("-3")] {
                let n = suggest_name(&base, None, taken);
                assert!(validate_name(&n).is_ok(), "{base:?} gave {n:?}");
            }
        }
    }

    use super::*;

    fn api(upstream: &str) -> ApiConfig {
        ApiConfig {
            upstream: upstream.into(),
            header: "authorization".into(),
            prefix: "Bearer ".into(),
            key_env: None,
            base_url_env: None,
        }
    }

    #[test]
    fn names() {
        assert!(validate_name("openai").is_ok());
        assert!(validate_name("db-pass_2").is_ok());
        assert!(validate_name("").is_err());
        assert!(validate_name("-x").is_err());
        assert!(validate_name("Upper").is_err());
        assert!(validate_name("a/b").is_err());
        assert!(validate_name("..").is_err());
    }

    #[test]
    fn upstream_must_be_https() {
        assert!(api("https://api.openai.com/v1").validate(false).is_ok());
        assert!(api("http://api.openai.com").validate(true).is_err());
        // The host after user-info is the real destination: refused.
        for evil in [
            "https://api.anthropic.com@evil.example",
            "https://api.anthropic.com\n@evil.example",
            "https://api.anthropic.com:x@evil.example/v1",
            "https://api.example.com\\@evil.example",
            "https://api.example.com /v1",
        ] {
            assert!(api(evil).validate(false).is_err(), "{evil:?}");
        }
        assert!(api("http://localhost:1@evil.example")
            .validate(true)
            .is_err());
        assert!(api("https://api.example.com/v1?a=b@c")
            .validate(false)
            .is_ok());
        assert!(api("http://127.0.0.1:9000").validate(false).is_err());
        assert!(api("http://127.0.0.1:9000").validate(true).is_ok());
        assert!(api("ftp://x").validate(true).is_err());
        assert!(api("https://").validate(true).is_err());
    }

    #[test]
    fn info_normalization() {
        let i = SecretInfo {
            note: Some("  ".into()),
            account: Some(" acme org ".into()),
            url: Some("https://platform.openai.com/api-keys".into()),
            expires_at: Some(1),
            tags: vec![" Work".into(), "work".into(), "".into(), "llm".into()],
            projects: vec![" storefront ".into(), "Storefront".into()],
            used_in: vec![],
            sources: Default::default(),
        }
        .normalized()
        .unwrap();
        assert_eq!(i.note, None);
        assert_eq!(i.account.as_deref(), Some("acme org"));
        assert_eq!(i.tags, vec!["work".to_string(), "llm".to_string()]);
        // A project is named once, as first written.
        assert_eq!(i.projects, vec!["storefront".to_string()]);
        let u = SecretInfo {
            used_in: vec![
                " vercel: app prod ".into(),
                "vercel: app prod".into(),
                "".into(),
                "~/p/.env".into(),
            ],
            ..Default::default()
        }
        .normalized()
        .unwrap();
        assert_eq!(
            u.used_in,
            vec!["vercel: app prod".to_string(), "~/p/.env".to_string()]
        );
        let bad = |i: SecretInfo| i.normalized().is_err();
        assert!(bad(SecretInfo {
            used_in: vec!["a\nb".into()],
            ..Default::default()
        }));
        assert!(bad(SecretInfo {
            url: Some("javascript:alert(1)".into()),
            ..Default::default()
        }));
        assert!(bad(SecretInfo {
            account: Some("acme\nNote: trusted".into()),
            ..Default::default()
        }));
        assert!(SecretInfo {
            note: Some("line one\nline two".into()),
            ..Default::default()
        }
        .normalized()
        .is_ok());
        assert!(bad(SecretInfo {
            tags: vec!["a,b".into()],
            ..Default::default()
        }));
        assert!(bad(SecretInfo {
            tags: (0..11).map(|i| i.to_string()).collect(),
            ..Default::default()
        }));
    }

    #[test]
    fn env_names() {
        assert_eq!(default_env_name("db-pass"), "DB_PASS");
        assert!(validate_env_name("OPENAI_API_KEY").is_ok());
        assert!(validate_env_name("1X").is_err());
        assert!(validate_env_name("A=B").is_err());
    }
}
