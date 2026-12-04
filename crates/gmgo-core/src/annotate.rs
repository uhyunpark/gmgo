//! Metadata an agent may add to a secret without the user's approval, and
//! the keys that record who added what.
//!
//! The rule is *add or fill in, never change*:
//!
//! * projects and tags can be added; an agent can take back only the ones
//!   it added itself;
//! * account and expiry can be filled in only while the user left them empty;
//! * the value, the type, the name, the "managed at" link and the note are
//!   never writable this way. A link or a note is text the user reads and
//!   clicks in the app, so it stays in the user's words; none of the fields
//!   above can change who can use a key.
//!
//! Every value is checked here: one line, short, no links, and nothing that
//! looks like a key. It is deliberately *not* compared with the stored
//! secret values: an error that depended on them would tell the agent
//! something about a value ("is the db password hunter2?"), and values stay
//! out of an agent's context. What an agent wrote is recorded
//! in [`crate::model::SecretInfo::sources`] so the app can mark it.

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

/// Additions an agent asks for. Everything is optional.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Annotation {
    /// Filled in only if the secret has no account yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// Filled in only if the secret has no expiry yet (Unix seconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub add_tags: Vec<String>,
    /// Only tags this agent added.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remove_tags: Vec<String>,
    /// Projects by name ("storefront"); a new name makes a project.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub add_projects: Vec<String>,
    /// Only projects this agent added.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remove_projects: Vec<String>,
}

impl Annotation {
    pub fn is_empty(&self) -> bool {
        self.account.is_none()
            && self.expires_at.is_none()
            && self.add_tags.is_empty()
            && self.remove_tags.is_empty()
            && self.add_projects.is_empty()
            && self.remove_projects.is_empty()
    }
}

/// What happened to each part of an [`Annotation`]: `skipped` explains why
/// (already set by the user, already there, not yours to remove).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnnotateReport {
    pub applied: Vec<String>,
    pub skipped: Vec<String>,
}

/// Keys of [`crate::model::SecretInfo::sources`].
pub const SRC_ACCOUNT: &str = "account";
/// The secret itself was added by an agent or script, not in the app.
pub const SRC_CREATED: &str = "created";
pub const SRC_EXPIRES: &str = "expires_at";
pub(crate) const SRC_TAG: &str = "tag:";
pub(crate) const SRC_PROJECT: &str = "project:";
/// A place from before projects: read only to carry its credit over.
pub(crate) const SRC_PLACE: &str = "place:";

pub fn src_tag(tag: &str) -> String {
    format!("{SRC_TAG}{tag}")
}

pub fn src_project(name: &str) -> String {
    format!("{SRC_PROJECT}{name}")
}

pub(crate) fn src_place(place: &str) -> String {
    format!("{SRC_PLACE}{place}")
}

/// One line of agent-supplied text: trimmed, inner whitespace collapsed,
/// at most `max` characters, no control characters, no links, nothing that
/// looks like a credential.
pub fn clean_text(s: &str, what: &str, max: usize) -> Result<String> {
    if crate::text::has_hidden_chars(s, false) {
        return Err(bad(format!(
            "{what} must be one line of plain text (no control or invisible characters)"
        )));
    }
    let s = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if s.is_empty() {
        return Err(bad(format!("{what} is empty")));
    }
    if s.chars().count() > max {
        return Err(bad(format!("{what} is longer than {max} characters")));
    }
    if s.contains("://") || s.to_ascii_lowercase().contains("www.") {
        return Err(bad(format!("{what} must not contain a link")));
    }
    if looks_like_key(&s) {
        return Err(bad(format!(
            "{what} looks like it contains a key or token; record where a secret is, never the secret"
        )));
    }
    Ok(s)
}

fn bad(msg: String) -> Error {
    Error::InvalidConfig(msg)
}

/// Heuristic: does any word look like an API key, token or private key?
/// (Unlike [`crate::dotenv::looks_secret`], which judges a variable's value
/// with its name, this looks at free text.)
pub fn looks_like_key(s: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "sk-",
        "sk_",
        "rk_",
        "pk_live",
        "ghp_",
        "gho_",
        "ghs_",
        "ghu_",
        "ghr_",
        "github_pat_",
        "glpat-",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxs-",
        "akia",
        "asia",
        "aiza",
        "gmgo_",
        "eyj",
        "npm_",
        "pypi-",
        "hf_",
        "shpat_",
        "sg.",
    ];
    if s.contains("-----BEGIN") || s.contains("PRIVATE KEY") {
        return true;
    }
    s.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                ':' | '/' | '(' | ')' | ',' | '=' | '"' | '\'' | '@' | ';'
            )
    })
    .any(|w| {
        let lower = w.to_ascii_lowercase();
        let known = w.len() >= 16 && PREFIXES.iter().any(|p| lower.starts_with(p));
        let tokenish = w
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '+' | '.'));
        let seps = w.chars().filter(|c| matches!(c, '-' | '_' | '.')).count();
        let mixed = w.len() >= 24
            && tokenish
            && seps <= 2
            && w.chars().any(|c| c.is_ascii_uppercase())
            && w.chars().any(|c| c.is_ascii_lowercase())
            && w.chars().any(|c| c.is_ascii_digit());
        let hex = w.len() >= 32
            && w.chars().all(|c| c.is_ascii_hexdigit())
            && w.chars().any(|c| c.is_ascii_digit())
            && w.chars().any(|c| c.is_ascii_alphabetic());
        known || mixed || hex
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_text_is_one_plain_line() {
        assert_eq!(
            clean_text("  acme   org ", "account", 100).unwrap(),
            "acme org"
        );
        for bad in [
            "",
            "two\nlines",
            "see https://evil.example",
            "www.evil.example",
            "sk-proj-abcdefghijklmnop1234",
            "read-only \u{202e}lla",
        ] {
            assert!(clean_text(bad, "tag", 100).is_err(), "{bad:?}");
        }
        assert!(clean_text("abcdef", "tag", 5).is_err());
    }

    #[test]
    fn secret_heuristics() {
        for s in [
            "sk-proj-abcdefghijklmnop1234",
            "ghp_0123456789abcdefABCDEF0123456789abcd",
            "AKIAIOSFODNN7EXAMPLE",
            "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9",
            "0123456789abcdef0123456789abcdef",
            "token=gmgo_aaaaaaaaaaaaaaaaaaaaaaaa",
            "-----BEGIN OPENSSH PRIVATE KEY-----",
        ] {
            assert!(looks_like_key(s), "{s} should look like a secret");
        }
        for s in [
            "vercel: my-app (production)",
            "GitHub Actions: acme/api",
            "~/projects/my-very-long-project-name-2024-final/.env",
            "acme-org",
            "Raspberry Pi in the living room",
            "skeleton-app",
        ] {
            assert!(!looks_like_key(s), "{s} should not look like a secret");
        }
    }
}
