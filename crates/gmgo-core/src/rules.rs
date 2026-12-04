//! Per-token request rules: which HTTP methods and paths a token may use.
//!
//! A rule looks like `GET /repos/me/app/**` or `github:GET,POST /repos/me/**`
//! (the `secret:` prefix limits it to one of the token's secrets).
//!
//! * Paths are the API's own, as its docs show them (`/v1/chat/completions`):
//!   the path after the host a call names.
//! * `*` matches inside one path segment, `**` matches any number of segments.
//! * A secret with no rules that apply to it is unrestricted. Once any rule
//!   applies to a secret, requests to it must match one (default deny).
//! * The proxy checks the path *after* URL normalization, so `..` and
//!   encoded slashes cannot be used to step around a rule. Nor can path
//!   parameters (`/repos/me/..;/admin`, which some servers resolve upward):
//!   a path with `;` is refused where rules apply.

use serde::{Deserialize, Serialize};

use crate::model::validate_name;
use crate::{Error, Result};

pub const MAX_RULES: usize = 50;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessRule {
    /// Limit the rule to one secret; `None` = every secret the token can use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    /// Upper-case HTTP methods; empty = any method.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    /// Path pattern, starting with `/`.
    pub path: String,
}

impl std::fmt::Display for AccessRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(s) = &self.secret {
            write!(f, "{s}:")?;
        }
        if self.methods.is_empty() {
            write!(f, "*")?;
        } else {
            write!(f, "{}", self.methods.join(","))?;
        }
        write!(f, " {}", self.path)
    }
}

impl AccessRule {
    /// Parse `[secret:]METHODS PATH` or just `PATH`. METHODS is `GET`,
    /// `GET,POST` or `*`.
    pub fn parse(s: &str) -> Result<Self> {
        let s = s.trim();
        let bad = || {
            Error::InvalidConfig(format!(
                "bad rule {s:?}: use e.g. \"GET /repos/me/**\" or \"github:GET,POST /repos/**\""
            ))
        };
        let (head, path) = match s.split_once(char::is_whitespace) {
            Some((h, p)) => (Some(h), p.trim()),
            None => (None, s),
        };
        let (secret, methods) = match head {
            None => (None, vec![]),
            Some(h) => {
                let (secret, m) = match h.split_once(':') {
                    Some((sec, m)) => (Some(sec.to_string()), m),
                    None => (None, h),
                };
                let methods = if m == "*" || m.is_empty() {
                    vec![]
                } else {
                    m.split(',')
                        .map(|x| x.trim().to_ascii_uppercase())
                        .filter(|x| !x.is_empty())
                        .collect()
                };
                (secret, methods)
            }
        };
        if path.is_empty() {
            return Err(bad());
        }
        let rule = Self {
            secret,
            methods,
            path: path.to_string(),
        };
        rule.validate().map_err(|_| bad())?;
        Ok(rule)
    }

    pub fn validate(&self) -> Result<()> {
        if let Some(s) = &self.secret {
            validate_name(s)?;
        }
        for m in &self.methods {
            if m.is_empty() || m.len() > 16 || !m.bytes().all(|b| b.is_ascii_uppercase()) {
                return Err(Error::InvalidConfig(format!("bad HTTP method {m:?}")));
            }
        }
        let p = &self.path;
        if !p.starts_with('/') || p.len() > 512 || p.contains(['?', '#', ' ', '\t', '\n']) {
            return Err(Error::InvalidConfig(format!(
                "bad path pattern {p:?} (must start with /)"
            )));
        }
        if p.split('/').any(|seg| seg == "." || seg == "..") {
            return Err(Error::InvalidConfig(format!(
                "path pattern {p:?} may not contain . or .."
            )));
        }
        Ok(())
    }

    pub fn applies_to(&self, secret: &str) -> bool {
        self.secret.as_deref().is_none_or(|s| s == secret)
    }

    fn matches(&self, method: &str, path: &str) -> bool {
        (self.methods.is_empty() || self.methods.iter().any(|m| m.eq_ignore_ascii_case(method)))
            && path_matches(&self.path, path)
    }
}

/// Check every rule and that rules only name secrets the token can use.
pub fn validate_rules(rules: &[AccessRule], scopes: &[String]) -> Result<()> {
    if rules.len() > MAX_RULES {
        return Err(Error::InvalidConfig(format!(
            "at most {MAX_RULES} rules per token"
        )));
    }
    let star = scopes.iter().any(|s| s == "*");
    for r in rules {
        r.validate()?;
        if let Some(s) = &r.secret {
            if !star && !scopes.contains(s) {
                return Err(Error::InvalidConfig(format!(
                    "rule \"{r}\" names {s:?}, which is not one of the token's scopes"
                )));
            }
        }
    }
    Ok(())
}

/// Whether `rules` let a request through. `path` is relative to the base
/// path `base` (empty for a proxied call, whose path is the API's own);
/// `None` means it could not be expressed relative to the base (it escaped
/// it), which only passes when no rule applies.
pub fn permits(
    rules: &[AccessRule],
    secret: &str,
    method: &str,
    path: Option<&str>,
    base: &str,
) -> bool {
    let mut relevant = rules.iter().filter(|r| r.applies_to(secret)).peekable();
    if relevant.peek().is_none() {
        return true;
    }
    let Some(path) = path else { return false };
    let lower = path.to_ascii_lowercase();
    // Encoded separators could be decoded differently by the upstream, and
    // Java servers drop `;…` from a segment, so `..;` would step up a level
    // after the check.
    if lower.contains("%2f")
        || lower.contains("%5c")
        || path.contains('\\')
        || path.contains(';')
        || lower.contains("%3b")
    {
        return false;
    }
    let path = if path.is_empty() { "/" } else { path };
    let base = base.trim_end_matches('/');
    let full = format!("{base}{path}");
    relevant.any(|r| r.matches(method, path) || (!base.is_empty() && r.matches(method, &full)))
}

/// Whether any rule applies to `secret` (the proxy then needs a clean relative path).
pub fn has_rules_for(rules: &[AccessRule], secret: &str) -> bool {
    rules.iter().any(|r| r.applies_to(secret))
}

fn segment_matches(pat: &str, seg: &str) -> bool {
    // `*` within a segment: any run of characters.
    let parts: Vec<&str> = pat.split('*').collect();
    if parts.len() == 1 {
        return pat == seg;
    }
    let mut rest = seg;
    if !rest.starts_with(parts[0]) {
        return false;
    }
    rest = &rest[parts[0].len()..];
    let last = parts[parts.len() - 1];
    for mid in &parts[1..parts.len() - 1] {
        match rest.find(mid) {
            Some(i) => rest = &rest[i + mid.len()..],
            None => return false,
        }
    }
    rest.len() >= last.len() && rest.ends_with(last)
}

fn match_segments(pat: &[&str], path: &[&str]) -> bool {
    match pat.split_first() {
        None => path.is_empty(),
        Some((&"**", rest)) => (0..=path.len()).any(|i| match_segments(rest, &path[i..])),
        Some((p, rest)) => match path.split_first() {
            Some((s, prest)) => segment_matches(p, s) && match_segments(rest, prest),
            None => false,
        },
    }
}

pub fn path_matches(pattern: &str, path: &str) -> bool {
    let pat: Vec<&str> = pattern.trim_start_matches('/').split('/').collect();
    let p: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    // "/" splits into [""], so the root pattern only matches the root path.
    match_segments(&pat, &p)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(s: &str) -> AccessRule {
        AccessRule::parse(s).unwrap()
    }

    #[test]
    fn parsing_and_display() {
        assert_eq!(r("GET /a").methods, vec!["GET"]);
        assert_eq!(r("/a/**").methods, Vec::<String>::new());
        let x = r("github:get,post /repos/me/**");
        assert_eq!(x.secret.as_deref(), Some("github"));
        assert_eq!(x.methods, vec!["GET", "POST"]);
        assert_eq!(x.to_string(), "github:GET,POST /repos/me/**");
        assert_eq!(r("* /x").to_string(), "* /x");
        for bad in [
            "",
            "GET",
            "GET repos",
            "GET /a/../b",
            "G3T /a",
            "GET /a?b",
            "Bad Name:GET /a",
        ] {
            assert!(
                AccessRule::parse(bad).is_err(),
                "{bad:?} should be rejected"
            );
        }
    }

    #[test]
    fn globbing() {
        assert!(path_matches("/repos/me/**", "/repos/me"));
        assert!(path_matches("/repos/me/**", "/repos/me/app/issues/3"));
        assert!(!path_matches("/repos/me/**", "/repos/meow/app"));
        assert!(path_matches("/repos/*/app", "/repos/me/app"));
        assert!(!path_matches("/repos/*/app", "/repos/me/x/app"));
        assert!(path_matches("/v1/*-preview", "/v1/gpt-preview"));
        assert!(!path_matches("/v1/*-preview", "/v1/gpt-previewx"));
        assert!(path_matches("/**/comments", "/a/b/comments"));
        assert!(path_matches("/", "/"));
        assert!(!path_matches("/", "/x"));
        assert!(path_matches("/chat/completions", "/chat/completions"));
        assert!(!path_matches("/chat/completions", "/chat/completions/x"));
    }

    #[test]
    fn permits_default_allow_then_deny() {
        let rules = vec![
            r("github:GET /repos/me/**"),
            r("github:POST /repos/me/app/issues"),
        ];
        assert!(
            permits(&rules, "openai", "POST", Some("/anything"), ""),
            "no rule for openai"
        );
        assert!(permits(&rules, "github", "GET", Some("/repos/me/app"), ""));
        assert!(permits(
            &rules,
            "github",
            "POST",
            Some("/repos/me/app/issues"),
            ""
        ));
        assert!(!permits(
            &rules,
            "github",
            "DELETE",
            Some("/repos/me/app"),
            ""
        ));
        assert!(!permits(&rules, "github", "GET", Some("/user"), ""));
        assert!(
            !permits(&rules, "github", "GET", None, ""),
            "escaped base path"
        );
        assert!(!permits(
            &rules,
            "github",
            "GET",
            Some("/repos/me/x%2F..%2F..%2Fother"),
            ""
        ));
        for params in [
            "/repos/me/..;/..;/admin",
            "/repos/me/app;x=1",
            "/repos/me/%3B/x",
        ] {
            assert!(
                !permits(&rules, "github", "GET", Some(params), ""),
                "{params}"
            );
        }
        assert!(
            permits(&[], "github", "GET", Some("/a;b"), ""),
            "no rules apply"
        );
        assert!(permits(&[], "github", "GET", None, ""));

        // The full path from the API's docs works as well as the relative one.
        let docs = vec![r("GET /v1/models"), r("POST /chat/completions")];
        assert!(permits(&docs, "openai", "GET", Some("/models"), "/v1"));
        assert!(permits(
            &docs,
            "openai",
            "POST",
            Some("/chat/completions"),
            "/v1/"
        ));
        assert!(!permits(&docs, "openai", "GET", Some("/models"), ""));
        assert!(!permits(&docs, "openai", "GET", None, "/v1"));

        let all = vec![r("GET /**")];
        assert!(permits(&all, "openai", "GET", Some("/models"), ""));
        assert!(!permits(&all, "openai", "POST", Some("/models"), ""));
    }

    #[test]
    fn rules_must_name_scoped_secrets() {
        let rules = vec![r("github:GET /x")];
        assert!(validate_rules(&rules, &["github".into()]).is_ok());
        assert!(validate_rules(&rules, &["*".into()]).is_ok());
        assert!(validate_rules(&rules, &["openai".into()]).is_err());
    }
}
