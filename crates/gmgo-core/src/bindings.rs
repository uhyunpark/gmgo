//! Which secret a folder uses for an environment variable. In that folder
//! and below, `gmgo run --env VAR` (no secret named) uses it, and agents
//! working there see it first. The nearest folder wins, so a project can
//! choose differently from the folder it sits in.
//!
//! Who may add or change one is the daemon's business; this module keeps
//! them and answers "which one applies here".

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::model::Source;
use crate::{Error, Result};

pub const MAX_FOLDER_LEN: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Binding {
    pub secret: String,
    /// The agent that recorded it; `None` for the user.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<Source>,
}

/// Folder → variable → binding.
pub type Bindings = BTreeMap<String, BTreeMap<String, Binding>>;

/// A binding as a secret's details and `gmgo use` show it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsedAs {
    pub folder: String,
    pub var: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<Source>,
}

/// The binding that applies to a variable in some folder, and the folder
/// it was recorded for (that one or one above it).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resolved {
    pub folder: String,
    pub var: String,
    #[serde(flatten)]
    pub binding: Binding,
}

/// A folder as bindings keep it: absolute, without a trailing slash or
/// `.`/`..` parts, and plain text (it is shown in approval prompts).
pub fn normalize_folder(folder: &str) -> Result<String> {
    let bad = |why: &str| Err(Error::InvalidConfig(format!("folder {folder:?} {why}")));
    if !folder.starts_with('/') {
        return bad("is not an absolute path");
    }
    if folder.len() > MAX_FOLDER_LEN {
        return bad(&format!("is longer than {MAX_FOLDER_LEN} bytes"));
    }
    crate::text::check_display(folder, "folder", MAX_FOLDER_LEN, false)?;
    let mut parts = Vec::new();
    for p in folder.split('/') {
        match p {
            "" | "." => {}
            ".." => return bad("has a .. part"),
            p => parts.push(p),
        }
    }
    Ok(format!("/{}", parts.join("/")))
}

/// `folder` itself, then each folder above it, up to `/`.
fn ancestors(folder: &str) -> impl Iterator<Item = &str> {
    let mut next = Some(folder);
    std::iter::from_fn(move || {
        let cur = next?;
        next = match cur.rfind('/') {
            Some(0) if cur.len() > 1 => Some("/"),
            Some(0) | None => None,
            Some(i) => Some(&cur[..i]),
        };
        Some(cur)
    })
}

/// Whether `inner` is `outer` or inside it (by path parts, so `/a/bc` is
/// not inside `/a/b`).
pub fn is_within(inner: &str, outer: &str) -> bool {
    ancestors(inner).any(|a| a == outer)
}

/// The binding for `var` that applies in `folder`: the nearest one from
/// `folder` up.
pub fn resolve(all: &Bindings, folder: &str, var: &str) -> Option<Resolved> {
    ancestors(folder).find_map(|f| {
        all.get(f).and_then(|vars| vars.get(var)).map(|b| Resolved {
            folder: f.to_string(),
            var: var.to_string(),
            binding: b.clone(),
        })
    })
}

/// Every variable with a binding that applies in `folder`, nearest first.
pub fn resolve_all(all: &Bindings, folder: &str) -> BTreeMap<String, Resolved> {
    let mut out = BTreeMap::new();
    for f in ancestors(folder) {
        for (var, b) in all.get(f).into_iter().flatten() {
            out.entry(var.clone()).or_insert_with(|| Resolved {
                folder: f.to_string(),
                var: var.clone(),
                binding: b.clone(),
            });
        }
    }
    out
}

/// A folder as the CLI, the MCP server and an import name it: with symbolic
/// links resolved, so `/tmp/app` and `/private/tmp/app` (macOS) are one, or as
/// given when it doesn't exist.
pub fn canonical_folder(dir: &std::path::Path) -> String {
    std::fs::canonicalize(dir)
        .unwrap_or_else(|_| dir.to_path_buf())
        .to_string_lossy()
        .into_owned()
}

/// `/Users/me/work/app` → `~/work/app`, for prompts and lists.
pub fn shown_folder(folder: &str, home: Option<&str>) -> String {
    match home {
        Some(h) if !h.is_empty() && h != "/" && is_within(folder, h) => {
            format!("~{}", &folder[h.trim_end_matches('/').len()..])
        }
        _ => folder.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b(secret: &str) -> Binding {
        Binding {
            secret: secret.into(),
            by: None,
        }
    }

    #[test]
    fn folders_are_kept_plain_and_absolute() {
        assert_eq!(normalize_folder("/a/b/").unwrap(), "/a/b");
        assert_eq!(normalize_folder("/a//./b").unwrap(), "/a/b");
        assert_eq!(normalize_folder("/").unwrap(), "/");
        for bad in ["a/b", "~/x", "/a/../etc", "/a/\u{202e}b"] {
            assert!(normalize_folder(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_nearest_folder_wins() {
        let mut all = Bindings::new();
        all.entry("/w".into())
            .or_default()
            .insert("ANTHROPIC_API_KEY".into(), b("anthropic"));
        all.entry("/w/acme".into())
            .or_default()
            .insert("ANTHROPIC_API_KEY".into(), b("anthropic-acme"));
        let at = |f: &str| resolve(&all, f, "ANTHROPIC_API_KEY").map(|r| r.binding.secret);
        assert_eq!(at("/w/acme/web").as_deref(), Some("anthropic-acme"));
        assert_eq!(at("/w/acme").as_deref(), Some("anthropic-acme"));
        assert_eq!(at("/w/acmeish").as_deref(), Some("anthropic"));
        assert_eq!(at("/other"), None);
        assert_eq!(
            resolve_all(&all, "/w/acme/web")["ANTHROPIC_API_KEY"].folder,
            "/w/acme"
        );
        assert!(is_within("/w/acme", "/w") && !is_within("/w2", "/w") && is_within("/x", "/"));
        assert_eq!(shown_folder("/Users/me/work", Some("/Users/me")), "~/work");
        assert_eq!(
            shown_folder("/Users/meme", Some("/Users/me")),
            "/Users/meme"
        );
    }
}
