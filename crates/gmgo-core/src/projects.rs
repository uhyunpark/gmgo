//! Projects: what a secret is used for, by name ("storefront"). A secret
//! lists its projects by name, in its record and so in backups. The folders
//! a project lives in are kept apart, in this Mac's vault only, next to the
//! bindings: those, not the names, decide which key a folder gets.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::bindings::is_within;
use crate::{Error, Result};

pub const MAX_NAME: usize = 64;
/// Projects one secret can list.
pub const MAX_PER_SECRET: usize = 32;

/// What the vault keeps for a project on this Mac.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Project {
    /// The folders it lives in, links resolved.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub folders: Vec<String>,
}

/// A project as the app lists it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectView {
    pub name: String,
    pub folders: Vec<String>,
    /// Those of its folders that are no longer there.
    #[serde(default)]
    pub missing: Vec<String>,
    /// How many secrets list it.
    pub secrets: usize,
}

/// A project's name as kept: trimmed, one line, at most [`MAX_NAME`].
pub fn check_name(name: &str) -> Result<String> {
    let n = name.trim();
    if n.is_empty() {
        return Err(Error::InvalidConfig("a project needs a name".into()));
    }
    crate::text::check_display(n, "project name", MAX_NAME, false)?;
    Ok(n.to_string())
}

/// The home folder with links resolved, as folders that use a secret are
/// kept: a home reached through a link would hold none of them otherwise.
pub fn home() -> Option<String> {
    std::env::var("HOME")
        .ok()
        .filter(|h| !h.is_empty())
        .map(|h| crate::bindings::canonical_folder(Path::new(&h)))
}

/// The path a Used in entry from before projects names on this Mac, if it
/// names one.
pub fn local_path(place: &str, home: Option<&str>) -> Option<String> {
    match place.strip_prefix("~/") {
        Some(rest) => home.map(|h| format!("{}/{rest}", h.trim_end_matches('/'))),
        None if place.starts_with('/') => Some(place.to_string()),
        None => None,
    }
}

/// The project folder a folder belongs to: the nearest folder from it up
/// that holds a repository (`.git`), short of home; else the folder itself.
/// Home, what is above it and what is outside it are no project.
pub fn root_of(folder: &str, home: Option<&str>) -> Option<String> {
    let home = home
        .map(|h| h.trim_end_matches('/'))
        .filter(|h| !h.is_empty());
    match home {
        Some(h) if folder == h || !is_within(folder, h) => return None,
        None if folder == "/" => return None,
        _ => {}
    }
    let mut at = Path::new(folder);
    loop {
        if at.join(".git").exists() {
            return Some(at.to_string_lossy().into_owned());
        }
        match at.parent() {
            Some(up) if Some(up.to_string_lossy().as_ref()) != home && up != Path::new("/") => {
                at = up
            }
            _ => return Some(folder.to_string()),
        }
    }
}

/// The project folder for a folder the person chose to import from: that
/// folder itself, whatever is inside it. Home, what is above it and what is
/// outside it are no project.
pub fn chosen_root(folder: &str, home: Option<&str>) -> Option<String> {
    let home = home
        .map(|h| h.trim_end_matches('/'))
        .filter(|h| !h.is_empty());
    match home {
        Some(h) if folder == h || !is_within(folder, h) => None,
        None if folder == "/" => None,
        _ => Some(folder.to_string()),
    }
}

/// The folder a path is about: itself if it is a folder, else the folder its
/// file is in.
pub fn folder_of(path: &str) -> String {
    let p = Path::new(path);
    if p.is_dir() {
        return path.trim_end_matches('/').to_string();
    }
    p.parent()
        .map(|d| d.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_string())
}

pub fn base_name(folder: &str) -> String {
    folder
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or(folder)
        .to_string()
}

/// A name for a project living in `root`: its folder's name, or
/// `parent/name` when that is taken, or a number after it. Always one
/// [`check_name`] takes, whatever the folder is called.
pub fn suggest_name(root: &str, taken: impl Fn(&str) -> bool) -> String {
    let name = plain_name(&base_name(root), MAX_NAME);
    if !taken(&name) {
        return name;
    }
    let parent = Path::new(root)
        .parent()
        .map(|d| plain_name(&base_name(&d.to_string_lossy()), MAX_NAME))
        .unwrap_or_default();
    let both = format!("{parent}/{name}");
    if !parent.is_empty() && both.chars().count() <= MAX_NAME && !taken(&both) {
        return both;
    }
    (2..)
        .map(|i| {
            let n = format!("-{i}");
            format!("{}{n}", plain_name(&name, MAX_NAME - n.len()))
        })
        .find(|n| !taken(n))
        .expect("some number is free")
}

/// `s` without the characters a project name can't hold, at most `max`
/// characters, trimmed; "project" if nothing is left.
fn plain_name(s: &str, max: usize) -> String {
    let s: String = s
        .chars()
        .filter(|c| !c.is_control() && !crate::text::is_invisible(*c))
        .take(max)
        .collect();
    match s.trim() {
        "" => "project".into(),
        t => t.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_project_is_its_repository_named_by_folder() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().to_string_lossy().into_owned();
        for d in [
            "code/storefront/.git",
            "code/storefront/apps/web",
            "loose/app",
        ] {
            std::fs::create_dir_all(tmp.path().join(d)).unwrap();
        }
        let at = |p: &str| format!("{home}/{p}");
        let h = Some(home.as_str());
        assert_eq!(
            root_of(&at("code/storefront/apps/web"), h),
            Some(at("code/storefront"))
        );
        // No repository: the folder itself. Home and outside it: none.
        assert_eq!(root_of(&at("loose/app"), h), Some(at("loose/app")));
        assert_eq!(root_of(&home, h), None);
        assert_eq!(root_of("/etc/app", h), None);
        assert_eq!(
            local_path("~/code/x/.env", h).as_deref(),
            Some(at("code/x/.env").as_str())
        );
        assert_eq!(local_path("vercel: my-app (production)", h), None);
    }

    #[test]
    fn names_follow_the_folder_and_step_aside_when_taken() {
        let taken = |n: &str| ["api", "work/api"].contains(&n.to_lowercase().as_str());
        assert_eq!(suggest_name("/u/code/storefront", taken), "storefront");
        assert_eq!(suggest_name("/u/side/api", taken), "side/api");
        assert_eq!(suggest_name("/u/work/api", taken), "api-2");
        // Whatever the folder is called, the name is one check_name takes.
        let long = "x".repeat(MAX_NAME + 5);
        for root in [
            format!("/u/{long}"),
            "/u/a\u{202e}b\nc".to_string(),
            "/u/\u{200b}".to_string(),
        ] {
            for taken in [|_: &str| false, |n: &str| !n.ends_with("-2")] {
                let n = suggest_name(&root, taken);
                assert_eq!(check_name(&n).unwrap(), n, "{root:?}");
            }
        }
        assert!(check_name("  storefront ").is_ok());
        assert!(check_name("").is_err());
        assert!(check_name("a\nb").is_err());
        assert!(check_name(&"x".repeat(MAX_NAME + 1)).is_err());
    }
}
