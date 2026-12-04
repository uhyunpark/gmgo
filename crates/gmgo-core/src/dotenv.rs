//! Credential files in project folders (`.env`, `.env.local`, `.dev.vars`,
//! `.envrc`): find them, read their literal entries, and tell keys from
//! settings, for importing them into the vault.
//!
//! Values never appear in an error or a count; what can't be taken as
//! written (a multi-line or interpolated value, shell code) is skipped.

use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

/// Folders that hold dependencies, builds or caches, not a project's own files.
const SKIP_DIRS: &[&str] = &[
    "node_modules",
    ".git",
    "target",
    "dist",
    "build",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".turbo",
    ".vercel",
    ".wrangler",
    ".venv",
    "venv",
    "vendor",
    "__pycache__",
    ".cache",
    "coverage",
    "Library",
    ".Trash",
];
/// `.env.example` and friends hold placeholders for others to fill in.
const TEMPLATE_SUFFIXES: &[&str] = &["example", "sample", "template", "dist", "defaults"];

pub const MAX_DEPTH: usize = 8;
pub const MAX_FILES: usize = 300;
pub const MAX_DIRS: usize = 20_000;
pub const MAX_FILE_BYTES: u64 = 64 * 1024;

/// Whether a file with this name holds a project's own variables.
pub fn is_env_file(name: &str) -> bool {
    if name == ".dev.vars" || name == ".envrc" || name == ".env" {
        return true;
    }
    match name.strip_prefix(".env.") {
        Some(rest) => !rest
            .split('.')
            .any(|part| TEMPLATE_SUFFIXES.contains(&part)),
        None => false,
    }
}

/// The deployment a file is for (`.env.production` → `production`), or
/// `None` for the ones a developer runs with (`.env`, `.env.local`,
/// `.env.development`, `.dev.vars`, `.envrc`).
pub fn file_environment(name: &str) -> Option<String> {
    let rest = name.strip_prefix(".env.")?;
    let env = rest.split('.').next()?;
    match env {
        "local" | "development" | "dev" => None,
        "prod" | "production" => Some("production".into()),
        other => Some(other.to_string()),
    }
}

/// Credential files under `root`, without following symbolic links and
/// within the caps above, skipping dependency and build folders.
pub fn find_files(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    let mut dirs = 0;
    while let Some((dir, depth)) = stack.pop() {
        dirs += 1;
        if dirs > MAX_DIRS || out.len() >= MAX_FILES {
            break;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut subdirs = Vec::new();
        for e in entries.flatten() {
            // DirEntry::file_type doesn't follow links: a link is neither.
            let Ok(t) = e.file_type() else { continue };
            let name = e.file_name().to_string_lossy().into_owned();
            if t.is_dir() {
                if depth < MAX_DEPTH && !SKIP_DIRS.contains(&name.as_str()) {
                    subdirs.push(e.path());
                }
            } else if t.is_file()
                && is_env_file(&name)
                && e.metadata().is_ok_and(|m| m.len() <= MAX_FILE_BYTES)
            {
                out.push(e.path());
            }
        }
        subdirs.sort();
        stack.extend(subdirs.into_iter().rev().map(|d| (d, depth + 1)));
    }
    out.sort();
    out.truncate(MAX_FILES);
    out
}

pub struct Entry {
    pub var: String,
    pub value: Zeroizing<String>,
}

/// The literal `KEY=VALUE` entries of a file, and how many lines were
/// skipped because gmgo can't take them as written. `shell`: an `.envrc`,
/// which is a shell script, so only `export KEY=VALUE` lines count.
pub fn parse(text: &str, shell: bool) -> (Vec<Entry>, usize) {
    let mut out: Vec<Entry> = Vec::new();
    let mut skipped = 0;
    let mut open_quote: Option<char> = None;
    for raw in text.lines() {
        // The rest of a multi-line value: skip until its closing quote.
        if let Some(q) = open_quote {
            if raw.contains(q) {
                open_quote = None;
            }
            continue;
        }
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = match line.strip_prefix("export ") {
            Some(rest) => rest.trim_start(),
            None if shell => continue,
            None => line,
        };
        let Some((key, rest)) = line.split_once('=') else {
            skipped += 1;
            continue;
        };
        let key = key.trim();
        if crate::model::validate_env_name(key).is_err() {
            skipped += 1;
            continue;
        }
        let rest = rest.trim_start();
        let value = match rest.chars().next() {
            Some(q @ ('"' | '\'')) => match closing(&rest[1..], q) {
                Some(v) => v,
                None => {
                    open_quote = Some(q);
                    skipped += 1;
                    continue;
                }
            },
            _ => {
                let v = match rest.find(" #") {
                    Some(i) => &rest[..i],
                    None => rest,
                };
                v.trim().to_string()
            }
        };
        // Single quotes are literal; elsewhere these are filled in by a
        // loader or a shell, so the text isn't the value.
        let literal = rest.starts_with('\'');
        if !literal && (value.contains("${") || value.contains("$(") || value.contains('`')) {
            skipped += 1;
            continue;
        }
        if value.is_empty() {
            continue;
        }
        // A later line wins, as with dotenv.
        out.retain(|e| e.var != key);
        out.push(Entry {
            var: key.to_string(),
            value: Zeroizing::new(value),
        });
    }
    (out, skipped)
}

/// The text up to the closing `q`, with `\"`, `\\` and `\n` read in double
/// quotes; `None` if the quote doesn't close on this line.
fn closing(s: &str, q: char) -> Option<String> {
    let mut out = String::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match c {
            c if c == q => return Some(out),
            '\\' if q == '"' => match chars.next()? {
                'n' => out.push('\n'),
                other => out.push(other),
            },
            c => out.push(c),
        }
    }
    None
}

/// Prefixes of keys whose shape says what they are. Only for these does a
/// preview show the end of the value.
const KEY_PREFIXES: &[&str] = &[
    "sk-ant-",
    "sk-proj-",
    "sk-",
    "ghp_",
    "gho_",
    "github_pat_",
    "glpat-",
    "xoxb-",
    "xoxp-",
    "sk_live_",
    "sk_test_",
    "rk_live_",
    "AKIA",
    "AIza",
];

/// Words in a variable's name that mean its value is a credential.
const SECRET_WORDS: &[&str] = &[
    "KEY",
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "PWD",
    "PRIVATE",
    "CREDENTIAL",
    "AUTH",
    "SALT",
    "DSN",
];

/// Values that stand in for a real one.
fn placeholder(v: &str) -> bool {
    let l = v.to_ascii_lowercase();
    // A long random key holds short words by chance (a 1000-character token
    // has "xxx" in about one in thirty): those count only in short values.
    let short = l.len() < 40;
    l.len() < 6
        || l.chars().all(|c| c == l.chars().next().unwrap_or(' '))
        || l.contains("xxxxx")
        || [
            "changeme",
            "change_me",
            "your_",
            "your-",
            "<",
            "placeholder",
            "example",
            "...",
        ]
        .iter()
        .any(|p| l.contains(p))
        || (short && ["xxx", "todo"].iter().any(|p| l.contains(p)))
}

/// Prefixes of variables that frameworks build into the browser bundle.
const BROWSER_PREFIXES: &[&str] = &["VITE_", "REACT_APP_", "GATSBY_"];

/// Whether an entry looks like a credential to keep in gmgo rather than a
/// setting (`PORT`, `NODE_ENV`, a public URL).
pub fn looks_secret(var: &str, value: &str) -> bool {
    if placeholder(value) {
        return false;
    }
    if KEY_PREFIXES.iter().any(|p| value.starts_with(p)) {
        return true;
    }
    let name = var.to_ascii_uppercase();
    // NEXT_PUBLIC_…, VITE_…: shipped to browsers, so not a secret to keep.
    if name.contains("PUBLIC") || BROWSER_PREFIXES.iter().any(|p| name.starts_with(p)) {
        return false;
    }
    if value.parse::<f64>().is_ok() || matches!(value, "true" | "false") {
        return false;
    }
    // A URL is a credential when it carries one: scheme://user:pass@host.
    if let Some((_, rest)) = value.split_once("://") {
        let auth = rest.split(['/', '?', '#']).next().unwrap_or("");
        return auth.contains('@') && auth.split('@').next().is_some_and(|u| u.contains(':'));
    }
    name.split('_').any(|w| SECRET_WORDS.contains(&w))
}

/// How a value shows in the import list: a recognised key's prefix and last
/// four characters, anything else not at all.
pub fn preview(value: &str) -> String {
    match KEY_PREFIXES.iter().find(|p| value.starts_with(*p)) {
        Some(p) if value.len() >= 20 => {
            let tail: String = value
                .chars()
                .rev()
                .take(4)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            format!("{p}••••{tail}")
        }
        _ => "••••••••".into(),
    }
}

/// Whether a value has the shape of an API key (`sk-proj-…`, `ghp_…`):
/// the only thing an import goes by to call a value an API key rather than
/// a password. A variable's name decides nothing.
pub fn looks_like_api_key(value: &str) -> bool {
    value.len() >= 20 && KEY_PREFIXES.iter().any(|p| value.starts_with(p))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars(text: &str, shell: bool) -> (Vec<(String, String)>, usize) {
        let (e, skipped) = parse(text, shell);
        (
            e.into_iter()
                .map(|e| (e.var, e.value.to_string()))
                .collect(),
            skipped,
        )
    }

    #[test]
    fn literal_entries_only() {
        let text = r#"
# comment
export OPENAI_API_KEY=sk-proj-abc123def456ghi789
DB_PASSWORD="p@ss word" # trailing
SINGLE='it''s'
INLINE=value # comment
INTERP=${HOME}/x
CMD=$(cat secret)
MULTI="line one
line two"
AFTER=kept
EMPTY=
1BAD=x
not a line
DB_PASSWORD=second-wins
"#;
        let (v, skipped) = vars(text, false);
        let get = |k: &str| v.iter().find(|(n, _)| n == k).map(|(_, x)| x.as_str());
        assert_eq!(get("OPENAI_API_KEY"), Some("sk-proj-abc123def456ghi789"));
        assert_eq!(get("DB_PASSWORD"), Some("second-wins"));
        assert_eq!(get("INLINE"), Some("value"));
        assert_eq!(get("AFTER"), Some("kept"));
        for gone in ["INTERP", "CMD", "MULTI", "EMPTY", "1BAD"] {
            assert_eq!(get(gone), None, "{gone}");
        }
        // INTERP, CMD, MULTI, 1BAD, "not a line"; SINGLE closes early and stays.
        assert_eq!(skipped, 5);

        let (v, _) = vars("echo hi\nexport TOKEN=abcdef123456\nTOKEN2=x", true);
        assert_eq!(v, vec![("TOKEN".to_string(), "abcdef123456".to_string())]);
    }

    #[test]
    fn keys_are_told_from_settings() {
        assert!(looks_secret(
            "ANTHROPIC_API_KEY",
            "sk-ant-abcdefabcdefabcdef"
        ));
        assert!(looks_secret("WHATEVER", "ghp_abcdefabcdefabcdefabcd"));
        assert!(looks_secret("DB_PASSWORD", "hunter2hunter2"));
        assert!(looks_secret(
            "DATABASE_URL",
            "postgres://app:pw123456@db/app"
        ));
        assert!(!looks_secret("DATABASE_URL", "postgres://localhost/app"));
        assert!(!looks_secret("NEXT_PUBLIC_API_KEY", "pk_abcdefabcdef"));
        assert!(!looks_secret("PORT", "3000"));
        assert!(!looks_secret("API_KEY", "your-api-key-here"));
        assert!(!looks_secret("API_KEY", "xxxxxxxxxxxx"));
        assert!(!looks_secret("NODE_ENV", "development"));
        assert!(!looks_secret(
            "VITE_SUPABASE_ANON_KEY",
            "abcdefabcdef123456"
        ));
        assert!(!looks_secret("REACT_APP_MAPS_KEY", "abcdefabcdef123456"));
        // A long token is not a placeholder for holding "xxx" or "todo" by chance.
        let long = format!(
            "eyJhbGciOiJSUzI1NiJ9.{}XxXtoDo{}",
            "Ab1".repeat(200),
            "q9".repeat(100)
        );
        assert!(looks_secret("LEMONSQUEEZY_API_KEY", &long));
        assert!(!looks_secret("API_KEY", "sk-proj-xxx"));
        assert!(!looks_secret("API_KEY", &format!("sk-{}", "x".repeat(48))));
        assert_eq!(
            preview("sk-ant-api03-abcdefghijklmn4c1e"),
            "sk-ant-••••4c1e"
        );
        assert_eq!(preview("hunter2hunter2"), "••••••••");
    }

    #[test]
    fn an_api_key_by_its_shape_only() {
        assert!(looks_like_api_key("sk-proj-abcdefghijklmnop1234"));
        assert!(looks_like_api_key("ghp_abcdefghijklmnopqrstuvwxyz0123"));
        assert!(!looks_like_api_key("sk-short"));
        assert!(!looks_like_api_key("hunter2hunter2hunter2hunter2"));
    }

    #[test]
    fn files_are_found_without_following_links() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        for f in [
            "a/.env",
            "a/.env.local",
            "a/.env.example",
            "a/node_modules/x/.env",
            "b/web/.dev.vars",
            "b/.envrc",
            "b/.env.production",
        ] {
            let p = r.join(f);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, "K=v").unwrap();
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(r.join("a"), r.join("b/link")).unwrap();
        let found: Vec<String> = find_files(r)
            .iter()
            .map(|p| p.strip_prefix(r).unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            found,
            [
                "a/.env",
                "a/.env.local",
                "b/.env.production",
                "b/.envrc",
                "b/web/.dev.vars"
            ]
        );
        assert_eq!(
            file_environment(".env.production").as_deref(),
            Some("production")
        );
        assert_eq!(file_environment(".env.development.local"), None);
        assert_eq!(file_environment(".env"), None);
    }
}
