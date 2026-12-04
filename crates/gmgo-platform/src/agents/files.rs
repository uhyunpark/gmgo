//! Editing other programs' config files without losing what their owner wrote.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use jsonc_parser::cst::{CstInputValue, CstObject, CstRootNode};
use jsonc_parser::{JsonValue, ParseOptions};

/// The file a write should replace: the target of a symlink (dotfiles kept
/// in a repo are often linked in), or the path itself.
fn real_path(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

pub(crate) fn read(path: &Path) -> Result<Option<String>, String> {
    match fs::read_to_string(path) {
        Ok(s) => Ok(Some(s)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("cannot read {}: {e}", path.display())),
    }
}

/// Replace the file in one step, so the agent never reads half a file, and
/// keep its permissions (some of these files hold other servers' keys).
pub(crate) fn write(path: &Path, text: &str) -> Result<(), String> {
    let path = real_path(path);
    let fail = |e: std::io::Error| format!("cannot write {}: {e}", path.display());
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(fail)?;
    }
    let mode = fs::metadata(&path).ok().map(|m| m.permissions());
    let tmp = path.with_extension("gmgo-tmp");
    let mut f = fs::File::create(&tmp).map_err(fail)?;
    if let Some(mode) = mode {
        f.set_permissions(mode).map_err(fail)?;
    }
    f.write_all(text.as_bytes()).map_err(fail)?;
    f.sync_all().map_err(fail)?;
    fs::rename(&tmp, &path).map_err(fail)
}

fn options() -> ParseOptions {
    ParseOptions {
        allow_comments: true,
        allow_trailing_commas: true,
        allow_loose_object_property_names: false,
        ..ParseOptions::default()
    }
}

fn parse(text: &str, path: &Path) -> Result<CstRootNode, String> {
    CstRootNode::parse(text, &options()).map_err(|e| format!("cannot read {}: {e}", path.display()))
}

/// The command of the server `keys…/name`: `None` when there is no such
/// entry, an empty string when it has no command gmgo can read. opencode
/// spells it as a list whose first item is the program.
pub(crate) fn json_command(
    path: &Path,
    keys: &[&str],
    name: &str,
) -> Result<Option<String>, String> {
    let Some(text) = read(path)? else {
        return Ok(None);
    };
    let value = jsonc_parser::parse_to_value(&text, &options())
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let Some(JsonValue::Object(root)) = value else {
        return Ok(None);
    };
    let mut obj = &root;
    for k in keys {
        match obj.get_object(k) {
            Some(o) => obj = o,
            None => return Ok(None),
        }
    }
    let Some(entry) = obj.get(name) else {
        return Ok(None);
    };
    let command = match entry {
        JsonValue::Object(e) => match e.get("command") {
            Some(JsonValue::String(s)) => s.to_string(),
            Some(JsonValue::Array(a)) => match a.get(0) {
                Some(JsonValue::String(s)) => s.to_string(),
                _ => String::new(),
            },
            _ => String::new(),
        },
        _ => String::new(),
    };
    Ok(Some(command))
}

/// The object at `keys` under the root, if every step is an object.
fn find(root: &CstRootNode, keys: &[&str]) -> Option<CstObject> {
    let mut obj = root.object_value()?;
    for k in keys {
        obj = obj.object_value(k)?;
    }
    Some(obj)
}

/// Whether `keys…/name` exists in a JSON or JSONC file.
pub(crate) fn json_has(path: &Path, keys: &[&str], name: &str) -> Result<bool, String> {
    let Some(text) = read(path)? else {
        return Ok(false);
    };
    if text.trim().is_empty() {
        return Ok(false);
    }
    let root = parse(&text, path)?;
    Ok(find(&root, keys).is_some_and(|o| o.get(name).is_some()))
}

/// Set `keys…/name` to `value`, creating the file and the objects on the way.
/// Comments, formatting and every other entry stay as they were.
pub(crate) fn json_set(
    path: &Path,
    keys: &[&str],
    name: &str,
    value: CstInputValue,
) -> Result<(), String> {
    let text = read(path)?.unwrap_or_default();
    let text = if text.trim().is_empty() {
        "{}\n"
    } else {
        &text
    };
    let root = parse(text, path)?;
    let mut obj = root
        .object_value_or_create()
        .ok_or_else(|| format!("{} is not a JSON object", path.display()))?;
    for k in keys {
        obj = obj
            .object_value_or_create(k)
            .ok_or_else(|| format!("{} has \"{k}\" but it is not an object", path.display()))?;
    }
    match obj.get(name) {
        Some(prop) => prop.set_value(value),
        None => {
            obj.append(name, value);
        }
    }
    write(path, &root.to_string())
}

/// Remove `keys…/name`. A missing file or entry is not an error.
pub(crate) fn json_remove(path: &Path, keys: &[&str], name: &str) -> Result<(), String> {
    let Some(text) = read(path)? else {
        return Ok(());
    };
    let root = parse(&text, path)?;
    if let Some(prop) = find(&root, keys).and_then(|o| o.get(name)) {
        prop.remove();
        write(path, &root.to_string())?;
    }
    Ok(())
}

/// A `CstInputValue` from plain parts, for the entries gmgo writes.
pub(crate) fn object(fields: Vec<(&str, CstInputValue)>) -> CstInputValue {
    CstInputValue::Object(
        fields
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
    )
}

pub(crate) fn string(s: &str) -> CstInputValue {
    CstInputValue::String(s.to_string())
}

pub(crate) fn strings(items: &[&str]) -> CstInputValue {
    CstInputValue::Array(items.iter().map(|s| string(s)).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry() -> CstInputValue {
        object(vec![
            ("command", string("/bin/gmgo")),
            ("args", strings(&["mcp"])),
        ])
    }

    #[test]
    fn keeps_comments_and_other_entries() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("mcp.json");
        fs::write(
            &p,
            "{\n  // mine\n  \"theme\": \"dark\",\n  \"mcpServers\": {\n    \"other\": { \"command\": \"x\" }\n  }\n}\n",
        )
        .unwrap();
        assert!(!json_has(&p, &["mcpServers"], "gmgo").unwrap());
        json_set(&p, &["mcpServers"], "gmgo", entry()).unwrap();
        let text = fs::read_to_string(&p).unwrap();
        assert!(
            text.contains("// mine") && text.contains("\"other\""),
            "{text}"
        );
        assert!(text.find("theme").unwrap() < text.find("mcpServers").unwrap());
        assert!(json_has(&p, &["mcpServers"], "gmgo").unwrap());
        assert_eq!(
            json_command(&p, &["mcpServers"], "gmgo")
                .unwrap()
                .as_deref(),
            Some("/bin/gmgo")
        );
        assert_eq!(
            json_command(&p, &["mcpServers"], "other")
                .unwrap()
                .as_deref(),
            Some("x")
        );
        assert_eq!(json_command(&p, &["mcpServers"], "none").unwrap(), None);
        // Setting again replaces the entry instead of adding a second one.
        json_set(&p, &["mcpServers"], "gmgo", entry()).unwrap();
        assert_eq!(
            fs::read_to_string(&p).unwrap().matches("\"gmgo\"").count(),
            1
        );
        json_remove(&p, &["mcpServers"], "gmgo").unwrap();
        let text = fs::read_to_string(&p).unwrap();
        assert!(
            !text.contains("gmgo") && text.contains("\"other\""),
            "{text}"
        );
    }

    #[test]
    fn creates_the_file_and_the_path() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("sub/settings.json");
        json_set(&p, &["a", "b"], "gmgo", entry()).unwrap();
        assert!(json_has(&p, &["a", "b"], "gmgo").unwrap());
        json_remove(&dir.path().join("missing.json"), &["a"], "gmgo").unwrap();
    }

    #[test]
    fn keeps_permissions_and_symlinks() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real.json");
        fs::write(&real, "{}").unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.path().join("link.json");
        symlink(&real, &link).unwrap();
        json_set(&link, &["mcpServers"], "gmgo", entry()).unwrap();
        assert!(fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(fs::read_to_string(&real).unwrap().contains("gmgo"));
        let mode = fs::metadata(&real).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn refuses_what_it_cannot_parse() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("broken.json");
        fs::write(&p, "{ not json").unwrap();
        assert!(json_set(&p, &["mcpServers"], "gmgo", entry()).is_err());
        assert_eq!(fs::read_to_string(&p).unwrap(), "{ not json");
    }
}
