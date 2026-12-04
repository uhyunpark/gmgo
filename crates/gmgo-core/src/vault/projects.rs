//! The vault's projects: names on secrets, folders on this Mac.
//!
//! Which key a folder gets is decided by its bindings alone; a project only
//! groups secrets for the person and says which bindings go with it. So
//! renaming, deleting and changing a project's folders are the user's (the
//! daemon offers them to the app only), and nothing attaches a folder to a
//! project on its name alone.

use std::collections::BTreeMap;
use std::path::Path;

use super::Vault;
use crate::annotate::{src_place, src_project};
use crate::bindings::{self, is_within};
use crate::model::{SecretInfo, Source, MAX_NOTE};
use crate::projects::{self as p, ProjectView};
use crate::{now, Error, Result};

impl Vault {
    /// A project's name as first written: "Storefront" finds "storefront".
    pub fn project_name(&self, name: &str) -> Option<String> {
        self.data
            .projects
            .keys()
            .find(|k| k.eq_ignore_ascii_case(name))
            .or_else(|| {
                self.data
                    .secrets
                    .values()
                    .flat_map(|r| &r.meta.info.projects)
                    .find(|k| k.eq_ignore_ascii_case(name))
            })
            .cloned()
    }

    /// Every project, A to Z: those with folders here and those a secret names.
    pub fn list_projects(&self) -> Vec<ProjectView> {
        let mut out: BTreeMap<String, ProjectView> = BTreeMap::new();
        for (name, proj) in &self.data.projects {
            out.insert(
                name.to_ascii_lowercase(),
                ProjectView {
                    name: name.clone(),
                    folders: proj.folders.clone(),
                    missing: proj
                        .folders
                        .iter()
                        .filter(|f| matches!(Path::new(f).try_exists(), Ok(false)))
                        .cloned()
                        .collect(),
                    secrets: 0,
                },
            );
        }
        for r in self.data.secrets.values() {
            for n in &r.meta.info.projects {
                out.entry(n.to_ascii_lowercase())
                    .or_insert_with(|| ProjectView {
                        name: n.clone(),
                        folders: vec![],
                        missing: vec![],
                        secrets: 0,
                    })
                    .secrets += 1;
            }
        }
        out.into_values().collect()
    }

    /// The project a folder is in: the one whose folder holding it is deepest.
    pub fn project_at(&self, folder: &str) -> Option<String> {
        self.data
            .projects
            .iter()
            .flat_map(|(n, p)| p.folders.iter().map(move |f| (n, f)))
            .filter(|(_, f)| is_within(folder, f))
            .max_by_key(|(_, f)| f.len())
            .map(|(n, _)| n.clone())
    }

    /// The name a new project living in `root` would get here.
    pub fn suggest_project_name(&self, root: &str) -> String {
        if let Some(n) = self.project_at(root) {
            return n;
        }
        p::suggest_name(root, |n| self.project_name(n).is_some())
    }

    /// After `folder` was set up to use `secret`: the secret is in the
    /// folder's project, one made for the folder's repository if none holds
    /// it. A name already taken is never joined: the new project steps aside.
    pub fn join_project_at(
        &mut self,
        folder: &str,
        secret: &str,
        home: Option<&str>,
        by: Option<Source>,
    ) -> Result<Option<String>> {
        let before = self.data.clone();
        let name = self.join_project_unsaved(folder, secret, home, by.as_ref());
        if name.is_some() {
            self.save_or_undo(before)?;
        }
        Ok(name)
    }

    /// [`Self::join_project_at`] for a folder an agent or a script set up:
    /// the secret joins the project that already holds the folder, if one
    /// does. Making a project, and so choosing its folder, is the user's.
    pub fn join_existing_project_at(
        &mut self,
        folder: &str,
        secret: &str,
        by: Option<Source>,
    ) -> Result<Option<String>> {
        let before = self.data.clone();
        let Some(name) = self.project_at(folder) else {
            return Ok(None);
        };
        let rec = self
            .data
            .secrets
            .get_mut(secret)
            .ok_or_else(|| Error::SecretNotFound(secret.to_string()))?;
        if add_member(&mut rec.meta.info, &name, by.as_ref()) {
            rec.meta.updated_at = now();
            self.save_or_undo(before)?;
        }
        Ok(Some(name))
    }

    fn join_project_unsaved(
        &mut self,
        folder: &str,
        secret: &str,
        home: Option<&str>,
        by: Option<&Source>,
    ) -> Option<String> {
        // Checked first: otherwise a project made for a secret that is gone
        // would stay.
        if !self.data.secrets.contains_key(secret) {
            return None;
        }
        let name = match self.project_at(folder) {
            Some(n) => n,
            None => self.new_project_at(p::root_of(folder, home)?),
        };
        let rec = self.data.secrets.get_mut(secret)?;
        if add_member(&mut rec.meta.info, &name, by) {
            rec.meta.updated_at = now();
        }
        Some(name)
    }

    /// Put `secret` in project `name` (spelled as the vault already does),
    /// crediting `by`; false if it was in it.
    pub fn add_to_project(&mut self, secret: &str, name: &str, by: Option<Source>) -> Result<bool> {
        let before = self.data.clone();
        let name = self.canonical_or_new(name)?;
        let rec = self
            .data
            .secrets
            .get_mut(secret)
            .ok_or_else(|| Error::SecretNotFound(secret.to_string()))?;
        let full = rec.meta.info.projects.len() >= p::MAX_PER_SECRET;
        if !add_member(&mut rec.meta.info, &name, by.as_ref()) {
            if full && !in_project(&rec.meta.info, &name) {
                return Err(too_many(secret));
            }
            return Ok(false);
        }
        rec.meta.updated_at = now();
        self.save_or_undo(before)?;
        Ok(true)
    }

    /// Add `folder` to the project `name` (made if new), taking it from any
    /// project that had it. The user's choice, in the app or an import.
    pub fn add_project_folder(&mut self, name: &str, folder: &str) -> Result<String> {
        let before = self.data.clone();
        let name = self.canonical_or_new(name)?;
        let folder = bindings::normalize_folder(folder)?;
        for proj in self.data.projects.values_mut() {
            proj.folders.retain(|f| f != &folder);
        }
        let proj = self.data.projects.entry(name.clone()).or_default();
        proj.folders.push(folder);
        self.data.projects.retain(|_, p| !p.folders.is_empty());
        self.save_or_undo(before)?;
        Ok(name)
    }

    /// Take `folder` from project `name`, and with it the bindings in it
    /// that are the project's (not those of a project inside it).
    pub fn remove_project_folder(&mut self, name: &str, folder: &str) -> Result<()> {
        let before = self.data.clone();
        let name = self.existing_project(name)?;
        let owned = self.bindings_owned(&name, Some(folder));
        let proj = self.data.projects.get_mut(&name).expect("checked");
        let had = proj.folders.len();
        proj.folders.retain(|f| f != folder);
        if proj.folders.len() == had {
            return Err(Error::InvalidConfig(format!(
                "{name} has no folder {folder}"
            )));
        }
        self.drop_bindings(&owned, None);
        self.save_or_undo(before)
    }

    /// The project's folder `from` is now `to` (moved or renamed on disk):
    /// its bindings move with it. Where `to` already has a binding for a
    /// variable, that one stays.
    pub fn move_project_folder(&mut self, name: &str, from: &str, to: &str) -> Result<()> {
        let before = self.data.clone();
        let name = self.existing_project(name)?;
        let from = bindings::normalize_folder(from)?;
        let to = bindings::normalize_folder(to)?;
        if let Some(other) = self.project_at(&to).filter(|o| *o != name) {
            if self.data.projects[&other].folders.contains(&to) {
                return Err(Error::InvalidConfig(format!(
                    "{to} is already {other}'s folder"
                )));
            }
        }
        let owned = self.bindings_owned(&name, Some(&from));
        let proj = self.data.projects.get_mut(&name).expect("checked");
        if to != from && proj.folders.contains(&to) {
            return Err(Error::InvalidConfig(format!(
                "{to} is already one of {name}'s folders"
            )));
        }
        let Some(slot) = proj.folders.iter_mut().find(|f| **f == from) else {
            return Err(Error::InvalidConfig(format!("{name} has no folder {from}")));
        };
        *slot = to.clone();
        for (folder, var) in owned {
            let Some(b) = self
                .data
                .bindings
                .get_mut(&folder)
                .and_then(|v| v.remove(&var))
            else {
                continue;
            };
            let moved = format!("{to}{}", &folder[from.trim_end_matches('/').len()..]);
            self.data
                .bindings
                .entry(moved)
                .or_default()
                .entry(var)
                .or_insert(b);
        }
        self.data.bindings.retain(|_, v| !v.is_empty());
        self.save_or_undo(before)
    }

    /// Rename a project everywhere: its folders, the secrets that name it,
    /// and who added it.
    pub fn rename_project(&mut self, old: &str, new: &str) -> Result<String> {
        let before = self.data.clone();
        let old = self
            .project_name(old)
            .ok_or_else(|| Error::InvalidConfig(format!("no project {old}")))?;
        let new = p::check_name(new)?;
        if let Some(other) = self.project_name(&new).filter(|o| *o != old) {
            return Err(Error::InvalidConfig(format!(
                "{other} is already a project"
            )));
        }
        if let Some(proj) = self.data.projects.remove(&old) {
            self.data.projects.insert(new.clone(), proj);
        }
        let t = now();
        for rec in self.data.secrets.values_mut() {
            let info = &mut rec.meta.info;
            let Some(slot) = info
                .projects
                .iter_mut()
                .find(|x| x.eq_ignore_ascii_case(&old))
            else {
                continue;
            };
            let was = slot.clone();
            *slot = new.clone();
            if let Some(src) = info.sources.remove(&src_project(&was)) {
                info.sources.insert(src_project(&new), src);
            }
            rec.meta.updated_at = t;
        }
        self.save_or_undo(before)?;
        Ok(new)
    }

    /// Delete a project: no secret names it, its folders are forgotten, and
    /// so are the bindings that were its. The secrets stay.
    pub fn delete_project(&mut self, name: &str) -> Result<()> {
        let before = self.data.clone();
        let name = self
            .project_name(name)
            .ok_or_else(|| Error::InvalidConfig(format!("no project {name}")))?;
        let owned = self.bindings_owned(&name, None);
        self.drop_bindings(&owned, None);
        self.data.projects.remove(&name);
        let t = now();
        for rec in self.data.secrets.values_mut() {
            if leave(&mut rec.meta.info, &name) {
                rec.meta.updated_at = t;
            }
        }
        self.save_or_undo(before)
    }

    /// Before an info edit that drops projects from `secret`: its bindings
    /// in those projects go too, so a folder stops picking a key it no
    /// longer shows.
    pub(super) fn drop_left_projects(&mut self, secret: &str, old: &SecretInfo, new: &SecretInfo) {
        for left in old
            .projects
            .iter()
            .filter(|o| !new.projects.iter().any(|n| n.eq_ignore_ascii_case(o)))
        {
            let owned = self.bindings_owned(left, None);
            self.drop_bindings(&owned, Some(secret));
        }
    }

    /// Spell the project names in `info` as the vault already does. Call it
    /// before [`SecretInfo::normalized`], which keeps who added a project
    /// only for a name spelled as in its `sources` key.
    pub(super) fn canonical_projects(&self, info: &mut SecretInfo) {
        for n in info.projects.iter_mut() {
            if let Some(c) = self.project_name(n.trim()) {
                *n = c;
            }
        }
    }

    /// Turn places from before projects into projects and a note: a path
    /// on this Mac becomes the project of its folder's repository, anything
    /// else (a deployment, CI) a line in the note. Then every binding's
    /// secret joins its folder's project. Runs once per vault; the file as it
    /// was is kept beside it first.
    pub fn migrate_projects(&mut self, home: Option<&str>) -> Result<bool> {
        if self.data.schema >= 1 {
            return Ok(false);
        }
        let before = self.data.clone();
        let aside = self.path.with_file_name(format!(
            "{}.before-projects",
            self.path.file_name().unwrap_or_default().to_string_lossy()
        ));
        if self.path.exists() && !aside.exists() {
            crate::paths::write_private_atomic(&aside, &std::fs::read(&self.path)?)?;
        }
        let names: Vec<String> = self.data.secrets.keys().cloned().collect();
        for n in &names {
            self.migrate_places(n, home);
        }
        let bound: Vec<(String, String, Option<Source>)> = self
            .data
            .bindings
            .iter()
            .flat_map(|(f, vars)| {
                vars.values()
                    .map(move |b| (f.clone(), b.secret.clone(), b.by.clone()))
            })
            .collect();
        for (folder, secret, by) in bound {
            self.join_project_unsaved(&folder, &secret, home, by.as_ref());
        }
        self.data.schema = 1;
        self.save_or_undo(before)?;
        Ok(true)
    }

    /// One secret's old places, as [`Self::migrate_projects`] says. What
    /// would not fit in the note stays where it was, so nothing is lost.
    pub(super) fn migrate_places(&mut self, secret: &str, home: Option<&str>) {
        let Some(rec) = self.data.secrets.get(secret) else {
            return;
        };
        if rec.meta.info.used_in.is_empty() {
            return;
        }
        let places = rec.meta.info.used_in.clone();
        let mut joined: Vec<(String, String)> = vec![];
        let mut others: Vec<String> = vec![];
        for place in places {
            // Links resolved, as the folders that use a secret are kept.
            let root = p::local_path(&place, home).and_then(|path| {
                let folder = bindings::canonical_folder(Path::new(&p::folder_of(&path)));
                p::root_of(&folder, home)
            });
            let Some(root) = root else {
                others.push(place);
                continue;
            };
            let name = match self.project_at(&root) {
                Some(n) => n,
                None => self.new_project_at(root),
            };
            joined.push((place, name));
        }
        let rec = self.data.secrets.get_mut(secret).expect("checked above");
        let info = &mut rec.meta.info;
        for (place, name) in &joined {
            let by = info.sources.remove(&src_place(place));
            add_member(info, name, by.as_ref());
        }
        // Each place that fits goes to the note; one that doesn't stays where
        // it was rather than be cut short.
        let mut note = info.note.clone().unwrap_or_default();
        let mut moved = false;
        let mut kept = vec![];
        for o in others {
            let line = match (moved, note.is_empty()) {
                (true, _) => format!("\n{o}"),
                (false, true) => format!("Used in:\n{o}"),
                (false, false) => format!("\n\nUsed in:\n{o}"),
            };
            if note.chars().count() + line.chars().count() <= MAX_NOTE {
                note.push_str(&line);
                moved = true;
                info.sources.remove(&src_place(&o));
            } else {
                kept.push(o);
            }
        }
        if moved {
            info.note = Some(note);
        }
        info.used_in = kept;
    }

    /// A project living in `root`, under a name no project has yet.
    fn new_project_at(&mut self, root: String) -> String {
        let n = p::suggest_name(&root, |n| self.project_name(n).is_some());
        self.data
            .projects
            .entry(n.clone())
            .or_default()
            .folders
            .push(root);
        n
    }

    fn canonical_or_new(&self, name: &str) -> Result<String> {
        let name = p::check_name(name)?;
        Ok(self.project_name(&name).unwrap_or(name))
    }

    fn existing_project(&self, name: &str) -> Result<String> {
        self.data
            .projects
            .keys()
            .find(|k| k.eq_ignore_ascii_case(name))
            .cloned()
            .ok_or_else(|| Error::InvalidConfig(format!("{name} has no folders here")))
    }

    /// The bindings that are `project`'s: in its folders (or the one given),
    /// and not in a project inside them.
    fn bindings_owned(&self, project: &str, only: Option<&str>) -> Vec<(String, String)> {
        let Some(proj) = self.data.projects.get(project) else {
            return vec![];
        };
        self.data
            .bindings
            .iter()
            .filter(|(folder, _)| {
                proj.folders
                    .iter()
                    .filter(|f| only.is_none_or(|o| o == f.as_str()))
                    .any(|f| is_within(folder, f))
                    && self.project_at(folder).as_deref() == Some(project)
            })
            .flat_map(|(folder, vars)| vars.keys().map(move |v| (folder.clone(), v.clone())))
            .collect()
    }

    /// Forget these bindings (only those naming `secret`, when given).
    fn drop_bindings(&mut self, which: &[(String, String)], secret: Option<&str>) {
        for (folder, var) in which {
            if let Some(vars) = self.data.bindings.get_mut(folder) {
                if secret.is_none_or(|s| vars.get(var).is_some_and(|b| b.secret == s)) {
                    vars.remove(var);
                }
            }
        }
        self.data.bindings.retain(|_, v| !v.is_empty());
    }
}

/// List `name` on a secret, crediting `by`; false if it was there, or if
/// the secret is in as many projects as one may be (every later edit of
/// it would be refused otherwise).
pub(super) fn add_member(info: &mut SecretInfo, name: &str, by: Option<&Source>) -> bool {
    if info.projects.len() >= p::MAX_PER_SECRET || in_project(info, name) {
        return false;
    }
    info.projects.push(name.to_string());
    if let Some(b) = by {
        info.sources.insert(src_project(name), b.clone());
    }
    true
}

pub(super) fn in_project(info: &SecretInfo, name: &str) -> bool {
    info.projects.iter().any(|x| x.eq_ignore_ascii_case(name))
}

pub(super) fn too_many(secret: &str) -> Error {
    Error::InvalidConfig(format!(
        "{secret} is in {} projects already, the most one secret can be in",
        p::MAX_PER_SECRET
    ))
}

/// Take `name` off a secret; false if it was not there.
fn leave(info: &mut SecretInfo, name: &str) -> bool {
    let before = info.projects.len();
    info.projects.retain(|x| !x.eq_ignore_ascii_case(name));
    info.sources.remove(&src_project(name));
    info.projects.len() != before
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::annotate::Annotation;
    use crate::bindings::Binding;
    use crate::crypto::MasterKey;
    use crate::model::SecretKind;
    use zeroize::Zeroizing;

    struct Mac {
        _tmp: tempfile::TempDir,
        home: String,
        vault: Vault,
    }

    impl Mac {
        fn at(&self, p: &str) -> String {
            format!("{}/{p}", self.home)
        }
    }

    /// A home with two repositories (one in a folder without one) and a
    /// vault with three secrets, as gmgo kept them before projects.
    fn old_mac() -> Mac {
        let tmp = tempfile::tempdir().unwrap();
        let home = crate::bindings::canonical_folder(tmp.path());
        for d in [
            "code/storefront/.git",
            "code/storefront/apps/web",
            "work/acme-api/.git",
        ] {
            std::fs::create_dir_all(tmp.path().join(d)).unwrap();
        }
        let mut vault =
            Vault::open_or_create(tmp.path().join("vault.json"), MasterKey::generate()).unwrap();
        for n in ["lemon", "db", "loose"] {
            vault
                .put_secret(n, SecretKind::Env, Zeroizing::new("dummy".into()), None)
                .unwrap();
        }
        let info = &mut vault.data.secrets.get_mut("lemon").unwrap().meta.info;
        info.used_in = vec![
            "~/code/storefront/.env".into(),
            "~/code/storefront/apps/web/.env.local".into(),
            "vercel: storefront (production)".into(),
        ];
        info.sources.insert(
            "place:~/code/storefront/.env".into(),
            Source {
                by: "claude".into(),
                at: 1,
            },
        );
        let bind = |vault: &mut Vault, folder: &str, var: &str, secret: &str| {
            vault
                .data
                .bindings
                .entry(folder.to_string())
                .or_default()
                .insert(
                    var.into(),
                    Binding {
                        secret: secret.into(),
                        by: None,
                    },
                );
        };
        bind(
            &mut vault,
            &format!("{home}/code/storefront/apps/web"),
            "DB_PASSWORD",
            "db",
        );
        bind(
            &mut vault,
            &format!("{home}/work/acme-api"),
            "DB_PASSWORD",
            "db",
        );
        bind(&mut vault, &home, "LOOSE", "loose");
        vault.data.schema = 0;
        vault.save().unwrap();
        Mac {
            _tmp: tmp,
            home,
            vault,
        }
    }

    fn projects_of(v: &Vault, s: &str) -> Vec<String> {
        v.data.secrets[s].meta.info.projects.clone()
    }

    #[test]
    fn places_become_projects_and_a_note_once() {
        let mut m = old_mac();
        let home = m.home.clone();
        assert!(m.vault.migrate_projects(Some(&home)).unwrap());
        let lemon = &m.vault.data.secrets["lemon"].meta.info;
        // Both files are in storefront; the deployment went to the note.
        assert_eq!(lemon.projects, vec!["storefront"]);
        assert_eq!(
            lemon.note.as_deref(),
            Some("Used in:\nvercel: storefront (production)")
        );
        assert!(lemon.used_in.is_empty());
        assert_eq!(lemon.sources["project:storefront"].by, "claude");
        // Bindings joined their projects; home is none.
        assert_eq!(projects_of(&m.vault, "db"), vec!["storefront", "acme-api"]);
        assert!(projects_of(&m.vault, "loose").is_empty());
        assert_eq!(
            m.vault.resolve(&home, "LOOSE").unwrap().binding.secret,
            "loose"
        );
        assert_eq!(
            m.vault.data.projects["storefront"].folders,
            vec![m.at("code/storefront")]
        );
        // Once: the file as it was is kept, and a second run does nothing.
        assert!(m
            .vault
            .path()
            .with_file_name("vault.json.before-projects")
            .exists());
        assert!(!m.vault.migrate_projects(Some(&home)).unwrap());
        // A note with no room keeps the places where they were.
        let mut m = old_mac();
        let info = &mut m.vault.data.secrets.get_mut("lemon").unwrap().meta.info;
        info.note = Some("x".repeat(990));
        m.vault.migrate_projects(Some(&home)).unwrap();
        let lemon = &m.vault.data.secrets["lemon"].meta.info;
        assert_eq!(lemon.used_in, vec!["vercel: storefront (production)"]);
        assert_eq!(lemon.note.as_deref().map(str::len), Some(990));
        // Room for some: each place that fits goes, the rest stay.
        let mut m = old_mac();
        let long = format!("ci: {}", "y".repeat(60));
        let info = &mut m.vault.data.secrets.get_mut("lemon").unwrap().meta.info;
        info.note = Some("x".repeat(950));
        info.used_in.insert(0, long.clone());
        m.vault.migrate_projects(Some(&home)).unwrap();
        let lemon = &m.vault.data.secrets["lemon"].meta.info;
        assert_eq!(lemon.used_in, vec![long]);
        assert!(lemon
            .note
            .as_deref()
            .unwrap()
            .ends_with("x\n\nUsed in:\nvercel: storefront (production)"));
    }

    #[test]
    fn a_project_is_renamed_moved_and_deleted_with_its_bindings() {
        let mut m = old_mac();
        let home = m.home.clone();
        m.vault.migrate_projects(Some(&home)).unwrap();
        // Renamed: the secrets and who added it follow.
        assert!(m.vault.rename_project("Storefront", "acme-api").is_err());
        m.vault.rename_project("Storefront", "hb").unwrap();
        assert_eq!(projects_of(&m.vault, "lemon"), vec!["hb"]);
        assert!(m.vault.data.secrets["lemon"]
            .meta
            .info
            .sources
            .contains_key("project:hb"));
        // Moved on disk: the bindings move with the folder.
        let (from, to) = (m.at("code/storefront"), m.at("code/hb"));
        std::fs::create_dir_all(&to).unwrap();
        m.vault.move_project_folder("hb", &from, &to).unwrap();
        let moved = format!("{to}/apps/web");
        assert_eq!(
            m.vault
                .resolve(&moved, "DB_PASSWORD")
                .unwrap()
                .binding
                .secret,
            "db"
        );
        assert!(m
            .vault
            .resolve(&format!("{from}/apps/web"), "DB_PASSWORD")
            .is_none());
        assert_eq!(
            m.vault
                .list_projects()
                .iter()
                .find(|p| p.name == "hb")
                .unwrap()
                .missing,
            Vec::<String>::new()
        );
        // Leaving a project in an edit drops the secret's bindings there only.
        let mut info = m.vault.data.secrets["db"].meta.info.clone();
        info.projects = vec!["hb".into()];
        m.vault.update_info("db", info).unwrap();
        assert!(m
            .vault
            .resolve(&m.at("work/acme-api"), "DB_PASSWORD")
            .is_none());
        assert!(m.vault.resolve(&moved, "DB_PASSWORD").is_some());
        // Deleted: no secret names it, its bindings go, the secrets stay.
        m.vault.delete_project("hb").unwrap();
        assert!(projects_of(&m.vault, "lemon").is_empty());
        assert!(m.vault.resolve(&moved, "DB_PASSWORD").is_none());
        assert!(m.vault.secret("db").is_some());
    }

    #[test]
    fn a_folder_leaves_or_moves_only_where_it_may() {
        let mut m = old_mac();
        let home = m.home.clone();
        m.vault.migrate_projects(Some(&home)).unwrap();
        let (hb, acme) = (m.at("code/storefront"), m.at("work/acme-api"));
        let web = |root: &str| format!("{root}/apps/web");
        // Onto another project's folder or one of its own, or from a folder
        // it doesn't have: refused, and nothing moves.
        let second = m.at("code/storefront-2");
        m.vault.add_project_folder("storefront", &second).unwrap();
        for (from, to) in [(&hb, &acme), (&hb, &second), (&m.at("nowhere"), &m.at("x"))] {
            assert!(m.vault.move_project_folder("storefront", from, to).is_err());
        }
        assert!(m.vault.resolve(&web(&hb), "DB_PASSWORD").is_some());
        // A trailing slash names the same folder.
        let moved = m.at("code/hb");
        m.vault
            .move_project_folder("storefront", &format!("{hb}/"), &moved)
            .unwrap();
        assert!(m.vault.resolve(&web(&moved), "DB_PASSWORD").is_some());
        // Taking a folder out drops the project's set-up there, only there.
        m.vault.remove_project_folder("acme-api", &acme).unwrap();
        assert!(m.vault.resolve(&acme, "DB_PASSWORD").is_none());
        assert!(m.vault.resolve(&web(&moved), "DB_PASSWORD").is_some());
        assert!(m.vault.remove_project_folder("acme-api", &acme).is_err());
        assert!(m.vault.remove_project_folder("nope", &acme).is_err());
    }

    #[test]
    fn agents_add_projects_and_take_back_only_their_own() {
        let mut m = old_mac();
        let home = m.home.clone();
        m.vault.migrate_projects(Some(&home)).unwrap();
        let add = |names: &[&str]| Annotation {
            add_projects: names.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        };
        // An existing name keeps its spelling; a new one is a project too.
        m.vault
            .annotate("loose", &add(&["STOREFRONT", "side-app"]), Some("codex"))
            .unwrap();
        assert_eq!(
            projects_of(&m.vault, "loose"),
            vec!["storefront", "side-app"]
        );
        let remove = Annotation {
            remove_projects: vec!["storefront".into()],
            ..Default::default()
        };
        let (_, rep) = m.vault.annotate("lemon", &remove, Some("codex")).unwrap();
        assert!(rep.skipped[0].contains("not added by you"));
        let (_, rep) = m.vault.annotate("loose", &remove, Some("codex")).unwrap();
        assert_eq!(rep.applied, vec!["removed project \"storefront\""]);
        // Setting a folder up joins its project; a taken name is never joined.
        let web = m.at("code/storefront/apps/web");
        assert_eq!(
            m.vault
                .join_project_at(&web, "loose", Some(&home), None)
                .unwrap()
                .as_deref(),
            Some("storefront")
        );
        std::fs::create_dir_all(m.at("elsewhere/storefront")).unwrap();
        assert_eq!(
            m.vault
                .join_project_at(&m.at("elsewhere/storefront"), "loose", Some(&home), None)
                .unwrap()
                .as_deref(),
            Some("elsewhere/storefront")
        );
    }

    #[test]
    fn an_edit_spelling_a_project_another_way_keeps_its_credit() {
        let mut m = old_mac();
        let home = m.home.clone();
        m.vault.migrate_projects(Some(&home)).unwrap();
        // lemon is in storefront, which claude added.
        let mut info = m.vault.data.secrets["lemon"].meta.info.clone();
        info.projects = vec![" Storefront ".into()];
        let meta = m.vault.update_info("lemon", info).unwrap();
        assert_eq!(meta.info.projects, vec!["storefront"]);
        assert_eq!(meta.info.sources["project:storefront"].by, "claude");
        // Names fold ASCII letters only, wherever they are compared.
        m.vault.add_to_project("loose", "Ärger", None).unwrap();
        m.vault.add_to_project("loose", "ärger", None).unwrap();
        let names: Vec<String> = m
            .vault
            .list_projects()
            .into_iter()
            .map(|p| p.name)
            .collect();
        assert!(names.contains(&"Ärger".to_string()) && names.contains(&"ärger".to_string()));
    }

    #[test]
    fn a_secret_stays_within_its_project_limit() {
        let mut m = old_mac();
        let home = m.home.clone();
        m.vault.migrate_projects(Some(&home)).unwrap();
        for i in 0..p::MAX_PER_SECRET {
            assert!(m
                .vault
                .add_to_project("loose", &format!("p{i}"), None)
                .unwrap());
        }
        assert!(m.vault.add_to_project("loose", "one-more", None).is_err());
        assert!(!m.vault.add_to_project("loose", "P0", None).unwrap());
        let add = Annotation {
            add_projects: vec!["one-more".into()],
            ..Default::default()
        };
        assert!(m.vault.annotate("loose", &add, Some("codex")).is_err());
        // Setting a folder up still works; the secret just joins no more.
        let web = m.at("code/storefront/apps/web");
        m.vault
            .join_project_at(&web, "loose", Some(&home), None)
            .unwrap();
        let info = m.vault.data.secrets["loose"].meta.info.clone();
        assert_eq!(info.projects.len(), p::MAX_PER_SECRET);
        assert!(m.vault.update_info("loose", info).is_ok());
    }

    #[test]
    fn no_project_is_made_for_a_secret_that_is_gone() {
        let mut m = old_mac();
        let home = m.home.clone();
        m.vault.migrate_projects(Some(&home)).unwrap();
        let before = m.vault.list_projects();
        let folder = m.at("work/acme-api");
        m.vault.delete_project("acme-api").unwrap();
        let after_delete = m.vault.list_projects();
        assert_ne!(after_delete, before);
        assert_eq!(
            m.vault
                .join_project_at(&folder, "missing", Some(&home), None)
                .unwrap(),
            None
        );
        assert_eq!(m.vault.list_projects(), after_delete);
    }

    #[test]
    fn a_folder_set_up_from_outside_the_app_makes_no_project() {
        let mut m = old_mac();
        let home = m.home.clone();
        m.vault.migrate_projects(Some(&home)).unwrap();
        let by = Some(Source {
            by: "claude".into(),
            at: 1,
        });
        // In a project: the secret joins it, credited.
        let web = m.at("code/storefront/apps/web");
        assert_eq!(
            m.vault
                .join_existing_project_at(&web, "loose", by.clone())
                .unwrap()
                .as_deref(),
            Some("storefront")
        );
        assert!(m.vault.data.secrets["loose"]
            .meta
            .info
            .sources
            .contains_key("project:storefront"));
        // In none: no project is made, and no folder chosen for one.
        std::fs::create_dir_all(m.at("code/.git")).unwrap();
        let before = m.vault.list_projects();
        assert_eq!(
            m.vault
                .join_existing_project_at(&m.at("code/other"), "loose", by)
                .unwrap(),
            None
        );
        assert_eq!(m.vault.list_projects(), before);
        // The app's join makes one there.
        assert!(m
            .vault
            .join_project_at(&m.at("code/other"), "loose", Some(&home), None)
            .unwrap()
            .is_some());
        assert_ne!(m.vault.list_projects(), before);
    }
}
