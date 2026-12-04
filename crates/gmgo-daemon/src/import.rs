//! Importing `.env` files. The app reads the files in folders the person
//! chose; this plans what to store (one secret per distinct value, and which
//! folders use it as which variable) and stores what the person kept.
//!
//! Values stay here and in the vault: the view the app shows carries
//! previews only, and nothing about a value goes into an error, a note or the
//! audit log.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use gmgo_core::audit::AuditEvent;
use gmgo_core::bindings::{is_within, shown_folder};
use gmgo_core::dotenv::{self, Entry};
use gmgo_core::model::{suggest_name, validate_name, ApiConfig, SecretKind};
use gmgo_core::proto::{PutSecretResult, Request};
use gmgo_core::vault::PutOutcome;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::approval::Requester;
use crate::state::Daemon;

/// A file the app read, by its resolved path.
pub struct EnvFile {
    pub path: PathBuf,
    /// The folder the person chose that holds it: the project it goes in.
    pub chosen: PathBuf,
    pub text: Zeroizing<String>,
}

/// One file's variable holding a candidate's value.
#[derive(Debug, Clone, Serialize)]
pub struct Use {
    pub folder: String,
    pub var: String,
    pub file: String,
    /// `production` for `.env.production`; `None` for the files a developer
    /// runs with, the only ones set up as the folder's choice.
    pub environment: Option<String>,
    /// Set up for the folder on import (`gmgo use`).
    pub bind: bool,
    /// The folder of the project it goes in: the folder the person chose;
    /// none for home and what is outside it.
    pub root: Option<String>,
    /// Why not, when it isn't.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

pub struct Candidate {
    pub id: usize,
    pub name: String,
    pub kind: SecretKind,
    value: Zeroizing<String>,
    pub preview: String,
    pub uses: Vec<Use>,
    /// A secret that already holds this value: the import only adds
    /// projects and folders to it.
    pub existing: Option<String>,
    /// Looks like a credential rather than a setting, so the app starts with
    /// it ticked.
    pub suggested: bool,
}

/// A project an import would put secrets in: a folder found and the name
/// suggested for it, which the person may change.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectName {
    pub root: String,
    pub name: String,
}

pub struct ImportPlan {
    pub candidates: Vec<Candidate>,
    /// One per folder found, in the order first seen.
    pub projects: Vec<ProjectName>,
    pub files: usize,
    /// Lines left out because they can't be taken as written.
    pub skipped_lines: usize,
    /// Values left out because importing them again would change nothing.
    pub already: usize,
}

/// What the app shows: everything but the values.
#[derive(Debug, Serialize)]
pub struct ImportPlanView {
    pub candidates: Vec<CandidateView>,
    pub projects: Vec<ProjectName>,
    pub files: usize,
    pub skipped_lines: usize,
    pub already: usize,
}

#[derive(Debug, Serialize)]
pub struct CandidateView {
    pub id: usize,
    pub name: String,
    /// `api` or `env`.
    pub kind: &'static str,
    pub preview: String,
    pub uses: Vec<Use>,
    pub existing: Option<String>,
    pub suggested: bool,
}

impl ImportPlan {
    pub fn view(&self) -> ImportPlanView {
        ImportPlanView {
            candidates: self
                .candidates
                .iter()
                .map(|c| CandidateView {
                    id: c.id,
                    name: c.name.clone(),
                    kind: match c.kind {
                        SecretKind::Api(_) => "api",
                        SecretKind::Env => "env",
                    },
                    preview: c.preview.clone(),
                    uses: c.uses.clone(),
                    existing: c.existing.clone(),
                    suggested: c.suggested,
                })
                .collect(),
            projects: self.projects.clone(),
            files: self.files,
            skipped_lines: self.skipped_lines,
            already: self.already,
        }
    }
}

/// One candidate the person kept, under the name they gave it.
#[derive(Debug, Clone, Deserialize)]
pub struct Pick {
    pub id: usize,
    pub name: String,
}

#[derive(Debug, Default, Serialize)]
pub struct ImportDone {
    pub created: Vec<String>,
    pub reused: Vec<String>,
    /// The projects the imported secrets are now in, each once.
    pub projects: Vec<String>,
    /// What was left out, and why (never a value).
    pub notes: Vec<String>,
}

/// Which of two files in one folder decides a variable: the developer's own
/// overrides first, as loaders read them.
fn priority(file: &str) -> usize {
    let name = file.rsplit('/').next().unwrap_or(file);
    [
        ".env.local",
        ".env.development.local",
        ".env.development",
        ".env",
        ".dev.vars",
        ".envrc",
    ]
    .iter()
    .position(|n| *n == name)
    .unwrap_or(9)
}

/// `DB_PASSWORD` → `db-password`.
fn name_from_var(var: &str) -> String {
    let s: String = var
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let s = s.trim_matches('-').chars().take(64).collect::<String>();
    if validate_name(&s).is_ok() {
        s
    } else {
        "imported".into()
    }
}

impl Daemon {
    /// What importing `files` would store. Nothing is stored here.
    pub fn plan_env_import(&self, files: Vec<EnvFile>) -> ImportPlan {
        let home = self.config.home.clone();
        let mut candidates: Vec<Candidate> = Vec::new();
        let mut skipped_lines = 0;
        let count = files.len();
        for f in files {
            let Some(folder) = f.path.parent().map(gmgo_core::bindings::canonical_folder) else {
                continue;
            };
            let file_name = f
                .path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let (entries, skipped) = dotenv::parse(&f.text, file_name == ".envrc");
            skipped_lines += skipped;
            let root = gmgo_core::projects::chosen_root(
                &gmgo_core::bindings::canonical_folder(&f.chosen),
                home.as_deref(),
            );
            let environment = dotenv::file_environment(&file_name);
            // Every project below the home folder would inherit it.
            let too_wide = home.as_deref().is_some_and(|h| is_within(h, &folder));
            for Entry { var, value } in entries {
                let file = f.path.to_string_lossy().into_owned();
                let (bind, note) = if environment.is_some() {
                    (false, None)
                } else if too_wide {
                    (
                        false,
                        Some(format!(
                            "not set up for {}: every project below it would use it",
                            shown_folder(&folder, home.as_deref())
                        )),
                    )
                } else {
                    (true, None)
                };
                let u = Use {
                    folder: folder.clone(),
                    var: var.clone(),
                    file,
                    environment: environment.clone(),
                    bind,
                    root: root.clone(),
                    note,
                };
                let suggested = dotenv::looks_secret(&var, &value);
                match candidates.iter_mut().find(|c| c.value == value) {
                    Some(c) => {
                        c.suggested |= suggested;
                        c.uses.push(u);
                    }
                    None => candidates.push(Candidate {
                        id: candidates.len(),
                        name: String::new(),
                        // By the value's shape only, never the variable's name.
                        kind: if dotenv::looks_like_api_key(&value) {
                            SecretKind::Api(ApiConfig::bare())
                        } else {
                            SecretKind::Env
                        },
                        preview: dotenv::preview(&value),
                        value,
                        uses: vec![u],
                        existing: None,
                        suggested,
                    }),
                }
            }
        }
        self.name_and_check(&mut candidates, home.as_deref());
        let already = self.drop_set_up(&mut candidates, home.as_deref());
        // A name for each project folder found: an existing project there
        // keeps its own, two new ones never share one.
        let mut projects: Vec<ProjectName> = vec![];
        for root in candidates
            .iter()
            .flat_map(|c| &c.uses)
            .filter_map(|u| u.root.as_ref())
        {
            if projects.iter().any(|p| &p.root == root) {
                continue;
            }
            let v = self.vault();
            let name = match v.project_at(root) {
                Some(n) => n,
                None => gmgo_core::projects::suggest_name(root, |n| {
                    v.project_name(n).is_some()
                        || projects.iter().any(|p| p.name.eq_ignore_ascii_case(n))
                }),
            };
            projects.push(ProjectName {
                root: root.clone(),
                name,
            });
        }
        ImportPlan {
            candidates,
            projects,
            files: count,
            skipped_lines,
            already,
        }
    }

    /// Leave out the values gmgo already has, in every project found and set
    /// up for every folder it can be: importing them again would change
    /// nothing. Returns how many.
    fn drop_set_up(&self, candidates: &mut Vec<Candidate>, home: Option<&str>) -> usize {
        let v = self.vault();
        let metas = v.list_secrets();
        let before = candidates.len();
        candidates.retain(|c| {
            let Some(name) = &c.existing else {
                return true;
            };
            let projects = metas
                .iter()
                .find(|m| &m.name == name)
                .map(|m| m.info.projects.as_slice())
                .unwrap_or_default();
            let in_projects = c.uses.iter().filter_map(|u| u.root.as_ref()).all(|root| {
                v.project_at(root)
                    .is_some_and(|p| projects.iter().any(|x| x.eq_ignore_ascii_case(&p)))
            });
            let set_up = c.uses.iter().all(|u| {
                u.environment.is_some()
                    || home.is_some_and(|h| is_within(h, &u.folder))
                    || v.resolve(&u.folder, &u.var)
                        .is_some_and(|r| r.binding.secret == *name)
            });
            !(in_projects && set_up)
        });
        before - candidates.len()
    }

    /// Names that are free, reuse of values already stored, and which uses
    /// become the folder's choice.
    fn name_and_check(&self, candidates: &mut [Candidate], home: Option<&str>) {
        let v = self.vault();
        let mut taken: BTreeSet<String> = v.list_secrets().into_iter().map(|m| m.name).collect();
        // Credentials first, then the most used: they get the plain names.
        let mut order: Vec<usize> = (0..candidates.len()).collect();
        order.sort_by_key(|&i| {
            let c = &candidates[i];
            (!c.suggested, std::cmp::Reverse(c.uses.len()), c.id)
        });
        for i in order {
            let c = &mut candidates[i];
            c.existing = v.find_by_value(&c.value);
            c.name = match &c.existing {
                Some(n) => n.clone(),
                None => {
                    let base = name_from_var(&c.uses[0].var);
                    let base = match c.uses.iter().all(|u| u.environment.is_some()) {
                        true => {
                            format!("{base}-{}", c.uses[0].environment.as_deref().unwrap_or(""))
                        }
                        false => base,
                    };
                    let folder = c.uses[0].folder.rsplit('/').next().map(str::to_string);
                    let name = suggest_name(&base, folder.as_deref(), |n| taken.contains(n));
                    taken.insert(name.clone());
                    name
                }
            };
        }
        let mut chosen: BTreeMap<(String, String), (usize, usize, usize)> = BTreeMap::new();
        for (ci, c) in candidates.iter_mut().enumerate() {
            for (ui, u) in c.uses.iter_mut().enumerate() {
                if !u.bind {
                    continue;
                }
                if let Some(r) = v.resolve(&u.folder, &u.var) {
                    u.bind = false;
                    if r.binding.secret != c.name {
                        u.note = Some(format!(
                            "{} already uses {} as ${}",
                            shown_folder(&r.folder, home),
                            r.binding.secret,
                            u.var
                        ));
                    }
                    continue;
                }
                let key = (u.folder.clone(), u.var.clone());
                let p = priority(&u.file);
                match chosen.get(&key) {
                    Some(&(_, _, best)) if best <= p => {
                        u.bind = false;
                        u.note = Some("another file in this folder sets it first".into());
                    }
                    _ => {
                        chosen.insert(key, (ci, ui, p));
                    }
                }
            }
        }
        // A later, higher-priority file took over: the earlier one steps back.
        for (ci, c) in candidates.iter_mut().enumerate() {
            for (ui, u) in c.uses.iter_mut().enumerate() {
                if u.bind
                    && chosen
                        .get(&(u.folder.clone(), u.var.clone()))
                        .is_some_and(|&(bc, bu, _)| (bc, bu) != (ci, ui))
                {
                    u.bind = false;
                    u.note = Some("another file in this folder sets it first".into());
                }
            }
        }
    }

    /// Store what the person kept. A name taken since the plan is never
    /// overwritten: that candidate is left out with a note.
    pub async fn apply_env_import(
        &self,
        plan: ImportPlan,
        picks: Vec<Pick>,
        names: Vec<ProjectName>,
    ) -> ImportDone {
        let home = self.config.home.clone();
        let mut done = ImportDone::default();
        // The names the person gave the folders found, else the plan's.
        let name_of = |root: &str| {
            names
                .iter()
                .chain(&plan.projects)
                .find(|p| p.root == root)
                .map(|p| p.name.clone())
        };
        let mut by_id: BTreeMap<usize, Candidate> =
            plan.candidates.into_iter().map(|c| (c.id, c)).collect();
        for pick in picks {
            let Some(c) = by_id.remove(&pick.id) else {
                continue;
            };
            let name = match &c.existing {
                Some(n) if self.vault().contains_secret(n) => n.clone(),
                _ => {
                    let name = pick.name.trim().to_string();
                    if let Err(e) = validate_name(&name) {
                        done.notes.push(e.to_string());
                        continue;
                    }
                    if self.vault().contains_secret(&name) {
                        done.notes
                            .push(format!("{name} already exists, so it was left out"));
                        continue;
                    }
                    let r = self
                        .handle(
                            Request::PutSecret {
                                name: name.clone(),
                                kind: c.kind.clone(),
                                value: c.value.clone(),
                                info: None,
                            },
                            Requester::Gui,
                        )
                        .await
                        .into_result::<PutSecretResult>();
                    match r {
                        Ok(r) if r.outcome == PutOutcome::Created => {
                            done.created.push(name.clone())
                        }
                        Ok(_) => {}
                        Err((_, m)) => {
                            done.notes.push(format!("{name}: {m}"));
                            continue;
                        }
                    }
                    name
                }
            };
            if c.existing.is_some() {
                done.reused.push(name.clone());
            }
            // Each folder it was found in: a project it is in, by the name
            // the person chose, living in that folder from now on.
            let roots: BTreeSet<&String> = c.uses.iter().filter_map(|u| u.root.as_ref()).collect();
            for root in roots {
                let Some(project) = name_of(root) else {
                    continue;
                };
                // One write lock at a time: a second inside the first deadlocks.
                let added = self.vault_mut().add_project_folder(&project, root);
                let r = added.and_then(|p| {
                    self.vault_mut().add_to_project(&name, &p, None)?;
                    Ok(p)
                });
                match r {
                    Ok(p) if !done.projects.contains(&p) => done.projects.push(p),
                    Ok(_) => {}
                    Err(e) => done.notes.push(format!("{project}: {e}")),
                }
            }
            for u in c.uses.iter().filter(|u| u.bind) {
                // Checked again: something may have set it up since the plan.
                if let Some(r) = self.vault().resolve(&u.folder, &u.var) {
                    if r.binding.secret != name {
                        done.notes.push(format!(
                            "{} already uses {} as ${}",
                            shown_folder(&r.folder, home.as_deref()),
                            r.binding.secret,
                            u.var
                        ));
                    }
                    continue;
                }
                let r = self
                    .bind(
                        u.folder.clone(),
                        u.var.clone(),
                        name.clone(),
                        Requester::Gui,
                    )
                    .await
                    .into_result::<serde_json::Value>();
                if let Err((_, m)) = r {
                    done.notes.push(m);
                }
            }
        }
        self.audit(
            AuditEvent::new("secret.import", "ok")
                .actor(Requester::Gui.label())
                .detail(format!(
                    "from {} .env files: {} new, {} already in gmgo, in {} projects",
                    plan.files,
                    done.created.len(),
                    done.reused.len(),
                    done.projects.len()
                )),
        );
        done
    }
}
