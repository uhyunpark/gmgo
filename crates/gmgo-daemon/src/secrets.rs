//! Secrets and their details: add, overwrite, edit, annotate, remove, reveal.

use gmgo_core::annotate::{self, Annotation};
use gmgo_core::audit::AuditEvent;
use gmgo_core::model::{SecretInfo, SecretKind};
use gmgo_core::proto::*;
use gmgo_core::vault::PutOutcome;
use gmgo_core::Error;
use zeroize::Zeroizing;

use crate::approval::Requester;
use crate::gate::Ask;
use crate::state::{err, invalid, locked, Daemon};
use crate::text::clip;

impl Daemon {
    pub(crate) async fn put_secret(
        &self,
        name: String,
        kind: SecretKind,
        value: Zeroizing<String>,
        info: Option<SecretInfo>,
        who: Requester,
    ) -> Response {
        let existing = self
            .vault()
            .secret(&name)
            .map(|r| (r.meta.kind.clone(), r.meta.info.clone()));
        let created_by = who.added_by();
        let kind = kind.kept();
        if let Some((old, old_info)) = &existing {
            let mut details = vec!["The current value will be replaced.".to_string()];
            if old != &kind {
                details.push(match kind {
                    SecretKind::Api(_) => "It becomes an API key.".to_string(),
                    SecretKind::Env => "It becomes a password.".to_string(),
                });
            }
            if let Some(src) = old_info.sources.get(annotate::SRC_CREATED) {
                details.push(format!(
                    "This secret was added by {}, not in the gmgo app.",
                    src.by
                ));
            }
            // New details sent with the value (a link, a note) are shown too.
            if let Some(i) = &info {
                match i.clone().normalized() {
                    Ok(new) => details.extend(info_changes(old_info, &new)),
                    Err(e) => return err(e),
                }
            }
            let ask = Ask::new(
                "overwrite_secret",
                format!("Overwrite secret {name}"),
                details,
                std::slice::from_ref(&name),
            );
            if let Err(r) = self.approve(ask, &who).await {
                return r;
            }
        } else if let (Some(_), Some(i)) = (&created_by, &info) {
            // A link or note is text the user trusts and clicks in the
            // app: an agent adding one needs the user's OK.
            let link = i.url.is_some();
            let note = i.note.is_some();
            if link || note {
                let new = match i.clone().normalized() {
                    Ok(n) => n,
                    Err(e) => return err(e),
                };
                let what = match (link, note) {
                    (true, true) => "a link and a note",
                    (true, false) => "a link",
                    _ => "a note",
                };
                let ask = Ask::new(
                    "create_secret",
                    format!("Add secret {name} with {what}"),
                    info_changes(&SecretInfo::default(), &new),
                    std::slice::from_ref(&name),
                );
                if let Err(r) = self.approve(ask, &who).await {
                    return r;
                }
            }
        }
        let res = {
            let mut v = self.vault_mut();
            // Created or replaced meanwhile: what was approved (or not
            // asked) no longer matches.
            if v.contains_secret(&name) != existing.is_some() {
                Err(Error::InvalidConfig(format!(
                    "{name:?} was added or removed meanwhile; try again"
                )))
            } else {
                v.put_secret_by(&name, kind, value, info, created_by.as_deref())
            }
        };
        match res {
            Ok(outcome) => {
                let action = match outcome {
                    PutOutcome::Created => "secret.create",
                    PutOutcome::Updated => "secret.update",
                };
                self.audit(
                    AuditEvent::new(action, "ok")
                        .secret(&name)
                        .actor(who.label()),
                );
                Response::ok(&PutSecretResult { outcome })
            }
            Err(e) => err(e),
        }
    }

    pub(crate) async fn update_secret_info(
        &self,
        name: String,
        info: SecretInfo,
        who: Requester,
    ) -> Response {
        // The app is the user. Anyone else (an agent can run `gmgo
        // secret edit` too) needs approval for exactly these changes;
        // agents have the add-only `annotate_secret` for metadata.
        let mut asked_about = None;
        if !matches!(who, Requester::Gui | Requester::Internal) {
            let old = match self.vault().secret(&name) {
                Some(r) => r.meta.info.clone(),
                None => return err(Error::SecretNotFound(name)),
            };
            let new = match info.clone().normalized() {
                Ok(n) => n,
                Err(e) => return err(e),
            };
            let changes = info_changes(&old, &new);
            if !changes.is_empty() {
                let ask = Ask::new(
                    "edit_info",
                    format!("Change the details of {name}"),
                    changes,
                    std::slice::from_ref(&name),
                );
                if let Err(r) = self.approve(ask, &who).await {
                    return r;
                }
            }
            asked_about = Some(old);
        }
        let res = {
            let mut v = self.vault_mut();
            // Edited in the app while the prompt was open: the approved
            // changes are against details that are gone, and saving the
            // whole edit would undo the app's.
            match asked_about {
                Some(old) if v.secret(&name).map(|r| &r.meta.info) != Some(&old) => {
                    Err(Error::InvalidConfig(format!(
                        "the details of {name} changed meanwhile; try again"
                    )))
                }
                _ => v.update_info(&name, info),
            }
        };
        match res {
            Ok(meta) => {
                self.audit(
                    AuditEvent::new("secret.info", "ok")
                        .secret(&name)
                        .actor(who.label()),
                );
                Response::ok(&meta)
            }
            Err(e) => err(e),
        }
    }

    pub(crate) async fn annotate_secret(
        &self,
        name: String,
        annotation: Annotation,
        who: Requester,
    ) -> Response {
        if annotation.is_empty() {
            return invalid("nothing to add or remove");
        }
        let by = who.added_by();
        let res = self.vault_mut().annotate(&name, &annotation, by.as_deref());
        match res {
            Ok((_, report)) => {
                if !report.applied.is_empty() {
                    self.audit(
                        AuditEvent::new("secret.annotate", "ok")
                            .secret(&name)
                            .actor(who.label())
                            .detail(clip(&report.applied.join("; "), 300)),
                    );
                }
                Response::ok(&report)
            }
            Err(e) => err(e),
        }
    }

    pub(crate) async fn remove_secret(&self, name: String, who: Requester) -> Response {
        if !self.vault().contains_secret(&name) {
            return err(Error::SecretNotFound(name));
        }
        let ask = Ask::new(
            "remove_secret",
            format!("Delete secret {name}"),
            vec![],
            std::slice::from_ref(&name),
        );
        if let Err(r) = self.approve(ask, &who).await {
            return r;
        }
        // A secret added later under this name must not inherit an approval;
        // the vault drops its kept ones. Under the save lock, so a list read
        // before this cannot write the removed ones back.
        let res = {
            let _saving = locked(&self.saving);
            locked(&self.grants)
                .retain(|g| !g.secrets.contains(&name) && !g.swap.values().any(|s| *s == name));
            self.vault_mut().remove_secret(&name)
        };
        match res {
            Ok(()) => {
                self.audit(
                    AuditEvent::new("secret.remove", "ok")
                        .secret(&name)
                        .actor(who.label()),
                );
                Response::ok(&serde_json::json!({}))
            }
            Err(e) => err(e),
        }
    }

    pub(crate) async fn reveal(&self, name: String, copy: bool, who: Requester) -> Response {
        if !self.vault().contains_secret(&name) {
            return err(Error::SecretNotFound(name));
        }
        // In the app the value goes to the clipboard or the window;
        // from anything else it goes to the asking process, whatever
        // that process says it will do with it.
        let (title, details) = match (&who, copy) {
            (Requester::Gui, true) => (format!("Copy {name} to the clipboard"), vec![]),
            (Requester::Gui, false) => (format!("Show the value of {name}"), vec![]),
            _ => (
                format!("Send the value of {name} to the requesting process"),
                vec!["The process gets the plain value and can keep or forward it.".into()],
            ),
        };
        let ask = Ask::new(
            if copy { "copy" } else { "reveal" },
            title,
            details,
            std::slice::from_ref(&name),
        )
        .queueable(serde_json::Value::Null);
        if let Err(r) = self.approve(ask, &who).await {
            return r;
        }
        let value = self.vault().secret(&name).map(|r| r.value.clone());
        match value {
            Some(value) => {
                self.audit(
                    AuditEvent::new(if copy { "secret.copy" } else { "secret.reveal" }, "ok")
                        .secret(&name)
                        .actor(who.label()),
                );
                Response::ok(&RevealResult { value })
            }
            None => err(Error::SecretNotFound(name)),
        }
    }
}

/// What an edit of a secret's details changes, for the approval prompt.
/// The link comes first: it is what the person clicks.
fn info_changes(old: &SecretInfo, new: &SecretInfo) -> Vec<String> {
    let text = |v: &Option<String>| match v {
        Some(s) => format!("{:?}", clip(s, 100)),
        None => "(none)".into(),
    };
    let date = |v: Option<u64>| v.map_or("(none)".into(), gmgo_core::time::format_date);
    let mut out = vec![];
    if old.url != new.url {
        out.push(format!(
            "Link (the app's Open button): {} → {}",
            text(&old.url),
            text(&new.url)
        ));
    }
    if old.note != new.note {
        out.push(format!("Note: {} → {}", text(&old.note), text(&new.note)));
    }
    if old.account != new.account {
        out.push(format!(
            "Account: {} → {}",
            text(&old.account),
            text(&new.account)
        ));
    }
    if old.expires_at != new.expires_at {
        out.push(format!(
            "Expiry: {} → {}",
            date(old.expires_at),
            date(new.expires_at)
        ));
    }
    let diff = |what: &str, a: &[String], b: &[String], out: &mut Vec<String>| {
        let added: Vec<&str> = b
            .iter()
            .filter(|x| !a.contains(x))
            .map(String::as_str)
            .collect();
        let removed: Vec<&str> = a
            .iter()
            .filter(|x| !b.contains(x))
            .map(String::as_str)
            .collect();
        if !added.is_empty() {
            out.push(format!("Add {what}: {}", added.join(", ")));
        }
        if !removed.is_empty() {
            out.push(format!("Remove {what}: {}", removed.join(", ")));
        }
    };
    diff("tags", &old.tags, &new.tags, &mut out);
    // Leaving a project drops the secret's set-up in its folders: asked like the rest.
    diff("projects", &old.projects, &new.projects, &mut out);
    out
}
