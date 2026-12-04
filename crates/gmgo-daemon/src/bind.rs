//! Folder bindings: which secret a folder uses for a variable
//! ([`gmgo_core::bindings`]). The app sets any. An agent or a terminal adds
//! one only where none applies yet, never for the home folder or a folder
//! above it (every project there would inherit it); changing or shadowing
//! one, or removing one it didn't add, asks the user.

use gmgo_core::audit::AuditEvent;
use gmgo_core::bindings::{is_within, normalize_folder, shown_folder, Resolved};
use gmgo_core::model::Source;
use gmgo_core::now;
use gmgo_core::proto::{BindResult, Response};

use crate::approval::Requester;
use crate::gate::Ask;
use crate::state::{err, invalid, Daemon};

/// "set up by claude" / "set up in gmgo", for prompts.
pub(crate) fn set_up_by(by: Option<&Source>) -> String {
    match by {
        Some(s) => format!("set up by {}", s.by),
        None => "set up in gmgo".into(),
    }
}

impl Daemon {
    pub(crate) async fn bind(
        &self,
        folder: String,
        var: String,
        secret: String,
        who: Requester,
    ) -> Response {
        let folder = match self.vault().check_bind(&folder, &var, &secret) {
            Ok(f) => f,
            Err(e) => return err(e),
        };
        let home = self.config.home.clone();
        let shown = shown_folder(&folder, home.as_deref());
        let by = who.added_by();
        let current = self.vault().resolve(&folder, &var);
        if let Some(c) = current.as_ref().filter(|c| c.binding.secret == secret) {
            if c.folder == folder {
                return Response::ok(&BindResult {
                    folder,
                    var,
                    secret,
                    replaced: None,
                });
            }
        }
        if by.is_some() {
            if home.as_deref().is_some_and(|h| is_within(h, &folder)) {
                return invalid(format!(
                    "every project under {shown} would get this: set it up for the project's own folder"
                ));
            }
            if let Some(c) = current.as_ref().filter(|c| c.binding.secret != secret) {
                let from = if c.folder == folder {
                    String::new()
                } else {
                    format!(
                        " (it gets it from {})",
                        shown_folder(&c.folder, home.as_deref())
                    )
                };
                let ask = Ask::new(
                    "bind",
                    format!("Change what {shown} uses as ${var}"),
                    vec![
                        format!(
                            "Now: {}{from}, {}",
                            c.binding.secret,
                            set_up_by(c.binding.by.as_ref())
                        ),
                        format!("New: {secret}"),
                        format!("`gmgo run --env {var}` in {shown} and below would use {secret}."),
                    ],
                    std::slice::from_ref(&secret),
                );
                if let Err(r) = self.approve(ask, &who).await {
                    return r;
                }
            }
        }
        let source = by.map(|b| Source { by: b, at: now() });
        // One lock for both: a secret removed in between would leave a
        // project made for it.
        let res = {
            let mut v = self.vault_mut();
            // What the prompt showed as "Now" is what gets replaced.
            if v.resolve(&folder, &var) != current {
                return invalid(format!(
                    "what {shown} uses as ${var} changed meanwhile; try again"
                ));
            }
            v.bind(&folder, &var, &secret, source.clone()).map(|old| {
                // The folder's project lists the secret now. Only the app
                // makes one for the folder's repository if it had none: a
                // project's folders decide which set-ups go with it when the
                // user deletes it or takes a folder out.
                let joined = match source {
                    Some(by) => v.join_existing_project_at(&folder, &secret, Some(by)),
                    None => v.join_project_at(&folder, &secret, home.as_deref(), None),
                };
                (old, joined)
            })
        };
        match res {
            Ok((old, joined)) => {
                if let Err(e) = joined {
                    tracing::warn!("could not put {secret} in its project: {e}");
                }
                let replaced = old.map(|o| o.secret).filter(|o| *o != secret);
                let detail = match &replaced {
                    Some(o) => format!("{shown} uses it as ${var} (was {o})"),
                    None => format!("{shown} uses it as ${var}"),
                };
                self.audit(
                    AuditEvent::new("secret.bind", "ok")
                        .secret(&secret)
                        .actor(who.label())
                        .detail(detail),
                );
                Response::ok(&BindResult {
                    folder,
                    var,
                    secret,
                    replaced,
                })
            }
            Err(e) => err(e),
        }
    }

    pub(crate) async fn unbind(&self, folder: String, var: String, who: Requester) -> Response {
        let folder = match normalize_folder(&folder) {
            Ok(f) => f,
            Err(e) => return err(e),
        };
        let home = self.config.home.clone();
        let shown = shown_folder(&folder, home.as_deref());
        let Some(current) = self.vault().binding_at(&folder, &var).cloned() else {
            return invalid(format!("{shown} has no secret set up as ${var}"));
        };
        // An agent takes back only what it added itself.
        if let Some(name) = who.added_by() {
            if current.by.as_ref().map(|s| &s.by) != Some(&name) {
                let ask = Ask::new(
                    "bind",
                    format!("Forget what {shown} uses as ${var}"),
                    vec![format!(
                        "Now: {}, {}",
                        current.secret,
                        set_up_by(current.by.as_ref())
                    )],
                    std::slice::from_ref(&current.secret),
                );
                if let Err(r) = self.approve(ask, &who).await {
                    return r;
                }
            }
        }
        let res = self.vault_mut().unbind(&folder, &var);
        match res {
            Ok(old) => {
                self.audit(
                    AuditEvent::new("secret.unbind", "ok")
                        .secret(&old.secret)
                        .actor(who.label())
                        .detail(format!("{shown} no longer uses it as ${var}")),
                );
                Response::ok(
                    &serde_json::json!({ "folder": folder, "var": var, "secret": old.secret }),
                )
            }
            Err(e) => err(e),
        }
    }

    pub(crate) fn folder_bindings(&self, folder: String) -> Response {
        match normalize_folder(&folder) {
            Ok(f) => {
                let all: Vec<Resolved> = self.vault().resolve_all(&f).into_values().collect();
                Response::ok(&all)
            }
            Err(e) => err(e),
        }
    }
}
