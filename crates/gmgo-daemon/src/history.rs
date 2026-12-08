//! Recently deleted secrets, earlier values and which secrets share a value:
//! the app's alone. An agent or the CLI never lists, reads or restores them.

use gmgo_core::audit::AuditEvent;
use gmgo_core::proto::*;

use crate::approval::Requester;
use crate::gate::Ask;
use crate::state::{err, locked, Daemon};

fn app_only(who: &Requester) -> Option<Response> {
    (!matches!(who, Requester::Gui)).then(|| {
        Response::err(
            ErrorCode::Denied,
            "only the gmgo app reaches deleted and earlier values",
        )
    })
}

impl Daemon {
    /// Which secrets share a value: telling that is about the values, so
    /// the app alone asks.
    pub(crate) fn list_same_values(&self, who: &Requester) -> Response {
        if let Some(r) = app_only(who) {
            return r;
        }
        Response::ok(&self.vault().same_values())
    }

    pub(crate) fn list_deleted(&self, who: &Requester) -> Response {
        if let Some(r) = app_only(who) {
            return r;
        }
        let mut v = self.vault_mut();
        if let Err(e) = v.purge_expired_and_save() {
            tracing::warn!("could not save the purge of old deleted values: {e}");
        }
        Response::ok(&v.deleted())
    }

    pub(crate) fn restore_deleted(&self, id: &str, who: &Requester) -> Response {
        if let Some(r) = app_only(who) {
            return r;
        }
        let res = {
            let _saving = locked(&self.saving);
            self.vault_mut().restore_deleted(id)
        };
        match res {
            Ok(name) => {
                self.audit(
                    AuditEvent::new("secret.restore", "ok")
                        .secret(&name)
                        .actor(who.label()),
                );
                Response::ok(&serde_json::json!({ "name": name }))
            }
            Err(e) => err(e),
        }
    }

    pub(crate) fn purge_deleted(&self, id: &str, who: &Requester) -> Response {
        if let Some(r) = app_only(who) {
            return r;
        }
        match self.vault_mut().purge_deleted(id) {
            Ok(name) => {
                self.audit(
                    AuditEvent::new("secret.purge", "ok")
                        .secret(&name)
                        .actor(who.label()),
                );
                Response::ok(&serde_json::json!({}))
            }
            Err(e) => err(e),
        }
    }

    pub(crate) fn list_earlier(&self, name: &str, who: &Requester) -> Response {
        if let Some(r) = app_only(who) {
            return r;
        }
        let mut v = self.vault_mut();
        if let Err(e) = v.purge_expired_and_save() {
            tracing::warn!("could not save the purge of old earlier values: {e}");
        }
        Response::ok(&v.earlier_values(name))
    }

    /// Showing an earlier value and making it current again ask as Reveal
    /// does: Touch ID, or nothing inside the app's unlock window.
    async fn approve_earlier(
        &self,
        name: &str,
        title: String,
        who: &Requester,
    ) -> Option<Response> {
        let secrets = [name.to_string()];
        let ask = Ask::new("reveal", title, vec![], &secrets);
        self.approve(ask, who).await.err()
    }

    pub(crate) async fn reveal_earlier(
        &self,
        name: String,
        id: String,
        who: Requester,
    ) -> Response {
        if let Some(r) = app_only(&who) {
            return r;
        }
        if let Err(e) = self.vault().earlier_value(&name, &id) {
            return err(e);
        }
        if let Some(r) = self
            .approve_earlier(&name, format!("Show an earlier value of {name}"), &who)
            .await
        {
            return r;
        }
        match self.vault().earlier_value(&name, &id) {
            Ok(value) => {
                self.audit(
                    AuditEvent::new("secret.reveal", "ok")
                        .secret(&name)
                        .actor(who.label())
                        .detail("an earlier value"),
                );
                Response::ok(&RevealResult { value })
            }
            Err(e) => err(e),
        }
    }

    pub(crate) async fn restore_earlier(
        &self,
        name: String,
        id: String,
        who: Requester,
    ) -> Response {
        if let Some(r) = app_only(&who) {
            return r;
        }
        if let Err(e) = self.vault().earlier_value(&name, &id) {
            return err(e);
        }
        if let Some(r) = self
            .approve_earlier(&name, format!("Put an earlier value of {name} back"), &who)
            .await
        {
            return r;
        }
        match self.vault_mut().restore_earlier(&name, &id) {
            Ok(()) => {
                self.audit(
                    AuditEvent::new("secret.update", "ok")
                        .secret(&name)
                        .actor(who.label())
                        .detail("an earlier value put back"),
                );
                Response::ok(&serde_json::json!({}))
            }
            Err(e) => err(e),
        }
    }
}
