//! Approvals in the app: popup first, then Touch ID.
//!
//! * A request from another process (CLI, agent) shows the approval window
//!   with *who* is asking and *what for*. Only if the user clicks Approve do
//!   we ask macOS for Touch ID / the login password; both must succeed.
//! * A request from the app's own UI (Reveal, Issue token, ...) was already a
//!   deliberate click, so it goes straight to Touch ID.
//!
//! The webview cannot approve on its own: `resolve_approval(true)` only
//! unblocks the request after the OS authentication sheet succeeds, and a
//! Mac that cannot show the sheet refuses. Only a non-macOS dev build, which
//! has no sheet, takes the click alone.

use std::collections::HashMap;
use std::sync::Mutex;

use async_trait::async_trait;
use gmgo_daemon::approval::{ApprovalRequest, Approver, Decision, Requester, Swap};
use gmgo_daemon::state::locked;
use tauri::{AppHandle, Emitter};
use tokio::sync::oneshot;

pub const EVENT_REQUEST: &str = "gmgo://approval-request";
pub const EVENT_DONE: &str = "gmgo://approval-done";

struct Pending {
    req: ApprovalRequest,
    tx: oneshot::Sender<Decision>,
}

pub struct AppApprover {
    app: AppHandle,
    pending: Mutex<HashMap<String, Pending>>,
}

/// A dev build off macOS has no Touch ID or password sheet: the click in
/// the app window is its only confirmation. Anywhere else, no sheet means
/// nobody confirms (a Mac without a login password, no GUI session), so
/// the request is refused.
const CLICK_ALONE: bool = cfg!(all(not(target_os = "macos"), debug_assertions));

pub async fn system_auth(reason: String) -> Decision {
    if !gmgo_platform::authentication_available() {
        return if CLICK_ALONE {
            Decision::Approved
        } else {
            Decision::Denied("Touch ID or the login password is unavailable".into())
        };
    }
    match tauri::async_runtime::spawn_blocking(move || gmgo_platform::authenticate(&reason)).await {
        Ok(Ok(true)) => Decision::Approved,
        Ok(Ok(false)) => Decision::Denied("Touch ID cancelled or failed".into()),
        Ok(Err(e)) => Decision::Denied(e),
        Err(e) => Decision::Denied(format!("authentication task failed: {e}")),
    }
}

impl AppApprover {
    pub fn new(app: AppHandle) -> Self {
        Self {
            app,
            pending: Mutex::new(HashMap::new()),
        }
    }

    pub fn pending(&self) -> Vec<ApprovalRequest> {
        let mut v: Vec<_> = locked(&self.pending)
            .values()
            .map(|p| p.req.clone())
            .collect();
        v.sort_by_key(|r| r.created_at);
        v
    }

    /// `remember_secs`: the duration the user picked ("1 day", 0 for
    /// "Always"); it must be one the request offered.
    pub async fn resolve(
        &self,
        id: &str,
        approve: bool,
        remember_secs: Option<u64>,
        swap: Swap,
    ) -> Result<Decision, String> {
        let (mut reason, offer) = {
            let map = locked(&self.pending);
            map.get(id)
                .map(|p| (p.req.short_reason(), p.req.remember.clone()))
                .ok_or("this request is no longer pending")?
        };
        // Touch ID names the key given, not only the one asked for.
        if !swap.is_empty() {
            let given: Vec<String> = swap
                .iter()
                .map(|(asked, given)| format!("{given} for {asked}"))
                .collect();
            reason = format!("{reason}, giving {}", given.join(", "));
        }
        if let Some(secs) = remember_secs {
            if !offer.as_ref().is_some_and(|o| o.allows(secs)) {
                return Err("that duration was not offered".into());
            }
        }
        let mut decision = if approve {
            system_auth(reason).await
        } else {
            Decision::Denied("denied in gmgo app".into())
        };
        // A denied Touch ID leaves the request pending so the user can retry
        // or explicitly deny; an explicit deny or a success resolves it.
        if approve && !decision.is_approved() {
            return Ok(decision);
        }
        if let (true, Some(secs)) = (approve, remember_secs) {
            decision = Decision::ApprovedFor(secs);
        }
        if approve && !swap.is_empty() {
            decision = Decision::Swapped {
                secs: remember_secs,
                swap,
            };
        }
        // The request may have been answered while the Touch ID sheet was
        // up: it timed out (and went to the queue, if it could), or another
        // click answered it. Saying "approved" then would be untrue.
        let Some(p) = locked(&self.pending).remove(id) else {
            return Err(
                "too late: this request was already answered or timed out (a queued one waits \
                 under Agent access → Waiting for you)"
                    .into(),
            );
        };
        let _ = p.tx.send(decision.clone());
        let _ = self.app.emit(EVENT_DONE, id);
        Ok(decision)
    }

    fn show_window(&self) {
        crate::quick::show_window(&self.app);
    }
}

#[async_trait]
impl Approver for AppApprover {
    async fn approve(&self, req: ApprovalRequest) -> Decision {
        if matches!(req.requester, Requester::Gui) {
            return system_auth(req.short_reason()).await;
        }
        let (tx, rx) = oneshot::channel();
        let id = req.id.clone();
        locked(&self.pending).insert(
            id.clone(),
            Pending {
                req: req.clone(),
                tx,
            },
        );
        self.show_window();
        let _ = self.app.emit(EVENT_REQUEST, &req);

        // Remove the entry however we leave (including the timeout wrapper
        // dropping this future).
        struct Cleanup<'a>(&'a AppApprover, String);
        impl Drop for Cleanup<'_> {
            fn drop(&mut self) {
                if locked(&self.0.pending).remove(&self.1).is_some() {
                    let _ = self.0.app.emit(EVENT_DONE, &self.1);
                }
            }
        }
        let _cleanup = Cleanup(self, id);

        rx.await
            .unwrap_or_else(|_| Decision::Denied("approval window closed".into()))
    }

    fn describe(&self) -> String {
        if gmgo_platform::authentication_available() {
            "gmgo app + Touch ID".into()
        } else if CLICK_ALONE {
            "gmgo app (dev build: a click approves, no system authentication)".into()
        } else {
            "gmgo app (Touch ID or the login password is unavailable: approvals are refused)".into()
        }
    }
}
