//! Allow all: for a time the person chooses in the app, every agent's proxy
//! token and run is approved without asking, so work left running doesn't
//! stop on a prompt. What it gave ends with it, and what it let through is
//! kept for the person to read when they are back.
//!
//! It lives in memory only: a restart ends it.

use gmgo_core::audit::AuditEvent;
use gmgo_core::now;
use gmgo_core::proto::*;
use gmgo_core::time::human_duration;

use crate::access::{QueueState, Retry};
use crate::approval::{AgentInfo, ApprovalRequest, Requester};
use crate::state::{invalid, locked, Daemon};
use crate::text::hex_id;

/// What Allow all approves: using keys. A reveal or a copy would put a
/// value in the agent's context, and a change can't be taken back, so those
/// still ask.
pub(crate) const COVERS: &[&str] = &["run", "issue_token", "issue_token_to"];

pub(crate) struct Window {
    id: String,
    until: u64,
    /// Proxy tokens it gave, revoked when it ends early.
    tokens: Vec<String>,
}

#[derive(Default)]
pub(crate) struct Away {
    window: Option<Window>,
    started_at: Option<u64>,
    ended_at: Option<u64>,
    allowed: Vec<AwayEntry>,
}

impl Daemon {
    /// When Allow all ends, while it is on. One whose time ran out is closed
    /// here; its tokens expire on their own then.
    pub fn allow_all_until(&self) -> Option<u64> {
        let t = now();
        let ran_out = {
            let mut a = locked(&self.away);
            match &a.window {
                Some(w) if w.until <= t => {
                    let w = a.window.take();
                    a.ended_at = w.as_ref().map(|w| w.until);
                    w
                }
                _ => None,
            }
        };
        if let Some(w) = ran_out {
            self.audit(
                AuditEvent::new("allow_all", "end").detail(format!("{}: time ran out", w.id)),
            );
        }
        locked(&self.away).window.as_ref().map(|w| w.until)
    }

    pub(crate) fn allowed_away_count(&self) -> usize {
        locked(&self.away).allowed.len()
    }

    /// The person turns Allow all on in the app, with Touch ID. Turned on
    /// again while on, it runs from now and keeps what it let through.
    pub(crate) async fn start_allow_all(&self, secs: u64, who: &Requester) -> Response {
        if !matches!(who, Requester::Gui) {
            return Response::err(ErrorCode::Denied, "Allow all is turned on in the gmgo app");
        }
        if !ALLOW_ALL_CHOICES.contains(&secs) {
            return invalid("Allow all lasts 1, 4 or 8 hours");
        }
        let decision = self
            .approver
            .approve(ApprovalRequest {
                id: format!("apr_{}", hex_id()),
                action: "allow_all".into(),
                title: format!("Allow all agent requests for {}", human_duration(secs)),
                details: vec![
                    "Agents get proxy tokens and run commands with your keys, passwords \
                     included, without asking."
                        .into(),
                    "Reveal, copy and changes still ask. Lock ends it.".into(),
                ],
                requester: who.clone(),
                created_at: now(),
                remember: None,
                picked: None,
                swappable: Vec::new(),
            })
            .await;
        if !decision.is_approved() {
            return Response::err(ErrorCode::Denied, "not approved");
        }
        let t = now();
        let until = t + secs;
        let id = {
            let mut a = locked(&self.away);
            match &mut a.window {
                Some(w) => {
                    w.until = until;
                    w.id.clone()
                }
                None => {
                    let id = format!("all_{}", hex_id());
                    a.window = Some(Window {
                        id: id.clone(),
                        until,
                        tokens: Vec::new(),
                    });
                    a.started_at = Some(t);
                    a.ended_at = None;
                    a.allowed.clear();
                    id
                }
            }
        };
        self.audit(
            AuditEvent::new("allow_all", "start")
                .actor(who.label())
                .detail(format!("{id}: for {}", human_duration(secs))),
        );
        Response::ok(&self.away_report())
    }

    /// End Allow all now, revoking the proxy tokens it gave. `why` is for
    /// the audit log ("ended in the app", "Lock").
    pub(crate) fn end_allow_all(&self, who: &Requester, why: &str) -> Option<usize> {
        let w = {
            let mut a = locked(&self.away);
            let w = a.window.take()?;
            a.ended_at = Some(now());
            w
        };
        let revoked = {
            let mut v = self.vault_mut();
            w.tokens
                .iter()
                .filter(|id| v.revoke_token(id).is_ok())
                .count()
        };
        self.audit(
            AuditEvent::new("allow_all", "end")
                .actor(who.label())
                .detail(format!("{}: {why}; revoked {revoked} tokens", w.id)),
        );
        Some(revoked)
    }

    pub(crate) fn away_report(&self) -> AwayReport {
        let until = self.allow_all_until();
        let a = locked(&self.away);
        AwayReport {
            until,
            started_at: a.started_at,
            ended_at: a.ended_at,
            allowed: a.allowed.clone(),
        }
    }

    pub(crate) fn dismiss_away_report(&self, who: &Requester) -> Response {
        if !matches!(who, Requester::Gui) {
            return Response::err(ErrorCode::Denied, "the list is cleared in the gmgo app");
        }
        if self.allow_all_until().is_some() {
            return invalid("Allow all is still on");
        }
        *locked(&self.away) = Away::default();
        Response::ok(&serde_json::json!({}))
    }

    /// The gate's step for Allow all: `Some(until)` when it approves this
    /// request. A request of the same agent still waiting in the queue
    /// leaves it, approved; one the person denied there stays denied.
    pub(crate) fn approve_away(
        &self,
        action: &str,
        title: &str,
        secrets: &[String],
        who: &Requester,
        queued: Option<(&AgentInfo, &str)>,
    ) -> Option<u64> {
        if !COVERS.contains(&action) || !matches!(who, Requester::Process { .. }) {
            return None;
        }
        let until = self.allow_all_until()?;
        if let Some((agent, fp)) = queued {
            let t = now();
            let mut q = locked(&self.queue);
            q.prune(t);
            match q.retry(agent, fp) {
                Some(Retry::Denied(_)) => return None,
                Some(Retry::Waiting(id)) => {
                    q.decide(
                        &id,
                        QueueState::Approved {
                            remember_secs: None,
                        },
                        t,
                    );
                    q.retry(agent, fp);
                }
                Some(Retry::Approved { .. }) | None => {}
            }
        }
        let mut a = locked(&self.away);
        a.window.as_ref()?;
        a.allowed.push(AwayEntry {
            at: now(),
            actor: who.added_by().unwrap_or_default(),
            action: action.to_string(),
            title: title.to_string(),
            secrets: secrets.to_vec(),
        });
        Some(until)
    }

    /// A proxy token Allow all gave: ending it early revokes the token.
    pub(crate) fn note_away_token(&self, id: &str) {
        if let Some(w) = &mut locked(&self.away).window {
            w.tokens.push(id.to_string());
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use gmgo_core::keystore::FileKeyStore;
    use gmgo_core::paths::Paths;

    use super::*;
    use crate::approval::AutoApprove;
    use crate::state::Config;

    #[tokio::test]
    async fn time_running_out_ends_it_and_keeps_what_it_let_through() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::at(dir.path());
        let keys = FileKeyStore::new(paths.key_file());
        let d = Daemon::open(Config::new(paths), &keys, Arc::new(AutoApprove)).unwrap();
        d.start_allow_all(3600, &Requester::Gui).await;
        let agent = Requester::Process {
            pid: Some(1),
            command: Some("claude".into()),
            parent: None,
            agent: None,
        };
        assert!(d.approve_away("run", "t", &[], &agent, None).is_some());
        if let Some(w) = &mut locked(&d.away).window {
            w.until = now() - 1;
        }
        assert_eq!(d.allow_all_until(), None);
        assert!(d.approve_away("run", "t", &[], &agent, None).is_none());
        let r = d.away_report();
        assert_eq!((r.allowed.len(), r.ended_at.is_some()), (1, true));
        assert_eq!(d.allowed_away_count(), 1);
    }
}
