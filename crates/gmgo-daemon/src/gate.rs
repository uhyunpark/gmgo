//! The approval gate: every sensitive request goes through
//! [`Daemon::approve`], which asks the user unless the app's unlock window,
//! a remembered approval, Allow all or an earlier queue decision covers it.

use gmgo_core::audit::AuditEvent;
use gmgo_core::now;
use gmgo_core::proto::*;
use gmgo_core::rules::AccessRule;
use gmgo_core::time::{duration_words, human_duration};

use crate::access::{self, Grant, QueueState, Retry};
use crate::approval::{
    AgentInfo, ApprovalRequest, Decision, RememberChoice, RememberOffer, Requester, Swap, SwapOffer,
};
use crate::state::{invalid, locked, Daemon};
use crate::text::{clock, hex_id};

/// "Allow for 1 hour" on an agent's reveal or copy, and on a proxy token or
/// run from an agent whose program has no name: that agent process only.
pub const REMEMBER_SECS: u64 = 60 * 60;
/// "Always" as a duration: until Lock. Zero is no real duration, and
/// JavaScript carries it exactly, so the app sends back what it got.
pub const UNTIL_LOCK: u64 = 0;
/// What an agent's proxy token or `gmgo run` can be allowed for.
/// Either covers every session of that agent program and survives a
/// restart; Lock ends both.
pub const PROGRAM_CHOICES: &[(u64, &str)] = &[(24 * 3600, "1 day"), (UNTIL_LOCK, "Always")];
/// Actions whose remembered approvals may cover the agent program. A run's
/// covers that exact command with those secrets ([`access::fingerprint`]).
const PROGRAM_WIDE: &[&str] = &["run", "issue_token", "issue_token_to"];
/// Actions an agent approval may be remembered for. Destructive
/// or bulk actions (delete, overwrite, backup export/import) always ask.
pub(crate) const REMEMBERABLE: &[&str] =
    &["run", "reveal", "copy", "issue_token", "issue_token_to"];
/// Actions the app's unlock window covers.
const GUI_UNLOCKED: &[&str] = &["reveal", "copy"];

pub(crate) struct Ask<'a> {
    action: &'a str,
    title: String,
    details: Vec<String>,
    secrets: &'a [String],
    /// The request's access-relevant fields ([`access::fingerprint`]); set
    /// for requests an agent may retry after they were queued.
    fingerprint: Option<String>,
    /// For proxy tokens: the rules being approved. A remembered approval
    /// only covers later requests with the same rules.
    rules: Option<&'a [AccessRule]>,
    /// See [`ApprovalRequest::picked`].
    picked: Option<String>,
    /// The person may give other keys of the same type in place of these
    /// ([`ApprovalRequest::swappable`]).
    swappable: bool,
}

impl<'a> Ask<'a> {
    pub(crate) fn new(
        action: &'a str,
        title: String,
        details: Vec<String>,
        secrets: &'a [String],
    ) -> Self {
        Self {
            action,
            title,
            details,
            secrets,
            fingerprint: None,
            rules: None,
            picked: None,
            swappable: false,
        }
    }

    /// Offer the person other keys of the same type in place of the ones
    /// asked for; the caller then uses [`Daemon::approve_with`]'s swap.
    pub(crate) fn swappable(mut self) -> Self {
        self.swappable = true;
        self
    }

    pub(crate) fn picked(mut self, how: Option<String>) -> Self {
        self.picked = how;
        self
    }

    /// Let an unanswered request wait in the queue; `fields` identify it.
    pub(crate) fn queueable(mut self, fields: serde_json::Value) -> Self {
        self.fingerprint = Some(access::fingerprint(self.action, self.secrets, fields));
        self
    }

    pub(crate) fn rules(mut self, rules: &'a [AccessRule]) -> Self {
        self.rules = Some(rules);
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Approved {
    Once,
    /// Covered by a remembered approval that ends at `until`.
    Session {
        until: u64,
    },
    /// Approved by Allow all, which ends at `until`.
    Away {
        until: u64,
    },
}

impl Approved {
    /// When what this approval covers ends, if it ends before Lock.
    pub(crate) fn until(self) -> Option<u64> {
        match self {
            Approved::Once => None,
            Approved::Session { until } | Approved::Away { until } => Some(until),
        }
    }
}

impl Daemon {
    /// The durations offered: per program for a proxy token or a run whose
    /// agent program has a name, else "1 hour" for the one process.
    fn remember_choices(&self, every_session: bool) -> Vec<RememberChoice> {
        if every_session {
            PROGRAM_CHOICES
                .iter()
                .map(|(secs, label)| RememberChoice {
                    secs: *secs,
                    label: (*label).into(),
                })
                .collect()
        } else {
            let secs = self.config.remember_secs;
            vec![RememberChoice {
                secs,
                label: duration_words(secs),
            }]
        }
    }

    /// Remember an approval for `agent`, or for its program when
    /// `program_wide`; returns how it covers this request and a note for the
    /// audit log.
    #[expect(
        clippy::too_many_arguments,
        reason = "one call per way into the gate; a struct would only rename them"
    )]
    fn remember(
        &self,
        action: &str,
        secrets: &[String],
        agent: &AgentInfo,
        rules: Option<&[AccessRule]>,
        fingerprint: Option<&str>,
        program_wide: bool,
        secs: u64,
        swap: &Swap,
    ) -> (Approved, String) {
        let t = now();
        // Proxy-token sessions are bound to their rules (later tokens may have
        // another ttl); everything else to the exact request.
        let fingerprint = (action != "issue_token")
            .then(|| fingerprint.map(String::from))
            .flatten();
        if action != "issue_token" && fingerprint.is_none() {
            // Nothing to tie it to: it would cover any request.
            return (Approved::Once, "not remembered: no exact request".into());
        }
        if covers_every_key(secrets) {
            return (Approved::Once, "not remembered: every key".into());
        }
        let program = program_wide.then(|| agent.program()).flatten();
        let g = Grant {
            id: format!("grant_{}", hex_id()),
            action: action.to_string(),
            secrets: secrets.to_vec(),
            agent: program.is_none().then(|| agent.clone()),
            agent_label: program.clone().unwrap_or_else(|| agent.label()),
            program,
            created_at: t,
            expires_at: (secs != UNTIL_LOCK).then(|| t.saturating_add(secs)),
            rules: rules.map(<[AccessRule]>::to_vec),
            fingerprint,
            address: None,
            swap: swap.clone(),
        };
        let note = match g.expires_at {
            Some(_) => format!("remembered for {} as {}", human_duration(secs), g.id),
            None => format!("remembered until Lock as {}", g.id),
        };
        let until = g.session_end(t);
        let kept = g.program.is_some();
        locked(&self.grants).push(g);
        // A failure is logged; the approval holds until the next restart.
        if kept {
            let _ = self.save_grants();
        }
        (Approved::Session { until }, note)
    }

    /// Put an unanswered agent request in the queue; `why` goes in the audit
    /// log ("no answer", "requester went away").
    fn park(&self, item: access::Queued, why: &str) -> Result<String, String> {
        let detail = format!("{}: {}", item.request.action, item.request.title);
        let actor = item.request.requester.label();
        let secrets = item.secrets.join(",");
        let res = {
            let mut q = locked(&self.queue);
            q.prune(now());
            q.park(item)
        };
        let (outcome, note) = match &res {
            Ok(id) => ("queued", format!("{why}; waiting as {id}")),
            Err(full) => ("denied", format!("{why}; {full}")),
        };
        self.audit(
            AuditEvent::new("approval", outcome)
                .actor(actor)
                .secret(secrets)
                .detail(format!("{detail} ({note})")),
        );
        res
    }

    /// [`Daemon::approve_with`] for a request whose keys can't be swapped.
    pub(crate) async fn approve(
        &self,
        ask: Ask<'_>,
        who: &Requester,
    ) -> Result<Approved, Response> {
        self.approve_with(ask, who).await.map(|(a, _)| a)
    }

    /// [`Daemon::approve_unlogged`], refused while the audit log cannot be
    /// written (before asking, and if the "allowed" entry itself failed).
    /// With the keys the person gave in place of those asked for, if any.
    pub(crate) async fn approve_with(
        &self,
        ask: Ask<'_>,
        who: &Requester,
    ) -> Result<(Approved, Swap), Response> {
        let down = || {
            Response::err(
                ErrorCode::Denied,
                format!(
                    "not approved: the audit log ({}) cannot be written, so gmgo refuses \
                     sensitive actions until it can",
                    self.config.paths.audit_log().display()
                ),
            )
        };
        if !self.audit_ok()
            && !self.audit(AuditEvent::new("audit", "check").detail("audit log writable again"))
        {
            return Err(down());
        }
        let res = self.approve_unlogged(ask, who).await;
        if res.is_ok() && !self.audit_ok() {
            return Err(down());
        }
        res
    }

    /// Ask the user, unless the app's unlock window, a remembered approval,
    /// Allow all or an earlier queue decision already covers the request. Agent
    /// requests nobody answers are queued, and the caller gets
    /// [`ErrorCode::Pending`]. Every decision is audited.
    async fn approve_unlogged(
        &self,
        ask: Ask<'_>,
        who: &Requester,
    ) -> Result<(Approved, Swap), Response> {
        let Ask {
            action,
            title,
            details,
            secrets,
            fingerprint,
            rules,
            picked,
            swappable,
        } = ask;
        let none = Swap::new;
        let t = now();
        let program_wide = PROGRAM_WIDE.contains(&action);
        let secret_field = (!secrets.is_empty()).then(|| secrets.join(","));
        let audit_as = |outcome: &str, note: &str| {
            let mut ev = AuditEvent::new("approval", outcome)
                .actor(who.label())
                .detail(format!("{action}: {title}{note}"));
            if let Some(s) = &secret_field {
                ev = ev.secret(s);
            }
            self.audit(ev);
        };

        // 1. The app was unlocked with Touch ID a moment ago.
        if matches!(who, Requester::Gui) && GUI_UNLOCKED.contains(&action) {
            let window = self.settings().touch_id_secs;
            let mut until = locked(&self.gui_unlocked_until);
            if *until > t {
                *until = t + window;
                drop(until);
                audit_as("allowed", " (app unlocked)");
                return Ok((Approved::Once, none()));
            }
        }

        let agent = who.agent().filter(|_| REMEMBERABLE.contains(&action));
        // An agent's request waits while nobody answers, remembered kind or not.
        let asker = who.agent();

        // 2. The same agent was allowed to do this for a while.
        if let Some(agent) = agent {
            let found = {
                let mut grants = locked(&self.grants);
                grants.retain(|g| g.live(t));
                grants
                    .iter()
                    .find(|g| g.covers(action, agent, secrets, rules, fingerprint.as_deref()))
                    .map(|g| (g.id.clone(), g.session_end(t), g.swap.clone()))
            };
            if let Some((id, until, swap)) = found {
                audit_as(
                    "allowed",
                    &format!(" (remembered approval {id}{})", swap_note(&swap)),
                );
                return Ok((Approved::Session { until }, swap));
            }
        }

        let queue_key = asker.zip(fingerprint.clone());

        // 3. Allow all is on: the person approved agents' use of keys ahead.
        let queued = queue_key.as_ref().map(|(a, fp)| (*a, fp.as_str()));
        if let Some(until) = self.approve_away(action, &title, secrets, who, queued) {
            audit_as("allowed", " (Allow all)");
            return Ok((Approved::Away { until }, none()));
        }

        // 4. The agent is sending a request again that was queued earlier.
        if let Some((agent, fp)) = &queue_key {
            let retry = {
                let mut q = locked(&self.queue);
                q.prune(t);
                q.retry(agent, fp)
            };
            match retry {
                Some(Retry::Waiting(id)) => return Err(pending(&id)),
                Some(Retry::Denied(id)) => {
                    audit_as("denied", &format!(" (denied in the queue as {id})"));
                    return Err(Response::err(
                        ErrorCode::Denied,
                        format!("not approved: the user denied this request (queued as {id})"),
                    ));
                }
                Some(Retry::Approved {
                    id,
                    remember_secs,
                    secrets: approved_secrets,
                    rules: approved_rules,
                }) => {
                    let (approved, note) = match remember_secs {
                        Some(secs) => {
                            let (a, note) = self.remember(
                                action,
                                &approved_secrets,
                                agent,
                                approved_rules.as_deref(),
                                Some(fp),
                                program_wide,
                                secs,
                                &none(),
                            );
                            (a, format!(", {note}"))
                        }
                        None => (Approved::Once, String::new()),
                    };
                    audit_as(
                        "allowed",
                        &format!(" (approved in the queue as {id}{note})"),
                    );
                    return Ok((approved, none()));
                }
                None => {}
            }
        }

        // 5. Ask now.
        let offer = agent
            .filter(|_| !secrets.is_empty() && !covers_every_key(secrets))
            .map(|a| {
                let program = program_wide.then(|| a.program()).flatten();
                RememberOffer {
                    every_session: program.is_some(),
                    choices: self.remember_choices(program.is_some()),
                    agent: program.unwrap_or_else(|| a.label()),
                }
            });
        let swappable = if swappable && !covers_every_key(secrets) {
            self.swap_offers(secrets)
        } else {
            Vec::new()
        };
        let req = ApprovalRequest {
            id: format!("apr_{}", hex_id()),
            action: action.to_string(),
            title: title.clone(),
            details,
            requester: who.clone(),
            created_at: t,
            remember: offer.clone(),
            picked: picked.clone(),
            swappable: swappable.clone(),
        };
        // A queued request is answered with Resolve, which takes no swap:
        // its prompt offers none.
        let to_queue = queue_key.as_ref().map(|(_, fp)| {
            let mut queued = req.clone();
            queued.swappable.clear();
            access::queued(queued, fp.clone(), secrets, rules, t)
        });

        // If the caller goes away mid-approval (an agent giving up), queue the
        // request like an unanswered one, or at least leave an audit trace.
        struct OnDrop<'a> {
            d: &'a Daemon,
            queue: Option<access::Queued>,
            ev: Option<AuditEvent>,
        }
        impl Drop for OnDrop<'_> {
            fn drop(&mut self) {
                if let Some(item) = self.queue.take() {
                    let _ = self.d.park(item, "requester went away");
                } else if let Some(ev) = self.ev.take() {
                    self.d.audit(ev);
                }
            }
        }
        let mut cancelled = AuditEvent::new("approval", "cancelled")
            .actor(who.label())
            .detail(format!("{action}: {title} (requester went away)"));
        if let Some(s) = &secret_field {
            cancelled = cancelled.secret(s);
        }
        let mut guard = OnDrop {
            d: self,
            queue: to_queue.clone(),
            ev: Some(cancelled),
        };
        let decision = self.approver.approve(req).await;
        guard.queue = None;
        guard.ev = None;

        if decision.is_approved() && matches!(who, Requester::Gui) {
            // Touch ID just succeeded in the app: open the unlock window.
            let window = self.settings().touch_id_secs;
            *locked(&self.gui_unlocked_until) = now() + window;
        }
        let (remember_secs, swap) = match decision {
            Decision::Approved => (None, none()),
            Decision::ApprovedFor(secs) => (Some(secs), none()),
            Decision::Swapped { secs, swap } => {
                // The app sends it; the gate holds it to what was offered.
                if let Some((asked, given)) = swap.iter().find(|(asked, given)| {
                    !swappable
                        .iter()
                        .any(|o| &o.asked == *asked && o.choices.contains(given))
                }) {
                    audit_as("denied", &format!(" ({given} can't stand in for {asked})"));
                    return Err(Response::err(
                        ErrorCode::Denied,
                        format!("not approved: {given} can't stand in for {asked}"),
                    ));
                }
                (secs, swap)
            }
            other => return self.not_approved(other, to_queue, &audit_as),
        };
        match remember_secs {
            None => {
                audit_as("allowed", &swap_note(&swap));
                Ok((Approved::Once, swap))
            }
            Some(secs) => match (agent, &offer) {
                (Some(agent), Some(o)) if o.allows(secs) => {
                    let (approved, note) = self.remember(
                        action,
                        secrets,
                        agent,
                        rules,
                        fingerprint.as_deref(),
                        program_wide,
                        secs,
                        &swap,
                    );
                    audit_as("allowed", &format!(" ({note}){}", swap_note(&swap)));
                    Ok((approved, swap))
                }
                // A duration that was not offered counts as "once".
                _ => {
                    audit_as("allowed", &swap_note(&swap));
                    Ok((Approved::Once, swap))
                }
            },
        }
    }

    /// The answer was no, or nobody gave one.
    fn not_approved(
        &self,
        decision: Decision,
        to_queue: Option<access::Queued>,
        audit_as: &dyn Fn(&str, &str),
    ) -> Result<(Approved, Swap), Response> {
        match decision {
            Decision::NoAnswer => match to_queue {
                Some(item) => match self.park(item, "no answer") {
                    Ok(id) => Err(pending(&id)),
                    Err(why) => Err(Response::err(
                        ErrorCode::Denied,
                        format!("not approved: nobody answered and {why}"),
                    )),
                },
                None => {
                    audit_as("denied", " (no answer in time)");
                    Err(Response::err(
                        ErrorCode::Denied,
                        "not approved: nobody answered in time",
                    ))
                }
            },
            Decision::Denied(why) => {
                audit_as("denied", "");
                Err(Response::err(
                    ErrorCode::Denied,
                    format!("not approved: {why}"),
                ))
            }
            Decision::Approved | Decision::ApprovedFor(_) | Decision::Swapped { .. } => Err(
                Response::err(ErrorCode::Internal, "an approval was taken for a refusal"),
            ),
        }
    }

    /// For each key asked for, the other keys of its type the person may
    /// give instead.
    fn swap_offers(&self, secrets: &[String]) -> Vec<SwapOffer> {
        let all = self.vault().list_secrets();
        let api = |name: &str| {
            all.iter()
                .find(|m| m.name == name)
                .map(|m| matches!(m.kind, gmgo_core::model::SecretKind::Api(_)))
        };
        secrets
            .iter()
            .filter_map(|asked| {
                let kind = api(asked)?;
                let choices: Vec<String> = all
                    .iter()
                    .filter(|m| &m.name != asked)
                    .filter(|m| matches!(m.kind, gmgo_core::model::SecretKind::Api(_)) == kind)
                    .map(|m| m.name.clone())
                    .collect();
                (!choices.is_empty()).then(|| SwapOffer {
                    asked: asked.clone(),
                    choices,
                })
            })
            .collect()
    }

    /// The user's answer to a queued request. Approving always runs the
    /// approver itself (a fresh Touch ID): neither the app's unlock window
    /// nor a remembered approval covers it.
    pub(crate) async fn resolve_queued(
        &self,
        id: &str,
        approve: bool,
        remember_secs: Option<u64>,
        who: &Requester,
    ) -> Response {
        let item = {
            let mut q = locked(&self.queue);
            q.prune(now());
            q.waiting(id).cloned()
        };
        let Some(item) = item else {
            return Response::err(ErrorCode::NotFound, format!("no request {id:?} is waiting"));
        };
        let original = &item.request;
        let audit_as = |outcome: &str, note: String| {
            self.audit(
                AuditEvent::new("approval.queue", outcome)
                    .actor(who.label())
                    .secret(item.secrets.join(","))
                    .detail(format!(
                        "{id} {}: {}{note}",
                        original.action, original.title
                    )),
            );
        };
        if !approve {
            if !locked(&self.queue).decide(id, QueueState::Denied, now()) {
                return Response::err(
                    ErrorCode::NotFound,
                    format!("request {id:?} is no longer waiting"),
                );
            }
            audit_as("denied", String::new());
            return Response::ok(&serde_json::json!({ "id": id, "state": "denied" }));
        }
        // Only the person at the app approves: a socket client approving
        // (another agent, or the same one) could pick the duration itself.
        if !matches!(who, Requester::Gui) {
            return Response::err(
                ErrorCode::Denied,
                "waiting requests are approved in the gmgo app (Agent access → Waiting for you)",
            );
        }
        if let Some(secs) = remember_secs {
            if !original.remember.as_ref().is_some_and(|o| o.allows(secs)) {
                return invalid("that duration was not offered for this request");
            }
        }
        let mut details = original.details.clone();
        details.push(format!(
            "Asked by {} at {} and queued because nobody answered.",
            original.requester.label(),
            clock(item.queued_at)
        ));
        let decision = self
            .approver
            .approve(ApprovalRequest {
                id: format!("apr_{}", hex_id()),
                action: "approve_queued".into(),
                title: format!("Approve: {}", original.title),
                details,
                requester: who.clone(),
                created_at: now(),
                remember: None,
                picked: original.picked.clone(),
                swappable: Vec::new(),
            })
            .await;
        if !decision.is_approved() {
            let why = match decision {
                Decision::Denied(w) => w,
                _ => "no answer".into(),
            };
            audit_as("refused", format!(" ({why}; still waiting)"));
            return Response::err(ErrorCode::Denied, format!("not approved: {why}"));
        }
        let decided = locked(&self.queue).decide(id, QueueState::Approved { remember_secs }, now());
        if !decided {
            return Response::err(
                ErrorCode::NotFound,
                format!("request {id:?} is no longer waiting"),
            );
        }
        audit_as(
            "allowed",
            remember_secs
                .map(|s| format!(" (for {})", human_duration(s)))
                .unwrap_or_default(),
        );
        Response::ok(&serde_json::json!({ "id": id, "state": "approved" }))
    }
}

/// `*`: every key, those added later too (by an agent as well), so no
/// earlier yes may cover it.
pub(crate) fn covers_every_key(secrets: &[String]) -> bool {
    secrets.iter().any(|s| s == "*")
}

fn pending(id: &str) -> Response {
    Response::err(
        ErrorCode::Pending,
        format!(
            "waiting for the user's approval (queued as {id}): nobody answered in time. \
             Keep working on something else and send the same request again later; \
             it goes through once the user approves it in gmgo."
        ),
    )
}

/// For the audit log: which keys stood in for which.
fn swap_note(swap: &Swap) -> String {
    if swap.is_empty() {
        return String::new();
    }
    let pairs: Vec<String> = swap
        .iter()
        .map(|(asked, given)| format!("{given} for {asked}"))
        .collect();
    format!(" (gave {})", pairs.join(", "))
}

/// The keys given for `asked`: each swapped one in its place, once each.
pub(crate) fn given_names(asked: &[String], swap: &Swap) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for a in asked {
        let g = swap.get(a).unwrap_or(a);
        if !out.contains(g) {
            out.push(g.clone());
        }
    }
    out
}

/// Rules that name a key asked for name the key given instead.
pub(crate) fn given_rules(rules: &[AccessRule], swap: &Swap) -> Vec<AccessRule> {
    rules
        .iter()
        .cloned()
        .map(|mut r| {
            if let Some(g) = r.secret.as_ref().and_then(|s| swap.get(s)) {
                r.secret = Some(g.clone());
            }
            r
        })
        .collect()
}
