//! Ways past the approval prompt:
//!
//! * [`Grant`]: a remembered approval for a set of secrets. "1 day" or
//!   "Always" (until Lock) on a proxy token or a `run` (that exact command)
//!   covers every session of that agent program and is saved in the vault,
//!   so a restart keeps it; "1 hour" on a `reveal`, a `copy`, or a request
//!   from a program with no name covers only the agent process that asked
//!   and lives in memory.
//! * [`Queue`]: agent requests nobody answered in time. Instead of failing,
//!   they wait for the user, who reviews each one in the app. When the agent
//!   sends the same request again it goes through once approved. Memory only.

use gmgo_core::approvals::SavedApproval;
use gmgo_core::rules::AccessRule;
use serde::{Deserialize, Serialize};

use crate::approval::{AgentInfo, ApprovalRequest, Swap};

/// Unanswered requests wait this long for the user.
pub const QUEUE_WAIT_SECS: u64 = 12 * 3600;
/// An approved request the agent has not retried yet, or a denied one that
/// still answers retries, is kept this long.
pub const QUEUE_DECIDED_SECS: u64 = 3600;
/// Waiting requests per agent process; more are refused, so one agent
/// cannot flood the queue.
pub const QUEUE_MAX_PER_AGENT: usize = 5;
/// Waiting requests per agent program: a new process per request (a fresh
/// `python3 -c` wrapper is a new "agent") gets no more than this.
pub const QUEUE_MAX_PER_PROGRAM: usize = 10;
/// Waiting requests in all, however many processes ask.
pub const QUEUE_MAX: usize = 25;
/// A token or run issued under a remembered approval lives at most this
/// long. The approval outlives it, so the next one is issued without asking.
pub const SESSION_MAX_SECS: u64 = 24 * 3600;

/// A remembered approval: the agent may repeat `action` on (a subset of)
/// `secrets` until `expires_at`, or until Lock when that is `None`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Grant {
    pub id: String,
    pub action: String,
    pub secrets: Vec<String>,
    /// The agent process it covers, when it covers one process only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<AgentInfo>,
    pub agent_label: String,
    /// The agent program it covers, any session of it (`claude`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program: Option<String>,
    pub created_at: u64,
    pub expires_at: Option<u64>,
    /// For proxy tokens: the request rules that were approved. Later tokens
    /// pass only with the same rules (or any, if none were approved).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules: Option<Vec<AccessRule>>,
    /// For everything else (`run`, `reveal`, `copy`): the approved request's
    /// [`fingerprint`]. Only that exact request passes again: the same
    /// command, env bindings, proxy secrets, rules and ttl.
    #[serde(skip)]
    pub fingerprint: Option<String>,
    /// The address a saved token approval names, from a vault written while
    /// keys had one. Shown only; gmgo never sets it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// Keys the person swapped when approving: a covered request gets them
    /// again, after a restart too.
    #[serde(default, skip_serializing_if = "Swap::is_empty")]
    pub swap: Swap,
}

impl Grant {
    /// The agent program it was given to: its program, else the one process's.
    pub fn agent_program(&self) -> Option<String> {
        self.program
            .clone()
            .or_else(|| self.agent.as_ref().map(AgentInfo::name))
    }

    pub fn covers(
        &self,
        action: &str,
        agent: &AgentInfo,
        secrets: &[String],
        rules: Option<&[AccessRule]>,
        fingerprint: Option<&str>,
    ) -> bool {
        let agent_ok = match (&self.program, &self.agent) {
            (Some(program), _) => agent.program().as_deref() == Some(program.as_str()),
            (None, Some(a)) => a == agent,
            (None, None) => false,
        };
        let rules_ok = match (&self.rules, rules) {
            (None, _) => true,
            (Some(approved), Some(asked)) => approved.is_empty() || approved == asked,
            (Some(_), None) => false,
        };
        let request_ok = match &self.fingerprint {
            None => true,
            Some(approved) => fingerprint == Some(approved.as_str()),
        };
        self.action == action
            && agent_ok
            && !secrets.is_empty()
            && secrets.iter().all(|s| self.secrets.contains(s))
            && rules_ok
            && request_ok
    }

    pub fn live(&self, t: u64) -> bool {
        self.expires_at.is_none_or(|e| e > t)
    }

    /// When a token or run issued under this grant at `t` must end: with the
    /// grant, and within [`SESSION_MAX_SECS`].
    pub fn session_end(&self, t: u64) -> u64 {
        let cap = t.saturating_add(SESSION_MAX_SECS);
        self.expires_at.map_or(cap, |e| e.min(cap))
    }

    /// What the vault keeps of a program-wide grant; `None` for one that
    /// covers a single process, which a restart ends anyway.
    pub fn saved(&self) -> Option<SavedApproval> {
        Some(SavedApproval {
            id: self.id.clone(),
            action: self.action.clone(),
            secrets: self.secrets.clone(),
            program: self.program.clone()?,
            created_at: self.created_at,
            expires_at: self.expires_at,
            rules: self.rules.clone(),
            fingerprint: self.fingerprint.clone(),
            address: self.address.clone(),
            swap: self.swap.clone(),
        })
    }

    /// A kept approval, back in force after a restart. One that names no
    /// exact request is dropped unless it is for proxy tokens: without a
    /// fingerprint a `run` grant would pass any command. One for `*` (every
    /// key, later ones too) is dropped as well.
    pub fn from_saved(s: SavedApproval) -> Option<Self> {
        if s.action != "issue_token" && s.fingerprint.is_none() {
            return None;
        }
        if crate::gate::covers_every_key(&s.secrets) {
            return None;
        }
        Some(Self {
            id: s.id,
            action: s.action,
            secrets: s.secrets,
            agent: None,
            agent_label: s.program.clone(),
            program: Some(s.program),
            created_at: s.created_at,
            expires_at: s.expires_at,
            rules: s.rules,
            fingerprint: s.fingerprint,
            address: s.address,
            swap: s.swap,
        })
    }
}

/// Identifies "the same request" when an agent retries one that was
/// queued: the access-relevant fields (secrets, command, env, rules, ttl),
/// never the free-text label an agent may reword.
pub fn fingerprint(action: &str, secrets: &[String], fields: serde_json::Value) -> String {
    let mut secrets = secrets.to_vec();
    secrets.sort();
    secrets.dedup();
    let canon = serde_json::json!({ "action": action, "secrets": secrets, "fields": fields });
    gmgo_core::vault::hash_token(&canon.to_string())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum QueueState {
    Waiting,
    /// Approved in the app; `remember_secs` if the user also chose a duration.
    Approved {
        remember_secs: Option<u64>,
    },
    Denied,
}

/// A request waiting in (or decided through) the queue.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Queued {
    /// What the user is shown: the same as the popup would have.
    pub request: ApprovalRequest,
    #[serde(flatten)]
    pub state: QueueState,
    pub queued_at: u64,
    pub expires_at: u64,
    #[serde(skip)]
    pub(crate) fingerprint: String,
    #[serde(skip)]
    pub(crate) secrets: Vec<String>,
    #[serde(skip)]
    pub(crate) rules: Option<Vec<AccessRule>>,
}

impl Queued {
    pub fn id(&self) -> &str {
        &self.request.id
    }

    fn agent(&self) -> Option<&AgentInfo> {
        self.request.requester.agent()
    }
}

/// What a retry finds in the queue.
pub enum Retry {
    Waiting(String),
    Denied(String),
    /// Approved: the item is taken out of the queue (it passes once).
    Approved {
        id: String,
        remember_secs: Option<u64>,
        secrets: Vec<String>,
        rules: Option<Vec<AccessRule>>,
    },
}

#[derive(Debug, Default)]
pub struct Queue(Vec<Queued>);

impl Queue {
    pub fn prune(&mut self, now: u64) {
        self.0.retain(|q| q.expires_at > now);
    }

    /// Look up `agent`'s earlier request with this fingerprint. An approved
    /// one is removed in the same step, so two concurrent retries cannot
    /// both pass.
    pub fn retry(&mut self, agent: &AgentInfo, fingerprint: &str) -> Option<Retry> {
        let i = self
            .0
            .iter()
            .position(|q| q.fingerprint == fingerprint && q.agent() == Some(agent))?;
        Some(match self.0[i].state.clone() {
            QueueState::Waiting => Retry::Waiting(self.0[i].id().to_string()),
            QueueState::Denied => Retry::Denied(self.0[i].id().to_string()),
            QueueState::Approved { remember_secs } => {
                let q = self.0.remove(i);
                Retry::Approved {
                    id: q.request.id,
                    remember_secs,
                    secrets: q.secrets,
                    rules: q.rules,
                }
            }
        })
    }

    /// Add a request, unless its agent, its agent's program or everyone
    /// together already has too many waiting.
    pub fn park(&mut self, q: Queued) -> Result<String, String> {
        let waiting: Vec<&Queued> = self
            .0
            .iter()
            .filter(|x| x.state == QueueState::Waiting)
            .collect();
        if waiting.len() >= QUEUE_MAX {
            return Err(format!(
                "{} requests are already waiting for the user",
                waiting.len()
            ));
        }
        let same_agent = waiting.iter().filter(|x| x.agent() == q.agent()).count();
        if same_agent >= QUEUE_MAX_PER_AGENT {
            return Err(format!(
                "{same_agent} requests from this agent are already waiting for the user"
            ));
        }
        if let Some(program) = q.agent().and_then(AgentInfo::program) {
            let same_program = waiting
                .iter()
                .filter(|x| x.agent().and_then(AgentInfo::program).as_ref() == Some(&program))
                .count();
            if same_program >= QUEUE_MAX_PER_PROGRAM {
                return Err(format!(
                    "{same_program} requests from {program} are already waiting for the user"
                ));
            }
        }
        let id = q.id().to_string();
        self.0.push(q);
        Ok(id)
    }

    pub fn waiting(&self, id: &str) -> Option<&Queued> {
        self.0
            .iter()
            .find(|q| q.id() == id && q.state == QueueState::Waiting)
    }

    /// Record the user's decision on a waiting request.
    pub fn decide(&mut self, id: &str, state: QueueState, now: u64) -> bool {
        match self
            .0
            .iter_mut()
            .find(|q| q.id() == id && q.state == QueueState::Waiting)
        {
            Some(q) => {
                q.state = state;
                q.expires_at = now + QUEUE_DECIDED_SECS;
                true
            }
            None => false,
        }
    }

    pub fn waiting_count(&self) -> usize {
        self.0
            .iter()
            .filter(|q| q.state == QueueState::Waiting)
            .count()
    }

    pub fn list(&self) -> Vec<Queued> {
        self.0.clone()
    }

    /// Lock: approvals the agents have not used yet are dropped.
    pub fn drop_approved(&mut self) -> usize {
        let before = self.0.len();
        self.0
            .retain(|q| !matches!(q.state, QueueState::Approved { .. }));
        before - self.0.len()
    }
}

/// Build a queue entry for a request that got no answer.
pub fn queued(
    request: ApprovalRequest,
    fingerprint: String,
    secrets: &[String],
    rules: Option<&[AccessRule]>,
    now: u64,
) -> Queued {
    Queued {
        request,
        state: QueueState::Waiting,
        queued_at: now,
        expires_at: now + QUEUE_WAIT_SECS,
        fingerprint,
        secrets: secrets.to_vec(),
        rules: rules.map(<[AccessRule]>::to_vec),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn saved(action: &str) -> SavedApproval {
        SavedApproval {
            id: "grant_1".into(),
            action: action.into(),
            secrets: vec!["openai".into()],
            program: "claude".into(),
            created_at: 1,
            expires_at: None,
            rules: None,
            fingerprint: Some("fp".into()),
            address: None,
            swap: Default::default(),
        }
    }

    fn ask_from(pid: u32, command: &str) -> Queued {
        let request = ApprovalRequest {
            id: format!("apr_{pid}"),
            action: "run".into(),
            title: "Run `x`".into(),
            details: vec![],
            requester: crate::approval::Requester::Process {
                pid: Some(pid + 1000),
                command: Some("gmgo run".into()),
                parent: None,
                agent: Some(AgentInfo {
                    pid,
                    started: "Mon Nov 23 09:00:00 2026".into(),
                    command: command.into(),
                }),
            },
            created_at: 1,
            remember: None,
            picked: None,
            swappable: Vec::new(),
        };
        queued(request, format!("fp{pid}"), &["db".into()], None, 1)
    }

    #[test]
    fn the_queue_has_room_per_process_per_program_and_in_all() {
        let mut q = Queue::default();
        // A new process for each request still meets the program's cap.
        for pid in 0..QUEUE_MAX_PER_PROGRAM as u32 {
            q.park(ask_from(pid, "node /usr/local/bin/claude")).unwrap();
        }
        let e = q
            .park(ask_from(100, "node /usr/local/bin/claude"))
            .unwrap_err();
        assert!(e.contains("from claude"), "{e}");
        // Processes with no program name meet the overall cap.
        let mut pid = 200;
        while q.waiting_count() < QUEUE_MAX {
            q.park(ask_from(pid, "python3 -c x")).unwrap();
            pid += 1;
        }
        let e = q.park(ask_from(pid, "python3 -c x")).unwrap_err();
        assert!(e.starts_with(&format!("{QUEUE_MAX} requests")), "{e}");
    }

    #[test]
    fn exact_runs_and_tokens_come_back_after_a_restart() {
        assert!(Grant::from_saved(saved("run")).is_some());
        assert!(Grant::from_saved(saved("issue_token")).is_some());
        let mut every_key = saved("issue_token");
        every_key.secrets = vec!["*".into()];
        assert!(Grant::from_saved(every_key).is_none());
        let mut any_command = saved("run");
        any_command.fingerprint = None;
        assert!(Grant::from_saved(any_command).is_none());
    }
}
