//! Approvals the user chose to keep: "1 day" or "Always" on an agent's proxy
//! token or `gmgo run` (that exact command). They cover every session of one
//! agent program, so they are saved in the vault and a restart keeps them.
//! Only the daemon writes them, from the user's answer to a prompt: no
//! request sets one, and they are never in a backup.

use serde::{Deserialize, Serialize};

use crate::rules::AccessRule;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedApproval {
    pub id: String,
    pub action: String,
    pub secrets: Vec<String>,
    /// The agent program it covers, by name (`claude`, `codex`).
    pub program: String,
    pub created_at: u64,
    /// `None`: until Lock ("Always").
    #[serde(default)]
    pub expires_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules: Option<Vec<AccessRule>>,
    /// For a `run`: the approved request's fingerprint, so only that exact
    /// command with those secrets passes again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    /// Legacy: the address an older token approval was kept for, shown in
    /// the app. gmgo never sets it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// Keys the person swapped when approving: asked name → key given.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub swap: std::collections::BTreeMap<String, String>,
}

impl SavedApproval {
    pub fn live(&self, t: u64) -> bool {
        self.expires_at.is_none_or(|e| e > t)
    }
}
