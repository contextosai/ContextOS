//! Execution grants: what a used approval authorizes, carried from the decision
//! that used it to the dispatch that runs the action.
//!
//! A ticket used to carry `approved: true`, which lost when the approval expired,
//! who granted it and what it covered. A grant keeps the approval itself (with its
//! signature) and binds it to the session, the action, the resolution of its
//! resources, the policy, the task authorization in force and the obligations the
//! person reviewed. At dispatch it is verified again: it never outlives the
//! approval, a revoked approval or authorization or a changed approver trust
//! refuses it, it is redeemed once, and it satisfies only the obligations it
//! covers. Its redemption and the ledger claim happen before anything runs.

use serde::{Deserialize, Serialize};

use crate::approval::Approval;
use crate::executor::Ticket;
use crate::obligation::{ApprovalScope, Obligation};
use crate::store::{Store, safe};

pub const GRANT_SCHEMA: &str = "contextos.endpoint.execution_grant.v1";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExecutionGrant {
    pub schema: String,
    /// The approval's identifier: one approval makes at most one grant.
    pub id: String,
    /// The approval used, as granted and signed; who approved it is its
    /// `granted_by` and `kid`.
    pub approval: Approval,
    /// The agent and session that proposed the action.
    pub requested_by: String,
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
    pub action_digest: String,
    pub resolution_digest: String,
    pub policy_digest: String,
    /// The task authorization in force when it was issued.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization: Option<String>,
    /// The obligations the approval satisfied when it was used.
    pub covers: Vec<Obligation>,
    pub issued_at: u64,
    /// The approval's own expiry: a grant never extends it.
    pub expires_at: u64,
}

/// What the grant is bound to, from the decision that used the approval.
#[derive(Debug, Clone)]
pub struct Binding<'a> {
    pub requested_by: &'a str,
    pub session_id: &'a str,
    pub tool_call_id: Option<&'a str>,
    pub action_digest: &'a str,
    pub resolution_digest: &'a str,
    pub policy_digest: &'a str,
    pub authorization: Option<&'a str>,
}

impl ExecutionGrant {
    #[must_use]
    pub fn issue(approval: Approval, binding: &Binding<'_>, covers: Vec<Obligation>, now: u64) -> Self {
        Self {
            schema: GRANT_SCHEMA.into(),
            id: approval.id(),
            expires_at: approval.expires_at,
            approval,
            requested_by: binding.requested_by.into(),
            session_id: binding.session_id.into(),
            tool_call_id: binding.tool_call_id.map(String::from),
            action_digest: binding.action_digest.into(),
            resolution_digest: binding.resolution_digest.into(),
            policy_digest: binding.policy_digest.into(),
            authorization: binding.authorization.map(String::from),
            covers,
            issued_at: now,
        }
    }

    /// What the grant satisfies in the decision at dispatch.
    #[must_use]
    pub fn scope(&self) -> ApprovalScope {
        // Never more than the approval itself covers.
        let within = |id: &String| self.approval.covers.as_ref().is_none_or(|c| c.contains(id));
        ApprovalScope {
            covers: Some(self.covers.iter().map(|o| o.id.clone()).filter(within).collect()),
        }
    }

    /// Verifies the grant for `ticket` at `now`; `Err` says why it does not count.
    /// It does not redeem it: see [`Store::redeem_grant`].
    pub fn verify(&self, ticket: &Ticket, store: &Store, now: u64) -> Result<(), String> {
        let a = &self.approval;
        if self.schema != GRANT_SCHEMA || self.id != a.id() {
            return Err("the execution grant is malformed".into());
        }
        if a.action_digest != self.action_digest || self.action_digest != ticket.action_digest {
            return Err("the execution grant is for another action".into());
        }
        let session_bound = a.session_id.as_deref().is_none_or(|s| s == ticket.session_id);
        if self.session_id != ticket.session_id || !session_bound {
            return Err("the execution grant is for another session".into());
        }
        if self.resolution_digest != ticket.resolution_digest || self.policy_digest != ticket.policy_digest {
            return Err("the execution grant was issued for other resources or another policy".into());
        }
        if !a.live(now) || now >= self.expires_at || self.expires_at > a.expires_at {
            return Err(format!(
                "the approval {} expired; approve the action again and propose it again",
                self.id
            ));
        }
        if !crate::approver::approval_valid(a, &store.approvers()) {
            return Err("the approval is not signed by an approver the trust file lists now".into());
        }
        if store.revoked(&self.id) || store.approval_revoked(&self.approval) {
            return Err(format!("the approval {} was revoked", self.id));
        }
        if let Some(auth) = &self.authorization {
            let current = store
                .authorizations()
                .into_iter()
                .any(|t| &t.id == auth && t.expires_at > now);
            if store.revoked(auth) || !current {
                return Err(format!(
                    "the task authorization {auth} it was issued under is revoked or expired"
                ));
            }
        }
        if !store.approval_used(a) {
            return Err("the execution grant names an approval the endpoint did not use".into());
        }
        if store.grant_redeemed(&self.id) {
            return Err(format!("the execution grant {} was already redeemed", self.id));
        }
        Ok(())
    }
}

impl Store {
    fn redemption_marker(&self, id: &str) -> std::path::PathBuf {
        self.dir.join("grants").join("redeemed").join(safe(id))
    }

    /// Redeems grant `id`: exactly one caller gets `true`.
    #[must_use]
    pub fn redeem_grant(&self, id: &str) -> bool {
        let marker = self.redemption_marker(id);
        marker.parent().is_some_and(|d| std::fs::create_dir_all(d).is_ok())
            && std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(marker)
                .is_ok()
    }

    #[must_use]
    pub fn grant_redeemed(&self, id: &str) -> bool {
        self.redemption_marker(id).exists()
    }
}
