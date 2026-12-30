//! Obligations: what must be satisfied before an action may run, typed by the
//! authority that can satisfy it.
//!
//! A decision's `ask` reasons are obligations. A person's approval of an action
//! satisfies only the obligations it was granted against, and only kinds an approval
//! can satisfy: an unknown outcome needs reconciliation with evidence, an operation
//! in progress needs its outcome, and neither is cleared by approving the repeat.
//! Prohibitions (`deny`) are not obligations: nothing granted here lifts them.

use serde::{Deserialize, Serialize};

use crate::decide::{Decision, Reason};
use crate::policy::Verdict;

pub const OBLIGATION_SCHEMA: &str = "contextos.endpoint.obligation.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObligationKind {
    /// A person reviews this exact action.
    ActionApproval,
    /// The action needs authority the session does not have (a task authorization,
    /// an environment, an elevation).
    AdditionalAuthority,
    /// The policy's own state or a configuration pin is in question.
    PolicyException,
    /// The action reaches a resource outside what the policy grants by default.
    ResourceAccess,
    /// An earlier operation on the same target has no known outcome.
    OutcomeReconciliation,
    /// Another operation on the same exclusive target is in progress.
    ExclusiveOperation,
    /// Emergency authority, outside the ordinary approval path.
    BreakGlass,
    /// The contextual evaluator flagged the action.
    SecurityReview,
    /// Evidence must be verified before the action proceeds.
    EvidenceVerification,
    /// Data leaves the machine or a trust boundary.
    DataEgress,
}

impl ObligationKind {
    /// The kind a decision reason's code belongs to.
    #[must_use]
    pub fn of(code: &str) -> Self {
        match code {
            "prior_outcome_unknown" => Self::OutcomeReconciliation,
            "operation_in_progress" => Self::ExclusiveOperation,
            "evaluator" => Self::SecurityReview,
            "tainted_egress"
            | "secret_egress"
            | "credential_to_unknown_host"
            | "upload_unknown_host"
            | "upload_unresolved"
            | "secret_in_arguments"
            | "secret_commit"
            | "secret_into_file"
            | "dump_environment" => Self::DataEgress,
            "sensitive_read"
            | "sensitive_read_redacted"
            | "write_outside_roots"
            | "write_protected"
            | "delete_outside_roots"
            | "write_unresolved"
            | "delete_unresolved" => Self::ResourceAccess,
            "untrusted_effects"
            | "operation_not_authorized"
            | "outside_task_authorization"
            | "environment"
            | "unknown_environment"
            | "inferred_environment"
            | "environment_unverified"
            | "privilege_escalation" => Self::AdditionalAuthority,
            "policy_stale"
            | "policy_invalid"
            | "fleet_suspended"
            | "mcp_drift"
            | "mcp_unpinned"
            | "mcp_server_not_allowed"
            | "endpoint_admin" => Self::PolicyException,
            _ => Self::ActionApproval,
        }
    }

    /// Whether a person's approval of the action can satisfy it. Reconciliation,
    /// exclusivity, break-glass and evidence verification have their own authority.
    #[must_use]
    pub fn approvable(self) -> bool {
        !matches!(
            self,
            Self::OutcomeReconciliation | Self::ExclusiveOperation | Self::BreakGlass | Self::EvidenceVerification
        )
    }
}

/// One obligation of a decision, identified by its kind, reason code and subject.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Obligation {
    /// `kind:code:subject`, where subject is a short digest of the reason's detail.
    pub id: String,
    pub kind: ObligationKind,
    pub code: String,
    pub detail: String,
}

impl Obligation {
    #[must_use]
    pub fn from_reason(reason: &Reason) -> Self {
        let kind = ObligationKind::of(&reason.code);
        let subject = contextos_contract::canonical::sha256_text(&reason.detail);
        let short = subject
            .trim_start_matches("sha256:")
            .get(..12)
            .unwrap_or_default()
            .to_string();
        let kind_name = serde_json::to_value(kind)
            .ok()
            .and_then(|v| v.as_str().map(String::from))
            .unwrap_or_default();
        Self {
            id: format!("{kind_name}:{}:{short}", reason.code),
            kind,
            code: reason.code.clone(),
            detail: reason.detail.clone(),
        }
    }
}

/// The obligations a decision carries: its `ask` reasons other than its own
/// bookkeeping (`approved`, `executor_route`).
#[must_use]
pub fn obligations(decision: &Decision) -> Vec<Obligation> {
    let mut out: Vec<Obligation> = decision
        .reasons
        .iter()
        .filter(|r| r.verdict == Verdict::Ask && r.code != "approval_does_not_cover")
        .map(Obligation::from_reason)
        .collect();
    out.sort();
    out.dedup_by(|a, b| a.id == b.id);
    out
}

/// What a person's approval of the action covers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApprovalScope {
    /// The obligation ids the person reviewed; `None` for an approval granted without
    /// a recorded review, which covers every approvable obligation.
    pub covers: Option<Vec<String>>,
}

impl ApprovalScope {
    #[must_use]
    pub fn satisfies(&self, obligation: &Obligation) -> bool {
        obligation.kind.approvable() && self.covers.as_ref().is_none_or(|c| c.contains(&obligation.id))
    }

    /// Whether the person reviewed what the evaluator flagged. A model words the same
    /// objection differently each time, so its detail does not matter: the approval is
    /// for this exact action.
    #[must_use]
    pub fn satisfies_evaluator(&self) -> bool {
        self.covers
            .as_ref()
            .is_none_or(|c| c.iter().any(|id| id.starts_with("security_review:evaluator:")))
    }
}

/// Applies an approval to a decision: when every obligation is one the approval
/// satisfies, the action is allowed; otherwise the obligations it does not cover
/// stand, and say so.
pub fn apply_approval(decision: &mut Decision, scope: &ApprovalScope, action_digest: &str) {
    if decision.verdict != Verdict::Ask {
        return;
    }
    let open: Vec<Obligation> = obligations(decision)
        .into_iter()
        .filter(|o| !scope.satisfies(o))
        .collect();
    if open.is_empty() {
        decision.verdict = Verdict::Allow;
        decision.add(
            "approved",
            Verdict::Allow,
            format!("a person approved this exact action ({action_digest})"),
        );
    } else {
        let names: Vec<&str> = open.iter().map(|o| o.code.as_str()).collect();
        decision.add(
            "approval_does_not_cover",
            Verdict::Ask,
            format!(
                "the approval of this action does not cover {}; it needs its own authority",
                names.join(", ")
            ),
        );
    }
}

/// An `ask` that no approval can satisfy is refused: the agent's own permission
/// prompt is not the authority that reconciles an unknown outcome or ends another
/// operation, so the hook must not put it to that prompt.
pub fn refuse_unapprovable(decision: &mut Decision) {
    let blocked: Vec<String> = obligations(decision)
        .into_iter()
        .filter(|o| !o.kind.approvable())
        .map(|o| o.code)
        .collect();
    if !blocked.is_empty() {
        decision.add(
            "not_approvable",
            Verdict::Deny,
            format!(
                "{} cannot be approved: reconcile the hold (`ctx endpoint holds`, `ctx endpoint reconcile`) or wait for the operation's outcome",
                blocked.join(", ")
            ),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decision(reasons: &[(&str, Verdict)]) -> Decision {
        let mut d = Decision::default();
        for (code, verdict) in reasons {
            d.add(code, *verdict, format!("{code} detail"));
        }
        d
    }

    #[test]
    fn an_approval_satisfies_only_what_it_covers() {
        let mut d = decision(&[("push_protected", Verdict::Ask)]);
        let reviewed: Vec<String> = obligations(&d).into_iter().map(|o| o.id).collect();
        let scope = ApprovalScope { covers: Some(reviewed) };
        apply_approval(&mut d, &scope, "sha256:a");
        assert_eq!(d.verdict, Verdict::Allow);

        // A label raised after the review adds an obligation the approval never saw.
        let mut later = decision(&[("push_protected", Verdict::Ask), ("tainted_egress", Verdict::Ask)]);
        apply_approval(&mut later, &scope, "sha256:a");
        assert_eq!(later.verdict, Verdict::Ask);
        assert!(later.reasons.iter().any(|r| r.code == "approval_does_not_cover"));
    }

    #[test]
    fn no_approval_clears_an_unknown_outcome_or_an_operation_in_progress() {
        for code in ["prior_outcome_unknown", "operation_in_progress"] {
            let mut d = decision(&[(code, Verdict::Ask)]);
            apply_approval(&mut d, &ApprovalScope::default(), "sha256:a");
            assert_eq!(d.verdict, Verdict::Ask, "{code}");
            refuse_unapprovable(&mut d);
            assert_eq!(d.verdict, Verdict::Deny, "{code}: not put to the agent's prompt");
        }
        let mut denied = decision(&[("push_protected", Verdict::Deny)]);
        apply_approval(&mut denied, &ApprovalScope::default(), "sha256:a");
        assert_eq!(denied.verdict, Verdict::Deny, "a prohibition is not an obligation");
    }

    #[test]
    fn obligation_ids_are_stable_and_typed() {
        let d = decision(&[("evaluator", Verdict::Ask), ("secret_egress", Verdict::Ask)]);
        let a = obligations(&d);
        assert_eq!(a, obligations(&d));
        assert_eq!(a[0].kind, ObligationKind::DataEgress);
        assert!(a[0].id.starts_with("data_egress:secret_egress:"));
        assert_eq!(a[1].kind, ObligationKind::SecurityReview);
    }
}
