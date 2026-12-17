//! Fields exposed by governance::facts. Optional declarations, reviews, arrays
//! and dynamic maps must have the same meaning even before any agents report.
use crate::records::{LIFECYCLE, RISK_TIERS, USERS};
use serde::Serialize;

#[derive(Serialize)]
pub(crate) struct Field {
    key: &'static str,
    label: &'static str,
    kind: &'static str,
    options: &'static [&'static str],
}

const fn field(key: &'static str, label: &'static str, kind: &'static str) -> Field {
    Field {
        key,
        label,
        kind,
        options: &[],
    }
}

const fn choice(key: &'static str, label: &'static str, options: &'static [&'static str]) -> Field {
    Field {
        key,
        label,
        kind: "choice",
        options,
    }
}

pub(crate) const FIELDS: &[Field] = &[
    field("reviewed", "Current approval", "boolean"),
    field("declared", "Owner declared", "boolean"),
    field("review_expired", "Approval expired", "boolean"),
    choice("declaration.lifecycle", "Lifecycle stage", &LIFECYCLE),
    choice("declaration.users_served", "Audience", &USERS),
    choice("declaration.risk_tier", "Declared risk tier", &RISK_TIERS),
    field("declaration.team", "Owning team", "text"),
    field("declaration.owner", "Owner", "text"),
    field("declaration.business_unit", "Business unit", "text"),
    field("agent.models.0", "Pinned model", "present"),
    field("agent.sources.1", "Multiple runtimes", "present"),
    field("drift.0", "New capability since review", "present"),
    field("risk_changed.0", "Capability risk changed", "present"),
    field("exposure.external_effects", "External actions", "boolean"),
    field(
        "exposure.irreversible_external",
        "Irreversible external actions",
        "boolean",
    ),
    field(
        "exposure.human_approved_authority",
        "Human-approved authority",
        "boolean",
    ),
    field("exposure.restricted_data", "Restricted data", "boolean"),
    field("exposure.confidential_data", "Confidential data", "boolean"),
    field("exposure.browser", "Browser access", "boolean"),
    field("exposure.computer", "Computer access", "boolean"),
    field("exposure.physical", "Physical effects", "boolean"),
    field("exposure.approval_gates", "Approval gates", "number"),
    field("activity.runs", "Runs", "number"),
    field("activity.child_runs", "Child runs", "number"),
    field("activity.approvals_required", "Approvals required", "number"),
    field("activity.approvals_redeemed", "Approvals redeemed", "number"),
    field("activity.escalations", "Escalations", "number"),
    field("activity.unresolved_effects", "Unresolved effects", "number"),
    field("activity.repeated_effects", "Repeated effects", "number"),
    field("activity.loops", "Loops", "number"),
    field("activity.low_scores", "Low scores", "number"),
    field(
        "activity.output_schema_violations",
        "Output schema violations",
        "number",
    ),
];

/// JsonLogic also supports advanced paths beyond the simple condition builder.
pub(crate) fn known(path: &str) -> bool {
    if FIELDS.iter().any(|f| f.key == path) {
        return true;
    }
    let parts: Vec<_> = path.split('.').collect();
    if parts.iter().any(|s| s.is_empty()) {
        return false;
    }
    let index = |s: &str| s.parse::<usize>().is_ok();
    let list = |tail: &[&str]| tail.is_empty() || (tail.len() == 1 && index(tail[0]));
    match parts.as_slice() {
        ["agent" | "declaration" | "review" | "exposure" | "activity" | "controls"] => true,
        ["agent", "key" | "agent_id" | "agent_urn"] => true,
        [
            "agent",
            "sources" | "tenants" | "packs" | "intents" | "models" | "evaluators",
            tail @ ..,
        ]
        | [
            "declaration",
            "data_categories" | "regulatory_contexts" | "models",
            tail @ ..,
        ]
        | ["review", "conditions" | "capabilities", tail @ ..]
        | ["exposure", "data_scopes", tail @ ..]
        | [
            "controls",
            "required" | "features" | "admitted_profiles" | "admitted_controls",
            tail @ ..,
        ]
        | ["drift" | "risk_changed", tail @ ..] => list(tail),
        [
            "declaration",
            "declared_by" | "declared_at" | "purpose" | "lifecycle_changed_at" | "lifecycle_request",
        ] => true,
        [
            "review",
            "decision" | "notes" | "graph_digest" | "required_profile" | "reviewed_by" | "reviewed_at" | "expires_at",
        ] => true,
        ["review", "capability_risks", ..] => true,
        ["controls", "required_profile" | "missing"] => true,
        ["controls", "missing", _, tail @ ..] => list(tail),
        ["activity", "scores" | "decisions" | "first_seen" | "last_seen"] => true,
        ["activity", "runs_by_status" | "refusals", tail @ ..] => tail.len() <= 1,
        ["capabilities"] => true,
        ["capabilities", n, tail @ ..] if index(n) => match tail {
            []
            | [
                "id" | "adapter" | "effect" | "authority" | "reversibility" | "interaction" | "data_scope"
                | "approval_mode" | "surfaced" | "used" | "risk_conflict",
            ] => true,
            ["interactions" | "packs", rest @ ..] => list(rest),
            _ => false,
        },
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn optional_and_dynamic_facts_do_not_depend_on_a_sample_agent() {
        for path in [
            "review.decision",
            "declaration.team",
            "agent.models.2",
            "controls.missing.eu.1",
            "activity.refusals.policy",
            "capabilities.0.used",
        ] {
            assert!(known(path), "{path}");
        }
        for path in [
            "",
            "unknown",
            "review.severity",
            "declaration.team.id",
            "activity.loops.extra",
            "agent.models.missing",
            "capabilities.0.invalid",
        ] {
            assert!(!known(path), "{path}");
        }
    }
}
