//! What a guard document version would have decided differently on recorded traffic.
//!
//! Calls are read from the tenant's audit chain: each governed call's
//! `authorization_decision`, and the guard decisions that may stop a call before it
//! (`risk_tier_decision`, `change_window_decision`, `environment_refusal`), name its
//! capability and time. Each call is re-decided by the risk-tier and change-window
//! guards, at the time it was made, under the version in effect now and under the
//! candidate. Arguments are not kept in the chain and run history is not replayed, so
//! the environment, secret-scan, loop and repeated-effect guards are compared as
//! settings (`not_replayed`), and shadow staging covers them on live traffic.

use contextos_gateway::guard_documents::{GuardSet, differences, outcomes};
use contextos_gateway::risk_tiers::RiskTier;
use contextos_store::LogRow;
use serde::Deserialize;
use serde_json::{Value, json};

/// Audit entries read per simulation at most.
pub const MAX_ENTRIES: usize = 5000;
/// Changed calls listed at most (all are counted).
pub const MAX_CHANGED: usize = 500;

const CALL_KINDS: [&str; 4] = [
    "authorization_decision",
    "risk_tier_decision",
    "change_window_decision",
    "environment_refusal",
];

/// Guards compared as settings only.
pub const NOT_REPLAYED: [&str; 4] = [
    "guards.environments",
    "guards.secret_scan",
    "guards.identical_tool_calls",
    "guards.refuse_repeated_effects",
];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SimulateRequest {
    /// First audit sequence to read.
    #[serde(default = "first")]
    pub from: u64,
    /// Entries to read, at most [`MAX_ENTRIES`].
    #[serde(default = "page")]
    pub limit: usize,
}

fn first() -> u64 {
    1
}

fn page() -> usize {
    1000
}

/// The calls in `rows` and those decided differently: `(calls, changed count, listed)`.
pub fn replay(
    rows: &[LogRow],
    active: &GuardSet,
    candidate: &GuardSet,
    tier: impl Fn(&str) -> Option<RiskTier>,
) -> (usize, usize, Vec<Value>) {
    let mut seen = std::collections::BTreeSet::new();
    let (mut changed, mut listed) = (0, Vec::new());
    for row in rows {
        let body = &row.body;
        if !CALL_KINDS.contains(&body["kind"].as_str().unwrap_or_default()) {
            continue;
        }
        let payload = &body["payload"];
        let (Some(run), Some(operation), Some(capability)) = (
            payload["run_id"].as_str(),
            payload["operation_id"].as_str(),
            payload["capability_id"].as_str(),
        ) else {
            continue;
        };
        if !seen.insert((run.to_owned(), operation.to_owned())) {
            continue;
        }
        let at = body["emitted_at"].as_str().unwrap_or_default();
        let before = outcomes(active, capability, tier(capability), None, at);
        let after = outcomes(candidate, capability, tier(capability), None, at);
        let diff = differences(&before, &after);
        if diff.is_empty() {
            continue;
        }
        changed += 1;
        if listed.len() < MAX_CHANGED {
            listed.push(
                json!({"sequence": row.sequence, "run_id": run, "operation_id": operation,
                "capability_id": capability, "at": at, "differences": diff}),
            );
        }
    }
    (seen.len(), changed, listed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(sequence: u64, kind: &str, capability: &str, operation: &str) -> LogRow {
        LogRow {
            sequence,
            record_hash: String::new(),
            body: json!({"kind": kind, "emitted_at": "2026-12-24T12:00:00Z", "payload": {
                "run_id": "run_1", "operation_id": operation, "capability_id": capability}}),
        }
    }

    #[test]
    fn calls_are_redecided_once_at_the_time_they_were_made() {
        let rows = vec![
            row(1, "authorization_decision", "pay.refund", "op_1"),
            row(2, "risk_tier_decision", "pay.refund", "op_1"),
            row(3, "authorization_decision", "orders.lookup", "op_2"),
            row(4, "run_score", "pay.refund", "op_3"),
        ];
        let candidate = GuardSet {
            change_windows: vec![
                serde_json::from_value(json!({"name": "holiday", "capabilities": ["pay.refund"],
                    "from": "2026-12-20T00:00:00Z", "until": "2027-01-04T00:00:00Z"}))
                .unwrap(),
            ],
            ..GuardSet::default()
        };
        let (calls, changed, listed) = replay(&rows, &GuardSet::default(), &candidate, |_| None);
        assert_eq!((calls, changed), (2, 1));
        assert_eq!(listed[0]["operation_id"], "op_1");
        assert_eq!(listed[0]["differences"][0]["guard"], "change_windows");
        assert_eq!(listed[0]["differences"][0]["candidate"], "refuse");
        let (_, unchanged, _) = replay(&rows, &candidate, &candidate, |_| None);
        assert_eq!(unchanged, 0);
    }
}
