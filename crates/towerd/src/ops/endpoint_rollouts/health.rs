//! Only reports received while the pilot is active count. Keep the evidence that
//! drives promotion in the same compare-and-swap as the rollout and assignments.

use contextos_endpoint::coverage::Status;
use contextos_endpoint::fleet::Report;
use contextos_endpoint::policy::Mode;
use serde_json::{Value, json};

use super::plan::Plan;
use crate::ops::endpoint_policies::map;

fn reason(r: &Report, bundle: &Value, digest: &str, drifted: bool, strict: bool) -> Option<&'static str> {
    if r.policy.bundle_digest.as_deref() != Some(digest) {
        return Some("awaiting_release");
    }
    if r.policy.state != "active"
        || r.policy.error.is_some()
        || r.policy.policy_digest != bundle["policy_digest"]
        || json!(r.policy.mode) != bundle["policy"]["mode"]
        || json!(r.profile) != bundle["policy"].get("profile").cloned().unwrap_or(json!("individual"))
        || r.policy.valid_until.is_none()
        || json!(r.policy.valid_until) != bundle["valid_until"]
    {
        return Some("policy_mismatch");
    }
    if r.paused.is_some() {
        return Some("paused");
    }
    if !r.health_failed.is_empty() {
        return Some("health_failed");
    }
    if !r.degraded.is_empty() {
        return Some("guarantees_degraded");
    }
    if strict && !r.unverified.is_empty() {
        return Some("unverified");
    }
    if r.holds > 0 {
        return Some("open_holds");
    }
    if drifted || !r.repairs.is_empty() {
        return Some("hook_drift");
    }
    let mut hooked = false;
    for integration in &r.integrations {
        if strict
            && !matches!(
                integration.status,
                Status::Protected | Status::ConfinedExecutionVerified
            )
        {
            return Some("partial_coverage");
        }
        match integration.status {
            Status::Degraded => return Some("degraded"),
            Status::ObservationOnly if r.policy.mode != Mode::Shadow => return Some("observation_only"),
            Status::Unsupported | Status::NotInstalled => continue,
            _ => {}
        }
        if matches!(integration.agent.as_str(), "claude-code" | "codex" | "cursor") {
            hooked = true;
        }
    }
    (!hooked).then_some("no_active_hook")
}

pub(in crate::ops) fn sample(items: &Value, r: &Report, now: u64, drifted: bool) -> Option<Value> {
    let id = items["open_rollout"].as_str()?;
    let rollout = &items["rollouts"][id];
    if rollout["state"] != "pilot" || !rollout["plan"]["pilot"].as_array()?.iter().any(|d| d == &r.device_id) {
        return None;
    }
    let digest = rollout["plan"]["digest"].as_str()?;
    let bundle = &items["releases"][digest]["bundle"];
    let strict = rollout["plan"]["require_protected"].as_bool().unwrap_or(true);
    let issue = if items["pilot_started_at"].as_u64().is_none_or(|start| r.sent_at < start) {
        Some("predates_pilot")
    } else {
        reason(r, bundle, digest, drifted, strict)
    };
    Some(json!({"rollout_id":id,"sequence":r.sequence,"received_at":now, "reason":issue}))
}

fn continuous(previous: &Value, current: &Value, gap: u64) -> Option<u64> {
    if !current["reason"].is_null() {
        return None;
    }
    let now = current["received_at"].as_u64()?;
    if let Some(last) = previous["received_at"].as_u64()
        && now >= last
        && now - last <= gap
        && let Some(since) = previous["healthy_since"].as_u64()
    {
        return Some(since);
    }
    Some(now)
}

/// Recheck the active id on retry. A delayed report cannot replace a newer one
/// or count towards a second pilot of the same release.
pub(in crate::ops) fn record(items: &mut Value, device: &str, sample: &Value) -> bool {
    let Some(id) = sample["rollout_id"].as_str() else {
        return false;
    };
    let rollout = &items["rollouts"][id];
    if items["open_rollout"] != id || rollout["state"] != "pilot" {
        return false;
    }
    let previous = &items["rollout_reports"][device];
    if previous["sequence"].as_u64() >= sample["sequence"].as_u64() {
        return false;
    }
    let gap = rollout["plan"]["max_gap_seconds"].as_u64().unwrap_or(0);
    let mut next = sample.clone();
    next["healthy_since"] = json!(continuous(previous, sample, gap));
    map(items, "rollout_reports").insert(device.into(), next);
    true
}

fn readiness(sample: &Value, now: u64, gap: u64, span: u64) -> &str {
    let Some(last) = sample["received_at"].as_u64() else {
        return "waiting";
    };
    if last > now || now - last > gap {
        return "stale";
    }
    if let Some(reason) = sample["reason"].as_str() {
        return reason;
    }
    let Some(since) = sample["healthy_since"].as_u64() else {
        return "waiting";
    };
    if since > last || last - since < span {
        return "observing";
    }
    "ready"
}

pub(super) fn gate(items: &Value, plan: &Plan, now: u64) -> Value {
    let mut ready = 0usize;
    let rows: Vec<Value> = plan
        .pilot
        .iter()
        .map(|id| {
            let device = &items["devices"][id];
            let sample = &items["rollout_reports"][id];
            let reason = if device["revoked"].is_object() || !device.is_object() {
                "revoked"
            } else if items["device_policies"][id] != plan.digest {
                "assignment_changed"
            } else {
                readiness(sample, now, plan.max_gap_seconds, plan.observation_seconds)
            };
            if reason == "ready" {
                ready += 1;
            }
            json!({"id":id,"hostname":device["hostname"],"reason":reason,"sequence":sample["sequence"],
            "received_at":sample["received_at"],"healthy_since":sample["healthy_since"]})
        })
        .collect();
    json!({"ready":ready > 0 && ready == rows.len(),"healthy":ready,"devices":rows})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observation_needs_reports_spanning_the_window_and_restarts_after_a_gap_or_failure() {
        let first = json!({"received_at":100,"healthy_since":100});
        assert_eq!(readiness(&first, 130, 60, 30), "observing");
        assert_eq!(readiness(&first, 161, 60, 30), "stale");
        assert_eq!(readiness(&first, 99, 60, 0), "stale");
        let mut next = json!({"received_at":130});
        next["healthy_since"] = json!(continuous(&first, &next, 60));
        assert_eq!(readiness(&next, 130, 60, 30), "ready");
        assert_eq!(continuous(&next, &json!({"received_at":191}), 60), Some(191));
        assert_eq!(
            continuous(&next, &json!({"received_at":145,"reason":"paused"}), 60),
            None
        );
        assert_eq!(
            continuous(
                &json!({"received_at":145,"healthy_since":null}),
                &json!({"received_at":150}),
                60
            ),
            Some(150)
        );
    }
}
