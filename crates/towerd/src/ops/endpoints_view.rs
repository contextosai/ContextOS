//! How Tower reads an endpoint: its registry record and latest report combined into
//! coverage, policy acknowledgement and the issues an operator acts on.

use std::collections::BTreeMap;

use contextos_endpoint::coverage::Status;
use contextos_endpoint::fleet::IntegrationReport;
use serde_json::{Value, json};

/// The agent integrations ContextOS has; anything else a report lists is unsupported.
const COVERED_AGENTS: [&str; 1] = ["claude-code"];

/// An enrolled endpoint: its registry record and latest report, if any.
#[derive(Debug, Clone)]
pub struct Device {
    pub id: String,
    pub record: Value,
    pub latest: Option<Value>,
}

impl Device {
    pub fn new(id: String, record: Value, latest: Option<Value>) -> Self {
        Self { id, record, latest }
    }
}

/// The weakest posture among the integrations ContextOS has, or `not_installed`
/// when none is reported. Enrolled devices are not the organization: coverage here
/// says nothing of machines that never enrolled.
pub fn coverage_of(integrations: &[IntegrationReport]) -> &'static str {
    let worst = integrations
        .iter()
        .filter(|i| COVERED_AGENTS.contains(&i.agent.as_str()))
        .map(|i| i.status)
        .max();
    match worst {
        Some(Status::ConfinedExecutionVerified) => "confined_execution_verified",
        Some(Status::Protected) => "protected",
        Some(Status::PartiallyProtected) => "partially_protected",
        Some(Status::ObservationOnly) => "observation_only",
        Some(Status::Degraded) => "degraded",
        _ => "not_installed",
    }
}

fn issues(d: &Device, report: &Value, assigned: Option<&str>, stale: bool) -> Vec<&'static str> {
    let mut out = Vec::new();
    if d.record["revoked"].is_object() {
        out.push("revoked");
    }
    if report.is_null() {
        out.push("never_reported");
        return out;
    }
    if stale {
        out.push("stale");
    }
    let integrations: Vec<IntegrationReport> =
        serde_json::from_value(report["integrations"].clone()).unwrap_or_default();
    match coverage_of(&integrations) {
        "not_installed" => out.push("unprotected"),
        "partially_protected" => out.push("partial_coverage"),
        "observation_only" => out.push("observation_only"),
        "degraded" => out.push("degraded"),
        _ => {}
    }
    if integrations.iter().any(|i| i.status == Status::Unsupported) {
        out.push("unsupported_agents");
    }
    match report["policy"]["state"].as_str() {
        Some("invalid") => out.push("policy_invalid"),
        Some("stale") => out.push("policy_expired"),
        Some("suspended") => out.push("suspended"),
        _ => {}
    }
    if let Some(a) = assigned
        && report["policy"]["bundle_digest"].as_str() != Some(a)
    {
        out.push("policy_not_acknowledged");
    }
    // A developer paused protection (the policy allowed it): shadow mode for a while.
    if report["paused"].is_object() {
        out.push("protection_paused");
    } else if report["policy"]["mode"] == "shadow" {
        out.push("shadow_mode");
    }
    if report["holds"].as_u64().unwrap_or(0) > 0 {
        out.push("open_holds");
    }
    // A required guarantee of the endpoint's profile failed. (Unverified ones are
    // shown with the device, not raised: some cannot be checked on any endpoint yet.)
    if report["degraded"].as_array().is_some_and(|d| !d.is_empty()) {
        out.push("guarantees_degraded");
    }
    // A health check failed on the endpoint: recovery, a claim no one can settle,
    // state integrity, policy freshness or the integration's verification.
    if report["health_failed"].as_array().is_some_and(|d| !d.is_empty()) {
        out.push("health_failed");
    }
    out
}

/// Each device as the console lists it, and fleet totals.
pub fn summarize(
    devices: &[Device],
    assigned_to: &dyn Fn(&str) -> Option<String>,
    now: u64,
    stale_after: u64,
) -> (Vec<Value>, Value) {
    let mut rows = Vec::new();
    let mut coverage: BTreeMap<&str, u64> = BTreeMap::new();
    let mut by_issue: BTreeMap<&str, u64> = BTreeMap::new();
    let mut holds = 0;
    let mut profiles: BTreeMap<String, u64> = BTreeMap::new();
    for d in devices {
        let assigned_digest = assigned_to(&d.id);
        let assigned = assigned_digest.as_deref();
        let latest = d.latest.clone().unwrap_or(Value::Null);
        let report = &latest["report"];
        let last_seen = latest["received_at_secs"].as_u64();
        let stale = last_seen.is_some_and(|s| now.saturating_sub(s) > stale_after);
        let found = issues(d, report, assigned, stale);
        let integrations: Vec<IntegrationReport> =
            serde_json::from_value(report["integrations"].clone()).unwrap_or_default();
        let cov = if report.is_null() {
            "unknown"
        } else {
            coverage_of(&integrations)
        };
        if !d.record["revoked"].is_object() {
            *coverage.entry(cov).or_default() += 1;
            for i in &found {
                *by_issue.entry(i).or_default() += 1;
            }
            holds += report["holds"].as_u64().unwrap_or(0);
            if !report.is_null() {
                let profile = report["profile"].as_str().unwrap_or("individual");
                *profiles.entry(profile.to_string()).or_default() += 1;
            }
        }
        let unsupported: Vec<&str> = integrations
            .iter()
            .filter(|i| i.status == Status::Unsupported)
            .map(|i| i.agent.as_str())
            .collect();
        let acknowledged = assigned.map(|a| report["policy"]["bundle_digest"].as_str() == Some(a));
        rows.push(json!({
            "id": d.id,
            "hostname": d.record["hostname"],
            "user": d.record["user"],
            "os": d.record["os"],
            "version": report["version"].as_str().map_or(d.record["version"].clone(), |v| json!(v)),
            "enrolled_at": d.record["enrolled_at"],
            "enrolled_by": d.record["enrolled_by"],
            "last_seen": latest["received_at"],
            "coverage": cov,
            "unsupported_agents": unsupported,
            "policy": {"state": report["policy"]["state"], "mode": report["policy"]["mode"],
                "applied_bundle": report["policy"]["bundle_digest"], "assigned_bundle": assigned, "acknowledged": acknowledged},
            "holds": report["holds"],
            "authorizations": report["authorizations"],
            // The deployment profile and what of it is not kept: an earlier endpoint
            // version reports neither, which reads as `individual`.
            "profile": if report.is_null() { Value::Null } else { report.get("profile").cloned().unwrap_or_else(|| json!("individual")) },
            "guarantees": {"degraded": report["degraded"].as_array().cloned().unwrap_or_default(),
                "unverified": report["unverified"].as_array().cloned().unwrap_or_default()},
            "health": {"failed": report["health_failed"].as_array().cloned().unwrap_or_default()},
            "stale": stale,
            "paused": report["paused"].is_object().then(|| {
                let mut p = report["paused"].clone();
                p["in_force"] = json!(p["until"].as_u64().is_some_and(|u| u > now));
                p
            }),
            "revoked": d.record["revoked"],
            "issues": found,
        }));
    }
    let active = devices.iter().filter(|d| !d.record["revoked"].is_object()).count();
    let totals = json!({"devices": active, "coverage": coverage, "issues": by_issue, "open_holds": holds, "profiles": profiles,
        "revoked": devices.len() - active});
    (rows, totals)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(report: Value, received: u64) -> Device {
        Device::new(
            "dev_1".into(),
            json!({"hostname": "laptop", "os": "macos"}),
            Some(json!({"report": report, "received_at_secs": received})),
        )
    }

    #[test]
    fn issues_name_what_an_operator_acts_on() {
        let report = json!({"version": "0.1.0", "holds": 1, "authorizations": 0,
            "policy": {"state": "active", "mode": "shadow", "bundle_digest": "sha256:old"},
            "integrations": [{"agent": "claude-code", "status": "partial"}, {"agent": "aider", "status": "unsupported"}]});
        let (rows, totals) = summarize(
            &[device(report.clone(), 1_000)],
            &|_| Some("sha256:new".into()),
            1_100,
            600,
        );
        assert_eq!(rows[0]["coverage"], "partially_protected");
        assert_eq!(
            rows[0]["issues"],
            json!([
                "partial_coverage",
                "unsupported_agents",
                "policy_not_acknowledged",
                "shadow_mode",
                "open_holds"
            ])
        );
        assert_eq!(rows[0]["policy"]["acknowledged"], false);
        assert_eq!(totals["coverage"]["partially_protected"], 1);

        let (rows, _) = summarize(&[device(report, 1_000)], &|_| Some("sha256:old".into()), 5_000, 600);
        assert_eq!(rows[0]["policy"]["acknowledged"], true);
        assert!(rows[0]["issues"].as_array().unwrap().contains(&json!("stale")));

        let silent = Device::new("dev_2".into(), json!({"hostname": "new"}), None);
        let (rows, totals) = summarize(&[silent], &|_| None, 0, 600);
        assert_eq!(rows[0]["issues"], json!(["never_reported"]));
        assert_eq!(totals["coverage"]["unknown"], 1);
    }

    #[test]
    fn a_profile_and_its_degraded_guarantees_are_shown_and_raised() {
        let report = json!({"version": "0.1.0", "holds": 0, "authorizations": 0, "profile": "managed",
            "degraded": ["protected_state"], "unverified": ["controlled_upgrades"],
            "policy": {"state": "active", "mode": "enforce"},
            "integrations": [{"agent": "claude-code", "status": "protected"}]});
        let (rows, totals) = summarize(&[device(report, 1_000)], &|_| None, 1_000, 600);
        assert_eq!(rows[0]["profile"], "managed");
        assert_eq!(rows[0]["guarantees"]["degraded"], json!(["protected_state"]));
        assert_eq!(rows[0]["guarantees"]["unverified"], json!(["controlled_upgrades"]));
        assert_eq!(rows[0]["issues"], json!(["guarantees_degraded"]));
        assert_eq!(totals["profiles"]["managed"], 1);
        // An earlier endpoint reports no profile: it reads as individual, nothing raised.
        let earlier = json!({"version": "0.0.9", "holds": 0, "authorizations": 0,
            "policy": {"state": "local", "mode": "enforce"},
            "integrations": [{"agent": "claude-code", "status": "protected"}]});
        let (rows, totals) = summarize(&[device(earlier, 1_000)], &|_| None, 1_000, 600);
        assert_eq!(rows[0]["profile"], "individual");
        assert_eq!(rows[0]["issues"], json!([]));
        assert_eq!(rows[0]["health"]["failed"], json!([]));
        assert_eq!(totals["profiles"]["individual"], 1);
    }

    #[test]
    fn failed_health_checks_are_shown_and_raised() {
        let report = json!({"version": "0.1.0", "holds": 1, "authorizations": 0,
            "health_failed": ["abandoned_claims", "state_integrity"],
            "policy": {"state": "local", "mode": "enforce"},
            "integrations": [{"agent": "claude-code", "status": "protected"}]});
        let (rows, totals) = summarize(&[device(report, 1_000)], &|_| None, 1_000, 600);
        assert_eq!(
            rows[0]["health"]["failed"],
            json!(["abandoned_claims", "state_integrity"])
        );
        assert_eq!(rows[0]["issues"], json!(["open_holds", "health_failed"]));
        assert_eq!(totals["issues"]["health_failed"], 1);
    }

    #[test]
    fn coverage_is_the_weakest_covered_integration() {
        let r = |agent: &str, status| IntegrationReport {
            agent: agent.into(),
            status,
        };
        assert_eq!(coverage_of(&[r("claude-code", Status::Protected)]), "protected");
        assert_eq!(coverage_of(&[r("aider", Status::Unsupported)]), "not_installed");
        assert_eq!(coverage_of(&[]), "not_installed");
    }
}
