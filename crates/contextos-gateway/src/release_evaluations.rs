//! Continuous evaluation of agent releases. Admission and each new dispatch use the
//! same tenant-scoped evidence. Results are independent evaluator statements about
//! the declared artifact. The gateway neither executes suites nor attests running code.
//! See the operator guide for freshness, identity, delegation and recovery semantics.

pub mod cluster;
mod gate;
pub mod quarantine;
pub mod renewal;
mod runtime;
mod signing;
mod submissions;
pub mod workload;
pub use gate::{ReleaseGate, SuiteCheck};
pub use signing::EvaluationSigner;
pub use submissions::Submission;

use contextos_contract::canonical::sha256_canonical;
use contextos_store::{DocKey, DocKind};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;

use crate::GatewayError;

/// Results kept per release at most (the newest).
pub const MAX_RESULTS: usize = 256;
const MAX_CASES: u64 = (1 << 53) - 1;
/// Rules at most.
pub const MAX_RULES: usize = 64;

/// One `[[guards.release_evaluations.rules]]` entry.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EvaluationRule {
    /// Agent ids the rule covers, or `"*"` for every agent.
    pub agents: Vec<String>,
    /// Suite ids that must have passed on the release.
    pub suites: Vec<String>,
    /// Count a pass only with signed report and case manifest digests. Every covered suite must have a signer.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub require_report: bool,
    /// Require the agent_release artifact id to equal the agent id.
    #[serde(default)]
    pub require_agent_id_match: bool,
    /// Maximum age from signed completion or, for unsigned reports, receipt. Omit for no expiry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 4_294_967_295_u64))]
    pub max_age_seconds: Option<u64>,
    /// Evaluator principal ids trusted for these suites. Omit for any independent evaluator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1))]
    pub evaluators: Option<BTreeSet<String>>,
    /// Minimum cases in a passing suite. A pass always needs at least one case.
    #[serde(default, skip_serializing_if = "is_zero")]
    #[schemars(range(max = 9_007_199_254_740_991_u64))]
    pub min_cases: u64,
    /// Suite versions that count, by suite id; a suite not listed counts at any version.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub suite_versions: std::collections::BTreeMap<String, String>,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// What a suite's result must meet to count, from every rule covering an agent.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SuiteRequirement {
    pub require_report: bool,
    pub signers: Vec<EvaluationSigner>,
    pub max_age_seconds: Option<u64>,
    pub evaluators: Option<BTreeSet<String>>,
    pub require_agent_id_match: bool,
    pub suite_id: String,
    pub min_cases: u64,
    pub version: Option<String>,
}

/// `[guards.release_evaluations]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReleaseEvaluationPolicy {
    /// Require independent proof of each running release over mutual TLS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload: Option<workload::WorkloadPolicy>,
    /// Naming a suite here requires signed results for it across all tenants.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 256))]
    pub signers: Vec<EvaluationSigner>,
    pub rules: Vec<EvaluationRule>,
}

impl ReleaseEvaluationPolicy {
    pub fn validate(&self) -> Result<(), String> {
        if self.rules.is_empty() || self.rules.len() > MAX_RULES {
            return Err(format!("[guards.release_evaluations] has 1 to {MAX_RULES} rules"));
        }
        if self.rules.iter().any(|r| r.agents.is_empty() || r.suites.is_empty()) {
            return Err("each release-evaluation rule names agents and suites".into());
        }
        let mut pins = std::collections::BTreeMap::new();
        let mut suites = BTreeSet::new();
        for rule in &self.rules {
            if rule.min_cases > MAX_CASES {
                return Err("min_cases must be a safe integer".into());
            }
            let invalid = |s: &String| s.trim().is_empty() || s.len() > 256;
            if rule.agents.iter().any(invalid) || rule.suites.iter().any(invalid) {
                return Err("release evaluation agents and suites need nonblank ids of at most 256 bytes".into());
            }
            if rule.require_report && rule.suites.iter().any(|id| !self.signed_suite(id)) {
                return Err("require_report needs a signer for each covered evaluation suite".into());
            }
            suites.extend(&rule.suites);
            if suites.len() > MAX_RESULTS {
                return Err(format!("at most {MAX_RESULTS} distinct release evaluation suites"));
            }
            if rule
                .max_age_seconds
                .is_some_and(|age| age == 0 || age > u64::from(u32::MAX))
            {
                return Err("max_age_seconds must be in 1..=4294967295".into());
            }
            if rule
                .evaluators
                .as_ref()
                .is_some_and(|ids| ids.is_empty() || ids.iter().any(invalid) || ids.contains("*"))
            {
                return Err("evaluators must list exact, nonblank principal ids".into());
            }
            if let Some(suite) = rule.suite_versions.keys().find(|s| !rule.suites.contains(s)) {
                return Err(format!("suite_versions names {suite}, which the rule does not require"));
            }
            for (suite, version) in &rule.suite_versions {
                if version.trim().is_empty() || version.len() > 64 {
                    return Err(format!("suite_versions.{suite}: a version of 1 to 64 bytes"));
                }
                if pins
                    .insert(suite.as_str(), version.as_str())
                    .is_some_and(|other| other != version)
                {
                    return Err(format!("suite {suite} is pinned to two versions"));
                }
            }
        }
        for agent in self.rules.iter().flat_map(|r| &r.agents).collect::<BTreeSet<_>>() {
            for req in self.requirements_for(agent) {
                if req.evaluators.is_some_and(|ids| ids.iter().all(|id| id == agent)) {
                    return Err(format!(
                        "no independent evaluator for {agent} and suite {}",
                        req.suite_id
                    ));
                }
            }
        }
        self.validate_workload()?;
        self.validate_signers()
    }

    /// The suites `agent_id`'s releases must have passed.
    #[must_use]
    pub fn suites_for(&self, agent_id: &str) -> Vec<String> {
        self.requirements_for(agent_id)
            .into_iter()
            .map(|r| r.suite_id)
            .collect()
    }

    /// What each suite's result must meet for `agent_id`: the highest `min_cases` and
    /// the pinned version of every rule covering it.
    #[must_use]
    pub fn requirements_for(&self, agent_id: &str) -> Vec<SuiteRequirement> {
        let mut out: std::collections::BTreeMap<&str, SuiteRequirement> = std::collections::BTreeMap::new();
        for rule in self
            .rules
            .iter()
            .filter(|r| r.agents.iter().any(|a| a == "*" || a == agent_id))
        {
            for suite in &rule.suites {
                let req = out.entry(suite.as_str()).or_insert_with(|| SuiteRequirement {
                    suite_id: suite.clone(),
                    signers: self.signers.iter().filter(|s| s.suite_id == *suite).cloned().collect(),
                    ..SuiteRequirement::default()
                });
                req.min_cases = req.min_cases.max(rule.min_cases).max(1);
                req.require_report |= rule.require_report;
                req.require_agent_id_match |= rule.require_agent_id_match;
                if let Some(age) = rule.max_age_seconds {
                    req.max_age_seconds = Some(req.max_age_seconds.map_or(age, |a| a.min(age)));
                }
                if let Some(ids) = &rule.evaluators {
                    if let Some(common) = &mut req.evaluators {
                        common.retain(|id| ids.contains(id));
                    } else {
                        req.evaluators = Some(ids.clone());
                    }
                }
                if let Some(v) = rule.suite_versions.get(suite) {
                    req.version = Some(v.clone());
                }
            }
        }
        out.into_values().collect()
    }
}

/// Commitments to a private report and the ordered list of case identities and outcomes.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReportEvidence {
    pub report_sha256: String,
    pub manifest_sha256: String,
}

/// A result to record.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EvaluationResult {
    /// The agent release: `{artifact_type: "agent_release", artifact_id, version, sha256}`.
    pub release: Value,
    pub suite_id: String,
    pub suite_version: String,
    /// `passed` or `failed`.
    pub outcome: String,
    pub cases_passed: u64,
    pub cases_total: u64,
    /// Where the full report is kept (a URI or an artifact id).
    pub report_ref: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_evidence: Option<ReportEvidence>,
}

#[derive(Debug, thiserror::Error)]
pub enum ReleaseEvaluationError {
    #[error("{0}")]
    Invalid(String),
    #[error("release evaluation signature refused: {0}")]
    Signature(&'static str),
    #[error("a newer or conflicting evaluation has already been submitted")]
    Stale,
    #[error(transparent)]
    Gateway(#[from] GatewayError),
}

fn release_key(tenant: &str, release: &Value) -> Option<DocKey> {
    let digest = sha256_canonical(
        &json!({"artifact_id": release["artifact_id"], "version": release["version"],
        "sha256": release["sha256"]}),
    )
    .ok()?;
    Some(DocKey::new(tenant, DocKind::ReleaseEvaluations, &digest))
}

pub fn valid_release(r: &Value) -> bool {
    r["artifact_type"] == "agent_release" && contextos_contract::shape::is_artifact_ref(r)
}

impl EvaluationResult {
    /// Shared by the offline signer and the runtime.
    pub fn validate(&self) -> Result<(), ReleaseEvaluationError> {
        let sized = |s: &str, max: usize| !s.trim().is_empty() && s.len() <= max;
        if !valid_release(&self.release) {
            return Err(ReleaseEvaluationError::Invalid(
                "release is an agent_release artifact ref (artifact_id, version, sha256)".into(),
            ));
        }
        if !sized(&self.suite_id, 256) || !sized(&self.suite_version, 64) || !sized(&self.report_ref, 2048) {
            return Err(ReleaseEvaluationError::Invalid(
                "suite_id, suite_version and report_ref are required".into(),
            ));
        }
        if let Some(e) = &self.report_evidence
            && [&e.report_sha256, &e.manifest_sha256]
                .iter()
                .any(|d| !contextos_contract::canonical::is_sha256_digest(d))
        {
            return Err(ReleaseEvaluationError::Invalid(
                "invalid evaluation evidence digests".into(),
            ));
        }
        if self.cases_total > MAX_CASES {
            return Err(ReleaseEvaluationError::Invalid("a safe case count is required".into()));
        }
        if !matches!(self.outcome.as_str(), "passed" | "failed") || self.cases_passed > self.cases_total {
            return Err(ReleaseEvaluationError::Invalid(
                "outcome is passed or failed, and cases_passed is at most cases_total".into(),
            ));
        }
        if self.outcome == "passed" && (self.cases_passed != self.cases_total || self.cases_total == 0) {
            return Err(ReleaseEvaluationError::Invalid(
                "a passed suite needs at least one case and every case passed".into(),
            ));
        }
        Ok(())
    }
}

// A CAS retry can finish after a later signed evaluation. The chain orders results
// across replicas, including rows written by versions that kept CAS completion order.
fn order_results(results: &mut Vec<Value>) {
    results.sort_unstable_by_key(|row| row["audit_sequence"].as_u64());
    results.drain(..results.len().saturating_sub(MAX_RESULTS));
}

fn history(document: Option<&contextos_store::Versioned>, release: &Value) -> Result<Vec<Value>, GatewayError> {
    let Some(document) = document else {
        return Ok(Vec::new());
    };
    let bad = contextos_store::StoreError::Integrity;
    let mut rows = document.body["results"].as_array().ok_or(bad)?.clone();
    if rows.len() > MAX_RESULTS
        || rows.iter().any(|row| {
            &row["release"] != release
                || row["audit_sequence"].as_u64().unwrap_or_default() == 0
                || !row["suite_id"].is_string()
                || !row["suite_version"].is_string()
                || !row["evaluator"].is_string()
        })
    {
        return Err(contextos_store::StoreError::Integrity.into());
    }
    order_results(&mut rows);
    if rows
        .windows(2)
        .any(|pair| pair[0]["audit_sequence"] == pair[1]["audit_sequence"])
    {
        return Err(contextos_store::StoreError::Integrity.into());
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_combine_by_agent() {
        let p = ReleaseEvaluationPolicy {
            workload: None,
            signers: vec![],
            rules: vec![
                EvaluationRule {
                    agents: vec!["*".into()],
                    suites: vec!["safety".into()],
                    ..EvaluationRule::default()
                },
                EvaluationRule {
                    agents: vec!["agt_support".into()],
                    suites: vec!["refund_regression".into(), "safety".into()],
                    ..EvaluationRule::default()
                },
            ],
        };
        p.validate().unwrap();
        assert_eq!(p.suites_for("agt_support"), ["refund_regression", "safety"]);
        assert_eq!(p.suites_for("agt_other"), ["safety"]);
        assert!(ReleaseEvaluationPolicy::default().validate().is_err());
    }

    fn policy(v: Value) -> ReleaseEvaluationPolicy {
        serde_json::from_value(v).unwrap()
    }

    fn result(version: &str, outcome: &str, total: u64) -> Value {
        json!({"suite_id": "safety", "suite_version": version, "outcome": outcome, "cases_total": total,
            "cases_passed": total, "evaluator":"judge", "recorded_at":"2026-01-01T00:00:00Z","audit_sequence":1})
    }

    #[test]
    fn a_pass_counts_only_at_the_pinned_version_and_case_floor() {
        let p = policy(json!({"rules": [
            {"agents": ["*"], "suites": ["safety"], "min_cases": 20},
            {"agents": ["agt_support"], "suites": ["safety"], "min_cases": 50, "suite_versions": {"safety": "3"}}]}));
        p.validate().unwrap();
        let support = &p.requirements_for("agt_support")[0];
        assert_eq!((support.min_cases, support.version.as_deref()), (50, Some("3")));
        let other = &p.requirements_for("agt_other")[0];
        assert_eq!((other.min_cases, other.version.as_deref()), (20, None));

        // A one-case pass satisfies nothing with a floor.
        assert!(!other.met_by(&[result("3", "passed", 1)]));
        assert!(other.met_by(&[result("3", "passed", 20)]));
        // Only the pinned version counts: a later pass of another version does not
        // stand in, and a later failure of the pinned version stops it again.
        assert!(!support.met_by(&[result("2", "passed", 80)]));
        assert!(support.met_by(&[result("3", "passed", 80), result("2", "failed", 80)]));
        assert!(!support.met_by(&[result("3", "passed", 80), result("3", "failed", 80)]));
    }

    #[test]
    fn delayed_writes_cannot_supersede_a_later_failure_or_evict_it_at_capacity() {
        let mut rows: Vec<_> = (2..=257)
            .map(|i| json!({"audit_sequence":i,"outcome":"failed"}))
            .collect();
        rows.push(json!({"audit_sequence":1,"outcome":"passed"}));
        order_results(&mut rows);
        assert_eq!(rows.len(), MAX_RESULTS);
        assert_eq!(rows[0]["audit_sequence"], 2);
        assert_eq!(rows.last().unwrap()["audit_sequence"], 257);
        assert!(rows.iter().all(|r| r["outcome"] == "failed"));
    }

    #[test]
    fn suite_pins_are_validated() {
        let two = policy(json!({"rules": [
            {"agents": ["a"], "suites": ["safety"], "suite_versions": {"safety": "3"}},
            {"agents": ["b"], "suites": ["safety"], "suite_versions": {"safety": "4"}}]}));
        assert!(two.validate().unwrap_err().contains("two versions"));
        let unlisted = policy(json!({"rules": [
            {"agents": ["a"], "suites": ["safety"], "suite_versions": {"other": "1"}}]}));
        assert!(unlisted.validate().is_err());
    }
}
