//! Pure decision over one release's tenant-scoped history in audit order.
use contextos_contract::validation::{add_contract_seconds, compare_contract_times};
use serde::Serialize;
use serde_json::Value;

use super::{SuiteRequirement, signing, valid_release};

#[derive(Debug, Serialize)]
pub struct SuiteCheck {
    pub suite_id: String,
    pub required_version: Option<String>,
    pub min_cases: u64,
    pub status: &'static str,
    pub audit_sequence: Option<u64>,
    pub expires_at: Option<String>,
    pub signature_required: bool,
    pub report_required: bool,
    pub verified_kid: Option<String>,
    pub completed_at: Option<String>,
    pub statement_sha256: Option<String>,
}

impl SuiteRequirement {
    fn check(&self, tenant: &str, results: &[Value], agent: &str, admitted_by: &str, now: &str) -> SuiteCheck {
        let mut check = SuiteCheck {
            suite_id: self.suite_id.clone(),
            required_version: self.version.clone(),
            min_cases: self.min_cases,
            status: "missing",
            audit_sequence: None,
            expires_at: None,
            signature_required: !self.signers.is_empty(),
            report_required: self.require_report,
            verified_kid: None,
            completed_at: None,
            statement_sha256: None,
        };
        // Only the pinned version and trusted principals speak for a suite. Never
        // fall back to an older pass on a failure, undersized or expired result.
        for r in results.iter().rev().filter(|r| r["suite_id"] == self.suite_id) {
            if self.version.as_deref().is_some_and(|v| r["suite_version"] != v) {
                if check.status == "missing" {
                    check.status = "version_mismatch";
                }
                continue;
            }
            let evaluator = r["evaluator"].as_str().unwrap_or_default();
            if self.evaluators.as_ref().is_some_and(|ids| !ids.contains(evaluator)) {
                check.status = "evaluator_untrusted";
                if check.signature_required {
                    break;
                }
                continue;
            }
            let received = r["recorded_at"].as_str().unwrap_or_default();
            check.audit_sequence = r["audit_sequence"].as_u64();
            if check.signature_required || r.get("attestation").is_some() {
                let (proof, hash) = match signing::check_stored(&self.signers, tenant, evaluator, r) {
                    Ok(verified) => verified,
                    Err(reason) => {
                        check.status = reason;
                        break;
                    }
                };
                check.verified_kid = Some(proof.kid);
                check.completed_at = Some(proof.completed_at);
                check.statement_sha256 = Some(hash);
            }
            let at = check.completed_at.as_deref().unwrap_or(received);
            check.expires_at = self.max_age_seconds.and_then(|age| add_contract_seconds(at, age));
            check.status = if evaluator.is_empty() || evaluator == agent || evaluator == admitted_by {
                "evaluator_not_independent"
            } else if r["outcome"] != "passed" {
                "failed"
            } else if self.require_report && !r["report_evidence"].is_object() {
                "report_missing"
            } else if r["cases_total"].as_u64().unwrap_or_default() < self.min_cases.max(1)
                || r["cases_passed"] != r["cases_total"]
            {
                "insufficient_cases"
            } else if !compare_contract_times(at, received).is_some_and(std::cmp::Ordering::is_le)
                || !compare_contract_times(received, now).is_some_and(std::cmp::Ordering::is_le)
            {
                "invalid_time"
            } else if self.max_age_seconds.is_some()
                && check
                    .expires_at
                    .as_deref()
                    .is_none_or(|end| compare_contract_times(now, end) != Some(std::cmp::Ordering::Less))
            {
                "expired"
            } else {
                "passed"
            };
            break;
        }
        check
    }

    #[cfg(test)]
    pub(super) fn met_by(&self, results: &[Value]) -> bool {
        self.check("tenant", results, "agent", "caller", "2026-01-01T00:00:01Z")
            .status
            == "passed"
    }
}

/// A snapshot of the release gate alone. A passing snapshot grants no authority.
#[derive(Debug, Serialize)]
pub struct ReleaseGate {
    pub workload_required: bool,
    pub workload: Option<super::workload::WorkloadCheck>,
    pub agent_id: String,
    pub release: Option<Value>,
    pub evaluated_at: String,
    pub status: &'static str,
    pub reason: Option<&'static str>,
    pub missing_suites: Vec<String>,
    pub suites: Vec<SuiteCheck>,
}

impl ReleaseGate {
    pub(super) fn decide(
        required: &[SuiteRequirement],
        tenant: &str,
        agent: &str,
        admitted_by: &str,
        refs: &[Value],
        results: &[Value],
        now: String,
    ) -> Self {
        let mut releases = refs.iter().filter(|r| r["artifact_type"] == "agent_release");
        let first = releases.next();
        let multiple = releases.next().is_some();
        let release = first.filter(|r| !multiple && valid_release(r));
        let reason = if required.is_empty() {
            None
        } else if multiple {
            Some("agent_release_ambiguous")
        } else if first.is_none() {
            Some("agent_release_missing")
        } else if release.is_none() {
            Some("agent_release_invalid")
        } else if required.iter().any(|req| req.require_agent_id_match)
            && release.is_some_and(|r| r["artifact_id"] != agent)
        {
            Some("agent_release_mismatch")
        } else {
            None
        };
        let suites: Vec<_> = required
            .iter()
            .map(|req| {
                req.check(
                    tenant,
                    if reason.is_none() { results } else { &[] },
                    agent,
                    admitted_by,
                    &now,
                )
            })
            .collect();
        let missing_suites: Vec<_> = suites
            .iter()
            .filter(|s| s.status != "passed")
            .map(|s| s.suite_id.clone())
            .collect();
        let reason = reason.or_else(|| (!missing_suites.is_empty()).then_some("release_unevaluated"));
        let status = if required.is_empty() {
            "not_required"
        } else if reason.is_some() {
            "blocked"
        } else {
            "passed"
        };
        Self {
            workload_required: false,
            workload: None,
            agent_id: agent.into(),
            release: release.cloned(),
            evaluated_at: now,
            status,
            reason,
            missing_suites,
            suites,
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::release_evaluations::ReleaseEvaluationPolicy;
    use serde_json::json;

    #[test]
    fn overlapping_rules_narrow_and_the_receipt_expires_at_the_exact_boundary() {
        let policy: ReleaseEvaluationPolicy = serde_json::from_value(json!({"rules":[
            {"agents":["*"],"suites":["safety"],"max_age_seconds":600,"evaluators":["qa","other"]},
            {"agents":["a"],"suites":["safety"],"max_age_seconds":30,"evaluators":["qa","third"]}
        ]}))
        .unwrap();
        policy.validate().unwrap();
        let req = &policy.requirements_for("a")[0];
        let mut rows = vec![
            json!({"suite_id":"safety","cases_passed":1,"cases_total":1,"evaluator":"qa",
            "outcome":"passed","recorded_at":"2026-12-01T00:00:00.25Z","audit_sequence":7}),
        ];
        let at = |now: &str| req.check("tenant", &rows, "a", "operator", now);
        assert_eq!(at("2026-12-01T00:00:00Z").status, "invalid_time");
        assert_eq!(at("2026-12-01T00:00:30.249Z").status, "passed");
        assert_eq!(at("2026-12-01T00:00:30.250Z").status, "expired");
        assert_eq!(at("2026-12-01T00:00:30.250Z").audit_sequence, Some(7));
        for id in ["other", "third"] {
            rows[0]["evaluator"] = json!(id);
            assert_eq!(
                req.check("tenant", &rows, "a", "operator", "2026-12-01T00:00:01Z")
                    .status,
                "evaluator_untrusted"
            );
        }
    }

    #[test]
    fn reject_unsatisfiable_or_unbounded_policies() {
        for extra in [
            json!({"max_age_seconds":0}),
            json!({"evaluators":[]}),
            json!({"evaluators":["*"]}),
            json!({"evaluators":["a"]}),
            json!({"suites":[" "]}),
        ] {
            let mut rule = json!({"agents":["a"],"suites":["s"]});
            rule.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            let policy: ReleaseEvaluationPolicy = serde_json::from_value(json!({"rules":[rule]})).unwrap();
            assert!(policy.validate().is_err());
        }
    }
}
