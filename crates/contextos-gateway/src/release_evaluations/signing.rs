//! A signer belongs to one tenant, evaluator and suite. A suite has a single
//! completion timeline per release even across key rotations.
use contextos_audit::evaluation_signature::{self, Attestation};
use contextos_contract::validation::{compare_contract_times, is_contract_timestamp};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

use super::{EvaluationResult, ReleaseEvaluationError, ReleaseEvaluationPolicy};

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EvaluationSigner {
    /// The exact tenant allowed to submit with this key.
    pub tenant_id: String,
    /// The authenticated evaluator principal.
    pub evaluator: String,
    /// The required, version-pinned suite this key may sign.
    pub suite_id: String,
    /// The key id in the signed statement. Add a second key id during rotation.
    pub kid: String,
    /// Ed25519 public key, base64url without padding.
    pub public_key: String,
}

impl ReleaseEvaluationPolicy {
    pub(super) fn validate_signers(&self) -> Result<(), String> {
        if self.signers.len() > 256 {
            return Err("at most 256 release evaluation signers".into());
        }
        let mut ids = BTreeSet::new();
        let mut owners = BTreeMap::new();
        for signer in &self.signers {
            let EvaluationSigner {
                tenant_id,
                evaluator,
                suite_id,
                kid,
                public_key,
            } = signer;
            if [tenant_id, evaluator, suite_id, kid]
                .iter()
                .any(|id| id.trim().is_empty() || id.len() > 256 || *id == "*")
                || !evaluation_signature::valid_key(public_key)
            {
                return Err("release signers need exact ids and a valid Ed25519 public key".into());
            }
            if !ids.insert((tenant_id, suite_id, kid)) {
                return Err("duplicate release evaluation signer key id for a tenant and suite".into());
            }
            if owners
                .insert(public_key, (tenant_id, evaluator))
                .is_some_and(|previous| previous != (tenant_id, evaluator))
            {
                return Err("a release evaluation key must belong to one tenant and principal".into());
            }
            let mut covered = false;
            for rule in self.rules.iter().filter(|rule| rule.suites.contains(suite_id)) {
                covered = true;
                if !rule.suite_versions.contains_key(suite_id) {
                    return Err(format!(
                        "every rule covering signed suite {suite_id} must pin its version"
                    ));
                }
                if rule.evaluators.as_ref().is_some_and(|ids| !ids.contains(evaluator))
                    || rule.agents.contains(evaluator)
                {
                    return Err(format!(
                        "signer for {suite_id} must be an allowed independent evaluator"
                    ));
                }
            }
            if !covered {
                return Err(format!("a release signer names an unconfigured suite {suite_id}"));
            }
        }
        Ok(())
    }

    pub(super) fn signed_suite(&self, suite: &str) -> bool {
        self.signers.iter().any(|s| s.suite_id == suite)
    }
}

pub(super) fn verify(
    signers: &[EvaluationSigner],
    tenant: &str,
    evaluator: &str,
    result: &EvaluationResult,
    proof: &Attestation,
) -> Result<String, &'static str> {
    let signer = signers
        .iter()
        .find(|s| {
            s.tenant_id == tenant && s.suite_id == result.suite_id && s.evaluator == evaluator && s.kid == proof.kid
        })
        .ok_or("signer_untrusted")?;
    evaluation_signature::verify(&signer.public_key, tenant, evaluator, &json!(result), proof)
        .ok_or("signature_invalid")
}

pub(super) fn authenticate(
    policy: Option<&ReleaseEvaluationPolicy>,
    tenant: &str,
    evaluator: &str,
    result: &EvaluationResult,
    proof: Option<&Attestation>,
    now: &str,
) -> Result<Option<String>, ReleaseEvaluationError> {
    use ReleaseEvaluationError::{Invalid, Signature};
    let Some(policy) = policy.filter(|p| p.signed_suite(&result.suite_id)) else {
        return if proof.is_some() || result.report_evidence.is_some() {
            Err(Signature("signer_untrusted"))
        } else {
            Ok(None)
        };
    };
    let proof = proof.ok_or(Signature("signature_required"))?;
    // Always allow authenticated failures to close a gate, even if a test
    // runner crashed without producing a report.
    if result.outcome == "passed"
        && result.report_evidence.is_none()
        && policy
            .rules
            .iter()
            .any(|r| r.require_report && r.suites.contains(&result.suite_id))
    {
        return Err(Invalid("this suite requires signed report evidence for a pass".into()));
    }
    let digest = verify(&policy.signers, tenant, evaluator, result, proof).map_err(Signature)?;
    if !policy
        .rules
        .iter()
        .any(|r| r.suite_versions.get(&result.suite_id) == Some(&result.suite_version))
    {
        return Err(Invalid("the signed suite version is not the configured version".into()));
    }
    if !is_contract_timestamp(&proof.completed_at)
        || !compare_contract_times(&proof.completed_at, now).is_some_and(std::cmp::Ordering::is_le)
    {
        return Err(Invalid(
            "completed_at must be a UTC timestamp no later than receipt".into(),
        ));
    }
    Ok(Some(digest))
}

/// Reconstruct the original statement from the result, excluding the server's receipt.
pub(super) fn check_stored(
    signers: &[EvaluationSigner],
    tenant: &str,
    evaluator: &str,
    row: &Value,
) -> Result<(Attestation, String), &'static str> {
    let proof = row.get("attestation").ok_or("signature_required")?;
    let proof: Attestation = serde_json::from_value(proof.clone()).map_err(|_| "signature_invalid")?;
    let mut fields = row.clone();
    let obj = fields.as_object_mut().ok_or("signature_invalid")?;
    for key in [
        "attestation",
        "statement_sha256",
        "evaluator",
        "recorded_at",
        "audit_sequence",
    ] {
        obj.remove(key);
    }
    let result: EvaluationResult = serde_json::from_value(fields).map_err(|_| "signature_invalid")?;
    result.validate().map_err(|_| "signature_invalid")?;
    let digest = verify(signers, tenant, evaluator, &result, &proof)?;
    if row["statement_sha256"] != digest {
        return Err("signature_invalid");
    }
    Ok((proof, digest))
}
