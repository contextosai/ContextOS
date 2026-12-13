//! A trusted verifier vouches for one measured release and one executor certificate.
//! Only a digest and verified metadata leave the private admission record.
use contextos_audit::{
    evaluation_signature,
    workload_signature::{self, BindingRef, Claims, Proof},
};
use contextos_contract::{
    canonical::is_sha256_digest,
    validation::{add_contract_seconds, compare_contract_times},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
};

use super::{ReleaseEvaluationPolicy, ReleaseGate};

#[cfg(test)]
mod tests;

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkloadVerifier {
    /// Exact tenant served by this verifier.
    pub tenant_id: String,
    /// Key id scoped to the tenant. Configure overlapping ids to rotate.
    pub kid: String,
    /// Independent Ed25519 verifier public key, base64url without padding.
    pub public_key: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkloadPolicy {
    /// Deployment audience included in each signature.
    pub audience: String,
    /// Upper bound on time since measurement, even when the verifier allows longer.
    #[schemars(range(min = 1, max = 86400))]
    pub max_age_seconds: u64,
    /// Tenant-specific keys. A tenant without a key cannot run.
    #[schemars(length(min = 1, max = 256))]
    pub verifiers: Vec<WorkloadVerifier>,
    /// Opt in per tenant to run quarantine on loss of trust. Names independent control principals allowed to recover.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub quarantine_reviewers: BTreeMap<String, BTreeSet<String>>,
    /// Require a signed Tower approval before releasing a tenant's quarantine. Each protected tenant names one control principal in quarantine_reviewers.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tower_recovery: BTreeMap<String, TowerRecovery>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TowerRecovery {
    /// Exact Tower source id for this runtime.
    pub source: String,
    /// Maximum elapsed seconds from Tower signature to runtime release.
    #[schemars(range(min = 1, max = 300))]
    pub max_age_seconds: u64,
    /// Trusted Tower journal key ids mapped to Ed25519 public keys in unpadded base64url. Overlap keys briefly for rotation.
    pub keys: BTreeMap<String, String>,
}

impl WorkloadPolicy {
    /// Runtime audit keys, including retired keys, cannot authorize Tower reviews.
    pub fn check_audit_keys(&self, runtime: &contextos_audit::KeyRing) -> Result<(), String> {
        let audit = runtime.public_keys();
        if self
            .tower_recovery
            .values()
            .flat_map(|p| p.keys.values())
            .any(|k| audit.iter().any(|(_, a, _)| a == k))
        {
            return Err("tower_recovery requires journal keys independent of runtime audit keys".into());
        }
        Ok(())
    }
}

fn exact(s: &str) -> bool {
    !s.trim().is_empty() && s != "*" && s.len() <= 256
}

impl ReleaseEvaluationPolicy {
    pub(super) fn validate_workload(&self) -> Result<(), String> {
        let Some(p) = &self.workload else { return Ok(()) };
        if !self.rules.iter().any(|r| r.agents.iter().any(|a| a == "*")) {
            return Err("workload attestation needs a release rule covering all agents (*)".into());
        }
        if !exact(&p.audience) || !(1..=86400).contains(&p.max_age_seconds) || !(1..=256).contains(&p.verifiers.len()) {
            return Err("workload needs an exact audience, max_age_seconds in 1..=86400 and 1 to 256 verifiers".into());
        }
        let mut ids = BTreeSet::new();
        let mut keys = self.signers.iter().map(|s| &s.public_key).collect::<BTreeSet<_>>();
        for v in &p.verifiers {
            if !exact(&v.tenant_id) || !exact(&v.kid) || !evaluation_signature::valid_key(&v.public_key) {
                return Err("workload verifiers need exact ids and a valid Ed25519 public key".into());
            }
            if !ids.insert((&v.tenant_id, &v.kid)) || !keys.insert(&v.public_key) {
                return Err("workload verifiers need unique tenant key ids and independent keys".into());
            }
        }
        for (tenant, reviewers) in &p.quarantine_reviewers {
            if !p.verifiers.iter().any(|v| &v.tenant_id == tenant)
                || !(1..=64).contains(&reviewers.len())
                || reviewers.iter().any(|id| !exact(id) || id.trim() != id)
            {
                return Err(
                    "quarantine_reviewers needs a verifier tenant and 1 to 64 exact control principal ids".into(),
                );
            }
        }
        for (tenant, rule) in &p.tower_recovery {
            if p.quarantine_reviewers.get(tenant).is_none_or(|ids| ids.len() != 1)
                || !exact(&rule.source)
                || rule.source.trim() != rule.source
                || !(1..=300).contains(&rule.max_age_seconds)
                || !(1..=8).contains(&rule.keys.len())
            {
                return Err("tower_recovery needs one quarantine reviewer, an exact source, max_age_seconds in 1..=300 and 1 to 8 pinned keys".into());
            }
            // One Tower may manage several tenants. Within a tenant every id
            // must identify a distinct key, separate from all other issuers.
            let mut pinned = BTreeSet::new();
            for (kid, key) in &rule.keys {
                if !exact(kid)
                    || kid.trim() != kid
                    || !evaluation_signature::valid_key(key)
                    || keys.contains(key)
                    || !pinned.insert(key)
                {
                    return Err("tower_recovery needs exact key ids and independent Ed25519 journal keys".into());
                }
            }
        }
        Ok(())
    }
}

/// Connection and request data used only at admission. The certificate digest
/// must come from the authenticated transport, never from caller input.
#[derive(Debug)]
pub struct WorkloadRequest<'a> {
    pub run_id: &'a str,
    pub agent: &'a Value,
    pub requested_agent: &'a Value,
    pub client_cert_sha256: Option<&'a str>,
    pub proof: Option<&'a Value>,
}

/// Persisted with the run so every replica can verify it again.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadBinding {
    pub client_cert_sha256: String,
    pub workload_identity: String,
    pub proof: Proof,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renewal: Option<RenewalRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine: Option<Quarantine>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RenewalRecord {
    pub previous: BindingRef,
    pub authorization_sequence: u64,
}

/// A hold on this run, preserved by every proof or certificate change.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Quarantine {
    pub escalation_id: String,
    pub reason: String,
    pub since: String,
    pub revision: u64,
    /// Legacy holds lack the signed opening requirements. Executor views omit them too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_requirements: Option<contextos_audit::incident::requirements::RecoveryRequirements>,
}

impl WorkloadBinding {
    pub(super) fn revision(&self) -> Option<u64> {
        self.renewal
            .as_ref()
            .map_or(Some(0), |r| r.previous.revision.checked_add(1))
    }
}

impl WorkloadRequest<'_> {
    pub(super) fn binding(&self, agent_id: &str) -> Result<WorkloadBinding, &'static str> {
        let raw = self.proof.ok_or("workload_attestation_required")?;
        let proof: Proof = serde_json::from_value(raw.clone()).map_err(|_| "workload_attestation_invalid")?;
        let peer = self.client_cert_sha256.ok_or("workload_certificate_required")?;
        let identity = self.agent["workload_identity"].as_str().unwrap_or_default();
        if self.agent["agent_id"] != agent_id
            || self.requested_agent["agent_id"] != agent_id
            || self.requested_agent["workload_identity"] != identity
            || identity.trim().is_empty()
        {
            return Err("workload_identity_mismatch");
        }
        Ok(WorkloadBinding {
            client_cert_sha256: peer.into(),
            workload_identity: identity.into(),
            proof,
            renewal: None,
            quarantine: None,
        })
    }
}

/// Only authenticated fields appear in Tower and signed audit entries.
#[derive(Debug, Serialize)]
pub struct WorkloadCheck {
    pub verified_kid: String,
    pub measured_at: String,
    pub expires_at: String,
    pub statement_sha256: String,
}

impl ReleaseGate {
    pub(super) fn block_workload(&mut self, reason: &'static str) {
        self.status = "blocked";
        self.reason.get_or_insert(reason);
    }

    pub(super) fn verify_workload(
        &mut self,
        policy: Option<&WorkloadPolicy>,
        tenant: &str,
        admitted_by: &str,
        run_id: &str,
        binding: Option<&WorkloadBinding>,
    ) {
        self.workload_required = policy.is_some() || binding.is_some();
        if self.reason.is_some() || !self.workload_required {
            return;
        }
        let Some(p) = policy else {
            return self.block_workload("workload_verifier_untrusted");
        };
        let Some(b) = binding else {
            return self.block_workload("workload_attestation_required");
        };
        let proof = &b.proof;
        let Some(v) = p.verifiers.iter().find(|v| v.tenant_id == tenant && v.kid == proof.kid) else {
            return self.block_workload("workload_verifier_untrusted");
        };
        let Some(release) = &self.release else {
            return self.block_workload("workload_attestation_invalid");
        };
        let claims = Claims {
            audience: p.audience.clone(),
            tenant_id: tenant.into(),
            run_id: run_id.into(),
            agent_id: self.agent_id.clone(),
            admitted_by: admitted_by.into(),
            workload_identity: b.workload_identity.clone(),
            client_cert_sha256: b.client_cert_sha256.clone(),
            release: release.clone(),
            measured_at: proof.measured_at.clone(),
            expires_at: proof.expires_at.clone(),
        };
        if !is_sha256_digest(&claims.client_cert_sha256) || claims.admitted_by.is_empty() || run_id.is_empty() {
            return self.block_workload("workload_attestation_invalid");
        }
        let previous = b.renewal.as_ref().map(|record| &record.previous);
        let Some(hash) = workload_signature::verify_statement(&v.public_key, &claims, proof, previous) else {
            return self.block_workload("workload_signature_invalid");
        };
        let now = &self.evaluated_at;
        let start = &claims.measured_at;
        let Some(limit) = add_contract_seconds(start, p.max_age_seconds) else {
            return self.block_workload("workload_time_invalid");
        };
        if !compare_contract_times(start, now).is_some_and(Ordering::is_le)
            || compare_contract_times(start, &claims.expires_at) != Some(Ordering::Less)
        {
            return self.block_workload("workload_time_invalid");
        }
        let end = if compare_contract_times(&claims.expires_at, &limit) == Some(Ordering::Less) {
            claims.expires_at
        } else {
            limit
        };
        let expired = compare_contract_times(now, &end) != Some(Ordering::Less);
        self.workload = Some(WorkloadCheck {
            verified_kid: v.kid.clone(),
            measured_at: claims.measured_at,
            expires_at: end,
            statement_sha256: hash,
        });
        if expired {
            self.block_workload("workload_attestation_expired");
        }
    }
}
