//! Anchor recovery in the admission, alongside the hold. Only live
//! credentials can grant authority. Opening fingerprints only restrict it.
use super::{ApprovalPolicy, Gateway, GatewayError, Quarantine, RunAdmission, StoreError};
use crate::release_evaluations::{renewal::RenewalError, workload::WorkloadPolicy};
use contextos_audit::incident::requirements::RecoveryRequirements;
use contextos_contract::canonical::sha256_canonical;
use contextos_store::{AppendLog, DocumentStore};
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub(super) struct TowerTrust {
    pub policy: ApprovalPolicy,
    pub keys: BTreeMap<String, String>,
}

fn mismatch() -> RenewalError {
    RenewalError::Refused("recovery_policy_mismatch")
}

impl WorkloadPolicy {
    fn tower_trust(&self, tenant: &str) -> Result<Option<TowerTrust>, RenewalError> {
        let Some(rule) = self.tower_recovery.get(tenant) else {
            return Ok(None);
        };
        let controller = self
            .quarantine_reviewers
            .get(tenant)
            .filter(|ids| ids.len() == 1)
            .and_then(|ids| ids.first())
            .ok_or_else(mismatch)?;
        Ok(Some(TowerTrust {
            policy: ApprovalPolicy {
                source: rule.source.clone(),
                audience: self.audience.clone(),
                control_principal: controller.clone(),
                max_age_seconds: rule.max_age_seconds,
            },
            keys: rule.keys.clone(),
        }))
    }

    fn effective(
        &self,
        tenant: &str,
        hold: &Quarantine,
        operator: Option<&str>,
    ) -> Result<Option<TowerTrust>, RenewalError> {
        let id = &hold.escalation_id;
        let reviewers = self.quarantine_reviewers.get(tenant).ok_or_else(mismatch)?;
        let mut live = self.tower_trust(tenant)?;
        // A legacy incident has no durable requirements. Always apply current policy.
        let Some(required) = &hold.recovery_requirements else {
            return Ok(live);
        };
        if !required.valid()
            || !reviewers
                .iter()
                .any(|principal| operator.is_none_or(|op| principal == op) && required.permits(id, principal))
        {
            return Err(mismatch());
        }
        if let Some(tower) = &required.tower {
            let trust = live.as_mut().ok_or_else(mismatch)?;
            if !tower.matches_authority(id, &trust.policy) {
                return Err(mismatch());
            }
            trust.keys.retain(|kid, key| tower.permits_key(id, kid, key));
            if trust.keys.is_empty() {
                return Err(mismatch());
            }
            trust.policy.max_age_seconds = trust.policy.max_age_seconds.min(tower.max_age_seconds);
        }
        Ok(live)
    }
}

impl<S: DocumentStore + 'static, L: AppendLog + 'static> Gateway<S, L> {
    pub(in crate::release_evaluations) fn incident(
        &self,
        tenant: &str,
        run: &str,
        revision: u64,
        since: &str,
        reason: &str,
    ) -> Result<Quarantine, GatewayError> {
        let digest = sha256_canonical(&json!([tenant, run, revision])).map_err(|_| StoreError::Integrity)?;
        let id = format!("wq_{}", &digest[7..39]);
        let config = self
            .release_evaluations
            .as_ref()
            .and_then(|p| p.workload.as_ref())
            .ok_or(StoreError::Integrity)?;
        let reviewers = config.quarantine_reviewers.get(tenant).ok_or(StoreError::Integrity)?;
        let trust = config.tower_trust(tenant).map_err(|_| StoreError::Integrity)?;
        let requirements = RecoveryRequirements::capture(&id, reviewers, trust.as_ref().map(|t| (&t.policy, &t.keys)))
            .map_err(|_| StoreError::Integrity)?;
        Ok(Quarantine {
            escalation_id: id,
            reason: reason.into(),
            since: since.into(),
            revision,
            recovery_requirements: Some(requirements),
        })
    }

    /// Read-only review and guarded release must calculate the same policy.
    pub(super) fn recovery_policy(
        &self,
        run: &RunAdmission,
        record: &Value,
        operator: Option<&str>,
    ) -> Result<Option<TowerTrust>, RenewalError> {
        let hold = run
            .workload
            .as_ref()
            .and_then(|w| w.quarantine.as_ref())
            .ok_or_else(mismatch)?;
        if record["quarantine"] != json!(hold) {
            return Err(mismatch());
        }
        self.release_evaluations
            .as_ref()
            .and_then(|p| p.workload.as_ref())
            .ok_or_else(mismatch)?
            .effective(&run.tenant_id, hold, operator)
    }
}
