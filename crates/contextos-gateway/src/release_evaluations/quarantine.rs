//! Run-scoped, sticky containment. Only a trusted admission can trigger it.
//! Persist the hold before trying to notify. A subsequent sweep can repair
//! the escalation if the first writer lost its audit or indexing connection.
use super::renewal::{RenewalError, WorkloadStatus};
use crate::escalation::record_key;
use RenewalError::{Conflict, Refused};
use contextos_audit::{
    AuditEntry, KeyRing,
    incident::provenance::{ApprovalPolicy, RecordRef},
    pack_signature::decode_public_key,
};
use contextos_contract::validation::compare_contract_times;
use contextos_store::{AppendLog, DocKey, DocKind, DocumentStore, StoreError};
use serde_json::{Value, json};
use std::cmp::Ordering;

use super::workload::Quarantine;
use crate::{Gateway, GatewayError, RunAdmission, ownership};

pub(super) fn trigger(reason: &str) -> bool {
    matches!(
        reason,
        "workload_attestation_expired"
            | "workload_verifier_untrusted"
            | "workload_signature_invalid"
            | "release_unevaluated"
    )
}

mod policy;

fn admission_key(tenant: &str, id: &str) -> DocKey {
    DocKey::new(tenant, DocKind::RunAdmission, id)
}

fn live(state: &Value, run: &RunAdmission, now: &str) -> bool {
    state["status"] == "running" && compare_contract_times(now, &run.deadline) == Some(Ordering::Less)
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Recovery {
    pub expected_revision: u64,
    pub executor_generation: u64,
    pub reason: String,
    /// Evidence pointer only. The authenticated runtime control principal
    /// must still be independent and named in the tenant policy.
    #[serde(default)]
    pub tower_review: Option<RecordRef>,
    /// Full signed request. Required only when the runtime mandates Tower approval.
    #[serde(default)]
    pub tower_approval: Option<Value>,
}

struct Approval {
    entry: AuditEntry,
    policy: ApprovalPolicy,
    receipt: Value,
}

impl WorkloadStatus {
    pub fn needs_remeasurement(&self) -> bool {
        self.quarantine.as_ref().is_some_and(|q| {
            self.current.revision <= q.revision
                || !compare_contract_times(&self.measured_at, &q.since).is_some_and(Ordering::is_ge)
        })
    }
}

impl<S: DocumentStore + 'static, L: AppendLog + 'static> Gateway<S, L> {
    pub fn quarantine_enabled(&self, tenant: &str) -> bool {
        self.release_evaluations
            .as_ref()
            .and_then(|p| p.workload.as_ref())
            .is_some_and(|p| p.quarantine_reviewers.contains_key(tenant))
    }

    pub(super) async fn report_quarantine(&self, run: &RunAdmission, hold: &Quarantine) -> Result<(), GatewayError> {
        let facts = json!({"operation_id":hold.escalation_id,"capability_id":"workload.identity",
            "reason_codes":["workload_quarantined",hold.reason],"quarantine":hold,
            "agent_id":run.actor["principal_id"]});
        self.open_record(run, hold.escalation_id.clone(), facts).await?;
        Ok(())
    }

    /// Check one stored run. Neither a transport error nor an unverified
    /// request is evidence of a trust failure.
    pub async fn inspect_workload(&self, tenant: &str, id: &str) -> Result<(), GatewayError> {
        if !self.quarantine_enabled(tenant) {
            return Ok(());
        }
        let key = admission_key(tenant, id);
        let Some(mut stored) = self.store.get(&key).await? else {
            return Ok(());
        };
        if !stored.body["workload"].is_object() {
            return Ok(());
        }
        let run: RunAdmission = serde_json::from_value(stored.body.clone()).map_err(|_| StoreError::Integrity)?;
        if run.run_id != id || run.tenant_id != tenant {
            return Err(StoreError::Integrity.into());
        }
        let binding = run.workload.as_ref().ok_or(StoreError::Integrity)?;
        if let Some(hold) = &binding.quarantine {
            return self.report_quarantine(&run, hold).await;
        }
        if compare_contract_times(&self.now(), &run.deadline) != Some(Ordering::Less) {
            return Ok(());
        }
        let state_key = ownership::run_state_key(&run);
        let Some(state) = self.store.get(&state_key).await? else {
            return Ok(());
        };
        if !live(&state.body, &run, &self.now()) {
            return Ok(());
        }
        let Some(gate) = self.run_gate(&run).await? else {
            return Ok(());
        };
        let Some(reason) = gate.reason.filter(|r| trigger(r)) else {
            return Ok(());
        };
        let (pin, epoch) = self.policy_guard(tenant).await?;
        let hold = self.incident(
            tenant,
            id,
            binding.revision().ok_or(StoreError::Integrity)?,
            &gate.evaluated_at,
            reason,
        )?;
        stored.body["workload"]["quarantine"] = json!(hold);
        match self
            .store
            .compare_and_swap_fenced(
                &key,
                stored.revision,
                &stored.body,
                (&state_key, state.revision),
                Some((&pin, epoch)),
            )
            .await
        {
            Ok(_) => self.report_quarantine(&run, &hold).await,
            Err(e) if e.is_conflict() => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// Scan one bounded page, continuing after the last id on the next tick.
    pub async fn inspect_workloads(&self, tenant: &str, after: Option<&str>) -> Result<Option<String>, GatewayError> {
        const PAGE: usize = 64;
        if !self.quarantine_enabled(tenant) {
            return Ok(None);
        }
        let ids = self.store.list(tenant, DocKind::RunAdmission, after, PAGE).await?;
        for id in &ids {
            if let Err(error) = self.inspect_workload(tenant, id).await {
                tracing::warn!(?error, "workload quarantine check failed");
            }
        }
        Ok((ids.len() == PAGE).then(|| ids[PAGE - 1].clone()))
    }
}

impl<S: DocumentStore + 'static, L: AppendLog + 'static> Gateway<S, L> {
    /// Reconstruct every expected fact from the authenticated caller, the
    /// stored admission and the independently reverified current measurement.
    fn authorize_tower(
        &self,
        run: &RunAdmission,
        current: &WorkloadStatus,
        trust: Option<policy::TowerTrust>,
        request: &Recovery,
        receipt: &Value,
        now: &str,
    ) -> Result<Option<Approval>, RenewalError> {
        let tenant = &run.tenant_id;
        let Some(policy::TowerTrust { policy, keys: trusted }) = trust else {
            // Never silently reinterpret a signed approval as a reference.
            if request.tower_approval.is_some() {
                return Err(Refused("tower_approval_unexpected"));
            }
            return Ok(None);
        };
        let (Some(raw), Some(link)) = (&request.tower_approval, &request.tower_review) else {
            return Err(Refused("tower_approval_required"));
        };
        let invalid = || Refused("tower_approval_invalid");
        let entry: AuditEntry = serde_json::from_value(raw.clone()).map_err(|_| invalid())?;
        if json!(entry) != *raw {
            return Err(invalid());
        }
        let kid = &entry.signature.kid;
        let key = trusted
            .get(kid)
            .and_then(|k| decode_public_key(k))
            .filter(|k| !k.is_weak() && *k != self.audit.verifying_key())
            .ok_or_else(invalid)?;
        let mut keys = KeyRing::new();
        keys.insert(kid, key);
        let facts = json!({"tenant_id":tenant,"agent_id":run.actor["principal_id"],"run_id":run.run_id,
            "admitted_by":run.admitted_by,"escalation_id":receipt["escalation_id"],"reviewer":receipt["by"],
            "reason":request.reason,"revision":current.current.revision,"executor_generation":current.current.executor_generation,
            "statement_sha256":current.current.statement_sha256,"verified_kid":current.verified_kid,
            "measured_at":current.measured_at,"expires_at":current.expires_at});
        let receipt = policy
            .authorize(&entry, link, &keys, &facts, now)
            .map_err(|_| invalid())?;
        Ok(Some(Approval { entry, policy, receipt }))
    }

    /// A view for the reviewer. Never return the certificate or signature.
    /// A suspended run may resume, so keep its incident open.
    pub(crate) async fn quarantine_review(&self, tenant: &str, record: &Value) -> Result<Option<Value>, GatewayError> {
        let id = record["run_id"].as_str().ok_or(StoreError::Integrity)?;
        let Some(doc) = self.store.get(&admission_key(tenant, id)).await? else {
            return Ok(None);
        };
        if doc.body["workload"]["quarantine"]["escalation_id"] != record["escalation_id"] {
            return Ok(None);
        }
        let run: RunAdmission = serde_json::from_value(doc.body).map_err(|_| StoreError::Integrity)?;
        if run.run_id != id || run.tenant_id != tenant {
            return Err(StoreError::Integrity.into());
        }
        let state = self.run_state(&run).await?.ok_or(StoreError::Integrity)?;
        let generation = state["executor_generation"].as_u64().ok_or(StoreError::Integrity)?;
        if matches!(
            state["status"].as_str(),
            Some("completed" | "cancelled" | "failed" | "expired")
        ) || compare_contract_times(&run.deadline, &self.now()).is_some_and(Ordering::is_le)
        {
            return Ok(None);
        }
        let revision = run
            .workload
            .as_ref()
            .and_then(super::workload::WorkloadBinding::revision)
            .ok_or(StoreError::Integrity)?;
        let verified = self.workload_status(&run, generation).ok();
        let status = match &verified {
            _ if state["status"] != "running" => "not_running",
            Some(view) if view.needs_remeasurement() || view.expired => "awaiting_measurement",
            Some(_) => "review_required",
            None => "unverified",
        };
        let mut view = json!({"state":status,"revision":revision,"executor_generation":generation,
            "verified_kid":verified.as_ref().map(|v|&v.verified_kid),
            "measured_at":verified.as_ref().map(|v|&v.measured_at),
            "expires_at":verified.as_ref().map(|v|&v.expires_at),
            "statement_sha256":verified.as_ref().map(|v|&v.current.statement_sha256)});
        if !self.policy_matches(tenant).await? {
            view["state"] = json!("policy_mismatch");
            return Ok(Some(view));
        }
        match self.recovery_policy(&run, record, None) {
            Ok(Some(trust)) => view["tower_policy"] = json!(trust.policy),
            Ok(None) => (),
            Err(_) => view["state"] = json!("policy_mismatch"),
        }
        Ok(Some(view))
    }

    /// Release only the exact incident, observed revision and generation.
    /// The admitting credential can never authorize its own recovery.
    pub async fn recover_workload(
        &self,
        tenant: &str,
        id: &str,
        operator: &str,
        request: &Recovery,
    ) -> Result<Value, RenewalError> {
        if !self
            .release_evaluations
            .as_ref()
            .and_then(|p| p.workload.as_ref())
            .and_then(|w| w.quarantine_reviewers.get(tenant))
            .is_some_and(|ids| ids.contains(operator))
        {
            return Err(Refused("workload_reviewer_required"));
        }
        let (pin, epoch) = self.workload_guard(tenant).await?;
        if request.reason.trim().is_empty() || request.reason.len() > 1024 {
            return Err(Conflict("recovery_reason_invalid"));
        }
        if request.tower_review.as_ref().is_some_and(|link| !link.valid()) {
            return Err(Conflict("recovery_reference_invalid"));
        }
        let record = self
            .store
            .get(&record_key(tenant, id))
            .await?
            .ok_or(Conflict("quarantine_not_open"))?
            .body;
        if record["status"] != "open" || record["quarantine"]["escalation_id"] != id || record["tenant_id"] != tenant {
            return Err(Conflict("quarantine_not_open"));
        }
        let run_id = record["run_id"].as_str().ok_or(StoreError::Integrity)?;
        let key = admission_key(tenant, run_id);
        let mut doc = self.store.get(&key).await?.ok_or(Conflict("quarantine_not_open"))?;
        if doc.body["workload"]["quarantine"]["escalation_id"] != id {
            return Err(Conflict("quarantine_not_open"));
        }
        let mut run: RunAdmission = serde_json::from_value(doc.body.clone()).map_err(|_| StoreError::Integrity)?;
        if run.tenant_id != tenant || run.run_id != run_id {
            return Err(StoreError::Integrity.into());
        }
        if run.admitted_by == operator || run.actor["principal_id"] == operator {
            return Err(Refused("workload_reviewer_not_independent"));
        }
        let trust = self.recovery_policy(&run, &record, Some(operator))?;
        let state_key = ownership::run_state_key(&run);
        let state = self.store.get(&state_key).await?.ok_or(Conflict("run_not_running"))?;
        let generation = request.executor_generation;
        if let crate::Ownership::Refused(reason) = ownership::ownership_in(Some(&state.body), generation) {
            return Err(Conflict(reason));
        }
        let current = self.workload_status(&run, generation)?;
        if current.current.revision != request.expected_revision {
            return Err(Conflict("workload_binding_changed"));
        }
        if current.needs_remeasurement() || current.expired {
            return Err(Conflict("workload_remeasurement_required"));
        }
        run.workload.as_mut().ok_or(StoreError::Integrity)?.quarantine = None;
        for (_, gate) in self.lineage_gates(&run).await? {
            if let Some(reason) = gate.reason {
                return Err(Conflict(reason));
            }
        }
        let now = self.now();
        if !live(&state.body, &run, &now) {
            return Err(Conflict("run_deadline_elapsed"));
        }
        let mut receipt = json!({"run_id":run_id,"escalation_id":id,"agent_id":run.actor["principal_id"],
            "by":operator,"reason":request.reason,"current":current.current});
        if let Some(link) = &request.tower_review {
            receipt["tower_review"] = json!(link);
        }
        if let Some(required) = current
            .quarantine
            .as_ref()
            .and_then(|hold| hold.recovery_requirements.as_ref())
        {
            receipt["recovery_requirements_sha256"] = json!(required.digest().map_err(|_| StoreError::Integrity)?);
        }
        let approval = self.authorize_tower(&run, &current, trust, request, &receipt, &now)?;
        if let Some(verified) = &approval {
            receipt["tower_authorization"] = verified.receipt.clone();
        }
        let auth = self
            .audit
            .append(tenant, "workload_recovery_authorized", receipt.clone(), &now)
            .await
            .map_err(GatewayError::from)?;
        let at = self.now();
        if !live(&state.body, &run, &at) || compare_contract_times(&at, &current.expires_at) != Some(Ordering::Less) {
            return Err(Conflict("workload_recovery_expired"));
        }
        // A slow audit signer must not extend the approval window. The
        // guarded update consumes the hold only once across all replicas.
        if let Some(verified) = &approval
            && (!verified.policy.fresh(&verified.entry, &at)
                || !verified.policy.fresh(&verified.entry, &auth.emitted_at))
        {
            return Err(Conflict("tower_approval_expired"));
        }
        doc.body["workload"]
            .as_object_mut()
            .ok_or(StoreError::Integrity)?
            .remove("quarantine");
        self.store
            .compare_and_swap_fenced(
                &key,
                doc.revision,
                &doc.body,
                (&state_key, state.revision),
                Some((&pin, epoch)),
            )
            .await
            .map_err(|e| {
                if e.is_conflict() {
                    Conflict("workload_recovery_conflict")
                } else {
                    e.into()
                }
            })?;
        receipt["authorization_sequence"] = json!(auth.sequence);
        match self
            .audit
            .append(tenant, "workload_quarantine_released", receipt.clone(), &at)
            .await
        {
            Ok(confirmed) if request.tower_review.is_some() => {
                receipt["release_record"] = json!(RecordRef::from(&confirmed));
            }
            Ok(_) => {}
            Err(error) => tracing::warn!(?error, "workload recovery confirmation unavailable"),
        }
        receipt["escalation_resolved"] = json!(
            self.resolve_escalation(tenant, id, operator, "handled", &request.reason)
                .await
                .is_ok()
        );
        Ok(receipt)
    }
}
