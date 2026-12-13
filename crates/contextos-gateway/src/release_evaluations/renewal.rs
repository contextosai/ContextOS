//! Re-attestation changes only the binding in an existing admission. The
//! verifier authorizes a successor to a specific proof and executor generation.
//! The store conditions the write on the admission and lifecycle together.
use contextos_audit::workload_signature::{BindingRef, Renewal};
use contextos_contract::validation::compare_contract_times;
use contextos_store::{AppendLog, DocKey, DocKind, DocumentStore, StoreError};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::cmp::Ordering;

use super::{ReleaseGate, workload::RenewalRecord};
use crate::{Gateway, GatewayError, Ownership, RunAdmission, ownership};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadStatus {
    pub run_id: String,
    pub current: BindingRef,
    pub measured_at: String,
    pub expires_at: String,
    pub expired: bool,
    pub verified_kid: String,
    pub authorization_sequence: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine: Option<super::workload::Quarantine>,
}

#[derive(Debug)]
pub enum RenewalError {
    Refused(&'static str),
    Conflict(&'static str),
    Unavailable(GatewayError),
}

impl From<GatewayError> for RenewalError {
    fn from(error: GatewayError) -> Self {
        Self::Unavailable(error)
    }
}

impl From<StoreError> for RenewalError {
    fn from(error: StoreError) -> Self {
        Self::Unavailable(error.into())
    }
}

use RenewalError::{Conflict, Refused};

impl<S: DocumentStore + 'static, L: AppendLog + 'static> Gateway<S, L> {
    /// Verify the current statement even if its lifetime has elapsed. This
    /// supplies a predecessor reference, never permission to perform an effect.
    pub fn workload_status(&self, run: &RunAdmission, generation: u64) -> Result<WorkloadStatus, RenewalError> {
        let binding = run.workload.as_ref().ok_or(Conflict("workload_not_attested"))?;
        let agent = run.actor["principal_id"].as_str().ok_or(StoreError::Integrity)?;
        let policy = self.release_evaluations.as_ref().and_then(|p| p.workload.as_ref());
        let mut gate = ReleaseGate::decide(
            &[],
            &run.tenant_id,
            agent,
            &run.admitted_by,
            &run.release_refs,
            &[],
            self.now(),
        );
        gate.verify_workload(policy, &run.tenant_id, &run.admitted_by, &run.run_id, Some(binding));
        let check = gate
            .workload
            .ok_or(Refused(gate.reason.unwrap_or("workload_attestation_invalid")))?;
        let revision = binding.revision().ok_or(StoreError::Integrity)?;
        Ok(WorkloadStatus {
            run_id: run.run_id.clone(),
            current: BindingRef {
                statement_sha256: check.statement_sha256,
                revision,
                executor_generation: generation,
            },
            measured_at: check.measured_at,
            expires_at: check.expires_at,
            expired: gate.reason == Some("workload_attestation_expired"),
            verified_kid: check.verified_kid,
            quarantine: binding.quarantine.clone(),
            authorization_sequence: binding.renewal.as_ref().map(|r| r.authorization_sequence),
        })
    }

    /// The caller must authenticate the admitting principal, check agent
    /// binding and supply the presenting peer's verified TLS leaf hash.
    pub async fn renew_workload(
        &self,
        mut stored: contextos_store::Versioned,
        generation: u64,
        certificate: &str,
        request: Renewal,
    ) -> Result<WorkloadStatus, RenewalError> {
        let mut run: RunAdmission = serde_json::from_value(stored.body.clone()).map_err(|_| StoreError::Integrity)?;
        let state_key = ownership::run_state_key(&run);
        let state = self.store.get(&state_key).await?.ok_or(StoreError::NotFound)?;
        if let Ownership::Refused(reason) = ownership::ownership_in(Some(&state.body), generation) {
            return Err(Conflict(reason));
        }
        if generation != request.previous.executor_generation {
            return Err(Conflict("executor_stale"));
        }
        let (pin, epoch) = self.workload_guard(&run.tenant_id).await?;
        let current = self.workload_status(&run, generation)?;
        let binding = run.workload.as_mut().ok_or(Conflict("workload_not_attested"))?;
        let rotated = certificate != binding.client_cert_sha256;
        if !rotated
            && binding.proof == request.proof
            && binding.renewal.as_ref().is_some_and(|r| r.previous == request.previous)
        {
            // Exact retry after the winning CAS, including a lost HTTP response.
            return Ok(current);
        }
        if current.current != request.previous {
            return Err(Conflict("workload_binding_changed"));
        }
        // Recheck the replacement independently of this run's hold. The
        // hold stays in storage and every ancestor must still be clear.
        let quarantine = binding.quarantine.take();
        binding.client_cert_sha256 = certificate.to_owned();
        binding.proof = request.proof;
        binding.renewal = Some(RenewalRecord {
            previous: request.previous,
            authorization_sequence: 0,
        });

        // Re-evaluate the proposed binding, the release and all ancestors. A
        // fresher workload measurement cannot override a failed suite.
        let gates = self.lineage_gates(&run).await?;
        for (id, gate) in &gates {
            if let Some(reason) = gate.reason {
                let body = json!({"phase":"workload_renewal","run_id":run.run_id,"evaluated_run_id":id,
                    "agent_id":gate.agent_id,"release":gate.release,"reason_codes":[reason],
                    "missing_suites":gate.missing_suites,"gate":gate});
                self.audit
                    .append(&run.tenant_id, "release_evaluation_refusal", body, &gate.evaluated_at)
                    .await
                    .map_err(GatewayError::from)?;
                return Err(Refused(reason));
            }
        }
        run.workload.as_mut().ok_or(StoreError::Integrity)?.quarantine = quarantine;
        let mut next = self.workload_status(&run, generation)?;
        if compare_contract_times(&current.measured_at, &next.measured_at) != Some(Ordering::Less) {
            return Err(Conflict("workload_measurement_stale"));
        }
        let now = self.now();
        if compare_contract_times(&now, &run.deadline) != Some(Ordering::Less) {
            return Err(Conflict("run_deadline_elapsed"));
        }
        if next.expired || compare_contract_times(&now, &next.expires_at) != Some(Ordering::Less) {
            return Err(Refused("workload_attestation_expired"));
        }
        let payload = json!({
            "run_id": run.run_id, "agent_id":run.actor["principal_id"],"principal_id":run.admitted_by,
            "previous":current.current, "current":next.current, "certificate_rotated":rotated,
            "measured_at":next.measured_at, "expires_at":next.expires_at,"verified_kid":next.verified_kid
        });
        // Authorization alone does not claim that a racing write succeeded.
        let authorization = self
            .audit
            .append(&run.tenant_id, "workload_renewal_authorized", payload.clone(), &now)
            .await
            .map_err(GatewayError::from)?;
        let record = run
            .workload
            .as_mut()
            .and_then(|w| w.renewal.as_mut())
            .ok_or(StoreError::Integrity)?;
        record.authorization_sequence = authorization.sequence;
        next.authorization_sequence = Some(authorization.sequence);
        let key = DocKey::new(&run.tenant_id, DocKind::RunAdmission, &run.run_id);
        // Preserve even unknown fields and the original ordering of capability
        // arrays. Round-tripping the entire admission would reorder its sets.
        stored.body["workload"] = json!(run.workload);
        let commit_time = self.now();
        if compare_contract_times(&commit_time, &run.deadline) != Some(Ordering::Less) {
            return Err(Conflict("run_deadline_elapsed"));
        }
        if compare_contract_times(&commit_time, &next.expires_at) != Some(Ordering::Less) {
            return Err(Refused("workload_attestation_expired"));
        }
        // A late renewal must not erase an expiry between sweep ticks.
        // Commit the hold in the same guarded write as the new proof.
        if next.quarantine.is_none()
            && self.quarantine_enabled(&run.tenant_id)
            && compare_contract_times(&commit_time, &current.expires_at) != Some(Ordering::Less)
        {
            let hold = self.incident(
                &run.tenant_id,
                &run.run_id,
                current.current.revision,
                &current.expires_at,
                "workload_attestation_expired",
            )?;
            stored.body["workload"]["quarantine"] = json!(hold);
            next.quarantine = Some(hold);
        }
        self.store
            .compare_and_swap_fenced(
                &key,
                stored.revision,
                &stored.body,
                (&state_key, state.revision),
                Some((&pin, epoch)),
            )
            .await
            .map_err(|e| {
                if e.is_conflict() {
                    Conflict("workload_renewal_conflict")
                } else {
                    e.into()
                }
            })?;
        if let Some(hold) = &next.quarantine
            && let Err(error) = self.report_quarantine(&run, hold).await
        {
            tracing::warn!(?error, "workload held, escalation will be retried on sweep");
        }
        // The private admission and its signed authorization are durable even
        // if the confirmation cannot be delivered. Never ask the client to swap twice.
        let mut confirmed = payload;
        confirmed["authorization_sequence"] = json!(authorization.sequence);
        if let Err(error) = self
            .audit
            .append(&run.tenant_id, "workload_renewed", confirmed, &commit_time)
            .await
        {
            tracing::warn!(
                ?error,
                sequence = authorization.sequence,
                "workload renewal confirmation unavailable"
            );
        }
        Ok(next)
    }
}
