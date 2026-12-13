//! One gate for admission, preflight, delegation and the last check before sending.
use contextos_store::{AppendLog, DocKey, DocKind, DocumentStore, StoreError};
use serde_json::{Value, json};

use super::{
    ReleaseGate, valid_release,
    workload::{WorkloadBinding, WorkloadRequest},
};
use crate::{Gateway, GatewayError, Pipeline, RunAdmission};

impl<S: DocumentStore + 'static, L: AppendLog + 'static> Gateway<S, L> {
    /// Set the validated release policy for this gateway.
    pub fn set_release_evaluations(&mut self, policy: Option<super::ReleaseEvaluationPolicy>) {
        self.release_evaluations = policy;
    }

    /// Advisory assessment using exactly the rows returned by the history query.
    pub fn assess_release(
        &self,
        tenant: &str,
        agent: &str,
        admitted_by: &str,
        release: &Value,
        rows: &[Value],
    ) -> ReleaseGate {
        let required = self
            .release_evaluations
            .as_ref()
            .map(|policy| policy.requirements_for(agent))
            .unwrap_or_default();
        let mut gate = ReleaseGate::decide(
            &required,
            tenant,
            agent,
            admitted_by,
            std::slice::from_ref(release),
            rows,
            self.now(),
        );
        // A release query has neither a run nor a peer to attest.
        gate.workload_required = self.release_evaluations.as_ref().is_some_and(|p| p.workload.is_some());
        gate
    }

    async fn evaluate_refs(
        &self,
        tenant: &str,
        agent: &str,
        admitted_by: &str,
        refs: &[Value],
    ) -> Result<Option<ReleaseGate>, GatewayError> {
        // Always consult shared state. A replica with the entire section
        // missing must be fenced just like one with a stale key.
        if !self.policy_matches(tenant).await? {
            let mut gate = ReleaseGate::decide(&[], tenant, agent, admitted_by, refs, &[], self.now());
            gate.block_workload(super::cluster::MISMATCH);
            return Ok(Some(gate));
        }
        let Some(policy) = &self.release_evaluations else {
            return Ok(None);
        };
        let required = policy.requirements_for(agent);
        if required.is_empty() {
            return Ok(None);
        }
        let mut releases = refs.iter().filter(|r| r["artifact_type"] == "agent_release");
        let rows = match releases.next() {
            Some(release) if valid_release(release) && releases.next().is_none() => {
                self.release_evaluations(tenant, release).await?
            }
            _ => Vec::new(),
        };
        Ok(Some(ReleaseGate::decide(
            &required,
            tenant,
            agent,
            admitted_by,
            refs,
            &rows,
            self.now(),
        )))
    }

    /// Admission refuses before allocating a budget. Do not attach the proposed run
    /// id to a refusal: an unadmitted run must not affect another run's counters.
    pub async fn admission_release_gate(
        &self,
        tenant: &str,
        agent: &str,
        admitted_by: &str,
        refs: &[Value],
    ) -> Result<Option<ReleaseGate>, GatewayError> {
        Ok(self
            .admission_release_gate_for_workload(tenant, agent, admitted_by, refs, None)
            .await?
            .0)
    }

    /// Return the private binding to persist only if the full gate passes.
    pub async fn admission_release_gate_for_workload(
        &self,
        tenant: &str,
        agent: &str,
        admitted_by: &str,
        refs: &[Value],
        request: Option<WorkloadRequest<'_>>,
    ) -> Result<(Option<ReleaseGate>, Option<WorkloadBinding>), GatewayError> {
        let mut gate = self.evaluate_refs(tenant, agent, admitted_by, refs).await?;
        let mut binding = None;
        if let Some(policy) = self.release_evaluations.as_ref().and_then(|p| p.workload.as_ref()) {
            let g = gate.as_mut().ok_or(StoreError::Integrity)?;
            g.workload_required = true;
            match request {
                None => g.block_workload("workload_attestation_required"),
                Some(request) => match request.binding(agent) {
                    Err(reason) => g.block_workload(reason),
                    Ok(b) => {
                        g.verify_workload(Some(policy), tenant, admitted_by, request.run_id, Some(&b));
                        if g.reason.is_none() {
                            binding = Some(b);
                        }
                    }
                },
            }
        } else if request.is_some_and(|r| r.proof.is_some()) {
            // A client requesting proof verification must never silently downgrade.
            gate.get_or_insert_with(|| ReleaseGate::decide(&[], tenant, agent, admitted_by, refs, &[], self.now()))
                .block_workload("workload_verifier_untrusted");
        }
        if let Some(g) = &gate
            && let Some(reason) = g.reason
        {
            let body = json!({"agent_id":agent, "phase":"admission", "release":g.release,
                "reason_codes":[reason],"missing_suites":g.missing_suites,"gate":g});
            self.audit
                .append(tenant, "release_evaluation_refusal", body, &g.evaluated_at)
                .await?;
        }
        Ok((gate, binding))
    }

    /// Compatibility for embedders without an admitting principal. Prefer
    /// [Self::admission_release_gate] when that identity is available.
    pub async fn release_evaluation_refusal(
        &self,
        tenant: &str,
        agent_id: &str,
        release_refs: &[Value],
    ) -> Result<Option<(String, Vec<String>)>, GatewayError> {
        Ok(self
            .admission_release_gate(tenant, agent_id, "", release_refs)
            .await?
            .and_then(|g| g.reason.map(|reason| (reason.into(), g.missing_suites))))
    }

    pub(super) async fn run_gate(&self, run: &RunAdmission) -> Result<Option<ReleaseGate>, GatewayError> {
        let agent = run.actor["principal_id"]
            .as_str()
            .filter(|a| !a.is_empty())
            .ok_or(StoreError::Integrity)?;
        let mut gate = self
            .evaluate_refs(&run.tenant_id, agent, &run.admitted_by, &run.release_refs)
            .await?;
        let policy = self.release_evaluations.as_ref().and_then(|p| p.workload.as_ref());
        if policy.is_some() || run.workload.is_some() {
            // Removing all verifier keys cannot silently bless existing runs.
            let g = gate.get_or_insert_with(|| {
                ReleaseGate::decide(
                    &[],
                    &run.tenant_id,
                    agent,
                    &run.admitted_by,
                    &run.release_refs,
                    &[],
                    self.now(),
                )
            });
            if run.workload.as_ref().is_some_and(|b| b.quarantine.is_some()) {
                g.block_workload("workload_quarantined");
            }
            g.verify_workload(
                policy,
                &run.tenant_id,
                &run.admitted_by,
                &run.run_id,
                run.workload.as_ref(),
            );
        }
        Ok(gate)
    }

    // Walk only trusted links saved in the admission, never a caller's chain.
    // A child cannot outlive a failing parent by pinning its own healthy artifact.
    pub(super) async fn lineage_gates(&self, run: &RunAdmission) -> Result<Vec<(String, ReleaseGate)>, GatewayError> {
        let mut gates = Vec::new();
        if self.release_evaluations.is_none() && run.workload.is_none() && self.policy_matches(&run.tenant_id).await? {
            return Ok(gates);
        }
        if let Some(gate) = self.run_gate(run).await? {
            let blocked = gate.reason.is_some();
            gates.push((run.run_id.clone(), gate));
            if blocked {
                return Ok(gates);
            }
        }
        if let Some(lineage) = &run.lineage {
            let mut id = &run.run_id;
            for link in &lineage.links {
                if id != &link.child_run_id {
                    return Err(StoreError::Integrity.into());
                }
                id = &link.parent_run_id;
                let key = DocKey::new(&run.tenant_id, DocKind::RunAdmission, id);
                let doc = self.store.get(&key).await?.ok_or(StoreError::NotFound)?;
                let parent: RunAdmission = serde_json::from_value(doc.body).map_err(|_| StoreError::Integrity)?;
                if parent.tenant_id != run.tenant_id || &parent.run_id != id {
                    return Err(StoreError::Integrity.into());
                }
                if let Some(mut gate) = self.run_gate(&parent).await? {
                    if let (Some(child), Some(ancestor)) = (&run.workload, &parent.workload)
                        && child.client_cert_sha256 != ancestor.client_cert_sha256
                    {
                        gate.block_workload("workload_parent_certificate_changed");
                    }
                    let blocked = gate.reason.is_some();
                    gates.push((id.clone(), gate));
                    if blocked {
                        return Ok(gates);
                    }
                }
            }
            if id != &lineage.root_run_id {
                return Err(StoreError::Integrity.into());
            }
        }
        Ok(gates)
    }

    // The old proof may still be cryptographically valid during a rotation.
    // A request already in progress must not inherit the new peer's authority.
    async fn live_gates(&self, run: &RunAdmission, check: bool) -> Result<Vec<(String, ReleaseGate)>, GatewayError> {
        let mut gates = self.lineage_gates(run).await?;
        if let Some(expected) = &run.workload
            && let Some((_, gate)) = gates.first_mut()
            && gate.reason.is_none()
        {
            let key = DocKey::new(&run.tenant_id, DocKind::RunAdmission, &run.run_id);
            let doc = self.store.get(&key).await?.ok_or(StoreError::NotFound)?;
            if doc.body["workload"] != json!(expected) {
                gate.block_workload("workload_binding_changed");
            }
        }
        if !check
            && self.quarantine_enabled(&run.tenant_id)
            && let Some((id, gate)) = gates.last()
            && gate.reason.is_some_and(super::quarantine::trigger)
        {
            // Never quarantine based on a caller's proposed proof, stale
            // request or a dry run. Re-evaluate the stored admission itself.
            self.inspect_workload(&run.tenant_id, id).await?;
        }
        Ok(gates)
    }

    pub(crate) async fn run_release_refusal(
        &self,
        run: &RunAdmission,
        phase: &str,
    ) -> Result<Option<&'static str>, GatewayError> {
        for (id, gate) in self.live_gates(run, false).await? {
            if let Some(reason) = gate.reason {
                let body = json!({"phase":phase,"run_id":run.run_id,"evaluated_run_id":id,
                    "agent_id":gate.agent_id,"release":gate.release,"reason_codes":[reason],"missing_suites":gate.missing_suites,"gate":gate});
                self.audit
                    .append(&run.tenant_id, "release_evaluation_refusal", body, &gate.evaluated_at)
                    .await?;
                return Ok(Some(reason));
            }
        }
        Ok(None)
    }

    /// A dry run leaves only the usual tool_call_check. A real call records the
    /// exact suite evidence that reached the last guard, or the first refusal.
    pub(crate) async fn dispatch_release_gate(
        &self,
        p: &mut Pipeline<'_>,
        before_send: bool,
    ) -> Result<Option<&'static str>, GatewayError> {
        let gates = self.live_gates(p.admission, p.check).await?;
        let phase = if before_send { "before_send" } else { "dispatch" };
        for (id, gate) in gates {
            if gate.reason.is_none() && !before_send {
                continue;
            }
            let kind = if gate.reason.is_some() {
                "release_evaluation_refusal"
            } else {
                "release_evaluation_passed"
            };
            let body = json!({"run_id":p.admission.run_id,"operation_id":p.report.operation_id,
                "capability_id":p.envelope["capability_id"],"attempt_id":p.report.attempt_id,
                "action_digest":p.report.action_digest,"phase":phase,"evaluated_run_id":id,
                "agent_id":gate.agent_id,"release":gate.release,"reason_codes":gate.reason.iter().collect::<Vec<_>>(),
                "missing_suites":gate.missing_suites,"gate":gate});
            self.record(p, kind, body, &gate.evaluated_at).await?;
            if gate.reason.is_some() {
                return Ok(gate.reason);
            }
        }
        Ok(None)
    }
}
