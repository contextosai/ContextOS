//! Conserve shared limits and decide whether the claimed attempt can be sent.
use super::{
    AdapterCall, AppendLog, ClaimedCall, DispatchOutcome, DocumentStore, Gateway, GatewayError, Pipeline, ReadyCall,
    add_contract_seconds, dispatch_gate_key, intent_guard, json, loop_guard, task_authorization,
};

impl<S: DocumentStore + 'static, L: AppendLog + 'static> Gateway<S, L> {
    pub(super) async fn send_claimed(
        &self,
        mut p: Pipeline<'_>,
        attempt: ClaimedCall<'_>,
    ) -> Result<DispatchOutcome, GatewayError> {
        let admission = p.admission;
        let envelope = p.envelope;
        let ClaimedCall {
            manifest,
            adapter,
            operation_id,
            action_digest,
            now,
            pending_key,
            adapter_input,
            fence,
            continuation,
            operations_key,
            loop_key,
            loops,
            call_signature,
            guards_effect,
            new_operation,
            intent_digest,
            task_limits,
            task_op_key,
            amount,
            attempt_id,
            budget_key,
            reservation_id,
            settle_seed,
            claimed,
            provider_key,
            approved,
        } = attempt;
        // The intent is claimed tenant-wide, after the operation claim and before dispatch:
        // of runs sending one business request, exactly one reaches the provider.
        let mut intent_claim = None;
        if let (Some(intent), Some(digest)) = (&manifest.intent, &intent_digest) {
            let (claimed, refusal) = intent_guard::claim_call(
                self.store.as_ref(),
                (&admission.tenant_id, &admission.run_id, &operation_id),
                intent,
                digest,
                &now,
            )
            .await;
            intent_claim = claimed;
            if let Some(refusal) = refusal {
                self.withhold_dispatch(
                    admission,
                    &operations_key,
                    &operation_id,
                    &attempt_id,
                    &action_digest,
                    &now,
                    refusal.reason,
                )
                .await?;
                self.release_reservation(admission, &budget_key, &reservation_id, &attempt_id, &now)
                    .await?;
                let body = json!({"run_id": admission.run_id, "operation_id": operation_id,
                    "capability_id": manifest.capability_id, "intent_digest": digest,
                    "applied": refusal.holder, "reason_codes": [refusal.reason]});
                let entry = self
                    .audit
                    .append(&admission.tenant_id, "repeated_effect_refusal", body, &now)
                    .await?;
                p.report.audit_sequences.push(entry.sequence);
                if refusal.holder.is_some() {
                    p.report.obligations.push("reconcile_existing_operation".into());
                }
                return Ok(p.stop("blocked", vec![refusal.reason.into()], &refusal.message));
            }
        }
        // The effect's signature is claimed after the operation claim and before dispatch:
        // of identical effects racing under different keys, exactly one is sent. The
        // check at authorization only refuses the sequential case early.
        if guards_effect && new_operation {
            let claimed_effect = loop_guard::claim_effect(
                self.store.as_ref(),
                &loop_key,
                &call_signature,
                &operation_id,
                p.guards.guards.loop_limit.is_some(),
                loops.as_ref(),
            )
            .await;
            let refusal = match claimed_effect {
                Ok(loop_guard::EffectClaim::Claimed) => None,
                Ok(loop_guard::EffectClaim::Held(holder)) => Some((
                    "effect_repeated",
                    Some(holder.clone()),
                    format!("An identical effect was already requested in this run as operation {holder}."),
                )),
                Ok(loop_guard::EffectClaim::Saturated) => Some((
                    "effect_guard_saturated",
                    None,
                    "The run has recorded too many distinct effects to guard another.".to_owned(),
                )),
                Err(error) => {
                    tracing::warn!(%error, "repeated-effect guard unavailable");
                    Some((
                        "effect_guard_unavailable",
                        None,
                        "The repeated-effect guard is unavailable; the effect was not sent.".to_owned(),
                    ))
                }
            };
            if let Some((reason, holder, message)) = refusal {
                self.withhold_dispatch(
                    admission,
                    &operations_key,
                    &operation_id,
                    &attempt_id,
                    &action_digest,
                    &now,
                    reason,
                )
                .await?;
                self.release_reservation(admission, &budget_key, &reservation_id, &attempt_id, &now)
                    .await?;
                intent_guard::release_held(
                    self.store.as_ref(),
                    intent_claim.as_ref(),
                    &admission.run_id,
                    &operation_id,
                )
                .await?;
                let entry = self
                    .audit
                    .append(
                        &admission.tenant_id,
                        "repeated_effect_refusal",
                        json!({"run_id": admission.run_id, "operation_id": operation_id,
                            "capability_id": manifest.capability_id, "call_signature": call_signature,
                            "applied_operation_id": holder, "reason_codes": [reason]}),
                        &now,
                    )
                    .await?;
                p.report.audit_sequences.push(entry.sequence);
                if holder.is_some() {
                    p.report.obligations.push("reconcile_existing_operation".into());
                }
                return Ok(p.stop("blocked", vec![reason.into()], &message));
            }
        }
        // The task's limits are charged after the operation claim and before dispatch:
        // of effects racing for the last of a limit, exactly one is sent.
        let mut task_charges = Vec::new();
        for (key, limits, exceeded) in &task_limits {
            let over_limit = *exceeded && approved;
            let charged = task_authorization::charge(
                self.store.as_ref(),
                key,
                limits,
                &task_op_key,
                amount.as_ref(),
                over_limit,
            )
            .await;
            let reason = match charged {
                Ok(task_authorization::Charge::Charged) => {
                    task_charges.push(key.clone());
                    continue;
                }
                Ok(task_authorization::Charge::Exceeded) => "task_scope_extent",
                Ok(task_authorization::Charge::Saturated) => "task_limits_saturated",
                Err(error) => {
                    tracing::warn!(%error, "task limits unavailable");
                    "task_limits_unavailable"
                }
            };
            self.release_task_charges(&task_charges, &task_op_key).await?;
            intent_guard::release_held(
                self.store.as_ref(),
                intent_claim.as_ref(),
                &admission.run_id,
                &operation_id,
            )
            .await?;
            self.withhold_dispatch(
                admission,
                &operations_key,
                &operation_id,
                &attempt_id,
                &action_digest,
                &now,
                reason,
            )
            .await?;
            self.release_reservation(admission, &budget_key, &reservation_id, &attempt_id, &now)
                .await?;
            if guards_effect && new_operation {
                loop_guard::release_effect(self.store.as_ref(), &loop_key, &call_signature, &operation_id).await?;
            }
            let entry = self
                .audit
                .append(
                    &admission.tenant_id,
                    "task_limit_refusal",
                    json!({"run_id": admission.run_id, "operation_id": operation_id,
                        "capability_id": manifest.capability_id, "action_digest": action_digest,
                        "task_exposure_id": key.id, "reason_codes": [reason]}),
                    &now,
                )
                .await?;
            p.report.audit_sequences.push(entry.sequence);
            let mut reasons = vec![reason.to_owned()];
            if reason == "task_scope_extent" {
                reasons.insert(0, "outside_task_authorization".into());
            }
            return Ok(p.stop(
                "blocked",
                reasons,
                "The task's limits would be exceeded; this effect was not sent.",
            ));
        }
        if let (Some(continuation), Some((_, digest))) = (continuation, &adapter_input) {
            let entry = self
                .audit
                .append(
                    &admission.tenant_id,
                    "input_response",
                    json!({"operation_id": operation_id, "attempt_id": attempt_id,
                        "responder_id": continuation.responder_id, "responses_digest": digest}),
                    &now,
                )
                .await?;
            p.report.audit_sequences.push(entry.sequence);
        }

        // Shared business capacity is conserved across independent runs and agents.
        // Keep this after all existing gates, immediately before the provider call.
        match self
            .reserve_shared_exposure(
                admission,
                &manifest.capability_id,
                &envelope["args"],
                &operation_id,
                &attempt_id,
                &action_digest,
            )
            .await?
        {
            Ok(sequences) => p.report.audit_sequences.extend(sequences),
            Err(reason) => {
                self.withhold_dispatch(
                    admission,
                    &operations_key,
                    &operation_id,
                    &attempt_id,
                    &action_digest,
                    &now,
                    reason,
                )
                .await?;
                self.release_reservation(admission, &budget_key, &reservation_id, &attempt_id, &now)
                    .await?;
                if guards_effect && new_operation {
                    loop_guard::release_effect(self.store.as_ref(), &loop_key, &call_signature, &operation_id).await?;
                }
                self.release_task_charges(&task_charges, &task_op_key).await?;
                intent_guard::release_held(
                    self.store.as_ref(),
                    intent_claim.as_ref(),
                    &admission.run_id,
                    &operation_id,
                )
                .await?;
                let entry = self
                    .audit
                    .append(
                        &admission.tenant_id,
                        "shared_guarantee_refused",
                        json!({"run_id":admission.run_id,"operation_id":operation_id,"attempt_id":attempt_id,
                        "action_digest":action_digest,"capability_id":manifest.capability_id,"reason_codes":[reason]}),
                        &now,
                    )
                    .await?;
                p.report.audit_sequences.push(entry.sequence);
                return Ok(p.stop(
                    "blocked",
                    vec![reason.into()],
                    "The shared business guarantee withheld this effect.",
                ));
            }
        }

        // The dispatch gate decides once whether this attempt is sent: if reconciliation
        // already recorded it as never sent, or a retry reclaimed its reservation, the
        // gate is closed and nothing goes out.
        {
            let gate = dispatch_gate_key(admission, &attempt_id);
            match self
                .store
                .create(&gate, &json!({"state": "started", "operation_id": operation_id}))
                .await
            {
                Ok(_) => {}
                Err(e) if e.is_conflict() => {
                    // Nothing was sent, so record it: the attempt would otherwise stay
                    // claimed, in flight, until an operator resolved it. When the
                    // attempt is already resolved, the kernel refuses this and it is a
                    // no-op.
                    self.withhold_dispatch(
                        admission,
                        &operations_key,
                        &operation_id,
                        &attempt_id,
                        &action_digest,
                        &now,
                        "dispatch_aborted",
                    )
                    .await?;
                    self.release_reservation(admission, &budget_key, &reservation_id, &attempt_id, &now)
                        .await?;
                    if guards_effect && new_operation {
                        loop_guard::release_effect(self.store.as_ref(), &loop_key, &call_signature, &operation_id)
                            .await?;
                    }
                    self.release_task_charges(&task_charges, &task_op_key).await?;
                    intent_guard::release_held(
                        self.store.as_ref(),
                        intent_claim.as_ref(),
                        &admission.run_id,
                        &operation_id,
                    )
                    .await?;
                    return Ok(p.stop(
                        "blocked",
                        vec!["dispatch_aborted".into()],
                        "This attempt was recorded as never sent; it was not sent.",
                    ));
                }
                Err(e) => return Err(e.into()),
            }
        }

        // Mark the shared receipt started before the final release check and
        // provider call. A store failure before it leaves the receipt not started, which
        // reconciliation can release as never sent; a reconciliation that aborted the
        // receipt first wins this transition, and nothing goes out.
        if self.has_shared_guarantee(&manifest.capability_id)
            && let Err(reasons) = self
                .transition_shared_dispatch(admission, &operation_id, &attempt_id, "start")
                .await?
        {
            self.withhold_dispatch(
                admission,
                &operations_key,
                &operation_id,
                &attempt_id,
                &action_digest,
                &now,
                "shared_guarantee_dispatch_closed",
            )
            .await?;
            self.release_reservation(admission, &budget_key, &reservation_id, &attempt_id, &now)
                .await?;
            if guards_effect && new_operation {
                loop_guard::release_effect(self.store.as_ref(), &loop_key, &call_signature, &operation_id).await?;
            }
            self.release_task_charges(&task_charges, &task_op_key).await?;
            intent_guard::release_held(
                self.store.as_ref(),
                intent_claim.as_ref(),
                &admission.run_id,
                &operation_id,
            )
            .await?;
            return Ok(p.stop("blocked", reasons, "The shared reservation was closed before dispatch."));
        }

        // 6. Dispatch.
        p.stages.enter("dispatch");
        let deadline = add_contract_seconds(&now, manifest.timeout_ms.div_ceil(1000))
            .unwrap_or_else(|| admission.deadline.clone());
        // A result may change during approval, a slow provider lookup or contention.
        // Unwind the same reservations as a stalled attempt even if the read failed.
        let evaluation = self.dispatch_release_gate(&mut p, true).await;
        let refusal = match &evaluation {
            Err(_) => Some("release_evaluation_unavailable"),
            Ok(Some(reason)) => Some(*reason),
            Ok(None) if self.dispatch_stalled(&now) => Some("dispatch_stalled"),
            Ok(None) => None,
        };
        if let Some(reason) = refusal {
            self.withhold_dispatch(
                admission,
                &operations_key,
                &operation_id,
                &attempt_id,
                &action_digest,
                &now,
                reason,
            )
            .await?;
            self.release_reservation(admission, &budget_key, &reservation_id, &attempt_id, &now)
                .await?;
            if guards_effect && new_operation {
                loop_guard::release_effect(self.store.as_ref(), &loop_key, &call_signature, &operation_id).await?;
            }
            self.release_task_charges(&task_charges, &task_op_key).await?;
            intent_guard::release_held(
                self.store.as_ref(),
                intent_claim.as_ref(),
                &admission.run_id,
                &operation_id,
            )
            .await?;
            p.report
                .audit_sequences
                .extend(self.settle_shared_exposure(admission, &operation_id).await?);
            evaluation?;
            let message = if reason == "dispatch_stalled" {
                "The dispatch stalled before sending; it was not sent."
            } else {
                "Required release evaluations changed. The call was not sent."
            };
            return Ok(p.stop("blocked", vec![reason.into()], message));
        }
        let call = AdapterCall {
            tenant_id: admission.tenant_id.clone(),
            run_id: admission.run_id.clone(),
            trace_id: admission.trace_id.clone(),
            operation_id: operation_id.clone(),
            attempt_id: attempt_id.clone(),
            action_digest: action_digest.clone(),
            protocol_tool: manifest.protocol_tool.clone(),
            arguments: envelope["args"].clone(),
            idempotency_key: provider_key,
            deadline,
            input: adapter_input.map(|(input, _)| input),
            executor_generation: fence,
        };

        self.invoke_and_observe(
            p,
            ReadyCall {
                manifest,
                adapter,
                operation_id,
                action_digest,
                now,
                pending_key,
                operations_key,
                loop_key,
                call_signature,
                guards_effect,
                new_operation,
                task_op_key,
                attempt_id,
                budget_key,
                reservation_id,
                settle_seed,
                claimed,
                call,
                intent_claim,
                task_charges,
            },
        )
        .await
    }
}
