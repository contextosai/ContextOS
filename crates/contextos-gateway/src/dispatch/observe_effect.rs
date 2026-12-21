//! Invoke the provider, record the observation, settle and screen the result.
use super::{
    AdapterResponse, AppendLog, Commit, DispatchOutcome, DocumentStore, Duration, EffectOutcome, Gateway, GatewayError,
    Map, OBSERVATION_VALIDITY_SECONDS, Pipeline, ReadyCall, Value, add_contract_seconds, input, intent_guard, json,
    later, loop_guard, record_effect_observation, result_screening, sha256_canonical, shared_guarantees, transact_from,
};

impl<S: DocumentStore + 'static, L: AppendLog + 'static> Gateway<S, L> {
    pub(super) async fn invoke_and_observe(
        &self,
        mut p: Pipeline<'_>,
        ready: ReadyCall<'_>,
    ) -> Result<DispatchOutcome, GatewayError> {
        let admission = p.admission;
        let ReadyCall {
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
        } = ready;
        p.report.sent = true;
        // The loop guard's count is recorded while the provider works.
        let (response, counted) = tokio::join!(
            tokio::time::timeout(
                Duration::from_millis(manifest.timeout_ms),
                adapter.invoke(manifest, &call)
            ),
            async {
                // A guarded effect was counted with its claim, in one write.
                if p.guards.guards.loop_limit.is_some() && new_operation && !guards_effect {
                    loop_guard::note(self.store.as_ref(), &loop_key, &call_signature).await
                } else {
                    Ok(())
                }
            },
        );
        let response = response.unwrap_or_else(|_| AdapterResponse::unknown());
        // The claim stays for every effect that may have applied; one the provider
        // definitively did not apply is released, so it may be attempted again.
        let not_applied = response.definitive
            && matches!(
                response.outcome,
                EffectOutcome::NotApplied | EffectOutcome::NotDispatched
            );
        if guards_effect
            && new_operation
            && not_applied
            && let Err(error) =
                loop_guard::release_effect(self.store.as_ref(), &loop_key, &call_signature, &operation_id).await
        {
            // Still claimed: a new attempt of this effect is refused (fails closed).
            tracing::warn!(%error, "repeated-effect claim not released");
            self.audit
                .append(
                    &admission.tenant_id,
                    "effect_guard_release_lost",
                    json!({"run_id": admission.run_id, "operation_id": operation_id, "call_signature": call_signature}),
                    &now,
                )
                .await?;
        }
        if not_applied
            && let Err(error) = intent_guard::release_held(
                self.store.as_ref(),
                intent_claim.as_ref(),
                &admission.run_id,
                &operation_id,
            )
            .await
        {
            // Still claimed: the request is refused from other runs until its window ends.
            tracing::warn!(%error, "intent claim not released");
            self.audit
                .append(
                    &admission.tenant_id,
                    "intent_release_lost",
                    json!({"run_id": admission.run_id, "operation_id": operation_id}),
                    &now,
                )
                .await?;
        }
        if not_applied && let Err(error) = self.release_task_charges(&task_charges, &task_op_key).await {
            // Still charged: the task's limits stay lower than they need be (fails closed).
            tracing::warn!(%error, "task limit charge not returned");
            self.audit
                .append(
                    &admission.tenant_id,
                    "task_limit_release_lost",
                    json!({"run_id": admission.run_id, "operation_id": operation_id}),
                    &now,
                )
                .await?;
        }
        if let Err(error) = counted {
            // A lost count weakens the guard; make it visible in the evidence.
            tracing::warn!(%error, "loop guard count not recorded");
            self.audit
                .append(
                    &admission.tenant_id,
                    "loop_guard_count_lost",
                    json!({"run_id": admission.run_id, "operation_id": operation_id, "call_signature": call_signature}),
                    &now,
                )
                .await?;
        }

        let input_required = response.output.get("result_type").and_then(Value::as_str) == Some("input_required");
        // The effect has happened, so it is settled even when the pending input cannot be
        // indexed for erasure; that input is then not kept, and resuming it finds nothing.
        if input_required && !self.note_pending_input(admission, &pending_key.id).await? {
            tracing::warn!(run_id = %admission.run_id, operation_id = %operation_id,
                "pending input not kept: the run's pending input index is full or contended");
        } else if input_required {
            let record = input::pending_record(
                &operation_id,
                &attempt_id,
                response.output.get("result").unwrap_or(&Value::Null),
                &now,
            );
            match self.store.get(&pending_key).await? {
                None => match self.store.create(&pending_key, &record).await {
                    Ok(_) => {}
                    Err(e) if e.is_conflict() => {}
                    Err(e) => return Err(e.into()),
                },
                Some(existing) => {
                    self.store
                        .compare_and_swap(&pending_key, existing.revision, &record)
                        .await?;
                }
            }
        }

        // 7. Observe & settle.
        p.stages.enter("settle");
        let observed_at = later(self.now(), &now);
        let valid_until =
            add_contract_seconds(&observed_at, OBSERVATION_VALIDITY_SECONDS).unwrap_or_else(|| observed_at.clone());
        let observation_id = self.ports.ids.new_id("observation");
        let response_digest =
            sha256_canonical(&serde_json::to_value(&response).unwrap_or(Value::Null)).unwrap_or_default();
        let evidence_ref = json!({"artifact_type": "effect_observation", "artifact_id": observation_id, "version": "1", "sha256": response_digest});
        let observation = json!({
            "observation_id": observation_id, "contract_id": admission.contract_id, "run_id": admission.run_id,
            "tenant_id": admission.tenant_id, "operation_id": operation_id, "attempt_id": attempt_id,
            "action_digest": action_digest, "executor_generation": admission.executor_generation,
            "outcome": response.outcome.as_str(),
            "finality": if response.definitive && response.outcome != EffectOutcome::Unknown { "definitive" } else { "provisional" },
            "external_ref": response.external_ref, "evidence_ref": evidence_ref, "verification_status": "verified",
            "observer": admission.gateway_observer, "observed_at": observed_at, "valid_until": valid_until,
            "evaluation_time": observed_at,
        });
        let (commit, _) = transact_from(
            self.store.as_ref(),
            &operations_key,
            claimed,
            |ledger| {
                if self.has_shared_guarantee(&manifest.capability_id) {
                    shared_guarantees::record_shared_observation(ledger, &observation)
                } else {
                    record_effect_observation(ledger, &observation, &ledger["revision"])
                }
            },
            |_| false,
        )
        .await?;
        if matches!(&commit, Commit::Rejected { .. }) && self.has_shared_guarantee(&manifest.capability_id) {
            if let Commit::Rejected { reason_codes } = &commit {
                self.shared_observation_refused(admission, &observation, reason_codes)
                    .await?;
            }
            return Err(GatewayError::Guarantee("shared_guarantee_observation_rejected".into()));
        }
        if let Commit::Written { obligations, .. } | Commit::Unchanged { obligations } = commit {
            p.report.obligations.extend(obligations);
        }
        // Unresolved outcomes are tracked for completion checks; the response says which.
        if response.outcome == EffectOutcome::Partial {
            self.note_effect(admission, &operation_id, "partial").await?;
        } else if response.outcome == EffectOutcome::Confirmed && response.definitive {
            self.note_applied_effect(admission, &operation_id).await?;
        } else if not_applied {
            // Never applied: its outcome contract retires and frees its index entries.
            self.sync_outcome(admission, &operation_id).await?;
        } else if !(response.definitive && response.outcome != EffectOutcome::Unknown) {
            self.note_effect(admission, &operation_id, "unknown").await?;
        }
        let known = response.definitive && response.outcome != EffectOutcome::Unknown;
        let allocation = manifest.reservation;
        let usage = json!({
            "tokens": 0, "tool_calls": allocation.tool_calls.min(1), "replans": 0,
            "cost_units": response.cost_units.unwrap_or(allocation.cost_units).min(allocation.cost_units),
        });
        // The observation is already recorded in the operation ledger; auditing it and
        // settling the budget are independent.
        let settle_mutation = format!("settle:{attempt_id}");
        let (entry, settled) = tokio::join!(
            self.audit.append(
                &admission.tenant_id,
                "effect_observation",
                observation.clone(),
                &observed_at,
            ),
            self.settle_scoped(
                admission,
                &budget_key,
                &reservation_id,
                &settle_mutation,
                ("run", &admission.run_id),
                &observed_at,
                &valid_until,
                &evidence_ref,
                &usage,
                known,
                settle_seed,
            ),
        );
        p.report.audit_sequences.push(entry?.sequence);
        settled?;
        if self.has_shared_guarantee(&manifest.capability_id) {
            p.report
                .audit_sequences
                .extend(self.settle_shared_exposure(admission, &operation_id).await?);
        }

        // 8. Result.
        p.stages.enter("result");
        let mutations = if matches!(response.outcome, EffectOutcome::Confirmed | EffectOutcome::Partial) {
            vec![operation_id.clone()]
        } else {
            vec![]
        };
        let read_only = manifest.action_risk.effect == contextos_contract::types::ActionEffect::None;
        // With a reviewed output schema, nothing outside it reaches the agent: an input
        // request is reduced to its input requests, a confirmed result is checked below,
        // and the raw output of any other outcome is withheld.
        let schema = self.output_schemas.get(&manifest.capability_id);
        let mut response = response;
        if schema.is_some() && input_required {
            let requests = response
                .output
                .get("result")
                .map_or(Value::Null, |r| r["inputRequests"].clone());
            response.output = Map::from_iter([
                ("result_type".to_owned(), json!("input_required")),
                ("result".to_owned(), json!({"inputRequests": requests})),
            ]);
        } else if schema.is_some() && !(matches!(response.outcome, EffectOutcome::Confirmed) && known) {
            response.output = Map::new();
        }
        // Output the tool's reviewed schema does not allow never reaches the agent; the
        // effect itself stands (it is recorded and settled above).
        if matches!(response.outcome, EffectOutcome::Confirmed)
            && known
            && let Some(schema) = schema
            && let Err(paths) = schema.check(&Value::Object(response.output.clone()))
        {
            let entry = self
                .audit
                .append(
                    &admission.tenant_id,
                    "output_schema_violation",
                    json!({"run_id": admission.run_id, "operation_id": operation_id,
                        "capability_id": manifest.capability_id, "paths": paths}),
                    &self.now(),
                )
                .await?;
            p.report.audit_sequences.push(entry.sequence);
            p.report.reason_codes.push("output_schema_violation".into());
            p.report.obligations.push("verify_effect_out_of_band".into());
            return Ok(p.finish(
                if read_only { "ok" } else { "completed" },
                Map::new(),
                Some("The effect was applied, but the tool's output did not match its schema and was withheld.".into()),
                mutations,
            ));
        }
        // Secrets are redacted before any other screening sees the output.
        if let Some(sequence) = self
            .redact_result_secrets(&p, manifest, &operation_id, &mut response.output)
            .await?
        {
            p.report.audit_sequences.push(sequence);
            p.report.reason_codes.push("result_redacted".into());
        }
        // Any non-empty tool output about to reach the agent — including input requests
        // and non-confirmed error/pending payloads — is screened first.
        if !response.output.is_empty()
            && let Some(provider) = &self.result_screening
        {
            let (screened, audited) = self
                .screen_result(
                    provider,
                    admission,
                    manifest,
                    &operation_id,
                    std::mem::take(&mut response.output),
                )
                .await?;
            p.report.audit_sequences.extend(audited);
            match screened {
                result_screening::Screened::Pass(output) => response.output = output,
                result_screening::Screened::Redacted(output) => {
                    p.report.reason_codes.push("result_redacted".into());
                    response.output = output;
                }
                result_screening::Screened::Withheld => {
                    p.report.reason_codes.push("result_withheld".into());
                    if input_required && known {
                        return Ok(p.finish(
                            "paused",
                            Map::new(),
                            Some("The tool's input request was withheld by result screening.".into()),
                            vec![],
                        ));
                    }
                    if matches!(response.outcome, EffectOutcome::Confirmed) && known {
                        p.report.obligations.push("verify_effect_out_of_band".into());
                        return Ok(p.finish(
                            if read_only { "ok" } else { "completed" },
                            Map::new(),
                            Some("The effect was applied, but its output was withheld by result screening.".into()),
                            mutations,
                        ));
                    }
                    response.output = Map::new();
                }
            }
        }
        // The agent is about to read this output: the run's labels rise with it.
        if !response.output.is_empty() {
            self.flow_received(admission, manifest, &operation_id).await?;
        }
        if input_required && known {
            p.report.obligations.push("provide_requested_input".into());
            return Ok(p.finish(
                "paused",
                response.output,
                Some("The tool needs input before it can run.".into()),
                vec![],
            ));
        }
        Ok(match (response.outcome, known) {
            (EffectOutcome::Confirmed, true) => p.finish(
                if read_only { "ok" } else { "completed" },
                response.output,
                None,
                mutations,
            ),
            (EffectOutcome::NotApplied | EffectOutcome::NotDispatched, true) => p.finish(
                "failed",
                response.output,
                Some("The provider did not apply the effect.".into()),
                vec![],
            ),
            _ => {
                p.report.obligations.push("reconcile_effect_before_retry".into());
                p.finish(
                    "paused",
                    response.output,
                    Some("The effect outcome is unresolved and must be reconciled.".into()),
                    mutations,
                )
            }
        })
    }
}
