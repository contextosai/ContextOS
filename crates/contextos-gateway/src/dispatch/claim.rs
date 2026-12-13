//! Redeem exact approvals, reserve budget, claim the operation and fence the executor.
use super::{
    AppendLog, ApprovalNote, Authorization, BUDGET_COMPACT_AT, BoundCall, ClaimedCall, Commit, DispatchOutcome, DocKey,
    DocKind, DocumentStore, Gateway, GatewayError, MAX_UNRESOLVED_EFFECTS, Ownership, Pipeline, TransitionResult,
    Value, applied, attempt_reservation_id, claim_operation, compensation, intent_guard, json,
    operation_ledger_template, provider_idempotency_key, reservation_prefix, reserve_budget, transact, transact_from,
    transact_state, transition_approval_redemption,
};

impl<S: DocumentStore + 'static, L: AppendLog + 'static> Gateway<S, L> {
    pub(super) async fn claim_call(
        &self,
        mut p: Pipeline<'_>,
        bound: BoundCall<'_>,
        authorized: Authorization<'_>,
    ) -> Result<DispatchOutcome, GatewayError> {
        let admission = p.admission;
        let BoundCall {
            manifest,
            adapter,
            operation_id,
            action_digest,
            now,
            pending_key,
            adapter_input,
            fence,
            continuation,
            compensates,
            unresolved,
            binding,
        } = bound;
        let Authorization {
            operations_key,
            loop_key,
            loops,
            call_signature,
            guards_effect,
            new_operation,
            existing_ledger,
            intent_digest,
            task_limits,
            task_op_key,
            amount,
            guard_reasons,
            redemption_key,
            approval_input,
        } = authorized;

        let compensates_id = compensates.map(|op| op["intent"]["operation_id"].clone());
        let approved = redemption_key.is_some();
        if let Some(key) = redemption_key {
            let approval = approval_input.clone();
            let mut redeemed_now = false;
            let commit = transact(self.store.as_ref(), &key, |state| {
                let mut approval = approval.clone();
                approval["redemption_state"] = state.clone();
                let result = transition_approval_redemption(
                    &json!({"approval": approval, "expected_revision": state["revision"]}),
                );
                redeemed_now = result.status == "redeem";
                match result.status.as_str() {
                    "redeem" => TransitionResult::accepted(result.state.unwrap_or(Value::Null), vec![]),
                    "existing" => TransitionResult::accepted(state.clone(), vec![]),
                    _ => TransitionResult {
                        status: "rejected".into(),
                        state: state.clone(),
                        obligations: None,
                        reason_codes: Some(result.reason_codes),
                    },
                }
            })
            .await?;
            if let Commit::Rejected { reason_codes } = commit {
                return Ok(p.stop(
                    "blocked",
                    reason_codes,
                    "Approval could not be redeemed for this operation.",
                ));
            }
            if redeemed_now {
                let (entry, decision_seconds) = self
                    .approval_redeemed(
                        admission,
                        &approval_input,
                        (&operation_id, &manifest.capability_id),
                        &guard_reasons,
                        &now,
                    )
                    .await?;
                p.report.audit_sequences.push(entry);
                p.report.approval = Some(ApprovalNote::Redeemed { decision_seconds });
            }
            p.risk_tags.push("human_approved".into());
        }

        // Fast path: an operation with an attempt in flight or an applied effect cannot
        // be claimed again, so turn the duplicate away before it contends on the budget
        // ledger. The claim below remains the authoritative, atomic check.
        // Remote stores seed the claim from this read instead of reading again.
        let seed_transitions = !self.store.reads_are_cheap();
        let ledger_exists = existing_ledger.is_some();
        // A retry recovers the provider key persisted with its operation unchanged, so a
        // derivation change can never mint a second key for an unresolved operation.
        let mut persisted_key = None;
        let mut claim_seed = existing_ledger
            .as_ref()
            .filter(|_| seed_transitions)
            .map(|r| (r.revision, r.body.clone()));
        if let Some(read) = existing_ledger {
            let existing = read.body["operations"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|op| op["intent"]["operation_id"] == operation_id.as_str());
            if let Some(op) = existing {
                persisted_key = op["intent"]["idempotency_key"].as_str().map(str::to_owned);
                // A process that crashed after recording the attempt's outcome left what
                // it held unsettled: settle it before deciding about this retry.
                if let Some(sequence) = self.complete_recorded(admission, &operation_id, op).await? {
                    p.report.audit_sequences.push(sequence);
                }
                if op["outcome"] != "unknown" && self.has_shared_guarantee(&manifest.capability_id) {
                    p.report
                        .audit_sequences
                        .extend(self.settle_shared_exposure(admission, &operation_id).await?);
                }
                if op["outcome"] == "unknown" && self.has_shared_guarantee(&manifest.capability_id) {
                    p.report.obligations.push("reconcile_existing_operation".into());
                    return Ok(p.stop(
                        "paused",
                        vec!["shared_guarantee_unresolved".into()],
                        "Reconcile the shared exposure before retrying this operation.",
                    ));
                }
                let in_flight = op["attempts"]
                    .as_array()
                    .and_then(|a| a.last())
                    .is_some_and(|a| a["dispatch_state"] == "claimed");
                let reason = if in_flight {
                    Some("operation_in_flight")
                } else if op["intent"]["action_digest"] != action_digest.as_str() {
                    None // incompatible reuse: let the claim reject it with its exact reason
                } else if matches!(op["outcome"].as_str(), Some("confirmed" | "partial")) || op["conflict"] == true {
                    Some("retry_unsafe")
                } else {
                    None
                };
                if let Some(reason) = reason {
                    p.report.obligations.push("reconcile_existing_operation".into());
                    p.applied_operation = applied::applied_operation(op).filter(|_| reason == "retry_unsafe");
                    let message = if p.applied_operation.is_some() {
                        applied::APPLIED_MESSAGE
                    } else {
                        "The operation cannot be dispatched now."
                    };
                    return Ok(p.stop("paused", vec![reason.to_owned()], message));
                }
            }
        }

        if unresolved >= MAX_UNRESOLVED_EFFECTS {
            p.report.obligations.push("reconcile_effect_before_retry".into());
            return Ok(p.stop(
                "paused",
                vec!["too_many_unresolved_effects".into()],
                "Too many effects of this run are unresolved; reconcile them first.",
            ));
        }

        // 4. Reserve.
        p.stages.enter("reserve");
        let attempt_id = self.ports.ids.new_id("attempt");
        p.report.attempt_id = Some(attempt_id.clone());
        let budget_key = DocKey::new(&admission.tenant_id, DocKind::BudgetLedger, &admission.budget_ledger_id);
        let reservation_id = attempt_reservation_id(admission, &operation_id, &attempt_id);
        let cost_unit = json!({"currency": "USD", "units_per_cent": 100});
        let reserve_request = json!({
            "ledger_id": admission.budget_ledger_id, "contract_id": admission.contract_id,
            "parent_run_id": admission.run_id, "tenant_id": admission.tenant_id,
            "mutation_id": format!("reserve:{attempt_id}"), "reservation_id": reservation_id, "scope": "run",
            "run_id": admission.run_id, "cost_unit": cost_unit, "allocation": manifest.reservation,
            "deadline": admission.deadline, "expected_revision": 0,
            "executor_generation": admission.executor_generation, "evaluation_time": now,
        });
        let prefix = reservation_prefix(admission, &operation_id);
        let mut unclaimed: Vec<String> = Vec::new();
        let (commit, reserved) = transact_state(
            self.store.as_ref(),
            &budget_key,
            |ledger| {
                // Open reservations of this operation have no live claim yet: a crash
                // may have left them behind (reclaimed once this attempt is claimed).
                unclaimed = ledger["reservations"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|r| r["status"] != "settled")
                    .filter_map(|r| r["reservation_id"].as_str())
                    .filter_map(|id| id.strip_prefix(prefix.as_str()).map(str::to_owned))
                    .collect();
                let mut request = reserve_request.clone();
                request["expected_revision"] = ledger["revision"].clone();
                reserve_budget(ledger, &request)
            },
            |ledger| seed_transitions || ledger["mutations"].as_array().map_or(0, Vec::len) >= BUDGET_COMPACT_AT,
        )
        .await?;
        if let Commit::Rejected { reason_codes } = commit {
            return Ok(p.stop("blocked", reason_codes, "Budget could not be reserved."));
        }
        // What compensating this effect will need is recorded before it can be sent.
        // So is the outcome its witness must attest (see [`outcomes`]).
        let owes_outcome = compensates.is_none();
        let recorded = if owes_outcome {
            match self
                .record_compensation(
                    admission,
                    manifest,
                    &operation_id,
                    &action_digest,
                    &binding["arguments"],
                )
                .await
            {
                Ok(Ok(())) => {
                    self.register_outcome(
                        admission,
                        manifest,
                        &operation_id,
                        &action_digest,
                        &attempt_id,
                        &binding,
                    )
                    .await
                }
                other => other,
            }
        } else {
            Ok(Ok(()))
        };
        let recorded = match recorded {
            Ok(recorded) => recorded,
            Err(error) => {
                self.release_reservation(admission, &budget_key, &reservation_id, &attempt_id, &now)
                    .await?;
                return Err(error);
            }
        };
        if let Err(reason) = recorded {
            self.release_reservation(admission, &budget_key, &reservation_id, &attempt_id, &now)
                .await?;
            return Ok(p.stop(
                "rejected",
                vec![reason.into()],
                "The effect could not be recorded as its capability declares (compensation or outcome).",
            ));
        }
        // Compact from the state just written instead of reading it back; otherwise the
        // state seeds the settlement.
        let mut settle_seed = None;
        if let Some((revision, ledger)) = reserved {
            if ledger["mutations"].as_array().map_or(0, Vec::len) >= BUDGET_COMPACT_AT {
                self.compact_budget_if_due(admission, &budget_key, revision, &ledger, &now)
                    .await?;
            } else if seed_transitions {
                settle_seed = Some((revision, ledger));
            }
        }

        // 5. Claim.
        p.stages.enter("claim");
        let idempotency = manifest.recovery.idempotency.as_ref();
        let provider_key = idempotency.map(|_| {
            persisted_key.unwrap_or_else(|| match (&manifest.intent, &intent_digest) {
                (Some(intent), Some(digest)) if intent.provider_key => {
                    intent_guard::provider_key(&admission.tenant_id, digest)
                }
                _ => provider_idempotency_key(&admission.tenant_id, &admission.run_id, &operation_id),
            })
        });
        let proof = match (&self.ports.idempotency, &provider_key) {
            (Some(provider), Some(key)) => match provider.proof(manifest, &operation_id, &action_digest, key).await {
                Ok(proof) => proof.unwrap_or(Value::Null),
                Err(_) => Value::Null,
            },
            _ => Value::Null,
        };
        let claim = json!({
            "contract_id": admission.contract_id, "run_id": admission.run_id, "tenant_id": admission.tenant_id,
            "operation_id": operation_id, "action_digest": action_digest, "adapter_ref": manifest.adapter_ref,
            "capability_ref": manifest.capability_ref, "desired_effect": manifest.desired_effect,
            "recovery_strategy": manifest.recovery.strategy.as_str(),
            "idempotency_key": provider_key, "idempotency_scope": idempotency.map(|i| i.scope.clone()),
            "provider_idempotency_ref": idempotency.map(|i| i.provider_contract_ref.clone()),
            "max_attempts": manifest.recovery.max_attempts, "retry_delays_seconds": manifest.recovery.retry_delays_seconds,
            "deadline": admission.deadline, "compensates_operation_id": compensates_id,
            "attempt": {"attempt_id": attempt_id, "operation_id": operation_id,
                "executor_generation": admission.executor_generation, "started_at": now,
                "dispatch_state": "claimed", "last_observation_ref": null},
            "evaluation_time": now, "provider_observation": proof,
        });
        if !ledger_exists {
            match self
                .store
                .create(
                    &operations_key,
                    &operation_ledger_template(admission, &operations_key.id),
                )
                .await
            {
                Ok(created) if seed_transitions => claim_seed = Some((created.revision, created.body)),
                Ok(_) => {}
                Err(e) if e.is_conflict() => {}
                Err(e) => return Err(e.into()),
            }
        }
        let original = match compensates {
            Some(original) => Some(self.current_original(admission, original).await?),
            None => None,
        };
        let (commit, claimed) = transact_from(
            self.store.as_ref(),
            &operations_key,
            claim_seed,
            |ledger| {
                if self.has_shared_guarantee(&manifest.capability_id)
                    && ledger["operations"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .any(|op| op["intent"]["operation_id"] == operation_id && op["outcome"] == "unknown")
                {
                    return TransitionResult::rejected(ledger.clone(), "shared_guarantee_unresolved");
                }
                match &original {
                    Some(original) => compensation::claim_with_original(ledger, &claim, original, admission),
                    None => claim_operation(
                        ledger,
                        &claim,
                        &ledger["revision"],
                        &json!(admission.executor_generation),
                    ),
                }
            },
            |_| seed_transitions,
        )
        .await?;
        match commit {
            Commit::Rejected { reason_codes } => {
                self.release_reservation(admission, &budget_key, &reservation_id, &attempt_id, &now)
                    .await?;
                // A refused claim also returns reservations a crash left: otherwise an
                // operation never claimed again would hold them, and its run could not
                // complete.
                self.reclaim_unclaimed(
                    admission,
                    &operations_key,
                    &budget_key,
                    &operation_id,
                    &attempt_id,
                    &unclaimed,
                    &now,
                )
                .await?;
                let status = if reason_codes.iter().any(|r| {
                    matches!(
                        r.as_str(),
                        "retry_unsafe" | "operation_in_flight" | "retry_not_due" | "shared_guarantee_unresolved"
                    )
                }) {
                    p.report.obligations.push("reconcile_existing_operation".into());
                    "paused"
                } else {
                    "rejected"
                };
                return Ok(p.stop(status, reason_codes, "The operation cannot be dispatched now."));
            }
            Commit::Unchanged { obligations } | Commit::Written { obligations, .. } => {
                p.report.obligations.extend(obligations);
            }
        }
        self.reclaim_unclaimed(
            admission,
            &operations_key,
            &budget_key,
            &operation_id,
            &attempt_id,
            &unclaimed,
            &now,
        )
        .await?;
        let claim_entry = self
            .audit
            .append(
                &admission.tenant_id,
                "operation_claim",
                json!({"run_id": admission.run_id, "operation_id": operation_id, "attempt_id": attempt_id,
                    "capability_id": manifest.capability_id, "action_digest": action_digest}),
                &now,
            )
            .await?;
        p.report.audit_sequences.push(claim_entry.sequence);

        // The outcome record is armed for this attempt before anything can be sent; one
        // abandoned or taken over meanwhile is never sent (see [`outcome_fence`]).
        if owes_outcome
            && !self
                .arm_outcome(admission, manifest, &operation_id, &action_digest, &attempt_id)
                .await?
        {
            self.withhold_dispatch(
                admission,
                &operations_key,
                &operation_id,
                &attempt_id,
                &action_digest,
                &now,
                "outcome_not_armed",
            )
            .await?;
            self.release_reservation(admission, &budget_key, &reservation_id, &attempt_id, &now)
                .await?;
            p.report.obligations.push("reconcile_existing_operation".into());
            return Ok(p.stop(
                "rejected",
                vec!["outcome_not_armed".into()],
                "The effect's outcome record was abandoned or taken over before it was sent; send it again.",
            ));
        }
        // Ownership is re-checked after the claim commits and before dispatch: this is
        // the linearization point against a concurrent takeover. If the run changed
        // hands, the attempt is recorded as definitively not dispatched and its budget
        // released, so nothing claimed after a takeover reaches a provider; anything
        // claimed before it is in the operation ledger for the new executor.
        if let Some(generation) = fence
            && let Ownership::Refused(reason) = self.check_owner(admission, generation).await?
        {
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
            return Ok(p.stop(
                "rejected",
                vec![reason.into()],
                "The executor lost ownership of this run.",
            ));
        }

        self.send_claimed(
            p,
            ClaimedCall {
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
            },
        )
        .await
    }
}
