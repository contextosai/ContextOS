//! Budget compaction, recovery, withheld attempts and settlement.
use super::{
    AppendLog, BUDGET_COMPACT_AT, Commit, DocKey, DocKind, DocumentStore, Gateway, GatewayError, HashSet,
    OBSERVATION_VALIDITY_SECONDS, Pipeline, RunAdmission, Value, add_contract_seconds, attempt_reservation_id,
    compact_budget_ledger, dispatch_gate_key, json, later, record_effect_observation, settle_budget,
    settlement_intent_digest, sha256_canonical, shared_guarantees, task_authorization, transact, transact_from,
};

impl<S: DocumentStore + 'static, L: AppendLog + 'static> Gateway<S, L> {
    /// Compacts the run's budget ledger once it holds [`BUDGET_COMPACT_AT`] receipts.
    /// The archive is written first; its id derives from the ledger revision, and a
    /// revision has exactly one state, so a retried or concurrent compaction writes the
    /// same archive. Losing the ledger race is harmless: the next reservation re-reads.
    pub(super) async fn compact_budget_if_due(
        &self,
        admission: &RunAdmission,
        budget_key: &DocKey,
        stored_revision: u64,
        ledger: &Value,
        now: &str,
    ) -> Result<(), GatewayError> {
        if ledger["mutations"].as_array().map_or(0, Vec::len) < BUDGET_COMPACT_AT {
            return Ok(());
        }
        let archive_id = format!("{}:archive:{}", admission.budget_ledger_id, ledger["revision"]);
        let Ok(compaction) = compact_budget_ledger(
            ledger,
            &archive_id,
            &ledger["revision"],
            &json!(admission.executor_generation),
        ) else {
            return Ok(());
        };
        let archive_key = DocKey::new(&admission.tenant_id, DocKind::BudgetArchive, &archive_id);
        match self.store.create(&archive_key, &compaction.archive).await {
            Ok(_) => {}
            Err(e) if e.is_conflict() => {}
            Err(e) => return Err(e.into()),
        }
        match self
            .store
            .compare_and_swap(budget_key, stored_revision, &compaction.ledger)
            .await
        {
            Ok(_) => {
                self.audit
                    .append(
                        &admission.tenant_id,
                        "budget_compaction",
                        json!({"ledger_id": admission.budget_ledger_id, "archive_id": archive_id,
                            "from_revision": compaction.archive["from_revision"],
                            "to_revision": compaction.archive["to_revision"],
                            "previous_ledger_digest": compaction.archive["previous_ledger_digest"],
                            "archive_digest": sha256_canonical(&compaction.archive).unwrap_or_default()}),
                        now,
                    )
                    .await?;
                Ok(())
            }
            Err(e) if e.is_conflict() => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// Returns the open reservations of `operation_id` whose attempts never claimed it:
    /// their processes crashed between reserving and claiming. An attempt recorded in
    /// the operation ledger is skipped (its claim settles it). Each orphan's dispatch
    /// gate is closed first, so if its process was only paused it can never send.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn reclaim_unclaimed(
        &self,
        admission: &RunAdmission,
        operations_key: &DocKey,
        budget_key: &DocKey,
        operation_id: &str,
        own_attempt: &str,
        unclaimed: &[String],
        now: &str,
    ) -> Result<(), GatewayError> {
        let others: Vec<&String> = unclaimed.iter().filter(|a| a.as_str() != own_attempt).collect();
        if others.is_empty() {
            return Ok(());
        }
        let recorded: HashSet<String> = self
            .store
            .get(operations_key)
            .await?
            .map(|r| {
                r.body["operations"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|op| op["intent"]["operation_id"] == operation_id)
                    .flat_map(|op| op["attempts"].as_array().cloned().unwrap_or_default())
                    .filter_map(|a| a["attempt_id"].as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        for orphan in others {
            if recorded.contains(orphan) {
                continue;
            }
            let gate = dispatch_gate_key(admission, orphan);
            match self
                .store
                .create(&gate, &json!({"state": "aborted", "operation_id": operation_id}))
                .await
            {
                Ok(_) => {}
                Err(e) if e.is_conflict() => {
                    if self
                        .store
                        .get(&gate)
                        .await?
                        .is_some_and(|g| g.body["state"] == "started")
                    {
                        continue;
                    }
                }
                Err(e) => return Err(e.into()),
            }
            let id = attempt_reservation_id(admission, operation_id, orphan);
            self.release_reservation(admission, budget_key, &id, orphan, now)
                .await?;
        }
        Ok(())
    }

    /// Returns `operation_id`'s charges to the task limits keyed by `keys`.
    pub(super) async fn release_task_charges(&self, keys: &[DocKey], operation_id: &str) -> Result<(), GatewayError> {
        for key in keys {
            task_authorization::release(self.store.as_ref(), key, operation_id).await?;
        }
        Ok(())
    }

    /// Records that a claimed attempt was never sent to the provider.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn withhold_dispatch(
        &self,
        admission: &RunAdmission,
        operations_key: &DocKey,
        operation_id: &str,
        attempt_id: &str,
        action_digest: &str,
        claimed_at: &str,
        reason: &str,
    ) -> Result<(), GatewayError> {
        let observed_at = later(self.now(), claimed_at);
        let valid_until =
            add_contract_seconds(&observed_at, OBSERVATION_VALIDITY_SECONDS).unwrap_or_else(|| observed_at.clone());
        let observation_id = self.ports.ids.new_id("observation");
        let evidence_ref = json!({"artifact_type": "dispatch_withheld", "artifact_id": observation_id, "version": "1",
            "sha256": sha256_canonical(&json!([operation_id, attempt_id, reason])).unwrap_or_default()});
        let observation = json!({
            "observation_id": observation_id, "contract_id": admission.contract_id, "run_id": admission.run_id,
            "tenant_id": admission.tenant_id, "operation_id": operation_id, "attempt_id": attempt_id,
            "action_digest": action_digest, "executor_generation": admission.executor_generation,
            "outcome": "not_dispatched", "finality": "definitive", "external_ref": null, "evidence_ref": evidence_ref,
            "verification_status": "verified", "observer": admission.gateway_observer, "observed_at": observed_at,
            "valid_until": valid_until, "evaluation_time": observed_at,
        });
        let shared = !self.shared_guarantees.is_empty() && self.has_exposure_link(admission, operation_id).await?;
        let commit = transact(self.store.as_ref(), operations_key, |ledger| {
            if shared {
                shared_guarantees::record_shared_observation(ledger, &observation)
            } else {
                record_effect_observation(ledger, &observation, &ledger["revision"])
            }
        })
        .await?;
        if let Commit::Rejected { reason_codes } = commit {
            if shared {
                self.shared_observation_refused(admission, &observation, &reason_codes)
                    .await?;
            }
            return Ok(());
        }
        self.audit
            .append(&admission.tenant_id, "effect_observation", observation, &observed_at)
            .await?;
        Ok(())
    }

    /// Appends an audit entry for the pipeline's call, unless it only checks the call.
    pub(super) async fn record(
        &self,
        p: &mut Pipeline<'_>,
        kind: &str,
        body: Value,
        now: &str,
    ) -> Result<(), GatewayError> {
        if !p.check {
            let body = p.stamp(body);
            let entry = self.audit.append(&p.admission.tenant_id, kind, body, now).await?;
            p.report.audit_sequences.push(entry.sequence);
        }
        Ok(())
    }

    /// `None` without a boundary controller; otherwise the kernel's verdict on the
    /// run's boundary now (`Err` carries the reason codes).
    pub(crate) async fn boundary_readiness(
        &self,
        admission: &RunAdmission,
        now: &str,
    ) -> Option<Result<(), Vec<String>>> {
        let provider = self.ports.boundary.as_ref()?;
        let Ok((required, observed)) = provider.boundary(admission).await else {
            return Some(Err(vec!["boundary_unavailable".into()]));
        };
        let bound = |v: &Value| {
            v["contract_id"] == admission.contract_id.as_str()
                && v["run_id"] == admission.run_id.as_str()
                && v["tenant_id"] == admission.tenant_id.as_str()
        };
        if !bound(&required) || !bound(&observed) {
            return Some(Err(vec!["boundary_binding_mismatch".into()]));
        }
        let verdict =
            contextos_kernel::execution_boundary::evaluate_boundary_readiness(&required, &observed, &json!(now));
        Some(if verdict.allowed {
            Ok(())
        } else {
            Err(verdict.reason_codes)
        })
    }

    pub(super) async fn release_reservation(
        &self,
        admission: &RunAdmission,
        budget_key: &DocKey,
        reservation_id: &str,
        attempt_id: &str,
        now: &str,
    ) -> Result<(), GatewayError> {
        let valid_until = add_contract_seconds(now, OBSERVATION_VALIDITY_SECONDS).unwrap_or_else(|| now.to_owned());
        let evidence_ref = json!({"artifact_type": "budget_release", "artifact_id": attempt_id, "version": "1",
            "sha256": sha256_canonical(&json!({"released": attempt_id})).unwrap_or_default()});
        let zero = json!({"tokens": 0, "tool_calls": 0, "replans": 0, "cost_units": 0});
        self.settle(
            admission,
            budget_key,
            reservation_id,
            &format!("settle:{attempt_id}"),
            now,
            &valid_until,
            &evidence_ref,
            &zero,
            true,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn settle(
        &self,
        admission: &RunAdmission,
        budget_key: &DocKey,
        reservation_id: &str,
        mutation_id: &str,
        now: &str,
        valid_until: &str,
        evidence_ref: &Value,
        usage: &Value,
        known: bool,
    ) -> Result<(), GatewayError> {
        self.settle_scoped(
            admission,
            budget_key,
            reservation_id,
            mutation_id,
            ("run", &admission.run_id),
            now,
            valid_until,
            evidence_ref,
            usage,
            known,
            None,
        )
        .await
        .map(|_| ())
    }

    /// Settles a reservation of `scope` (`run`, or `child` for a delegated run).
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn settle_scoped(
        &self,
        admission: &RunAdmission,
        budget_key: &DocKey,
        reservation_id: &str,
        mutation_id: &str,
        (scope, run_id): (&str, &str),
        now: &str,
        valid_until: &str,
        evidence_ref: &Value,
        usage: &Value,
        known: bool,
        seed: Option<(u64, Value)>,
    ) -> Result<Commit, GatewayError> {
        let mut request = json!({
            "ledger_id": admission.budget_ledger_id, "contract_id": admission.contract_id,
            "parent_run_id": admission.run_id, "tenant_id": admission.tenant_id,
            "mutation_id": mutation_id, "reservation_id": reservation_id, "scope": scope,
            "run_id": run_id, "cost_unit": {"currency": "USD", "units_per_cent": 100}, "usage": usage,
            "usage_status": if known { "known" } else { "unknown" },
            "execution_status": if known { "completed" } else { "unknown" },
            "expected_revision": 0, "executor_generation": admission.executor_generation, "evaluation_time": now,
            "usage_observation": {"intent_digest": "", "verification_status": "verified", "observer": admission.gateway_observer,
                "evidence_ref": evidence_ref, "observed_at": now, "valid_until": valid_until},
        });
        request["usage_observation"]["intent_digest"] = json!(settlement_intent_digest(&request).unwrap_or_default());
        let (commit, _) = transact_from(
            self.store.as_ref(),
            budget_key,
            seed,
            |ledger| {
                let mut request = request.clone();
                request["expected_revision"] = ledger["revision"].clone();
                settle_budget(ledger, &request)
            },
            |_| false,
        )
        .await?;
        Ok(commit)
    }
}
