//! A call progresses through binding, authorization, claim, dispatch and observation.
//! Only authorization can produce a check result. The provider is reachable only
//! with a claimed attempt after the final dispatch guards.
use super::{
    ActionEffect, Adapter, AdapterCall, AdapterResponse, AppendLog, ApprovalNote, Arc, AuthorityFacts,
    BUDGET_COMPACT_AT, COMPENSATION_OPERATION_PREFIX, CapabilityManifest, Commit, Continuation, DispatchOutcome,
    DocKey, DocKind, DocumentStore, Duration, EffectOutcome, Gateway, GatewayError, MAX_UNRESOLVED_EFFECTS, Map,
    OBSERVATION_VALIDITY_SECONDS, Ownership, Pipeline, RunAdmission, SchemaDoc, SchemaTarget, TaskLimits,
    TransitionResult, Value, add_contract_seconds, applied, attempt_reservation_id, break_glass, claim_operation,
    compensation, delegation, delegation_chain, digest_action_binding, dispatch_gate_key, evaluate_authorization,
    evaluate_data_flow, guard_policy, information_flow, input, intent_guard, json, later, loop_guard, observe,
    operation_ledger_key, operation_ledger_template, ownership, pointer_string, privilege, provider_idempotency_key,
    record_effect_observation, reservation_prefix, reserve_budget, result_screening, revocations, sha256_canonical,
    shared_guarantees, task_authorization, tool_call_check, transact, transact_from, transact_state,
    transition_approval_redemption, validate,
};

mod authorize;
mod claim;
mod observe_effect;
mod send;

struct BoundCall<'a> {
    manifest: &'a CapabilityManifest,
    adapter: Arc<dyn Adapter>,
    operation_id: String,
    action_digest: String,
    now: String,
    pending_key: DocKey,
    adapter_input: Option<(Value, String)>,
    fence: Option<u64>,
    continuation: Option<&'a Continuation>,
    compensates: Option<&'a Value>,
    unresolved: usize,
    binding: Value,
}

struct Authorization<'a> {
    operations_key: DocKey,
    loop_key: DocKey,
    loops: Option<contextos_store::Versioned>,
    call_signature: String,
    guards_effect: bool,
    new_operation: bool,
    existing_ledger: Option<contextos_store::Versioned>,
    intent_digest: Option<String>,
    task_limits: Vec<(DocKey, &'a TaskLimits, bool)>,
    task_op_key: String,
    amount: Option<Value>,
    guard_reasons: Vec<String>,
    redemption_key: Option<DocKey>,
    approval_input: Value,
}

struct ClaimedCall<'a> {
    manifest: &'a CapabilityManifest,
    adapter: Arc<dyn Adapter>,
    operation_id: String,
    action_digest: String,
    now: String,
    pending_key: DocKey,
    adapter_input: Option<(Value, String)>,
    fence: Option<u64>,
    continuation: Option<&'a Continuation>,
    operations_key: DocKey,
    loop_key: DocKey,
    loops: Option<contextos_store::Versioned>,
    call_signature: String,
    guards_effect: bool,
    new_operation: bool,
    intent_digest: Option<String>,
    task_limits: Vec<(DocKey, &'a TaskLimits, bool)>,
    task_op_key: String,
    amount: Option<Value>,
    attempt_id: String,
    budget_key: DocKey,
    reservation_id: String,
    settle_seed: Option<(u64, Value)>,
    claimed: Option<(u64, Value)>,
    provider_key: Option<String>,
    approved: bool,
}

struct ReadyCall<'a> {
    manifest: &'a CapabilityManifest,
    adapter: Arc<dyn Adapter>,
    operation_id: String,
    action_digest: String,
    now: String,
    pending_key: DocKey,
    operations_key: DocKey,
    loop_key: DocKey,
    call_signature: String,
    guards_effect: bool,
    new_operation: bool,
    task_op_key: String,
    attempt_id: String,
    budget_key: DocKey,
    reservation_id: String,
    settle_seed: Option<(u64, Value)>,
    claimed: Option<(u64, Value)>,
    call: AdapterCall,
    intent_claim: Option<DocKey>,
    task_charges: Vec<DocKey>,
}

impl<S: DocumentStore + 'static, L: AppendLog + 'static> Gateway<S, L> {
    /// Governs one tool call end to end. Errors are infrastructure failures (store,
    /// audit); every governance outcome is a normal `DispatchOutcome`.
    pub async fn dispatch(&self, admission: &RunAdmission, envelope: &Value) -> Result<DispatchOutcome, GatewayError> {
        self.dispatch_inner(admission, envelope, None, None, None, false).await
    }

    /// [`Gateway::dispatch`] for an executor fenced at `executor_generation` (see
    /// [`Gateway::open_run`]): refused with `executor_stale` once another executor has
    /// taken the run over.
    pub async fn dispatch_as(
        &self,
        admission: &RunAdmission,
        envelope: &Value,
        executor_generation: u64,
    ) -> Result<DispatchOutcome, GatewayError> {
        self.dispatch_inner(admission, envelope, None, Some(executor_generation), None, false)
            .await
    }

    /// Continues an operation whose tool asked for input (`input_required`). The tool
    /// call must be the same operation with the same action digest; it is governed
    /// again end to end, and the answers are validated against the pending requests.
    pub async fn continue_with_input(
        &self,
        admission: &RunAdmission,
        envelope: &Value,
        continuation: &Continuation,
    ) -> Result<DispatchOutcome, GatewayError> {
        self.dispatch_inner(
            admission,
            envelope,
            Some(continuation),
            continuation.executor_generation,
            None,
            false,
        )
        .await
    }

    /// Every governed call runs here, in its own `contextos.dispatch` span (see
    /// [`observe`]): direct and MCP dispatch, continuations, checks and compensations.
    #[tracing::instrument(
        name = "contextos.dispatch",
        skip_all,
        fields(
            otel.name = %format_args!("execute_tool {}", envelope["capability_id"].as_str().unwrap_or_default()),
            otel.kind = "internal",
            gen_ai.operation.name = "execute_tool",
            gen_ai.tool.type = "function",
            gen_ai.tool.name = envelope["capability_id"].as_str().unwrap_or_default(),
            gen_ai.tool.call.id = envelope["tool_call_id"].as_str().unwrap_or_default(),
            contextos.tenant_id = %admission.tenant_id,
            contextos.run_id = %admission.run_id,
            contextos.trace_id = %admission.trace_id,
            contextos.continuation = continuation.is_some(),
            contextos.compensation = compensates.is_some(),
            contextos.check = check,
            contextos.operation_id = tracing::field::Empty,
            contextos.action_digest = tracing::field::Empty,
            contextos.status = tracing::field::Empty,
            contextos.reason_codes = tracing::field::Empty,
            contextos.stage = tracing::field::Empty,
            contextos.stages = tracing::field::Empty,
            error.type = tracing::field::Empty,
            otel.status_code = tracing::field::Empty,
        )
    )]
    pub(super) async fn dispatch_inner(
        &self,
        admission: &RunAdmission,
        envelope: &Value,
        continuation: Option<&Continuation>,
        fence: Option<u64>,
        compensates: Option<&Value>,
        check: bool,
    ) -> Result<DispatchOutcome, GatewayError> {
        let started = std::time::Instant::now();
        // Keep the staged pipeline off the caller's async stack, including
        // routers that hold several possible dispatch futures at once.
        let outcome = Box::pin(self.run_pipeline(admission, envelope, continuation, fence, compensates, check)).await;
        if let Ok(done) = &outcome
            && !check
            && compensates.is_none()
            && !self.breakers.is_empty()
            && let Some(manifest) = envelope["capability_id"].as_str().and_then(|id| self.manifests.get(id))
            && let Err(error) = self.count_breakers(admission, manifest, &done.report).await
        {
            // The call itself stands; a lost count only makes a breaker later to open.
            tracing::warn!(%error, "circuit breaker count failed");
        }
        if let Err(error) = &outcome {
            tracing::error!(%error, "governed call failed");
            // Governance outcomes leave their access line as the pipeline stops; an
            // infrastructure failure (store or audit) leaves one here, so dashboards
            // counting access lines count failed calls too.
            observe::failed(&observe::Failed {
                tenant_id: &admission.tenant_id,
                run_id: &admission.run_id,
                capability_id: envelope["capability_id"].as_str().unwrap_or_default(),
                tool_call_id: envelope["tool_call_id"].as_str().unwrap_or_default(),
                error,
                duration_ms: started.elapsed().as_secs_f64() * 1000.0,
                check,
            });
        }
        outcome
    }

    async fn run_pipeline(
        &self,
        admission: &RunAdmission,
        envelope: &Value,
        continuation: Option<&Continuation>,
        fence: Option<u64>,
        compensates: Option<&Value>,
        check: bool,
    ) -> Result<DispatchOutcome, GatewayError> {
        let mut p = Pipeline::new(admission, envelope, self.resolve_guards(admission));
        p.check = check;
        // A tenant whose guard document could not be loaded runs under no guards anyone
        // approved: refuse rather than fall back (see [`guard_documents`]).
        if p.guards.invalid.is_some() {
            return Ok(p.stop(
                "blocked",
                vec!["guard_document_invalid".into()],
                "The tenant's guard configuration could not be loaded.",
            ));
        }
        let compensates_id = compensates.map(|op| op["intent"]["operation_id"].clone());
        p.compensates = compensates_id.as_ref().and_then(Value::as_str).map(str::to_owned);

        // 0. Fence: only the run's current executor may start work.
        // One read of the run state serves ownership, status and the unresolved count.
        let run_state = self.run_state(admission).await?;
        if let Some(generation) = fence
            && let Ownership::Refused(reason) = ownership::ownership_in(run_state.as_ref(), generation)
        {
            return Ok(p.stop("rejected", vec![reason.into()], "The executor does not own this run."));
        }
        if run_state.as_ref().is_some_and(|s| s["status"] != "running") {
            return Ok(p.stop("rejected", vec!["run_not_running".into()], "The run is not running."));
        }
        let unresolved = run_state
            .as_ref()
            .and_then(|s| s["outstanding_effects"].as_array().map(Vec::len))
            .unwrap_or(0);

        // 1. Surface.
        p.stages.enter("surface");
        if validate(
            &SchemaTarget::def(SchemaDoc::ToolEnvelope, "ToolCallEnvelope"),
            envelope,
        )
        .is_err()
            || envelope["run_id"] != admission.run_id.as_str()
            || envelope["trace_id"] != admission.trace_id.as_str()
        {
            return Ok(p.stop(
                "rejected",
                vec!["envelope_invalid".into()],
                "Tool call envelope is malformed or not bound to this run.",
            ));
        }
        let capability_id = envelope["capability_id"].as_str().unwrap_or_default();
        let Some(manifest) = self.manifests.get(capability_id) else {
            return Ok(p.stop(
                "rejected",
                vec!["capability_not_pinned".into()],
                "Capability is not pinned.",
            ));
        };
        let risk = serde_json::to_value(&manifest.action_risk).unwrap_or(Value::Null);
        p.risk_tags = ["effect", "reversibility"]
            .iter()
            .filter_map(|k| risk[*k].as_str().map(str::to_owned))
            .collect();
        if !admission.surfaced_capabilities.contains(capability_id) {
            return Ok(p.stop(
                "rejected",
                vec!["capability_not_surfaced".into()],
                "Capability was not surfaced for this run.",
            ));
        }
        // The envelope's claims must agree with what the runtime knows. Neither decides
        // anything (authority comes from the admitted actor, approval from policy), but a
        // call that misstates who acts or the capability's ceiling is refused, not
        // carried into records.
        let acting = envelope["principal_chain"].as_array().and_then(|c| c.last());
        if !acting.is_some_and(|a| a["kind"] == "agent" && a["id"] == admission.actor["principal_id"]) {
            return Ok(p.stop(
                "rejected",
                vec!["principal_chain_mismatch".into()],
                "The principal chain does not end with the run's agent.",
            ));
        }
        let mode =
            |key: &str| serde_json::from_value::<contextos_contract::types::ApprovalMode>(envelope[key].clone()).ok();
        let (highest, effective) = (mode("approval_mode_highest"), mode("approval_mode_effective"));
        if highest != Some(manifest.approval_mode) || effective.is_none_or(|e| Some(e) > highest) {
            return Ok(p.stop(
                "rejected",
                vec!["approval_mode_mismatch".into()],
                "The call misstates the capability's approval mode.",
            ));
        }
        let Some(adapter) = self.adapters.get(&manifest.adapter_id).cloned() else {
            return Ok(p.stop(
                "rejected",
                vec!["adapter_unavailable".into()],
                "No adapter is registered for this capability.",
            ));
        };
        if let Some(schema) = self.schemas.get(capability_id)
            && let Err(paths) = schema.check(&envelope["args"])
        {
            p.report.obligations.push(format!("fix_arguments:{}", paths.join(",")));
            return Ok(p.stop(
                "rejected",
                vec!["arguments_invalid".into()],
                "The arguments do not match the capability's input schema.",
            ));
        }
        let tool_call = envelope["tool_call_id"].as_str().unwrap_or_default();
        let (scanned, refused) = self.scan_arguments(&p, manifest, tool_call, &envelope["args"]).await?;
        p.report.audit_sequences.extend(scanned);
        self.shadow_guards(&mut p, manifest, &envelope["args"], &self.now())
            .await?;
        if refused {
            return Ok(p.stop(
                "blocked",
                vec!["secret_in_arguments".into()],
                "The arguments carry a credential or card number; it was not sent.",
            ));
        }
        let mut evidence_refs = Vec::new();
        for evidence_ref in envelope["evidence_refs"].as_array().into_iter().flatten() {
            match admission.evidence.get(evidence_ref.as_str().unwrap_or_default()) {
                Some(artifact) => evidence_refs.push(artifact.clone()),
                None => {
                    return Ok(p.stop(
                        "rejected",
                        vec!["evidence_not_admitted".into()],
                        "Cited evidence was not admitted for this run.",
                    ));
                }
            }
        }
        if manifest.evidence_required && evidence_refs.is_empty() && compensates.is_none() {
            p.report.obligations.push("cite_admitted_evidence".into());
            return Ok(p.stop(
                "rejected",
                vec!["evidence_required".into()],
                "This capability requires citing evidence admitted for this run.",
            ));
        }

        // 2. Bind.
        p.stages.enter("bind");
        let arguments = envelope["args"].clone();
        let tool_call_id = envelope["tool_call_id"].as_str().unwrap_or_default().to_owned();
        let operation_id = envelope["idempotency_key"]
            .as_str()
            .map_or_else(|| tool_call_id.clone(), str::to_owned);
        p.report.operation_id = Some(operation_id.clone());
        // Compensations are requested by naming the effect, never by a tool call.
        if compensates.is_none() && operation_id.starts_with(COMPENSATION_OPERATION_PREFIX) {
            return Ok(p.stop(
                "rejected",
                vec!["operation_id_reserved".into()],
                "Operation ids beginning with compensation: are reserved.",
            ));
        }
        let pending_key = {
            let key = operation_ledger_key(admission, &operation_id);
            DocKey::new(&admission.tenant_id, DocKind::PendingInput, key.id)
        };
        let mut adapter_input = None;
        if let Some(continuation) = continuation {
            if continuation.operation_id != operation_id {
                return Ok(p.stop(
                    "rejected",
                    vec!["operation_binding_mismatch".into()],
                    "The tool call is not the operation awaiting input.",
                ));
            }
            let pending = self.store.get(&pending_key).await?.map(|r| r.body);
            let latest = self
                .store
                .get(&operation_ledger_key(admission, &operation_id))
                .await?
                .and_then(|r| {
                    r.body["operations"][0]["attempts"].as_array()?.last()?["attempt_id"]
                        .as_str()
                        .map(str::to_owned)
                });
            match input::validate_continuation(pending.as_ref(), latest.as_deref(), continuation) {
                Ok((input, digest)) => adapter_input = Some((input, digest)),
                Err(reason) => {
                    return Ok(p.stop(
                        "rejected",
                        vec![reason.into()],
                        "The input does not answer the pending request.",
                    ));
                }
            }
        }
        let mut resource_ids = Vec::new();
        for pointer in &manifest.resource_pointers {
            match pointer_string(&arguments, pointer) {
                Some(id) => resource_ids.push(id),
                None => {
                    return Ok(p.stop(
                        "rejected",
                        vec!["binding_incomplete".into()],
                        "A required resource argument is missing.",
                    ));
                }
            }
        }
        let mut destination_ids = Vec::new();
        for pointer in &manifest.destination_pointers {
            match pointer_string(&arguments, pointer) {
                Some(id) => destination_ids.push(id),
                None => {
                    return Ok(p.stop(
                        "rejected",
                        vec!["binding_incomplete".into()],
                        "A required destination argument is missing.",
                    ));
                }
            }
        }
        if compensates.is_none() && !compensation::plannable(manifest, &arguments) {
            return Ok(p.stop(
                "rejected",
                vec!["compensation_binding_incomplete".into()],
                "An argument the capability's compensation needs is missing.",
            ));
        }
        let mut binding = json!({
            "binding_version": "contextos.action_binding.v1",
            "contract_id": admission.contract_id, "run_id": admission.run_id, "tenant_id": admission.tenant_id,
            // A retry of the same operation is the same proposal: its digest, approvals
            // and claims must match. Reusing the key with different arguments is
            // incompatible reuse and is rejected by the operation ledger.
            "operation_id": operation_id, "proposal_id": operation_id, "actor": admission.actor,
            "authority_refs": [], "purpose_id": manifest.purpose_id, "capability_id": manifest.capability_id,
            "capability_version": manifest.capability_version, "arguments": arguments,
            "resource_ids": resource_ids, "destination_ids": destination_ids, "evidence_refs": evidence_refs,
            "policy_refs": admission.binding_policy_refs(), "profile_refs": admission.profile_refs,
            "release_refs": admission.release_refs, "action_risk": manifest.action_risk,
        });
        if let Some(amount) = &manifest.amount {
            match envelope["args"]
                .pointer(&amount.minor_units_pointer)
                .and_then(Value::as_u64)
            {
                Some(minor_units) => {
                    binding["amount"] = json!({"minor_units": minor_units, "currency": amount.currency});
                }
                None => {
                    return Ok(p.stop(
                        "rejected",
                        vec!["binding_incomplete".into()],
                        "The monetary amount argument is missing or invalid.",
                    ));
                }
            }
        }

        // Refuse a stopped release before calling remote fact services or touching
        // approval, budget or operation state. Check it again at the send boundary.
        if let Some(reason) = self.dispatch_release_gate(&mut p, false).await? {
            return Ok(p.stop(
                "blocked",
                vec![reason.into()],
                "Required release evaluations are not satisfied.",
            ));
        }
        // 3. Authorize.
        p.stages.enter("authorize");
        let facts = match self.ports.authority.authority(admission, &binding).await {
            Ok(facts) => facts,
            Err(e) => return Ok(p.stop("blocked", vec!["authority_unavailable".into()], &e.to_string())),
        };
        binding["authority_refs"] = Value::Array(facts.grants.iter().map(|g| g["verification_ref"].clone()).collect());
        let Ok(action_digest) = digest_action_binding(&binding) else {
            return Ok(p.stop(
                "rejected",
                vec!["binding_invalid".into()],
                "The action binding is invalid.",
            ));
        };
        p.report.action_digest = Some(action_digest.clone());
        let now = self.now();

        self.authorize_call(
            p,
            BoundCall {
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
            },
            facts,
        )
        .await
    }
}
