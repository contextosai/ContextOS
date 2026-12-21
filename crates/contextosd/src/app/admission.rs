use super::{
    AdmissionError, AdmissionRequest, ApiError, ApiResult, AppState, AppendLog, Arc, BudgetLimits, Bytes, CompileDeps,
    CompileError, DocKey, DocKind, DocumentStore, HeaderMap, IntoResponse, InvokeRequest, Ownership, RunContext,
    STANDARD_PROFILE_REGISTRY, SchemaDoc, SchemaTarget, State, StatusCode, TaskAuthorization, Value, admit_run,
    authorize, check_recalled_memory, dispatch_gateway, is_contract_timestamp, json, load_owned_admission, parse_body,
    require_owner, same_tenant, schema_check, shadow_diff,
};

pub(super) async fn admit<S, L>(State(state): State<Arc<AppState<S, L>>>, headers: HeaderMap, body: Bytes) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let caller = authorize(&state, &headers, Some("admit"))?;
    let gateway = dispatch_gateway(&state)?;
    let input = parse_body(&state, &body)?;
    schema_check(
        &SchemaTarget::document(SchemaDoc::InvokeAgent),
        &input["request"],
        "request_invalid",
    )?;
    schema_check(
        &SchemaTarget::document(SchemaDoc::RunContext),
        &input["run_context"],
        "run_context_invalid",
    )?;
    for tenant in [
        &input["request"]["tenant_id"],
        &input["run_context"]["tenant_id"],
        &input["contract"]["tenant_id"],
    ] {
        same_tenant(&caller, tenant)?;
    }
    let run_context_value = &input["run_context"];
    if input["contract"]["run_id"] != run_context_value["run_id"]
        || input["contract"]["trace_id"] != run_context_value["trace_id"]
    {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "contract_unbound",
            "The contract is not bound to this run.",
        ));
    }
    check_recalled_memory(
        &state,
        gateway,
        &caller.tenant_id,
        &input["run_context"],
        &input["deps"]["promoted_memory"],
    )
    .await?;
    if state.require_user_role
        // A role is a visible identifier (invisible or whitespace characters are not one).
        && run_context_value["user"]["role"]
            .as_str()
            .is_none_or(|r| {
                r.is_empty() || !r.chars().all(|c| c.is_ascii_alphanumeric() || "_.:-".contains(c))
            })
    {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "user_role_missing",
            "The run's user claims must state a role.",
        ));
    }
    // The deployment may require the executing model profile (and evaluators) to be
    // pinned, so every decision records what produced it.
    let pinned = input["contract"]["release_refs"].as_array();
    let unpinned: Vec<&String> = state
        .required_release_refs
        .iter()
        .filter(|t| !pinned.is_some_and(|refs| refs.iter().any(|r| r["artifact_type"] == t.as_str())))
        .collect();
    if !unpinned.is_empty() {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "release_ref_missing",
            "The execution contract must pin these release artifacts in release_refs ([guards] required_release_refs).",
        )
        .with_detail(json!({"artifact_types": unpinned})));
    }
    // Pinned models the deployment does not allow for this agent are refused.
    if let Some(models) = &state.models {
        let agent_id = run_context_value["agent"]["agent_id"].as_str().unwrap_or_default();
        let refused = models.refused_profiles(agent_id, pinned.map_or(&[][..], Vec::as_slice));
        if !refused.is_empty() {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "model_not_allowed",
                "The run pins a model this agent may not use ([guards.models]).",
            )
            .with_detail(json!({"models": refused})));
        }
    }
    let (release_gate, workload) = gateway
        .admission_release_gate_for_workload(
            &caller.tenant_id,
            run_context_value["agent"]["agent_id"].as_str().unwrap_or_default(),
            &caller.principal_id,
            pinned.map_or(&[][..], Vec::as_slice),
            Some(contextos_gateway::release_evaluations::workload::WorkloadRequest {
                run_id: run_context_value["run_id"].as_str().unwrap_or_default(),
                agent: &run_context_value["agent"],
                requested_agent: &input["request"]["agent"],
                client_cert_sha256: caller.peer_certificate_sha256.as_deref(),
                proof: input.get("workload_attestation"),
            }),
        )
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "store_unavailable",
                "Release evidence is unavailable.",
            )
        })?;
    if let Some(gate) = &release_gate
        && let Some(reason) = gate.reason
    {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            reason,
            "The agent release or workload does not meet the deployment requirements.",
        )
        .with_detail(json!({"missing_suites":gate.missing_suites,"suites":gate.suites})));
    }
    // A delegated child takes its deadline and budget from the envelope.
    let delegation = input.get("delegation").filter(|d| !d.is_null());
    let parent = match delegation {
        Some(envelope) => {
            let parent =
                load_owned_admission(&state, &caller, envelope["parent_run_id"].as_str().unwrap_or_default()).await?;
            // Delegating spends the parent's budget: only the parent's current executor may.
            require_owner(gateway, &parent, &headers).await?;
            Some(parent)
        }
        None => None,
    };
    let deadline = input["deadline"]
        .as_str()
        .filter(|d| is_contract_timestamp(d))
        .or(parent.as_ref().map(|_| "1970-01-01T00:00:00Z"))
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "deadline_invalid",
                "A contract timestamp deadline is required.",
            )
        })?;
    let limits_input = match &parent {
        Some(_) => json!({"tokens": 0, "tool_calls": 0, "replans": 0, "cost_cents": 0}),
        None => input["limits"].clone(),
    };
    let limits: BudgetLimits = serde_json::from_value(limits_input).map_err(|_| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "limits_invalid",
            "Budget limits are required.",
        )
    })?;
    // Staged rollout: a run asking for a baseline may be admitted on its candidate.
    let requested = input["pack_ref"].as_str().unwrap_or_default();
    let rollouts = state
        .store
        .get(&crate::rollout::key(&caller.tenant_id))
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "store_unavailable",
                "The store is unavailable.",
            )
        })?
        .map(|r| r.body);
    let routing_id = parent.as_ref().map_or_else(
        || run_context_value["run_id"].as_str().unwrap_or_default(),
        |p| p.run_id.as_str(),
    );
    let (selected, rollout) = crate::rollout::route(rollouts.as_ref(), requested, &caller.tenant_id, routing_id);
    let rollout = rollout.cloned();
    let selected = selected.to_owned();
    // A delegated lane runs on its parent's pack: a child cannot move to another pack
    // (for example one that is not revoked, or not yet rolled out).
    if let Some(parent) = parent.as_ref().filter(|p| !p.pack_ref.is_empty())
        && selected != parent.pack_ref
    {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "delegation_pack_mismatch",
            "A delegated run must use its parent's Context Pack.",
        )
        .with_detail(json!({"parent_pack_ref": parent.pack_ref})));
    }
    let pack = state.packs.get(&caller.tenant_id, &selected).ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_FOUND,
            "pack_not_found",
            "No such Context Pack for this tenant.",
        )
    })?;
    // Under strict evidence, gated facts arrive as evidence entries, not request context.
    crate::evidence_admission::admit(state.evidence, pack.compiler.pack(), &input["request"])?;
    let request: InvokeRequest = serde_json::from_value(input["request"].clone()).map_err(|_| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "request_invalid",
            "The request is invalid.",
        )
    })?;
    let run_context: RunContext = serde_json::from_value(run_context_value.clone()).map_err(|_| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "run_context_invalid",
            "The run context is invalid.",
        )
    })?;
    // Under strict evidence, issuers' attestations set the labels the compiler reads;
    // the replay case keeps the relabelled entries.
    let deps_input = crate::evidence_admission::relabel(
        state.evidence,
        &state.evidence_issuers,
        &state.evidence_subjects,
        &caller.tenant_id,
        &gateway.now(),
        (&input["request"], &input["run_context"]),
        &input["deps"],
    );
    let list = |key: &str| deps_input[key].as_array().cloned().unwrap_or_default();
    let deps = CompileDeps {
        evidence: list("evidence"),
        evidence_conflicts: list("evidence_conflicts"),
        promoted_memory: list("promoted_memory"),
    };
    let compiled = tracing::info_span!("contextos.compile", pack_id = %pack.compiler.pack().pack_meta.pack_id)
        .in_scope(|| pack.compiler.compile(&request, &run_context, &deps))
        .map_err(|e| match e {
            CompileError::PolicyEval(detail) => ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "policy_eval_error",
                "An applicable policy predicate could not be evaluated.",
            )
            .with_detail(serde_json::to_value(&*detail).unwrap_or(Value::Null)),
            CompileError::Invalid(message) => {
                ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "compile_invalid", message)
            }
        })?;
    // The declared agent must be one the caller's credential is issued for.
    let binding = crate::agent_binding::evaluate(
        state.agent_binding,
        &caller,
        &run_context.agent.agent_id,
        parent.is_some(),
    );
    if binding.unbound {
        state.metrics.agent_binding_mismatch(state.agent_binding.as_str());
    }
    if binding.refuse {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "agent_not_bound",
            "The run's agent is not one the caller's credential is issued for.",
        ));
    }
    let user_binding = crate::user_binding::admit(
        state.user_binding,
        &state.metrics,
        &caller,
        &run_context.user,
        parent.as_ref(),
    )?;
    // Intent-scoped rules restrict only runs that declare their intent.
    let intent = crate::pack_intents::evaluate(
        state.pack_intents,
        pack.compiler.pack(),
        &compiled.context_ledger.intent,
    );
    if intent.outside {
        state.metrics.pack_intent_mismatch(state.pack_intents.as_str());
    }
    if intent.refuse {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "intent_not_governed",
            "The run's intent is not one its Context Pack's rules govern.",
        ));
    }
    // Who the run acts for and through whom: the parent's chain for a delegated run,
    // else the one the caller's delegated credential names.
    let delegation_chain = match &parent {
        Some(p) => p.delegation_chain.clone(),
        None => caller
            .user
            .as_ref()
            .map(|u| contextos_gateway::DelegationChain::new(&u.user_id, &u.actors).with_roles(u.roles.clone())),
    };
    // Kill switch: no new runs of a revoked tenant, pack, principal, agent, user or
    // delegation, and no delegation from a run that is itself revoked.
    match gateway
        .admission_revoked(&contextos_gateway::AdmissionTargets {
            tenant_id: &caller.tenant_id,
            pack_ref: &compiled.context_ledger.pack_ref,
            principal: &caller.principal_id,
            agent_id: &run_context.agent.agent_id,
            declared_user: Some(run_context.user.user_id.as_str()).filter(|u| !u.is_empty()),
            chain: delegation_chain.as_ref(),
            parent: parent.as_ref(),
        })
        .await
    {
        Ok(None) => {}
        Ok(Some(revoked)) => {
            return Err(ApiError::new(StatusCode::FORBIDDEN, "revoked", revoked.message())
                .with_detail(json!([revoked.reason_code])));
        }
        Err(_) => {
            return Err(ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "store_unavailable",
                "The store is unavailable.",
            ));
        }
    }
    let features = crate::runtime::derive_features(
        gateway,
        &compiled,
        pack.compiler.pack().pack_meta.data_classification,
        &input["features"],
    )
    .map_err(|message| ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "features_invalid", message))?;
    // What the principal authorized, fixed before the agent acts. A delegated run
    // keeps its parent's and may only add narrower ones.
    let root_run_id = parent.as_ref().map_or_else(
        || run_context.run_id.clone(),
        |p| {
            p.lineage
                .as_ref()
                .map_or_else(|| p.run_id.clone(), |l| l.root_run_id.clone())
        },
    );
    let mut task_authorizations = parent
        .as_ref()
        .map(|p| p.task_authorizations.clone())
        .unwrap_or_default();
    let inherited_task_authorizations = task_authorizations.len();
    // Limits are counted per issuing run, so a delegated run spends from its
    // ancestors' totals rather than starting its own.
    let mut task_authorization_origins: Vec<String> = parent.as_ref().map_or_else(Vec::new, |p| {
        (0..p.task_authorizations.len())
            .map(|i| p.task_authorization_origin(i).to_owned())
            .collect()
    });
    if let Some(task) = input.get("task_authorization").filter(|t| !t.is_null()) {
        let task: TaskAuthorization = serde_json::from_value(task.clone()).map_err(|e| {
            ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "task_authorization_invalid",
                "The task authorization is malformed.",
            )
            .with_detail(json!(e.to_string()))
        })?;
        task.validate(&root_run_id).map_err(|reason| {
            ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "task_authorization_invalid",
                "The task authorization is invalid.",
            )
            .with_detail(json!(reason))
        })?;
        task_authorizations.push(task);
        task_authorization_origins.push(run_context.run_id.clone());
    }
    if state.require_task_authorization && features.external_effects && task_authorizations.is_empty() {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "task_authorization_required",
            "A run that can apply effects must state what its principal authorized.",
        ));
    }
    let principal = |id: &str, kind: &str| json!({"principal_id": id, "principal_type": kind, "trust_domain": state.trust_domain, "tenant_id": caller.tenant_id});
    let admission_request = AdmissionRequest {
        contract: &input["contract"],
        support: &state.support,
        registry: &STANDARD_PROFILE_REGISTRY,
        features,
        compiled: &compiled,
        compiler: &pack.compiler,
        request: &request,
        run_context: &run_context,
        actor: principal(&run_context.agent.agent_id, "agent"),
        gateway_observer: principal(&state.gateway_principal_id, "workload"),
        deadline: deadline.to_owned(),
        admitted_at: gateway.now(),
        admitted_by: caller.principal_id.clone(),
        executor_generation: 1,
        limits,
    };
    if gateway.guard_document_refusal(&caller.tenant_id).is_some() {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "guard_document_invalid",
            "The tenant's guard configuration could not be loaded.",
        ));
    }
    let admitted = match (&parent, delegation) {
        (Some(parent), Some(envelope)) => gateway.delegate(parent, envelope, admission_request).await,
        _ => admit_run(state.store.as_ref(), admission_request).await,
    };
    let mut admission = admitted.map_err(|e| match e {
        AdmissionError::Delegation(reasons) => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "delegation_rejected",
            "The delegation exceeds the parent run or is not bound to it.",
        )
        .with_detail(json!(reasons)),
        AdmissionError::ContractRejected(reasons) => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "contract_rejected",
            "The execution contract cannot be admitted.",
        )
        .with_detail(json!(reasons)),
        AdmissionError::Store(e) if e.is_conflict() => ApiError::new(
            StatusCode::CONFLICT,
            "run_exists",
            "This run has already been admitted.",
        ),
        AdmissionError::Budget(code) => ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "limits_invalid", code),
        other => {
            // Store and audit errors can name internals; log them, return a code.
            tracing::error!(error = ?other, "admission failed");
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "admission_unavailable",
                "Admission is temporarily unavailable.",
            )
        }
    })?;
    admission.workload = workload;
    admission.task_authorizations = task_authorizations;
    admission.inherited_task_authorizations = inherited_task_authorizations;
    admission.task_authorization_origins = task_authorization_origins;
    admission.guard_policy_ref = gateway.guard_policy_ref(&admission);
    admission.delegation_chain = delegation_chain;
    let stored = serde_json::to_value(&admission).unwrap_or(Value::Null);
    state
        .store
        .create(
            &DocKey::new(&caller.tenant_id, DocKind::RunAdmission, &admission.run_id),
            &stored,
        )
        .await
        .map_err(|e| {
            if e.is_conflict() {
                ApiError::new(
                    StatusCode::CONFLICT,
                    "run_exists",
                    "This run has already been admitted.",
                )
            } else if matches!(
                e,
                contextos_store::StoreError::Encoding(_) | contextos_store::StoreError::Integrity
            ) {
                // Retrying cannot help.
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "admission_unstorable",
                    "The admission could not be stored.",
                )
            } else {
                ApiError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "store_unavailable",
                    "The store is temporarily unavailable.",
                )
            }
        })?;
    gateway
        .remember_replay_case(&admission, &input["request"], &input["run_context"], &deps_input)
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "store_unavailable",
                "The store is unavailable.",
            )
        })?;
    gateway.remember_compiled(&admission, &compiled).await.map_err(|_| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "store_unavailable",
            "The store is unavailable.",
        )
    })?;
    // Which agent runs under which pack, contract and controls, signed before the run
    // starts: what an organisation-wide control plane attributes runs to. Identifiers
    // and references only; no user identity or content.
    let profiles: Vec<&Value> = admission.contract["profiles"]
        .as_array()
        .map(|ps| ps.iter().map(|p| &p["profile_id"]).collect())
        .unwrap_or_default();
    let mut surfaced: Vec<&String> = admission.surfaced_capabilities.iter().collect();
    surfaced.sort_unstable();
    state
        .audit
        .append(
            &caller.tenant_id,
            "run_admitted",
            json!({"run_id": admission.run_id, "trace_id": admission.trace_id, "contract_id": admission.contract_id,
                "agent_id": run_context.agent.agent_id, "agent_urn": run_context.agent.agent_urn,
                "workload_identity": run_context.agent.workload_identity, "agent_role": run_context.agent.role,
                "intent": run_context.intent, "pack_ref": selected, "requested_pack_ref": requested,
                "profiles": profiles, "required_controls": admission.required_controls,
                "deadline": admission.deadline, "release_refs": admission.release_refs, "release_gate": release_gate, "surfaced_capabilities": surfaced,
                "parent_run_id": parent.as_ref().map(|p| p.run_id.clone()), "admitted_by": caller.principal_id,
                "compiled_context_hash": admission.compiled_context_hash,
                "agent_binding": binding.record, "user_binding": user_binding, "pack_intent": intent.record,
                "delegation": admission.delegation_chain.as_ref().map(contextos_gateway::DelegationChain::audit_record),
                "task_authorization_refs": admission.task_authorizations.iter()
                    .map(|t| t.bundle_ref(&admission.run_id)).collect::<Vec<_>>()}),
            &admission.admitted_at,
        )
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "audit_unavailable",
                "The audit log is unavailable.",
            )
        })?;
    let generation = match gateway.open_run(&admission).await {
        Ok(Ownership::Current(generation)) => generation,
        Ok(Ownership::Refused(reason)) => {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                reason,
                "The run could not be started.",
            ));
        }
        Err(_) => {
            return Err(ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "store_unavailable",
                "The store is unavailable.",
            ));
        }
    };
    if let Some(r) = rollout
        .as_ref()
        .filter(|r| r["shadow"] == true && selected == requested)
    {
        shadow_diff(&state, &caller.tenant_id, r, &admission.run_id, &input);
    }
    state.metrics.admission(&selected);
    Ok((
        StatusCode::CREATED,
        axum::Json(json!({
            "run_id": admission.run_id,
            "executor_generation": generation,
            "compiled_context_hash": compiled.context_ledger.compiled_context_hash,
            "required_controls": admission.required_controls,
            // What the run's actions are bound to: the pack's and its task authorizations.
            "policy_refs": admission.binding_policy_refs(),
            "policy_outcomes": admission.policy_outcomes,
            "features": features,
            "pack_ref": selected,
            "rollout": rollout.as_ref().map(|r| json!({"baseline": r["baseline"], "candidate": r["candidate"],
                "percent": r["percent"], "on_candidate": selected != requested})),
            "compiled": compiled,
        })),
    )
        .into_response())
}
