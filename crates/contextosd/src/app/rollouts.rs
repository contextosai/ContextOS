use super::{
    ApiError, ApiResult, AppState, AppendLog, Arc, Bytes, DocKey, DocKind, DocumentStore, HeaderMap, IntoResponse,
    State, StatusCode, Value, authorize, dispatch_gateway, feedback_error, json, parse_body,
};

/// The tenant's staged rollouts.
pub(super) async fn list_rollouts<S, L>(State(state): State<Arc<AppState<S, L>>>, headers: HeaderMap) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let caller = authorize(&state, &headers, Some("control"))?;
    let current = state
        .store
        .get(&crate::rollout::key(&caller.tenant_id))
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "store_unavailable",
                "The store is unavailable.",
            )
        })?;
    Ok(axum::Json(current.map_or_else(|| json!({"rollouts": []}), |r| r.body)).into_response())
}

/// Sets a staged rollout from a baseline pack to a candidate pack; audited first.
pub(super) async fn set_rollout<S, L>(
    State(state): State<Arc<AppState<S, L>>>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let caller = authorize(&state, &headers, Some("control"))?;
    let change: crate::rollout::RolloutChange = serde_json::from_value(parse_body(&state, &body)?).map_err(|e| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "request_invalid",
            format!("Invalid rollout: {e}"),
        )
    })?;
    let ours = |r: &str| state.packs.get(&caller.tenant_id, r).is_some();
    if change.baseline == change.candidate
        || !ours(&change.baseline)
        || !ours(&change.candidate)
        || change.percent > 100
        || change.reason.trim().is_empty()
        || change.reason.len() > 1024
    {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "rollout_invalid",
            "Baseline and candidate must be different packs of this tenant, percent 0 to 100, with a reason.",
        ));
    }
    // Live traffic only after the release gate passes on replayed cases.
    let gate = if change.percent > 0 {
        Some(rollout_gate(&state, &caller.tenant_id, &change).await?)
    } else {
        None
    };
    let now = dispatch_gateway(&state)?.now();
    let rollout = json!({"baseline": change.baseline, "candidate": change.candidate, "percent": change.percent,
        "shadow": change.shadow, "reason": change.reason, "by": caller.principal_id, "at": now, "gate": gate});
    state
        .audit
        .append(&caller.tenant_id, "rollout_set", rollout.clone(), &now)
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "audit_unavailable",
                "The audit log is unavailable.",
            )
        })?;
    rollout_result(
        crate::rollout::change(state.store.as_ref(), &caller.tenant_id, &change.baseline, Some(rollout)).await,
    )
}

/// Runs the release gate for a rollout: the named runs' replay cases plus every open
/// feedback record's, baseline against candidate. Refuses unless it passes.
async fn rollout_gate<S, L>(
    state: &Arc<AppState<S, L>>,
    tenant_id: &str,
    change: &crate::rollout::RolloutChange,
) -> Result<Value, ApiError>
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let unavailable = |_| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "store_unavailable",
            "The store is unavailable.",
        )
    };
    if change.gate_runs.len() > crate::rollout::MAX_GATE_RUNS {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "rollout_invalid",
            "Too many gate runs.",
        ));
    }
    let mut runs: Vec<String> = change.gate_runs.clone();
    let mut obligations = Vec::new();
    for id in crate::feedback::open_ids(state.store.as_ref(), tenant_id)
        .await
        .map_err(feedback_error)?
        .iter()
        .take(crate::feedback::MAX_OPEN)
    {
        if let Some(record) = state
            .store
            .get(&crate::feedback::record_key(tenant_id, id))
            .await
            .map_err(unavailable)?
            .filter(|r| r.body["status"] == "open")
            && let Some(case) = record.body["replay_obligation"]["case"].as_str()
        {
            obligations.push(case.to_owned());
            runs.push(case.to_owned());
        }
    }
    runs.sort();
    runs.dedup();
    if runs.is_empty() {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "gate_cases_required",
            "Name gate_runs whose replay cases the candidate must pass before it takes live traffic.",
        ));
    }
    // An open correction must be fixed (or its feedback closed with evidence), never
    // waived: acknowledgements may not name feedback cases.
    let ack = &change.acknowledge;
    let waived_feedback: Vec<&String> = obligations
        .iter()
        .filter(|case| ack.policy_loosening.contains(case) || ack.compile_expansion.contains(case))
        .collect();
    if !waived_feedback.is_empty() {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "feedback_not_waivable",
            "Open feedback cases cannot be acknowledged; fix them or close the feedback with evidence.",
        )
        .with_detail(json!({"cases": waived_feedback})));
    }
    let mut cases = Vec::with_capacity(runs.len());
    let mut unavailable_cases = Vec::new();
    let mut unrelated = Vec::new();
    for run in &runs {
        let stored = state
            .store
            .get(&DocKey::new(tenant_id, DocKind::ReplayCase, run))
            .await
            .map_err(unavailable)?
            .filter(|d| !contextos_gateway::is_erased(&d.body));
        match stored.and_then(|d| serde_json::from_value::<contextos_kernel::release_gate::ReplayCase>(d.body).ok()) {
            // Named gate runs must be runs of the baseline (feedback cases are whatever
            // runs the corrections were filed against).
            Some(case) if !obligations.contains(run) && !case.request.context_pack_refs.contains(&change.baseline) => {
                unrelated.push(run.clone());
            }
            Some(case) => cases.push(case),
            None => unavailable_cases.push(run.clone()),
        }
    }
    if !unrelated.is_empty() {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "gate_case_unrelated",
            "Gate runs must be runs of the baseline pack.",
        )
        .with_detail(json!({"runs": unrelated})));
    }
    if !unavailable_cases.is_empty() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "gate_cases_unavailable",
            "Some replay cases are missing or erased; close feedback whose case was erased.",
        )
        .with_detail(json!({"runs": unavailable_cases})));
    }
    // Checked above; packs are never unloaded.
    let pack_of = |r: &str| state.packs.get(tenant_id, r).map(|p| p.compiler.pack().clone());
    let (Some(baseline), Some(candidate)) = (pack_of(&change.baseline), pack_of(&change.candidate)) else {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "pack_not_found",
            "No such Context Pack for this tenant.",
        ));
    };
    let acknowledged = change.acknowledge.clone();
    let report = tokio::task::spawn_blocking(move || {
        contextos_kernel::release_gate::evaluate_release_gate(&baseline, &candidate, &cases, &acknowledged)
    })
    .await
    .map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "gate_failed",
            "The release gate failed.",
        )
    })?
    .map_err(|e| ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "gate_invalid", e))?;
    let report = serde_json::to_value(&report).unwrap_or(Value::Null);
    if report["verdict"] != "pass" {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "release_gate_failed",
            "The candidate fails the release gate on replayed cases.",
        )
        .with_detail(report));
    }
    // Global acknowledgements (capabilities, evidence gates) may not waive a feedback case either.
    let waived_in_feedback: Vec<&Value> = report["cases"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|c| {
            c["name"].as_str().is_some_and(|n| obligations.iter().any(|o| o == n))
                && c["changes"].as_array().is_some_and(|chs| {
                    chs.iter()
                        .any(|ch| ch["acknowledged"] == true && ch["effect"] != "neutral")
                })
        })
        .map(|c| &c["name"])
        .collect();
    if !waived_in_feedback.is_empty() {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "feedback_not_waivable",
            "Open feedback cases cannot be acknowledged; fix them or close the feedback with evidence.",
        )
        .with_detail(json!({"cases": waived_in_feedback})));
    }
    // What was waived is part of the record, not only a digest of a report kept nowhere.
    let waived: Vec<Value> = report["cases"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|c| {
            c["changes"].as_array().into_iter().flatten().filter(|ch| ch["acknowledged"] == true && ch["effect"] != "neutral").map(
                move |ch| json!({"case": c["name"], "kind": ch["kind"], "effect": ch["effect"], "detail": ch["detail"]}),
            )
        })
        .collect();
    Ok(
        json!({"verdict": "pass", "cases": runs, "feedback_cases": obligations, "waived": waived,
        "report_digest": contextos_contract::canonical::sha256_canonical(&report).unwrap_or_default()}),
    )
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ClearRollout {
    baseline: String,
    reason: String,
}

/// Clears a rollout: all of the baseline's new runs return to it.
pub(super) async fn clear_rollout<S, L>(
    State(state): State<Arc<AppState<S, L>>>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let caller = authorize(&state, &headers, Some("control"))?;
    let clear: ClearRollout = serde_json::from_value(parse_body(&state, &body)?).map_err(|e| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "request_invalid",
            format!("Invalid request: {e}"),
        )
    })?;
    if clear.reason.trim().is_empty() || clear.reason.len() > 1024 {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "request_invalid",
            "A reason is required.",
        ));
    }
    let now = dispatch_gateway(&state)?.now();
    state
        .audit
        .append(
            &caller.tenant_id,
            "rollout_cleared",
            json!({"baseline": clear.baseline, "reason": clear.reason, "by": caller.principal_id}),
            &now,
        )
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "audit_unavailable",
                "The audit log is unavailable.",
            )
        })?;
    rollout_result(crate::rollout::change(state.store.as_ref(), &caller.tenant_id, &clear.baseline, None).await)
}

fn rollout_result(result: Result<Value, crate::rollout::RolloutError>) -> ApiResult {
    match result {
        Ok(rollouts) => Ok(axum::Json(rollouts).into_response()),
        Err(crate::rollout::RolloutError::TooMany) => Err(ApiError::new(
            StatusCode::CONFLICT,
            "rollouts_full",
            "The tenant has the maximum number of rollouts.",
        )),
        Err(crate::rollout::RolloutError::Store(_)) => Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "store_unavailable",
            "The store is unavailable.",
        )),
    }
}

/// Shadow stage: compiles a baseline run's case under the candidate too, off the
/// request path, and audits the governance difference (`shadow_diff`).
pub(super) fn shadow_diff<S, L>(state: &Arc<AppState<S, L>>, tenant: &str, rollout: &Value, run_id: &str, input: &Value)
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    use contextos_kernel::release_gate::{Acknowledgements, ReplayCase, evaluate_release_gate};
    let pack = |key: &Value| {
        state
            .packs
            .get(tenant, key.as_str().unwrap_or_default())
            .map(|p| p.compiler.pack().clone())
    };
    let (Some(baseline), Some(candidate)) = (pack(&rollout["baseline"]), pack(&rollout["candidate"])) else {
        return;
    };
    let Ok(case) = serde_json::from_value::<ReplayCase>(json!({"name": run_id, "request": input["request"],
        "run_context": input["run_context"], "deps": if input["deps"].is_null() { json!({}) } else { input["deps"].clone() }}))
    else {
        return;
    };
    // Bounded: shadow work never competes with request handling for more than a few
    // blocking threads, and is dropped (not queued) when they are busy.
    let Ok(slot) = state.shadow_slots.clone().try_acquire_owned() else {
        tracing::debug!("shadow diff skipped: all slots busy");
        return;
    };
    let (state, rollout, run_id) = (state.clone(), rollout.clone(), run_id.to_owned());
    let tenant = tenant.to_owned();
    tokio::spawn(async move {
        let compared = tokio::task::spawn_blocking(move || {
            let _slot = slot;
            evaluate_release_gate(&baseline, &candidate, &[case], &Acknowledgements::default())
        })
        .await;
        let Ok(Ok(report)) = compared else {
            return;
        };
        let now = state.gateway.as_ref().map(|g| g.now()).unwrap_or_default();
        let entry = json!({"run_id": run_id, "baseline": rollout["baseline"], "candidate": rollout["candidate"],
            "verdict": report.verdict, "changes": report.cases[0].changes});
        if let Err(error) = state.audit.append(&tenant, "shadow_diff", entry, &now).await {
            tracing::warn!(%error, "shadow diff not recorded");
        }
    });
}
