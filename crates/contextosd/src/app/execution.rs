use super::{
    ApiError, ApiResult, AppState, AppendLog, Arc, Bytes, Caller, Continuation, DocKey, DocKind, DocumentStore,
    Gateway, HeaderMap, IntoResponse, Next, Ownership, Path, Request, Response, RunAdmission, State, StatusCode, Value,
    authorize, dispatch_gateway, json, parse_body,
};

pub(super) async fn tool_call<S, L>(
    State(state): State<Arc<AppState<S, L>>>,
    Path(run_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let started = std::time::Instant::now();
    let caller = authorize(&state, &headers, Some("dispatch"))?;
    let dispatch_slot = state.limits.dispatch_permit(&caller.tenant_id).ok_or_else(|| {
        ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "dispatch_concurrency_limited",
            "The tenant has the maximum number of governed effects in progress.",
        )
        .retry_after(std::time::Duration::from_secs(1))
    })?;
    let gateway = dispatch_gateway(&state)?;
    let envelope = parse_body(&state, &body)?;
    let admission = load_owned_admission(&state, &caller, &run_id).await?;
    let generation = executor_generation(&headers)?;
    // The dispatch runs on its own task: cancelling this request must not stop a call
    // between sending it and recording its outcome.
    let dispatched = {
        let gateway = gateway.clone();
        let admission = admission.clone();
        state.in_flight.run(async move {
            let _held = dispatch_slot;
            gateway.dispatch_as(&admission, &envelope, generation).await
        })
    };
    let (outcome, notices) = tokio::join!(
        dispatched,
        gateway.notices_for_result(&admission, &caller.principal_id, generation)
    );
    let mut outcome = outcome.ok_or(()).and_then(|o| o.map_err(|_| ())).map_err(|()| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "dispatch_unavailable",
            "Governed dispatch is temporarily unavailable.",
        )
    })?;
    if let Some(notices) = notices {
        outcome.result["metadata"]["notices"] = notices;
    }
    let capability = outcome.result["capability_id"].as_str().unwrap_or_default();
    let capability = if gateway.manifest(capability).is_some() {
        capability
    } else {
        "unpinned"
    };
    let metric_status = crate::metrics::dispatch_metric_status(&outcome.report);
    state
        .metrics
        .dispatch_outcome(capability, metric_status, &outcome.report.reason_codes);
    state
        .metrics
        .tool_execution(capability, metric_status, started.elapsed().as_secs_f64());
    state.metrics.approval(capability, outcome.report.approval.as_ref());
    Ok(axum::Json(json!({"result": outcome.result, "report": outcome.report})).into_response())
}

/// The fencing token an executor presents with effectful requests.
pub const EXECUTOR_GENERATION_HEADER: &str = "contextos-executor-generation";

pub(crate) fn executor_generation(headers: &HeaderMap) -> Result<u64, ApiError> {
    headers
        .get(EXECUTOR_GENERATION_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::PRECONDITION_REQUIRED,
                "executor_generation_required",
                "Effectful requests must carry the executor generation returned at admission or takeover.",
            )
        })
}

/// Refuses a request from an executor that no longer owns the run.
pub(crate) async fn require_owner<S: DocumentStore + 'static, L: AppendLog + 'static>(
    gateway: &Gateway<S, L>,
    admission: &RunAdmission,
    headers: &HeaderMap,
) -> Result<u64, ApiError> {
    let generation = executor_generation(headers)?;
    match gateway.check_owner(admission, generation).await {
        Ok(Ownership::Current(g)) => Ok(g),
        Ok(Ownership::Refused(reason)) => Err(ApiError::new(
            StatusCode::CONFLICT,
            reason,
            "The executor does not own this run; take it over or use the current generation.",
        )),
        Err(_) => Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "store_unavailable",
            "The store is unavailable.",
        )),
    }
}

/// As [`load_admission`], for the routes that drive a run (dispatch, lifecycle,
/// takeover, status, decisions, usage, checkpoints, memory, peer work, findings,
/// compensation, delegation): only the principal that admitted it may. Another
/// principal's run is indistinguishable from a missing one. Keys and tokens of one
/// deployment that share a principal id share unattested runs. Attested runs
/// additionally require the exact leaf certificate verified at admission.
pub(crate) async fn load_owned_admission<S: DocumentStore, L>(
    state: &AppState<S, L>,
    caller: &Caller,
    run_id: &str,
) -> Result<RunAdmission, ApiError> {
    let admission = load_admission(state, caller, run_id).await?;
    if !caller.owns(&admission) {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "run_not_found", "No such run."));
    }
    Ok(admission)
}

pub(crate) async fn load_admission<S: DocumentStore, L>(
    state: &AppState<S, L>,
    caller: &Caller,
    run_id: &str,
) -> Result<RunAdmission, ApiError> {
    let stored = state
        .store
        .get(&DocKey::new(&caller.tenant_id, DocKind::RunAdmission, run_id))
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "store_unavailable",
                "The store is unavailable.",
            )
        })?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "run_not_found", "No such run."))?;
    serde_json::from_value(stored.body).map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "admission_corrupt",
            "The stored admission is unreadable.",
        )
    })
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct InputBody {
    tool_call: Value,
    input_responses: Value,
}

pub(super) async fn provide_input<S, L>(
    State(state): State<Arc<AppState<S, L>>>,
    Path((run_id, operation_id)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let started = std::time::Instant::now();
    let caller = authorize(&state, &headers, Some("dispatch"))?;
    let dispatch_slot = state.limits.dispatch_permit(&caller.tenant_id).ok_or_else(|| {
        ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "dispatch_concurrency_limited",
            "The tenant has the maximum number of governed effects in progress.",
        )
        .retry_after(std::time::Duration::from_secs(1))
    })?;
    let gateway = dispatch_gateway(&state)?;
    let request: InputBody = serde_json::from_value(parse_body(&state, &body)?).map_err(|_| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "request_invalid",
            "Expected tool_call and input_responses.",
        )
    })?;
    let admission = load_owned_admission(&state, &caller, &run_id).await?;
    let continuation = Continuation {
        operation_id,
        input_responses: request.input_responses,
        responder_id: caller.principal_id.clone(),
        executor_generation: Some(executor_generation(&headers)?),
    };
    // Continuing sends the call again; like a dispatch it runs on its own task.
    let continued = {
        let gateway = gateway.clone();
        state.in_flight.run(async move {
            let _held = dispatch_slot;
            gateway
                .continue_with_input(&admission, &request.tool_call, &continuation)
                .await
        })
    };
    let outcome = continued
        .await
        .ok_or(())
        .and_then(|o| o.map_err(|_| ()))
        .map_err(|()| {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "dispatch_unavailable",
                "Governed dispatch is temporarily unavailable.",
            )
        })?;
    let capability = outcome.result["capability_id"].as_str().unwrap_or_default();
    let capability = if gateway.manifest(capability).is_some() {
        capability
    } else {
        "unpinned"
    };
    let metric_status = crate::metrics::dispatch_metric_status(&outcome.report);
    state
        .metrics
        .dispatch_outcome(capability, metric_status, &outcome.report.reason_codes);
    state
        .metrics
        .tool_execution(capability, metric_status, started.elapsed().as_secs_f64());
    state.metrics.approval(capability, outcome.report.approval.as_ref());
    Ok(axum::Json(json!({"result": outcome.result, "report": outcome.report})).into_response())
}

/// Sheds load beyond the global in-flight cap. Probes and metrics are exempt so an
/// overloaded instance still reports its state.
pub(super) async fn shed<S, L>(State(state): State<Arc<AppState<S, L>>>, request: Request, next: Next) -> Response {
    if matches!(request.uri().path(), "/healthz" | "/readyz" | "/metrics") {
        return next.run(request).await;
    }
    let Some(_slot) = state.limits.admit_request() else {
        return ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "overloaded",
            "The server is at capacity; retry shortly.",
        )
        .retry_after(std::time::Duration::from_secs(1))
        .into_response();
    };
    next.run(request).await
}

/// MCP gateway mode for one run (see [`crate::mcp`]).
pub(super) async fn mcp_endpoint<S, L>(
    State(state): State<Arc<AppState<S, L>>>,
    Path(run_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let requested_version = crate::mcp_transport::check(&headers, &state.mcp_origins)?;
    let resource = if contextos_contract::validation::is_contract_identifier(&run_id) {
        format!("/v1/runs/{run_id}/mcp")
    } else {
        String::new()
    };
    let caller = crate::http::authorize_resource(&state, &headers, Some("dispatch"), &resource)?;
    if resource.is_empty() {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "run_not_found", "No such run."));
    }
    let gateway = dispatch_gateway(&state)?;
    let Ok(request) = parse_body(&state, &body) else {
        return Ok(crate::mcp::parse_error());
    };
    let admission = load_owned_admission(&state, &caller, &run_id).await?;
    let dispatch_slot = state.limits.dispatch_permit(&caller.tenant_id).ok_or_else(|| {
        ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "dispatch_concurrency_limited",
            "The tenant has the maximum number of governed effects in progress.",
        )
        .retry_after(std::time::Duration::from_secs(1))
    })?;
    // As for tool calls: the message is handled on its own task, so a cancelled
    // request cannot interrupt a dispatch.
    let handled = {
        let gateway = gateway.clone();
        let metrics = state.metrics.clone();
        let principal_id = caller.principal_id.clone();
        state.in_flight.run(async move {
            let _held = dispatch_slot;
            crate::mcp::handle(&gateway, &metrics, &admission, &principal_id, &headers, &request).await
        })
    };
    let Some(mut response) = handled.await else {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "dispatch_unavailable",
            "Governed dispatch is temporarily unavailable.",
        ));
    };
    crate::mcp_transport::set_version(&mut response, requested_version);
    Ok(response)
}
