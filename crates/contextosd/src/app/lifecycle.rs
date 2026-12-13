use super::{
    ApiError, ApiResult, AppState, AppendLog, Arc, Bytes, CloseDecision, DocumentStore, HeaderMap, IntoResponse,
    Ownership, Path, State, StatusCode, Value, authorize, dispatch_gateway, executor_generation, json,
    load_owned_admission, parse_body, require_owner,
};

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CloseBody {
    decision: CloseDecision,
}

/// Closes a delegated child run and settles its usage into the parent.
pub(super) async fn close_child<S, L>(
    State(state): State<Arc<AppState<S, L>>>,
    Path(run_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let caller = authorize(&state, &headers, Some("admit"))?;
    let gateway = dispatch_gateway(&state)?;
    let request: CloseBody = serde_json::from_value(parse_body(&state, &body)?).map_err(|_| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "request_invalid",
            "Expected decision: accept or reject.",
        )
    })?;
    // Closure settles an existing delegation under the parent's authority.
    // A completed child's old certificate cannot rotate with the parent.
    let child = super::load_admission(&state, &caller, &run_id).await?;
    if child.admitted_by.is_empty()
        || child.admitted_by != caller.principal_id
        || (child.lineage.is_none() && !caller.owns(&child))
    {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "run_not_found", "No such run."));
    }
    let Some(lineage) = &child.lineage else {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "not_delegated",
            "Only delegated runs are closed.",
        ));
    };
    let parent = load_owned_admission(&state, &caller, &lineage.parent_run_id).await?;
    if !caller.owns(&child) && parent.workload.is_none() {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "run_not_found", "No such run."));
    }
    // The parent's executor closes its children.
    require_owner(gateway, &parent, &headers).await?;
    let outcome = gateway
        .close_delegation(&parent, &child, request.decision, &caller.principal_id)
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "close_unavailable",
                "Closing is temporarily unavailable.",
            )
        })?;
    let status = if outcome.status == "closed" {
        StatusCode::OK
    } else {
        StatusCode::CONFLICT
    };
    Ok((status, axum::Json(outcome)).into_response())
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct TakeoverBody {
    /// The generation the new executor last observed (`GET /v1/runs/{run_id}`).
    expected_generation: u64,
}

/// Moves a run to a new executor; the previous executor's generation goes stale.
pub(super) async fn take_over<S, L>(
    State(state): State<Arc<AppState<S, L>>>,
    Path(run_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let caller = authorize(&state, &headers, Some("dispatch"))?;
    let gateway = dispatch_gateway(&state)?;
    let request: TakeoverBody = serde_json::from_value(parse_body(&state, &body)?).map_err(|_| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "request_invalid",
            "Expected expected_generation.",
        )
    })?;
    let admission = load_owned_admission(&state, &caller, &run_id).await?;
    match gateway.take_over(&admission, request.expected_generation).await {
        Ok(Ownership::Current(generation)) => {
            Ok(axum::Json(json!({"run_id": run_id, "executor_generation": generation})).into_response())
        }
        Ok(Ownership::Refused(reason)) => Err(ApiError::new(
            StatusCode::CONFLICT,
            reason,
            "The run could not be taken over at that generation.",
        )),
        Err(_) => Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "store_unavailable",
            "The store is unavailable.",
        )),
    }
}

/// The run's lifecycle status and current executor generation.
pub(super) async fn run_status<S, L>(
    State(state): State<Arc<AppState<S, L>>>,
    Path(run_id): Path<String>,
    headers: HeaderMap,
) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let caller = authorize(&state, &headers, Some("dispatch"))?;
    let gateway = dispatch_gateway(&state)?;
    let admission = load_owned_admission(&state, &caller, &run_id).await?;
    let run = gateway
        .run_state(&admission)
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "store_unavailable",
                "The store is unavailable.",
            )
        })?
        .unwrap_or(Value::Null);
    Ok(axum::Json(
        json!({"run_id": run_id, "status": run["status"], "executor_generation": run["executor_generation"],
        "deadline": admission.deadline, "parent_run_id": admission.lineage.as_ref().map(|l| l.parent_run_id.clone())}),
    )
    .into_response())
}

/// `complete`, `fail` (fenced by the executor generation) or `cancel` (administrative).
pub(super) async fn lifecycle<S, L>(
    State(state): State<Arc<AppState<S, L>>>,
    Path((run_id, action)): Path<(String, String)>,
    headers: HeaderMap,
) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let scope = if action == "cancel" { "admit" } else { "dispatch" };
    let caller = authorize(&state, &headers, Some(scope))?;
    let gateway = dispatch_gateway(&state)?;
    let admission = load_owned_admission(&state, &caller, &run_id).await?;
    let unavailable = |_| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "store_unavailable",
            "The store is unavailable.",
        )
    };
    let outcome = match action.as_str() {
        "complete" => gateway
            .complete_run(&admission, executor_generation(&headers)?)
            .await
            .map_err(unavailable)?,
        "fail" => gateway
            .fail_run(&admission, executor_generation(&headers)?)
            .await
            .map_err(unavailable)?,
        "cancel" => gateway
            .cancel_run(&admission, &caller.principal_id)
            .await
            .map_err(unavailable)?,
        _ => return Err(ApiError::new(StatusCode::NOT_FOUND, "not_found", "No such run action.")),
    };
    let status = if outcome.reason_codes.is_empty() {
        StatusCode::OK
    } else {
        StatusCode::CONFLICT
    };
    Ok((status, axum::Json(outcome)).into_response())
}
