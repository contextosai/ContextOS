use super::{
    ApiError, ApiResult, AppState, AppendLog, Arc, Bytes, CheckpointRefusal, DocumentStore, HeaderMap, IntoResponse,
    MAX_CHECKPOINT_BYTES, Path, Query, State, StatusCode, Value, WorkCommand, WorkError, WorkTaskInput, authorize,
    dispatch_gateway, executor_generation, is_erased, json, load_owned_admission, parse_body, require_owner,
};

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckpointBody {
    expected_revision: u64,
    state: Value,
}

fn work_error(error: WorkError) -> ApiError {
    let code = error.code();
    let status = match code {
        "work_forbidden" => StatusCode::FORBIDDEN,
        "work_not_found" => StatusCode::NOT_FOUND,
        "work_closed" | "work_erased" => StatusCode::GONE,
        "work_invalid" => StatusCode::UNPROCESSABLE_ENTITY,
        "work_unavailable" => StatusCode::SERVICE_UNAVAILABLE,
        _ => StatusCode::CONFLICT,
    };
    if matches!(error, WorkError::Store(_) | WorkError::Audit(_)) {
        tracing::warn!(%error, "work coordination unavailable");
    }
    ApiError::new(
        status,
        code,
        "The work request could not be accepted; inspect the task before retrying.",
    )
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WorkQuery {
    after: Option<String>,
    limit: Option<usize>,
}

pub(super) async fn list_work<S, L>(
    State(state): State<Arc<AppState<S, L>>>,
    Path(run_id): Path<String>,
    headers: HeaderMap,
    Query(query): Query<WorkQuery>,
) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let caller = authorize(&state, &headers, Some("dispatch"))?;
    let gateway = dispatch_gateway(&state)?;
    let admission = load_owned_admission(&state, &caller, &run_id).await?;
    let body = gateway
        .work_tasks(
            &admission,
            &caller.principal_id,
            executor_generation(&headers)?,
            query.after.as_deref(),
            query.limit.unwrap_or(100),
        )
        .await
        .map_err(work_error)?;
    Ok(axum::Json(body).into_response())
}

pub(super) async fn publish_work<S, L>(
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
    let input: WorkTaskInput = serde_json::from_value(parse_body(&state, &body)?)
        .map_err(|_| work_error(WorkError::Refused("work_invalid")))?;
    let admission = load_owned_admission(&state, &caller, &run_id).await?;
    let result = gateway
        .publish_work(&admission, &caller.principal_id, executor_generation(&headers)?, input)
        .await
        .map_err(work_error)?;
    Ok((StatusCode::CREATED, axum::Json(result)).into_response())
}

pub(super) async fn inspect_work<S, L>(
    State(state): State<Arc<AppState<S, L>>>,
    Path((run_id, task_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let caller = authorize(&state, &headers, Some("dispatch"))?;
    let gateway = dispatch_gateway(&state)?;
    let admission = load_owned_admission(&state, &caller, &run_id).await?;
    Ok(axum::Json(
        gateway
            .work_task(
                &admission,
                &caller.principal_id,
                executor_generation(&headers)?,
                &task_id,
            )
            .await
            .map_err(work_error)?,
    )
    .into_response())
}

pub(super) async fn update_work<S, L>(
    State(state): State<Arc<AppState<S, L>>>,
    Path((run_id, task_id)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let caller = authorize(&state, &headers, Some("dispatch"))?;
    let gateway = dispatch_gateway(&state)?;
    let command: WorkCommand = serde_json::from_value(parse_body(&state, &body)?)
        .map_err(|_| work_error(WorkError::Refused("work_invalid")))?;
    let admission = load_owned_admission(&state, &caller, &run_id).await?;
    Ok(axum::Json(
        gateway
            .update_work(
                &admission,
                &caller.principal_id,
                executor_generation(&headers)?,
                &task_id,
                command,
            )
            .await
            .map_err(work_error)?,
    )
    .into_response())
}

/// Saves the orchestrator's checkpoint (the run's current executor only).
pub(super) async fn save_checkpoint<S, L>(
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
    let request: CheckpointBody = serde_json::from_value(parse_body(&state, &body)?).map_err(|e| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "request_invalid",
            format!("Invalid checkpoint: {e}"),
        )
    })?;
    let admission = load_owned_admission(&state, &caller, &run_id).await?;
    let generation = require_owner(gateway, &admission, &headers).await?;
    match gateway
        .save_checkpoint(&admission, generation, request.expected_revision, request.state)
        .await
    {
        Ok(record) => Ok((StatusCode::CREATED, axum::Json(record)).into_response()),
        Err(CheckpointRefusal::Invalid) => Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "checkpoint_too_large",
            format!("A checkpoint's state is at most {MAX_CHECKPOINT_BYTES} bytes of plain JSON."),
        )),
        Err(CheckpointRefusal::RevisionConflict { current, .. }) => Err(ApiError::new(
            StatusCode::CONFLICT,
            "checkpoint_conflict",
            "The checkpoint changed since the revision you read.",
        )
        .with_detail(json!({"current_revision": current}))),
        Err(CheckpointRefusal::Closed) => Err(ApiError::new(
            StatusCode::GONE,
            "checkpoint_closed",
            "The run is past its deadline or its content was erased.",
        )),
        Err(CheckpointRefusal::Gateway(_)) => Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "store_unavailable",
            "The store is unavailable.",
        )),
    }
}

/// The run's latest orchestrator checkpoint.
pub(super) async fn latest_checkpoint<S, L>(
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
    // Only the run's current executor reads its working state.
    require_owner(gateway, &admission, &headers).await?;
    let checkpoint = gateway
        .latest_checkpoint(&admission)
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "store_unavailable",
                "The store is unavailable.",
            )
        })?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "checkpoint_not_found",
                "This run has no checkpoint.",
            )
        })?;
    if is_erased(&checkpoint) {
        return Err(ApiError::new(
            StatusCode::GONE,
            "checkpoint_erased",
            "This run's content was erased.",
        ));
    }
    Ok(axum::Json(checkpoint).into_response())
}
