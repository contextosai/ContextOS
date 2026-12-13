//! The old peer can read the predecessor. Only the successor peer named by
//! the independent verifier can install a renewal for that exact predecessor.
use contextos_gateway::release_evaluations::renewal::{RenewalError, WorkloadStatus};

use super::{
    ApiError, ApiResult, AppState, AppendLog, Arc, Bytes, DocKey, DocKind, DocumentStore, HeaderMap, IntoResponse,
    Path, State, StatusCode, authorize, dispatch_gateway, executor_generation, is_erased, load_owned_admission,
    parse_body,
};

fn unavailable() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "workload_unavailable",
        "Workload verification is unavailable.",
    )
}

fn api_error(error: RenewalError) -> ApiError {
    match error {
        RenewalError::Conflict(reason) => ApiError::new(
            StatusCode::CONFLICT,
            reason,
            "Check the current workload binding, run state and executor generation before retrying.",
        ),
        RenewalError::Refused("recovery_policy_mismatch") => ApiError::new(
            StatusCode::FORBIDDEN,
            "recovery_policy_mismatch",
            "Recovery requires a reviewer and policy compatible with the original quarantine and the active configuration.",
        ),
        RenewalError::Refused(reason) => ApiError::new(
            StatusCode::FORBIDDEN,
            reason,
            "The workload or its release does not meet the deployment requirements.",
        ),
        RenewalError::Unavailable(error) => {
            tracing::error!(?error, "unable to verify the workload");
            unavailable()
        }
    }
}

/// Limit the worker's view to the cause and timing of its hold.
fn executor_view(mut view: WorkloadStatus) -> WorkloadStatus {
    if let Some(hold) = &mut view.quarantine {
        hold.recovery_requirements = None;
    }
    view
}

pub(super) async fn status<S: DocumentStore + 'static, L: AppendLog + 'static>(
    State(state): State<Arc<AppState<S, L>>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> ApiResult {
    let caller = authorize(&state, &headers, Some("dispatch"))?;
    let gateway = dispatch_gateway(&state)?;
    let run = load_owned_admission(&state, &caller, &id).await?;
    let generation = gateway
        .run_state(&run)
        .await
        .map_err(|_| unavailable())?
        .and_then(|s| s["executor_generation"].as_u64())
        .ok_or_else(unavailable)?;
    let view = gateway.workload_status(&run, generation).map_err(api_error)?;
    Ok(axum::Json(executor_view(view)).into_response())
}

/// Scheduling is advisory. Only the ordinary signed PUT can change a binding.
pub(super) async fn schedule<S: DocumentStore + 'static, L: AppendLog + 'static>(
    State(state): State<Arc<AppState<S, L>>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> ApiResult {
    use contextos_audit::workload_window::Window;
    use serde_json::json;

    let caller = authorize(&state, &headers, Some("dispatch"))?;
    let generation = executor_generation(&headers)?;
    let gateway = dispatch_gateway(&state)?;
    let run = load_owned_admission(&state, &caller, &id).await?;
    let lifecycle = gateway
        .run_state(&run)
        .await
        .map_err(|_| unavailable())?
        .ok_or_else(unavailable)?;
    let current = lifecycle["executor_generation"].as_u64().ok_or_else(unavailable)?;
    let running = lifecycle["status"] == "running";
    if running && generation != current {
        return Err(api_error(RenewalError::Conflict("executor_stale")));
    }
    let view = gateway.workload_status(&run, current).map_err(api_error)?;
    let window =
        Window::at(&view.measured_at, &view.expires_at, Some(&run.deadline), &gateway.now()).ok_or_else(unavailable)?;
    let (action, reason, delay) = if !running {
        ("stop", "run_not_running", 0)
    } else if window == Window::Ended {
        ("stop", "run_deadline_elapsed", 0)
    } else if view.needs_remeasurement() {
        ("renew", "quarantined", 0)
    } else {
        let delay = window
            .delay_ms(&view.current.statement_sha256)
            .ok_or_else(unavailable)?;
        if window == Window::CoversDeadline {
            ("wait", "covers_deadline", delay)
        } else if delay > 0 {
            ("wait", "scheduled", delay)
        } else if window == Window::Expired {
            ("renew", "expired", 0)
        } else if window.warning() {
            ("renew", "expiring", 0)
        } else {
            ("renew", "due", 0)
        }
    };
    Ok((
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        axum::Json(json!({
            "workload":executor_view(view),"action":action,"reason":reason,"retry_after_ms":delay,"deadline":run.deadline
        })),
    )
        .into_response())
}

pub(super) async fn renew<S: DocumentStore + 'static, L: AppendLog + 'static>(
    State(state): State<Arc<AppState<S, L>>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult {
    let caller = authorize(&state, &headers, Some("dispatch"))?;
    let gateway = dispatch_gateway(&state)?;
    let generation = executor_generation(&headers)?;
    let request = serde_json::from_value(parse_body(&state, &body)?).map_err(|_| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "workload_renewal_invalid",
            "Send the signed previous binding reference and detached workload proof.",
        )
    })?;
    let peer = caller
        .peer_certificate_sha256
        .as_deref()
        .ok_or_else(|| api_error(RenewalError::Refused("workload_certificate_required")))?;
    let key = DocKey::new(&caller.tenant_id, DocKind::RunAdmission, &id);
    let stored = state
        .store
        .get(&key)
        .await
        .map_err(|_| unavailable())?
        .filter(|s| !is_erased(&s.body))
        .ok_or_else(missing)?;
    let run = &stored.body;
    // This is the only executor write allowed from a replacement leaf. It
    // still requires the original principal, agent policy and signed handoff.
    if run["tenant_id"] != caller.tenant_id
        || run["run_id"] != id
        || caller.principal_id.is_empty()
        || run["admitted_by"] != caller.principal_id
    {
        return Err(missing());
    }
    let agent = run["actor"]["principal_id"].as_str().ok_or_else(unavailable)?;
    if crate::agent_binding::evaluate(state.agent_binding, &caller, agent, !run["lineage"].is_null()).refuse {
        return Err(api_error(RenewalError::Refused("agent_not_bound")));
    }
    let view = gateway
        .renew_workload(stored, generation, peer, request)
        .await
        .map_err(api_error)?;
    Ok(axum::Json(executor_view(view)).into_response())
}

pub(super) async fn recover<S: DocumentStore + 'static, L: AppendLog + 'static>(
    State(state): State<Arc<AppState<S, L>>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult {
    let caller = authorize(&state, &headers, Some("control"))?;
    let gateway = dispatch_gateway(&state)?;
    let request: contextos_gateway::release_evaluations::quarantine::Recovery =
        serde_json::from_value(parse_body(&state, &body)?).map_err(|_| {
            ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "workload_recovery_invalid",
                "Provide the expected revision, executor generation and a review reason.",
            )
        })?;
    if request.reason.trim().is_empty() || request.reason.len() > 1024 {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "recovery_reason_invalid",
            "Provide a reason of 1 to 1024 bytes.",
        ));
    }
    if request.tower_review.as_ref().is_some_and(|link| !link.valid()) {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "recovery_reference_invalid",
            "Provide a positive journal sequence and a SHA-256 record hash.",
        ));
    }
    let receipt = gateway
        .recover_workload(&caller.tenant_id, &id, &caller.principal_id, &request)
        .await
        .map_err(api_error)?;
    Ok(axum::Json(receipt).into_response())
}

fn missing() -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, "run_not_found", "No such run.")
}
