use super::{
    ApiError, ApiResult, AppState, AppendLog, Arc, Bytes, DocumentStore, ErasureError, FeedbackQuery, HeaderMap,
    IntoResponse, Path, Query, REVOCATION_KINDS, RevocationError, State, StatusCode, authorize, dispatch_gateway, json,
    load_admission, parse_body,
};

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ResolveEscalation {
    resolution: String,
    reason: String,
}

/// The tenant's open policy escalations, oldest first.
pub(super) async fn list_escalations<S, L>(
    State(state): State<Arc<AppState<S, L>>>,
    Query(query): Query<FeedbackQuery>,
    headers: HeaderMap,
) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let caller = authorize(&state, &headers, Some("audit:read"))?;
    let gateway = dispatch_gateway(&state)?;
    let open = gateway
        .open_escalations(&caller.tenant_id, query.limit.unwrap_or(500).clamp(1, 1000))
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "store_unavailable",
                "The store is unavailable.",
            )
        })?;
    Ok(axum::Json(json!({"open": open.len(), "escalations": open})).into_response())
}

/// Records how a human resolved an escalation (operators only).
pub(super) async fn resolve_escalation<S, L>(
    State(state): State<Arc<AppState<S, L>>>,
    Path(escalation_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    use contextos_gateway::EscalationError;
    let caller = authorize(&state, &headers, Some("control"))?;
    let gateway = dispatch_gateway(&state)?;
    let request: ResolveEscalation = serde_json::from_value(parse_body(&state, &body)?).map_err(|e| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "request_invalid",
            format!("Invalid resolution: {e}"),
        )
    })?;
    match gateway
        .resolve_escalation(
            &caller.tenant_id,
            &escalation_id,
            &caller.principal_id,
            &request.resolution,
            &request.reason,
        )
        .await
    {
        Ok(resolved) => Ok(axum::Json(resolved).into_response()),
        Err(EscalationError::Invalid) => Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "escalation_invalid",
            "Resolution must be handled or dismissed, with a reason.",
        )),
        Err(EscalationError::NotFound) => Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "escalation_not_found",
            "No such escalation.",
        )),
        Err(EscalationError::Quarantined) => Err(ApiError::new(
            StatusCode::CONFLICT,
            "workload_quarantined",
            "Recover the quarantined workload or close its run before resolving this escalation.",
        )),
        Err(EscalationError::Resolved) => Err(ApiError::new(
            StatusCode::CONFLICT,
            "escalation_resolved",
            "The escalation is already resolved.",
        )),
        Err(EscalationError::Gateway(_)) => Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "store_unavailable",
            "The store or audit log is unavailable.",
        )),
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ErasureBody {
    reason: String,
}

/// Erases a finished run's personal content (replay case and compiled context),
/// leaving audited tombstones.
pub(super) async fn erase_run<S, L>(
    State(state): State<Arc<AppState<S, L>>>,
    Path(run_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let caller = authorize(&state, &headers, Some("control"))?;
    let gateway = dispatch_gateway(&state)?;
    let request: ErasureBody = serde_json::from_value(parse_body(&state, &body)?).map_err(|e| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "request_invalid",
            format!("Invalid erasure: {e}"),
        )
    })?;
    let admission = load_admission(&state, &caller, &run_id).await?;
    match gateway
        .erase_run(&admission, &caller.principal_id, &request.reason)
        .await
    {
        Ok(record) => Ok(axum::Json(record).into_response()),
        Err(ErasureError::RunActive) => Err(ApiError::new(
            StatusCode::CONFLICT,
            "run_active",
            "Only a finished run can be erased.",
        )),
        Err(ErasureError::Held(hold)) => Err(ApiError::new(
            StatusCode::CONFLICT,
            "legal_hold",
            format!("Legal hold {hold} covers this run; release it before erasing."),
        )),
        Err(ErasureError::Invalid) => Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "request_invalid",
            "A reason is required.",
        )),
        Err(ErasureError::Gateway(_)) => Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "store_unavailable",
            "The store is unavailable.",
        )),
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RevocationBody {
    kind: String,
    target: String,
    reason: String,
}

/// The tenant's revoked targets.
pub(super) async fn list_revocations<S, L>(State(state): State<Arc<AppState<S, L>>>, headers: HeaderMap) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let caller = authorize(&state, &headers, Some("control"))?;
    let gateway = dispatch_gateway(&state)?;
    let revoked = gateway.revocations(&caller.tenant_id).await.map_err(|_| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "store_unavailable",
            "The store is unavailable.",
        )
    })?;
    Ok(axum::Json(revoked).into_response())
}

async fn change_revocation<S, L>(state: &AppState<S, L>, headers: &HeaderMap, body: &Bytes, revoke: bool) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let caller = authorize(state, headers, Some("control"))?;
    let gateway = dispatch_gateway(state)?;
    let change: RevocationBody = serde_json::from_value(parse_body(state, body)?).map_err(|e| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "request_invalid",
            format!("Invalid revocation: {e}"),
        )
    })?;
    // Stopping every tenant at once is for the principals the deployment names.
    if change.kind == "global"
        && !state
            .global_kill_switch
            .iter()
            .any(|p| p.is(&caller.tenant_id, &caller.principal_id))
    {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "global_kill_switch_forbidden",
            "Only principals in [kill_switch] global_principals may revoke or restore globally.",
        ));
    }
    match gateway
        .set_revocation(
            &caller.tenant_id,
            &change.kind,
            &change.target,
            &change.reason,
            &caller.principal_id,
            revoke,
        )
        .await
    {
        Ok(revoked) => Ok(axum::Json(revoked).into_response()),
        Err(RevocationError::Invalid) => Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "revocation_invalid",
            format!("kind must be one of {REVOCATION_KINDS:?}; target and reason are required"),
        )),
        Err(RevocationError::TooMany) => Err(ApiError::new(
            StatusCode::CONFLICT,
            "revocations_full",
            "The tenant has the maximum number of revocations.",
        )),
        Err(RevocationError::Gateway(_)) => Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "store_unavailable",
            "The store is unavailable.",
        )),
    }
}

/// Revokes a target (kill switch); effective for the next dispatch and admission.
pub(super) async fn revoke<S, L>(State(state): State<Arc<AppState<S, L>>>, headers: HeaderMap, body: Bytes) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    change_revocation(&state, &headers, &body, true).await
}

/// Restores a revoked target.
pub(super) async fn restore<S, L>(
    State(state): State<Arc<AppState<S, L>>>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    change_revocation(&state, &headers, &body, false).await
}
