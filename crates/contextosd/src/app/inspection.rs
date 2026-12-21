use super::{
    ApiError, ApiResult, AppState, AppendLog, Arc, Bytes, DocumentStore, HeaderMap, IntoResponse, Path, State,
    StatusCode, Value, authorize, dispatch_gateway, is_erased, json, load_admission, parse_body,
};

/// The run's evidence bundle: admission, lifecycle, budget ledger with its archive
/// chain, and DecisionRecords with replay packets.
pub(super) async fn run_evidence<S, L>(
    State(state): State<Arc<AppState<S, L>>>,
    Path(run_id): Path<String>,
    headers: HeaderMap,
) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let caller = authorize(&state, &headers, Some("audit:read"))?;
    let gateway = dispatch_gateway(&state)?;
    let admission = load_admission(&state, &caller, &run_id).await?;
    let evidence = gateway.run_evidence(&admission).await.map_err(|error| {
        tracing::error!(run_id = %admission.run_id, error = %error, "run evidence unavailable");
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "store_unavailable",
            "The store is unavailable.",
        )
    })?;
    Ok(axum::Json(evidence).into_response())
}

#[derive(serde::Deserialize)]
pub(super) struct EntriesQuery {
    #[serde(default = "first_sequence")]
    from: u64,
    #[serde(default = "page_size")]
    limit: usize,
}

fn first_sequence() -> u64 {
    1
}

fn page_size() -> usize {
    500
}

/// Pages the caller tenant's signed audit chain out (for SIEM export and offline
/// verification with `verify_chain`).
pub(super) async fn audit_entries<S, L: AppendLog>(
    State(state): State<Arc<AppState<S, L>>>,
    headers: HeaderMap,
    axum::extract::Query(query): axum::extract::Query<EntriesQuery>,
) -> ApiResult {
    let caller = authorize(&state, &headers, Some("audit:read"))?;
    let limit = query.limit.clamp(1, 1000);
    let unavailable = |_| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "store_unavailable",
            "The store is unavailable.",
        )
    };
    // Entries trimmed after archiving are read from the archive, never silently skipped.
    if let Some(anchor) = state.audit.log().anchor(&caller.tenant_id).await.map_err(unavailable)?
        && query.from <= anchor.row.sequence
    {
        let reference: Value = serde_json::from_str(&anchor.reference).unwrap_or(Value::Null);
        return Err(ApiError::new(
            StatusCode::GONE,
            "audit_trimmed",
            format!(
                "Entries through {} are archived and trimmed from the store; read them from the archive, or page from {}.",
                anchor.row.sequence,
                anchor.row.sequence + 1
            ),
        )
        .with_detail(json!({"trimmed_through": anchor.row.sequence, "anchor": anchor.row.body,
            "archive": reference})));
    }
    let rows = state
        .audit
        .log()
        .range(&caller.tenant_id, query.from.max(1), limit)
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "store_unavailable",
                "The store is unavailable.",
            )
        })?;
    let next = rows.last().map(|r| r.sequence + 1).filter(|_| rows.len() == limit);
    // The head lets a reader start from the tail (an operator console) without
    // verifying or paging the whole chain; read after the page, so it is never behind it.
    let head = state
        .audit
        .log()
        .head(&caller.tenant_id)
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "store_unavailable",
                "The store is unavailable.",
            )
        })?
        .map_or(0, |r| r.sequence);
    let entries: Vec<Value> = rows.into_iter().map(|r| r.body).collect();
    Ok(axum::Json(json!({"entries": entries, "next": next, "head": head})).into_response())
}

/// The caller's identity and what this deployment enforces (see
/// [`crate::deployment_summary`]): any authenticated caller, so a console can show
/// which actions the caller's scopes allow before offering them.
pub(super) async fn deployment<S, L>(State(state): State<Arc<AppState<S, L>>>, headers: HeaderMap) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let caller = authorize(&state, &headers, None)?;
    let packs: Vec<String> = state
        .packs
        .of_tenant(&caller.tenant_id)
        .into_iter()
        .map(|(r, _)| r)
        .collect();
    let mut body = state.deployment.clone();
    body["caller"] = json!({"tenant_id": caller.tenant_id, "principal_id": caller.principal_id, "scopes": caller.scopes,
            "roles": caller.roles, "deployment_wide": caller.deployment_wide});
    body["packs"] = json!(packs);
    body["replicas"] = json!(state.limits.replicas());
    // Quarantined upstream tools, for consoles (Tower raises `tool_quarantined`).
    if let Ok(gateway) = dispatch_gateway(&state) {
        body["release_policy"] = match gateway.release_policy_status(&caller.tenant_id).await {
            Ok(status) => json!(status),
            Err(_) => json!({"state":"unavailable"}),
        };
        body["quarantined_tools"] = json!(gateway.quarantined_tools().await.unwrap_or_default());
    }
    Ok(axum::Json(body).into_response())
}

pub(super) async fn list_guarantees<S, L>(State(state): State<Arc<AppState<S, L>>>, headers: HeaderMap) -> ApiResult {
    authorize(&state, &headers, Some("audit:read"))?;
    Ok(axum::Json(json!({"guarantees":state.deployment["guarantees"]})).into_response())
}

pub(super) async fn shared_exposure<S, L>(
    State(state): State<Arc<AppState<S, L>>>,
    Path((id, resource_digest)): Path<(String, String)>,
    headers: HeaderMap,
) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let caller = authorize(&state, &headers, Some("audit:read"))?;
    let gateway = dispatch_gateway(&state)?;
    let view = gateway
        .shared_exposure(&caller.tenant_id, &id, &resource_digest)
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "shared_guarantee_unavailable",
                "The shared exposure is unavailable.",
            )
        })?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "shared_exposure_not_found",
                "No shared exposure for this resource.",
            )
        })?;
    Ok(axum::Json(view).into_response())
}

/// The configuration this replica runs: its text, digest, effective values and
/// posture (see [`crate::configs`]).
pub(super) async fn running_config<S, L>(State(state): State<Arc<AppState<S, L>>>, headers: HeaderMap) -> ApiResult {
    authorize(&state, &headers, Some("config"))?;
    let running = &state.running;
    Ok(axum::Json(
        json!({"digest": running.digest, "source": running.source, "effective": running.effective,
        "findings": running.findings}),
    )
    .into_response())
}

/// Dry-run validation of a proposed configuration, diffed against the running one.
pub(super) async fn validate_config<S, L>(
    State(state): State<Arc<AppState<S, L>>>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult {
    authorize(&state, &headers, Some("config"))?;
    let request: crate::configs::ValidateBody = serde_json::from_value(parse_body(&state, &body)?).map_err(|e| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Expected {\"toml\": string}.",
        )
        .with_detail(json!(e.to_string()))
    })?;
    Ok(axum::Json(crate::configs::review(&state.running, &request.toml)).into_response())
}

/// The caller tenant's loaded Context Packs, in full.
pub(super) async fn list_packs<S, L>(State(state): State<Arc<AppState<S, L>>>, headers: HeaderMap) -> ApiResult {
    let caller = authorize(&state, &headers, Some("audit:read"))?;
    let packs: Vec<Value> = state
        .packs
        .of_tenant(&caller.tenant_id)
        .into_iter()
        .map(|(r, p)| json!({"pack_ref": r, "sha256": p.sha256, "pack": p.compiler.pack()}))
        .collect();
    Ok(axum::Json(json!({"packs": packs})).into_response())
}

/// The inputs the run was admitted with, as a release-gate replay case (`ctx gate`).
pub(super) async fn replay_case<S, L>(
    State(state): State<Arc<AppState<S, L>>>,
    Path(run_id): Path<String>,
    headers: HeaderMap,
) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let caller = authorize(&state, &headers, Some("audit:read"))?;
    let gateway = dispatch_gateway(&state)?;
    let admission = load_admission(&state, &caller, &run_id).await?;
    let case = gateway
        .replay_case(&admission)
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
                "replay_case_not_found",
                "No replay case for this run.",
            )
        })?;
    if is_erased(&case) {
        return Err(ApiError::new(
            StatusCode::GONE,
            "replay_case_erased",
            "This run's content was erased.",
        ));
    }
    Ok(axum::Json(case).into_response())
}
