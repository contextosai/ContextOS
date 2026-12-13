use super::{
    ApiError, ApiResult, AppState, AppendLog, Arc, Bytes, DocumentStore, Gateway, HeaderMap, IntoResponse, Path, State,
    StatusCode, Value, authorize, dispatch_gateway, json, load_owned_admission, parse_body, require_owner,
};

/// Recalled memory is trusted context, so it must be what the memory governance
/// promoted: each item names a stored record (`memory_ref` = record id) that is promoted
/// or corrected, not deleted or past its retention, readable by the run's user or agent,
/// and whose pinned content digest is the recalled content's. Without a memory-governance service, recalled memory is
/// admitted only where the deployment trusts its caller to supply it.
pub(super) async fn check_recalled_memory<S, L>(
    state: &Arc<AppState<S, L>>,
    gateway: &Gateway<S, L>,
    tenant_id: &str,
    run_context: &Value,
    recalled: &Value,
) -> Result<(), ApiError>
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let items = recalled.as_array().map(Vec::as_slice).unwrap_or_default();
    if items.is_empty() {
        return Ok(());
    }
    let refused = |detail: Value| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "memory_unverified",
            "Recalled memory must be promoted, current and unchanged.",
        )
        .with_detail(detail)
    };
    if !gateway.governs_memory() {
        return if state.trust_supplied_memory {
            Ok(())
        } else {
            Err(refused(
                json!({"reason": "no memory governance verifies recalled memory",
                    "remedy": "configure [providers.memory], or set [guards] trust_supplied_memory = true"}),
            ))
        };
    }
    let now = gateway.now();
    // One run may not recall two promoted values for the same memory key.
    let mut values: std::collections::HashMap<String, Value> = std::collections::HashMap::new();
    for item in items {
        let memory_ref = item["memory_ref"].as_str().unwrap_or_default();
        let content = item["content"].as_str();
        let stored = match (memory_ref.is_empty(), content) {
            (false, Some(_)) => gateway.memory_state(tenant_id, memory_ref).await.map_err(|_| {
                ApiError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "store_unavailable",
                    "The store is unavailable.",
                )
            })?,
            _ => None,
        };
        let record = stored.as_ref().map(|s| &s["record"]);
        // Readership is rechecked at recall: the run reads on behalf of its user, by its agent.
        let principals = [&run_context["user"]["user_id"], &run_context["agent"]["agent_id"]];
        let current = record.is_some_and(|r| {
            matches!(r["operation"].as_str(), Some("promote" | "correct"))
                && r["readers"]
                    .as_array()
                    .is_some_and(|readers| principals.iter().any(|p| p.as_str().is_some() && readers.contains(p)))
                && r["retention_expires_at"].as_str().is_some_and(|until| {
                    contextos_contract::validation::compare_contract_times(until, &now)
                        == Some(std::cmp::Ordering::Greater)
                })
                && content.is_some_and(|c| {
                    r["memory_ref"]["sha256"] == contextos_contract::canonical::sha256_text(c).as_str()
                })
        });
        if !current {
            return Err(refused(json!({"memory_ref": memory_ref})));
        }
        // Keyed by owner, namespace and the exact key; a memory without a key cannot be
        // checked, so it is refused.
        let Some(key) = record.and_then(|r| {
            r["memory_ref"]["artifact_id"].as_str().map(|k| {
                format!(
                    "{}/{}/{k}",
                    r["namespace"].as_str().unwrap_or_default(),
                    r["owner_id"].as_str().unwrap_or_default()
                )
            })
        }) else {
            return Err(refused(json!({"memory_ref": memory_ref, "reason": "no memory key"})));
        };
        // A memory whose key a newer promotion or correction holds, or whose key was
        // deleted, is superseded.
        let current = match record {
            Some(r) => gateway
                .memory_key_current(tenant_id, r, memory_ref)
                .await
                .map_err(|_| {
                    ApiError::new(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "store_unavailable",
                        "The store is unavailable.",
                    )
                })?,
            None => None,
        };
        if current == Some(false) {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "memory_superseded",
                "A newer memory holds this key, or it was deleted; recall the current one.",
            )
            .with_detail(json!({"memory_ref": memory_ref, "memory_key": key})));
        }
        if let Some(record) = record
            && let Some(previous) = values.insert(key.clone(), record["memory_ref"]["sha256"].clone())
            && previous != record["memory_ref"]["sha256"]
        {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "memory_conflict",
                "Recalled memory holds conflicting values for the same key; resolve them first.",
            )
            .with_detail(json!({"memory_key": key})));
        }
    }
    Ok(())
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct MemoryBody {
    record: Value,
}

/// Governs a memory lifecycle operation (propose, promote, correct, delete).
pub(super) async fn govern_memory<S, L>(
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
    let request: MemoryBody = serde_json::from_value(parse_body(&state, &body)?).map_err(|_| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "request_invalid",
            "Expected a record.",
        )
    })?;
    let admission = load_owned_admission(&state, &caller, &run_id).await?;
    require_owner(gateway, &admission, &headers).await?;
    let decision = gateway.govern_memory(&admission, &request.record).await.map_err(|_| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "store_unavailable",
            "The store is unavailable.",
        )
    })?;
    let status = if decision.allowed {
        StatusCode::OK
    } else {
        StatusCode::UNPROCESSABLE_ENTITY
    };
    Ok((status, axum::Json(decision)).into_response())
}

/// A memory's current governed lifecycle state.
pub(super) async fn memory_state<S, L>(
    State(state): State<Arc<AppState<S, L>>>,
    Path(record_id): Path<String>,
    headers: HeaderMap,
) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let caller = authorize(&state, &headers, Some("audit:read"))?;
    let gateway = dispatch_gateway(&state)?;
    let found = gateway
        .memory_state(&caller.tenant_id, &record_id)
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "store_unavailable",
                "The store is unavailable.",
            )
        })?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "memory_not_found", "No such memory."))?;
    Ok(axum::Json(found).into_response())
}
