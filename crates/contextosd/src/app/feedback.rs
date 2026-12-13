use super::{
    ApiError, ApiResult, AppState, AppendLog, Arc, Bytes, DocKey, DocKind, DocumentStore, HeaderMap, IntoResponse,
    Path, Query, State, StatusCode, authorize, dispatch_gateway, json, load_admission, parse_body,
};

pub(super) fn feedback_error(error: crate::feedback::FeedbackError) -> ApiError {
    use crate::feedback::FeedbackError;
    match error {
        FeedbackError::Invalid(why) => ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "feedback_invalid", why),
        FeedbackError::Full => ApiError::new(StatusCode::CONFLICT, "feedback_full", "Too many open feedback records."),
        FeedbackError::NotFound => {
            ApiError::new(StatusCode::NOT_FOUND, "feedback_not_found", "No such feedback record.")
        }
        FeedbackError::Closed => ApiError::new(
            StatusCode::CONFLICT,
            "feedback_closed",
            "The feedback record is already closed.",
        ),
        FeedbackError::Store(_) => ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "store_unavailable",
            "The store is unavailable.",
        ),
    }
}

/// Files an operator correction or override against a run, with its replay case as
/// the replay obligation (independent reviewers only).
pub(super) async fn file_feedback<S, L>(
    State(state): State<Arc<AppState<S, L>>>,
    Path(run_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let caller = authorize(&state, &headers, Some("evaluate"))?;
    let gateway = dispatch_gateway(&state)?;
    let request: crate::feedback::FeedbackBody = serde_json::from_value(parse_body(&state, &body)?).map_err(|e| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "request_invalid",
            format!("Invalid feedback: {e}"),
        )
    })?;
    request.check().map_err(feedback_error)?;
    let admission = load_admission(&state, &caller, &run_id).await?;
    if caller.has("dispatch") || caller.has("admit") || caller.principal_id == admission.admitted_by {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "reviewer_not_independent",
            "Feedback comes from a reviewer independent of the run.",
        ));
    }
    let unavailable = |_| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "store_unavailable",
            "The store is unavailable.",
        )
    };
    if let Some(record_id) = &request.decision_record_id {
        let issued = state
            .store
            .get(&DocKey::new(
                &admission.tenant_id,
                DocKind::DecisionLog,
                &admission.run_id,
            ))
            .await
            .map_err(unavailable)?
            .is_some_and(|d| {
                d.body["record_ids"]
                    .as_array()
                    .is_some_and(|ids| ids.iter().any(|i| i == record_id))
            });
        if !issued {
            return Err(ApiError::new(
                StatusCode::NOT_FOUND,
                "decision_not_found",
                "No such decision in this run.",
            ));
        }
    }
    let now = gateway.now();
    // Random, so concurrent filings never share an id.
    let id = gateway.new_id("fb");
    let summary_digest = contextos_contract::canonical::sha256_text(&request.summary);
    let record = json!({"feedback_id": id, "tenant_id": admission.tenant_id, "run_id": run_id, "trace_id": admission.trace_id,
        "decision_record_id": request.decision_record_id, "kind": request.kind, "target_surface": request.target_surface,
        "summary": request.summary, "expected_outcome": request.expected_outcome, "reporter": caller.principal_id,
        "filed_at": now, "status": "open",
        "replay_obligation": {"case": run_id, "replay_case": format!("/v1/runs/{run_id}/replay-case")}});
    // A full index refuses before the chain records a filing (index_open below
    // enforces the bound itself; this read only keeps a refused filing unaudited).
    crate::feedback::ensure_room(state.store.as_ref(), &admission.tenant_id)
        .await
        .map_err(feedback_error)?;
    // Audited by digest: the summary itself stays out of the chain.
    state
        .audit
        .append(
            &admission.tenant_id,
            "feedback_filed",
            json!({"feedback_id": id, "run_id": run_id,
            "kind": record["kind"], "target_surface": record["target_surface"], "summary_digest": summary_digest,
            "reporter": caller.principal_id}),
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
    // Indexed just before the record exists, so a concurrent list or close meets an
    // id without a record only briefly; one left without a record (a failed create)
    // is dropped by the next list or close that meets it.
    crate::feedback::index_open(state.store.as_ref(), &admission.tenant_id, &id)
        .await
        .map_err(feedback_error)?;
    let store_down = || {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "store_unavailable",
            "The store is unavailable.",
        )
    };
    // Known to the run's erasure before it exists; filed after an erasure, its text is
    // redacted at once.
    let record_key = crate::feedback::record_key(&admission.tenant_id, &id);
    gateway
        .note_run_feedback(&admission, &record_key.id)
        .await
        .map_err(|_| store_down())?;
    state
        .store
        .create(&record_key, &record)
        .await
        .map_err(|_| store_down())?;
    let replay = state
        .store
        .get(&DocKey::new(
            &admission.tenant_id,
            DocKind::ReplayCase,
            &admission.run_id,
        ))
        .await
        .map_err(|_| store_down())?;
    if replay.is_some_and(|r| contextos_gateway::is_erased(&r.body)) {
        gateway
            .erase_run(
                &admission,
                &caller.principal_id,
                "feedback filed after the run was erased",
            )
            .await
            .map_err(|_| store_down())?;
        let redacted = state.store.get(&record_key).await.map_err(|_| store_down())?;
        return Ok((StatusCode::CREATED, axum::Json(redacted.map_or(record, |r| r.body))).into_response());
    }
    Ok((StatusCode::CREATED, axum::Json(record)).into_response())
}

#[derive(serde::Deserialize)]
pub(super) struct FeedbackQuery {
    #[serde(default)]
    pub(super) limit: Option<usize>,
}

/// The tenant's open feedback, oldest first: the replay corpus a change must pass.
pub(super) async fn list_feedback<S, L>(
    State(state): State<Arc<AppState<S, L>>>,
    Query(query): Query<FeedbackQuery>,
    headers: HeaderMap,
) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let caller = authorize(&state, &headers, Some("audit:read"))?;
    let ids = crate::feedback::open_ids(state.store.as_ref(), &caller.tenant_id)
        .await
        .map_err(feedback_error)?;
    let unavailable = |_| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "store_unavailable",
            "The store is unavailable.",
        )
    };
    let wanted = query.limit.unwrap_or(500).clamp(1, 1000);
    let mut fetched = Vec::new();
    for id in ids.iter().take(wanted) {
        fetched.push(
            state
                .store
                .get(&crate::feedback::record_key(&caller.tenant_id, id))
                .await
                .map_err(unavailable)?,
        );
    }
    let mut records = Vec::new();
    let mut stale = Vec::new();
    for (id, record) in ids.iter().zip(fetched) {
        // Only open records are the replay corpus; anything else is a leftover of an
        // interrupted file or close, dropped from the index here.
        match record {
            Some(r) if r.body["status"] == "open" => records.push(r.body),
            _ => stale.push(id.clone()),
        }
    }
    for id in &stale {
        let _ = crate::feedback::index_close(state.store.as_ref(), &caller.tenant_id, id).await;
    }
    Ok(axum::Json(json!({"open": ids.len() - stale.len(), "feedback": records})).into_response())
}

/// Closes feedback with evidence (operators only).
pub(super) async fn close_feedback<S, L>(
    State(state): State<Arc<AppState<S, L>>>,
    Path(feedback_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    use crate::feedback::{CloseBody, FeedbackError};
    let caller = authorize(&state, &headers, Some("control"))?;
    let gateway = dispatch_gateway(&state)?;
    let request: CloseBody = serde_json::from_value(parse_body(&state, &body)?).map_err(|e| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "request_invalid",
            format!("Invalid closure: {e}"),
        )
    })?;
    request.check().map_err(feedback_error)?;
    let key = crate::feedback::record_key(&caller.tenant_id, &feedback_id);
    let unavailable = |_| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "store_unavailable",
            "The store is unavailable.",
        )
    };
    let current = state.store.get(&key).await.map_err(unavailable)?;
    // Whatever is not an open record leaves the open index (an interrupted file or
    // close must not hold a slot forever).
    let Some(current) = current.filter(|c| c.body["status"] == "open") else {
        let _ = crate::feedback::index_close(state.store.as_ref(), &caller.tenant_id, &feedback_id).await;
        let exists = state.store.get(&key).await.map_err(unavailable)?.is_some();
        return Err(feedback_error(if exists {
            FeedbackError::Closed
        } else {
            FeedbackError::NotFound
        }));
    };
    let now = gateway.now();
    let mut closed = current.body.clone();
    closed["status"] = json!(request.status);
    closed["closed_at"] = json!(now);
    closed["closed_by"] = json!(caller.principal_id);
    closed["evidence_ref"] = json!(request.evidence_ref);
    // The closure takes effect first, so the chain never records one that lost a race;
    // if it cannot be audited, it is put back.
    match state.store.compare_and_swap(&key, current.revision, &closed).await {
        Ok(_) => {}
        Err(e) if e.is_conflict() => return Err(feedback_error(FeedbackError::Closed)),
        Err(_) => {
            return Err(ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "store_unavailable",
                "The store is unavailable.",
            ));
        }
    }
    let audited = state
        .audit
        .append(
            &caller.tenant_id,
            "feedback_closed",
            json!({"feedback_id": feedback_id, "status": request.status,
            "evidence_ref": request.evidence_ref, "closed_by": caller.principal_id}),
            &now,
        )
        .await;
    if audited.is_err() {
        if let Ok(Some(now_closed)) = state.store.get(&key).await {
            let _ = state
                .store
                .compare_and_swap(&key, now_closed.revision, &current.body)
                .await;
        }
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "audit_unavailable",
            "The audit log is unavailable.",
        ));
    }
    crate::feedback::index_close(state.store.as_ref(), &caller.tenant_id, &feedback_id)
        .await
        .map_err(feedback_error)?;
    Ok(axum::Json(closed).into_response())
}
