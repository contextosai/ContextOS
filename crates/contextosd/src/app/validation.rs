use super::{
    ApiError, ApiResult, AppState, AppendLog, Arc, Bytes, CompileDeps, CompileError, HeaderMap, IntoResponse,
    InvokeRequest, Path, Query, RunContext, STANDARD_PROFILE_REGISTRY, SchemaDoc, SchemaTarget, State, StatusCode,
    Value, authorize, json, negotiate_execution_contract, parse_body, same_tenant, schema_check, validate,
    verify_tenant_chain,
};

pub(super) async fn compile<S, L>(
    State(state): State<Arc<AppState<S, L>>>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult {
    let caller = authorize(&state, &headers, Some("compile"))?;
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
    same_tenant(&caller, &input["request"]["tenant_id"])?;
    same_tenant(&caller, &input["run_context"]["tenant_id"])?;
    let pack_ref = input["pack_ref"].as_str().unwrap_or_default();
    let pack = state.packs.get(&caller.tenant_id, pack_ref).ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_FOUND,
            "pack_not_found",
            "No such Context Pack for this tenant.",
        )
    })?;
    let request: InvokeRequest = serde_json::from_value(input["request"].clone()).map_err(|_| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "request_invalid",
            "The request is invalid.",
        )
    })?;
    let run_context: RunContext = serde_json::from_value(input["run_context"].clone()).map_err(|_| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "run_context_invalid",
            "The run context is invalid.",
        )
    })?;
    let list = |key: &str| input["deps"][key].as_array().cloned().unwrap_or_default();
    let deps = CompileDeps {
        evidence: list("evidence"),
        evidence_conflicts: list("evidence_conflicts"),
        promoted_memory: list("promoted_memory"),
    };
    match pack.compiler.compile(&request, &run_context, &deps) {
        Ok(compiled) => Ok(axum::Json(compiled).into_response()),
        Err(CompileError::PolicyEval(detail)) => Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "policy_eval_error",
            "An applicable policy predicate could not be evaluated.",
        )
        .with_detail(serde_json::to_value(&*detail).unwrap_or(Value::Null))),
        Err(CompileError::Invalid(message)) => Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "compile_invalid",
            message,
        )),
    }
}

pub(super) async fn negotiate<S, L>(
    State(state): State<Arc<AppState<S, L>>>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult {
    let caller = authorize(&state, &headers, Some("admit"))?;
    let input = parse_body(&state, &body)?;
    same_tenant(&caller, &input["contract"]["tenant_id"])?;
    let registry = serde_json::to_value(&*STANDARD_PROFILE_REGISTRY).unwrap_or(Value::Null);
    let result = negotiate_execution_contract(&input["contract"], &state.support, &registry, &input["features"]);
    Ok(axum::Json(result).into_response())
}

#[derive(serde::Deserialize)]
pub(super) struct ValidateQuery {
    def: Option<String>,
}

fn schema_doc(name: &str) -> Option<SchemaDoc> {
    SchemaDoc::ALL
        .into_iter()
        .find(|doc| doc.file_name().split(".v").next() == Some(name))
}

pub(super) async fn validate_schema<S, L>(
    State(state): State<Arc<AppState<S, L>>>,
    Path(doc): Path<String>,
    Query(query): Query<ValidateQuery>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult {
    authorize(&state, &headers, None)?;
    let doc =
        schema_doc(&doc).ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "schema_not_found", "Unknown schema."))?;
    let target = match query.def {
        Some(def) => {
            let known = doc.document()["$defs"].get(&def).is_some();
            if !known {
                return Err(ApiError::new(
                    StatusCode::NOT_FOUND,
                    "schema_not_found",
                    "Unknown schema definition.",
                ));
            }
            SchemaTarget::def(doc, &def)
        }
        None => SchemaTarget::document(doc),
    };
    let instance = parse_body(&state, &body)?;
    Ok(match validate(&target, &instance) {
        Ok(()) => axum::Json(json!({"valid": true, "violations": []})).into_response(),
        Err(e) => axum::Json(json!({"valid": false, "violations": e.violations})).into_response(),
    })
}

pub(super) async fn audit_verify<S, L: AppendLog>(
    State(state): State<Arc<AppState<S, L>>>,
    headers: HeaderMap,
) -> ApiResult {
    let caller = authorize(&state, &headers, Some("audit:read"))?;
    match verify_tenant_chain(state.audit.log(), &caller.tenant_id, &state.audit_keys).await {
        Ok(entries) => {
            // A trimmed chain verifies from its anchor; the archive holds the rest.
            let trimmed = state.audit.log().anchor(&caller.tenant_id).await.ok().flatten();
            let trimmed_through = trimmed.as_ref().map_or(0, |a| a.row.sequence);
            Ok(
                axum::Json(json!({"verified": true, "entries": entries, "trimmed_through": trimmed_through}))
                    .into_response(),
            )
        }
        Err(e) => Ok((
            StatusCode::CONFLICT,
            axum::Json(json!({"verified": false, "error": e.to_string()})),
        )
            .into_response()),
    }
}

/// `GET /v1/audit/archive`: how far the caller tenant's chain is archived.
pub(super) async fn audit_archive<S: contextos_store::DocumentStore, L: AppendLog>(
    State(state): State<Arc<AppState<S, L>>>,
    headers: HeaderMap,
) -> ApiResult {
    let caller = authorize(&state, &headers, Some("audit:read"))?;
    let unavailable = |_| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "store_unavailable",
            "the store is unavailable",
        )
    };
    let head = state
        .audit
        .log()
        .head(&caller.tenant_id)
        .await
        .map_err(|e| unavailable(e.to_string()))?
        .map_or(0, |r| r.sequence);
    let cursor = crate::audit_archive::cursor(state.store.as_ref(), &caller.tenant_id)
        .await
        .map_err(unavailable)?;
    let trimmed = state
        .audit
        .log()
        .anchor(&caller.tenant_id)
        .await
        .map_err(|e| unavailable(e.to_string()))?
        .map_or(0, |a| a.row.sequence);
    Ok(axum::Json(crate::audit_archive::status(
        &caller.tenant_id,
        cursor.as_ref(),
        head,
        trimmed,
    ))
    .into_response())
}
