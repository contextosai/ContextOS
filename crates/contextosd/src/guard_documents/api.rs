//! Guard documents over HTTP (see [`super`]). Changes need `config`; reads need
//! `config` or `audit:read`.
//!
//! | Route | Scope |
//! |---|---|
//! | `GET /v1/guards` | read: the head (active, staged, history) and what this replica applies |
//! | `GET /v1/guards/versions`, `GET /v1/guards/versions/{version}` | read |
//! | `POST /v1/guards/versions` | `config`: draft a version |
//! | `POST /v1/guards/versions/{version}/propose`, `…/approve`, `…/reject` | `config`; approval by a third principal |
//! | `POST /v1/guards/versions/{version}/stage`, `POST /v1/guards/unstage` | `config` |
//! | `POST /v1/guards/versions/{version}/activate`, `POST /v1/guards/rollback` | `config` |
//! | `POST /v1/guards/versions/{version}/simulate` | read: re-decide recorded calls |

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use contextos_store::{AppendLog, DocumentStore};
use serde::Deserialize;
use serde_json::{Value, json};

use super::simulate::{MAX_ENTRIES, NOT_REPLAYED, SimulateRequest, replay};
use super::store::{Ctx, GuardError, StageRequest, annotate, head_body, head_key};
use crate::app::{ApiError, ApiResult, AppState, authorize, dispatch_gateway, parse_body};
use crate::auth::Caller;
use crate::guards::GuardsConfig;

fn error(e: GuardError) -> ApiError {
    match e {
        GuardError::Invalid(m) => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "guard_document_invalid",
            "The guard document or request does not validate.",
        )
        .with_detail(json!({"errors": [m]})),
        GuardError::NotFound => ApiError::new(StatusCode::NOT_FOUND, "guard_version_not_found", e.to_string()),
        GuardError::State(m) => ApiError::new(
            StatusCode::CONFLICT,
            "guard_version_state",
            "The version cannot make this change.",
        )
        .with_detail(json!({"errors": [m]})),
        GuardError::TwoPerson(m) => ApiError::new(StatusCode::FORBIDDEN, "two_person_rule", m),
        GuardError::Conflict => ApiError::new(StatusCode::CONFLICT, "guard_documents_changed", e.to_string()),
        GuardError::Unavailable(detail) => {
            tracing::error!(%detail, "guard documents unavailable");
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "store_unavailable",
                "The store or audit log is unavailable.",
            )
        }
    }
}

fn reader<S, L>(state: &AppState<S, L>, headers: &HeaderMap) -> Result<Caller, ApiError> {
    let caller = authorize(state, headers, None)?;
    if caller.has("config") || caller.has("audit:read") {
        Ok(caller)
    } else {
        Err(ApiError::forbidden())
    }
}

fn body<T: for<'de> Deserialize<'de>, S, L>(state: &AppState<S, L>, bytes: &Bytes) -> Result<T, ApiError> {
    let value = if bytes.is_empty() {
        json!({})
    } else {
        parse_body(state, bytes)?
    };
    serde_json::from_value(value).map_err(|e| {
        ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "request_invalid", "Invalid request.")
            .with_detail(json!({"errors": [e.to_string()]}))
    })
}

/// Merges and checks a document's content against this replica's file and capabilities.
fn checker<S, L>(state: &AppState<S, L>) -> Result<impl Fn(&Value) -> Result<GuardsConfig, String> + '_, ApiError>
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let gateway = dispatch_gateway(state)?;
    Ok(move |content: &Value| {
        state
            .guard_documents
            .baseline
            .check(content, |id| gateway.manifest(id).is_some())
    })
}

fn ctx<'a, S, L>(state: &'a AppState<S, L>, caller: &'a Caller, now: &'a str) -> Ctx<'a, S, L> {
    Ctx {
        store: state.store.as_ref(),
        audit: &state.audit,
        tenant_id: &caller.tenant_id,
        by: &caller.principal_id,
        now,
    }
}

/// Applies a head change on this replica at once; the others poll for it.
async fn apply<S, L>(state: &AppState<S, L>, tenant_id: &str)
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    if let Err(error) = super::reload::load_tenant(state, tenant_id).await {
        tracing::warn!(%error, tenant_id, "guard documents changed but not yet applied on this replica");
    }
}

pub(crate) async fn status<S, L>(State(state): State<Arc<AppState<S, L>>>, headers: HeaderMap) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let caller = reader(&state, &headers)?;
    let gateway = dispatch_gateway(&state)?;
    let head = state
        .store
        .get(&head_key(&caller.tenant_id))
        .await
        .map_err(|e| error(e.into()))?;
    let applied = gateway.guard_documents().get(&caller.tenant_id);
    let replica = json!({
        "active_version": applied.as_ref().and_then(|t| t.active.as_ref()).map(|(v, _)| v.version),
        "staged_version": applied.as_ref().and_then(|t| t.staged.as_ref()).map(|s| s.version.version),
        "refused": applied.as_ref().and_then(|t| t.invalid.clone()),
    });
    Ok(axum::Json(json!({"head": head_body(head.as_ref()), "replica": replica})).into_response())
}

#[derive(Deserialize)]
pub(crate) struct ListQuery {
    cursor: Option<String>,
    limit: Option<usize>,
}

pub(crate) async fn list<S, L>(
    State(state): State<Arc<AppState<S, L>>>,
    headers: HeaderMap,
    Query(query): Query<ListQuery>,
) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let caller = reader(&state, &headers)?;
    let before = match query.cursor.as_deref() {
        None => None,
        Some(c) => Some(
            c.strip_prefix("gv_")
                .and_then(|n| n.parse::<u64>().ok())
                .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "cursor_invalid", "Invalid cursor."))?,
        ),
    };
    let now = crate::pack_registry::now(&state);
    let (versions, next) = ctx(&state, &caller, &now)
        .list(before, query.limit.unwrap_or(20))
        .await
        .map_err(error)?;
    Ok(axum::Json(json!({"versions": versions, "next_cursor": next.map(|n| format!("gv_{n}"))})).into_response())
}

pub(crate) async fn get<S, L>(
    State(state): State<Arc<AppState<S, L>>>,
    Path(version): Path<u64>,
    headers: HeaderMap,
) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let caller = reader(&state, &headers)?;
    let now = crate::pack_registry::now(&state);
    let c = ctx(&state, &caller, &now);
    let doc = c.version(version).await.map_err(error)?;
    let head = state
        .store
        .get(&head_key(&caller.tenant_id))
        .await
        .map_err(|e| error(e.into()))?;
    Ok(axum::Json(annotate(doc.body, &head_body(head.as_ref()))).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Draft {
    guards: Value,
    note: Option<String>,
}

pub(crate) async fn draft<S, L>(State(state): State<Arc<AppState<S, L>>>, headers: HeaderMap, bytes: Bytes) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let caller = authorize(&state, &headers, Some("config"))?;
    let request: Draft = body(&state, &bytes)?;
    let now = crate::pack_registry::now(&state);
    let version = ctx(&state, &caller, &now)
        .draft(request.guards, request.note, checker(&state)?)
        .await
        .map_err(error)?;
    Ok((StatusCode::CREATED, axum::Json(version)).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Reason {
    reason: Option<String>,
}

async fn review<S, L>(
    state: &AppState<S, L>,
    headers: &HeaderMap,
    version: u64,
    action: &str,
    bytes: &Bytes,
) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let caller = authorize(state, headers, Some("config"))?;
    let request: Reason = body(state, bytes)?;
    if action == "reject" && request.reason.is_none() {
        return Err(error(GuardError::Invalid("a rejection needs a reason".into())));
    }
    let now = crate::pack_registry::now(state);
    let doc = ctx(state, &caller, &now)
        .review(version, action, request.reason.as_deref(), checker(state)?)
        .await
        .map_err(error)?;
    Ok(axum::Json(doc).into_response())
}

pub(crate) async fn propose<S, L>(
    State(state): State<Arc<AppState<S, L>>>,
    Path(version): Path<u64>,
    headers: HeaderMap,
    bytes: Bytes,
) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    review(&state, &headers, version, "propose", &bytes).await
}

pub(crate) async fn approve<S, L>(
    State(state): State<Arc<AppState<S, L>>>,
    Path(version): Path<u64>,
    headers: HeaderMap,
    bytes: Bytes,
) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    review(&state, &headers, version, "approve", &bytes).await
}

pub(crate) async fn reject<S, L>(
    State(state): State<Arc<AppState<S, L>>>,
    Path(version): Path<u64>,
    headers: HeaderMap,
    bytes: Bytes,
) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    review(&state, &headers, version, "reject", &bytes).await
}

pub(crate) async fn stage<S, L>(
    State(state): State<Arc<AppState<S, L>>>,
    Path(version): Path<u64>,
    headers: HeaderMap,
    bytes: Bytes,
) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let caller = authorize(&state, &headers, Some("config"))?;
    let request: StageRequest = body(&state, &bytes)?;
    let now = crate::pack_registry::now(&state);
    let head = ctx(&state, &caller, &now)
        .stage(version, &request, checker(&state)?)
        .await
        .map_err(error)?;
    apply(&state, &caller.tenant_id).await;
    Ok(axum::Json(json!({"head": head})).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Required {
    reason: String,
}

pub(crate) async fn unstage<S, L>(
    State(state): State<Arc<AppState<S, L>>>,
    headers: HeaderMap,
    bytes: Bytes,
) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let caller = authorize(&state, &headers, Some("config"))?;
    let request: Required = body(&state, &bytes)?;
    let now = crate::pack_registry::now(&state);
    let head = ctx(&state, &caller, &now)
        .unstage(&request.reason)
        .await
        .map_err(error)?;
    apply(&state, &caller.tenant_id).await;
    Ok(axum::Json(json!({"head": head})).into_response())
}

async fn set_active<S, L>(
    state: &AppState<S, L>,
    caller: &Caller,
    version: u64,
    rollback: bool,
    reason: &str,
) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let now = crate::pack_registry::now(state);
    let result = ctx(state, caller, &now)
        .activate(
            version,
            rollback,
            reason,
            &state.guard_documents.baseline.guards,
            checker(state)?,
        )
        .await
        .map_err(error)?;
    apply(state, &caller.tenant_id).await;
    Ok(axum::Json(result).into_response())
}

pub(crate) async fn activate<S, L>(
    State(state): State<Arc<AppState<S, L>>>,
    Path(version): Path<u64>,
    headers: HeaderMap,
    bytes: Bytes,
) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let caller = authorize(&state, &headers, Some("config"))?;
    let request: Required = body(&state, &bytes)?;
    set_active(&state, &caller, version, false, &request.reason).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Rollback {
    to_version: u64,
    reason: String,
}

pub(crate) async fn rollback<S, L>(
    State(state): State<Arc<AppState<S, L>>>,
    headers: HeaderMap,
    bytes: Bytes,
) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let caller = authorize(&state, &headers, Some("config"))?;
    let request: Rollback = body(&state, &bytes)?;
    set_active(&state, &caller, request.to_version, true, &request.reason).await
}

pub(crate) async fn simulate<S, L>(
    State(state): State<Arc<AppState<S, L>>>,
    Path(version): Path<u64>,
    headers: HeaderMap,
    bytes: Bytes,
) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let caller = reader(&state, &headers)?;
    let request: SimulateRequest = body(&state, &bytes)?;
    let gateway = dispatch_gateway(&state)?;
    let check = checker(&state)?;
    let now = crate::pack_registry::now(&state);
    let c = ctx(&state, &caller, &now);
    let candidate =
        check(&c.version(version).await.map_err(error)?.body["guards"]).map_err(|m| error(GuardError::Invalid(m)))?;
    // The version in effect now, or the file alone.
    let head = head_body(
        state
            .store
            .get(&head_key(&caller.tenant_id))
            .await
            .map_err(|e| error(e.into()))?
            .as_ref(),
    );
    let active_version = head["active"]["version"].as_u64();
    let file = &state.guard_documents.baseline.guards;
    let active = match active_version {
        Some(n) => check(&c.version(n).await.map_err(error)?.body["guards"]).unwrap_or_else(|_| file.clone()),
        None => file.clone(),
    };
    let rows = state
        .audit
        .log()
        .range(
            &caller.tenant_id,
            request.from.max(1),
            request.limit.clamp(1, MAX_ENTRIES),
        )
        .await
        .map_err(|e| error(GuardError::Unavailable(e.to_string())))?;
    let (calls, changed, listed) = replay(&rows, &active.guard_set(), &candidate.guard_set(), |id| {
        gateway.manifest(id).and_then(|m| m.risk_tier)
    });
    let settings = crate::configs::diff(&super::effective(&active), &super::effective(&candidate));
    let not_replayed: Vec<&str> = NOT_REPLAYED
        .iter()
        .copied()
        .filter(|g| settings.iter().any(|c| c.path.starts_with(g)))
        .collect();
    let next = rows
        .last()
        .map(|r| r.sequence + 1)
        .filter(|_| rows.len() == request.limit.clamp(1, MAX_ENTRIES));
    Ok(axum::Json(json!({
        "version": version, "active_version": active_version,
        "from": request.from.max(1), "entries": rows.len(), "next_from": next,
        "calls": calls, "changed_count": changed, "changed": listed,
        "settings": settings, "not_replayed": not_replayed,
    }))
    .into_response())
}
