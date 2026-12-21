//! Tower as the runtimes' authority and constraints services, and the grants view.
//!
//! | Route | Who | Purpose |
//! |---|---|---|
//! | `POST /authority-service/v1` | a runtime, with its `[[authority_service.gateways]]` key | `{"run", "binding"}`: the authority facts for one action, or `403 not_granted` with the reason |
//! | `POST /constraints-service/v1` | a runtime, with its `[[constraints_service.gateways]]` key | `{"run", "required_controls", "action_digest"}`: one attestation per control |
//! | `GET /api/authority-grants?cursor=&limit=&status=&run_id=` | viewer (within their sources) | grants issued, in id order, with `next_cursor` |
//! | `POST /api/authority-grants/{id}/revoke` | operator (within their sources) | `{"reason"}`: revokes a grant; later actions under it are refused |
//!
//! See [`crate::authority_service`] and [`crate::constraints_service`].

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::routing::post;
use contextos_contract::validation::format_unix_micros;
use contextos_store::{AppendLog, DocumentStore};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::api::{ApiError, ApiResult, Shared, body, caller, ok};
use crate::approval_store::now_micros;
use crate::authority_grants as grants;
use crate::constraints_service as constraints;

pub fn routes<S, L>() -> Router<Shared<S, L>>
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    Router::new()
        .route("/authority-service/v1", post(authority::<S, L>))
        .route("/constraints-service/v1", post(controls::<S, L>))
        .route("/api/authority-grants", axum::routing::get(list::<S, L>))
        .route("/api/authority-grants/{id}/revoke", post(revoke::<S, L>))
}

fn not_configured(section: &str) -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "not_configured",
        format!("Tower is not configured for this service ([{section}])."),
    )
}

fn bearer(headers: &HeaderMap) -> &str {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or_default()
        .trim()
}

fn unknown_runtime() -> ApiError {
    ApiError::new(StatusCode::UNAUTHORIZED, "unauthorized", "Unknown runtime key.")
}

async fn authority<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    bytes: Bytes,
) -> ApiResult {
    let config = t
        .config
        .authority_service
        .as_ref()
        .ok_or_else(|| not_configured("authority_service"))?;
    let source = config.gateway(bearer(&headers)).ok_or_else(unknown_runtime)?;
    let request: Value = body(&bytes)?;
    ok(grants::authorize(&t, config, source, &request["run"], &request["binding"]).await?)
}

async fn controls<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    bytes: Bytes,
) -> ApiResult {
    let config = t
        .config
        .constraints_service
        .as_ref()
        .ok_or_else(|| not_configured("constraints_service"))?;
    let source = config.gateway(bearer(&headers)).ok_or_else(unknown_runtime)?;
    let request: Value = body(&bytes)?;
    let (run, required, digest) = (
        &request["run"],
        &request["required_controls"],
        &request["action_digest"],
    );
    constraints::check_request(run, required, digest).map_err(ApiError::bad)?;
    let now = now_micros();
    let (observations, denied) = constraints::attest(
        config,
        source,
        run,
        required.as_array().map(Vec::as_slice).unwrap_or_default(),
        digest.as_str().unwrap_or_default(),
        now,
    );
    if !denied.is_empty() {
        let payload = json!({"source": source, "tenant": run["tenant_id"], "run_id": run["run_id"],
            "action_digest": digest, "controls": denied});
        // Fail closed: a denial that cannot be journaled is not answered.
        t.records
            .note("constraint_denied", payload, &format_unix_micros(now))
            .await?;
    }
    ok(json!({"observations": observations}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListQuery {
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    run_id: Option<String>,
}

fn cursor_ok(c: &str) -> bool {
    c.len() <= 64 && c.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
}

fn row(doc: &Value) -> Value {
    let leaf = doc["subjects"].as_array().and_then(|s| s.last()).cloned();
    json!({"id": doc["id"], "status": doc["status"], "source": doc["source"], "tenant": doc["tenant"],
        "rule": doc["rule"], "run_id": doc["run_id"], "root_run_id": doc["root_run_id"],
        "subject": leaf.map_or(Value::Null, |s| s["principal_id"].clone()),
        "root_subject": doc["subjects"][0]["principal_id"],
        "delegated_levels": doc["subjects"].as_array().map_or(0, |s| s.len().saturating_sub(1)),
        "capability": doc["scope"]["capability_ids"][0], "purpose": doc["scope"]["purpose_ids"][0],
        "scope": doc["scope"], "revision": doc["revision"], "issued_at": doc["issued_at"],
        "expires_at": doc["expires_at"], "revoked": doc["revoked"]})
}

async fn list<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    Query(q): Query<ListQuery>,
) -> ApiResult {
    let c = caller(&t, &headers, "viewer")?;
    if t.config.authority_service.is_none() {
        return ok(json!({"enabled": false, "grants": [], "next_cursor": null}));
    }
    if q.cursor.as_deref().is_some_and(|c| !cursor_ok(c)) {
        return Err(ApiError::bad("cursor is not one this API returned"));
    }
    if q.status.as_deref().is_some_and(|s| !matches!(s, "active" | "revoked")) {
        return Err(ApiError::bad("status must be active or revoked"));
    }
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let (ids, more) = grants::page(&t, q.cursor.as_deref(), limit).await?;
    let visible = crate::tenant_scope::visible(&t, &c);
    let mut rows = Vec::new();
    for id in &ids {
        let Some((_, doc)) = grants::grant(&t, id).await? else {
            continue;
        };
        if !visible.source(doc["source"].as_str().unwrap_or_default())
            || q.status.as_deref().is_some_and(|s| doc["status"] != s)
            || q.run_id
                .as_deref()
                .is_some_and(|r| doc["run_id"] != r && doc["root_run_id"] != r)
        {
            continue;
        }
        rows.push(row(&doc));
    }
    let next = if more { ids.last().cloned() } else { None };
    ok(json!({"enabled": true, "grants": rows, "next_cursor": next}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeBody {
    reason: String,
}

async fn revoke<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    bytes: Bytes,
) -> ApiResult {
    let c = caller(&t, &headers, "operator")?;
    if t.config.authority_service.is_none() {
        return Err(not_configured("authority_service"));
    }
    let request: RevokeBody = body(&bytes)?;
    let reason = request.reason.trim();
    if reason.is_empty() || reason.len() > 500 {
        return Err(ApiError::bad("a reason of up to 500 bytes is required"));
    }
    if !cursor_ok(&id) {
        return Err(ApiError::not_found("grant"));
    }
    let (_, doc) = grants::grant(&t, &id)
        .await?
        .ok_or_else(|| ApiError::not_found("grant"))?;
    crate::tenant_scope::require_source(&t, &c, doc["source"].as_str().unwrap_or_default())
        .map_err(|_| ApiError::not_found("grant"))?;
    let revoked = grants::revoke(&t, &id, &c.principal_id, reason).await?;
    ok(json!({"grant": row(&revoked)}))
}
