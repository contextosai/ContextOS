//! Approval requests: the runtimes' approval service and the people's queue.
//!
//! | Route | Who | Purpose |
//! |---|---|---|
//! | `POST /approval-service/v1` | a runtime, with its `[[approval_service.gateways]]` key | `{"op": "request"}` opens a request for one action; `{"op": "lookup"}` returns the decision material once decided |
//! | `GET /api/approval-requests?status=open\|decided` | viewer (within their sources) | the queue: who may decide each request, and whether the caller may |
//! | `POST /api/approval-requests/{id}/decide` | an eligible approver | `{"decision": "approved"\|"denied", "reason"}`; first decision wins |
//!
//! See [`crate::approval_service`] for routing, tiers and delegation.

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::routing::{get, post};
use contextos_store::{AppendLog, DocumentStore};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::api::{ApiError, ApiResult, Shared, body, caller, ok};
use crate::approval_service::{self as service, ApprovalServiceConfig, Decided};
use crate::approval_store::{self as store, COLLECTION};
use crate::collector::wall_clock;

pub fn routes<S, L>() -> Router<Shared<S, L>>
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    Router::new()
        .route("/approval-service/v1", post(gateway::<S, L>))
        .route("/api/approval-requests", get(list::<S, L>))
        .route("/api/approval-requests/{id}/decide", post(decide::<S, L>))
}

fn configured<S, L>(t: &crate::Tower<S, L>) -> Result<&ApprovalServiceConfig, ApiError> {
    t.config.approval_service.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_FOUND,
            "not_configured",
            "Tower is not configured as an approval service ([approval_service]).",
        )
    })
}

async fn gateway<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    bytes: Bytes,
) -> ApiResult {
    let config = configured(&t)?;
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or_default();
    let source = config
        .gateway(token.trim())
        .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "unauthorized", "Unknown runtime key."))?;
    let request: Value = body(&bytes)?;
    let digest = request["action_digest"]
        .as_str()
        .ok_or_else(|| ApiError::bad("action_digest is required"))?;
    match request["op"].as_str() {
        Some("request") => {
            let id = store::open(&t, config, source, &request["run"], &request["binding"], digest).await?;
            ok(json!({"approval_request_id": id}))
        }
        Some("lookup") => ok(json!({"approval": lookup(&t, config, source, digest).await?})),
        _ => Err(ApiError::bad("op must be request or lookup")),
    }
}

async fn lookup<S: DocumentStore, L: AppendLog>(
    t: &crate::Tower<S, L>,
    config: &ApprovalServiceConfig,
    source: &str,
    digest: &str,
) -> Result<Value, ApiError> {
    let id = service::request_id(digest).ok_or_else(|| ApiError::bad("action_digest is not a sha256 digest"))?;
    let items = t.records.load(COLLECTION).await?;
    let entry = &items[&id];
    if entry.is_null() {
        return Ok(Value::Null);
    }
    if entry["source"] != source {
        return Err(ApiError::forbidden("This request belongs to another runtime."));
    }
    let Some(decided) = store::decided(entry) else {
        return Ok(Value::Null);
    };
    let request = store::request(t, &id)
        .await?
        .ok_or_else(|| ApiError::not_found("request"))?;
    let material = service::material(config, &request, &decided);
    // The runtime verifies the material again; a fault here should be visible here.
    let problems = service::kernel_check(&request["binding"], &material, &wall_clock());
    if !problems.is_empty() {
        tracing::error!(request = %id, ?problems, "approval material does not verify");
        return Err(ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "material_invalid",
            format!("The decision material does not verify: {}.", problems.join(", ")),
        ));
    }
    Ok(material)
}

#[derive(Deserialize)]
struct ListQuery {
    #[serde(default)]
    status: Option<String>,
}

/// Who may decide `request` at `now`, and as whom `principal` would.
fn eligibility(
    config: &ApprovalServiceConfig,
    request: &Value,
    principal: &str,
    now_us: i64,
) -> (usize, Option<String>) {
    let tiers: Vec<service::Tier> = serde_json::from_value(request["route"]["tiers"].clone()).unwrap_or_default();
    let reached = service::reached(&tiers, request["opened_us"].as_i64().unwrap_or(i64::MAX), now_us);
    let requester = request["run"]["actor"]["principal_id"].as_str().unwrap_or_default();
    let now = contextos_contract::validation::format_unix_micros(now_us);
    let as_whom = service::decides_as(&tiers, reached, &config.delegations, principal, requester, &now);
    (reached, as_whom)
}

fn expired(entry: &Value, now: &str) -> bool {
    entry["expires_at"].as_str().is_none_or(|e| {
        contextos_contract::validation::compare_contract_times(e, now) != Some(std::cmp::Ordering::Greater)
    })
}

async fn list<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    Query(q): Query<ListQuery>,
) -> ApiResult {
    let c = caller(&t, &headers, "viewer")?;
    let Some(config) = t.config.approval_service.as_ref() else {
        return ok(json!({"enabled": false, "requests": []}));
    };
    let decided_view = match q.status.as_deref() {
        None | Some("open") => false,
        Some("decided") => true,
        Some(_) => return Err(ApiError::bad("status must be open or decided")),
    };
    let visible = crate::tenant_scope::visible(&t, &c);
    let now_us = store::now_micros();
    let now = contextos_contract::validation::format_unix_micros(now_us);
    let items = t.records.load(COLLECTION).await?;
    let mut entries: Vec<(&String, &Value)> = items
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(_, e)| visible.source(e["source"].as_str().unwrap_or_default()))
        .filter(|(_, e)| (e["status"] != "open") == decided_view)
        .collect();
    entries.sort_by_key(|(_, e)| e["decided_us"].as_i64().or(e["opened_us"].as_i64()).unwrap_or(0));
    if decided_view {
        entries.reverse();
    }
    let mut rows = Vec::new();
    for (id, entry) in entries.into_iter().take(200) {
        let Some(request) = store::request(&t, id).await? else {
            continue;
        };
        let is_expired = entry["status"] == "open" && expired(entry, &now);
        let (reached, as_whom) = eligibility(config, &request, &c.principal_id, now_us);
        let can_decide = entry["status"] == "open" && !is_expired && as_whom.is_some();
        let binding = &request["binding"];
        let mut row = json!({"id": id, "source": entry["source"], "tenant": entry["tenant"],
            "capability": entry["capability"], "route": entry["route"], "role": request["route"]["role"],
            "requester": entry["requester"], "run_id": binding["run_id"], "operation_id": binding["operation_id"],
            "opened_at": entry["opened_at"], "expires_at": entry["expires_at"], "status": entry["status"],
            "expired": is_expired, "decision": entry["decision"], "reason": entry["reason"],
            "tiers": request["route"]["tiers"], "tiers_reached": reached, "can_decide": can_decide,
            "on_behalf_of": as_whom.filter(|w| *w != c.principal_id)});
        // What the action would do is shown to those who decide and to risk reviewers.
        if can_decide || c.has("risk") {
            row["arguments"] = binding["arguments"].clone();
            row["amount"] = binding.get("amount").cloned().unwrap_or(Value::Null);
            row["purpose_id"] = binding["purpose_id"].clone();
        }
        rows.push(row);
    }
    ok(json!({"enabled": true, "requests": rows, "at": now}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DecideBody {
    decision: String,
    reason: String,
}

async fn decide<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    bytes: Bytes,
) -> ApiResult {
    let c = caller(&t, &headers, "viewer")?;
    let config = configured(&t)?;
    let request: DecideBody = body(&bytes)?;
    if !matches!(request.decision.as_str(), "approved" | "denied")
        || request.reason.trim().is_empty()
        || request.reason.len() > 500
    {
        return Err(ApiError::bad(
            "decision (approved|denied) and a reason of up to 500 bytes are required",
        ));
    }
    let items = t.records.load(COLLECTION).await?;
    let entry = items.get(&id).ok_or_else(|| ApiError::not_found("approval request"))?;
    crate::tenant_scope::require_source(&t, &c, entry["source"].as_str().unwrap_or_default())
        .map_err(|_| ApiError::not_found("approval request"))?;
    let stored = store::request(&t, &id)
        .await?
        .ok_or_else(|| ApiError::not_found("approval request"))?;
    let now_us = store::now_micros();
    let (_, as_whom) = eligibility(config, &stored, &c.principal_id, now_us);
    let Some(as_whom) = as_whom else {
        return Err(ApiError::forbidden(
            "You are not an approver for this request yet, or you started the run.",
        ));
    };
    let decided = Decided {
        decision: request.decision,
        approver: c.principal_id.clone(),
        on_behalf_of: (as_whom != c.principal_id).then_some(as_whom),
        decided_at: contextos_contract::validation::format_unix_micros(now_us),
    };
    let entry = store::decide(&t, &id, &decided, request.reason.trim(), "tower").await?;
    ok(json!({"id": id, "request": entry}))
}
