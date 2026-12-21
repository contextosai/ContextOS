use super::{ApiError, ApiResult, Caller, Shared, Tower, add_days, body, caller, caller_any, ok, snapshot};
use crate::collector::wall_clock;
use crate::records::{Declaration, RecordError, array, object, push_new};
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use contextos_store::{AppendLog, DocumentStore};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;

// ---- declarations, reviews ----

pub(super) async fn declare<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    Path(key): Path<String>,
    bytes: Bytes,
) -> ApiResult {
    let c = caller_any(&t, &headers, &["owner", "risk"])?;
    crate::tenant_scope::require_agent(&t, &c, &key).await?;
    let declaration: Declaration = body(&bytes)?;
    declaration.check().map_err(ApiError::bad)?;
    let team_ok = |team: &str| c.teams.iter().any(|t| t == team);
    let owner_only = !c.has("risk");
    let approval = t.config.governance.lifecycle_approval;
    if approval
        && !t
            .records
            .load("declarations")
            .await?
            .get(&key)
            .is_some_and(Value::is_object)
        && declaration.lifecycle != "proposed"
    {
        return Err(ApiError::bad(
            "A new agent is declared as proposed; later stages are requested and approved (POST /api/agents/{key}/lifecycle).",
        ));
    }
    let now = wall_clock();
    let mut record = serde_json::to_value(&declaration).unwrap_or(Value::Null);
    record["declared_by"] = json!(c.principal_id);
    record["declared_at"] = json!(now);
    let stored = record.clone();
    t.records
        .change(
            "declarations",
            "agent_declared",
            json!({"agent": key, "declaration": record, "by": c.principal_id}),
            &now,
            |items| {
                // Checked against the stored declaration on every attempt, so a
                // concurrent transfer to another team is never overwritten.
                let items = object(items);
                let current = items.get(&key);
                let current_team = current.and_then(|d| d["team"].as_str());
                if owner_only && (!team_ok(&declaration.team) || current_team.is_some_and(|ct| !team_ok(ct))) {
                    return Err(RecordError::Forbidden("Owners declare agents of their own teams."));
                }
                let mut stored = stored.clone();
                if let Some(current) = current {
                    if approval && current["lifecycle"] != stored["lifecycle"] {
                        return Err(RecordError::Conflict(
                            "the lifecycle stage changes only through an approved lifecycle request",
                        ));
                    }
                    // A re-declaration keeps the record of the last approved change.
                    for field in ["lifecycle_changed_at", "lifecycle_request"] {
                        if current[field].is_string() && current["lifecycle"] == stored["lifecycle"] {
                            stored[field] = current[field].clone();
                        }
                    }
                }
                items.insert(key.clone(), stored);
                Ok(())
            },
        )
        .await?;
    ok(record)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReviewBody {
    decision: String,
    notes: String,
    #[serde(default)]
    conditions: Vec<String>,
    #[serde(default)]
    valid_days: Option<u32>,
}

pub(super) async fn review<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    Path(key): Path<String>,
    bytes: Bytes,
) -> ApiResult {
    let c = caller(&t, &headers, "risk")?;
    crate::tenant_scope::require_agent(&t, &c, &key).await?;
    let request: ReviewBody = body(&bytes)?;
    if !matches!(request.decision.as_str(), "approved" | "rejected" | "changes_requested")
        || request.notes.trim().is_empty()
    {
        return Err(ApiError::bad(
            "decision must be approved, rejected or changes_requested, with notes",
        ));
    }
    let snap = snapshot(&t).await?;
    let view = snap
        .views
        .iter()
        .find(|v| v.key == key)
        .ok_or_else(|| ApiError::not_found("agent"))?;
    if view
        .declaration
        .as_ref()
        .is_some_and(|d| d["declared_by"] == c.principal_id.as_str() || d["owner"] == c.principal_id.as_str())
    {
        return Err(ApiError::forbidden("An agent's owner or declarer cannot review it."));
    }
    if request.decision == "approved" && view.declaration.is_none() {
        return Err(ApiError::bad("Declare an owner before approving the agent."));
    }
    let now = wall_clock();
    let days = request.valid_days.unwrap_or(365).clamp(1, 730);
    let expires = add_days(&now, days);
    let record = json!({"decision": request.decision, "notes": request.notes, "conditions": request.conditions,
        "capabilities": view.graph.iter().map(|c| c.id.clone()).collect::<Vec<_>>(),
        "capability_risks": view.graph.iter().map(|c| (c.id.clone(), c.risk())).collect::<serde_json::Map<_, _>>(),
        "graph_digest": view.digest,
        "required_profile": view.requirement.profile, "reviewed_by": c.principal_id, "reviewed_at": now, "expires_at": expires});
    let stored = record.clone();
    t.records
        .change(
            "reviews",
            "agent_reviewed",
            json!({"agent": key, "review": record}),
            &now,
            |items| {
                object(items).insert(key.clone(), stored.clone());
                Ok(())
            },
        )
        .await?;
    ok(record)
}

// ---- waivers ----

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WaiverBody {
    rule: String,
    agent: String,
    reason: String,
    days: u32,
}

pub(super) async fn waivers<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
) -> ApiResult {
    let c = caller(&t, &headers, "viewer")?;
    let now = wall_clock();
    let all = t.records.load("waivers").await?;
    let (_, agents) = crate::tenant_scope::agents(&t, &c).await;
    let list: Vec<Value> = crate::tenant_scope::waivers(all, &agents)
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .map(|mut w| {
            if w["status"] == "approved" && w["expires_at"].as_str().is_some_and(|e| e <= now.as_str()) {
                w["status"] = json!("expired");
            }
            w
        })
        .collect();
    ok(json!({"waivers": list}))
}

pub(super) async fn request_waiver<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    bytes: Bytes,
) -> ApiResult {
    let c = caller_any(&t, &headers, &["owner", "risk"])?;
    let w: WaiverBody = body(&bytes)?;
    crate::tenant_scope::require_agent(&t, &c, &w.agent).await?;
    if w.reason.trim().len() < 10 || !(1..=180).contains(&w.days) {
        return Err(ApiError::bad(
            "a reason (at least 10 characters) and 1 to 180 days are required",
        ));
    }
    let now = wall_clock();
    let id = crate::records::new_id();
    let record = json!({"id": id, "rule": w.rule, "agent": w.agent, "reason": w.reason, "days": w.days, "status": "requested",
        "requested_by": c.principal_id, "requested_at": now});
    let stored = record.clone();
    t.records
        .change(
            "waivers",
            "waiver_requested",
            json!({"waiver": record}),
            &now,
            |items| push_new(items, &stored),
        )
        .await?;
    Ok((StatusCode::CREATED, axum::Json(record)).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DecideBody {
    approve: bool,
    reason: String,
}

pub(super) async fn decide_waiver<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    bytes: Bytes,
) -> ApiResult {
    let c = caller(&t, &headers, "risk")?;
    let d: DecideBody = body(&bytes)?;
    if d.reason.trim().is_empty() {
        return Err(ApiError::bad("a reason is required"));
    }
    // A waiver of an agent outside the caller's scope answers as if it did not exist.
    let (_, agents) = crate::tenant_scope::agents(&t, &c).await;
    let waivers = crate::tenant_scope::waivers(t.records.load("waivers").await?, &agents);
    if !waivers
        .as_array()
        .is_some_and(|w| w.iter().any(|w| w["id"] == id.as_str()))
    {
        return Err(ApiError::not_found("waiver"));
    }
    let now = wall_clock();
    let by = c.principal_id.clone();
    let result = t
        .records
        .change(
            "waivers",
            "waiver_decided",
            json!({"id": id, "approve": d.approve, "reason": d.reason, "by": by}),
            &now,
            |items| {
                let w = array(items)
                    .iter_mut()
                    .find(|w| w["id"] == id.as_str())
                    .ok_or(RecordError::NotFound)?;
                if w["status"] != "requested" {
                    return Err(RecordError::Conflict("the waiver was already decided"));
                }
                if w["requested_by"] == by.as_str() {
                    return Err(RecordError::Forbidden(
                        "A waiver is decided by someone other than its requester.",
                    ));
                }
                w["status"] = json!(if d.approve { "approved" } else { "rejected" });
                w["decided_by"] = json!(by);
                w["decided_at"] = json!(now);
                w["decision_reason"] = json!(d.reason);
                if d.approve {
                    w["expires_at"] = json!(add_days(
                        &now,
                        u32::try_from(w["days"].as_u64().unwrap_or(30)).unwrap_or(30)
                    ));
                }
                Ok(w.clone())
            },
        )
        .await?;
    ok(result)
}

// ---- fleet kill switch ----

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FleetRevocation {
    /// `agent`, `capability`, `pack`, `adapter`, `principal`, `user` or `delegation`.
    kind: String,
    target: String,
    reason: String,
    /// Sources to act on; all that hold a control key when omitted.
    #[serde(default)]
    sources: Option<Vec<String>>,
}

/// Kinds the fleet kill switch acts on.
pub(crate) const FLEET_KINDS: [&str; 7] = [
    "agent",
    "capability",
    "pack",
    "adapter",
    "principal",
    "user",
    "delegation",
];

/// Checks a kill-switch change and picks the sources it acts on: those holding a
/// control key, narrowed to `only` when given.
pub(crate) fn revocation_targets<S, L>(
    t: &Tower<S, L>,
    kind: &str,
    target: &str,
    reason: &str,
    only: Option<&[String]>,
) -> Result<Vec<Arc<crate::source::Source>>, ApiError> {
    if !FLEET_KINDS.contains(&kind) || target.is_empty() || reason.trim().is_empty() {
        return Err(ApiError::bad(
            "kind (agent|capability|pack|adapter|principal|user|delegation), target and reason are required",
        ));
    }
    let targets: Vec<Arc<crate::source::Source>> = t
        .sources
        .active()
        .into_iter()
        .filter(|s| s.can_control() && only.is_none_or(|ids| ids.iter().any(|i| i == s.id())))
        .collect();
    if targets.is_empty() {
        return Err(ApiError::bad("No selected source holds a control key."));
    }
    Ok(targets)
}

/// Applies a revocation change on every source at once; one result per source. A
/// source that does not confirm is queued and retried (see
/// [`crate::revocation_outbox`]); its result says `"queued": true`.
pub(crate) async fn apply_revocation<S: DocumentStore, L: AppendLog>(
    t: &Tower<S, L>,
    targets: &[Arc<crate::source::Source>],
    revoke: bool,
    kind: &str,
    target: &str,
    reason: &str,
) -> Vec<Value> {
    let mut results = crate::revocation_outbox::deliver(targets, revoke, kind, target, reason).await;
    let store = t.records.store();
    if let Err(error) = crate::revocation_outbox::settle(
        store.as_ref(),
        &mut results,
        revoke,
        kind,
        target,
        reason,
        &wall_clock(),
    )
    .await
    {
        tracing::error!(%error, "could not queue kill-switch deliveries for retry");
    }
    results
}

async fn fleet_revocation<S: DocumentStore, L: AppendLog>(
    t: &Tower<S, L>,
    c: &Caller,
    bytes: &Bytes,
    revoke: bool,
) -> ApiResult {
    let r: FleetRevocation = body(bytes)?;
    let targets = revocation_targets(t, &r.kind, &r.target, &r.reason, r.sources.as_deref())?;
    let now = wall_clock();
    let reason = format!("{} (via Tower, {})", r.reason, c.principal_id);
    // Journalled before any runtime is touched, so an interrupted action is still on record.
    t.records
        .note(
            if revoke { "fleet_revoked" } else { "fleet_restored" },
            json!({"kind": r.kind, "target": r.target, "reason": r.reason, "by": c.principal_id,
                "sources": targets.iter().map(|s| s.id()).collect::<Vec<_>>()}),
            &now,
        )
        .await?;
    let results = apply_revocation(t, &targets, revoke, &r.kind, &r.target, &reason).await;
    ok(json!({"results": results}))
}

pub(super) async fn revoke<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    bytes: Bytes,
) -> ApiResult {
    let c = caller(&t, &headers, "operator")?;
    fleet_revocation(&t, &c, &bytes, true).await
}

pub(super) async fn restore<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    bytes: Bytes,
) -> ApiResult {
    let c = caller(&t, &headers, "operator")?;
    if t.config.governance.two_person_restore {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "two_person_required",
            "Restoring needs a second operator: request the restore on the Revocations page \
             (POST /api/revocations/restore-requests) and have another operator approve it.",
        ));
    }
    fleet_revocation(&t, &c, &bytes, false).await
}
