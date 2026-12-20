//! `GET /api/inbox` and `POST /api/inbox/{source}/{escalation_id}/resolve`: the open
//! escalations of every runtime in one queue, and their resolution from Tower.
//!
//! Each source is read concurrently with its own deadline; a source that cannot be
//! read is reported next to the items, never silently left out. Resolving records
//! what a person did with the hand-off on the runtime (it grants nothing there), with
//! separation of duties: whoever declared or owns the agent cannot close its
//! escalations. Tower journals the request before it touches the runtime, and the
//! runtime's answer after.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use contextos_store::{AppendLog, DocumentStore};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::api::{ApiError, ApiResult, Shared, body, caller, caller_any, ok};
use crate::collector::wall_clock;
use crate::inbox::{self, Filter};
use crate::source::{Source, SourceError};

/// How long one runtime may take to list its escalations.
const PER_SOURCE: Duration = Duration::from_secs(10);
/// Escalations read per runtime (the runtime's own maximum page).
const LIMIT: usize = 1000;
/// The runtime keeps reasons up to 1024 bytes, Tower's attribution included.
const MAX_REASON: usize = 900;

pub fn routes<S, L>() -> Router<Shared<S, L>>
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    Router::new()
        .route("/api/inbox", get(list::<S, L>))
        .route("/api/inbox/{source}/{escalation_id}/resolve", post(resolve::<S, L>))
        .route(
            "/api/inbox/{source}/{escalation_id}/recover-workload",
            post(recover::<S, L>),
        )
}

/// One source's open escalations, or why they could not be read.
async fn read(source: &Source) -> Result<Vec<Value>, String> {
    match tokio::time::timeout(PER_SOURCE, source.escalations(LIMIT)).await {
        Err(_) => Err(format!("no answer within {}s", PER_SOURCE.as_secs())),
        Ok(Err(e)) => Err(e.to_string()),
        Ok(Ok(body)) => body["escalations"]
            .as_array()
            .cloned()
            .ok_or_else(|| "unexpected response: no escalations".to_owned()),
    }
}

/// During key rotation the runtime can still have a usable intersection
/// while this Tower signs with a key added after the hold was opened.
fn check_signer(item: &mut Value, raw: &Value, journal: &Value) {
    let Some(pin) = raw["quarantine"]["recovery_requirements"].get("tower") else {
        return;
    };
    let Some(review) = item["workload_review"].as_object_mut() else {
        return;
    };
    let trusted = serde_json::from_value::<contextos_audit::incident::requirements::TowerRequirement>(pin.clone()).ok();
    let active = &journal["keys"][0];
    let matches = match (
        trusted,
        raw["escalation_id"].as_str(),
        active["kid"].as_str(),
        active["public_key"].as_str(),
    ) {
        (Some(pin), Some(id), Some(kid), Some(key)) => pin.permits_key(id, kid, key),
        _ => false,
    };
    review.insert("tower_required_at_open".into(), json!(true));
    if !matches || !review.get("tower_policy").is_some_and(Value::is_object) {
        review.insert("state".into(), json!("policy_mismatch"));
    }
}

#[cfg(test)]
#[test]
fn rotated_tower_must_still_have_an_opening_key() {
    use contextos_audit::incident::{provenance::ApprovalPolicy, requirements::RecoveryRequirements};
    let policy = ApprovalPolicy {
        source: "eu".into(),
        audience: "prod".into(),
        control_principal: "ops".into(),
        max_age_seconds: 60,
    };
    let pins = RecoveryRequirements::capture(
        "case",
        &["ops".to_owned()].into(),
        Some((&policy, &[("key".to_owned(), "original".to_owned())].into())),
    )
    .unwrap();
    let raw = json!({"escalation_id":"case","quarantine":{"recovery_requirements":pins}});
    for (key, state) in [("original", "review_required"), ("replacement", "policy_mismatch")] {
        let mut item = json!({"workload_review":{"state":"review_required","tower_policy":policy}});
        check_signer(&mut item, &raw, &json!({"keys":[{"kid":"key","public_key":key}]}));
        assert_eq!(item["workload_review"]["state"], state);
        assert_eq!(item["workload_review"]["tower_required_at_open"], true);
        assert!(!item.to_string().contains("key_sha256"));
    }
}

async fn list<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    Query(filter): Query<Filter>,
) -> ApiResult {
    let c = caller(&t, &headers, "viewer")?;
    let visible = crate::tenant_scope::visible(&t, &c);
    let sources: Vec<_> = t
        .sources
        .active()
        .into_iter()
        .filter(|s| visible.source(s.id()) && filter.source.as_deref().is_none_or(|id| id == s.id()))
        .collect();
    let listings = read_all(&sources).await;
    let declarations = t.records.load("declarations").await?;
    let now = wall_clock();
    let fleet = t.fleet.read().await;
    let mut items = Vec::new();
    let mut states = Vec::new();
    let mut recoveries = Vec::new();
    for (source, listing) in sources.iter().zip(listings) {
        if c.has("operator") || c.has("risk") {
            recoveries.extend(super::incidents::recent(&fleet, source.id(), &declarations, &filter));
        }
        let can_resolve = source.can_control();
        let state = match listing {
            Ok(raw) => {
                let truncated = raw.len() >= LIMIT;
                let mut open = 0;
                for r in &raw {
                    let mut item = inbox::item(source.id(), r, &fleet, &declarations, &now);
                    check_signer(&mut item, r, &t.journal_keys);
                    item["can_resolve"] = json!(can_resolve);
                    if filter.keeps(&item) {
                        open += 1;
                        items.push(item);
                    }
                }
                json!({"source": source.id(), "ok": true, "open": open, "truncated": truncated,
                    "can_resolve": can_resolve})
            }
            Err(error) => json!({"source": source.id(), "ok": false, "error": error, "can_resolve": can_resolve}),
        };
        states.push(state);
    }
    drop(fleet);
    inbox::sort(&mut items);
    recoveries.sort_by(|a, b| b["released_at"].as_str().cmp(&a["released_at"].as_str()));
    // Governance follow-ups are independent of runtime escalations. Preserve
    // those listings if endpoint records are temporarily unavailable.
    // Endpoint rollouts are organisation-wide work: not shown to a limited caller.
    let rollout = if visible.is_everything() {
        super::endpoint_rollouts::work::next(&t, &c, &filter).await
    } else {
        Ok(None)
    };
    ok(
        json!({"open": items.len(), "items": items, "sources": states, "at": now, "recoveries": recoveries,
        "rollout_unavailable":rollout.is_err(),"rollout":rollout.ok().flatten()}),
    )
}

/// Reads every source concurrently, results in the sources' order.
async fn read_all(sources: &[Arc<Source>]) -> Vec<Result<Vec<Value>, String>> {
    let mut set = tokio::task::JoinSet::new();
    for (i, s) in sources.iter().enumerate() {
        let s = s.clone();
        set.spawn(async move { (i, read(&s).await) });
    }
    let mut out: Vec<Result<Vec<Value>, String>> = sources.iter().map(|_| Err("not read".to_owned())).collect();
    while let Some(joined) = set.join_next().await {
        if let Ok((i, result)) = joined {
            out[i] = result;
        }
    }
    out
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResolveBody {
    /// `handled` or `dismissed`.
    resolution: String,
    reason: String,
}

fn runtime_error(e: &SourceError) -> ApiError {
    match e {
        SourceError::Refused { status: 404, .. } => ApiError::not_found("open escalation"),
        SourceError::Refused { status: 409, code, .. } => ApiError::new(
            StatusCode::CONFLICT,
            "conflict",
            format!("Runtime refused the change ({code}). Refresh the inbox and check current evidence."),
        ),
        SourceError::Refused { status: 403, code, .. } if code == "recovery_policy_mismatch" => ApiError::forbidden(
            "The active recovery policy does not satisfy the original hold. Check configuration on every replica.",
        ),
        SourceError::Refused { status: 403, code, .. } if code.starts_with("tower_approval_") => ApiError::forbidden(
            "The runtime refused Tower approval. Check the journal key, source, control identity and clocks, then review again.",
        ),
        SourceError::Refused { status: 403, .. } => {
            ApiError::forbidden("The runtime requires an independent authorized reviewer.")
        }
        _ => ApiError::new(StatusCode::BAD_GATEWAY, "runtime", e.to_string()),
    }
}

async fn resolve<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    Path((source_id, escalation_id)): Path<(String, String)>,
    bytes: Bytes,
) -> ApiResult {
    let c = caller_any(&t, &headers, &["risk", "operator"])?;
    crate::tenant_scope::require_source(&t, &c, &source_id).map_err(|_| ApiError::not_found("open escalation"))?;
    let r: ResolveBody = body(&bytes)?;
    if !matches!(r.resolution.as_str(), "handled" | "dismissed")
        || r.reason.trim().is_empty()
        || r.reason.len() > MAX_REASON
    {
        return Err(ApiError::bad(format!(
            "resolution (handled|dismissed) and a reason of up to {MAX_REASON} bytes are required"
        )));
    }
    review(t, c, source_id, escalation_id, r, None).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Recovery {
    reason: String,
    expected_revision: u64,
    executor_generation: u64,
    expected_tower_policy: Option<contextos_audit::incident::provenance::ApprovalPolicy>,
    expected_statement_sha256: Option<String>,
}

async fn recover<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    Path((source_id, escalation_id)): Path<(String, String)>,
    bytes: Bytes,
) -> ApiResult {
    let c = caller(&t, &headers, "operator")?;
    let r: Recovery = body(&bytes)?;
    if r.reason.trim().is_empty() || r.reason.len() > MAX_REASON {
        return Err(ApiError::bad("Provide a review reason up to 900 bytes."));
    }
    review(
        t,
        c,
        source_id,
        escalation_id,
        ResolveBody {
            reason: r.reason.clone(),
            resolution: "recover_workload".into(),
        },
        Some(r),
    )
    .await
}

async fn review<S: DocumentStore, L: AppendLog>(
    t: Shared<S, L>,
    c: crate::api::Caller,
    source_id: String,
    escalation_id: String,
    r: ResolveBody,
    recovery: Option<Recovery>,
) -> ApiResult {
    let source = t.sources.get(&source_id).ok_or_else(|| ApiError::not_found("source"))?;
    if !source.can_control() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "no_control_key",
            "Tower holds no control key for this runtime, so its escalations are read-only here.",
        ));
    }
    // The item is taken from the runtime, never from the request, so attribution and
    // separation of duties rest on the runtime's record of the run.
    let open = read(&source)
        .await
        .map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, "runtime", e))?;
    let raw = open
        .iter()
        .find(|e| e["escalation_id"] == escalation_id.as_str())
        .ok_or_else(|| ApiError::not_found("open escalation"))?;
    let declarations = t.records.load("declarations").await?;
    let now = wall_clock();
    let mut item = inbox::item(&source_id, raw, &*t.fleet.read().await, &declarations, &now);
    check_signer(&mut item, raw, &t.journal_keys);
    if recovery.is_some() && item["workload_review"]["state"] == "policy_mismatch" {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "recovery_policy_mismatch",
            "The current recovery policy or signing key is incompatible with this hold. Check the original incident and active configuration.",
        ));
    }
    let Some(agent) = item["agent"].as_str() else {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "agent_unattributed",
            "Tower has not attributed this escalation to an agent from the verified audit chain (its \
             escalation_opened entry is not yet collected, or its run is no longer indexed), so separation of \
             duties cannot be checked. Resolve it on the runtime.",
        ));
    };
    if inbox::accountable(&declarations[agent]).contains(&c.principal_id) {
        return Err(ApiError::forbidden(
            "Whoever declared or owns the agent cannot resolve its escalations.",
        ));
    }
    if let Some(review) = &recovery {
        let observed = &item["workload_review"];
        if item["kind"] != "workload_quarantine"
            || observed["state"] != "review_required"
            || observed["revision"] != review.expected_revision
            || observed["executor_generation"] != review.executor_generation
            || observed["tower_policy"] != json!(review.expected_tower_policy)
            || raw["workload_review"]["tower_policy"] != observed["tower_policy"]
            || review
                .expected_tower_policy
                .as_ref()
                .is_some_and(|p| p.source != source_id || review.expected_statement_sha256.is_none())
            || review
                .expected_statement_sha256
                .as_ref()
                .is_some_and(|hash| observed["statement_sha256"] != *hash)
        {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "workload_review_changed",
                "Refresh the inbox and review the current workload measurement.",
            ));
        }
    }
    let mut journal = json!({"source": source_id, "escalation_id": escalation_id, "run_id": item["run_id"],
        "agent": item["agent"], "capability_id": item["capability_id"], "resolution": r.resolution,
        "reason": r.reason, "by": c.principal_id,"workload_review":item["workload_review"]});
    if recovery.is_some() {
        journal["reviewer_role"] = json!(if c.has("admin") { "admin" } else { "operator" });
        journal["owner"] = declarations[agent]["owner"].clone();
        journal["declared_by"] = declarations[agent]["declared_by"].clone();
        journal["tenant_id"] = raw["tenant_id"].clone();
        journal["agent_id"] = raw["agent_id"].clone();
    }
    // The gateway signs the reference to the exact request, even if two
    // operators review the same measurement at the same time.
    let request = t
        .records
        .note_entry("escalation_resolution_requested", journal.clone(), &wall_clock())
        .await?;
    let reason = format!("{} (via Tower, {})", r.reason.trim(), c.principal_id);
    let outcome = if let Some(review) = &recovery {
        source
            .recover_workload(
                &escalation_id,
                review.expected_revision,
                review.executor_generation,
                &reason,
                &request,
            )
            .await
    } else {
        source.resolve_escalation(&escalation_id, &r.resolution, &reason).await
    };
    let mut result = journal;
    if recovery.is_some() {
        result["tower_review"] = json!(contextos_audit::incident::provenance::RecordRef::from(&request));
        if let Ok(receipt) = &outcome {
            result["release_record"] = receipt["release_record"].clone();
        }
    }
    match &outcome {
        Ok(_) => result["ok"] = json!(true),
        Err(e) => {
            result["ok"] = json!(false);
            result["error"] = json!(e.to_string());
        }
    }
    t.records
        .note("escalation_resolution_result", result, &wall_clock())
        .await?;
    let resolved = outcome.map_err(|e| runtime_error(&e))?;
    ok(json!({"source": source_id, "escalation": resolved}))
}
