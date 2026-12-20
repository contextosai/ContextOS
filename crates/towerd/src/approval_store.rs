//! Approval requests in Tower's store.
//!
//! Each request is one document (`approval_request/{id}`): the run, the exact action
//! binding, its digest and the route that decides it, written once when the runtime
//! asks. Its state lives in the journaled `approval_requests` collection: opened, then
//! approved or denied by one person, first decision wins. Decision material is built
//! from the two when the runtime looks it up, so nothing is written twice.

use contextos_store::{DocKey, DocKind, DocumentStore, StoreError};
use serde_json::{Value, json};

use crate::Tower;
use crate::api::ApiError;
use crate::approval_service::{ApprovalServiceConfig, Decided, eligibility, request_id};
use crate::records::{NAMESPACE, RecordError, object};

pub const COLLECTION: &str = "approval_requests";
/// Requests tracked at once; decided ones are dropped after [`KEEP_MICROS`].
pub const MAX_TRACKED: usize = 600;
const KEEP_MICROS: i64 = 30 * 86_400_000_000;

fn key(id: &str) -> DocKey {
    DocKey::new(NAMESPACE, DocKind::Governance, format!("approval_request/{id}"))
}

pub fn now_micros() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_micros()).unwrap_or(i64::MAX))
}

fn at(micros: i64) -> String {
    contextos_contract::validation::format_unix_micros(micros)
}

/// The stored request document.
pub async fn request<S: DocumentStore, L: contextos_store::AppendLog>(
    t: &Tower<S, L>,
    id: &str,
) -> Result<Option<Value>, ApiError> {
    Ok(t.records
        .store()
        .get(&key(id))
        .await
        .map_err(RecordError::from)?
        .map(|v| v.body))
}

/// Opens (or finds) the request for one action a runtime asks about.
pub async fn open<S, L>(
    t: &Tower<S, L>,
    config: &ApprovalServiceConfig,
    source: &str,
    run: &Value,
    binding: &Value,
    action_digest: &str,
) -> Result<String, ApiError>
where
    S: DocumentStore,
    L: contextos_store::AppendLog,
{
    let id = request_id(action_digest).ok_or_else(|| ApiError::bad("action_digest is not a sha256 digest"))?;
    if contextos_kernel::authorization::digest_action_binding(binding)
        .ok()
        .as_deref()
        != Some(action_digest)
    {
        return Err(ApiError::bad("the binding does not match action_digest"));
    }
    let tenant = binding["tenant_id"].as_str().unwrap_or_default();
    if run["tenant_id"].as_str() != Some(tenant) || run["actor"]["principal_id"].as_str().is_none() {
        return Err(ApiError::bad("the run must name the binding's tenant and an actor"));
    }
    let capability = binding["capability_id"].as_str().unwrap_or_default();
    let route = config.route(source, capability).ok_or_else(|| {
        ApiError::new(
            axum::http::StatusCode::UNPROCESSABLE_ENTITY,
            "unrouted",
            format!("No approval route covers {capability} on {source}."),
        )
    })?;
    let now = now_micros();
    let doc = json!({"id": id, "source": source, "action_digest": action_digest, "run": run, "binding": binding,
        "route": route, "opened_us": now, "opened_at": at(now), "expires_at": at(now + config.ttl_micros())});
    let doc = match t.records.store().create(&key(&id), &doc).await {
        Ok(created) => created.body,
        Err(StoreError::Conflict { .. }) => request(t, &id).await?.ok_or_else(|| ApiError::not_found("request"))?,
        Err(e) => return Err(RecordError::from(e).into()),
    };
    if doc["source"] != source || doc["action_digest"] != action_digest {
        return Err(ApiError::forbidden("This request belongs to another runtime."));
    }
    if t.records.load(COLLECTION).await?.get(&id).is_some() {
        return Ok(id);
    }
    let tier_minutes: Vec<u64> = route.tiers.iter().map(|t| t.after_minutes).collect();
    let entry = json!({"source": source, "tenant": tenant, "capability": capability, "route": route.id,
        "notify": route.notify, "tier_minutes": tier_minutes,
        "requester": run["actor"]["principal_id"], "opened_us": doc["opened_us"], "opened_at": doc["opened_at"],
        "expires_at": doc["expires_at"], "status": "open"});
    let payload = json!({"id": id, "source": source, "tenant": tenant, "capability": capability,
        "route": route.id, "requester": run["actor"]["principal_id"]});
    let opened = t
        .records
        .change(COLLECTION, "approval_requested", payload, &at(now), |items| {
            let map = object(items);
            if map.contains_key(&id) {
                return Err(RecordError::Conflict("already open"));
            }
            map.retain(|_, e| {
                let since = e["decided_us"].as_i64().or(e["opened_us"].as_i64()).unwrap_or(0);
                // An open request is kept until well after it expires.
                let window = if e["status"] == "open" {
                    config.ttl_micros() + KEEP_MICROS
                } else {
                    KEEP_MICROS
                };
                since + window > now
            });
            if map.len() >= MAX_TRACKED {
                return Err(RecordError::Invalid(format!(
                    "{MAX_TRACKED} approval requests are already tracked; decide open ones first"
                )));
            }
            map.insert(id.clone(), entry.clone());
            Ok(())
        })
        .await;
    match opened {
        Ok(()) | Err(RecordError::Conflict("already open")) => Ok(id),
        Err(RecordError::Invalid(m)) => Err(ApiError::new(
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "approvals_full",
            m,
        )),
        Err(e) => Err(e.into()),
    }
}

/// The decision on request `id`, if there is one.
pub fn decided(entry: &Value) -> Option<Decided> {
    matches!(entry["status"].as_str(), Some("approved" | "denied"))
        .then(|| serde_json::from_value(entry["decision"].clone()).ok())
        .flatten()
}

/// Records one person's decision; the first decision wins.
pub async fn decide<S, L>(
    t: &Tower<S, L>,
    id: &str,
    decided: &Decided,
    reason: &str,
    channel: &str,
) -> Result<Value, ApiError>
where
    S: DocumentStore,
    L: contextos_store::AppendLog,
{
    let now = now_micros();
    let payload = json!({"id": id, "decision": decided.decision, "approver": decided.approver,
        "on_behalf_of": decided.on_behalf_of, "reason": reason, "channel": channel});
    let entry = t
        .records
        .change(COLLECTION, "approval_decided", payload, &decided.decided_at, |items| {
            let entry = object(items).get_mut(id).ok_or(RecordError::NotFound)?;
            if entry["status"] != "open" {
                return Err(RecordError::Conflict("the request is already decided"));
            }
            let expired = entry["expires_at"].as_str().is_none_or(|e| {
                contextos_contract::validation::compare_contract_times(e, &decided.decided_at)
                    != Some(std::cmp::Ordering::Greater)
            });
            if expired {
                return Err(RecordError::Conflict("the request has expired"));
            }
            entry["status"] = json!(decided.decision);
            entry["decision"] = json!(decided);
            entry["decided_us"] = json!(now);
            entry["reason"] = json!(reason);
            entry["channel"] = json!(channel);
            Ok(entry.clone())
        })
        .await?;
    Ok(entry)
}

/// Records `principal`'s decision on request `id`, if they may decide it now: an
/// approver of a tier reached, or the delegate of one, and not the requester.
pub async fn decide_as<S, L>(
    t: &Tower<S, L>,
    config: &ApprovalServiceConfig,
    id: &str,
    principal: &str,
    decision: &str,
    reason: &str,
    channel: &str,
) -> Result<Value, ApiError>
where
    S: DocumentStore,
    L: contextos_store::AppendLog,
{
    let stored = request(t, id)
        .await?
        .ok_or_else(|| ApiError::not_found("approval request"))?;
    let now_us = now_micros();
    let Some(as_whom) = eligibility(config, &stored, principal, now_us).1 else {
        return Err(ApiError::forbidden(
            "You are not an approver for this request yet, or you started the run.",
        ));
    };
    let decided = Decided {
        decision: decision.to_owned(),
        approver: principal.to_owned(),
        on_behalf_of: (as_whom != principal).then_some(as_whom),
        decided_at: at(now_us),
    };
    decide(t, id, &decided, reason, channel).await
}
