//! Reviewed changes to the default endpoint policy. Only an explicit operator
//! action advances exposure. Every transition, including its assignment changes,
//! commits in the endpoint registry with one signed journal outbox entry.

pub(super) mod health;
mod plan;
mod transition;
pub(super) mod work;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use contextos_contract::canonical::{COLLECTION_MAX_BYTES, COLLECTION_MAX_VALUES, storage_collection_size};
use contextos_store::{AppendLog, DocumentStore};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::device_rows::lend;
use super::endpoint_policies::map;
use super::endpoints::{COLLECTION, registry, registry_items, unix_now};
use crate::api::{ApiError, ApiResult, Shared, body, caller, ok};
use crate::collector::wall_clock;
use crate::config::EndpointsConfig;
use crate::records::{RecordError as Error, new_id};
use plan::{Plan, changes, impact};

const HISTORY: usize = 50;

pub(super) fn routes<S: DocumentStore + 'static, L: AppendLog + 'static>() -> Router<Shared<S, L>> {
    Router::new()
        .route("/api/endpoints/rollouts", get(list::<S, L>).post(request::<S, L>))
        .route("/api/endpoints/rollouts/preview", post(preview::<S, L>))
        .route("/api/endpoints/rollouts/targets", get(targets::<S, L>))
        .route("/api/endpoints/rollouts/{id}", get(detail::<S, L>))
        .route("/api/endpoints/rollouts/{id}/{action}", post(act::<S, L>))
}

pub(super) fn direct_allowed(cfg: &EndpointsConfig) -> Result<(), ApiError> {
    if cfg.require_rollout {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "rollout_required",
            "This fleet requires a reviewed rollout. Use a fleet enrollment token for new devices.",
        ));
    }
    Ok(())
}

pub(super) fn idle(items: &Value) -> Result<(), Error> {
    if !items["open_rollout"].is_null() {
        return Err(Error::Conflict("finish the open rollout before changing assignments"));
    }
    Ok(())
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Stage {
    Pending,
    Approved,
    Pilot,
    Promoted,
    Rejected,
    Cancelled,
    RolledBack,
}

#[derive(Deserialize, Serialize)]
struct Rollout {
    id: String,
    plan: Plan,
    plan_digest: String,
    ticket: String,
    by: String,
    state: Stage,
    history: Vec<Value>,
    /// Last gate snapshot, retained after promotion or withdrawal.
    gate: Option<Value>,
}

fn read(items: &Value, id: &str) -> Result<Rollout, Error> {
    let raw = items["rollouts"].get(id).ok_or(Error::NotFound)?;
    serde_json::from_value(raw.clone()).map_err(|_| Error::Conflict("unreadable rollout"))
}

fn note(value: &str) -> Result<&str, ApiError> {
    let trimmed = value.trim();
    if !(5..=1024).contains(&trimmed.len()) {
        return Err(ApiError::bad("give a reason of 5 to 1024 bytes"));
    }
    Ok(trimmed)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Preview {
    digest: String,
    pilot: Vec<String>,
}

async fn preview<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    bytes: Bytes,
) -> ApiResult {
    caller(&t, &headers, "viewer")?;
    let input: Preview = body(&bytes)?;
    let items = registry(&t).await?;
    let plan = Plan::build(&items, &t.config.endpoints, &input.digest, input.pilot, unix_now())?;
    ok(
        json!({"plan":plan,"plan_digest":plan.fingerprint()?,"changes":changes(&items,&plan),
        "impact":impact(&items)}),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Proposal {
    digest: String,
    pilot: Vec<String>,
    plan_digest: String,
    ticket: String,
    note: String,
}

async fn request<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    bytes: Bytes,
) -> ApiResult {
    let by = caller(&t, &headers, "operator")?.principal_id;
    let input: Proposal = body(&bytes)?;
    let ticket = input.ticket.trim();
    if ticket.is_empty() || ticket.len() > 128 || ticket.chars().any(char::is_control) {
        return Err(ApiError::bad("a change reference up to 128 bytes is required"));
    }
    let why = note(&input.note)?;
    let snapshot = registry(&t).await?;
    idle(&snapshot)?;
    let plan = Plan::build(&snapshot, &t.config.endpoints, &input.digest, input.pilot, unix_now())?;
    let plan_digest = plan.fingerprint()?;
    if plan_digest != input.plan_digest {
        return Err(Error::Conflict("the rollout changed, preview it again").into());
    }
    let id = new_id();
    let at = wall_clock();
    let entry = json!({"action":"request","by":by,"at":at,"note":why,"state":Stage::Pending,
        "impact":impact(&snapshot)});
    let journaled = json!({"rollout_id":id,"plan":plan,"plan_digest":plan_digest,"ticket":ticket,
        "by":by,"note":why,"impact":entry["impact"]});
    let record = Rollout {
        id: id.clone(),
        plan,
        plan_digest,
        ticket: ticket.to_owned(),
        by,
        state: Stage::Pending,
        history: vec![entry],
        gate: None,
    };
    t.records
        .change(COLLECTION, "endpoint_rollout_requested", journaled, &at, |items| {
            idle(items)?;
            lend(items, &snapshot["devices"], |items| {
                record.plan.check_scope(items, false)
            })?;
            // Keep a bounded working set. The signed journal retains the full history.
            let current = items["policy"]["rollout_id"].as_str().map(str::to_owned);
            let records = map(items, "rollouts");
            if records.len() >= HISTORY
                && let Some(old) = records
                    .keys()
                    .filter(|k| Some(k.as_str()) != current.as_deref())
                    .min()
                    .cloned()
            {
                records.remove(&old);
            }
            records.insert(id.clone(), json!(record));
            items["open_rollout"] = json!(id);
            Ok(())
        })
        .await?;
    ok(json!(record))
}

async fn list<S: DocumentStore, L: AppendLog>(State(t): State<Shared<S, L>>, headers: HeaderMap) -> ApiResult {
    caller(&t, &headers, "viewer")?;
    let items = registry(&t).await?;
    let (bytes, values) = storage_collection_size(&registry_items(&t).await?)
        .map_err(contextos_store::StoreError::from)
        .map_err(Error::from)?;
    let mut rows: Vec<Value> = items["rollouts"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(_, r)| {
            json!({"id":r["id"],"state":r["state"],"ticket":r["ticket"],"by":r["by"],
            "digest":r["plan"]["digest"],"last":r["history"].as_array().and_then(|h|h.last())})
        })
        .collect();
    rows.sort_by(|a, b| b["id"].as_str().cmp(&a["id"].as_str()));
    let now = unix_now();
    let releases: Vec<_> = items["releases"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(digest, r)| {
            let b = &r["bundle"];
            json!({"digest":digest,"policy_id":b["policy"]["id"],"mode":b["policy"]["mode"],
            "suspended":b["suspended"],"expired":b["valid_until"].as_u64().is_none_or(|v|v<=now)})
        })
        .collect();
    ok(
        json!({"rollouts":rows,"open_rollout":items["open_rollout"],"impact":impact(&items),
        "registry":{"item_bytes":bytes,"max_bytes":COLLECTION_MAX_BYTES,"item_values":values,"max_values":COLLECTION_MAX_VALUES},
        "releases":releases,"max_pilot":plan::MAX_PILOT,"require_rollout":t.config.endpoints.require_rollout}),
    )
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Filter {
    q: String,
    pending: bool,
    offset: usize,
}

/// Bounded lookup for pilot selection and follow-up. The registry already
/// records changes in applied bundle, so no per-device status reads are needed.
async fn targets<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    Query(filter): Query<Filter>,
) -> ApiResult {
    caller(&t, &headers, "viewer")?;
    if filter.q.len() > 256 {
        return Err(ApiError::bad("search up to 256 bytes"));
    }
    let items = registry(&t).await?;
    let q = filter.q.trim().to_lowercase();
    let mut matches = Vec::new();
    for (id, d) in items["devices"].as_object().into_iter().flatten() {
        if d["revoked"].is_object() || items["device_policies"][id].is_string() {
            continue;
        }
        let applied = items["policy"]["digest"].is_string() && d["applied_bundle"] == items["policy"]["digest"];
        if filter.pending && applied {
            continue;
        }
        if q.is_empty()
            || id.contains(&q)
            || ["hostname", "os", "enrollment_id"]
                .iter()
                .any(|key| d[*key].as_str().is_some_and(|v| v.to_lowercase().contains(&q)))
        {
            matches.push((id, d, applied));
        }
    }
    matches.sort_unstable_by_key(|(id, _, _)| *id);
    let total = matches.len();
    let devices: Vec<_> = matches
        .into_iter()
        .skip(filter.offset)
        .take(50)
        .map(|(id, d, applied)| {
            json!({"id":id,"hostname":d["hostname"],"os":d["os"],"applied":applied,"coverage":d["coverage"]})
        })
        .collect();
    ok(json!({"total":total,"devices":devices}))
}

async fn detail<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult {
    caller(&t, &headers, "viewer")?;
    let items = registry(&t).await?;
    let mut rollout = read(&items, &id)?;
    let now = unix_now();
    let gate = if rollout.state == Stage::Pilot {
        Some(health::gate(&items, &rollout.plan, now))
    } else {
        rollout.gate.take()
    };
    let rollback = transition::rollback_allowed(&items, &rollout, &t.config.endpoints, now).is_ok();
    let problem = matches!(rollout.state, Stage::Pending | Stage::Approved | Stage::Pilot)
        .then(|| transition::check_forward(&items, &rollout, &t.config.endpoints, now).err())
        .flatten()
        .map(|e| e.to_string());
    ok(
        json!({"rollout":rollout,"changes":changes(&items,&rollout.plan),"impact":impact(&items),
        "gate":gate,"can_rollback":rollback,"blocked":problem}),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    state: Stage,
    note: String,
}

async fn act<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    Path((id, action)): Path<(String, String)>,
    bytes: Bytes,
) -> ApiResult {
    let (role, kind) = match action.as_str() {
        "approve" => ("risk", "endpoint_rollout_approved"),
        "reject" => ("risk", "endpoint_rollout_rejected"),
        "cancel" => ("operator", "endpoint_rollout_cancelled"),
        "start" => ("operator", "endpoint_rollout_started"),
        "promote" => ("operator", "endpoint_rollout_promoted"),
        "rollback" => ("operator", "endpoint_rollout_rolled_back"),
        _ => return Err(ApiError::not_found("rollout action")),
    };
    let by = caller(&t, &headers, role)?.principal_id;
    let decision: Decision = body(&bytes)?;
    let why = note(&decision.note)?;
    let snapshot = registry(&t).await?;
    let mut r = read(&snapshot, &id)?;
    if r.state != decision.state {
        return Err(Error::Conflict("this rollout changed, refresh before acting").into());
    }
    if role == "risk" && !r.independent(&by) {
        return Err(ApiError::forbidden(
            "The reviewer must be independent of both requester and uploader.",
        ));
    }
    let next = transition::next(&r, &action)?;
    // A newer status can already be durable while its registry change is still
    // being journaled. Never promote on the older observation in that window.
    if next == Stage::Promoted && r.state == Stage::Pilot {
        for device in &r.plan.pilot {
            let status = t.records.status(&format!("endpoint/{device}")).await?;
            if status.is_none_or(|(_, v)| v["report"]["sequence"] != snapshot["rollout_reports"][device]["sequence"]) {
                return Err(Error::Conflict("missing or newer pilot report, wait for the next update").into());
            }
        }
    }
    let at = wall_clock();
    let observed = if r.state == Stage::Pilot {
        Some(health::gate(&snapshot, &r.plan, unix_now()))
    } else {
        None
    };
    let entry = json!({"action":action,"by":by,"at":at,"note":why,"state":next,"impact":impact(&snapshot)});
    let journaled = json!({"rollout_id":id,"by":by,"note":why,"ticket":r.ticket,"plan_digest":r.plan_digest,
        "digest":r.plan.digest,"previous":r.plan.previous,"state":next,"gate":observed,"impact":entry["impact"]});
    if observed.is_some() {
        r.gate = observed;
    }
    r.history.push(entry);
    let result = t
        .records
        .change(COLLECTION, kind, journaled, &at, |items| {
            if items["rollouts"][&id] != snapshot["rollouts"][&id] {
                return Err(Error::Conflict("rollout changed concurrently"));
            }
            lend(items, &snapshot["devices"], |items| {
                transition::apply(items, &t.config.endpoints, &r, next, &by, &at, why)
            })?;
            let mut updated = json!(r);
            updated["state"] = json!(next);
            items["rollouts"][&id] = updated.clone();
            Ok(updated)
        })
        .await?;
    ok(result)
}
