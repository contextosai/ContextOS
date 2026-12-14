//! Coding-agent endpoints: enrollment, signed reports, policy distribution and
//! acknowledgement (see `docs/design/coding-agents.md`).
//!
//! | Route | Role | Purpose |
//! |---|---|---|
//! | `GET /api/endpoints` | viewer | every enrolled endpoint with its coverage, policy acknowledgement and health, and fleet totals |
//! | `POST /api/endpoints/enrollments` | operator | issue an enrollment token (shown once) |
//! | `POST /api/endpoints/enroll` | the enrollment token, in a body signed by the device key | register a device |
//! | `POST /api/endpoints/report` | a body signed by an enrolled device key | report coverage, policy and health; answered with the assigned bundle when not yet applied |
//! | `PUT /api/endpoints/policy` | operator | upload a signed policy bundle and publish it to the fleet in one step |
//! | `GET /api/endpoints/{id}` | viewer | one device as listed, with each agent integration's status from its latest report |
//! | `POST /api/endpoints/{id}/revoke` | operator | refuse a device's reports from now on |
//!
//! Drafts, releases and per-device assignment are in `endpoint_policies`.
//!
//! The registry (enrollment tokens, devices, releases, assignments) is the `endpoints`
//! record collection, so every enrollment, assignment and revocation is journaled.
//! Reports are telemetry: each device's latest is a status document, written by
//! compare-and-swap on its sequence number, and only the state changes they reveal
//! (coverage, the acknowledged bundle) are journaled. Tower never signs policy: it
//! assigns a bundle only if it verifies under `[endpoints] policy_keys`, and the
//! endpoint verifies it again under its own trust file.

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post, put};
use contextos_endpoint::bundle::Bundle;
use contextos_endpoint::fleet::{self, ENROLL_SCHEMA, Enrollment, REPORT_SCHEMA, Report, Signed};
use contextos_store::{AppendLog, DocumentStore};
use serde::Deserialize;
use serde_json::{Value, json};

use super::endpoints_view::{Device, coverage_of, summarize};
use crate::api::{ApiError, ApiResult, Shared, body, caller, ok};
use crate::collector::wall_clock;
use crate::records::{RecordError, new_id, object};

pub(crate) const COLLECTION: &str = "endpoints";
/// How long an enrollment token is valid by default, and at most.
const TOKEN_HOURS: u64 = 24;
const TOKEN_HOURS_MAX: u64 = 24 * 30;
/// Devices one token may enroll, at most.
const TOKEN_USES_MAX: u64 = 1000;

pub fn routes<S, L>() -> Router<Shared<S, L>>
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    Router::new()
        .route("/api/endpoints", get(list::<S, L>))
        .route("/api/endpoints/enrollments", post(issue::<S, L>))
        .route("/api/endpoints/enroll", post(enroll::<S, L>))
        .route("/api/endpoints/report", post(report::<S, L>))
        .route("/api/endpoints/policy", put(assign::<S, L>))
        .route("/api/endpoints/{id}", get(one::<S, L>))
        .route("/api/endpoints/{id}/revoke", post(revoke::<S, L>))
}

pub(crate) fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn unauthorized(message: &str) -> ApiError {
    ApiError::new(StatusCode::UNAUTHORIZED, "unauthorized", message)
}

fn token_digest(token: &str) -> String {
    contextos_contract::canonical::sha256_text(token)
}

pub(crate) async fn registry<S: DocumentStore, L: AppendLog>(t: &crate::Tower<S, L>) -> Result<Value, ApiError> {
    let items = t.records.load(COLLECTION).await?;
    Ok(if items.is_object() { items } else { json!({}) })
}

fn devices(items: &mut Value) -> &mut serde_json::Map<String, Value> {
    let o = object(items);
    if !o.get("devices").is_some_and(Value::is_object) {
        o.insert("devices".into(), json!({}));
    }
    o["devices"].as_object_mut().expect("just set")
}

fn enrollments(items: &mut Value) -> &mut serde_json::Map<String, Value> {
    let o = object(items);
    if !o.get("enrollments").is_some_and(Value::is_object) {
        o.insert("enrollments".into(), json!({}));
    }
    o["enrollments"].as_object_mut().expect("just set")
}

/// The bundle `device_id` should apply: a release assigned to it, or the fleet's.
pub(crate) fn assigned_for(items: &Value, device_id: &str) -> Option<(String, Bundle)> {
    let own = items["device_policies"][device_id].as_str();
    let p = own.map_or(&items["policy"], |digest| &items["releases"][digest]);
    let bundle = serde_json::from_value(p["bundle"].clone()).ok()?;
    Some((p["digest"].as_str()?.to_owned(), bundle))
}

/// Tower's answer: the assigned bundle unless the device already applied it.
fn answer<S, L>(t: &crate::Tower<S, L>, items: &Value, device_id: &str, applied: Option<&str>) -> Value {
    let policy = assigned_for(items, device_id).filter(|(digest, _)| applied != Some(digest.as_str()));
    json!({"device_id": device_id, "policy": policy.map(|(_, b)| b), "policy_keys": t.config.endpoints.policy_keys})
}

async fn one<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult {
    caller(&t, &headers, "viewer")?;
    let mut items = registry(&t).await?;
    let record = devices(&mut items)
        .get(&id)
        .cloned()
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "No device with this id."))?;
    let latest = t.records.status(&format!("endpoint/{id}")).await?.map(|(_, b)| b);
    let integrations = latest
        .as_ref()
        .map_or_else(|| json!([]), |l| l["report"]["integrations"].clone());
    let stale_after = t.config.endpoints.stale_after_minutes.saturating_mul(60);
    let (rows, _) = summarize(
        &[Device::new(id, record, latest)],
        &|d| assigned_for(&items, d).map(|(digest, _)| digest),
        unix_now(),
        stale_after,
    );
    ok(json!({"device": rows[0], "integrations": integrations}))
}

async fn list<S: DocumentStore, L: AppendLog>(State(t): State<Shared<S, L>>, headers: HeaderMap) -> ApiResult {
    caller(&t, &headers, "viewer")?;
    let mut items = registry(&t).await?;
    let now = unix_now();
    let mut rows = Vec::new();
    for (id, record) in devices(&mut items).clone() {
        let latest = t.records.status(&format!("endpoint/{id}")).await?.map(|(_, b)| b);
        rows.push(Device::new(id, record, latest));
    }
    let stale_after = t.config.endpoints.stale_after_minutes.saturating_mul(60);
    let (devices, totals) = summarize(
        &rows,
        &|d| assigned_for(&items, d).map(|(digest, _)| digest),
        now,
        stale_after,
    );
    let open: Vec<Value> = enrollments(&mut items)
        .iter()
        .filter(|(_, e)| e["expires_at_secs"].as_u64().is_some_and(|x| x > now) && e["uses_left"].as_u64() > Some(0))
        .map(|(id, e)| {
            json!({"id": id, "note": e["note"], "issued_by": e["issued_by"], "expires_at": e["expires_at"],
                "uses_left": e["uses_left"]})
        })
        .collect();
    let policy = items["policy"].as_object().map(|p| {
        json!({"digest": p["digest"], "policy_id": p["bundle"]["policy"]["id"], "issuer": p["bundle"]["issuer"],
            "valid_until": p["bundle"]["valid_until"], "suspended": p["bundle"]["suspended"],
            "expired": p["bundle"]["valid_until"].as_u64().is_some_and(|v| v < now),
            "assigned_by": p["assigned_by"], "assigned_at": p["assigned_at"]})
    });
    ok(
        json!({"devices": devices, "totals": totals, "policy": policy, "enrollments": open,
        "policy_keys": t.config.endpoints.policy_keys.iter().map(|k| &k.kid).collect::<Vec<_>>()}),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IssueBody {
    /// Who or what the token is for, e.g. a team or an MDM rollout.
    note: String,
    #[serde(default)]
    hours: Option<u64>,
    #[serde(default)]
    uses: Option<u64>,
}

async fn issue<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    bytes: Bytes,
) -> ApiResult {
    let c = caller(&t, &headers, "operator")?;
    let b: IssueBody = body(&bytes)?;
    if b.note.trim().len() < 3 {
        return Err(ApiError::bad(
            "a note (at least 3 characters) says who the token is for",
        ));
    }
    let hours = b.hours.unwrap_or(TOKEN_HOURS);
    let uses = b.uses.unwrap_or(1);
    if !(1..=TOKEN_HOURS_MAX).contains(&hours) || !(1..=TOKEN_USES_MAX).contains(&uses) {
        return Err(ApiError::bad(format!(
            "hours must be 1–{TOKEN_HOURS_MAX} and uses 1–{TOKEN_USES_MAX}"
        )));
    }
    let random = fleet::random().map_err(|e| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "unavailable", e))?;
    let token = format!("cxe_{}", hex::encode(random));
    let id = new_id();
    let now = wall_clock();
    let expires_secs = unix_now() + hours * 3600;
    let expires_at = contextos_contract::validation::format_unix_micros(
        i64::try_from(expires_secs)
            .unwrap_or(i64::MAX)
            .saturating_mul(1_000_000),
    );
    let record = json!({"token_sha256": token_digest(&token), "note": b.note, "issued_by": c.principal_id,
        "issued_at": now, "expires_at": expires_at, "expires_at_secs": expires_secs, "uses_left": uses});
    let journaled =
        json!({"enrollment_id": id, "note": b.note, "by": c.principal_id, "expires_at": expires_at, "uses": uses});
    t.records
        .change(COLLECTION, "endpoint_enrollment_issued", journaled, &now, |items| {
            enrollments(items).insert(id.clone(), record.clone());
            Ok(())
        })
        .await?;
    Ok((
        StatusCode::CREATED,
        axum::Json(json!({"id": id, "token": token, "expires_at": expires_at, "uses": uses})),
    )
        .into_response())
}

async fn enroll<S: DocumentStore, L: AppendLog>(State(t): State<Shared<S, L>>, bytes: Bytes) -> ApiResult {
    let signed: Signed<Enrollment> = body(&bytes)?;
    let e = &signed.body;
    // Proof of possession first: the body is signed by the key it registers.
    fleet::verify(&e.public_key, ENROLL_SCHEMA, &signed).map_err(|m| unauthorized(&format!("enrollment: {m}")))?;
    if !fleet::fresh(e.sent_at, unix_now()) {
        return Err(unauthorized("enrollment: sent_at is outside the allowed clock skew"));
    }
    if e.hostname.is_empty() || e.hostname.len() > 255 || e.os.len() > 64 || e.version.len() > 64 {
        return Err(ApiError::bad("hostname, os or version is missing or too long"));
    }
    let device_id = fleet::device_id(&e.public_key);
    let digest = token_digest(&e.token);
    let (now, secs) = (wall_clock(), unix_now());
    let record = json!({"public_key": e.public_key, "hostname": e.hostname, "os": e.os, "version": e.version,
        "enrolled_at": now});
    let journaled = json!({"device_id": device_id, "hostname": e.hostname, "os": e.os});
    let items = t
        .records
        .change(COLLECTION, "endpoint_enrolled", journaled, &now, |items| {
            let (token_id, token) = enrollments(items)
                .iter_mut()
                .find(|(_, r)| r["token_sha256"] == digest.as_str())
                .ok_or(RecordError::Forbidden("The enrollment token is not valid."))?;
            if token["expires_at_secs"].as_u64().is_none_or(|x| x <= secs) || token["uses_left"].as_u64() == Some(0) {
                return Err(RecordError::Forbidden("The enrollment token expired or was used."));
            }
            token["uses_left"] = json!(token["uses_left"].as_u64().unwrap_or(1) - 1);
            let mut record = record.clone();
            record["enrollment_id"] = json!(token_id);
            record["enrolled_by"] = token["issued_by"].clone();
            if devices(items).get(&device_id).is_some_and(|d| d["revoked"].is_object()) {
                return Err(RecordError::Forbidden(
                    "This device key was revoked; enroll with a new key.",
                ));
            }
            if devices(items).contains_key(&device_id) {
                return Err(RecordError::Conflict("this device key is already enrolled"));
            }
            devices(items).insert(device_id.clone(), record);
            Ok(items.clone())
        })
        .await?;
    Ok((StatusCode::CREATED, axum::Json(answer(&t, &items, &device_id, None))).into_response())
}

async fn report<S: DocumentStore, L: AppendLog>(State(t): State<Shared<S, L>>, bytes: Bytes) -> ApiResult {
    let signed: Signed<Report> = body(&bytes)?;
    let r = &signed.body;
    let items = registry(&t).await?;
    let device = &items["devices"][&r.device_id];
    let key = device["public_key"]
        .as_str()
        .ok_or_else(|| unauthorized("report: unknown device"))?;
    fleet::verify(key, REPORT_SCHEMA, &signed).map_err(|m| unauthorized(&format!("report: {m}")))?;
    if device["revoked"].is_object() {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "device_revoked",
            "This device was revoked.",
        ));
    }
    let now = unix_now();
    if !fleet::fresh(r.sent_at, now) {
        return Err(unauthorized("report: sent_at is outside the allowed clock skew"));
    }
    let mut names = r.degraded.iter().chain(&r.unverified).chain(&r.health_failed);
    if r.integrations.len() > 32
        || r.version.len() > 64
        || r.degraded.len() + r.unverified.len() > 32
        || r.health_failed.len() > 32
        || r.repairs.len() > 8
        || names.any(|n| n.len() > 64)
        || r.repairs.iter().any(|x| x.agent.len() > 64)
    {
        return Err(ApiError::bad(
            "too many integrations, guarantees or health checks, or a version or name too long",
        ));
    }
    let id = format!("endpoint/{}", r.device_id);
    let previous = t.records.status(&id).await?;
    if let Some((_, b)) = &previous
        && b["report"]["sequence"].as_u64().is_some_and(|s| s >= r.sequence)
    {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "replayed",
            "The report's sequence is not above the last one accepted.",
        ));
    }
    let (events, drifted) = super::endpoint_events::between(previous.as_ref().map(|(_, b)| b), r);
    let received = wall_clock();
    super::endpoint_events::record(&t, &r.device_id, &device["hostname"], events, &received).await?;
    let latest = json!({"report": r, "received_at": received, "received_at_secs": now, "drifted": drifted});
    t.records.set_status(&id, previous.map(|(rev, _)| rev), &latest).await?;
    record_changes(&t, &items, r).await?;
    ok(answer(&t, &items, &r.device_id, r.policy.bundle_digest.as_deref()))
}

/// Journals what a report changed: the device's coverage, or the bundle it applied.
async fn record_changes<S: DocumentStore, L: AppendLog>(
    t: &crate::Tower<S, L>,
    items: &Value,
    r: &Report,
) -> Result<(), ApiError> {
    let device = &items["devices"][&r.device_id];
    let coverage = coverage_of(&r.integrations);
    let applied = r.policy.bundle_digest.clone();
    if device["coverage"] == json!(coverage) && device["applied_bundle"] == json!(applied) {
        return Ok(());
    }
    let acknowledged = assigned_for(items, &r.device_id).is_some_and(|(d, _)| applied.as_deref() == Some(d.as_str()));
    let payload = json!({"device_id": r.device_id, "coverage": coverage, "applied_bundle": applied,
        "acknowledged": acknowledged, "policy_state": r.policy.state, "mode": r.policy.mode});
    let (id, now) = (r.device_id.clone(), wall_clock());
    let result = t
        .records
        .change(COLLECTION, "endpoint_state_changed", payload, &now, |items| {
            let d = devices(items).get_mut(&id).ok_or(RecordError::NotFound)?;
            if d["coverage"] == json!(coverage) && d["applied_bundle"] == json!(applied) {
                return Err(RecordError::Conflict("already recorded"));
            }
            d["coverage"] = json!(coverage);
            d["applied_bundle"] = json!(applied);
            d["state_changed_at"] = json!(now);
            Ok(())
        })
        .await;
    match result {
        // A concurrent report recorded the same change first.
        Ok(()) | Err(RecordError::Conflict("already recorded")) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

async fn assign<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    bytes: Bytes,
) -> ApiResult {
    let c = caller(&t, &headers, "operator")?;
    let bundle: Bundle = body(&bytes)?;
    let digest = super::endpoint_policies::admit(&t, &bundle)?;
    let now = wall_clock();
    let journaled = json!({"digest": digest, "policy_id": bundle.policy.id, "policy_digest": bundle.policy_digest,
        "issuer": bundle.issuer, "kid": bundle.kid, "valid_until": bundle.valid_until, "suspended": bundle.suspended,
        "by": c.principal_id});
    let stored = json!({"bundle": bundle, "digest": digest, "assigned_by": c.principal_id, "assigned_at": now});
    t.records
        .change(COLLECTION, "endpoint_policy_assigned", journaled, &now, |items| {
            super::endpoint_policies::remember(items, &bundle, &digest, &c.principal_id, &now);
            super::endpoint_policies::published(
                items,
                &digest,
                &c.principal_id,
                &now,
                &json!("fleet"),
                "uploaded and published in one step",
            );
            object(items).insert("policy".into(), stored.clone());
            Ok(())
        })
        .await?;
    ok(json!({"assigned": true, "digest": digest, "suspended": bundle.suspended, "valid_until": bundle.valid_until}))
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
    let b: RevokeBody = body(&bytes)?;
    if b.reason.trim().len() < 10 {
        return Err(ApiError::bad("a reason (at least 10 characters) is required"));
    }
    let now = wall_clock();
    let journaled = json!({"device_id": id, "reason": b.reason, "by": c.principal_id});
    let revoked = json!({"at": now, "by": c.principal_id, "reason": b.reason});
    t.records
        .change(COLLECTION, "endpoint_revoked", journaled, &now, |items| {
            let d = devices(items).get_mut(&id).ok_or(RecordError::NotFound)?;
            if d["revoked"].is_object() {
                return Err(RecordError::Conflict("the device is already revoked"));
            }
            d["revoked"] = revoked.clone();
            Ok(())
        })
        .await?;
    ok(json!({"revoked": true, "device_id": id}))
}
