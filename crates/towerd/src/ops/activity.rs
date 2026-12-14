//! Coding-agent activity: the signed batches endpoints send after each report
//! (see `contextos_endpoint::activity`), kept as Tower journals and daily rollups.
//!
//! | Route | Role | Purpose |
//! |---|---|---|
//! | `POST /api/endpoints/activity` | a body signed by an enrolled device key | ingest a batch of activity events |
//! | `GET /api/endpoints/usage` | viewer | daily totals and usage per device over the last `days` (default 30) |
//! | `GET /api/endpoints/activity` | viewer | the activity stream, newest first, filtered by device, status, kind or text |
//!
//! Every accepted event is appended to three signed, hash-chained Tower logs: the
//! fleet's stream, the device's stream, and, for anything not plainly allowed, the
//! notable stream. Queries page backwards through the narrowest of these, so a
//! filtered view never reads the whole fleet's history. Counts come from one rollup
//! document per day, updated by compare-and-swap.
//!
//! Delivery is at least once. A batch first claims its sequence (a replay is
//! refused), then its events are appended, then each session's high-water mark
//! advances; a crash between the last two can repeat events, never lose them.

use std::collections::BTreeMap;

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, post};
use contextos_endpoint::activity::{ACTIVITY_SCHEMA, ActivityBatch, ActivityEvent, MAX_BATCH, MAX_PREVIEW, Status};
use contextos_endpoint::fleet::{self, Signed};
use contextos_store::{AppendLog, DocumentStore};
use serde_json::{Value, json};

use super::endpoints::unix_now;
use crate::api::{ApiError, ApiResult, Shared, body, ok};
use crate::collector::wall_clock;
use crate::records::RecordError;

/// The fleet's activity log.
pub(crate) const ALL: &str = "tower:endpoint-activity";
/// Events that were not plainly allowed: blocked, asked, flagged, holds, workarounds.
pub(crate) const NOTABLE: &str = "tower:endpoint-activity:notable";
/// Compare-and-swap attempts on a rollup or mark before giving up.
const ATTEMPTS: usize = 16;

pub(crate) fn device_log(device_id: &str) -> String {
    format!("tower:endpoint-activity:device:{device_id}")
}

pub fn routes<S, L>() -> Router<Shared<S, L>>
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    Router::new()
        .route(
            "/api/endpoints/activity",
            post(ingest::<S, L>).get(super::activity_query::stream::<S, L>),
        )
        .route("/api/endpoints/usage", get(super::activity_query::usage::<S, L>))
}

fn unauthorized(message: &str) -> ApiError {
    ApiError::new(StatusCode::UNAUTHORIZED, "unauthorized", message)
}

/// The UTC date (`YYYY-MM-DD`) of a Unix time.
pub(crate) fn day_of(secs: u64) -> String {
    let micros = i64::try_from(secs.saturating_mul(1_000_000)).unwrap_or(i64::MAX);
    contextos_contract::validation::format_unix_micros(micros)[..10].to_owned()
}

pub(crate) fn notable(e: &ActivityEvent) -> bool {
    e.status.is_some_and(|s| s != Status::Allowed) || matches!(e.kind.as_str(), "hold" | "workaround")
}

fn check(batch: &ActivityBatch) -> Result<(), ApiError> {
    if batch.events.len() > MAX_BATCH {
        return Err(ApiError::bad("too many events in one batch"));
    }
    let long = |s: &str, n: usize| s.chars().count() > n;
    for e in &batch.events {
        let lists = e.reasons.len() > 32 || e.operations.len() > 32;
        let names = e.reasons.iter().chain(&e.operations).any(|s| long(s, 64));
        if long(&e.session_id, 200)
            || long(&e.agent, 64)
            || long(&e.kind, 32)
            || long(&e.hash, 80)
            || e.tool.as_deref().is_some_and(|t| long(t, 128))
            || e.preview.as_deref().is_some_and(|p| long(p, MAX_PREVIEW + 1))
            || lists
            || names
        {
            return Err(ApiError::bad("an event field is too long"));
        }
    }
    Ok(())
}

/// Claims the batch's sequence for its device; refuses one not above the last.
async fn claim<S: DocumentStore, L: AppendLog>(
    t: &crate::Tower<S, L>,
    device_id: &str,
    sequence: u64,
) -> Result<(), ApiError> {
    let id = format!("endpoint-activity/{device_id}");
    for _ in 0..ATTEMPTS {
        let current = t.records.status(&id).await?;
        let mut marks = current.as_ref().map_or_else(|| json!({}), |(_, b)| b.clone());
        if marks["sequence"].as_u64().is_some_and(|s| s >= sequence) {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "replayed",
                "The batch's sequence is not above the last one accepted.",
            ));
        }
        marks["sequence"] = json!(sequence);
        match t.records.set_status(&id, current.map(|(r, _)| r), &marks).await {
            Ok(()) => return Ok(()),
            Err(RecordError::Conflict(_)) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Err(ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "busy", "Try again."))
}

/// Each session's high-water mark, as stored.
async fn marks<S: DocumentStore, L: AppendLog>(
    t: &crate::Tower<S, L>,
    device_id: &str,
) -> Result<BTreeMap<String, u64>, ApiError> {
    let found = t.records.status(&format!("endpoint-activity/{device_id}")).await?;
    Ok(found
        .and_then(|(_, b)| serde_json::from_value(b["sessions"].clone()).ok())
        .unwrap_or_default())
}

/// Raises the sessions' marks to what was appended (never lowers one).
async fn advance<S: DocumentStore, L: AppendLog>(
    t: &crate::Tower<S, L>,
    device_id: &str,
    seen: &BTreeMap<String, u64>,
) -> Result<(), ApiError> {
    let id = format!("endpoint-activity/{device_id}");
    for _ in 0..ATTEMPTS {
        let current = t.records.status(&id).await?;
        let mut body = current.as_ref().map_or_else(|| json!({}), |(_, b)| b.clone());
        if !body["sessions"].is_object() {
            body["sessions"] = json!({});
        }
        for (session, seq) in seen {
            let mark = &mut body["sessions"][session];
            if mark.as_u64().is_none_or(|m| m < *seq) {
                *mark = json!(seq);
            }
        }
        match t.records.set_status(&id, current.map(|(r, _)| r), &body).await {
            Ok(()) => return Ok(()),
            Err(RecordError::Conflict(_)) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Err(ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "busy", "Try again."))
}

/// Counter increments for one day: fleet totals and the device's row.
#[derive(Default)]
struct Tally {
    counts: BTreeMap<&'static str, u64>,
    agents: Vec<String>,
}

impl Tally {
    fn add(&mut self, e: &ActivityEvent) {
        let mut bump = |k: &'static str| *self.counts.entry(k).or_default() += 1;
        match e.kind.as_str() {
            "session" => bump("sessions"),
            "prompt" => bump("prompts"),
            "tool_call" => bump("tool_calls"),
            "workaround" => bump("workarounds"),
            _ => {}
        }
        match e.status {
            Some(Status::Blocked) => bump("blocked"),
            Some(Status::Asked) => bump("asked"),
            Some(Status::Flagged) if e.kind == "tool_call" => bump("flagged"),
            _ => {}
        }
        if !self.agents.contains(&e.agent) {
            self.agents.push(e.agent.clone());
        }
    }
}

fn apply_tally(doc: &mut Value, device_id: &str, hostname: &Value, tally: &Tally) {
    if !doc.is_object() {
        *doc = json!({});
    }
    for (k, v) in &tally.counts {
        doc["totals"][*k] = json!(doc["totals"][*k].as_u64().unwrap_or(0) + v);
    }
    let row = &mut doc["devices"][device_id];
    row["hostname"] = hostname.clone();
    for (k, v) in &tally.counts {
        row[*k] = json!(row[*k].as_u64().unwrap_or(0) + v);
    }
    let mut agents: Vec<String> = serde_json::from_value(row["agents"].clone()).unwrap_or_default();
    for a in &tally.agents {
        if !agents.contains(a) {
            agents.push(a.clone());
        }
    }
    row["agents"] = json!(agents);
}

async fn roll_up<S: DocumentStore, L: AppendLog>(
    t: &crate::Tower<S, L>,
    device_id: &str,
    hostname: &Value,
    days: &BTreeMap<String, Tally>,
) -> Result<(), ApiError> {
    for (day, tally) in days {
        let id = format!("endpoint-usage/{day}");
        let mut done = false;
        for _ in 0..ATTEMPTS {
            let current = t.records.status(&id).await?;
            let mut doc = current.as_ref().map_or_else(|| json!({}), |(_, b)| b.clone());
            apply_tally(&mut doc, device_id, hostname, tally);
            match t.records.set_status(&id, current.map(|(r, _)| r), &doc).await {
                Ok(()) => {
                    done = true;
                    break;
                }
                Err(RecordError::Conflict(_)) => {}
                Err(e) => return Err(e.into()),
            }
        }
        if !done {
            return Err(ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "busy", "Try again."));
        }
    }
    Ok(())
}

async fn ingest<S: DocumentStore, L: AppendLog>(State(t): State<Shared<S, L>>, bytes: Bytes) -> ApiResult {
    let signed: Signed<ActivityBatch> = body(&bytes)?;
    let batch = &signed.body;
    let registry = t.records.load("endpoints").await?;
    let device = &registry["devices"][&batch.device_id];
    let key = device["public_key"]
        .as_str()
        .ok_or_else(|| unauthorized("activity: unknown device"))?;
    fleet::verify(key, ACTIVITY_SCHEMA, &signed).map_err(|m| unauthorized(&format!("activity: {m}")))?;
    if device["revoked"].is_object() {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "device_revoked",
            "This device was revoked.",
        ));
    }
    if !fleet::fresh(batch.sent_at, unix_now()) {
        return Err(unauthorized("activity: sent_at is outside the allowed clock skew"));
    }
    check(batch)?;
    claim(&t, &batch.device_id, batch.sequence).await?;
    let marks = marks(&t, &batch.device_id).await?;
    let fresh: Vec<&ActivityEvent> = batch
        .events
        .iter()
        .filter(|e| marks.get(&e.session_id).is_none_or(|m| e.seq > *m))
        .collect();
    let hostname = device["hostname"].clone();
    let now = wall_clock();
    let mut all = Vec::with_capacity(fresh.len());
    let mut notables = Vec::new();
    let mut seen: BTreeMap<String, u64> = BTreeMap::new();
    let mut days: BTreeMap<String, Tally> = BTreeMap::new();
    for e in &fresh {
        let mut payload = serde_json::to_value(e).unwrap_or(Value::Null);
        payload["device_id"] = json!(batch.device_id);
        payload["hostname"] = hostname.clone();
        if notable(e) {
            notables.push(("endpoint_activity".to_owned(), payload.clone(), now.clone()));
        }
        all.push(("endpoint_activity".to_owned(), payload, now.clone()));
        let mark = seen.entry(e.session_id.clone()).or_default();
        *mark = (*mark).max(e.seq);
        days.entry(day_of(e.at)).or_default().add(e);
    }
    let journal = t.records.journal();
    let unavailable = |_| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            "The activity log is unavailable.",
        )
    };
    journal
        .append_all(&device_log(&batch.device_id), all.clone())
        .await
        .map_err(unavailable)?;
    journal.append_all(ALL, all).await.map_err(unavailable)?;
    journal.append_all(NOTABLE, notables).await.map_err(unavailable)?;
    super::endpoint_findings::ingest(&t, &batch.device_id, &hostname, &fresh).await?;
    roll_up(&t, &batch.device_id, &hostname, &days).await?;
    advance(&t, &batch.device_id, &seen).await?;
    ok(json!({"accepted": fresh.len(), "skipped": batch.events.len() - fresh.len()}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn days_are_utc_dates() {
        assert_eq!(day_of(0), "1970-01-01");
        assert_eq!(day_of(1_765_670_400), "2025-12-14");
    }
}
