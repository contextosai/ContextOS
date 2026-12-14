//! What ContextOS itself uses on each device, and on average across the fleet.
//!
//! Each report may carry the CPU, memory and hook latency of ContextOS on the device
//! since the report before (see `contextos_endpoint::resources`). Tower keeps a daily
//! rollup per device in `endpoint-resources/{date}`: reports, the mean CPU, the most
//! memory and the slowest 95th-percentile hook time of the day.
//!
//! | Route | Role | Purpose |
//! |---|---|---|
//! | `GET /api/endpoints/resources` | viewer | `?days=30` (1–90): daily `series` of the fleet's average `cpu_millicores`, average peak `rss_kb`, average hook `p95_ms`, `hook_calls` and `devices`; each live device's latest figures |

use std::collections::BTreeMap;

use axum::Router;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::get;
use contextos_endpoint::resources::Resources;
use contextos_store::{AppendLog, DocumentStore};
use serde::Deserialize;
use serde_json::{Value, json};

use super::activity::day_of;
use super::endpoints::{registry, unix_now};
use crate::api::{ApiError, ApiResult, Shared, caller, ok};
use crate::records::RecordError;

const ATTEMPTS: usize = 16;

pub fn routes<S, L>() -> Router<Shared<S, L>>
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    Router::new().route("/api/endpoints/resources", get(resources::<S, L>))
}

/// Whether reported figures are within reason (a day of window, 256 cores, 1 TiB).
pub(crate) fn valid(r: &Resources) -> bool {
    r.window_secs > 0
        && r.cpu_millicores <= 256_000
        && r.rss_kb.is_none_or(|k| k <= 1 << 30)
        && r.service_rss_kb.is_none_or(|k| k <= 1 << 30)
        && r.hook_p95_ms.is_none_or(|ms| ms <= 3_600_000)
}

/// Adds one report's figures to the device's row for `now`'s day.
pub(crate) fn fold(doc: &mut Value, device_id: &str, hostname: &Value, r: &Resources) {
    let row = &mut doc["devices"][device_id];
    let n = row["reports"].as_u64().unwrap_or(0);
    let max = |v: &Value, x: Option<u64>| match (v.as_u64(), x) {
        (Some(a), Some(b)) => json!(a.max(b)),
        (a, b) => json!(a.or(b)),
    };
    *row = json!({
        "hostname": hostname,
        "reports": n + 1,
        "cpu_millicores_sum": row["cpu_millicores_sum"].as_u64().unwrap_or(0) + r.cpu_millicores,
        "rss_kb_max": max(&row["rss_kb_max"], r.rss_kb),
        "p95_ms_max": max(&row["p95_ms_max"], r.hook_p95_ms),
        "hook_calls": row["hook_calls"].as_u64().unwrap_or(0) + r.hook_calls,
        "cpu_estimated": row["cpu_estimated"].as_bool().unwrap_or(false) || r.cpu_estimated,
    });
}

/// Records a report's figures in the day's rollup.
pub(crate) async fn record<S: DocumentStore, L: AppendLog>(
    t: &crate::Tower<S, L>,
    device_id: &str,
    hostname: &Value,
    r: &Resources,
    now: u64,
) -> Result<(), ApiError> {
    let id = format!("endpoint-resources/{}", day_of(now));
    for _ in 0..ATTEMPTS {
        let current = t.records.status(&id).await?;
        let mut doc = current
            .as_ref()
            .map_or_else(|| json!({"devices": {}}), |(_, b)| b.clone());
        fold(&mut doc, device_id, hostname, r);
        match t.records.set_status(&id, current.map(|(rev, _)| rev), &doc).await {
            Ok(()) => return Ok(()),
            Err(RecordError::Conflict(_)) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Err(ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "busy", "Try again."))
}

/// The fleet's figures for one day's rollup.
pub(crate) fn day(date: &str, doc: &Value) -> Value {
    let rows: Vec<&Value> = doc["devices"]
        .as_object()
        .map(|m| m.values().collect())
        .unwrap_or_default();
    let mean = |f: &dyn Fn(&Value) -> Option<u64>| -> Option<u64> {
        let vals: Vec<u64> = rows.iter().filter_map(|r| f(r)).collect();
        (!vals.is_empty()).then(|| vals.iter().sum::<u64>() / vals.len() as u64)
    };
    json!({
        "date": date,
        "devices": rows.len(),
        "cpu_millicores": mean(&|r| Some(r["cpu_millicores_sum"].as_u64()? / r["reports"].as_u64()?.max(1))),
        "rss_kb": mean(&|r| r["rss_kb_max"].as_u64()),
        "p95_ms": mean(&|r| r["p95_ms_max"].as_u64()),
        "hook_calls": rows.iter().filter_map(|r| r["hook_calls"].as_u64()).sum::<u64>(),
    })
}

#[derive(Debug, Deserialize)]
struct Days {
    days: Option<u64>,
}

async fn resources<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    Query(q): Query<Days>,
) -> ApiResult {
    caller(&t, &headers, "viewer")?;
    let days = q.days.unwrap_or(30).clamp(1, 90);
    let today = unix_now();
    let mut series = Vec::new();
    for back in (0..days).rev() {
        let date = day_of(today.saturating_sub(back * 86_400));
        let doc = t
            .records
            .status(&format!("endpoint-resources/{date}"))
            .await?
            .map_or_else(|| json!({}), |(_, b)| b);
        series.push(day(&date, &doc));
    }
    let items = registry(&t).await?;
    let mut devices: BTreeMap<String, Value> = BTreeMap::new();
    for (id, d) in items["devices"].as_object().into_iter().flatten() {
        if d["revoked"].is_object() {
            continue;
        }
        let Some((_, latest)) = t.records.status(&format!("endpoint/{id}")).await? else {
            continue;
        };
        let r = &latest["report"]["resources"];
        if r.is_object() {
            devices.insert(
                id.clone(),
                json!({"device_id": id, "hostname": d["hostname"], "at": latest["received_at"],
                    "cpu_millicores": r["cpu_millicores"], "cpu_estimated": r["cpu_estimated"].as_bool().unwrap_or(false),
                    "rss_kb": r["rss_kb"], "service_rss_kb": r["service_rss_kb"], "hook_p95_ms": r["hook_p95_ms"],
                    "hook_calls": r["hook_calls"], "window_secs": r["window_secs"]}),
            );
        }
    }
    let mut devices: Vec<Value> = devices.into_values().collect();
    devices.sort_by(|a, b| b["cpu_millicores"].as_u64().cmp(&a["cpu_millicores"].as_u64()));
    ok(json!({"series": series, "devices": devices}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn res(cpu: u64, rss: u64, p95: u64) -> Resources {
        Resources {
            window_secs: 3600,
            hook_calls: 10,
            hook_p95_ms: Some(p95),
            cpu_millicores: cpu,
            cpu_estimated: false,
            rss_kb: Some(rss),
            service_rss_kb: None,
        }
    }

    #[test]
    fn a_day_averages_each_device_then_the_fleet() {
        let mut doc = json!({"devices": {}});
        fold(&mut doc, "d1", &json!("a"), &res(10, 1000, 50));
        fold(&mut doc, "d1", &json!("a"), &res(30, 3000, 40));
        fold(&mut doc, "d2", &json!("b"), &res(60, 5000, 90));
        let d = day("2026-12-14", &doc);
        // d1 averages 20 millicores with at most 3000 KiB; d2 60 and 5000.
        assert_eq!(
            (d["devices"].as_u64(), d["cpu_millicores"].as_u64()),
            (Some(2), Some(40))
        );
        assert_eq!(
            (d["rss_kb"].as_u64(), d["p95_ms"].as_u64(), d["hook_calls"].as_u64()),
            (Some(4000), Some(70), Some(30))
        );
        assert_eq!(day("2026-12-13", &json!({}))["cpu_millicores"], Value::Null);
        assert!(valid(&res(10, 1000, 50)));
        assert!(!valid(&res(300_000, 1000, 50)));
    }
}
