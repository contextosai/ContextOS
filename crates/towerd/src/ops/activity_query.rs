//! Reading coding-agent activity: usage rollups and the activity stream (see
//! [`super::activity`]).

use std::collections::BTreeMap;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use contextos_store::{AppendLog, DocumentStore};
use serde::Deserialize;
use serde_json::{Value, json};

use super::activity::{ALL, NOTABLE, day_of, device_log};
use super::endpoints::unix_now;
use crate::api::{ApiError, ApiResult, Shared, caller, ok};

/// Rows read per step when paging backwards.
const STEP: usize = 200;
/// Rows a filtered query reads before it answers with what it found and where to
/// continue.
pub(crate) const MAX_SCAN: u64 = 5000;
const COUNTERS: [&str; 8] = [
    "tool_calls",
    "prompts",
    "sessions",
    "blocked",
    "asked",
    "flagged",
    "workarounds",
    "devices",
];

#[derive(Deserialize)]
pub(crate) struct UsageQuery {
    #[serde(default)]
    days: Option<u64>,
}

pub(crate) async fn usage<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    Query(q): Query<UsageQuery>,
) -> ApiResult {
    caller(&t, &headers, "viewer")?;
    let days = q.days.unwrap_or(30).clamp(1, 90);
    let today = unix_now();
    let mut series = Vec::new();
    let mut totals: BTreeMap<&str, u64> = BTreeMap::new();
    let mut devices: BTreeMap<String, Value> = BTreeMap::new();
    for back in (0..days).rev() {
        let date = day_of(today.saturating_sub(back * 86_400));
        let doc = t
            .records
            .status(&format!("endpoint-usage/{date}"))
            .await?
            .map(|(_, b)| b);
        let doc = doc.unwrap_or_else(|| json!({}));
        let mut point = json!({"date": date});
        for k in COUNTERS.iter().filter(|k| **k != "devices") {
            let v = doc["totals"][*k].as_u64().unwrap_or(0);
            point[*k] = json!(v);
            *totals.entry(k).or_default() += v;
        }
        let active = doc["devices"].as_object().map_or(0, serde_json::Map::len);
        point["devices"] = json!(active);
        series.push(point);
        for (id, row) in doc["devices"].as_object().into_iter().flatten() {
            let entry = devices
                .entry(id.clone())
                .or_insert_with(|| json!({"device_id": id, "agents": []}));
            entry["hostname"] = row["hostname"].clone();
            for k in COUNTERS.iter().filter(|k| **k != "devices") {
                entry[*k] = json!(entry[*k].as_u64().unwrap_or(0) + row[*k].as_u64().unwrap_or(0));
            }
            let mut agents: Vec<String> = serde_json::from_value(entry["agents"].clone()).unwrap_or_default();
            for a in row["agents"].as_array().into_iter().flatten().filter_map(Value::as_str) {
                if !agents.iter().any(|x| x == a) {
                    agents.push(a.to_owned());
                }
            }
            entry["agents"] = json!(agents);
        }
    }
    let mut rows: Vec<Value> = devices.into_values().collect();
    rows.sort_by_key(|r| std::cmp::Reverse(r["tool_calls"].as_u64().unwrap_or(0)));
    let active_devices = rows.len();
    rows.truncate(500);
    let tool_calls = totals.get("tool_calls").copied().unwrap_or(0);
    ok(
        json!({"days": days, "series": series, "totals": totals, "active_devices": active_devices,
        "daily_average": tool_calls / days, "devices": rows}),
    )
}

#[derive(Deserialize)]
pub(crate) struct StreamQuery {
    #[serde(default)]
    device: Option<String>,
    /// `notable` (anything not plainly allowed), `blocked`, `asked`, `flagged` or `allowed`.
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    kind: Option<String>,
    /// Text matched, case-insensitively, against tool, preview, reasons and session.
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    session: Option<String>,
    /// Only entries with a lower log sequence (the previous page's `next_before`).
    #[serde(default)]
    before: Option<u64>,
    #[serde(default)]
    limit: Option<usize>,
}

/// Whether an event payload passes the query's filters.
fn matches(q: &StreamQuery, e: &Value) -> bool {
    let status = e["status"].as_str().unwrap_or("");
    let status_ok = match q.status.as_deref() {
        None | Some("") => true,
        Some("notable") => {
            !status.is_empty() && status != "allowed" || matches!(e["kind"].as_str(), Some("hold" | "workaround"))
        }
        Some(s) => status == s,
    };
    let kind_ok = q.kind.as_deref().is_none_or(|k| k.is_empty() || e["kind"] == k);
    let session_ok = q.session.as_deref().is_none_or(|s| e["session_id"] == s);
    let device_ok = q.device.as_deref().is_none_or(|d| e["device_id"] == d);
    let text_ok = q.q.as_deref().filter(|s| !s.is_empty()).is_none_or(|needle| {
        let needle = needle.to_lowercase();
        [&e["tool"], &e["preview"], &e["session_id"], &e["hostname"]]
            .iter()
            .filter_map(|v| v.as_str())
            .chain(e["reasons"].as_array().into_iter().flatten().filter_map(Value::as_str))
            .any(|s| s.to_lowercase().contains(&needle))
    });
    status_ok && kind_ok && session_ok && device_ok && text_ok
}

pub(crate) async fn stream<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    Query(q): Query<StreamQuery>,
) -> ApiResult {
    caller(&t, &headers, "viewer")?;
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let tenant = match (&q.device, q.status.as_deref()) {
        (Some(d), _) if !d.is_empty() => device_log(d),
        (_, Some(s)) if !s.is_empty() && s != "allowed" => NOTABLE.to_owned(),
        _ => ALL.to_owned(),
    };
    let log = t.records.journal().log();
    let unavailable = |_| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            "The activity log is unavailable.",
        )
    };
    let head = log.head(&tenant).await.map_err(unavailable)?.map_or(0, |r| r.sequence);
    let mut upper = q.before.unwrap_or(head + 1).min(head + 1);
    let mut events = Vec::new();
    let mut scanned = 0u64;
    while upper > 1 && events.len() < limit && scanned < MAX_SCAN {
        let from = upper.saturating_sub(STEP as u64).max(1);
        let rows = log
            .range(&tenant, from, usize::try_from(upper - from).unwrap_or(STEP))
            .await
            .map_err(unavailable)?;
        for row in rows.iter().rev() {
            scanned += 1;
            upper = row.sequence;
            let mut e = row.body["payload"].clone();
            if row.body["kind"] != "endpoint_activity" || !matches(&q, &e) {
                continue;
            }
            e["log_sequence"] = json!(row.sequence);
            e["received_at"] = row.body["emitted_at"].clone();
            events.push(e);
            if events.len() >= limit {
                break;
            }
        }
        if rows.is_empty() {
            break;
        }
    }
    let next_before = (upper > 1).then_some(upper);
    ok(
        json!({"events": events, "next_before": next_before, "scanned": scanned, "head": head,
        "complete": next_before.is_none()}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(status: Option<&str>, text: Option<&str>) -> StreamQuery {
        StreamQuery {
            device: None,
            status: status.map(str::to_owned),
            kind: None,
            q: text.map(str::to_owned),
            session: None,
            before: None,
            limit: None,
        }
    }

    #[test]
    fn filters_match_status_and_text() {
        let blocked = json!({"kind": "tool_call", "status": "blocked", "tool": "Bash", "reasons": ["secret_egress"]});
        let allowed = json!({"kind": "tool_call", "status": "allowed", "tool": "Read"});
        let hold = json!({"kind": "hold"});
        assert!(matches(&query(Some("notable"), None), &blocked));
        assert!(!matches(&query(Some("notable"), None), &allowed));
        assert!(matches(&query(Some("notable"), None), &hold));
        assert!(matches(&query(None, Some("EGRESS")), &blocked));
        assert!(!matches(&query(None, Some("egress")), &allowed));
        assert!(matches(&query(Some("allowed"), None), &allowed));
    }
}
