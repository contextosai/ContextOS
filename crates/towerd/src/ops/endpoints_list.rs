//! Reading the endpoint fleet: one device, or the fleet a page at a time.
//!
//! `GET /api/endpoints` pages devices in id order (`?limit=`, default 500, and the
//! opaque `?cursor=` of the previous page's `next_cursor`). The first page also carries
//! the fleet's totals, which take every device into account; later pages read only
//! their own devices.

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use contextos_store::{AppendLog, DocumentStore};
use serde_json::{Value, json};

use super::device_rows;
use super::endpoints::{assigned_for, enrollments, registry_items, unix_now};
use super::endpoints_view::{Device, summarize};
use crate::api::{ApiError, ApiResult, Shared, caller, ok};
use crate::paging::{self, PageQuery};

/// The cursor tag of `GET /api/endpoints`.
const LIST: &str = "endpoints";

/// Each device with its latest report.
async fn with_latest<S: DocumentStore, L: AppendLog>(
    t: &crate::Tower<S, L>,
    devices: impl IntoIterator<Item = (String, Value)>,
) -> Result<Vec<Device>, ApiError> {
    let mut rows = Vec::new();
    for (id, record) in devices {
        let latest = t.records.status(&format!("endpoint/{id}")).await?.map(|(_, b)| b);
        rows.push(Device::new(id, record, latest));
    }
    Ok(rows)
}

pub(super) async fn one<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult {
    caller(&t, &headers, "viewer")?;
    let items = registry_items(&t).await?;
    let record = device_rows::get(&t, &id)
        .await?
        .filter(Value::is_object)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "No device with this id."))?;
    let devices = with_latest(&t, [(id, record)]).await?;
    let integrations = devices[0]
        .latest
        .as_ref()
        .map_or_else(|| json!([]), |l| l["report"]["integrations"].clone());
    let stale_after = t.config.endpoints.stale_after_minutes.saturating_mul(60);
    let (rows, _) = summarize(
        &devices,
        &|d| assigned_for(&items, d).map(|(digest, _)| digest),
        unix_now(),
        stale_after,
    );
    ok(json!({"device": rows[0], "integrations": integrations}))
}

pub(super) async fn list<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    Query(q): Query<PageQuery>,
) -> ApiResult {
    caller(&t, &headers, "viewer")?;
    let (limit, after) = (q.limit()?, q.after(LIST)?);
    let mut items = registry_items(&t).await?;
    let now = unix_now();
    let stale_after = t.config.endpoints.stale_after_minutes.saturating_mul(60);
    let assigned = |d: &str| assigned_for(&items, d).map(|(digest, _)| digest);
    let (devices, next, totals) = if after.is_none() {
        // Totals cover the fleet: read every device once, then answer the first page.
        let fleet = with_latest(&t, device_rows::all(&t, &items).await?).await?;
        let (rows, totals) = summarize(&fleet, &assigned, now, stale_after);
        let keyed = rows
            .into_iter()
            .map(|r| (r["id"].as_str().unwrap_or_default().to_owned(), r))
            .collect();
        let (page, next) = paging::slice(keyed, LIST, None, limit);
        (page, next, Some(totals))
    } else {
        let mut page = device_rows::page(&t, &items, after.as_deref(), limit + 1).await?;
        let more = page.len() > limit;
        page.truncate(limit);
        let next = more
            .then(|| page.last().map(|(id, _)| paging::encode(LIST, id)))
            .flatten();
        let (rows, _) = summarize(&with_latest(&t, page).await?, &assigned, now, stale_after);
        (rows, next, None)
    };
    let open: Vec<Value> = enrollments(&mut items)
        .iter()
        .filter(|(_, e)| {
            e["expires_at_secs"].as_u64().is_some_and(|x| x > now)
                && e["uses_left"].as_u64() > Some(0)
                && !e["revoked"].is_object()
        })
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
        json!({"devices": devices, "totals": totals, "next_cursor": next, "policy": policy, "enrollments": open,
        "policy_keys": t.config.endpoints.policy_keys.iter().map(|k| &k.kid).collect::<Vec<_>>()}),
    )
}
