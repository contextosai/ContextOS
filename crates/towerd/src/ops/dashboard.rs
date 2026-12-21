//! The governance dashboard ([`crate::dashboard`]).
//!
//! | Route | Role | Purpose |
//! |---|---|---|
//! | `GET /api/workload-alerts` | viewer | approaching and expired workload measurements |
//! | `GET /api/dashboard` | viewer | held effects, denials, approvals waiting, waivers, policy drift, unreviewed break-glass, ceilings in use, evidence-chain health |
//!
//! A caller limited to some sources ([`crate::tenant_scope`]) sees its sources' and
//! agents' numbers; the approvals backlog, counted per capability across every source,
//! is `null` for it.

use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::routing::get;
use contextos_store::{AppendLog, DocumentStore};
use serde_json::{Value, json};

use crate::api::{ApiResult, Shared, caller, ok};
use crate::dashboard::{dashboard, utilisation};
use crate::tenant_scope;

/// How long a runtime may take to list its ceilings before the dashboard shows it as
/// unavailable.
const LIVE_TIMEOUT: Duration = Duration::from_secs(5);
/// Guarantees read per source at most.
const MAX_GUARANTEES: usize = 32;

pub fn routes<S, L>() -> Router<Shared<S, L>>
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    Router::new()
        .route("/api/dashboard", get(view::<S, L>))
        .route("/api/workload-alerts", get(workloads::<S, L>))
}

async fn workloads<S: DocumentStore, L: AppendLog>(State(t): State<Shared<S, L>>, headers: HeaderMap) -> ApiResult {
    let c = caller(&t, &headers, "viewer")?;
    let visible = tenant_scope::visible(&t, &c);
    let mut sources = std::collections::BTreeMap::new();
    for item in t.sources.listed() {
        sources.insert(item.source.id().to_owned(), item.collecting && !item.paused);
    }
    for id in t.source_admin.unavailable().into_keys() {
        sources.insert(id, false);
    }
    sources.retain(|id, _| visible.source(id));
    let fleet = t.fleet.read().await;
    ok(crate::fleet::workloads::alerts(
        &fleet,
        &sources,
        &crate::collector::wall_clock(),
        super::sources::stale_after(&t),
    ))
}

/// Each source's shared ceilings and how full they are, read live.
async fn ceilings(source: std::sync::Arc<crate::source::Source>) -> Vec<Value> {
    let id = source.id().to_owned();
    let read = async {
        let listed = source.get("/v1/guarantees").await?;
        let mut rows = Vec::new();
        for g in listed["guarantees"]
            .as_array()
            .into_iter()
            .flatten()
            .take(MAX_GUARANTEES)
        {
            let gid = g["id"].as_str().unwrap_or_default();
            if gid.is_empty() {
                continue;
            }
            let holds = source.guarantee_holds(gid).await?;
            rows.push(utilisation(&id, g, &holds));
        }
        Ok::<_, crate::source::SourceError>(rows)
    };
    match tokio::time::timeout(LIVE_TIMEOUT, read).await {
        Ok(Ok(rows)) => rows,
        Ok(Err(e)) => vec![json!({"source": id, "unavailable": e.to_string()})],
        Err(_) => vec![json!({"source": id, "unavailable": "timed out"})],
    }
}

async fn view<S: DocumentStore, L: AppendLog>(State(t): State<Shared<S, L>>, headers: HeaderMap) -> ApiResult {
    let c = caller(&t, &headers, "viewer")?;
    let (snap, visible) = tenant_scope::snapshot(&t, &c).await?;
    let waivers = t.records.load("waivers").await?;
    let mut body = {
        let fleet = t.fleet.read().await;
        let agents = visible.agents(&fleet);
        let waivers = tenant_scope::waivers(waivers, &agents);
        dashboard(&fleet, &snap.findings, &waivers, &snap.now, &visible)
    };
    let mut tasks = tokio::task::JoinSet::new();
    for source in t.sources.active().into_iter().filter(|s| visible.source(s.id())) {
        tasks.spawn(ceilings(source));
    }
    let mut rows = Vec::new();
    while let Some(res) = tasks.join_next().await {
        if let Ok(part) = res {
            rows.extend(part);
        }
    }
    rows.sort_by(|a, b| {
        b["fullest_share"]
            .as_f64()
            .unwrap_or(-1.0)
            .total_cmp(&a["fullest_share"].as_f64().unwrap_or(-1.0))
    });
    body["ceilings"] = json!(rows);
    ok(body)
}
