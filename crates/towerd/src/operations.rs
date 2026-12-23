//! Tower's operational layers: readiness, metrics, a request timeout and a cap on
//! requests in progress.
//!
//! - `GET /readyz` answers 200 once Tower's store answers, 503 otherwise (`/healthz`
//!   only says the process runs).
//! - `GET /metrics` exports request counts and latency by route template, requests
//!   refused at the cap, and kill-switch changes still waiting to reach a runtime.
//! - A request that runs longer than `[server] request_timeout_ms` gets 504.
//! - Past `[server] max_concurrent_requests` in progress, a request gets 503 with
//!   `Retry-After: 1` instead of queueing; probes and `/metrics` are exempt.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::{MatchedPath, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use contextos_store::{AppendLog, DocKey, DocKind, DocumentStore};

use crate::Tower;

const BUCKETS: [f64; 10] = [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 5.0, 30.0];

#[derive(Debug, Default)]
struct Hist {
    counts: [u64; BUCKETS.len()],
    sum: f64,
    count: u64,
}

/// Request counters and the cap on requests in progress.
#[derive(Debug)]
pub struct Ops {
    requests: Mutex<BTreeMap<(String, u16), u64>>,
    latency: Mutex<BTreeMap<String, Hist>>,
    shed: AtomicU64,
    slots: Arc<tokio::sync::Semaphore>,
}

impl Ops {
    fn new(max_concurrent: usize) -> Self {
        Self {
            requests: Mutex::default(),
            latency: Mutex::default(),
            shed: AtomicU64::new(0),
            slots: Arc::new(tokio::sync::Semaphore::new(max_concurrent)),
        }
    }

    fn observe(&self, route: &str, status: u16, seconds: f64) {
        if let Ok(mut map) = self.requests.lock() {
            *map.entry((route.to_owned(), status)).or_default() += 1;
        }
        if let Ok(mut map) = self.latency.lock() {
            let h = map.entry(route.to_owned()).or_default();
            for (i, bound) in BUCKETS.iter().enumerate() {
                if seconds <= *bound {
                    h.counts[i] += 1;
                }
            }
            h.sum += seconds;
            h.count += 1;
        }
    }

    fn render(&self, pending: Option<(usize, u64)>) -> String {
        let mut out = String::new();
        out.push_str("# HELP towerd_http_requests_total Tower requests by route and status.\n");
        out.push_str("# TYPE towerd_http_requests_total counter\n");
        if let Ok(map) = self.requests.lock() {
            for ((route, status), n) in map.iter() {
                let _ = writeln!(
                    out,
                    "towerd_http_requests_total{{route=\"{route}\",status=\"{status}\"}} {n}"
                );
            }
        }
        out.push_str("# HELP towerd_http_request_duration_seconds Tower request latency.\n");
        out.push_str("# TYPE towerd_http_request_duration_seconds histogram\n");
        if let Ok(map) = self.latency.lock() {
            for (route, h) in map.iter() {
                for (i, bound) in BUCKETS.iter().enumerate() {
                    let _ = writeln!(
                        out,
                        "towerd_http_request_duration_seconds_bucket{{route=\"{route}\",le=\"{bound}\"}} {}",
                        h.counts[i]
                    );
                }
                let _ = writeln!(
                    out,
                    "towerd_http_request_duration_seconds_bucket{{route=\"{route}\",le=\"+Inf\"}} {}",
                    h.count
                );
                let _ = writeln!(
                    out,
                    "towerd_http_request_duration_seconds_sum{{route=\"{route}\"}} {}",
                    h.sum
                );
                let _ = writeln!(
                    out,
                    "towerd_http_request_duration_seconds_count{{route=\"{route}\"}} {}",
                    h.count
                );
            }
        }
        out.push_str("# HELP towerd_requests_shed_total Requests refused because too many were in progress.\n");
        out.push_str("# TYPE towerd_requests_shed_total counter\n");
        let _ = writeln!(out, "towerd_requests_shed_total {}", self.shed.load(Ordering::Relaxed));
        if let Some((pending, oldest)) = pending {
            out.push_str("# HELP towerd_revocations_pending Kill-switch changes not yet delivered to a runtime.\n");
            out.push_str("# TYPE towerd_revocations_pending gauge\n");
            let _ = writeln!(out, "towerd_revocations_pending {pending}");
            out.push_str(
                "# HELP towerd_revocations_oldest_pending_seconds How long the oldest undelivered kill-switch change has waited.\n",
            );
            out.push_str("# TYPE towerd_revocations_oldest_pending_seconds gauge\n");
            let _ = writeln!(out, "towerd_revocations_oldest_pending_seconds {oldest}");
        }
        out
    }
}

fn exempt(path: &str) -> bool {
    matches!(path, "/healthz" | "/readyz" | "/metrics")
}

async fn observe(State(ops): State<Arc<Ops>>, request: Request, next: Next) -> Response {
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map_or("unmatched", MatchedPath::as_str)
        .to_owned();
    let started = Instant::now();
    let response = next.run(request).await;
    ops.observe(&route, response.status().as_u16(), started.elapsed().as_secs_f64());
    response
}

async fn shed(State(ops): State<Arc<Ops>>, request: Request, next: Next) -> Response {
    if exempt(request.uri().path()) {
        return next.run(request).await;
    }
    let Ok(_slot) = ops.slots.clone().try_acquire_owned() else {
        ops.shed.fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::RETRY_AFTER, "1")],
            axum::Json(serde_json::json!({"error": {"code": "overloaded", "message": "Too many requests are in progress; retry shortly."}})),
        )
            .into_response();
    };
    next.run(request).await
}

/// Adds `/readyz` and `/metrics` and the operational layers to Tower's router.
pub fn wrap<S, L>(router: Router, tower: &Arc<Tower<S, L>>) -> Router
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let server = &tower.config.server;
    let ops = Arc::new(Ops::new(server.max_concurrent_requests));
    let ready_tower = tower.clone();
    let metrics_tower = tower.clone();
    let metrics_ops = ops.clone();
    router
        .route(
            "/readyz",
            get(move || {
                let tower = ready_tower.clone();
                async move {
                    let probe = DocKey::new("tower", DocKind::Governance, "__readiness");
                    match tower.records.store().get(&probe).await {
                        Ok(_) => (StatusCode::OK, "ready"),
                        Err(_) => (StatusCode::SERVICE_UNAVAILABLE, "store unavailable"),
                    }
                }
            }),
        )
        .route(
            "/metrics",
            get(move || {
                let (tower, ops) = (metrics_tower.clone(), metrics_ops.clone());
                async move {
                    let pending = crate::revocation_outbox::pending(tower.records.store().as_ref())
                        .await
                        .ok()
                        .map(|p| (p.len(), crate::revocation_outbox::oldest_age_seconds(&p)));
                    let mut text = ops.render(pending);
                    text.push_str(&crate::ops::readiness::metrics(&tower).await);
                    text.push_str(&crate::journal_archive::metrics(&tower).await);
                    ([(header::CONTENT_TYPE, "text/plain; version=0.0.4")], text)
                }
            }),
        )
        .layer(middleware::from_fn_with_state(ops.clone(), shed))
        .layer(tower_http::timeout::TimeoutLayer::with_status_code(
            StatusCode::GATEWAY_TIMEOUT,
            Duration::from_millis(server.request_timeout_ms),
        ))
        // Outside the timeout so 504s are counted.
        .layer(middleware::from_fn_with_state(ops, observe))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_render_by_route_and_status() {
        let ops = Ops::new(4);
        ops.observe("/api/agents", 200, 0.02);
        let text = ops.render(Some((3, 42)));
        assert!(text.contains("towerd_http_requests_total{route=\"/api/agents\",status=\"200\"} 1"));
        assert!(text.contains("towerd_http_request_duration_seconds_bucket{route=\"/api/agents\",le=\"0.025\"} 1"));
        assert!(text.contains("towerd_revocations_pending 3"));
        assert!(text.contains("towerd_revocations_oldest_pending_seconds 42"));
    }

    #[tokio::test]
    async fn past_the_cap_requests_are_refused_and_probes_still_answer() {
        let ops = Arc::new(Ops::new(1));
        let gate = Arc::new(tokio::sync::Notify::new());
        let held = gate.clone();
        let app = Router::new()
            .route(
                "/slow",
                get(move || {
                    let held = held.clone();
                    async move { held.notified().await }
                }),
            )
            .route("/readyz", get(|| async { "ready" }))
            .layer(middleware::from_fn_with_state(ops.clone(), shed));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let http = reqwest::Client::new();
        let first = tokio::spawn(http.get(format!("{base}/slow")).send());
        // Wait until the first request holds the only slot.
        while ops.slots.available_permits() > 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let refused = http.get(format!("{base}/slow")).send().await.unwrap();
        assert_eq!(refused.status(), 503);
        assert_eq!(refused.headers()["retry-after"], "1");
        assert_eq!(http.get(format!("{base}/readyz")).send().await.unwrap().status(), 200);
        gate.notify_one();
        assert_eq!(first.await.unwrap().unwrap().status(), 200);
        assert_eq!(ops.shed.load(Ordering::Relaxed), 1);
    }
}
