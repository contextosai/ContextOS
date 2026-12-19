//! HTTP adapter routes against a real local server: the method, path and query a
//! route names are what the provider receives, with the governance headers, and an
//! argument a route cannot place stops the call before anything is sent.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::Router;
use axum::extract::Request;
use axum::http::header;
use axum::response::IntoResponse;
use contextos_adapters::http_routes::Route;
use contextos_adapters::*;
use contextos_gateway::{Adapter, AdapterCall, CapabilityManifest, EffectOutcome, PortError};
use serde_json::{Value, json};

/// What the provider saw: method, path and query, idempotency key, body.
type Seen = Arc<Mutex<Vec<(String, String, Option<String>, Value)>>>;

async fn provider() -> (String, Seen) {
    let seen: Seen = Arc::default();
    let log = seen.clone();
    let router = Router::new().fallback(move |request: Request| {
        let log = log.clone();
        async move {
            let (parts, body) = request.into_parts();
            let body = axum::body::to_bytes(body, 1 << 20).await.unwrap();
            let parsed: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
            let key = parts
                .headers
                .get("idempotency-key")
                .map(|v| v.to_str().unwrap().to_owned());
            log.lock()
                .unwrap()
                .push((parts.method.to_string(), parts.uri.to_string(), key, parsed));
            (
                [(header::CONTENT_TYPE, "application/json")],
                json!({"id": "cus_42"}).to_string(),
            )
                .into_response()
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (format!("http://{addr}"), seen)
}

struct Broker;
#[async_trait]
impl CredentialBroker for Broker {
    async fn credential(&self, _: &CapabilityManifest, _: &AdapterCall) -> Result<Option<Credential>, PortError> {
        Ok(Some(Credential::bearer("scoped")))
    }
}

fn policy() -> TransportPolicy {
    TransportPolicy {
        allow_loopback_http: true,
        max_response_bytes: 64 * 1024,
        ..TransportPolicy::default()
    }
}

fn manifest(tool: &str) -> CapabilityManifest {
    serde_json::from_value(json!({
        "capability_id": format!("adp_crm.{tool}"), "capability_version": "1", "adapter_id": "adp_crm",
        "protocol_tool": tool, "purpose_id": "support.lookup", "desired_effect": "customer_read",
        "action_risk": {"effect": "none", "authority": "service", "reversibility": "reversible", "interaction": "api", "data_scope": "CONFIDENTIAL"},
        "approval_mode": "read_only",
        "recovery": {"strategy": "manual_reconcile", "max_attempts": 1, "retry_delays_seconds": []},
        "timeout_ms": 2000, "reservation": {"tokens": 0, "tool_calls": 1, "replans": 0, "cost_units": 1},
        "adapter_ref": {}, "capability_ref": {},
    }))
    .unwrap()
}

fn call(tool: &str, arguments: Value) -> AdapterCall {
    AdapterCall {
        tenant_id: "tenant_acme_prod".into(),
        run_id: "run_1".into(),
        trace_id: "4bf92f3577b34da6a3ce929d0e0e4736".into(),
        operation_id: "op_1".into(),
        attempt_id: "attempt_1".into(),
        action_digest: format!("sha256:{}", "a".repeat(64)),
        protocol_tool: tool.into(),
        arguments,
        idempotency_key: Some("ctxos:op_1".into()),
        deadline: "2026-10-20T10:00:05Z".into(),
        input: None,
        executor_generation: None,
    }
}

fn adapter(url: &str) -> HttpAdapter {
    HttpAdapter::new(&format!("{url}/crm/v3"), policy(), Arc::new(Broker))
        .unwrap()
        .with_routes([
            (
                "get_customer".to_owned(),
                Route::new("GET", "customers/{customer_id}", vec![]).unwrap(),
            ),
            (
                "search_notes".to_owned(),
                Route::new("POST", "customers/{customer_id}/notes/search", vec!["limit".into()]).unwrap(),
            ),
        ])
}

#[tokio::test]
async fn routed_calls_reach_the_providers_own_api() {
    let (url, seen) = provider().await;
    let adapter = adapter(&url);

    let read = adapter
        .invoke(
            &manifest("get_customer"),
            &call("get_customer", json!({"customer_id": "cus 42", "expand": "orders"})),
        )
        .await;
    assert_eq!(read.outcome, EffectOutcome::Confirmed);
    let search = adapter
        .invoke(
            &manifest("search_notes"),
            &call(
                "search_notes",
                json!({"customer_id": "cus_42", "limit": 5, "text": "refund"}),
            ),
        )
        .await;
    assert_eq!(search.outcome, EffectOutcome::Confirmed);
    // A tool without a route keeps the default shape.
    adapter
        .invoke(&manifest("legacy"), &call("legacy", json!({"a": 1})))
        .await;

    let seen = seen.lock().unwrap().clone();
    assert_eq!(
        seen,
        [
            (
                "GET".to_owned(),
                "/crm/v3/customers/cus%2042?expand=orders".to_owned(),
                Some("ctxos:op_1".to_owned()),
                Value::Null,
            ),
            (
                "POST".to_owned(),
                "/crm/v3/customers/cus_42/notes/search?limit=5".to_owned(),
                Some("ctxos:op_1".to_owned()),
                json!({"text": "refund"}),
            ),
            (
                "POST".to_owned(),
                "/crm/v3/legacy".to_owned(),
                Some("ctxos:op_1".to_owned()),
                json!({"a": 1}),
            ),
        ]
    );
}

#[tokio::test]
async fn an_argument_the_route_cannot_place_stops_the_call() {
    let (url, seen) = provider().await;
    let adapter = adapter(&url);
    for arguments in [
        json!({}),
        json!({"customer_id": ".."}),
        json!({"customer_id": "c", "filter": {"x": 1}}),
    ] {
        let response = adapter
            .invoke(&manifest("get_customer"), &call("get_customer", arguments.clone()))
            .await;
        assert_eq!(
            (response.outcome, response.definitive),
            (EffectOutcome::NotDispatched, true),
            "{arguments}"
        );
    }
    assert_eq!(seen.lock().unwrap().len(), 0);
}
