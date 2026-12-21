//! Session-based MCP upstreams against a local server that keeps sessions, answers
//! 404 once they end, and can restart.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use contextos_adapters::*;
use contextos_gateway::{Adapter, AdapterCall, CapabilityManifest, EffectOutcome, PortError};
use serde_json::{Value, json};

#[derive(Default)]
struct Server {
    /// Sessions the server knows; a restart forgets them.
    live: Vec<String>,
    opened: u32,
    /// (method, session header, version header, body) of every request.
    seen: Vec<(String, Option<String>, Option<String>, Value)>,
    /// The version `initialize` answers with.
    version: String,
    /// Answer tool calls as an SSE stream.
    sse: bool,
}

type Shared = Arc<Mutex<Server>>;

fn rpc(id: &Value, result: Value) -> Response {
    (
        [(header::CONTENT_TYPE, "application/json")],
        json!({"jsonrpc": "2.0", "id": id, "result": result}).to_string(),
    )
        .into_response()
}

async fn handle(State(server): State<Shared>, headers: HeaderMap, body: String) -> Response {
    let message: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    let method = message["method"].as_str().unwrap_or_default().to_owned();
    let h = |k: &str| headers.get(k).and_then(|v| v.to_str().ok()).map(str::to_owned);
    let (session, version) = (h("mcp-session-id"), h("mcp-protocol-version"));
    // One content type and one Accept, as servers built on the SDKs insist.
    if headers.get_all(header::CONTENT_TYPE).iter().count() != 1 || headers.get_all(header::ACCEPT).iter().count() != 1
    {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    }
    // At most one credential: two Authorization headers are refused by many servers.
    if headers.get_all(header::AUTHORIZATION).iter().count() > 1 {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let mut s = server.lock().unwrap();
    s.seen
        .push((method.clone(), session.clone(), version.clone(), message.clone()));
    if method == "initialize" {
        s.opened += 1;
        let id = format!("session-{}", s.opened);
        s.live.push(id.clone());
        let answer = rpc(
            &message["id"],
            json!({"protocolVersion": s.version, "capabilities": {"tools": {}},
            "serverInfo": {"name": "test", "version": "1"}}),
        );
        return ([("mcp-session-id", id)], answer).into_response();
    }
    match session {
        Some(id) if s.live.contains(&id) => {}
        Some(_) => return StatusCode::NOT_FOUND.into_response(),
        None => return StatusCode::BAD_REQUEST.into_response(),
    }
    if version.as_deref() != Some(s.version.as_str()) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    match method.as_str() {
        "notifications/initialized" => StatusCode::ACCEPTED.into_response(),
        "ping" => rpc(&message["id"], json!({})),
        "tools/list" => rpc(
            &message["id"],
            json!({"tools": [{"name": "issue_refund", "inputSchema": {"type": "object"}}]}),
        ),
        "tools/call" => {
            let result =
                json!({"content": [{"type": "text", "text": "ok"}], "structuredContent": {"refund_id": "rf_1"}});
            if s.sse {
                let line = json!({"jsonrpc": "2.0", "id": message["id"], "result": result});
                (
                    [(header::CONTENT_TYPE, "text/event-stream")],
                    format!("event: message\ndata: {line}\n\n"),
                )
                    .into_response()
            } else {
                rpc(&message["id"], result)
            }
        }
        _ => StatusCode::BAD_REQUEST.into_response(),
    }
}

async fn serve(version: &str) -> (String, Shared) {
    let server: Shared = Arc::new(Mutex::new(Server {
        version: version.into(),
        ..Server::default()
    }));
    let router = Router::new().fallback(post(handle)).with_state(server.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (format!("http://{addr}/mcp"), server)
}

/// One credential per call's tenant, so calls share a session.
struct Broker;
#[async_trait]
impl CredentialBroker for Broker {
    async fn credential(&self, _: &CapabilityManifest, call: &AdapterCall) -> Result<Option<Credential>, PortError> {
        Ok(Some(Credential::bearer(format!("token-{}", call.tenant_id))))
    }
}

fn policy() -> TransportPolicy {
    TransportPolicy {
        allow_loopback_http: true,
        max_response_bytes: 64 * 1024,
        ..TransportPolicy::default()
    }
}

fn manifest(effect: &str) -> CapabilityManifest {
    serde_json::from_value(json!({
        "capability_id": "adp_payments.issue_refund", "capability_version": "3", "adapter_id": "adp_payments",
        "protocol_tool": "issue_refund", "purpose_id": "support.refund", "desired_effect": "refund_created",
        "action_risk": {"effect": effect, "authority": "service", "reversibility": "compensatable", "interaction": "api", "data_scope": "CONFIDENTIAL"},
        "approval_mode": "destructive",
        "recovery": {"strategy": "manual_reconcile", "max_attempts": 1, "retry_delays_seconds": []},
        "timeout_ms": 2000, "reservation": {"tokens": 0, "tool_calls": 1, "replans": 0, "cost_units": 1},
        "adapter_ref": {}, "capability_ref": {},
    }))
    .unwrap()
}

fn call(tenant: &str, attempt: &str) -> AdapterCall {
    AdapterCall {
        tenant_id: tenant.into(),
        run_id: "run_1".into(),
        trace_id: "4bf92f3577b34da6a3ce929d0e0e4736".into(),
        operation_id: "op_refund".into(),
        attempt_id: attempt.into(),
        action_digest: format!("sha256:{}", "a".repeat(64)),
        protocol_tool: "issue_refund".into(),
        arguments: json!({"order_id": "ord_881"}),
        idempotency_key: Some("ctxos:op_refund".into()),
        deadline: "2026-10-20T10:00:05Z".into(),
        input: None,
        executor_generation: None,
    }
}

fn adapter(url: &str) -> McpAdapter {
    McpAdapter::new(url, policy(), Arc::new(Broker), "contextos-test")
        .unwrap()
        .with_sessions()
}

fn restart(server: &Shared) {
    server.lock().unwrap().live.clear();
}

fn calls(server: &Shared) -> usize {
    server
        .lock()
        .unwrap()
        .seen
        .iter()
        .filter(|(m, ..)| m == "tools/call")
        .count()
}

#[tokio::test]
async fn a_session_is_opened_once_and_carried_on_every_call() {
    let (url, server) = serve("2025-06-18").await;
    let a = adapter(&url);
    for attempt in ["a1", "a2"] {
        let r = a.invoke(&manifest("none"), &call("acme", attempt)).await;
        assert_eq!((r.outcome, r.definitive), (EffectOutcome::Confirmed, true));
        assert_eq!(r.output["refund_id"], "rf_1");
    }
    let s = server.lock().unwrap();
    let methods: Vec<&str> = s.seen.iter().map(|(m, ..)| m.as_str()).collect();
    assert_eq!(
        methods,
        ["initialize", "notifications/initialized", "tools/call", "tools/call"]
    );
    let (_, session, version, init) = &s.seen[0];
    assert_eq!((session, version), (&None, &None), "initialize carries neither header");
    assert_eq!(init["params"]["protocolVersion"], "2025-11-25");
    assert_eq!(
        init["params"]["capabilities"],
        json!({}),
        "no client capabilities: the server asks nothing back"
    );
    for (_, session, version, body) in &s.seen[1..] {
        assert_eq!(
            (session.as_deref(), version.as_deref()),
            (Some("session-1"), Some("2025-06-18"))
        );
        let meta = body["params"]["_meta"].as_object().cloned().unwrap_or_default();
        assert!(
            meta.keys().all(|k| !k.starts_with("io.modelcontextprotocol/")),
            "{meta:?}"
        );
    }
    assert_eq!(s.seen[2].3["params"]["_meta"]["io.contextos/operationId"], "op_refund");
}

#[tokio::test]
async fn an_ended_session_is_replaced_and_read_only_calls_are_sent_again() {
    let (url, server) = serve("2025-11-25").await;
    server.lock().unwrap().sse = true;
    let a = adapter(&url);
    assert_eq!(
        a.invoke(&manifest("none"), &call("acme", "a1")).await.outcome,
        EffectOutcome::Confirmed
    );
    restart(&server);
    let r = a.invoke(&manifest("none"), &call("acme", "a2")).await;
    assert_eq!((r.outcome, r.definitive), (EffectOutcome::Confirmed, true));
    assert_eq!(server.lock().unwrap().opened, 2);
    assert_eq!(
        calls(&server),
        3,
        "the read-only call was sent again on the new session"
    );
}

#[tokio::test]
async fn an_effectful_call_is_never_sent_twice() {
    let (url, server) = serve("2025-06-18").await;
    let a = adapter(&url);
    assert_eq!(
        a.invoke(&manifest("external_state"), &call("acme", "a1")).await.outcome,
        EffectOutcome::Confirmed
    );
    // Not idle long enough to check: the call meets the ended session and is unknown.
    restart(&server);
    let r = a.invoke(&manifest("external_state"), &call("acme", "a2")).await;
    assert_eq!((r.outcome, r.definitive), (EffectOutcome::Unknown, false));
    assert_eq!(calls(&server), 2, "not sent again");
    // The next call opens a new session.
    let r = a.invoke(&manifest("external_state"), &call("acme", "a3")).await;
    assert_eq!(r.outcome, EffectOutcome::Confirmed);
    assert_eq!(server.lock().unwrap().opened, 2);
}

#[tokio::test]
async fn an_idle_session_is_checked_before_an_effectful_call() {
    let (url, server) = serve("2025-06-18").await;
    let a = adapter(&url).with_session_idle_check(std::time::Duration::ZERO);
    assert_eq!(
        a.invoke(&manifest("external_state"), &call("acme", "a1")).await.outcome,
        EffectOutcome::Confirmed
    );
    restart(&server);
    let r = a.invoke(&manifest("external_state"), &call("acme", "a2")).await;
    assert_eq!((r.outcome, r.definitive), (EffectOutcome::Confirmed, true));
    let s = server.lock().unwrap();
    let methods: Vec<&str> = s.seen.iter().map(|(m, ..)| m.as_str()).collect();
    assert_eq!(
        methods,
        [
            "initialize",
            "notifications/initialized",
            "ping",
            "tools/call",
            "ping",
            "initialize",
            "notifications/initialized",
            "tools/call"
        ]
    );
}

#[tokio::test]
async fn a_failed_handshake_dispatches_nothing_and_credentials_get_their_own_sessions() {
    let (url, server) = serve("1999-01-01").await;
    let r = adapter(&url)
        .invoke(&manifest("external_state"), &call("acme", "a1"))
        .await;
    assert_eq!((r.outcome, r.definitive), (EffectOutcome::NotDispatched, true));
    assert_eq!(calls(&server), 0);

    let (url, server) = serve("2025-03-26").await;
    let a = adapter(&url);
    a.invoke(&manifest("none"), &call("acme", "a1")).await;
    a.invoke(&manifest("none"), &call("globex", "a2")).await;
    a.invoke(&manifest("none"), &call("acme", "a3")).await;
    assert_eq!(server.lock().unwrap().opened, 2);
    let tools = a.list_tools().await;
    // Discovery has no credential here: a session of its own.
    assert_eq!(tools.unwrap()[0]["name"], "issue_refund");
    assert_eq!(server.lock().unwrap().opened, 3);
}

/// Interoperability with a server built on an MCP SDK, run by hand:
/// `CONTEXTOS_MCP_SDK_URL=http://127.0.0.1:<port> cargo test -p contextos-adapters --test
/// mcp_session -- --ignored`. The server serves MCP at `/mcp`, has a tool `issue_refund`
/// returning `{refund_id, count}`, forgets every session on `POST /restart`, and answers
/// 404 for a session it does not know, as the transport requires.
#[tokio::test]
#[ignore = "needs a server built on an MCP SDK (CONTEXTOS_MCP_SDK_URL)"]
async fn interoperates_with_an_sdk_server() {
    let Ok(base) = std::env::var("CONTEXTOS_MCP_SDK_URL") else {
        return;
    };
    let a = adapter(&format!("{base}/mcp"));
    let tools = a.list_tools().await.unwrap();
    assert!(tools.iter().any(|t| t["name"] == "issue_refund"), "{tools:?}");
    let r = a.invoke(&manifest("external_state"), &call("acme", "sdk-1")).await;
    assert_eq!(
        (r.outcome, r.definitive),
        (EffectOutcome::Confirmed, true),
        "{:?}",
        r.output
    );
    assert_eq!(r.output["refund_id"], "rf_ord_881");
    let count = r.output["count"].as_u64().unwrap();
    let restart = || async {
        reqwest::Client::new()
            .post(format!("{base}/restart"))
            .send()
            .await
            .unwrap();
    };
    // A read-only call after a restart opens a new session and is sent again.
    restart().await;
    let r = a.invoke(&manifest("none"), &call("acme", "sdk-2")).await;
    assert_eq!(r.outcome, EffectOutcome::Confirmed);
    // An effectful call after a restart is sent once: unknown, and the tool did not run twice.
    restart().await;
    let r = a.invoke(&manifest("external_state"), &call("acme", "sdk-3")).await;
    assert_eq!(r.outcome, EffectOutcome::Unknown);
    let r = a.invoke(&manifest("external_state"), &call("acme", "sdk-4")).await;
    assert_eq!(r.outcome, EffectOutcome::Confirmed);
    assert_eq!(
        r.output["count"].as_u64().unwrap(),
        count + 2,
        "one run each for sdk-2 and sdk-4; none for sdk-3"
    );
}
