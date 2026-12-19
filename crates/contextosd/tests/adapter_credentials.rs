//! Provider credentials from configuration, against a real local provider: an API-key
//! header read from a file that rotates, and a capability with its own credential.

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::Request;
use axum::http::header;
use axum::response::IntoResponse;
use contextos_adapters::{HttpAdapter, TransportPolicy};
use contextos_gateway::{Adapter, AdapterCall, CapabilityManifest};
use contextosd::config::AdapterConfig;
use serde_json::json;

/// The credential headers the provider saw, per call.
type Seen = Arc<Mutex<Vec<(Option<String>, Option<String>)>>>;

async fn provider() -> (String, Seen) {
    let seen: Seen = Arc::default();
    let log = seen.clone();
    let router = Router::new().fallback(move |request: Request| {
        let log = log.clone();
        async move {
            let get = |name: &str| request.headers().get(name).map(|v| v.to_str().unwrap().to_owned());
            log.lock().unwrap().push((get("x-api-key"), get("authorization")));
            (
                [(header::CONTENT_TYPE, "application/json")],
                json!({"ok": true}).to_string(),
            )
                .into_response()
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (format!("http://{addr}"), seen)
}

fn manifest(tool: &str) -> CapabilityManifest {
    serde_json::from_value(json!({
        "capability_id": format!("adp_pay.{tool}"), "capability_version": "1", "adapter_id": "adp_pay",
        "protocol_tool": tool, "purpose_id": "support.refund", "desired_effect": "x",
        "action_risk": {"effect": "none", "authority": "service", "reversibility": "reversible", "interaction": "api", "data_scope": "CONFIDENTIAL"},
        "approval_mode": "read_only",
        "recovery": {"strategy": "manual_reconcile", "max_attempts": 1, "retry_delays_seconds": []},
        "timeout_ms": 2000, "reservation": {"tokens": 0, "tool_calls": 1, "replans": 0, "cost_units": 1},
        "adapter_ref": {}, "capability_ref": {},
    }))
    .unwrap()
}

fn call(tool: &str) -> AdapterCall {
    AdapterCall {
        tenant_id: "tenant_acme_prod".into(),
        run_id: "run_1".into(),
        trace_id: "4bf92f3577b34da6a3ce929d0e0e4736".into(),
        operation_id: "op_1".into(),
        attempt_id: "attempt_1".into(),
        action_digest: format!("sha256:{}", "a".repeat(64)),
        protocol_tool: tool.into(),
        arguments: json!({}),
        idempotency_key: None,
        deadline: "2026-10-20T10:00:05Z".into(),
        input: None,
        executor_generation: None,
    }
}

#[tokio::test]
async fn each_capability_sends_its_configured_credential() {
    let (url, seen) = provider().await;
    let dir = std::env::temp_dir().join(format!("contextos-adapter-cred-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (read_key, refund_key) = (dir.join("read"), dir.join("refund"));
    std::fs::write(&read_key, "read-key-1\n").unwrap();
    std::fs::write(&refund_key, "refund-user:refund-pass").unwrap();
    let adapter: AdapterConfig = toml::from_str(&format!(
        r#"
        id = "adp_pay"
        kind = "http"
        endpoint = "{url}/pay"
        [credential]
        file = "{read}"
        header = "X-API-Key"
        scheme = "raw"
        [capability_credentials."adp_pay.refund"]
        file = "{refund}"
        scheme = "basic"
        "#,
        read = read_key.display(),
        refund = refund_key.display(),
    ))
    .unwrap();
    let policy = TransportPolicy {
        allow_loopback_http: true,
        ..TransportPolicy::default()
    };
    let broker = contextosd::credentials::broker(&adapter, &policy).unwrap();
    let http = HttpAdapter::new(&adapter.endpoint, policy.clone(), broker).unwrap();

    http.invoke(&manifest("lookup"), &call("lookup")).await;
    http.invoke(&manifest("refund"), &call("refund")).await;
    // The read key rotates on disk; the next call uses the new one without a restart.
    std::fs::write(&read_key, "read-key-2\n").unwrap();
    let later = std::time::SystemTime::now() + std::time::Duration::from_secs(5);
    std::fs::File::options()
        .write(true)
        .open(&read_key)
        .unwrap()
        .set_modified(later)
        .unwrap();
    http.invoke(&manifest("lookup"), &call("lookup")).await;

    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen[0], (Some("read-key-1".into()), None));
    assert_eq!(
        seen[1],
        (None, Some("Basic cmVmdW5kLXVzZXI6cmVmdW5kLXBhc3M=".into())),
        "the refund capability holds its own credential"
    );
    assert_eq!(seen[2], (Some("read-key-2".into()), None));

    // A capability of another adapter, two credential sources, or a missing file stop startup.
    let mut wrong = adapter.clone();
    wrong.capability_credentials = [("adp_crm.read".to_owned(), wrong.credential.clone().unwrap())].into();
    assert!(
        contextosd::credentials::broker(&wrong, &policy)
            .err()
            .unwrap()
            .contains("not one of this adapter")
    );
    let mut both = adapter.clone();
    both.token_env = Some("PATH".into());
    assert!(
        contextosd::credentials::broker(&both, &policy)
            .err()
            .unwrap()
            .contains("set one of")
    );
    std::fs::remove_dir_all(&dir).ok();
    assert!(
        contextosd::credentials::broker(&adapter, &policy).is_err(),
        "files removed"
    );
}
