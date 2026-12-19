//! API key lifecycle over HTTP: expired keys are refused, keys are listed by id and
//! status, and a revoked key stops working on every replica sharing the store.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use contextos_audit::AuditSigner;
use contextos_store::{AppendLog, MemoryLog, MemoryStore};
use contextosd::auth::hash_api_key;
use contextosd::{Config, build_state, router};
use serde_json::{Value, json};

fn text() -> String {
    format!(
        r#"[server]
listen = "127.0.0.1:0"

[store]
kind = "memory"

[audit]
signing_seed_env = "UNUSED"
key_id = "audit-test"

[support]
implementation_id = "contextos-rs"
implementation_version = "0.1.0"
profiles = ["contextos.core"]
controls = []

[[api_keys]]
key_sha256 = "{admin}"
tenant_id = "tenant_ops"
principal_id = "admin"
scopes = ["config"]
key_id = "admin-2026"

[[api_keys]]
key_sha256 = "{reader}"
tenant_id = "tenant_ops"
principal_id = "reader"
scopes = ["audit:read"]
key_id = "reader-2026"

[[api_keys]]
key_sha256 = "{old}"
tenant_id = "tenant_ops"
principal_id = "old"
scopes = ["audit:read"]
key_id = "old-2025"
expires_at = "2025-01-01T00:00:00Z"
"#,
        admin = hash_api_key("admin-key"),
        reader = hash_api_key("reader-key"),
        old = hash_api_key("old-key"),
    )
}

/// Two replicas on one store and one audit log.
async fn replicas() -> (String, String, Arc<MemoryLog>) {
    let config = Config::parse(&text()).unwrap();
    let store = Arc::new(MemoryStore::new());
    let log = Arc::new(MemoryLog::new());
    let mut urls = Vec::new();
    for _ in 0..2 {
        let state = build_state(
            &config,
            store.clone(),
            log.clone(),
            AuditSigner::from_seed("audit-test", [7; 32]),
            HashMap::new(),
            None,
        )
        .unwrap();
        let app = router(state, Duration::from_secs(5));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        urls.push(format!("http://{addr}"));
    }
    (urls.remove(0), urls.remove(0), log)
}

async fn call(base: &str, method: &str, path: &str, key: &str, body: Option<Value>) -> (u16, Value) {
    let http = reqwest::Client::new();
    let mut request = if method == "GET" {
        http.get(format!("{base}{path}"))
    } else {
        http.post(format!("{base}{path}"))
    }
    .bearer_auth(key);
    if let Some(body) = body {
        request = request.json(&body);
    }
    let response = request.send().await.unwrap();
    let status = response.status().as_u16();
    (status, response.json().await.unwrap_or(Value::Null))
}

#[tokio::test]
async fn expired_keys_are_refused_and_keys_are_listed_with_status() {
    let (a, _, _) = replicas().await;
    assert_eq!(call(&a, "GET", "/v1/packs", "old-key", None).await.0, 401);
    assert_eq!(call(&a, "GET", "/v1/packs", "reader-key", None).await.0, 200);

    let (status, listed) = call(&a, "GET", "/v1/api-keys", "admin-key", None).await;
    assert_eq!(status, 200, "{listed}");
    let by_id = |id: &str| {
        listed["api_keys"]
            .as_array()
            .unwrap()
            .iter()
            .find(|k| k["key_id"] == id)
            .cloned()
            .unwrap()
    };
    assert_eq!(by_id("old-2025")["status"], "expired");
    assert_eq!(by_id("reader-2026")["status"], "active");
    assert!(
        !listed.to_string().contains(&hash_api_key("reader-key")),
        "hashes are never listed in full"
    );
    // Listing and revoking take the config scope.
    assert_eq!(call(&a, "GET", "/v1/api-keys", "reader-key", None).await.0, 403);
}

#[tokio::test]
async fn a_revoked_key_stops_working_on_every_replica() {
    let (a, b, log) = replicas().await;
    assert_eq!(call(&b, "GET", "/v1/packs", "reader-key", None).await.0, 200);

    let (status, revoked) = call(
        &a,
        "POST",
        "/v1/api-keys/revoke",
        "admin-key",
        Some(json!({"key_id": "reader-2026"})),
    )
    .await;
    assert_eq!(status, 200, "{revoked}");
    assert_eq!(revoked["already_revoked"], false);
    // At once on the replica that took it ...
    assert_eq!(call(&a, "GET", "/v1/packs", "reader-key", None).await.0, 401);
    // ... and on the other within its refresh.
    let mut refused = false;
    for _ in 0..40 {
        if call(&b, "GET", "/v1/packs", "reader-key", None).await.0 == 401 {
            refused = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert!(refused, "the second replica still accepts the revoked key");

    // Recorded once in the key's tenant chain; a repeat changes nothing.
    let again = call(
        &a,
        "POST",
        "/v1/api-keys/revoke",
        "admin-key",
        Some(json!({"key_sha256": hash_api_key("reader-key")})),
    )
    .await;
    assert_eq!(again.1["already_revoked"], true);
    let entries = log.range("tenant_ops", 1, 100).await.unwrap();
    let recorded: Vec<&Value> = entries
        .iter()
        .map(|e| &e.body)
        .filter(|b| b["kind"] == "api_key_revoked")
        .collect();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0]["payload"]["key_id"], "reader-2026");
    assert_eq!(recorded[0]["payload"]["revoked_by"], "admin");

    assert_eq!(
        call(
            &a,
            "POST",
            "/v1/api-keys/revoke",
            "admin-key",
            Some(json!({"key_id": "nope"}))
        )
        .await
        .0,
        404
    );
}

#[test]
fn key_ids_are_unique_and_expiry_is_a_utc_time() {
    let duplicate = text().replace("key_id = \"reader-2026\"", "key_id = \"admin-2026\"");
    assert!(
        Config::parse(&duplicate)
            .unwrap_err()
            .to_string()
            .contains("key_id must be unique")
    );
    let local_time = text().replace("2025-01-01T00:00:00Z", "2025-01-01 00:00");
    assert!(
        Config::parse(&local_time)
            .unwrap_err()
            .to_string()
            .contains("expires_at")
    );
}
