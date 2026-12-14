//! The users page: every principal with a key, their roles, when they were last seen,
//! and the operating-system users who enrolled coding-agent devices.

mod harness;

use contextos_endpoint::fleet::{DeviceKey, ENROLL_SCHEMA, Enrollment};
use harness::{call, runtime, tower};
use serde_json::{Value, json};

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[tokio::test]
async fn people_their_roles_and_device_users_are_listed() {
    let rt = runtime(&[]).await;
    let (base, _) = tower(&rt, "").await;
    let (_, issued) = call(
        &base,
        "POST",
        "/api/endpoints/enrollments",
        "oncall-a",
        Some(json!({"note": "laptops"})),
    )
    .await;
    let key = DeviceKey::from_seed([21; 32]);
    let body = Enrollment {
        token: issued["token"].as_str().unwrap().into(),
        public_key: key.public_key(),
        hostname: "dev-laptop-3".into(),
        os: "linux".into(),
        version: "0.1.0".into(),
        sent_at: now(),
        user: Some("ana".into()),
    };
    let signed = serde_json::to_value(key.sign(ENROLL_SCHEMA, body).unwrap()).unwrap();
    let (status, enrolled) = call(&base, "POST", "/api/endpoints/enroll", "", Some(signed)).await;
    assert_eq!(status, 201, "{enrolled}");

    let (status, users) = call(&base, "GET", "/api/users", "owner", None).await;
    assert_eq!(status, 200, "{users}");
    let person = |id: &str| -> Value {
        users["people"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["principal_id"] == id)
            .cloned()
            .unwrap_or(Value::Null)
    };
    // Keys are listed whether or not they were used; the callers here were seen.
    assert_eq!(person("risk-b")["roles"], json!(["risk"]));
    assert!(person("risk-b")["last_seen"].is_null());
    assert!(person("maya")["last_seen"].as_u64().is_some());
    assert_eq!(person("oncall-a")["via"], json!(["key"]));
    let risk = users["roles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["role"] == "risk")
        .unwrap();
    assert!(risk["people"].as_u64().unwrap() >= 2, "{users}");
    assert_eq!(users["device_users"][0]["user"], "ana");
    assert_eq!(users["device_users"][0]["devices"][0]["hostname"], "dev-laptop-3");
    // No key digest is ever returned.
    assert!(!users.to_string().contains("sha256:"));
    let (status, _) = call(&base, "GET", "/api/users", "", None).await;
    assert_eq!(status, 401);
}
