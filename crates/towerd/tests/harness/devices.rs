//! Shared real signed device fixtures.
use crate::harness::call;
use contextos_endpoint::coverage::Status;
use contextos_endpoint::fleet::{
    DeviceKey, ENROLL_SCHEMA, Enrollment, IntegrationReport, PolicyReport, REPORT_SCHEMA, Report,
};
use contextos_endpoint::policy::Mode;
use serde_json::{Value, json};

pub const SIGNER: [u8; 32] = [9; 32];

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

pub fn enrollment(key: &DeviceKey, token: &str) -> Value {
    let body = Enrollment {
        token: token.into(),
        public_key: key.public_key(),
        hostname: "dev-laptop-17".into(),
        os: "macos".into(),
        version: "0.1.0".into(),
        sent_at: now(),
        user: None,
    };
    serde_json::to_value(key.sign(ENROLL_SCHEMA, body).unwrap()).unwrap()
}

pub fn report(key: &DeviceKey, sequence: u64, bundle: Option<&str>, status: Status) -> Value {
    let body = Report {
        device_id: key.device_id(),
        sequence,
        sent_at: now(),
        version: "0.1.0".into(),
        policy: PolicyReport {
            state: if bundle.is_some() { "active" } else { "default" }.into(),
            mode: Mode::Enforce,
            policy_digest: "sha256:local".into(),
            bundle_digest: bundle.map(str::to_owned),
            valid_until: None,
            error: None,
        },
        integrations: vec![IntegrationReport {
            agent: "claude-code".into(),
            status,
        }],
        holds: 0,
        authorizations: 0,
        profile: contextos_endpoint::policy::Profile::default(),
        degraded: Vec::new(),
        unverified: Vec::new(),
        health_failed: Vec::new(),
        repairs: Vec::new(),
        mcp_servers: Vec::new(),
        resources: None,
        paused: None,
        plugins: Vec::new(),
        skills: Vec::new(),
    };
    serde_json::to_value(key.sign(REPORT_SCHEMA, body).unwrap()).unwrap()
}

pub async fn enroll(base: &str, seed: u8) -> DeviceKey {
    let (_, issued) = call(
        base,
        "POST",
        "/api/endpoints/enrollments",
        "oncall-a",
        Some(json!({"note": "laptops"})),
    )
    .await;
    let key = DeviceKey::from_seed([seed; 32]);
    let token = issued["token"].as_str().unwrap();
    let (status, _) = call(base, "POST", "/api/endpoints/enroll", "", Some(enrollment(&key, token))).await;
    assert_eq!(status, 201);
    key
}

pub async fn send(base: &str, key: &DeviceKey, sequence: u64, applied: Option<&str>) -> Value {
    let (status, answer) = call(
        base,
        "POST",
        "/api/endpoints/report",
        "",
        Some(report(key, sequence, applied, Status::Protected)),
    )
    .await;
    assert_eq!(status, 200, "{answer}");
    answer
}
