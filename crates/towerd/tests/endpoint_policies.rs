//! The endpoint policy lifecycle: a draft is validated and versioned, a bundle signed
//! outside Tower is uploaded as a release linked to its draft, then published to the
//! fleet or to one device, with acknowledgement counted per release.

mod harness;

use contextos_endpoint::bundle::{Bundle, public_key};
use contextos_endpoint::coverage::Status;
use contextos_endpoint::fleet::{
    DeviceKey, ENROLL_SCHEMA, Enrollment, IntegrationReport, PolicyReport, REPORT_SCHEMA, Report,
};
use contextos_endpoint::policy::{Mode, Policy};
use harness::{call, runtime, tower};
use serde_json::{Value, json};

const SIGNER: [u8; 32] = [9; 32];

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn enrollment(key: &DeviceKey, token: &str) -> Value {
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

fn report(key: &DeviceKey, sequence: u64, bundle: Option<&str>, status: Status) -> Value {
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

async fn enroll(base: &str, seed: u8) -> DeviceKey {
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

async fn send(base: &str, key: &DeviceKey, sequence: u64, applied: Option<&str>) -> Value {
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

#[tokio::test]
async fn drafts_are_signed_published_and_acknowledged() {
    let rt = runtime(&[]).await;
    let extra = format!(
        "[endpoints]\npolicy_keys = [{{ kid = \"platform-1\", public_key = \"{}\" }}]\n",
        public_key(&SIGNER)
    );
    let (base, _) = tower(&rt, &extra).await;
    let laptop = enroll(&base, 1).await;
    let canary = enroll(&base, 2).await;

    // A draft the endpoint would refuse is refused here; a good one is versioned.
    let bad = json!({"name": "developers", "text": "mode = \"sometimes\""});
    let (status, _) = call(&base, "POST", "/api/endpoints/policy-drafts", "oncall-a", Some(bad)).await;
    assert_eq!(status, 422);
    let v1 = "id = \"developers\"\nmode = \"shadow\"\n";
    let v2 = "id = \"developers\"\nmode = \"enforce\"\n";
    let (status, _) = call(
        &base,
        "POST",
        "/api/endpoints/policy-drafts",
        "viewer",
        Some(json!({"name": "developers", "text": v1})),
    )
    .await;
    assert_eq!(status, 403);
    for text in [v1, v2] {
        let (status, saved) = call(
            &base,
            "POST",
            "/api/endpoints/policy-drafts",
            "oncall-a",
            Some(json!({"name": "developers", "text": text, "note": "try it"})),
        )
        .await;
        assert_eq!(status, 200, "{saved}");
    }
    let (status, _) = call(
        &base,
        "POST",
        "/api/endpoints/policy-drafts",
        "oncall-a",
        Some(json!({"name": "developers", "text": v2})),
    )
    .await;
    assert_eq!(status, 409, "an unchanged draft is not a new version");

    // Signed outside Tower, uploaded: a release, linked to draft version 2.
    let shadow = Bundle::sign(
        Policy::parse(v1).unwrap(),
        "platform",
        "platform-1",
        &SIGNER,
        now(),
        3600,
    );
    let enforce = Bundle::sign(
        Policy::parse(v2).unwrap(),
        "platform",
        "platform-1",
        &SIGNER,
        now(),
        3600,
    );
    for b in [&shadow, &enforce] {
        let (status, up) = call(&base, "POST", "/api/endpoints/policies", "oncall-a", Some(json!(b))).await;
        assert_eq!(status, 200, "{up}");
    }
    let (_, drafts) = call(&base, "GET", "/api/endpoints/policy-drafts", "viewer", None).await;
    let versions = &drafts["drafts"][0]["versions"];
    assert_eq!(versions[0]["version"], 2, "{drafts}");
    assert_eq!(versions[0]["signed_as"], json!([enforce.signing_digest()]));
    let (_, list) = call(&base, "GET", "/api/endpoints/policies", "viewer", None).await;
    assert!(
        list["releases"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["state"] == "signed"),
        "{list}"
    );
    assert!(
        send(&base, &laptop, 1, None).await["policy"].is_null(),
        "nothing is published yet"
    );

    // The fleet gets shadow mode; the canary alone gets enforce mode.
    let fleet = shadow.signing_digest();
    let canary_digest = enforce.signing_digest();
    let path = format!("/api/endpoints/policies/{fleet}/publish");
    let (status, _) = call(&base, "POST", &path, "oncall-a", Some(json!({"note": ""}))).await;
    assert_eq!(status, 422, "a note is required");
    let (status, _) = call(
        &base,
        "POST",
        &path,
        "oncall-a",
        Some(json!({"note": "roll out in shadow"})),
    )
    .await;
    assert_eq!(status, 200);
    let path = format!("/api/endpoints/policies/{canary_digest}/publish");
    let (status, _) = call(
        &base,
        "POST",
        &path,
        "oncall-a",
        Some(json!({"devices": ["dev_missing"], "note": "canary"})),
    )
    .await;
    assert_eq!(status, 422);
    let (status, _) = call(
        &base,
        "POST",
        &path,
        "oncall-a",
        Some(json!({"devices": [canary.device_id()], "note": "canary"})),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(send(&base, &laptop, 2, None).await["policy"], json!(shadow));
    assert_eq!(send(&base, &canary, 1, None).await["policy"], json!(enforce));

    // One device of each has applied its own: 1/1 for each release.
    send(&base, &canary, 2, Some(&canary_digest)).await;
    let (_, list) = call(&base, "GET", "/api/endpoints/policies", "viewer", None).await;
    let release = |d: &str| {
        list["releases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["digest"] == d)
            .unwrap()
            .clone()
    };
    assert_eq!(release(&fleet)["state"], "published");
    assert_eq!(
        (
            release(&fleet)["acknowledged"].clone(),
            release(&fleet)["assigned"].clone()
        ),
        (json!(0), json!(1))
    );
    assert_eq!(release(&canary_digest)["state"], "published_to_devices");
    assert_eq!(
        (
            release(&canary_digest)["acknowledged"].clone(),
            release(&canary_digest)["assigned"].clone()
        ),
        (json!(1), json!(1))
    );
    let (_, devices) = call(&base, "GET", "/api/endpoints", "viewer", None).await;
    let canary_row = devices["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["id"] == canary.device_id())
        .unwrap()
        .clone();
    assert_eq!(canary_row["policy"]["acknowledged"], true, "{devices}");
    assert_eq!(canary_row["policy"]["assigned_bundle"], json!(canary_digest));

    // Back to the fleet's policy: the canary is sent shadow mode again.
    let body = json!({"devices": [canary.device_id()], "note": "canary done"});
    let (status, _) = call(
        &base,
        "POST",
        "/api/endpoints/policies/follow-fleet",
        "oncall-a",
        Some(body.clone()),
    )
    .await;
    assert_eq!(status, 200);
    let (status, _) = call(
        &base,
        "POST",
        "/api/endpoints/policies/follow-fleet",
        "oncall-a",
        Some(body),
    )
    .await;
    assert_eq!(status, 409);
    assert_eq!(
        send(&base, &canary, 3, Some(&canary_digest)).await["policy"],
        json!(shadow)
    );
    let (_, list) = call(&base, "GET", "/api/endpoints/policies", "viewer", None).await;
    let history = list["releases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["digest"] == canary_digest)
        .unwrap()
        .clone();
    assert_eq!(history["state"], "superseded");
    assert_eq!(history["publications"][0]["note"], "canary");
}

#[tokio::test]
async fn an_enrollment_profile_counts_devices_assigns_its_release_and_can_be_revoked() {
    let rt = runtime(&[]).await;
    let extra = format!(
        "[endpoints]\npolicy_keys = [{{ kid = \"platform-1\", public_key = \"{}\" }}]\n",
        public_key(&SIGNER)
    );
    let (base, _) = tower(&rt, &extra).await;
    let canary = Bundle::sign(
        Policy::parse("id = \"canary\"").unwrap(),
        "platform",
        "platform-1",
        &SIGNER,
        now(),
        3600,
    );
    call(
        &base,
        "POST",
        "/api/endpoints/policies",
        "oncall-a",
        Some(json!(canary)),
    )
    .await;
    let digest = canary.signing_digest();

    let bad = json!({"note": "canary group", "agents": ["aider"]});
    let (status, _) = call(&base, "POST", "/api/endpoints/enrollments", "oncall-a", Some(bad)).await;
    assert_eq!(status, 422, "an agent ctx cannot install");
    let body = json!({"note": "canary group", "uses": 3, "release": digest, "agents": ["claude-code", "codex"],
        "tower_url": "https://tower.example.internal"});
    let (status, issued) = call(&base, "POST", "/api/endpoints/enrollments", "oncall-a", Some(body)).await;
    assert_eq!(status, 201, "{issued}");
    let token = issued["token"].as_str().unwrap().to_owned();
    let script = issued["installer"].as_str().unwrap();
    assert!(
        script.contains(&format!("CONTEXTOS_ENROLLMENT_TOKEN='{token}'")),
        "{script}"
    );
    assert!(script.contains("ctx endpoint install codex"), "{script}");

    // A device enrolled with the token gets the token's release, not the fleet's.
    let key = DeviceKey::from_seed([7; 32]);
    let (status, enrolled) = call(
        &base,
        "POST",
        "/api/endpoints/enroll",
        "",
        Some(enrollment(&key, &token)),
    )
    .await;
    assert_eq!(status, 201, "{enrolled}");
    assert_eq!(enrolled["policy"], json!(canary));
    let (_, list) = call(&base, "GET", "/api/endpoints/enrollments", "viewer", None).await;
    let row = &list["enrollments"][0];
    assert_eq!(
        (row["state"].as_str(), row["enrolled"].as_u64(), row["uses"].as_u64()),
        (Some("open"), Some(1), Some(3)),
        "{list}"
    );

    // Revoked, it enrolls no one else, and is no longer listed as open.
    let id = issued["id"].as_str().unwrap();
    let path = format!("/api/endpoints/enrollments/{id}/revoke");
    let (status, _) = call(&base, "POST", &path, "viewer", Some(json!({"reason": "group is full"}))).await;
    assert_eq!(status, 403);
    let (status, _) = call(
        &base,
        "POST",
        &path,
        "oncall-a",
        Some(json!({"reason": "group is full"})),
    )
    .await;
    assert_eq!(status, 200);
    let other = DeviceKey::from_seed([8; 32]);
    let (status, _) = call(
        &base,
        "POST",
        "/api/endpoints/enroll",
        "",
        Some(enrollment(&other, &token)),
    )
    .await;
    assert_eq!(status, 403);
    let (_, list) = call(&base, "GET", "/api/endpoints/enrollments", "viewer", None).await;
    assert_eq!(list["enrollments"][0]["state"], "revoked");
    let (_, fleet) = call(&base, "GET", "/api/endpoints", "viewer", None).await;
    assert_eq!(fleet["enrollments"], json!([]));
}
