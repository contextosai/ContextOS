//! Coding-agent endpoints: an operator issues a token, a device enrolls with its own
//! key, reports signed by it, receives the assigned bundle and acknowledges it; a
//! forged, replayed or revoked report is refused, and each state change is journaled.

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

fn journaled(journal: &Value, kind: &str) -> usize {
    journal["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["kind"] == kind)
        .count()
}

#[tokio::test]
async fn devices_enroll_report_and_acknowledge_the_assigned_policy() {
    let rt = runtime(&[]).await;
    let extra = format!(
        "[endpoints]\npolicy_keys = [{{ kid = \"platform-1\", public_key = \"{}\" }}]\n",
        public_key(&SIGNER)
    );
    let (base, _) = tower(&rt, &extra).await;

    // Only an operator issues tokens; the token is shown once.
    let issue = json!({"note": "platform team laptops"});
    let (status, _) = call(
        &base,
        "POST",
        "/api/endpoints/enrollments",
        "viewer",
        Some(issue.clone()),
    )
    .await;
    assert_eq!(status, 403);
    let (status, issued) = call(&base, "POST", "/api/endpoints/enrollments", "oncall-a", Some(issue)).await;
    assert_eq!(status, 201, "{issued}");
    let token = issued["token"].as_str().unwrap().to_owned();

    // The enrollment is signed by the key it registers.
    let key = DeviceKey::from_seed([1; 32]);
    let mut forged = enrollment(&key, &token);
    forged["body"]["hostname"] = json!("someone-else");
    let (status, _) = call(&base, "POST", "/api/endpoints/enroll", "", Some(forged)).await;
    assert_eq!(status, 401);
    let (status, _) = call(
        &base,
        "POST",
        "/api/endpoints/enroll",
        "",
        Some(enrollment(&key, "cxe_wrong")),
    )
    .await;
    assert_eq!(status, 403);
    let (status, enrolled) = call(
        &base,
        "POST",
        "/api/endpoints/enroll",
        "",
        Some(enrollment(&key, &token)),
    )
    .await;
    assert_eq!(status, 201, "{enrolled}");
    assert_eq!(enrolled["device_id"], key.device_id());
    assert_eq!(enrolled["policy_keys"][0]["kid"], "platform-1");
    // A single-use token enrolls one device.
    let other = DeviceKey::from_seed([2; 32]);
    let (status, _) = call(
        &base,
        "POST",
        "/api/endpoints/enroll",
        "",
        Some(enrollment(&other, &token)),
    )
    .await;
    assert_eq!(status, 403);

    // Reports: signed by the device key, sequence strictly increasing.
    let (status, answer) = call(
        &base,
        "POST",
        "/api/endpoints/report",
        "",
        Some(report(&key, 1, None, Status::PartiallyProtected)),
    )
    .await;
    assert_eq!(status, 200, "{answer}");
    assert!(answer["policy"].is_null(), "no policy assigned yet");
    let (status, _) = call(
        &base,
        "POST",
        "/api/endpoints/report",
        "",
        Some(report(&key, 1, None, Status::PartiallyProtected)),
    )
    .await;
    assert_eq!(status, 409, "a replayed sequence is refused");
    let mut tampered = report(&key, 2, None, Status::PartiallyProtected);
    tampered["body"]["holds"] = json!(0);
    tampered["body"]["integrations"][0]["status"] = json!("protected");
    let (status, _) = call(&base, "POST", "/api/endpoints/report", "", Some(tampered)).await;
    assert_eq!(status, 401, "a report changed after signing is refused");
    let (status, _) = call(
        &base,
        "POST",
        "/api/endpoints/report",
        "",
        Some(report(&other, 1, None, Status::Protected)),
    )
    .await;
    assert_eq!(status, 401, "an unenrolled key is refused");

    // Tower assigns only a bundle signed by a configured key.
    let policy = Policy::parse("id = \"developers\"").unwrap();
    let unsigned_by_us = Bundle::sign(policy.clone(), "elsewhere", "platform-1", &[3; 32], now(), 3600);
    let (status, _) = call(
        &base,
        "PUT",
        "/api/endpoints/policy",
        "oncall-a",
        Some(json!(unsigned_by_us)),
    )
    .await;
    assert_eq!(status, 422);
    let bundle = Bundle::sign(policy, "platform", "platform-1", &SIGNER, now(), 3600);
    let (status, _) = call(&base, "PUT", "/api/endpoints/policy", "viewer", Some(json!(bundle))).await;
    assert_eq!(status, 403);
    let (status, assigned) = call(&base, "PUT", "/api/endpoints/policy", "oncall-a", Some(json!(bundle))).await;
    assert_eq!(status, 200, "{assigned}");
    let digest = bundle.signing_digest();
    assert_eq!(assigned["digest"], digest);

    // The device gets the bundle until it reports having applied it.
    let (_, answer) = call(
        &base,
        "POST",
        "/api/endpoints/report",
        "",
        Some(report(&key, 2, None, Status::PartiallyProtected)),
    )
    .await;
    assert_eq!(answer["policy"], json!(bundle));
    let (_, list) = call(&base, "GET", "/api/endpoints", "viewer", None).await;
    assert_eq!(list["devices"][0]["policy"]["acknowledged"], false, "{list}");
    assert!(
        list["devices"][0]["issues"]
            .as_array()
            .unwrap()
            .contains(&json!("policy_not_acknowledged"))
    );
    let (_, answer) = call(
        &base,
        "POST",
        "/api/endpoints/report",
        "",
        Some(report(&key, 3, Some(&digest), Status::Protected)),
    )
    .await;
    assert!(answer["policy"].is_null(), "{answer}");
    let (_, list) = call(&base, "GET", "/api/endpoints", "viewer", None).await;
    let device = &list["devices"][0];
    assert_eq!(device["policy"]["acknowledged"], true, "{list}");
    assert_eq!(device["coverage"], "protected");
    assert_eq!(device["issues"], json!([]));
    assert_eq!(list["totals"]["coverage"]["protected"], 1);
    assert_eq!(list["policy"]["digest"], digest);

    // A managed endpoint reports its profile and the guarantees it does not keep;
    // the list is covered by the signature, so it cannot be emptied on the way.
    let mut body: Report =
        serde_json::from_value(report(&key, 4, Some(&digest), Status::Protected)["body"].clone()).unwrap();
    body.profile = contextos_endpoint::policy::Profile::Managed;
    body.degraded = vec!["protected_state".into()];
    body.unverified = vec!["controlled_upgrades".into()];
    body.health_failed = vec!["abandoned_claims".into()];
    let managed = serde_json::to_value(key.sign(REPORT_SCHEMA, body).unwrap()).unwrap();
    let mut hidden = managed.clone();
    hidden["body"]["degraded"] = json!([]);
    let (status, _) = call(&base, "POST", "/api/endpoints/report", "", Some(hidden)).await;
    assert_eq!(status, 401, "a degraded guarantee removed after signing is refused");
    let mut healed = managed.clone();
    healed["body"]["health_failed"] = json!([]);
    let (status, _) = call(&base, "POST", "/api/endpoints/report", "", Some(healed)).await;
    assert_eq!(status, 401, "a failed health check removed after signing is refused");
    let (status, _) = call(&base, "POST", "/api/endpoints/report", "", Some(managed)).await;
    assert_eq!(status, 200);
    let (_, list) = call(&base, "GET", "/api/endpoints", "viewer", None).await;
    let device = &list["devices"][0];
    assert_eq!(device["profile"], "managed", "{list}");
    assert_eq!(device["guarantees"]["degraded"], json!(["protected_state"]));
    assert_eq!(device["guarantees"]["unverified"], json!(["controlled_upgrades"]));
    assert_eq!(device["health"]["failed"], json!(["abandoned_claims"]));
    assert_eq!(device["issues"], json!(["guarantees_degraded", "health_failed"]));
    assert_eq!(list["totals"]["profiles"]["managed"], 1);

    // A revoked device's reports are refused.
    let (status, _) = call(
        &base,
        "POST",
        &format!("/api/endpoints/{}/revoke", key.device_id()),
        "oncall-a",
        Some(json!({"reason": "laptop reported stolen, INC-4471"})),
    )
    .await;
    assert_eq!(status, 200);
    let (status, _) = call(
        &base,
        "POST",
        "/api/endpoints/report",
        "",
        Some(report(&key, 5, Some(&digest), Status::Protected)),
    )
    .await;
    assert_eq!(status, 403);

    let (_, journal) = call(&base, "GET", "/api/journal?limit=500", "viewer", None).await;
    assert_eq!(journaled(&journal, "endpoint_enrollment_issued"), 1);
    assert_eq!(journaled(&journal, "endpoint_enrolled"), 1);
    assert_eq!(journaled(&journal, "endpoint_policy_assigned"), 1);
    assert_eq!(journaled(&journal, "endpoint_revoked"), 1);
    // Two state changes (first coverage, then acknowledgement and protection); the
    // unchanged report in between is not journaled.
    assert_eq!(journaled(&journal, "endpoint_state_changed"), 2, "{journal}");
}

#[tokio::test]
async fn without_policy_keys_tower_assigns_nothing() {
    let rt = runtime(&[]).await;
    let (base, _) = tower(&rt, "").await;
    let bundle = Bundle::sign(Policy::parse("").unwrap(), "platform", "k", &SIGNER, now(), 3600);
    let (status, body) = call(&base, "PUT", "/api/endpoints/policy", "oncall-a", Some(json!(bundle))).await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["error"]["code"], "no_policy_keys");
}

#[tokio::test]
async fn the_inventory_lists_mcp_servers_across_devices() {
    let rt = runtime(&[]).await;
    let (base, _) = tower(&rt, "").await;
    let server = |name: &str, fingerprint: &str, pin: &str| contextos_endpoint::inventory::McpServer {
        name: name.into(),
        agent: "claude-code".into(),
        scope: "user".into(),
        transport: "stdio".into(),
        launcher: Some("npx".into()),
        package: Some("@scope/github".into()),
        fingerprint: fingerprint.into(),
        projects: 0,
        pin: pin.into(),
    };
    for (seed, servers) in [
        (11, vec![server("github", "sha256:a", "pinned")]),
        (
            12,
            vec![
                server("github", "sha256:b", "drifted"),
                server("db", "sha256:c", "unpinned"),
            ],
        ),
    ] {
        let key = DeviceKey::from_seed([seed; 32]);
        let (_, issued) = call(
            &base,
            "POST",
            "/api/endpoints/enrollments",
            "oncall-a",
            Some(json!({"note": "laptops"})),
        )
        .await;
        let token = issued["token"].as_str().unwrap();
        call(
            &base,
            "POST",
            "/api/endpoints/enroll",
            "",
            Some(enrollment(&key, token)),
        )
        .await;
        let mut body: Report =
            serde_json::from_value(report(&key, 1, None, Status::Protected)["body"].clone()).unwrap();
        body.mcp_servers = servers;
        body.plugins = vec![contextos_endpoint::inventory_extensions::Plugin {
            name: "review".into(),
            marketplace: Some("tools".into()),
            agent: "claude-code".into(),
            version: Some(format!("1.{seed}")),
            scope: "user".into(),
            enabled: seed == 11,
        }];
        body.skills = vec![contextos_endpoint::inventory_extensions::Skill {
            name: "triage".into(),
            agent: "claude-code".into(),
            source: "user".into(),
        }];
        let signed = serde_json::to_value(key.sign(REPORT_SCHEMA, body).unwrap()).unwrap();
        let (status, answer) = call(&base, "POST", "/api/endpoints/report", "", Some(signed)).await;
        assert_eq!(status, 200, "{answer}");
    }
    // A report naming a pin state Tower does not know is refused.
    let key = DeviceKey::from_seed([11; 32]);
    let mut body: Report = serde_json::from_value(report(&key, 2, None, Status::Protected)["body"].clone()).unwrap();
    body.mcp_servers = vec![server("github", "sha256:a", "trusted")];
    let signed = serde_json::to_value(key.sign(REPORT_SCHEMA, body).unwrap()).unwrap();
    let (status, _) = call(&base, "POST", "/api/endpoints/report", "", Some(signed)).await;
    assert_eq!(status, 422);

    let (status, inv) = call(&base, "GET", "/api/endpoints/inventory", "viewer", None).await;
    assert_eq!(status, 200, "{inv}");
    assert_eq!(inv["devices_with_servers"], 2);
    let github = &inv["servers"][0];
    assert_eq!(github["name"], "github");
    assert_eq!(
        (github["devices"].as_u64(), github["configurations"].as_u64()),
        (Some(2), Some(2)),
        "{inv}"
    );
    assert_eq!(github["pins"], json!({"drifted": 1, "pinned": 1}));
    assert_eq!(inv["servers"][1]["name"], "db");
    assert_eq!(
        (
            inv["plugins"][0]["devices"].as_u64(),
            inv["plugins"][0]["enabled"].as_u64()
        ),
        (Some(2), Some(1))
    );
    assert_eq!(inv["skills"][0]["devices"], 2);
    assert_eq!(inv["agents"][0]["agent"], "claude-code");
}

#[tokio::test]
async fn what_contextos_uses_is_kept_per_device_and_averaged_daily() {
    let rt = runtime(&[]).await;
    let (base, _) = tower(&rt, "").await;
    let key = DeviceKey::from_seed([31; 32]);
    let (_, issued) = call(
        &base,
        "POST",
        "/api/endpoints/enrollments",
        "oncall-a",
        Some(json!({"note": "laptops"})),
    )
    .await;
    call(
        &base,
        "POST",
        "/api/endpoints/enroll",
        "",
        Some(enrollment(&key, issued["token"].as_str().unwrap())),
    )
    .await;
    let usage = |cpu: u64, rss: u64| contextos_endpoint::resources::Resources {
        window_secs: 3600,
        hook_calls: 120,
        hook_p95_ms: Some(40),
        cpu_millicores: cpu,
        cpu_estimated: false,
        rss_kb: Some(rss),
        service_rss_kb: Some(rss),
    };
    for (sequence, cpu, rss) in [(1, 10, 30_000), (2, 30, 50_000)] {
        let mut body: Report =
            serde_json::from_value(report(&key, sequence, None, Status::Protected)["body"].clone()).unwrap();
        body.resources = Some(usage(cpu, rss));
        let signed = serde_json::to_value(key.sign(REPORT_SCHEMA, body).unwrap()).unwrap();
        let (status, answer) = call(&base, "POST", "/api/endpoints/report", "", Some(signed)).await;
        assert_eq!(status, 200, "{answer}");
    }
    // Figures out of reason are refused.
    let mut body: Report = serde_json::from_value(report(&key, 3, None, Status::Protected)["body"].clone()).unwrap();
    body.resources = Some(usage(10_000_000, 1));
    let signed = serde_json::to_value(key.sign(REPORT_SCHEMA, body).unwrap()).unwrap();
    assert_eq!(
        call(&base, "POST", "/api/endpoints/report", "", Some(signed)).await.0,
        422
    );

    let (status, view) = call(&base, "GET", "/api/endpoints/resources?days=7", "viewer", None).await;
    assert_eq!(status, 200, "{view}");
    let today = view["series"].as_array().unwrap().last().unwrap().clone();
    assert_eq!(
        (today["devices"].as_u64(), today["cpu_millicores"].as_u64()),
        (Some(1), Some(20)),
        "{view}"
    );
    assert_eq!(
        (today["rss_kb"].as_u64(), today["hook_calls"].as_u64()),
        (Some(50_000), Some(240))
    );
    assert_eq!(view["devices"][0]["cpu_millicores"], 30);
    assert_eq!(view["series"].as_array().unwrap().len(), 7);
}
