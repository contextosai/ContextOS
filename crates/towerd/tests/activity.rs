//! Coding-agent activity: an enrolled device sends signed batches of journal events;
//! Tower keeps them in its fleet, device and notable streams, counts them per day,
//! refuses forged or replayed batches, and skips events it has already seen.

mod harness;

use contextos_endpoint::activity::{ACTIVITY_SCHEMA, ActivityBatch, ActivityEvent, Status};
use contextos_endpoint::fleet::{DeviceKey, ENROLL_SCHEMA, Enrollment};
use harness::{call, runtime, tower};
use serde_json::{Value, json};

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn event(session: &str, seq: u64, kind: &str, status: Option<Status>, tool: Option<&str>) -> ActivityEvent {
    ActivityEvent {
        session_id: session.into(),
        agent: "codex".into(),
        seq,
        hash: format!("sha256:{seq}"),
        at: now(),
        kind: kind.into(),
        tool: tool.map(str::to_owned),
        status,
        enforced: status.map(|_| true),
        reasons: if status == Some(Status::Blocked) {
            vec!["secret_egress".into()]
        } else {
            Vec::new()
        },
        operations: Vec::new(),
        risk: None,
        failed: None,
        preview: None,
    }
}

fn batch(key: &DeviceKey, sequence: u64, events: Vec<ActivityEvent>) -> Value {
    let body = ActivityBatch {
        device_id: key.device_id(),
        sequence,
        sent_at: now(),
        events,
    };
    serde_json::to_value(key.sign(ACTIVITY_SCHEMA, body).unwrap()).unwrap()
}

async fn enroll(base: &str, key: &DeviceKey) {
    let (_, issued) = call(
        base,
        "POST",
        "/api/endpoints/enrollments",
        "oncall-a",
        Some(json!({"note": "test laptops"})),
    )
    .await;
    let body = Enrollment {
        token: issued["token"].as_str().unwrap().into(),
        public_key: key.public_key(),
        hostname: "laptop-7".into(),
        os: "macos".into(),
        version: "0.1.0".into(),
        sent_at: now(),
        user: None,
    };
    let signed = serde_json::to_value(key.sign(ENROLL_SCHEMA, body).unwrap()).unwrap();
    let (status, answer) = call(base, "POST", "/api/endpoints/enroll", "", Some(signed)).await;
    assert_eq!(status, 201, "{answer}");
}

#[tokio::test]
async fn activity_is_ingested_counted_and_queried() {
    let rt = runtime(&[]).await;
    let (base, _) = tower(&rt, "").await;
    let key = DeviceKey::from_seed([3; 32]);
    enroll(&base, &key).await;

    let first = vec![
        event("s1", 1, "session", None, None),
        event("s1", 2, "prompt", None, None),
        event("s1", 3, "tool_call", Some(Status::Allowed), Some("Read")),
        event("s1", 4, "tool_call", Some(Status::Blocked), Some("Bash")),
    ];
    let (status, answer) = call(
        &base,
        "POST",
        "/api/endpoints/activity",
        "",
        Some(batch(&key, 1, first.clone())),
    )
    .await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(answer["accepted"], 4);

    // A replayed sequence is refused; a forged batch is refused.
    let (status, _) = call(
        &base,
        "POST",
        "/api/endpoints/activity",
        "",
        Some(batch(&key, 1, first.clone())),
    )
    .await;
    assert_eq!(status, 409);
    let mut forged = batch(&key, 2, first.clone());
    forged["body"]["events"][3]["status"] = json!("allowed");
    let (status, _) = call(&base, "POST", "/api/endpoints/activity", "", Some(forged)).await;
    assert_eq!(status, 401);
    let stranger = DeviceKey::from_seed([4; 32]);
    let (status, _) = call(
        &base,
        "POST",
        "/api/endpoints/activity",
        "",
        Some(batch(&stranger, 1, first.clone())),
    )
    .await;
    assert_eq!(status, 401);

    // A resend after a lost acknowledgement repeats events; Tower skips them.
    let mut again = first.clone();
    again.push(event("s1", 5, "tool_call", Some(Status::Flagged), Some("Bash")));
    let (status, answer) = call(
        &base,
        "POST",
        "/api/endpoints/activity",
        "",
        Some(batch(&key, 3, again)),
    )
    .await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(
        (answer["accepted"].as_u64(), answer["skipped"].as_u64()),
        (Some(1), Some(4))
    );

    // Counts.
    let (status, usage) = call(&base, "GET", "/api/endpoints/usage?days=7", "viewer", None).await;
    assert_eq!(status, 200, "{usage}");
    assert_eq!(usage["totals"]["tool_calls"], 3);
    assert_eq!(usage["totals"]["sessions"], 1);
    assert_eq!(usage["totals"]["prompts"], 1);
    assert_eq!(usage["totals"]["blocked"], 1);
    assert_eq!(usage["totals"]["flagged"], 1);
    assert_eq!(usage["series"].as_array().unwrap().len(), 7);
    assert_eq!(usage["devices"][0]["hostname"], "laptop-7");
    assert_eq!(usage["devices"][0]["agents"], json!(["codex"]));

    // The stream, newest first, and its filters.
    let (_, all) = call(&base, "GET", "/api/endpoints/activity?limit=2", "viewer", None).await;
    let events = all["events"].as_array().unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0]["seq"], 5);
    assert!(all["next_before"].is_u64());
    let (_, older) = call(
        &base,
        "GET",
        &format!("/api/endpoints/activity?limit=10&before={}", all["next_before"]),
        "viewer",
        None,
    )
    .await;
    assert_eq!(older["events"].as_array().unwrap().len(), 3);
    assert_eq!(older["complete"], true);
    let (_, notable) = call(&base, "GET", "/api/endpoints/activity?status=notable", "viewer", None).await;
    assert_eq!(notable["events"].as_array().unwrap().len(), 2);
    let (_, blocked) = call(&base, "GET", "/api/endpoints/activity?status=blocked", "viewer", None).await;
    assert_eq!(blocked["events"][0]["reasons"], json!(["secret_egress"]));
    let (_, text) = call(&base, "GET", "/api/endpoints/activity?q=EGRESS", "viewer", None).await;
    assert_eq!(text["events"].as_array().unwrap().len(), 1);
    let path = format!("/api/endpoints/activity?device={}&kind=prompt", key.device_id());
    let (_, prompts) = call(&base, "GET", &path, "viewer", None).await;
    assert_eq!(prompts["events"].as_array().unwrap().len(), 1);
    let (status, _) = call(&base, "GET", "/api/endpoints/activity", "", None).await;
    assert_eq!(status, 401);

    // One device, as the console's device page reads it.
    let (status, one) = call(
        &base,
        "GET",
        &format!("/api/endpoints/{}", key.device_id()),
        "viewer",
        None,
    )
    .await;
    assert_eq!(status, 200, "{one}");
    assert_eq!(one["device"]["hostname"], "laptop-7");
    assert_eq!(one["device"]["issues"], json!(["never_reported"]));
    assert_eq!(one["integrations"], json!([]));
    let (status, _) = call(&base, "GET", "/api/endpoints/dev_unknown", "viewer", None).await;
    assert_eq!(status, 404);

    // Risk findings: the blocked secret egress opened one, grouped per session and
    // category, with its evidence and a suggested policy.
    let (status, list) = call(
        &base,
        "GET",
        "/api/endpoints/findings?category=secret_exposure",
        "viewer",
        None,
    )
    .await;
    assert_eq!(status, 200, "{list}");
    let found = &list["findings"][0];
    assert_eq!(
        (found["severity"].as_str(), found["status"].as_str()),
        (Some("high"), Some("open"))
    );
    assert_eq!(list["by_category"][0]["devices"], json!(["laptop-7"]));
    let id = found["id"].as_str().unwrap().to_owned();
    let (_, f) = call(&base, "GET", &format!("/api/endpoints/findings/{id}"), "viewer", None).await;
    assert_eq!(f["evidence"][0]["reasons"], json!(["secret_egress"]));
    assert!(
        f["suggested_policy"]["toml"]
            .as_str()
            .unwrap()
            .contains("secret_egress = \"deny\"")
    );
    let path = format!("/api/endpoints/findings/{id}/status");
    let (status, _) = call(
        &base,
        "POST",
        &path,
        "viewer",
        Some(json!({"status": "resolved", "note": "rotated the key"})),
    )
    .await;
    assert_eq!(status, 403);
    let (status, _) = call(&base, "POST", &path, "oncall-a", Some(json!({"status": "resolved"}))).await;
    assert_eq!(status, 422, "resolving says why");
    let (status, f) = call(
        &base,
        "POST",
        &path,
        "oncall-a",
        Some(json!({"status": "resolved", "note": "rotated the key"})),
    )
    .await;
    assert_eq!(status, 200, "{f}");
    assert_eq!(f["history"].as_array().unwrap().len(), 2);
    let (_, journal) = call(&base, "GET", "/api/journal?limit=200", "viewer", None).await;
    let kinds: Vec<&str> = journal["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["kind"].as_str())
        .collect();
    assert!(
        kinds.contains(&"endpoint_finding_opened") && kinds.contains(&"endpoint_finding_status"),
        "{kinds:?}"
    );
    // New activity in the same session and category reopens a resolved finding.
    let mut later = event("s1", 9, "tool_call", Some(Status::Blocked), Some("Bash"));
    later.at = now();
    let (status, answer) = call(
        &base,
        "POST",
        "/api/endpoints/activity",
        "",
        Some(batch(&key, 4, vec![later])),
    )
    .await;
    assert_eq!(status, 200, "{answer}");
    let (_, f) = call(&base, "GET", &format!("/api/endpoints/findings/{id}"), "viewer", None).await;
    assert_eq!((f["status"].as_str(), f["count"].as_u64()), (Some("open"), Some(2)));
    let (_, report) = call(
        &base,
        "GET",
        &format!("/api/endpoints/findings/{id}?format=markdown"),
        "viewer",
        None,
    )
    .await;
    assert!(report.to_string().contains("secret_egress"));

    // Suggestions read the same activity.
    let (status, s) = call(&base, "GET", "/api/endpoints/suggestions?days=7", "viewer", None).await;
    assert_eq!(status, 200, "{s}");
    assert!(
        s["complete"].as_bool().unwrap() && s["scanned"].as_u64().unwrap() >= 1,
        "{s}"
    );
}
