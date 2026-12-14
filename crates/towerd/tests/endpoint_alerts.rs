//! Risk alerts: a finding at or above a webhook's severity is posted once, signed,
//! as a CloudEvent; a failed delivery is retried and history is not replayed.

mod harness;

use std::sync::{Arc, Mutex};

use axum::http::{HeaderMap, StatusCode};
use contextos_endpoint::activity::{ACTIVITY_SCHEMA, ActivityBatch, ActivityEvent, Status};
use contextos_endpoint::fleet::{DeviceKey, ENROLL_SCHEMA, Enrollment};
use harness::{call, runtime, tower};
use serde_json::{Value, json};
use towerd::endpoint_alerts::{Alerts, signature};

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

type Received = Arc<Mutex<(Vec<(String, String)>, u16)>>;

/// A receiver that answers with the status in `received.1` and keeps what it got.
async fn receiver() -> (String, Received) {
    let received: Received = Arc::new(Mutex::new((Vec::new(), 204)));
    let state = received.clone();
    let app = axum::Router::new().route(
        "/hook",
        axum::routing::post(move |headers: HeaderMap, body: String| {
            let state = state.clone();
            async move {
                let mut r = state.lock().unwrap();
                let sig = headers
                    .get("contextos-signature")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default()
                    .to_owned();
                let status = r.1;
                if status < 300 {
                    r.0.push((sig, body));
                }
                StatusCode::from_u16(status).unwrap()
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{addr}/hook"), received)
}

#[tokio::test]
async fn a_high_finding_is_alerted_once_signed_and_retried() {
    let (url, received) = receiver().await;
    let rt = runtime(&[]).await;
    let extra = format!(
        "[endpoints]\n[[endpoints.alerts]]\nid = \"relay\"\nurl = \"{url}\"\nsecret_env = \"UNUSED\"\nmin_severity = \"high\"\nlink_template = \"https://tower.example/tower/endpoints/findings/{{finding_id}}\"\n"
    );
    let (base, t) = tower(&rt, &extra).await;
    let secret = "s".repeat(32);
    let alerts = Alerts::new(&t.config.endpoints.alerts, &|_| Some(secret.clone()), true).unwrap();
    let key = DeviceKey::from_seed([5; 32]);
    enroll(&base, &key).await;
    // The first tick starts the webhook at the journal's head: no history.
    assert_eq!(alerts.tick(&t).await, 0);
    assert_eq!(alerts.tick(&t).await, 0);

    // A blocked secret egress opens a high finding; the receiver is down at first.
    received.lock().unwrap().1 = 503;
    let events = vec![event("s1", 1, "tool_call", Some(Status::Blocked), Some("Bash"))];
    let (status, _) = call(
        &base,
        "POST",
        "/api/endpoints/activity",
        "",
        Some(batch(&key, 1, events)),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(alerts.tick(&t).await, 0, "not delivered");
    received.lock().unwrap().1 = 204;
    assert_eq!(alerts.tick(&t).await, 1, "retried");
    assert_eq!(alerts.tick(&t).await, 0, "and not sent again");

    let (sig, body) = received.lock().unwrap().0[0].clone();
    let alert: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(alert["type"], "io.contextos.endpoint_finding.opened");
    assert_eq!(alert["data"]["severity"], "high");
    assert_eq!(alert["data"]["category"], "secret_exposure");
    assert_eq!(alert["data"]["hostname"], "laptop-7");
    let id = alert["data"]["finding_id"].as_str().unwrap();
    assert_eq!(
        alert["data"]["link"],
        json!(format!("https://tower.example/tower/endpoints/findings/{id}"))
    );
    let t_part = sig
        .split(',')
        .next()
        .unwrap()
        .trim_start_matches("t=")
        .parse::<u64>()
        .unwrap();
    assert_eq!(sig, signature(secret.as_bytes(), t_part, body.as_bytes()));

    // The same finding growing at the same severity is no new alert.
    let more = vec![event("s1", 2, "tool_call", Some(Status::Blocked), Some("Bash"))];
    call(&base, "POST", "/api/endpoints/activity", "", Some(batch(&key, 2, more))).await;
    assert_eq!(alerts.tick(&t).await, 0);
}

#[tokio::test]
async fn slack_gets_one_digest_per_window_unsigned() {
    let (url, received) = receiver().await;
    let rt = runtime(&[]).await;
    let extra = "[endpoints]\n[[endpoints.alerts]]\nid = \"slack\"\nformat = \"slack\"\nurl_env = \"SLACK_URL\"\nmin_severity = \"high\"\ndigest_minutes = 60\n";
    let (base, t) = tower(&rt, extra).await;
    let alerts = Alerts::new(&t.config.endpoints.alerts, &|_| Some(url.clone()), true).unwrap();
    let key = DeviceKey::from_seed([6; 32]);
    enroll(&base, &key).await;
    assert_eq!(alerts.tick(&t).await, 0, "starts at the head");
    let events = vec![
        event("s1", 1, "tool_call", Some(Status::Blocked), Some("Bash")),
        event("s2", 2, "tool_call", Some(Status::Blocked), Some("Bash")),
    ];
    let (status, _) = call(
        &base,
        "POST",
        "/api/endpoints/activity",
        "",
        Some(batch(&key, 1, events)),
    )
    .await;
    assert_eq!(status, 200);
    let sent = alerts.tick(&t).await;
    assert!(sent >= 1, "one digest carrying the alerts");
    // The next window has not begun: nothing more, even with new findings.
    let more = vec![event("s3", 3, "tool_call", Some(Status::Blocked), Some("Bash"))];
    call(&base, "POST", "/api/endpoints/activity", "", Some(batch(&key, 2, more))).await;
    assert_eq!(alerts.tick(&t).await, 0);
    let got = received.lock().unwrap().0.clone();
    assert_eq!(got.len(), 1, "one message");
    let (sig, body) = &got[0];
    assert!(sig.is_empty(), "Slack is not signed");
    let message: Value = serde_json::from_str(body).unwrap();
    let text = message["text"].as_str().unwrap();
    assert!(
        text.contains("coding-agent risk") && text.contains("in the last 60 min"),
        "{text}"
    );
    assert!(
        message["blocks"][1]["text"]["text"]
            .as_str()
            .unwrap()
            .contains("`laptop-7`")
    );
}
