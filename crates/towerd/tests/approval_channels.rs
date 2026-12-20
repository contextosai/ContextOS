//! Approval notices reach Slack, Teams, e-mail and a signed webhook when a request
//! opens, escalates and is decided; a delivery that fails is retried; a signed Slack
//! click decides as the linked person, by the Approve page's rules.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use contextos_audit::AuditSigner;
use contextos_kernel::authorization::digest_action_binding;
use contextos_store::{MemoryLog, MemoryStore};
use contextosd::auth::hash_api_key;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use towerd::approval_notify::tick;
use towerd::approval_store::now_micros;
use towerd::{Config, Tower, api};

const SIGNING: &str = "slack-signing-secret-for-tests";
const HOOK_SECRET: &str = "webhook-secret-of-at-least-32-bytes!!";
const MINUTE: i64 = 60_000_000;

type Seen = Arc<Mutex<Vec<(String, HeaderMap, Value)>>>;
/// Messages the relay accepted: (recipients, data).
type Mail = Arc<Mutex<Vec<(Vec<String>, String)>>>;

#[derive(Clone)]
struct Capture {
    seen: Seen,
    fail_teams: Arc<AtomicU32>,
}

async fn capture(State(c): State<Capture>, Path(path): Path<String>, headers: HeaderMap, body: Bytes) -> StatusCode {
    if path == "teams" && c.fail_teams.load(Ordering::SeqCst) > 0 {
        c.fail_teams.fetch_sub(1, Ordering::SeqCst);
        return StatusCode::SERVICE_UNAVAILABLE;
    }
    let body = serde_json::from_slice(&body).unwrap_or(Value::Null);
    c.seen.lock().unwrap().push((path, headers, body));
    StatusCode::OK
}

/// A relay that accepts every message and keeps (recipients, data).
async fn smtp(mail: Mail) -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let mail = mail.clone();
            tokio::spawn(async move {
                let (read, mut write) = socket.into_split();
                let mut lines = BufReader::new(read).lines();
                write.write_all(b"220 relay\r\n").await.unwrap();
                let (mut to, mut data, mut in_data) = (Vec::new(), String::new(), false);
                while let Ok(Some(line)) = lines.next_line().await {
                    if in_data {
                        if line == "." {
                            in_data = false;
                            mail.lock()
                                .unwrap()
                                .push((std::mem::take(&mut to), std::mem::take(&mut data)));
                            write.write_all(b"250 queued\r\n").await.unwrap();
                        } else {
                            data.push_str(&line);
                            data.push('\n');
                        }
                        continue;
                    }
                    let verb = line.get(..4).unwrap_or_default().to_ascii_uppercase();
                    let answer: &[u8] = match verb.as_str() {
                        "RCPT" => {
                            to.push(line[8..].trim_matches(|c| c == '<' || c == '>').to_owned());
                            b"250 ok\r\n"
                        }
                        "DATA" => {
                            in_data = true;
                            b"354 go\r\n"
                        }
                        "QUIT" => {
                            let _ = write.write_all(b"221 bye\r\n").await;
                            break;
                        }
                        _ => b"250 ok\r\n",
                    };
                    write.write_all(answer).await.unwrap();
                }
            });
        }
    });
    port
}

struct World {
    base: String,
    /// The capture server, standing in for Slack, Teams and the webhook receiver.
    hooks: String,
    tower: Arc<Tower<MemoryStore, MemoryLog>>,
    seen: Seen,
    mail: Mail,
    fail_teams: Arc<AtomicU32>,
}

impl World {
    fn take(&self, path: &str) -> Vec<(HeaderMap, Value)> {
        let mut seen = self.seen.lock().unwrap();
        let (hit, rest): (Vec<_>, Vec<_>) = seen.drain(..).partition(|(p, _, _)| p == path);
        *seen = rest;
        hit.into_iter().map(|(_, h, b)| (h, b)).collect()
    }
}

async fn world() -> World {
    let capture_state = Capture {
        seen: Arc::default(),
        fail_teams: Arc::new(AtomicU32::new(1)),
    };
    let app = Router::new()
        .route("/{path}", post(capture))
        .with_state(capture_state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hooks = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let mail = Arc::default();
    let smtp_port = smtp(Arc::clone(&mail)).await;
    let config = Config::parse(&format!(
        r#"
        [server]
        listen = "127.0.0.1:0"
        development = true
        [journal]
        signing_seed_env = "UNUSED"
        key_id = "tower-journal"
        [[api_keys]]
        key_sha256 = "{ciso}"
        principal_id = "ciso"
        roles = ["viewer"]
        [approval_service]
        trust_domain = "acme.example"
        observer = "svc_tower_approvals"
        public_url = "https://tower.acme.example"
        trusted_observers = [{{ principal_id = "svc_tower_approvals", trust_domain = "acme.example" }}]
        [[approval_service.gateways]]
        source = "eu-support"
        key_sha256 = "{eu}"
        [[approval_service.routes]]
        id = "refunds"
        capabilities = ["adp_payments.*"]
        role = "finance_lead"
        notify = ["slack", "teams", "mail", "itsm"]
        tiers = [{{ approvers = ["ana", "ben"] }}, {{ after_minutes = 30, approvers = ["cfo"] }}]
        [[approval_service.people]]
        principal = "ana"
        email = "ana@acme.example"
        slack_user = "U1"
        [[approval_service.people]]
        principal = "maya"
        slack_user = "U3"
        [[approval_service.people]]
        principal = "cfo"
        email = "cfo@acme.example"
        [[approval_service.channels]]
        id = "slack"
        kind = "slack"
        url_env = "SLACK_URL"
        signing_secret_env = "SLACK_SIGNING"
        team_id = "T1"
        [[approval_service.channels]]
        id = "teams"
        kind = "teams"
        url_env = "TEAMS_URL"
        [[approval_service.channels]]
        id = "mail"
        kind = "email"
        smtp_host = "127.0.0.1"
        smtp_port = {smtp_port}
        tls = "none"
        from = "Tower <tower@acme.example>"
        [[approval_service.channels]]
        id = "itsm"
        kind = "webhook"
        url = "{hooks}/itsm"
        secret_env = "HOOK_SECRET"
        "#,
        ciso = hash_api_key("ciso"),
        eu = hash_api_key("eu-gateway"),
    ))
    .unwrap();
    let env = {
        let hooks = hooks.clone();
        move |k: &str| match k {
            "SLACK_URL" => Some(format!("{hooks}/slack")),
            "TEAMS_URL" => Some(format!("{hooks}/teams")),
            "SLACK_SIGNING" => Some(SIGNING.into()),
            "HOOK_SECRET" => Some(HOOK_SECRET.into()),
            _ => None,
        }
    };
    let tower = Arc::new(
        Tower::assemble(
            config,
            vec![],
            Arc::new(MemoryStore::new()),
            MemoryLog::new(),
            AuditSigner::from_seed("tower-journal", [4; 32]),
            None,
        )
        .and_then(|t| t.with_approval_channels(&env))
        .unwrap(),
    );
    let app = api::router(tower.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    World {
        base,
        hooks,
        tower,
        seen: capture_state.seen,
        mail,
        fail_teams: capture_state.fail_teams,
    }
}

fn binding() -> Value {
    let reference = |kind: &str| {
        json!({"artifact_type": kind, "artifact_id": format!("{kind}_1"), "version": "1",
            "sha256": format!("sha256:{}", "ab".repeat(32))})
    };
    json!({"binding_version": "contextos.action_binding.v1", "contract_id": "ctr_1", "run_id": "run_1",
        "tenant_id": "tenant_acme", "operation_id": "op_1", "proposal_id": "op_1",
        "actor": {"principal_id": "maya", "principal_type": "person", "trust_domain": "acme.example", "tenant_id": "tenant_acme"},
        "authority_refs": [reference("grant")], "purpose_id": "support.refund", "capability_id": "adp_payments.refund",
        "capability_version": "1", "arguments": {"order_id": "ord_secret", "amount_minor": 90000},
        "resource_ids": [], "destination_ids": [], "evidence_refs": [], "policy_refs": [reference("policy")],
        "profile_refs": [reference("profile")], "release_refs": [reference("release")],
        "action_risk": {"effect": "external_state", "authority": "human_approved", "reversibility": "compensatable",
            "interaction": "api", "data_scope": "CONFIDENTIAL"}})
}

async fn click(w: &World, team: &str, user: &str, action: &str, id: &str, secret: &str) -> u16 {
    let reply = format!("{}/reply", w.hooks);
    let payload = json!({"type": "block_actions", "team": {"id": team}, "user": {"id": user},
        "response_url": reply, "actions": [{"action_id": action, "value": id}]});
    let body = format!(
        "payload={}",
        payload
            .to_string()
            .bytes()
            .map(|b| if b.is_ascii_alphanumeric() {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            })
            .collect::<String>()
    );
    let ts = (now_micros() / 1_000_000).to_string();
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret.as_bytes());
    let signature = hex::encode(ring::hmac::sign(&key, format!("v0:{ts}:{body}").as_bytes()).as_ref());
    reqwest::Client::new()
        .post(format!("{}/approval-channels/slack/slack", w.base))
        .header("x-slack-request-timestamp", ts)
        .header("x-slack-signature", format!("v0={signature}"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}

async fn replies(w: &World) -> Vec<Value> {
    for _ in 0..50 {
        let got = w.take("reply");
        if !got.is_empty() {
            return got.into_iter().map(|(_, b)| b).collect();
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("no reply reached Slack");
}

#[tokio::test(flavor = "multi_thread")]
async fn notices_escalate_retry_and_slack_decides() {
    let w = world().await;
    let b = binding();
    let ask = json!({"op": "request", "run": {"run_id": "run_1", "tenant_id": "tenant_acme", "actor": b["actor"]},
        "binding": b, "action_digest": digest_action_binding(&b).unwrap()});
    let opened: Value = reqwest::Client::new()
        .post(format!("{}/approval-service/v1", w.base))
        .bearer_auth("eu-gateway")
        .json(&ask)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let id = opened["approval_request_id"].as_str().unwrap().to_owned();
    let channels = w.tower.approval_channels.clone().unwrap();
    let t0 = now_micros();

    // Opened: Slack, e-mail and the webhook are told; Teams fails once.
    assert_eq!(tick(&w.tower, &channels, t0).await.unwrap(), 3);
    let slack = w.take("slack");
    let (_, m) = &slack[0];
    assert!(m["text"].as_str().unwrap().starts_with("*Approval needed*"));
    assert!(
        m["blocks"][1]["elements"][0]["text"]
            .as_str()
            .unwrap()
            .contains("<@U1>, ben")
    );
    assert_eq!(m["blocks"][2]["elements"][0]["action_id"], "approve");
    assert!(!m.to_string().contains("ord_secret"), "arguments never leave Tower");
    let (headers, event) = &w.take("itsm")[0];
    assert_eq!(event["type"], "io.contextos.approval.requested");
    let sig = headers["contextos-signature"].to_str().unwrap();
    let t = sig.split(',').next().unwrap().trim_start_matches("t=").parse().unwrap();
    assert_eq!(
        sig,
        towerd::endpoint_alerts::signature(HOOK_SECRET.as_bytes(), t, &serde_json::to_vec(event).unwrap())
    );
    let mail = std::mem::take(&mut *w.mail.lock().unwrap());
    assert_eq!(mail.len(), 1);
    assert_eq!(mail[0].0, ["ana@acme.example"], "ben has no address; maya asked");
    assert!(
        mail[0]
            .1
            .contains("tower.acme.example/tower/approval-requests?request=")
    );
    assert_eq!(w.take("teams").len(), 0, "Teams failed once");

    // Nothing more is due until the retry; then Teams gets it.
    assert_eq!(tick(&w.tower, &channels, t0 + 1_000_000).await.unwrap(), 0);
    assert_eq!(tick(&w.tower, &channels, t0 + 11_000_000).await.unwrap(), 1);
    let (_, card) = &w.take("teams")[0];
    assert_eq!(
        card["attachments"][0]["contentType"],
        "application/vnd.microsoft.card.adaptive"
    );
    assert_eq!(w.fail_teams.load(Ordering::SeqCst), 0);

    // Thirty minutes on, tier two is reached: the CFO is told.
    assert_eq!(tick(&w.tower, &channels, t0 + 31 * MINUTE).await.unwrap(), 4);
    let mail = std::mem::take(&mut *w.mail.lock().unwrap());
    assert_eq!(mail[0].0, ["cfo@acme.example"]);
    assert!(
        w.take("slack")[0].1["text"]
            .as_str()
            .unwrap()
            .starts_with("*Escalated to tier 2 of 2*")
    );
    w.seen.lock().unwrap().clear();

    // Slack clicks: only signed, from the workspace, by a linked person who may decide.
    assert_eq!(
        click(&w, "T1", "U1", "approve", &id, "wrong-secret-entirely").await,
        401
    );
    assert_eq!(click(&w, "T9", "U1", "approve", &id, SIGNING).await, 403);
    assert_eq!(click(&w, "T1", "U9", "approve", &id, SIGNING).await, 200);
    assert!(replies(&w).await[0]["text"].as_str().unwrap().contains("not linked"));
    assert_eq!(click(&w, "T1", "U3", "approve", &id, SIGNING).await, 200);
    assert!(
        replies(&w).await[0]["text"]
            .as_str()
            .unwrap()
            .contains("you started the run")
    );
    assert_eq!(click(&w, "T1", "U1", "approve", &id, SIGNING).await, 200);
    let reply = &replies(&w).await[0];
    assert_eq!(reply["replace_original"], true);
    assert!(reply["text"].as_str().unwrap().starts_with("*Approved*"), "{reply}");
    let items = w.tower.records.load(towerd::approval_store::COLLECTION).await.unwrap();
    assert_eq!(
        (items[&id]["status"].as_str(), items[&id]["channel"].as_str()),
        (Some("approved"), Some("slack"))
    );
    assert_eq!(click(&w, "T1", "U1", "deny", &id, SIGNING).await, 200);
    assert!(
        replies(&w).await[0]["text"]
            .as_str()
            .unwrap()
            .contains("already decided")
    );

    // The decision is announced where the request was, not by e-mail.
    assert_eq!(tick(&w.tower, &channels, t0 + 32 * MINUTE).await.unwrap(), 3);
    assert_eq!(w.take("itsm")[0].1["data"]["decision"]["approver"], "ana");
    assert!(w.mail.lock().unwrap().is_empty());
    assert_eq!(tick(&w.tower, &channels, t0 + 33 * MINUTE).await.unwrap(), 0);

    let journal: Value = reqwest::Client::new()
        .get(format!("{}/api/journal", w.base))
        .bearer_auth("ciso")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let notified = journal["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["kind"] == "approval_notified")
        .count();
    assert_eq!(notified, 11);
}
