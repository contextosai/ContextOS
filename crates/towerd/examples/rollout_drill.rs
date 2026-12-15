//! Run with `cargo run -p towerd --example rollout_drill`.
//! Add `-- --serve` after building the console to operate the pilot yourself.
//! This isolated development server and the three simulated laptops use test keys.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use contextos_audit::AuditSigner;
use contextos_endpoint::bundle::{Bundle, public_key};
use contextos_endpoint::coverage::Status;
use contextos_endpoint::fleet::{
    DeviceKey, ENROLL_SCHEMA, Enrollment, IntegrationReport, PolicyReport, REPORT_SCHEMA, Report,
};
use contextos_endpoint::policy::Policy;
use contextos_store::{MemoryLog, MemoryStore};
use serde_json::{Value, json};
use towerd::{Config, Tower, api};

const SEED: [u8; 32] = [7; 32];
const OPS: &str = "demo-platform";
const RISK: &str = "demo-reviewer";
const ROOT: &str = "/api/endpoints/rollouts";

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

struct Drill {
    http: reqwest::Client,
    url: String,
}

impl Drill {
    async fn serve(console: bool) -> Self {
        let mut cfg = Config::parse(&format!(
            r#"
            [server]
            listen = "127.0.0.1:0"
            development = true
            [journal]
            signing_seed_env = "UNUSED"
            key_id = "demo"
            [endpoints]
            policy_keys = [{{kid = "demo", public_key = "{}"}}]
            require_rollout = true
            rollout_observation_seconds = 0
            [[api_keys]]
            principal_id = "platform"
            roles = ["operator"]
            key_sha256 = "{}"
            [[api_keys]]
            principal_id = "reviewer"
            roles = ["risk"]
            key_sha256 = "{}"
        "#,
            public_key(&SEED),
            contextos_contract::canonical::sha256_text(OPS),
            contextos_contract::canonical::sha256_text(RISK)
        ))
        .unwrap();
        if console {
            cfg.tower = Some(towerd::config::TowerConfig {
                dir: "tower/dist".into(),
            });
        }
        let listener = tokio::net::TcpListener::bind(cfg.server.listen).await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let tower = Tower::build(
            cfg,
            Arc::new(MemoryStore::new()),
            MemoryLog::new(),
            AuditSigner::from_seed("demo", [8; 32]),
            None,
        )
        .unwrap();
        let app = api::router(Arc::new(tower));
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self {
            url,
            http: reqwest::Client::new(),
        }
    }

    async fn post(&self, path: &str, who: &str, body: Value, expected: u16) -> Value {
        let res = self
            .http
            .post(format!("{}{path}", self.url))
            .bearer_auth(who)
            .json(&body)
            .send()
            .await
            .unwrap();
        let status = res.status().as_u16();
        let v: Value = res.json().await.unwrap();
        assert_eq!(status, expected, "{path} {v}");
        v
    }

    async fn change(&self, path: &str, action: &str, state: &str, note: &str, expected: u16) {
        let who = if action == "approve" { RISK } else { OPS };
        self.post(
            &format!("{path}/{action}"),
            who,
            json!({"state":state,"note":note}),
            expected,
        )
        .await;
    }

    async fn rollout(&self, ticket: &str, text: &str, pilot: &[String], note: &str) -> (String, Bundle) {
        let b = Bundle::sign(Policy::parse(text).unwrap(), "IT", "demo", &SEED, now(), 86400);
        let up = self.post("/api/endpoints/policies", OPS, json!(b), 200).await;
        let mut request = json!({"digest":up["digest"],"pilot":pilot});
        let preview = self.post(&format!("{ROOT}/preview"), OPS, request.clone(), 200).await;
        request["plan_digest"] = preview["plan_digest"].clone();
        request["ticket"] = json!(ticket);
        request["note"] = json!(note);
        let r = self.post(ROOT, OPS, request, 200).await;
        let path = format!("{ROOT}/{}", r["id"].as_str().unwrap());
        self.change(&path, "approve", "pending", "Scope and policy reviewed", 200)
            .await;
        self.change(&path, "start", "approved", "Maintenance window started", 200)
            .await;
        (path, b)
    }

    async fn enroll(&self, index: u8) -> Laptop {
        let token = self
            .post(
                "/api/endpoints/enrollments",
                OPS,
                json!({"note":"Engineering laptops"}),
                201,
            )
            .await;
        let key = DeviceKey::from_seed([index; 32]);
        let enrollment = Enrollment {
            token: token["token"].as_str().unwrap().into(),
            public_key: key.public_key(),
            hostname: format!("engineering-{index:02}"),
            os: "linux".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            user: None,
            sent_at: now(),
        };
        let response = self
            .post(
                "/api/endpoints/enroll",
                "",
                json!(key.sign(ENROLL_SCHEMA, enrollment).unwrap()),
                201,
            )
            .await;
        Laptop {
            key,
            sequence: 0,
            policy: serde_json::from_value(response["policy"].clone()).unwrap(),
        }
    }
}

struct Laptop {
    key: DeviceKey,
    sequence: u64,
    policy: Bundle,
}

impl Laptop {
    async fn report(&mut self, drill: &Drill, failed: bool) {
        self.sequence += 1;
        let r = Report {
            device_id: self.key.device_id(),
            sequence: self.sequence,
            sent_at: now(),
            version: env!("CARGO_PKG_VERSION").into(),
            policy: PolicyReport {
                state: "active".into(),
                mode: self.policy.policy.mode,
                policy_digest: self.policy.policy_digest.clone(),
                bundle_digest: Some(self.policy.signing_digest()),
                valid_until: Some(self.policy.valid_until),
                error: None,
            },
            integrations: vec![IntegrationReport {
                agent: "claude-code".into(),
                status: Status::Protected,
            }],
            holds: 0,
            authorizations: 0,
            profile: self.policy.policy.profile,
            degraded: vec![],
            unverified: vec![],
            health_failed: if failed { vec!["integration".into()] } else { vec![] },
            repairs: vec![],
            mcp_servers: vec![],
            resources: None,
            paused: None,
            plugins: vec![],
            skills: vec![],
        };
        let v = drill
            .post(
                "/api/endpoints/report",
                "",
                json!(self.key.sign(REPORT_SCHEMA, r).unwrap()),
                200,
            )
            .await;
        if !v["policy"].is_null() {
            self.policy = serde_json::from_value(v["policy"].clone()).unwrap();
        }
    }
}

#[tokio::main]
async fn main() {
    let interactive = std::env::args().any(|a| a == "--serve");
    let drill = Drill::serve(interactive).await;
    let (_, baseline) = drill
        .rollout(
            "CHG-701",
            "id = \"baseline\"\nmode = \"enforce\"",
            &[],
            "Establish the engineering baseline",
        )
        .await;
    let mut laptops = vec![drill.enroll(1).await, drill.enroll(2).await, drill.enroll(3).await];
    let pilot = [laptops[0].key.device_id(), laptops[1].key.device_id()];
    let (path, next) = drill
        .rollout(
            "CHG-702",
            "id = \"engineering\"\nmode = \"enforce\"\n[agents]\nallowed = [\"claude-code\",\"codex\"]",
            &pilot,
            "Limit engineering laptops to the two approved coding agents",
        )
        .await;
    for (i, laptop) in laptops.iter_mut().enumerate() {
        laptop.report(&drill, false).await;
        assert_eq!(&laptop.policy, if i < 2 { &next } else { &baseline });
        laptop.report(&drill, i == 1).await;
    }
    drill.change(&path, "promote", "pilot", "Check health gate", 409).await;
    println!("BLOCKED   A failed pilot check kept the third laptop on the baseline.");
    laptops[1].report(&drill, false).await;
    if interactive {
        println!(
            "Open {}/tower/endpoints/rollouts with {OPS} (operator) or {RISK} (risk). Ctrl-C stops the drill.",
            drill.url
        );
        loop {
            tokio::time::sleep(Duration::from_secs(10)).await;
            for laptop in &mut laptops {
                laptop.report(&drill, false).await;
            }
        }
    }
    drill
        .change(&path, "promote", "pilot", "Both devices recovered", 200)
        .await;
    laptops[2].report(&drill, false).await;
    assert_eq!(laptops[2].policy, next);
    println!("PROMOTED  The third laptop received the reviewed policy.");
    drill
        .change(&path, "rollback", "promoted", "Exercise the recovery procedure", 200)
        .await;
    for laptop in &mut laptops {
        laptop.report(&drill, false).await;
        assert_eq!(laptop.policy, baseline);
        laptop.report(&drill, false).await;
    }
    println!("RESTORED  All three laptops returned to the signed baseline.");
}
