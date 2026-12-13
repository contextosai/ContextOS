//! Verify the client binding over real TLS across replicas sharing one ledger.
use std::{
    path::Path,
    sync::{Arc, atomic::Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use contextos_audit::{
    pack_signature::public_key,
    workload_signature::{self, Claims},
};
use contextos_contract::validation::{add_contract_seconds, format_unix_micros};
use contextos_gateway::release_evaluations::ReleaseEvaluationPolicy;
use contextos_store::{MemoryLog, MemoryStore};
use contextosd::{Config, router, tls_server};
use reqwest::Client;
use rustls::pki_types::{CertificateDer, pem::PemObject};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::harness::*;
mod quarantine;
mod renewal;
#[path = "../common/tls.rs"]
mod tls;

const KEY: [u8; 32] = [57; 32];
const RUN: &str = "run_measured";
const RESULTS: &str = "/v1/agent-releases/evaluations";
const ADMIT: &str = "/v1/runs";

fn policy() -> ReleaseEvaluationPolicy {
    serde_json::from_value(json!({
        "rules":[{"agents":["*"],"suites":["refunds"],"require_agent_id_match":true}],
        "workload":{"audience":"support-prod", "max_age_seconds":600, "verifiers":[
            {"tenant_id":TENANT,"kid":"workload-1","public_key":public_key(&KEY)}]}
    }))
    .unwrap()
}

async fn start(config: &Config, store: &Arc<MemoryStore>, log: &Arc<MemoryLog>) -> String {
    let app = router(
        replica_state(config, store.clone(), log.clone()),
        Duration::from_secs(10),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let tls = config.server.tls.clone().unwrap();
    tokio::spawn(async move {
        tls_server::serve(listener, app, tls, std::future::pending())
            .await
            .unwrap();
    });
    format!("https://{addr}")
}

fn hash(dir: &Path, file: &str) -> String {
    let cert = CertificateDer::from_pem_file(dir.join(file)).unwrap();
    format!("sha256:{}", hex::encode(Sha256::digest(cert.as_ref())))
}

struct Peer {
    client: Client,
    spoofed: String,
}

impl Peer {
    async fn post(&self, base: &str, path: &str, body: &Value, status: u16) -> Value {
        let key = if path == RESULTS {
            "judge-key"
        } else if path.ends_with("/claim") || path.ends_with("/settle") {
            "meter-key"
        } else {
            "acme-key"
        };
        let reply = self
            .client
            .post(format!("{base}{path}"))
            .bearer_auth(key)
            .header("contextos-executor-generation", "2")
            .header("x-contextos-peer-cert-sha256", &self.spoofed)
            .json(body)
            .send()
            .await
            .unwrap();
        let code = reply.status().as_u16();
        let value = reply.json::<Value>().await.unwrap();
        assert_eq!(code, status, "{path}: {value}");
        value
    }

    async fn get(&self, base: &str, path: &str) -> Value {
        self.client
            .get(format!("{base}{path}"))
            .bearer_auth("acme-key")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap()
    }
}

fn measured(peer: &str, body: &Value) -> Claims {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let start = format_unix_micros(i64::try_from(now.as_micros()).unwrap() - 120_000_000);
    Claims {
        audience: "support-prod".into(),
        tenant_id: TENANT.into(),
        run_id: RUN.into(),
        agent_id: "agt_support".into(),
        admitted_by: "svc_orchestrator".into(),
        workload_identity: body["run_context"]["agent"]["workload_identity"]
            .as_str()
            .unwrap()
            .into(),
        client_cert_sha256: peer.into(),
        release: artifact("agent_release", "agt_support"),
        expires_at: add_contract_seconds(&start, 1800).unwrap(),
        measured_at: start,
    }
}

fn attach(body: &Value, claims: &Claims) -> Value {
    let mut input = body.clone();
    input["workload_attestation"] = json!(workload_signature::sign(&KEY, "workload-1", claims).unwrap());
    input
}

async fn refusals(peer: &Peer, other: &Peer, base: &str, body: &Value, claims: &Claims) {
    let signed = attach(body, claims);
    assert_eq!(
        peer.post(base, ADMIT, body, 403).await["error"]["code"],
        "workload_attestation_required"
    );
    assert_eq!(
        other.post(base, ADMIT, &signed, 403).await["error"]["code"],
        "workload_signature_invalid"
    );
    let mut replay = run_body("run_replay", 1200);
    replay["contract"]["release_refs"] = body["contract"]["release_refs"].clone();
    assert_eq!(
        peer.post(base, ADMIT, &attach(&replay, claims), 403).await["error"]["code"],
        "workload_signature_invalid"
    );
    let mut wrong = signed.clone();
    wrong["request"]["agent"]["workload_identity"] = json!("spiffe://example.test/different");
    assert_eq!(
        peer.post(base, ADMIT, &wrong, 403).await["error"]["code"],
        "workload_identity_mismatch"
    );
    let mut malformed = signed.clone();
    malformed["workload_attestation"]["client_cert_sha256"] = json!(claims.client_cert_sha256);
    assert_eq!(
        peer.post(base, ADMIT, &malformed, 403).await["error"]["code"],
        "workload_attestation_invalid"
    );
    let mut expired = claims.clone();
    expired.expires_at = add_contract_seconds(&claims.measured_at, 1).unwrap();
    assert_eq!(
        peer.post(base, ADMIT, &attach(body, &expired), 403).await["error"]["code"],
        "workload_attestation_expired"
    );
    let mut changed = claims.clone();
    changed.release["sha256"] = json!(format!("sha256:{}", "ff".repeat(32)));
    assert_eq!(
        peer.post(base, ADMIT, &attach(body, &changed), 403).await["error"]["code"],
        "workload_signature_invalid"
    );
}

async fn model_meter(agent: &Peer, other: &Peer, live: &str, stale: &str) {
    let usage = format!("{ADMIT}/{RUN}/usage");
    let reserve = format!("{usage}/reserve");
    let budget = json!({"kind":"model_call","tokens":200,"cost_cents":1});
    other.post(live, &reserve, &budget, 404).await;
    agent.post(stale, &reserve, &budget, 403).await;
    let reserved = agent.post(live, &reserve, &budget, 201).await;
    let claim = json!({"reservation_id":reserved["reservation_id"], "model":"test"});
    let blocked = other.post(stale, &format!("{usage}/claim"), &claim, 403).await;
    assert_eq!(blocked["error"]["code"], "workload_attestation_expired");
    let settle = json!({"reservation_id":reserved["reservation_id"],"tokens":0,"cost_cents":0});
    other.post(stale, &format!("{usage}/settle"), &settle, 200).await;
}

fn peers() -> Option<(std::path::PathBuf, Peer, Peer)> {
    if std::process::Command::new("openssl").arg("version").output().is_err() {
        eprintln!("skipping TLS integration test without openssl");
        return None;
    }
    let dir = std::env::temp_dir().join(format!("contextos-workload-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir(&dir).unwrap();
    assert!(tls::certificates(&dir));
    assert!(tls::leaf(
        &dir,
        "other",
        "client-ca",
        "URI:spiffe://contextos.test/agent"
    ));
    let digest = hash(&dir, "agent.pem");
    let agent = Peer {
        client: tls::client(&dir, Some("agent")),
        spoofed: format!("sha256:{}", "00".repeat(32)),
    };
    let other = Peer {
        client: tls::client(&dir, Some("other")),
        spoofed: digest.clone(),
    };
    Some((dir, agent, other))
}

#[tokio::test]
async fn only_the_measured_executor_can_use_a_passing_build() {
    let Some((dir, agent, other)) = peers() else { return };
    let digest = hash(&dir, "agent.pem");
    let (mut config, calls) = world_setup(&ALL_CONTROLS).await;
    config.guards.release_evaluations = Some(policy());
    let invalid = Config::parse(&toml::to_string(&config).unwrap())
        .unwrap_err()
        .to_string();
    assert!(invalid.contains("client_ca_path"), "{invalid}");
    config.server.tls = Some(tls::config(&dir, true));
    let mut config = Config::parse(&toml::to_string(&config).unwrap()).unwrap();
    let (store, log) = (Arc::new(MemoryStore::new()), Arc::new(MemoryLog::new()));
    let first = start(&config, &store, &log).await;
    let second = start(&config, &store, &log).await;
    let mut body = run_body(RUN, 1200);
    let claims = measured(&digest, &body);
    body["contract"]["release_refs"]
        .as_array_mut()
        .unwrap()
        .push(claims.release.clone());
    let signed = attach(&body, &claims);
    conforms("WorkloadAttestation", &signed["workload_attestation"]);
    assert_eq!(
        agent.post(&first, ADMIT, &signed, 403).await["error"]["code"],
        "release_unevaluated"
    );
    let result = json!({"release":claims.release,"suite_id":"refunds","suite_version":"1","cases_passed":4,
        "cases_total":4,"outcome":"passed","report_ref":"evals://test"});
    agent.post(&first, RESULTS, &result, 201).await;
    let snapshot = agent
        .post(
            &first,
            &format!("{RESULTS}/query"),
            &json!({"agent_id":claims.agent_id,"release":claims.release}),
            200,
        )
        .await;
    assert_eq!(snapshot["gate"]["workload_required"], true);
    assert!(snapshot["gate"]["workload"].is_null());
    refusals(&agent, &other, &first, &body, &claims).await;
    let plain = serve(router(
        replica_state(&config, store.clone(), log.clone()),
        Duration::from_secs(10),
    ))
    .await;
    let forged = Peer {
        client: Client::new(),
        spoofed: digest.clone(),
    };
    assert_eq!(
        forged.post(&plain, ADMIT, &signed, 403).await["error"]["code"],
        "workload_certificate_required"
    );
    agent.post(&first, ADMIT, &signed, 201).await;
    agent.post(&second, ADMIT, &signed, 409).await;
    let path = format!("{ADMIT}/{RUN}/tool-calls");
    let call = tool_call(RUN, "tc_workload", 777);
    other.post(&second, &path, &call, 404).await;
    other.post(&second, &format!("{path}/check"), &call, 404).await;
    other
        .post(
            &second,
            &format!("{ADMIT}/{RUN}/takeover"),
            &json!({"expected_generation":2}),
            404,
        )
        .await;
    forged.post(&plain, &path, &call, 404).await;
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let mut strict = policy();
    strict.workload.as_mut().unwrap().max_age_seconds = 60;
    config.guards.release_evaluations = Some(strict);
    let stale = start(&config, &store, &log).await;
    model_meter(&agent, &other, &second, &stale).await;
    let refusal = agent.post(&stale, &path, &call, 200).await;
    assert_eq!(
        refusal["report"]["reason_codes"],
        json!(["workload_attestation_expired"])
    );
    let mut rotated = policy();
    rotated.workload.as_mut().unwrap().verifiers[0].kid = "workload-2".into();
    for rules in [Some(rotated), None] {
        config.guards.release_evaluations = rules;
        let retired = start(&config, &store, &log).await;
        if config.guards.release_evaluations.is_none() {
            assert_eq!(
                agent.post(&retired, ADMIT, &signed, 403).await["error"]["code"],
                "workload_verifier_untrusted"
            );
        }
        let refusal = agent.post(&retired, &path, &call, 200).await;
        assert_eq!(
            refusal["report"]["reason_codes"],
            json!(["workload_verifier_untrusted"])
        );
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let sent = agent.post(&second, &path, &call, 200).await;
    assert_eq!(sent["result"]["status"], "paused", "{sent}");
    let op = sent["report"]["operation_id"].as_str().unwrap();
    let reconcile = format!("{ADMIT}/{RUN}/operations/{op}/reconcile");
    let resolved = agent.post(&stale, &reconcile, &json!({"source":"provider"}), 200).await;
    assert_eq!(resolved["status"], "resolved");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let audit = agent.get(&second, "/v1/audit/entries?from=1&limit=1000").await;
    let evidence = agent.get(&second, &format!("{ADMIT}/{RUN}/evidence")).await;
    for view in [&audit, &evidence] {
        let text = view.to_string();
        assert!(!text.contains(&digest));
        assert!(!text.contains(signed["workload_attestation"]["signature"].as_str().unwrap()));
    }
    let entries = audit["entries"].as_array().unwrap();
    let pass = entries
        .iter()
        .find(|e| e["kind"] == "release_evaluation_passed")
        .unwrap();
    conforms("ReleaseGate", &pass["payload"]["gate"]);
    let proof = &pass["payload"]["gate"]["workload"];
    assert_eq!(proof["verified_kid"], "workload-1");
    assert_eq!(
        proof["expires_at"],
        add_contract_seconds(&claims.measured_at, 600).unwrap()
    );
    assert!(proof["statement_sha256"].as_str().unwrap().starts_with("sha256:"));
    std::fs::remove_dir_all(dir).unwrap();
}
