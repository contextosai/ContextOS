//! Signed, independent release reports over HTTP, sharing state across replicas.
use contextos_audit::{evaluation_signature, pack_signature::public_key};
use contextos_contract::canonical::sha256_canonical;
use contextos_gateway::release_evaluations::ReleaseEvaluationPolicy;
use contextos_store::{DocKey, DocKind, DocumentStore};
use serde_json::{Value, json};
use std::sync::atomic::Ordering;

use crate::harness::*;

const KEY: [u8; 32] = [17; 32];
const EVALUATOR: &str = "svc_quality_judge";
const PATH: &str = "/v1/agent-releases/evaluations";
const FIRST: &str = "2020-07-01T00:00:00.123Z";
const SECOND: &str = "2020-07-01T00:00:00.124Z";
const THIRD: &str = "2020-07-01T00:00:00.125Z";

fn policy() -> Value {
    json!({"rules":[{"agents":["agt_support"],"suites":["refunds"],"suite_versions":{"refunds":"3"}}],
        "signers":[{"tenant_id":TENANT, "suite_id":"refunds","evaluator":EVALUATOR,"kid":"quality",
        "public_key":public_key(&KEY)}]})
}

async fn signed(expiry: bool) -> World {
    world_with(&ALL_CONTROLS, 2, |config| {
        let mut rules = policy();
        if expiry {
            rules["rules"][0]["max_age_seconds"] = json!(60);
        }
        let rules: ReleaseEvaluationPolicy = serde_json::from_value(rules).unwrap();
        rules.validate().unwrap();
        config.guards.release_evaluations = Some(rules);
    })
    .await
}

fn release() -> Value {
    artifact("agent_release", "agt_support")
}

fn report(at: &str, passed: bool) -> Value {
    let mut body = json!({"release":release(),"suite_id":"refunds","suite_version":"3",
        "outcome":if passed {"passed"} else {"failed"}, "cases_total":40,
        "cases_passed":if passed {40} else {39}, "report_ref":"evals://refunds/report"});
    body["attestation"] = json!(evaluation_signature::sign(&KEY, TENANT, EVALUATOR, &body, "quality", at).unwrap());
    body
}

async fn post(base: &str, path: &str, key: &str, body: &Value) -> (u16, Value) {
    let response = reqwest::Client::new()
        .post(format!("{base}{path}"))
        .bearer_auth(key)
        .json(body)
        .send()
        .await
        .unwrap();
    (response.status().as_u16(), response.json().await.unwrap())
}

async fn record(base: &str, body: &Value) -> (u16, Value) {
    post(base, PATH, "judge-key", body).await
}

async fn query(w: &World) -> (u16, Value) {
    post(
        &w.base,
        &format!("{PATH}/query"),
        "acme-key",
        &json!({
            "release":release(),"agent_id":"agt_support","admitted_by":"svc_orchestrator"
        }),
    )
    .await
}

async fn start(w: &World, id: &str) -> u16 {
    let mut body = run_body(id, 1200);
    body["contract"]["release_refs"].as_array_mut().unwrap().push(release());
    admit(w, &body).await.status().as_u16()
}

fn doc_key() -> DocKey {
    let mut r = release();
    r.as_object_mut().unwrap().remove("artifact_type");
    DocKey::new(TENANT, DocKind::ReleaseEvaluations, sha256_canonical(&r).unwrap())
}

#[tokio::test]
async fn stale_retries_cannot_clear_a_newer_failure_on_another_replica() {
    let w = signed(false).await;
    let first = report(FIRST, true);
    let (code, original) = record(&w.base, &first).await;
    assert_eq!(code, 201, "{original}");
    assert_eq!(record(&w.bases[1], &first).await, (200, original.clone()));
    let run = "signed_replay";
    assert_eq!(start(&w, run).await, 201);
    let failed = report(SECOND, false);
    assert_eq!(record(&w.bases[1], &failed).await.0, 201);
    for stale in [
        &first,
        &report(SECOND, true),
        &report("2020-07-01T00:00:00.1240Z", true),
    ] {
        let (status, out) = record(&w.base, stale).await;
        assert_eq!(status, 409, "{out}");
        assert_eq!(out["error"]["code"], "evaluation_stale");
    }
    let (status, snapshot) = query(&w).await;
    assert_eq!(status, 200);
    conforms("ReleaseGate", &snapshot["gate"]);
    assert_eq!(snapshot["results"].as_array().unwrap().len(), 2);
    let suite = &snapshot["gate"]["suites"][0];
    assert_eq!(suite["status"], "failed");
    assert_eq!(suite["verified_kid"], "quality");
    assert_eq!(suite["completed_at"], SECOND);
    assert_eq!(suite["statement_sha256"], snapshot["results"][1]["statement_sha256"]);
    assert_eq!(snapshot["results"][0], original);
    let call = tool_call(run, "tc_signed", 120_000);
    assert_eq!(dispatch(&w, run, &call).await["report"]["status"], "blocked");
    assert_eq!(w.provider_calls.load(Ordering::SeqCst), 0);
    assert_eq!(record(&w.base, &report(THIRD, true)).await.0, 201);
    assert_eq!(dispatch(&w, run, &call).await["result"]["status"], "completed");
    assert_eq!(w.provider_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn signing_covers_the_authenticated_identity_and_every_field() {
    let w = signed(false).await;
    let good = report(FIRST, true);
    let mut plain = good.clone();
    plain.as_object_mut().unwrap().remove("attestation");
    assert_eq!(record(&w.base, &plain).await.1["error"]["code"], "signature_required");
    assert_eq!(post(&w.base, PATH, "agent-judge-key", &good).await.0, 403);
    for (pointer, value) in [
        ("/release/version", json!("other")),
        ("/release/sha256", json!(format!("sha256:{}", "02".repeat(32)))),
        ("/report_ref", json!("changed")),
        ("/outcome", json!("failed")),
        ("/suite_version", json!("other")),
        ("/attestation/completed_at", json!(SECOND)),
        ("/attestation/signature", json!("bad")),
        ("/attestation/kid", json!("other")),
    ] {
        let mut changed = good.clone();
        *changed.pointer_mut(pointer).unwrap() = value;
        assert_eq!(record(&w.base, &changed).await.0, 403, "{pointer}");
    }
    let mut wrong_tenant = plain.clone();
    wrong_tenant["attestation"] =
        json!(evaluation_signature::sign(&KEY, "tenant_other", EVALUATOR, &plain, "quality", FIRST).unwrap());
    assert_eq!(record(&w.base, &wrong_tenant).await.0, 403);
    assert_eq!(record(&w.base, &report("9999-01-01T00:00:00Z", true)).await.0, 422);
    assert_eq!(query(&w).await.1["results"], json!([]));
}

#[tokio::test]
async fn freshness_runs_from_signed_completion_and_survives_retries() {
    let w = signed(true).await;
    let body = report(FIRST, true);
    assert_eq!(record(&w.base, &body).await.0, 201);
    assert_eq!(record(&w.bases[1], &body).await.0, 200);
    let (_, snapshot) = query(&w).await;
    let check = &snapshot["gate"]["suites"][0];
    assert_eq!(check["status"], "expired", "{snapshot}");
    assert_eq!(check["expires_at"], "2020-07-01T00:01:00.123Z");
    assert_eq!(start(&w, "run_expired").await, 403);
}

#[tokio::test]
async fn the_live_gate_reverifies_stored_results_and_current_keys() {
    let w = signed(false).await;
    assert_eq!(record(&w.base, &report(FIRST, true)).await.0, 201);
    assert_eq!(start(&w, "run_verified").await, 201);
    let key = doc_key();
    let mut doc = w.state.store.get(&key).await.unwrap().unwrap();
    doc.body["results"][0]["report_ref"] = json!("different");
    w.state
        .store
        .compare_and_swap(&key, doc.revision, &doc.body)
        .await
        .unwrap();
    let (_, snapshot) = query(&w).await;
    assert_eq!(snapshot["gate"]["suites"][0]["status"], "signature_invalid");
    let out = dispatch(&w, "run_verified", &tool_call("run_verified", "tc_stored", 120_000)).await;
    assert_eq!(out["report"]["status"], "blocked");
    assert_eq!(w.provider_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn an_interrupted_write_hides_the_old_pass_until_recovered() {
    let w = signed(false).await;
    assert_eq!(record(&w.base, &report(FIRST, true)).await.0, 201);
    let failure = report(SECOND, false);
    let key = doc_key();
    let mut doc = w.state.store.get(&key).await.unwrap().unwrap();
    let mut result = failure.clone();
    let proof = serde_json::from_value(result.as_object_mut().unwrap().remove("attestation").unwrap()).unwrap();
    let digest = evaluation_signature::verify(&public_key(&KEY), TENANT, EVALUATOR, &result, &proof).unwrap();
    doc.body["signed_heads"]["refunds"] = json!({"completed_at":SECOND,"statement_sha256":digest,"audit_sequence":null, "pending":{"id":"crashed","until":"2020-07-01T01:00:00Z"}});
    w.state
        .store
        .compare_and_swap(&key, doc.revision, &doc.body)
        .await
        .unwrap();
    assert_eq!(start(&w, "run_interrupted").await, 503);
    assert_eq!(record(&w.base, &report(FIRST, true)).await.0, 409);
    assert_eq!(record(&w.bases[1], &failure).await.0, 201);
    assert_eq!(query(&w).await.1["gate"]["suites"][0]["status"], "failed");
}

#[tokio::test]
async fn concurrent_submissions_cannot_regress_the_signed_timeline() {
    let w = signed(false).await;
    let older = report(FIRST, true);
    let newer = report(SECOND, false);
    let (a, b) = tokio::join!(record(&w.base, &older), record(&w.bases[1], &newer));
    assert!(matches!(a.0, 201 | 409), "{a:?}");
    assert_eq!(b.0, 201, "{b:?}");
    assert_eq!(query(&w).await.1["gate"]["suites"][0]["status"], "failed");
}

#[test]
fn signed_suite_pins_and_keys_are_validated() {
    for (field, value) in [
        ("/signers/0/public_key", json!("bad")),
        ("/signers/0/kid", json!("*")),
        ("/rules/0/suite_versions", json!({})),
        ("/signers/0/evaluator", json!("agt_support")),
    ] {
        let mut config = policy();
        *config.pointer_mut(field).unwrap() = value;
        assert!(
            serde_json::from_value::<ReleaseEvaluationPolicy>(config)
                .unwrap()
                .validate()
                .is_err()
        );
    }
}

#[tokio::test]
async fn concurrent_identical_retries_share_one_receipt_and_audit_entry() {
    let w = signed(false).await;
    let body = report(FIRST, true);
    let (a, b) = tokio::join!(record(&w.base, &body), record(&w.bases[1], &body));
    assert!(matches!((a.0, b.0), (200, 201) | (201, 200)), "{a:?} {b:?}");
    assert_eq!(a.1, b.1);
    let entries: Value = reqwest::Client::new()
        .get(format!("{}/v1/audit/entries?from=1&limit=1000", w.base))
        .bearer_auth("acme-key")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let reports = entries["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["kind"] == "release_evaluation_recorded")
        .count();
    assert_eq!(reports, 1);
}

#[tokio::test]
async fn signing_requires_new_evidence_after_migration_or_key_removal() {
    let mut w = world(&ALL_CONTROLS).await;
    let mut unsigned = report(FIRST, true);
    unsigned.as_object_mut().unwrap().remove("attestation");
    assert_eq!(record(&w.base, &unsigned).await.0, 201);
    let switch = |mut config: contextosd::config::Config, policy: Value| {
        config.guards.release_evaluations = Some(serde_json::from_value(policy).unwrap());
        let state = replica_state(&config, w.state.store.clone(), w.state.audit.log().clone());
        serve(contextosd::router(state, std::time::Duration::from_secs(10)))
    };
    w.base = switch(world_setup(&ALL_CONTROLS).await.0, policy()).await;
    assert_eq!(query(&w).await.1["gate"]["suites"][0]["status"], "signature_required");
    assert_eq!(record(&w.base, &report(SECOND, true)).await.0, 201);
    assert_eq!(query(&w).await.1["gate"]["status"], "passed");
    let mut rotated = policy();
    rotated["signers"][0]["kid"] = json!("replacement");
    rotated["signers"][0]["public_key"] = json!(public_key(&[31; 32]));
    w.base = switch(world_setup(&ALL_CONTROLS).await.0, rotated).await;
    assert_eq!(query(&w).await.1["gate"]["suites"][0]["status"], "signer_untrusted");
    assert_eq!(start(&w, "run_removed_key").await, 403);
    let mut fresh = unsigned;
    fresh["attestation"] =
        json!(evaluation_signature::sign(&[31; 32], TENANT, EVALUATOR, &fresh, "replacement", THIRD).unwrap());
    assert_eq!(record(&w.base, &fresh).await.0, 201);
    assert_eq!(start(&w, "run_new_key").await, 201);
}

#[tokio::test]
async fn signed_order_survives_history_eviction_and_other_suite_writes() {
    let w = signed(false).await;
    assert_eq!(record(&w.base, &report(SECOND, false)).await.0, 201);
    let key = doc_key();
    let mut doc = w.state.store.get(&key).await.unwrap().unwrap();
    let previous = &doc.body["results"][0];
    let mut unrelated = previous.clone();
    for field in ["attestation", "statement_sha256"] {
        unrelated.as_object_mut().unwrap().remove(field);
    }
    unrelated["suite_id"] = json!("another");
    let first = previous["audit_sequence"].as_u64().unwrap();
    // Simulate the other 256 rows that pushed the signed failure out of history.
    doc.body["results"] = json!(
        (1..=256)
            .map(|i| {
                unrelated["audit_sequence"] = json!(first + i);
                unrelated.clone()
            })
            .collect::<Vec<_>>()
    );
    w.state
        .store
        .compare_and_swap(&key, doc.revision, &doc.body)
        .await
        .unwrap();
    assert_eq!(query(&w).await.1["gate"]["suites"][0]["status"], "missing");
    assert_eq!(record(&w.base, &report(FIRST, true)).await.0, 409);
    assert_eq!(record(&w.base, &report(SECOND, false)).await.0, 409);
}

#[tokio::test]
async fn strict_report_policy_requires_signed_commitments_and_accepts_failures() {
    let w = world_with(&ALL_CONTROLS, 2, |config| {
        let mut p = policy();
        p["rules"][0]["require_report"] = json!(true);
        let rules: ReleaseEvaluationPolicy = serde_json::from_value(p).unwrap();
        rules.validate().unwrap();
        config.guards.release_evaluations = Some(rules);
    })
    .await;
    let mut body = report(FIRST, true);
    assert_eq!(record(&w.base, &body).await.0, 422);
    body.as_object_mut().unwrap().remove("attestation");
    body["report_evidence"] = json!({"report_sha256":format!("sha256:{}","12".repeat(32)),"manifest_sha256":format!("sha256:{}","34".repeat(32))});
    body["attestation"] = json!(evaluation_signature::sign(&KEY, TENANT, EVALUATOR, &body, "quality", FIRST).unwrap());
    assert_eq!(record(&w.bases[1], &body).await.0, 201);
    let (_, response) = query(&w).await;
    assert_eq!(response["gate"]["status"], "passed", "{response}");
    assert_eq!(response["gate"]["suites"][0]["report_required"], true);
    body["report_evidence"]["manifest_sha256"] = json!(format!("sha256:{}", "00".repeat(32)));
    assert_eq!(record(&w.base, &body).await.0, 403);
    assert_eq!(record(&w.base, &report(SECOND, false)).await.0, 201);
    assert_eq!(query(&w).await.1["gate"]["status"], "blocked");
}
