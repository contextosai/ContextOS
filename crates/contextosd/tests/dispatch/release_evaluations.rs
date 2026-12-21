//! `[guards.release_evaluations]`: an agent release is admitted only after the suites
//! the deployment requires passed on it, recorded by an independent evaluator.

use contextos_gateway::release_evaluations::{EvaluationRule, ReleaseEvaluationPolicy};
use serde_json::{Value, json};

use crate::harness::*;

fn release() -> Value {
    json!({"artifact_type": "agent_release", "artifact_id": "agt_support", "version": "2026.11.2",
        "sha256": format!("sha256:{}", "ab".repeat(32))})
}

async fn post(w: &World, path: &str, key: &str, body: Value) -> (u16, Value) {
    let response = reqwest::Client::new()
        .post(format!("{}{path}", w.base))
        .bearer_auth(key)
        .json(&body)
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    (status, response.json().await.unwrap_or(Value::Null))
}

fn result(outcome: &str, passed: u64) -> Value {
    json!({"release": release(), "suite_id": "refund_regression", "suite_version": "3", "outcome": outcome,
        "cases_passed": passed, "cases_total": 40, "report_ref": "evals://refund_regression/3/run-881"})
}

async fn try_admit(w: &World, run: &str, with_release: bool) -> (u16, Value) {
    let mut body = run_body(run, 1200);
    if with_release {
        body["contract"]["release_refs"].as_array_mut().unwrap().push(release());
    }
    let response = admit(w, &body).await;
    let status = response.status().as_u16();
    (status, response.json().await.unwrap_or(Value::Null))
}

#[tokio::test]
async fn a_release_runs_only_after_its_required_suites_pass() {
    let w = world_with(&ALL_CONTROLS, 1, |c| {
        c.guards.release_evaluations = Some(ReleaseEvaluationPolicy {
            workload: None,
            signers: vec![],
            rules: vec![EvaluationRule {
                agents: vec!["agt_support".into()],
                suites: vec!["refund_regression".into()],
                ..EvaluationRule::default()
            }],
        });
    })
    .await;
    let (status, body) = try_admit(&w, "run_rel_1", false).await;
    assert_eq!(
        (status, body["error"]["code"].as_str()),
        (403, Some("agent_release_missing")),
        "{body}"
    );
    let (status, body) = try_admit(&w, "run_rel_2", true).await;
    assert_eq!(
        (status, body["error"]["code"].as_str()),
        (403, Some("release_unevaluated")),
        "{body}"
    );
    assert_eq!(body["error"]["detail"]["missing_suites"], json!(["refund_regression"]));

    // Only an evaluator records results, and a pass is a pass of every case.
    assert_eq!(
        post(&w, "/v1/agent-releases/evaluations", "acme-key", result("passed", 40))
            .await
            .0,
        403
    );
    assert_eq!(
        post(&w, "/v1/agent-releases/evaluations", "judge-key", result("passed", 39))
            .await
            .0,
        422
    );
    assert_eq!(
        post(&w, "/v1/agent-releases/evaluations", "judge-key", result("failed", 31))
            .await
            .0,
        201
    );
    assert_eq!(
        try_admit(&w, "run_rel_3", true).await.0,
        403,
        "a failed suite does not count"
    );
    assert_eq!(
        post(&w, "/v1/agent-releases/evaluations", "judge-key", result("passed", 40))
            .await
            .0,
        201
    );
    let (status, body) = try_admit(&w, "run_rel_4", true).await;
    assert_eq!(status, 201, "{body}");
    // A later failure stops the release again.
    assert_eq!(
        post(&w, "/v1/agent-releases/evaluations", "judge-key", result("failed", 12))
            .await
            .0,
        201
    );
    assert_eq!(try_admit(&w, "run_rel_5", true).await.0, 403);

    let (status, listed) = post(
        &w,
        "/v1/agent-releases/evaluations/query",
        "acme-key",
        json!({"release": release()}),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(listed["results"].as_array().unwrap().len(), 3);
}

#[tokio::test]
async fn other_agents_and_unconfigured_deployments_are_not_gated() {
    let w = world_with(&ALL_CONTROLS, 1, |c| {
        c.guards.release_evaluations = Some(ReleaseEvaluationPolicy {
            workload: None,
            signers: vec![],
            rules: vec![EvaluationRule {
                agents: vec!["agt_other".into()],
                suites: vec!["safety".into()],
                ..EvaluationRule::default()
            }],
        });
    })
    .await;
    assert_eq!(try_admit(&w, "run_free", false).await.0, 201);
}

fn suite_result(version: &str, passed: u64, total: u64) -> Value {
    json!({"release": release(), "suite_id": "refund_regression", "suite_version": version, "outcome": "passed",
        "cases_passed": passed, "cases_total": total, "report_ref": "evals://refund_regression/run"})
}

#[tokio::test]
async fn a_pass_counts_only_at_the_pinned_version_and_case_floor() {
    let w = world_with(&ALL_CONTROLS, 1, |c| {
        c.guards.release_evaluations = Some(
            serde_json::from_value(
                json!({"rules": [{"agents": ["agt_support"], "suites": ["refund_regression"],
                "min_cases": 30, "suite_versions": {"refund_regression": "3"}}]}),
            )
            .unwrap(),
        );
    })
    .await;
    // A one-case pass, and a full pass of an older suite version, do not count.
    for (version, total) in [("3", 1), ("2", 40)] {
        let (status, body) = post(
            &w,
            "/v1/agent-releases/evaluations",
            "judge-key",
            suite_result(version, total, total),
        )
        .await;
        assert_eq!(status, 201, "{body}");
        let (status, body) = try_admit(&w, &format!("run_floor_{version}"), true).await;
        assert_eq!(
            (status, body["error"]["code"].as_str()),
            (403, Some("release_unevaluated")),
            "{body}"
        );
    }
    assert_eq!(
        post(
            &w,
            "/v1/agent-releases/evaluations",
            "judge-key",
            suite_result("3", 40, 40)
        )
        .await
        .0,
        201
    );
    let (status, body) = try_admit(&w, "run_floor_ok", true).await;
    assert_eq!(status, 201, "{body}");
}

async fn gated() -> World {
    world_with(&ALL_CONTROLS, 2, |c| {
        c.guards.release_evaluations = Some(
            serde_json::from_value(json!({
                "rules": [{"agents":["agt_support"],"suites":["refund_regression"]}]
            }))
            .unwrap(),
        );
    })
    .await
}

const RECORD: &str = "/v1/agent-releases/evaluations";

#[tokio::test]
async fn a_later_failure_stops_live_calls_on_every_replica_and_a_fresh_pass_recovers() {
    use std::sync::atomic::Ordering;
    let mut w = gated().await;
    assert_eq!(post(&w, RECORD, "judge-key", result("passed", 40)).await.0, 201);
    let run = "run_live_gate";
    assert_eq!(try_admit(&w, run, true).await.0, 201);
    assert_eq!(post(&w, RECORD, "judge-key", result("failed", 39)).await.0, 201);
    w.base = w.bases[1].clone();
    let call = tool_call(run, "tc_1", 120_000);
    let out = dispatch(&w, run, &call).await;
    assert_eq!(out["report"]["status"], "blocked", "{out}");
    assert_eq!(out["report"]["reason_codes"], json!(["release_unevaluated"]));
    assert!(out["report"]["attempt_id"].is_null());
    let (_, checked) = post(
        &w,
        &format!("/v1/runs/{run}/tool-calls/check"),
        "acme-key",
        call.clone(),
    )
    .await;
    assert_eq!(checked["check"]["status"], "blocked", "{checked}");
    let (_, mcp) = post(&w, &format!("/v1/runs/{run}/mcp"), "acme-key",
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"adp_payments.issue_refund",
            "arguments":call["args"],"_meta":{"io.contextos/evidenceRefs":call["evidence_refs"],"io.contextos/toolCallId":"tc_mcp","io.contextos/executorGeneration":2}}})).await;
    assert_eq!(mcp["result"]["isError"], true, "{mcp}");
    assert!(mcp.to_string().contains("release_unevaluated"), "{mcp}");
    assert_eq!(w.provider_calls.load(Ordering::SeqCst), 0);
    assert_eq!(post(&w, RECORD, "judge-key", result("passed", 40)).await.0, 201);
    let out = dispatch(&w, run, &call).await;
    assert_eq!(out["result"]["status"], "completed", "{out}");
    assert_eq!(w.provider_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn evidence_is_scoped_to_the_tenant_and_exact_build() {
    let w = world_with(&ALL_CONTROLS, 1, |config| {
        config.guards.release_evaluations =
            Some(serde_json::from_value(json!({"rules":[{"agents":["*"],"suites":["refund_regression"]}]})).unwrap());
        config.api_keys.push(contextosd::config::ApiKey {
            key_sha256: contextosd::auth::hash_api_key("other-reader"),
            tenant_id: "tenant_other".into(),
            principal_id: "other_reader".into(),
            scopes: vec!["audit:read".into()],
            agent_ids: None,
            key_id: None,
            expires_at: None,
            roles: Vec::new(),
            deployment_roles: Vec::new(),
        });
    })
    .await;
    assert_eq!(post(&w, RECORD, "judge-key", result("passed", 40)).await.0, 201);
    let query = format!("{RECORD}/query");
    let request = json!({"release":release(),"agent_id":"agt_support"});
    let (code, other) = post(&w, &query, "other-reader", request.clone()).await;
    assert_eq!(code, 200, "{other}");
    assert_eq!(other["results"], json!([]));
    assert_eq!(other["gate"]["status"], "blocked");
    for (field, value) in [
        ("artifact_id", json!("other")),
        ("version", json!("2026.11.3")),
        ("sha256", json!(format!("sha256:{}", "cd".repeat(32)))),
    ] {
        let mut changed = request.clone();
        changed["release"][field] = value;
        let (code, other) = post(&w, &query, "acme-key", changed).await;
        assert_eq!(code, 200, "{other}");
        assert_eq!(other["results"], json!([]));
        assert_eq!(other["gate"]["suites"][0]["status"], "missing");
    }
    assert_eq!(
        post(&w, &query, "acme-key", request).await.1["gate"]["status"],
        "passed"
    );
}

#[tokio::test]
async fn mismatched_stored_evidence_fails_closed_during_a_run() {
    use contextos_contract::canonical::sha256_canonical;
    use contextos_store::{DocKey, DocKind, DocumentStore};
    use std::sync::atomic::Ordering;

    let w = gated().await;
    assert_eq!(post(&w, RECORD, "judge-key", result("passed", 40)).await.0, 201);
    let run = "run_corrupt_history";
    assert_eq!(try_admit(&w, run, true).await.0, 201);
    let mut identity = release();
    identity.as_object_mut().unwrap().remove("artifact_type");
    let key = DocKey::new(
        TENANT,
        DocKind::ReleaseEvaluations,
        sha256_canonical(&identity).unwrap(),
    );
    let mut doc = w.state.store.get(&key).await.unwrap().unwrap();
    doc.body["results"][0]["release"]["version"] = json!("other");
    w.state
        .store
        .compare_and_swap(&key, doc.revision, &doc.body)
        .await
        .unwrap();
    assert_eq!(try_admit(&w, "run_new", true).await.0, 503);
    let out = dispatch(&w, run, &tool_call(run, "tc_invalid", 120_000)).await;
    assert_eq!(out["error"]["code"], "dispatch_unavailable", "{out}");
    assert_eq!(w.provider_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_regression_still_allows_resolution_of_an_effect_already_sent() {
    use std::sync::atomic::Ordering;
    let w = gated().await;
    let run = "run_pending_release";
    assert_eq!(post(&w, RECORD, "judge-key", result("passed", 40)).await.0, 201);
    assert_eq!(try_admit(&w, run, true).await.0, 201);
    let pending = dispatch(&w, run, &tool_call(run, "tc_task", 777)).await;
    assert_eq!(pending["result"]["status"], "paused", "{pending}");
    let operation = pending["report"]["operation_id"].as_str().unwrap();
    assert_eq!(post(&w, RECORD, "judge-key", result("failed", 39)).await.0, 201);
    let resolved: Value = executor_client(2)
        .post(format!("{}/v1/runs/{run}/operations/{operation}/reconcile", w.base))
        .bearer_auth("acme-key")
        .json(&json!({"source":"provider"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(resolved["status"], "resolved", "{resolved}");
    assert_eq!(resolved["outcome"], "confirmed");
    assert_eq!(w.provider_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn an_empty_suite_is_never_a_pass() {
    let w = gated().await;
    assert_eq!(post(&w, RECORD, "judge-key", suite_result("3", 0, 0)).await.0, 422);
}

#[tokio::test]
async fn an_ambiguous_agent_release_and_self_evaluation_do_not_admit() {
    let w = gated().await;
    assert_eq!(post(&w, RECORD, "agent-judge-key", result("passed", 40)).await.0, 201);
    assert_eq!(try_admit(&w, "run_self", true).await.0, 403);
    assert_eq!(post(&w, RECORD, "judge-key", result("passed", 40)).await.0, 201);
    let mut body = run_body("run_many", 1200);
    body["contract"]["release_refs"]
        .as_array_mut()
        .unwrap()
        .extend([release(), artifact("agent_release", "other")]);
    let response = admit(&w, &body).await;
    assert_eq!(response.status(), 403);
    assert_eq!(
        response.json::<Value>().await.unwrap()["error"]["code"],
        "agent_release_ambiguous"
    );
}

#[tokio::test]
async fn a_failed_parent_stops_existing_and_new_delegates_even_with_their_own_pass() {
    let w = gated().await;
    assert_eq!(post(&w, RECORD, "judge-key", result("passed", 40)).await.0, 201);
    let (_, parent) = try_admit(&w, "run_parent", true).await;
    let mut other = result("passed", 40);
    other["release"]["version"] = json!("next");
    assert_eq!(post(&w, RECORD, "judge-key", other.clone()).await.0, 201);
    let child = |id| {
        let mut body = child_of(&parent, "run_parent", id, "ctxpack.support@5.2.0");
        body["delegation"]["effect_policy"] = json!("isolate_until_accepted");
        body["contract"]["release_refs"]
            .as_array_mut()
            .unwrap()
            .push(other["release"].clone());
        body
    };
    let admitted = admit(&w, &child("run_child")).await;
    assert_eq!(admitted.status(), 201, "{}", admitted.text().await.unwrap());
    assert_eq!(post(&w, RECORD, "judge-key", result("failed", 12)).await.0, 201);
    let out = dispatch(&w, "run_child", &tool_call("run_child", "tc", 120_000)).await;
    assert_eq!(out["report"]["reason_codes"], json!(["release_unevaluated"]), "{out}");
    let refused = admit(&w, &child("run_sibling")).await;
    assert_eq!(refused.status(), 422);
    assert_eq!(
        refused.json::<Value>().await.unwrap()["error"]["detail"],
        json!(["release_unevaluated"])
    );
}

#[tokio::test]
async fn model_claims_stop_but_usage_settlement_survives() {
    let w = gated().await;
    assert_eq!(post(&w, RECORD, "judge-key", result("passed", 40)).await.0, 201);
    let run = "run_model";
    assert_eq!(try_admit(&w, run, true).await.0, 201);
    let reserve = || {
        executor_client(2)
            .post(format!("{}/v1/runs/{run}/usage/reserve", w.base))
            .bearer_auth("acme-key")
            .json(&json!({"kind":"model_call","tokens":200,"cost_cents":1}))
            .send()
    };
    let reservation: Value = reserve().await.unwrap().json().await.unwrap();
    assert_eq!(post(&w, RECORD, "judge-key", result("failed", 39)).await.0, 201);
    assert_eq!(reserve().await.unwrap().status(), 403);
    let (status, body) = post(
        &w,
        &format!("/v1/runs/{run}/usage/claim"),
        "meter-key",
        json!({"reservation_id":reservation["reservation_id"],"model":"test"}),
    )
    .await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["error"]["code"], "release_unevaluated");
    let (status, body) = post(
        &w,
        &format!("/v1/runs/{run}/usage/settle"),
        "meter-key",
        json!({"reservation_id":reservation["reservation_id"],"tokens":0,"cost_cents":0}),
    )
    .await;
    assert_eq!(status, 200, "{body}");
}

async fn audit(w: &World) -> Vec<Value> {
    let response: Value = reqwest::Client::new()
        .get(format!("{}/v1/audit/entries?from=1&limit=1000", w.base))
        .bearer_auth("acme-key")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    response["entries"].as_array().unwrap().clone()
}

#[tokio::test]
async fn a_failure_while_authorizing_withholds_the_claim_and_releases_capacity() {
    use std::sync::{Arc, atomic::Ordering};
    let entered = Arc::new(tokio::sync::Notify::new());
    let resume = Arc::new(tokio::sync::Notify::new());
    let (notify, wait) = (entered.clone(), resume.clone());
    let url = serve(
        axum::Router::new().fallback(axum::routing::post(move |axum::Json(r): axum::Json<Value>| {
            let (notify, wait) = (notify.clone(), wait.clone());
            async move {
                notify.notify_one();
                wait.notified().await;
                axum::Json(authority_facts(&r))
            }
        })),
    )
    .await;
    let w = world_with(&ALL_CONTROLS, 1, |c| {
        c.guards.release_evaluations = Some(
            serde_json::from_value(json!({
                "rules":[{"agents":["*"],"suites":["refund_regression"]}]
            }))
            .unwrap(),
        );
        c.providers.as_mut().unwrap().authority.url = url;
    })
    .await;
    assert_eq!(post(&w, RECORD, "judge-key", result("passed", 40)).await.0, 201);
    let run = "run_slow";
    let mut body = run_body(run, 1200);
    body["limits"]["tool_calls"] = json!(1);
    body["contract"]["release_refs"].as_array_mut().unwrap().push(release());
    assert_eq!(admit(&w, &body).await.status(), 201);
    let call = tool_call(run, "tc_slow", 120_000);
    let fail = async {
        tokio::time::timeout(std::time::Duration::from_secs(5), entered.notified())
            .await
            .unwrap();
        assert_eq!(post(&w, RECORD, "judge-key", result("failed", 39)).await.0, 201);
        resume.notify_one();
    };
    let (out, ()) = tokio::join!(dispatch(&w, run, &call), fail);
    assert_eq!(out["report"]["status"], "blocked", "{out}");
    assert!(out["report"]["attempt_id"].is_string());
    assert_eq!(w.provider_calls.load(Ordering::SeqCst), 0);
    let entries = audit(&w).await;
    assert!(
        entries
            .iter()
            .any(|e| e["kind"] == "effect_observation" && e["payload"]["outcome"] == "not_dispatched")
    );
    assert!(
        entries
            .iter()
            .any(|e| e["kind"] == "release_evaluation_refusal" && e["payload"]["phase"] == "before_send")
    );
    assert_eq!(post(&w, RECORD, "judge-key", result("passed", 40)).await.0, 201);
    resume.notify_one();
    let out = dispatch(&w, run, &refund(run, "other", "ord_882", "cus_77", 120_000)).await;
    assert_eq!(out["result"]["status"], "completed", "{out}");
    assert_eq!(w.provider_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn query_explains_the_exact_gate_without_granting_authority() {
    let w = world_with(&ALL_CONTROLS, 1, |c| {
        c.guards.release_evaluations = Some(
            serde_json::from_value(json!({"rules":[{
                "agents":["agt_support"],"suites":["refund_regression"],"min_cases":40,
                "evaluators":["svc_quality_judge"],"max_age_seconds":3600,"require_agent_id_match":true
            }]}))
            .unwrap(),
        );
    })
    .await;
    let query = format!("{RECORD}/query");
    let request = json!({"release":release(),"agent_id":"agt_support","admitted_by":"svc_orchestrator"});
    assert_eq!(post(&w, RECORD, "agent-judge-key", result("passed", 40)).await.0, 201);
    let (_, body) = post(&w, &query, "acme-key", request.clone()).await;
    conforms("ReleaseGate", &body["gate"]);
    assert_eq!(body["gate"]["suites"][0]["status"], "evaluator_untrusted");
    assert_eq!(post(&w, RECORD, "judge-key", result("passed", 40)).await.0, 201);
    let (_, body) = post(&w, &query, "acme-key", request.clone()).await;
    let gate = &body["gate"];
    conforms("ReleaseGate", gate);
    assert_eq!(gate["status"], "passed", "{body}");
    assert_eq!(
        gate["suites"][0]["audit_sequence"],
        body["results"][1]["audit_sequence"]
    );
    assert!(gate["suites"][0]["expires_at"].is_string());
    let mut self_eval = request.clone();
    self_eval["admitted_by"] = json!("svc_quality_judge");
    let (_, body) = post(&w, &query, "acme-key", self_eval).await;
    assert_eq!(body["gate"]["suites"][0]["status"], "evaluator_not_independent");
    let mut wrong = request.clone();
    wrong["release"]["artifact_id"] = json!("other");
    assert_eq!(
        post(&w, &query, "acme-key", wrong).await.1["gate"]["reason"],
        "agent_release_mismatch"
    );
    let mut other = request;
    other["agent_id"] = json!("other");
    assert_eq!(
        post(&w, &query, "acme-key", other).await.1["gate"]["status"],
        "not_required"
    );
    assert_eq!(try_admit(&w, "run_receipt", true).await.0, 201);
    let out = dispatch(&w, "run_receipt", &tool_call("run_receipt", "tc_1", 120_000)).await;
    assert_eq!(out["result"]["status"], "completed", "{out}");
    let entries = audit(&w).await;
    let pass = entries
        .iter()
        .find(|e| e["kind"] == "release_evaluation_passed")
        .unwrap();
    assert_eq!(pass["payload"]["gate"]["suites"], gate["suites"]);
    assert_eq!(pass["payload"]["attempt_id"], out["report"]["attempt_id"]);
    assert_eq!(pass["payload"]["action_digest"], out["report"]["action_digest"]);
}
