//! Automatic containment, safe remeasurement and independent review over real mTLS.
use super::{
    renewal::{put, schedule},
    *,
};

mod approval;
mod cluster;

const PATH: &str = "/v1/runs/run_measured/workload";
const INBOX: &str = "/v1/escalations";

fn controlled(age: u64) -> ReleaseEvaluationPolicy {
    let mut policy = policy();
    let w = policy.workload.as_mut().unwrap();
    w.max_age_seconds = age;
    w.quarantine_reviewers
        .insert(TENANT.into(), ["svc_oncall".into(), "svc_orchestrator".into()].into());
    policy
}

async fn admit(agent: &Peer, base: &str, digest: &str) -> (Claims, Value, Value) {
    let mut body = run_body(RUN, 1200);
    let c = measured(digest, &body);
    body["contract"]["release_refs"]
        .as_array_mut()
        .unwrap()
        .push(c.release.clone());
    let result = json!({"release":c.release,"suite_id":"refunds","suite_version":"1","outcome":"passed",
        "cases_total":3,"cases_passed":3,"report_ref":"evals://test"});
    agent.post(base, RESULTS, &result, 201).await;
    let parent = agent.post(base, ADMIT, &attach(&body, &c), 201).await;
    (c, result, parent)
}

fn refresh(c: &Claims, status: &Value) -> Value {
    let mut claims = c.clone();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    claims.measured_at = format_unix_micros(i64::try_from(now.as_micros()).unwrap());
    let previous = serde_json::from_value(status["current"].clone()).unwrap();
    json!(workload_signature::renew(&KEY, "workload-1", &claims, previous).unwrap())
}

async fn act(peer: &Peer, base: &str, path: &str, body: &Value, key: &str) -> (u16, Value) {
    let response = peer
        .client
        .post(format!("{base}{path}"))
        .bearer_auth(key)
        .json(body)
        .send()
        .await
        .unwrap();
    (response.status().as_u16(), response.json().await.unwrap())
}

#[tokio::test]
async fn late_renewal_cannot_clear_quarantine_and_only_one_independent_review_wins() {
    let Some((dir, agent, operator)) = peers() else { return };
    let (mut config, calls) = world_setup(&ALL_CONTROLS).await;
    config.server.tls = Some(tls::config(&dir, true));
    config.guards.release_evaluations = Some(controlled(600));
    let store = Arc::new(MemoryStore::new());
    let log = Arc::new(MemoryLog::new());
    let base = start(&config, &store, &log).await;
    let (c, result, _) = admit(&agent, &base, &hash(&dir, "agent.pem")).await;
    let before = agent.get(&base, PATH).await;
    config.guards.release_evaluations = Some(controlled(60));
    let strict = start(&config, &store, &log).await;
    let signed = refresh(&c, &before);
    let (code, receipt) = put(&agent, &strict, PATH, &signed, 2).await;
    assert_eq!(code, 200, "{receipt}");
    conforms("WorkloadStatus", &receipt);
    assert_eq!(receipt["quarantine"]["reason"], "workload_attestation_expired");
    let inbox = agent.get(&base, INBOX).await;
    assert_eq!(inbox["open"], 1);
    let item = &inbox["escalations"][0];
    conforms("Escalation", item);
    assert_eq!(item["workload_review"]["state"], "review_required");
    let id = item["escalation_id"].as_str().unwrap();
    let review = format!("{INBOX}/{id}/recover-workload");
    let dismiss = format!("{INBOX}/{id}/resolve");
    let resolve = json!({"reason":"checked","resolution":"handled"});
    assert_eq!(act(&operator, &base, &dismiss, &resolve, "ops-key").await.0, 409);
    let attempt = json!({"expected_revision":1,"executor_generation":2,"reason":"confirmed fresh deployment"});
    conforms("WorkloadRecovery", &attempt);
    assert_eq!(act(&agent, &base, &review, &attempt, "acme-key").await.0, 403);
    let stale = json!({"expected_revision":0,"executor_generation":2,"reason":"stale"});
    assert_eq!(act(&operator, &base, &review, &stale, "ops-key").await.0, 409);
    let invalid = json!({"expected_revision":1,"executor_generation":2,"reason":"  "});
    assert_eq!(act(&operator, &base, &review, &invalid, "ops-key").await.0, 422);
    let mut linked = attempt.clone();
    linked["tower_review"] = json!({"sequence":0,"record_hash":"invalid"});
    assert_eq!(act(&operator, &base, &review, &linked, "ops-key").await.0, 422);
    linked["tower_review"] = json!({"sequence":42,"record_hash":format!("sha256:{}", "ab".repeat(32))});
    conforms("WorkloadRecovery", &linked);
    assert_eq!(act(&agent, &base, &review, &linked, "acme-key").await.0, 403);
    let path = format!("{ADMIT}/{RUN}/tool-calls");
    let call = tool_call(RUN, "tc_quarantine", 120_000);
    let blocked = agent.post(&base, &path, &call, 200).await;
    assert_eq!(blocked["report"]["reason_codes"], json!(["workload_quarantined"]));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let mut failed = result.clone();
    failed["outcome"] = json!("failed");
    failed["cases_passed"] = json!(0);
    agent.post(&base, RESULTS, &failed, 201).await;
    assert_eq!(
        act(&operator, &base, &review, &attempt, "ops-key").await.1["error"]["code"],
        "release_unevaluated"
    );
    agent.post(&base, RESULTS, &result, 201).await;
    // A late renewal also commits the original reviewers. A new principal
    // on a different replica cannot release the existing hold.
    assert!(item["quarantine"]["recovery_requirements"]["reviewer_sha256"].is_array());
    assert!(receipt["quarantine"].get("recovery_requirements").is_none());
    let mut expanded = config.clone();
    let mut policy = controlled(600);
    policy
        .workload
        .as_mut()
        .unwrap()
        .quarantine_reviewers
        .get_mut(TENANT)
        .unwrap()
        .insert("svc_added".into());
    expanded.guards.release_evaluations = Some(policy);
    let changed = replica_state(&expanded, store.clone(), log.clone());
    let denied = changed
        .gateway
        .as_ref()
        .unwrap()
        .recover_workload(
            TENANT,
            id,
            "svc_added",
            &serde_json::from_value(attempt.clone()).unwrap(),
        )
        .await;
    assert!(matches!(
        denied,
        Err(contextos_gateway::release_evaluations::renewal::RenewalError::Refused(
            "recovery_policy_mismatch"
        ))
    ));
    let (a, b) = tokio::join!(
        act(&operator, &base, &review, &attempt, "ops-key"),
        act(&operator, &strict, &review, &attempt, "ops-key")
    );
    assert!(matches!((a.0, b.0), (200, 409) | (409, 200)), "{a:?} {b:?}");
    conforms("WorkloadRecoveryReceipt", if a.0 == 200 { &a.1 } else { &b.1 });
    assert_eq!(agent.get(&base, INBOX).await["open"], 0);
    assert!(agent.get(&base, PATH).await["quarantine"].is_null());
    assert_eq!(
        agent.post(&base, &path, &call, 200).await["result"]["status"],
        "completed"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let audit = agent.get(&base, "/v1/audit/entries?from=1&limit=1000").await;
    for kind in [
        "escalation_opened",
        "escalation_resolved",
        "workload_quarantine_released",
    ] {
        assert_eq!(
            audit["entries"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|e| e["kind"] == kind)
                .count(),
            1
        );
    }
    assert!(!inbox.to_string().contains("client_cert_sha256"));
    assert!(!inbox.to_string().contains("signature"));
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn sweeping_an_idle_run_requires_a_new_measurement_and_fences_children() {
    let Some((dir, agent, operator)) = peers() else { return };
    let (mut config, calls) = world_setup(&ALL_CONTROLS).await;
    config.server.tls = Some(tls::config(&dir, true));
    config.guards.release_evaluations = Some(controlled(600));
    let store = Arc::new(MemoryStore::new());
    let log = Arc::new(MemoryLog::new());
    let base = start(&config, &store, &log).await;
    let (c, result, parent) = admit(&agent, &base, &hash(&dir, "agent.pem")).await;
    let mut child = child_of(&parent, RUN, "held_child", "ctxpack.support@5.2.0");
    child["contract"]["release_refs"]
        .as_array_mut()
        .unwrap()
        .push(c.release.clone());
    let mut child_claims = c.clone();
    child_claims.run_id = "held_child".into();
    agent.post(&base, ADMIT, &attach(&child, &child_claims), 201).await;
    let mut failed = result.clone();
    failed["outcome"] = json!("failed");
    failed["cases_passed"] = json!(0);
    agent.post(&base, RESULTS, &failed, 201).await;
    let state = replica_state(&config, store.clone(), log.clone());
    let gate = state.gateway.as_ref().unwrap();
    let call = tool_call(RUN, "tc_check", 120_000);
    agent
        .post(&base, &format!("{ADMIT}/{RUN}/tool-calls/check"), &call, 200)
        .await;
    assert_eq!(agent.get(&base, INBOX).await["open"], 0);
    gate.inspect_workloads(TENANT, None).await.unwrap();
    gate.inspect_workloads(TENANT, None).await.unwrap();
    let inbox = agent.get(&base, INBOX).await;
    assert_eq!(inbox["open"], 2);
    agent.post(&base, RESULTS, &result, 201).await;
    let plan = schedule(&agent, &base, 2, 200).await;
    assert_eq!(plan["reason"], "quarantined");
    let id = plan["workload"]["quarantine"]["escalation_id"].as_str().unwrap();
    let review = format!("{INBOX}/{id}/recover-workload");
    let attempt = json!({"expected_revision":0,"executor_generation":2,"reason":"investigated"});
    assert_eq!(
        act(&operator, &base, &review, &attempt, "ops-key").await.1["error"]["code"],
        "workload_remeasurement_required"
    );
    let request = serde_json::from_value(attempt).unwrap();
    let denied = gate
        .recover_workload(TENANT, id, "svc_orchestrator", &request)
        .await
        .unwrap_err();
    assert!(format!("{denied:?}").contains("workload_reviewer_not_independent"));
    let updated = refresh(&c, &plan["workload"]);
    assert_eq!(put(&agent, &base, PATH, &updated, 2).await.0, 200);
    let child_path = format!("{ADMIT}/held_child/workload");
    let child = agent.get(&base, &child_path).await;
    assert_eq!(
        put(&agent, &base, &child_path, &refresh(&child_claims, &child), 2)
            .await
            .0,
        403
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn failed_incident_delivery_is_repaired_and_recovery_needs_a_signed_guarded_commit() {
    use super::renewal::{Fault, Interrupted};
    use contextos_gateway::release_evaluations::renewal::RenewalError;
    let Some((dir, agent, _)) = peers() else { return };
    let (mut config, calls) = world_setup(&ALL_CONTROLS).await;
    config.server.tls = Some(tls::config(&dir, true));
    config.guards.release_evaluations = Some(controlled(600));
    let store = Arc::new(MemoryStore::new());
    let log = Arc::new(MemoryLog::new());
    let base = start(&config, &store, &log).await;
    let (c, result, _) = admit(&agent, &base, &hash(&dir, "agent.pem")).await;
    let sink = |fault| Interrupted {
        inner: log.clone(),
        store: store.clone(),
        fault,
    };
    let bad = replica_state(&config, store.clone(), sink(Fault::Before));
    let mut failed = result.clone();
    failed["outcome"] = json!("failed");
    failed["cases_passed"] = json!(0);
    agent.post(&base, RESULTS, &failed, 201).await;
    assert!(
        bad.gateway
            .as_ref()
            .unwrap()
            .inspect_workload(TENANT, RUN)
            .await
            .is_err()
    );
    agent.post(&base, RESULTS, &result, 201).await;
    let view = agent.get(&base, PATH).await;
    let id = view["quarantine"]["escalation_id"].as_str().unwrap();
    assert_eq!(agent.get(&base, INBOX).await["open"], 0);
    let reserve = json!({"kind":"model_call","tokens":200,"cost_cents":1});
    let blocked = agent
        .post(&base, &format!("{ADMIT}/{RUN}/usage/reserve"), &reserve, 403)
        .await;
    assert_eq!(blocked["error"]["code"], "workload_quarantined");
    let normal = replica_state(&config, store.clone(), log.clone());
    let gateway = normal.gateway.as_ref().unwrap();
    gateway.inspect_workloads(TENANT, None).await.unwrap();
    assert_eq!(agent.get(&base, INBOX).await["open"], 1);
    let updated = refresh(&c, &view);
    assert_eq!(put(&agent, &base, PATH, &updated, 2).await.0, 200);
    let request =
        serde_json::from_value(json!({"expected_revision":1,"executor_generation":2,"reason":"reviewed"})).unwrap();
    assert!(matches!(
        bad.gateway
            .as_ref()
            .unwrap()
            .recover_workload(TENANT, id, "svc_oncall", &request)
            .await,
        Err(RenewalError::Unavailable(_))
    ));
    let race = replica_state(&config, store.clone(), sink(Fault::Race));
    assert!(matches!(
        race.gateway
            .as_ref()
            .unwrap()
            .recover_workload(TENANT, id, "svc_oncall", &request)
            .await,
        Err(RenewalError::Conflict("workload_recovery_conflict"))
    ));
    assert_eq!(agent.get(&base, PATH).await["quarantine"]["escalation_id"], id);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    agent
        .post(&base, &format!("{ADMIT}/{RUN}/complete"), &json!({}), 200)
        .await;
    assert!(
        gateway
            .recover_workload(TENANT, id, "svc_oncall", &request)
            .await
            .is_err()
    );
    gateway
        .resolve_escalation(TENANT, id, "svc_oncall", "handled", "closed run")
        .await
        .unwrap();
    gateway.inspect_workloads(TENANT, None).await.unwrap();
    assert_eq!(agent.get(&base, INBOX).await["open"], 0);
    std::fs::remove_dir_all(dir).unwrap();
}
