//! Tower-signed, tenant-scoped recovery must be verified by the gateway,
//! even if the request comes directly from a valid control credential.
use super::super::renewal::{Fault, Interrupted};
use super::*;
use contextos_audit::{AuditSigner, incident::provenance::RecordRef, next_entry};
use contextos_gateway::release_evaluations::renewal::RenewalError;

const JOURNAL: [u8; 32] = [73; 32];

fn protected(age: u64) -> ReleaseEvaluationPolicy {
    let mut p = controlled(600);
    let w = p.workload.as_mut().unwrap();
    w.quarantine_reviewers
        .insert(TENANT.into(), ["svc_oncall".into()].into());
    w.tower_recovery.insert(
        TENANT.into(),
        serde_json::from_value(json!({
            "source":"eu","max_age_seconds":age,
            "keys":{"previous":public_key(&[71;32]),"journal":public_key(&JOURNAL)}
        }))
        .unwrap(),
    );
    p.validate().unwrap();
    p
}

fn signed(payload: &Value, at: &str, seed: [u8; 32]) -> Value {
    let signer = AuditSigner::from_seed("journal", seed);
    let entry = next_entry(
        None,
        "tower",
        "escalation_resolution_requested",
        payload.clone(),
        at,
        &signer,
    )
    .unwrap();
    json!({"reason":format!("confirmed (via Tower, {})",payload["by"].as_str().unwrap()),
        "executor_generation":2,"expected_revision":1,"tower_review":RecordRef::from(&entry),
        "tower_approval":entry})
}

fn now() -> String {
    format_unix_micros(i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_micros()).unwrap())
}

async fn rejected(operator: &Peer, base: &str, path: &str, attempt: &Value, code: &str) {
    let (status, body) = act(operator, base, path, attempt, "ops-key").await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["error"]["code"], code);
}

async fn bad_reviews(operator: &Peer, base: &str, path: &str, payload: &Value) {
    let at = now();
    let valid = signed(payload, &at, JOURNAL);
    let mut pointer = valid.clone();
    pointer.as_object_mut().unwrap().remove("tower_approval");
    rejected(operator, base, path, &pointer, "tower_approval_required").await;
    pointer.as_object_mut().unwrap().remove("tower_review");
    rejected(operator, base, path, &pointer, "tower_approval_required").await;
    for (field, value) in [
        ("/tower_review/sequence", json!(2)),
        ("/tower_approval/signature/sig", json!("bad")),
        ("/tower_approval/payload/by", json!("other")),
        ("/reason", json!("different reason")),
    ] {
        let mut edited = valid.clone();
        *edited.pointer_mut(field).unwrap() = value;
        rejected(operator, base, path, &edited, "tower_approval_invalid").await;
    }
    for (field, value) in [
        ("/owner", "alex"),
        ("/declared_by", "alex"),
        ("/by", "svc_orchestrator"),
        ("/by", "svc_oncall"),
        ("/by", "agt_support"),
        ("/source", "us"),
        ("/reviewer_role", "viewer"),
        ("/run_id", "another"),
        ("/tenant_id", "other"),
        ("/escalation_id", "other"),
        ("/workload_review/statement_sha256", "changed"),
        ("/workload_review/tower_policy/audience", "dev"),
        ("/workload_review/tower_policy/control_principal", "ops"),
    ] {
        let mut other = payload.clone();
        *other.pointer_mut(field).unwrap() = json!(value);
        rejected(
            operator,
            base,
            path,
            &signed(&other, &at, JOURNAL),
            "tower_approval_invalid",
        )
        .await;
    }
    for invalid in [
        signed(payload, &at, [23; 32]),
        signed(payload, &add_contract_seconds(&at, 120).unwrap(), JOURNAL),
        signed(payload, "2020-01-01T00:00:00Z", JOURNAL),
    ] {
        rejected(operator, base, path, &invalid, "tower_approval_invalid").await;
    }
}

async fn drift(
    config: &Config,
    store: &Arc<MemoryStore>,
    log: &Arc<MemoryLog>,
    agent: &Peer,
    operator: &Peer,
    path: &str,
    payload: &Value,
) {
    let mut config = config.clone();
    let mut moved = protected(60);
    moved
        .workload
        .as_mut()
        .unwrap()
        .tower_recovery
        .get_mut(TENANT)
        .unwrap()
        .source = "other".into();
    let mut replaced = protected(60);
    replaced
        .workload
        .as_mut()
        .unwrap()
        .tower_recovery
        .get_mut(TENANT)
        .unwrap()
        .keys = [("journal".to_owned(), public_key(&[29; 32]))].into();
    let mut controller = protected(60);
    controller
        .workload
        .as_mut()
        .unwrap()
        .quarantine_reviewers
        .insert(TENANT.into(), ["other".into()].into());
    let unsigned = json!({"reason":"reviewed","expected_revision":1,"executor_generation":2});
    for policy in [controlled(600), moved, replaced, controller] {
        config.guards.release_evaluations = Some(policy);
        let weaker = start(&config, store, log).await;
        let item = &agent.get(&weaker, INBOX).await["escalations"][0];
        assert_eq!(item["workload_review"]["state"], "policy_mismatch");
        conforms("Escalation", item);
        let (status, body) = act(operator, &weaker, path, &unsigned, "ops-key").await;
        assert_eq!(status, 403, "{body}");
        assert!(matches!(
            body["error"]["code"].as_str(),
            Some("recovery_policy_mismatch" | "workload_reviewer_required")
        ));
        let forged = signed(payload, &now(), [29; 32]);
        assert_eq!(act(operator, &weaker, path, &forged, "ops-key").await.0, 403);
        let resolve = path.replace("recover-workload", "resolve");
        assert_eq!(
            act(
                operator,
                &weaker,
                &resolve,
                &json!({"reason":"done","resolution":"handled"}),
                "ops-key"
            )
            .await
            .0,
            409
        );
    }

    // Keep one of the old keys for overlap. A substituted key under the
    // original id and a longer acceptance window must still be refused.
    let mut overlap = protected(300);
    let keys = &mut overlap
        .workload
        .as_mut()
        .unwrap()
        .tower_recovery
        .get_mut(TENANT)
        .unwrap()
        .keys;
    keys.insert("journal".into(), public_key(&[29; 32]));
    config.guards.release_evaluations = Some(overlap);
    let rotated = start(&config, store, log).await;
    let review = &agent.get(&rotated, INBOX).await["escalations"][0]["workload_review"];
    assert_eq!(review["tower_policy"]["max_age_seconds"], 60);
    assert_eq!(review["state"], "review_required");
    for seed in [[29; 32], JOURNAL] {
        let (status, _) = act(operator, &rotated, path, &signed(payload, &now(), seed), "ops-key").await;
        assert_eq!(status, 403);
    }
}

#[tokio::test]
async fn delayed_escalation_repair_cannot_replace_the_opening_requirements() {
    let Some((dir, agent, operator)) = peers() else { return };
    let (mut config, _) = world_setup(&ALL_CONTROLS).await;
    config.server.tls = Some(tls::config(&dir, true));
    config.guards.release_evaluations = Some(protected(60));
    let store = Arc::new(MemoryStore::new());
    let log = Arc::new(MemoryLog::new());
    let base = start(&config, &store, &log).await;
    let (c, result, _) = admit(&agent, &base, &hash(&dir, "agent.pem")).await;
    let mut failed = result.clone();
    failed["outcome"] = json!("failed");
    failed["cases_passed"] = json!(0);
    agent.post(&base, RESULTS, &failed, 201).await;
    let down = replica_state(
        &config,
        store.clone(),
        Interrupted {
            inner: log.clone(),
            store: store.clone(),
            fault: Fault::Before,
        },
    );
    assert!(
        down.gateway
            .as_ref()
            .unwrap()
            .inspect_workload(TENANT, RUN)
            .await
            .is_err()
    );
    assert_eq!(agent.get(&base, INBOX).await["open"], 0);
    let status = agent.get(&base, PATH).await;
    let id = status["quarantine"]["escalation_id"].as_str().unwrap();

    // Restore the passing release and repair the opening after restarting
    // the gateway without the original Tower rule.
    agent.post(&base, RESULTS, &result, 201).await;
    config.guards.release_evaluations = Some(controlled(600));
    let repair = replica_state(&config, store.clone(), log.clone());
    repair
        .gateway
        .as_ref()
        .unwrap()
        .inspect_workload(TENANT, RUN)
        .await
        .unwrap();
    let weaker = start(&config, &store, &log).await;
    assert_eq!(put(&agent, &weaker, PATH, &refresh(&c, &status), 2).await.0, 200);
    let review = agent.get(&weaker, INBOX).await;
    let item = &review["escalations"][0];
    assert_eq!(
        item["quarantine"]["recovery_requirements"]["tower"]["max_age_seconds"],
        60
    );
    assert_eq!(item["workload_review"]["state"], "policy_mismatch");
    let path = format!("{INBOX}/{id}/recover-workload");
    let attempt = json!({"reason":"checked","expected_revision":1,"executor_generation":2});
    rejected(&operator, &weaker, &path, &attempt, "recovery_policy_mismatch").await;
    let opening = agent.get(&base, INBOX).await;
    assert_eq!(opening["escalations"][0]["workload_review"]["state"], "review_required");
    let audit = agent.get(&base, "/v1/audit/entries?from=1&limit=1000").await;
    let signed = audit["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["kind"] == "escalation_opened")
        .unwrap();
    assert_eq!(signed["payload"]["quarantine"], item["quarantine"]);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn only_a_fresh_signed_tower_approval_can_release_the_reviewed_hold_once() {
    let Some((dir, agent, operator)) = peers() else { return };
    let (mut config, calls) = world_setup(&ALL_CONTROLS).await;
    config.server.tls = Some(tls::config(&dir, true));
    config.guards.release_evaluations = Some(protected(60));
    let store = Arc::new(MemoryStore::new());
    let log = Arc::new(MemoryLog::new());
    let base = start(&config, &store, &log).await;
    let (c, result, _) = admit(&agent, &base, &hash(&dir, "agent.pem")).await;
    let mut failed = result.clone();
    failed["outcome"] = json!("failed");
    failed["cases_passed"] = json!(0);
    agent.post(&base, RESULTS, &failed, 201).await;
    let replica = replica_state(&config, store.clone(), log.clone());
    replica
        .gateway
        .as_ref()
        .unwrap()
        .inspect_workload(TENANT, RUN)
        .await
        .unwrap();
    agent.post(&base, RESULTS, &result, 201).await;
    let status = agent.get(&base, PATH).await;
    let original = agent.get(&base, INBOX).await["escalations"][0]["quarantine"].clone();
    assert!(original["recovery_requirements"]["tower"].is_object());
    assert!(!original.to_string().contains(&public_key(&JOURNAL)));
    // A renewal on a replica without Tower policy must copy the original
    // requirements, even when that replica repairs the escalation index.
    let mut older = config.clone();
    older.guards.release_evaluations = Some(controlled(600));
    let weaker = start(&older, &store, &log).await;
    let (status_code, renewed) = put(&agent, &weaker, PATH, &refresh(&c, &status), 2).await;
    assert_eq!(status_code, 200);
    assert!(renewed["quarantine"].get("recovery_requirements").is_none());
    assert_eq!(
        agent.get(&weaker, INBOX).await["escalations"][0]["quarantine"],
        original
    );
    let inbox = agent.get(&base, INBOX).await;
    let item = &inbox["escalations"][0];
    conforms("Escalation", item);
    let id = item["escalation_id"].as_str().unwrap();
    let path = format!("{INBOX}/{id}/recover-workload");
    let proof = &item["workload_review"];
    assert_eq!(proof["tower_policy"]["control_principal"], "svc_oncall");
    assert!(!proof.to_string().contains(&public_key(&JOURNAL)));
    let payload = json!({"source":"eu","tenant_id":TENANT,"escalation_id":id,"run_id":RUN,
        "agent":format!("{TENANT}/agt_support"),"agent_id":"agt_support","capability_id":"workload.identity",
        "resolution":"recover_workload","reason":"confirmed","by":"alex","reviewer_role":"operator",
        "owner":"owner","declared_by":null,"workload_review":proof});
    bad_reviews(&operator, &base, &path, &payload).await;
    drift(&config, &store, &log, &agent, &operator, &path, &payload).await;
    let audit = agent.get(&base, "/v1/audit/entries?from=1&limit=1000").await;
    assert!(!audit.to_string().contains("workload_recovery_authorized"));

    // A valid signature can expire while the audit writer is awaiting durable storage.
    let mut slow_config = config.clone();
    slow_config.guards.release_evaluations = Some(protected(1));
    let slow = replica_state(
        &slow_config,
        store.clone(),
        Interrupted {
            inner: log.clone(),
            store: store.clone(),
            fault: Fault::Slow,
        },
    );
    let mut short = payload.clone();
    short["workload_review"]["tower_policy"]["max_age_seconds"] = json!(1);
    let request = serde_json::from_value(signed(&short, &now(), JOURNAL)).unwrap();
    let error = slow
        .gateway
        .as_ref()
        .unwrap()
        .recover_workload(TENANT, id, "svc_oncall", &request)
        .await
        .unwrap_err();
    assert!(
        matches!(error, RenewalError::Conflict("tower_approval_expired")),
        "{error:?}"
    );
    assert_eq!(agent.get(&base, PATH).await["quarantine"]["escalation_id"], id);

    let second = start(&config, &store, &log).await;
    let valid = signed(&payload, &now(), JOURNAL);
    conforms("WorkloadRecovery", &valid);
    let (a, b) = tokio::join!(
        act(&operator, &base, &path, &valid, "ops-key"),
        act(&operator, &second, &path, &valid, "ops-key")
    );
    assert!(matches!((a.0, b.0), (200, 409) | (409, 200)), "{a:?} {b:?}");
    let receipt = if a.0 == 200 { a.1 } else { b.1 };
    conforms("WorkloadRecoveryReceipt", &receipt);
    assert_eq!(
        receipt["tower_authorization"],
        json!({"kid":"journal","policy":proof["tower_policy"]})
    );
    assert!(receipt.get("tower_approval").is_none());
    assert_eq!(
        receipt["recovery_requirements_sha256"],
        contextos_contract::canonical::sha256_canonical(&original["recovery_requirements"]).unwrap()
    );
    assert_eq!(act(&operator, &base, &path, &valid, "ops-key").await.0, 409);
    let audit = agent.get(&base, "/v1/audit/entries?from=1&limit=1000").await;
    assert_eq!(
        audit["entries"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["kind"] == "workload_quarantine_released")
            .count(),
        1
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    std::fs::remove_dir_all(dir).unwrap();
}
