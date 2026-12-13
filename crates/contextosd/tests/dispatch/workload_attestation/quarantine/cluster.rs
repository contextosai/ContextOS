use super::*;

const POLICY: &str = "/v1/agent-releases/policy";

#[tokio::test]
async fn cluster_policy_fences_weak_replicas_and_rotates_once() {
    let Some((dir, agent, operator)) = peers() else { return };
    let (mut config, calls) = world_setup(&ALL_CONTROLS).await;
    config.server.tls = Some(tls::config(&dir, true));
    let ops = config
        .api_keys
        .iter_mut()
        .find(|k| k.principal_id == "svc_oncall")
        .unwrap();
    ops.scopes.push("config".into());
    let store = Arc::new(MemoryStore::new());
    let log = Arc::new(MemoryLog::new());
    let absent = start(&config, &store, &log).await;
    config.guards.release_evaluations = Some(controlled(600));
    let base = start(&config, &store, &log).await;
    let (claims, result, _) = admit(&agent, &base, &hash(&dir, "agent.pem")).await;
    let view = agent.get(&base, "/v1/deployment").await;
    let pin = &view["release_policy"];
    assert_eq!(pin["state"], "unmanaged");
    let mut change = json!({"expected_version":0,"policy_sha256":pin["local_sha256"],"reason":"rollout"});
    assert_eq!(act(&agent, &base, POLICY, &change, "acme-key").await.0, 403);
    assert_eq!(act(&operator, &absent, POLICY, &change, "ops-key").await.0, 422);
    let (code, receipt) = act(&operator, &base, POLICY, &change, "ops-key").await;
    assert_eq!(code, 200, "{receipt}");
    assert_eq!(receipt["version"], 1);
    assert_eq!(
        agent.get(&base, "/v1/deployment").await["release_policy"]["state"],
        "matched"
    );
    assert_eq!(
        agent.get(&absent, "/v1/deployment").await["release_policy"]["state"],
        "mismatch"
    );
    let refusal = agent
        .post(&absent, ADMIT, &run_body("run_missing_policy", 1200), 403)
        .await;
    assert!(refusal.to_string().contains("release_policy_mismatch"), "{refusal}");
    // A missing local policy must not fall through the fast path for new
    // work or claim funds from a previously admitted run.
    let denied = agent
        .post(
            &absent,
            &format!("{ADMIT}/{RUN}/tool-calls"),
            &tool_call(RUN, "tc_fenced", 777),
            200,
        )
        .await;
    assert_eq!(denied["report"]["reason_codes"], json!(["release_policy_mismatch"]));
    let denied = agent
        .post(
            &absent,
            &format!("{ADMIT}/{RUN}/usage/reserve"),
            &json!({"kind":"model_call","tokens":200,"cost_cents":1}),
            403,
        )
        .await;
    assert_eq!(denied["error"]["code"], "release_policy_mismatch");
    config.guards.release_evaluations = Some(controlled(60));
    let candidate = start(&config, &store, &log).await;
    let status = agent.get(&candidate, "/v1/deployment").await;
    let before = agent.get(&base, PATH).await;
    let fresh = refresh(&claims, &before);
    let (code, body) = put(&agent, &candidate, PATH, &fresh, 2).await;
    assert_eq!(code, 403, "{body}");
    assert!(body.to_string().contains("release_policy_mismatch"));
    assert_eq!(agent.get(&base, INBOX).await["open"], 0);
    agent.post(&candidate, RESULTS, &result, 403).await;
    change["policy_sha256"] = status["release_policy"]["local_sha256"].clone();
    assert_eq!(act(&operator, &candidate, POLICY, &change, "ops-key").await.0, 409);
    change["expected_version"] = json!(1);
    let (one, two) = tokio::join!(
        act(&operator, &candidate, POLICY, &change, "ops-key"),
        act(&operator, &candidate, POLICY, &change, "ops-key")
    );
    assert!(matches!((one.0, two.0), (200, 409) | (409, 200)), "{one:?} {two:?}");
    assert_eq!(
        agent.get(&base, "/v1/deployment").await["release_policy"]["state"],
        "mismatch"
    );
    assert_eq!(
        agent.get(&candidate, "/v1/deployment").await["release_policy"]["version"],
        2
    );
    assert_eq!(put(&agent, &base, PATH, &fresh, 2).await.0, 403);
    assert_eq!(put(&agent, &candidate, PATH, &fresh, 2).await.0, 200);
    assert_eq!(agent.get(&base, INBOX).await["open"], 1);
    // Reinstating the old policy requires a new approval at the current version.
    change["policy_sha256"] = pin["local_sha256"].clone();
    assert_eq!(act(&operator, &base, POLICY, &change, "ops-key").await.0, 409);
    change["expected_version"] = json!(2);
    let (code, rollback) = act(&operator, &base, POLICY, &change, "ops-key").await;
    assert_eq!((code, rollback["version"].as_u64()), (200, Some(3)));
    assert_eq!(agent.get(&base, INBOX).await["open"], 1);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}
