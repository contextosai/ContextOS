//! Renewal, replay, rotation and the last check on a claimed operation.
use super::*;
use contextos_store::{DocKey, DocKind, DocumentStore};

const PATH: &str = "/v1/runs/run_measured/workload";

fn renew(status: &Value, original: &Claims, cert: &str, seconds: u64) -> Value {
    let mut claims = original.clone();
    claims.client_cert_sha256 = cert.into();
    claims.measured_at = add_contract_seconds(&original.measured_at, seconds).unwrap();
    let previous = serde_json::from_value(status["current"].clone()).unwrap();
    json!(workload_signature::renew(&KEY, "workload-1", &claims, previous).unwrap())
}

pub(super) async fn put(peer: &Peer, base: &str, path: &str, body: &Value, generation: u64) -> (u16, Value) {
    let response = peer
        .client
        .put(format!("{base}{path}"))
        .bearer_auth("acme-key")
        .header("contextos-executor-generation", generation.to_string())
        .header("x-contextos-peer-cert-sha256", &peer.spoofed)
        .json(body)
        .send()
        .await
        .unwrap();
    (response.status().as_u16(), response.json().await.unwrap())
}

pub(super) async fn schedule(peer: &Peer, base: &str, generation: u64, code: u16) -> Value {
    let response = peer
        .client
        .get(format!("{base}{PATH}/schedule"))
        .bearer_auth("acme-key")
        .header("contextos-executor-generation", generation.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), code);
    if code == 200 {
        assert_eq!(response.headers()["cache-control"], "no-store");
    }
    let value: Value = response.json().await.unwrap();
    if code == 200 {
        conforms("WorkloadSchedule", &value);
        assert!(!value.to_string().contains("client_cert_sha256"));
        assert!(!value.to_string().contains("signature"));
    }
    value
}

async fn refresh(agent: &Peer, other: &Peer, live: &str, strict: &str, c: &Claims) -> Value {
    let view = agent.get(strict, PATH).await;
    conforms("WorkloadStatus", &view);
    let plan = schedule(agent, strict, 2, 200).await;
    assert_eq!(plan["action"], "renew");
    assert_eq!(plan["reason"], "expired");
    assert_eq!(plan["workload"], view);
    assert_eq!(schedule(agent, live, 1, 409).await["error"]["code"], "executor_stale");
    schedule(other, live, 2, 404).await;
    let waiting = schedule(agent, live, 2, 200).await;
    assert_eq!(waiting["action"], "wait");
    assert_eq!(waiting["retry_after_ms"], 30_000);
    assert_eq!(view["expired"], true);
    assert_eq!(view["current"]["revision"], 0);
    let renewal = renew(&view, c, &c.client_cert_sha256, 80);
    conforms("WorkloadRenewal", &renewal);
    let mut malformed = renewal.clone();
    malformed["extra"] = json!(true);
    assert_eq!(put(agent, live, PATH, &malformed, 2).await.0, 422);
    assert_eq!(
        put(agent, live, PATH, &renewal, 1).await.1["error"]["code"],
        "executor_stale"
    );
    assert_eq!(
        put(other, live, PATH, &renewal, 2).await.1["error"]["code"],
        "workload_signature_invalid"
    );
    let mut swapped = renewal.clone();
    swapped["proof"] = json!(workload_signature::sign(&KEY, "workload-1", c).unwrap());
    assert_eq!(
        put(agent, live, PATH, &swapped, 2).await.1["error"]["code"],
        "workload_signature_invalid"
    );
    let older = renew(&view, c, &c.client_cert_sha256, 0);
    assert_eq!(
        put(agent, live, PATH, &older, 2).await.1["error"]["code"],
        "workload_measurement_stale"
    );
    let future = renew(&view, c, &c.client_cert_sha256, 600);
    assert_eq!(
        put(agent, live, PATH, &future, 2).await.1["error"]["code"],
        "workload_time_invalid"
    );
    let (code, next) = put(agent, strict, PATH, &renewal, 2).await;
    assert_eq!(code, 200, "{next}");
    assert_eq!(next["expired"], false);
    assert_eq!(next["current"]["revision"], 1);
    assert_eq!(next["current"]["executor_generation"], 2);
    assert!(next["authorization_sequence"].is_number());
    assert_eq!(put(agent, strict, PATH, &renewal, 2).await, (200, next.clone()));
    let observed = agent.get(live, PATH).await;
    assert_eq!(observed["current"], next["current"]);
    let a = renew(&next, c, &c.client_cert_sha256, 82);
    let b = renew(&next, c, &c.client_cert_sha256, 84);
    let (left, right) = tokio::join!(put(agent, strict, PATH, &a, 2), put(agent, live, PATH, &b, 2));
    assert!(
        matches!((left.0, right.0), (200, 409) | (409, 200)),
        "{left:?} {right:?}"
    );
    assert_eq!(put(agent, live, PATH, &renewal, 2).await.0, 409);
    let latest = agent.get(strict, PATH).await;
    assert_eq!(latest["current"]["revision"], 2);
    latest
}

async fn admission(store: &MemoryStore) -> Value {
    let key = DocKey::new(TENANT, DocKind::RunAdmission, RUN);
    let mut stored = store.get(&key).await.unwrap().unwrap().body;
    stored.as_object_mut().unwrap().remove("workload");
    stored
}

#[tokio::test]
async fn rotation_fences_a_claimed_call_and_preserves_run_state() {
    let Some((dir, agent, other)) = peers() else {
        return;
    };
    let digest = hash(&dir, "agent.pem");
    let successor = hash(&dir, "other.pem");
    let (mut config, calls) = world_setup(&ALL_CONTROLS).await;
    config.server.tls = Some(tls::config(&dir, true));
    config.guards.release_evaluations = Some(policy());
    let (store, log) = (Arc::new(MemoryStore::new()), Arc::new(MemoryLog::new()));
    let live = start(&config, &store, &log).await;
    let entered = Arc::new(tokio::sync::Notify::new());
    let resume = Arc::new(tokio::sync::Notify::new());
    let (signal, wait) = (entered.clone(), resume.clone());
    let authority = serve(axum::Router::new().fallback(axum::routing::post(
        move |axum::Json(r): axum::Json<Value>| {
            let (signal, wait) = (signal.clone(), wait.clone());
            async move {
                signal.notify_one();
                wait.notified().await;
                axum::Json(authority_facts(&r))
            }
        },
    )))
    .await;
    config.providers.as_mut().unwrap().authority.url = authority;
    config
        .guards
        .release_evaluations
        .as_mut()
        .unwrap()
        .workload
        .as_mut()
        .unwrap()
        .max_age_seconds = 60;
    let strict = start(&config, &store, &log).await;
    let mut body = run_body(RUN, 1200);
    let c = measured(&digest, &body);
    body["limits"]["tool_calls"] = json!(1);
    body["contract"]["release_refs"]
        .as_array_mut()
        .unwrap()
        .push(c.release.clone());
    let result = json!({"release":c.release,"suite_id":"refunds","suite_version":"1","outcome":"passed",
        "cases_total":3,"cases_passed":3,"report_ref":"evals://test"});
    agent.post(&live, RESULTS, &result, 201).await;
    agent.post(&live, ADMIT, &attach(&body, &c), 201).await;
    let before = admission(&store).await;
    let status = refresh(&agent, &other, &live, &strict, &c).await;
    let rotation = renew(&status, &c, &successor, 90);
    // Even a correctly signed handoff cannot override a failing evaluation.
    let mut failed = result.clone();
    failed["outcome"] = json!("failed");
    failed["cases_passed"] = json!(2);
    agent.post(&live, RESULTS, &failed, 201).await;
    assert_eq!(
        put(&other, &live, PATH, &rotation, 2).await.1["error"]["code"],
        "release_unevaluated"
    );
    agent.post(&live, RESULTS, &result, 201).await;
    let path = format!("{ADMIT}/{RUN}/tool-calls");
    let call = tool_call(RUN, "tc_rotate", 120_000);
    let swap = async {
        tokio::time::timeout(Duration::from_secs(5), entered.notified())
            .await
            .unwrap();
        let (code, receipt) = put(&other, &live, PATH, &rotation, 2).await;
        assert_eq!(code, 200, "{receipt}");
        assert_eq!(receipt["current"]["revision"], 3);
        resume.notify_one();
        receipt
    };
    let (blocked, receipt) = tokio::join!(agent.post(&strict, &path, &call, 200), swap);
    assert_eq!(
        blocked["report"]["reason_codes"],
        json!(["workload_binding_changed"]),
        "{blocked}"
    );
    assert!(blocked["report"]["attempt_id"].is_string());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(admission(&store).await, before);
    assert_eq!(put(&other, &live, PATH, &rotation, 2).await, (200, receipt.clone()));
    assert_eq!(put(&agent, &strict, PATH, &rotation, 2).await.0, 409);
    agent.post(&live, &path, &call, 404).await;
    let response = agent
        .client
        .get(format!("{live}{PATH}"))
        .bearer_auth("acme-key")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 404);
    assert_eq!(other.get(&strict, PATH).await["current"], receipt["current"]);
    let allowed = other.post(&live, &path, &call, 200).await;
    assert_eq!(allowed["result"]["status"], "completed", "{allowed}");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    other
        .post(&live, &format!("{ADMIT}/{RUN}/complete"), &json!({}), 200)
        .await;
    assert_eq!(schedule(&other, &live, 2, 200).await["action"], "stop");
    schedule(&agent, &live, 2, 404).await;
    let late = renew(&receipt, &c, &successor, 100);
    assert_eq!(put(&other, &live, PATH, &late, 2).await.0, 409);
    let audit = agent.get(&live, "/v1/audit/entries?from=1&limit=1000").await;
    let entries = audit["entries"].as_array().unwrap();
    let committed: Vec<_> = entries.iter().filter(|e| e["kind"] == "workload_renewed").collect();
    assert_eq!(committed.len(), 3);
    let last = &committed[2]["payload"];
    assert_eq!(last["certificate_rotated"], true);
    assert_eq!(last["previous"], status["current"]);
    assert_eq!(last["current"], receipt["current"]);
    assert!(
        entries
            .iter()
            .any(|e| e["kind"] == "workload_renewal_authorized" && e["sequence"] == last["authorization_sequence"])
    );
    let text = audit.to_string();
    assert!(!text.contains(&digest) && !text.contains(&successor));
    assert!(!text.contains(rotation["proof"]["signature"].as_str().unwrap()));
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn a_handoff_follows_the_executor_generation_and_the_delegation_tree() {
    let Some((dir, agent, other)) = peers() else { return };
    let digest = hash(&dir, "agent.pem");
    let successor = hash(&dir, "other.pem");
    let (mut config, _) = world_setup(&ALL_CONTROLS).await;
    config.server.tls = Some(tls::config(&dir, true));
    config.guards.release_evaluations = Some(policy());
    let store = Arc::new(MemoryStore::new());
    let log = Arc::new(MemoryLog::new());
    let base = start(&config, &store, &log).await;
    let mut body = run_body(RUN, 1200);
    let c = measured(&digest, &body);
    body["contract"]["release_refs"]
        .as_array_mut()
        .unwrap()
        .push(c.release.clone());
    let result = json!({"release":c.release,"suite_id":"refunds","suite_version":"1","outcome":"passed",
        "cases_total":3,"cases_passed":3,"report_ref":"evals://test"});
    agent.post(&base, RESULTS, &result, 201).await;
    let parent = agent.post(&base, ADMIT, &attach(&body, &c), 201).await;
    let first = agent.get(&base, PATH).await;
    let rotation = renew(&first, &c, &successor, 50);
    let mut children = Vec::new();
    for id in ["rotate_child", "settle_child"] {
        let mut child = child_of(&parent, RUN, id, "ctxpack.support@5.2.0");
        child["delegation"]["sub_budget"]["wall_clock_ms"] = json!(60_000);
        child["contract"]["release_refs"]
            .as_array_mut()
            .unwrap()
            .push(c.release.clone());
        let mut child_claims = c.clone();
        child_claims.run_id = id.into();
        agent.post(&base, ADMIT, &attach(&child, &child_claims), 201).await;
        let path = format!("{ADMIT}/{id}/workload");
        let prior = agent.get(&base, &path).await;
        children.push((path, renew(&prior, &child_claims, &successor, 55)));
    }
    let (path, child) = &children[0];
    assert_eq!(
        put(&other, &base, path, child, 2).await.1["error"]["code"],
        "workload_parent_certificate_changed"
    );
    assert_eq!(put(&other, &base, PATH, &rotation, 2).await.0, 200);
    let use_budget = "/v1/runs/rotate_child/usage/reserve";
    let reserved = agent
        .post(
            &base,
            use_budget,
            &json!({"kind":"model_call","tokens":1,"cost_cents":0}),
            403,
        )
        .await;
    assert_eq!(reserved["error"]["code"], "workload_parent_certificate_changed");
    let (code, renewed) = put(&other, &base, path, child, 2).await;
    assert_eq!(code, 200, "{renewed}");
    // The parent can still settle a child that never installed the new leaf.
    for id in ["rotate_child", "settle_child"] {
        let close = format!("{ADMIT}/{id}/close");
        agent.post(&base, &close, &json!({"decision":"accept"}), 404).await;
        other.post(&base, &close, &json!({"decision":"accept"}), 200).await;
    }
    let status = other.get(&base, PATH).await;
    let next = renew(&status, &c, &successor, 75);
    let owner = other
        .post(
            &base,
            &format!("{ADMIT}/{RUN}/takeover"),
            &json!({"expected_generation":2}),
            200,
        )
        .await;
    let generation = owner["executor_generation"].as_u64().unwrap();
    assert!(generation > 2);
    assert_eq!(
        put(&other, &base, PATH, &next, generation).await.1["error"]["code"],
        "executor_stale"
    );
    let fresh = renew(&other.get(&base, PATH).await, &c, &successor, 75);
    assert_eq!(put(&other, &base, PATH, &fresh, generation).await.0, 200);
    std::fs::remove_dir_all(dir).unwrap();
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Fault {
    Before,
    Slow,
    Race,
    After,
}

pub(super) struct Interrupted {
    pub(super) inner: Arc<MemoryLog>,
    pub(super) store: Arc<MemoryStore>,
    pub(super) fault: Fault,
}

impl contextos_store::AppendLog for Interrupted {
    async fn head(&self, tenant: &str) -> Result<Option<contextos_store::LogRow>, contextos_store::StoreError> {
        self.inner.head(tenant).await
    }

    async fn range(
        &self,
        tenant: &str,
        from: u64,
        limit: usize,
    ) -> Result<Vec<contextos_store::LogRow>, contextos_store::StoreError> {
        self.inner.range(tenant, from, limit).await
    }

    async fn append_batch(
        &self,
        tenant: &str,
        rows: &[contextos_store::AppendRow],
    ) -> Result<(), contextos_store::StoreError> {
        let authorizing = rows
            .iter()
            .any(|r| r.text.contains("workload_renewal_authorized") || r.text.contains("workload_recovery_authorized"));
        let confirming = rows.iter().any(|r| r.text.contains("workload_renewed"));
        if ((authorizing || rows.iter().any(|r| r.text.contains("escalation_opened"))) && self.fault == Fault::Before)
            || (confirming && self.fault == Fault::After)
        {
            return Err(contextos_store::StoreError::Backend("audit interrupted".into()));
        }
        self.inner.append_batch(tenant, rows).await?;
        if authorizing && self.fault == Fault::Slow {
            tokio::time::sleep(Duration::from_millis(1100)).await;
        }
        if authorizing && self.fault == Fault::Race {
            // A real concurrent lifecycle write advances the store revision.
            let key = DocKey::new(tenant, DocKind::RunState, RUN);
            let state = self.store.get(&key).await?.unwrap();
            self.store.compare_and_swap(&key, state.revision, &state.body).await?;
        }
        Ok(())
    }
}

#[tokio::test]
async fn authorization_is_required_and_only_the_guarded_write_installs_a_successor() {
    use contextos_gateway::release_evaluations::renewal::RenewalError;
    let Some((dir, agent, other)) = peers() else { return };
    let digest = hash(&dir, "agent.pem");
    let successor = hash(&dir, "other.pem");
    let (mut config, _) = world_setup(&ALL_CONTROLS).await;
    config.server.tls = Some(tls::config(&dir, true));
    config.guards.release_evaluations = Some(policy());
    let store = Arc::new(MemoryStore::new());
    let log = Arc::new(MemoryLog::new());
    let base = start(&config, &store, &log).await;
    let mut body = run_body(RUN, 1200);
    let c = measured(&digest, &body);
    body["contract"]["release_refs"]
        .as_array_mut()
        .unwrap()
        .push(c.release.clone());
    let result = json!({"release":c.release,"suite_id":"refunds","suite_version":"1","outcome":"passed",
        "cases_total":3,"cases_passed":3,"report_ref":"evals://test"});
    agent.post(&base, RESULTS, &result, 201).await;
    agent.post(&base, ADMIT, &attach(&body, &c), 201).await;
    let initial = agent.get(&base, PATH).await;
    let signed = renew(&initial, &c, &successor, 70);
    let key = DocKey::new(TENANT, DocKind::RunAdmission, RUN);
    let original = store.get(&key).await.unwrap().unwrap();
    for fault in [Fault::Before, Fault::Race, Fault::After] {
        let sink = Interrupted {
            inner: log.clone(),
            store: store.clone(),
            fault,
        };
        let replica = replica_state(&config, store.clone(), sink);
        let gateway = replica.gateway.as_ref().unwrap();
        let outcome = gateway
            .renew_workload(
                original.clone(),
                2,
                &successor,
                serde_json::from_value(signed.clone()).unwrap(),
            )
            .await;
        match fault {
            Fault::Slow => unreachable!("only the approval expiry test injects a slow append"),
            Fault::Before => assert!(matches!(outcome, Err(RenewalError::Unavailable(_)))),
            Fault::Race => assert!(matches!(
                outcome,
                Err(RenewalError::Conflict("workload_renewal_conflict"))
            )),
            Fault::After => {
                let receipt = json!(outcome.unwrap());
                let retry = put(&other, &base, PATH, &signed, 2).await;
                assert_eq!(retry, (200, receipt.clone()));
                assert_eq!(receipt["current"]["revision"], 1);
                let events = other.get(&base, "/v1/audit/entries?from=1&limit=100").await;
                assert!(
                    events["entries"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|e| e["sequence"] == receipt["authorization_sequence"]
                            && e["payload"]["current"] == receipt["current"])
                );
                assert!(!events.to_string().contains("workload_renewed"));
                break;
            }
        }
        assert_eq!(store.get(&key).await.unwrap().unwrap(), original);
    }
    std::fs::remove_dir_all(dir).unwrap();
}
