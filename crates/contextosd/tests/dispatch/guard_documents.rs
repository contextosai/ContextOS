//! Guard documents: a tenant's guards versioned in the store, approved by two people,
//! staged or shadowed, activated on every replica without a restart, rolled back, and
//! simulated on recorded traffic.

use std::sync::Arc;
use std::time::Duration;

use contextos_store::{DocKey, DocKind, DocumentStore, MemoryLog, MemoryStore};
use contextosd::auth::hash_api_key;
use contextosd::config::Config;
use contextosd::guard_documents::reload;
use contextosd::router;
use serde_json::{Value, json};

use crate::harness::*;

const REFUND: &str = "adp_payments.issue_refund";

struct Cluster {
    config: Config,
    store: Arc<MemoryStore>,
    log: Arc<MemoryLog>,
    provider_calls: Arc<std::sync::atomic::AtomicUsize>,
}

impl Cluster {
    /// A replica over the cluster's store and log, as a restart or scale-out starts one.
    async fn replica(&self) -> World {
        let state = replica_state(&self.config, self.store.clone(), self.log.clone());
        let base = serve(router(state.clone(), Duration::from_secs(10))).await;
        World {
            base: base.clone(),
            bases: vec![base],
            state,
            provider_calls: self.provider_calls.clone(),
        }
    }
}

/// Two replicas over one store and log, with two `config` administrators.
async fn cluster(reload_secs: u64) -> (Cluster, World, World) {
    let (mut config, provider_calls) = world_setup(&ALL_CONTROLS).await;
    for (key, principal) in [("alice-key", "usr_alice"), ("bob-key", "usr_bob")] {
        config.api_keys.push(
            serde_json::from_value(json!({"key_sha256": hash_api_key(key), "tenant_id": TENANT,
                "principal_id": principal, "scopes": ["config"]}))
            .unwrap(),
        );
    }
    config.guard_reload_secs = reload_secs;
    let c = Cluster {
        config,
        store: Arc::new(MemoryStore::new()),
        log: Arc::new(MemoryLog::new()),
        provider_calls,
    };
    let (a, b) = (c.replica().await, c.replica().await);
    (c, a, b)
}

async fn replicas(reload_secs: u64) -> (World, World) {
    let (_, a, b) = cluster(reload_secs).await;
    (a, b)
}

async fn call(w: &World, key: &str, method: &str, path: &str, body: Option<Value>) -> (u16, Value) {
    let client = reqwest::Client::new();
    let url = format!("{}{path}", w.base);
    let request = if method == "GET" {
        client.get(url)
    } else {
        client.post(url)
    };
    let request = request.bearer_auth(key);
    let response = match body {
        Some(b) => request.json(&b),
        None => request,
    }
    .send()
    .await
    .unwrap();
    let status = response.status().as_u16();
    (status, response.json().await.unwrap_or(Value::Null))
}

/// Drafts (alice), proposes (alice) and approves (bob) `guards`; returns the version.
async fn approved(w: &World, guards: Value) -> u64 {
    let (status, draft) = call(
        w,
        "alice-key",
        "POST",
        "/v1/guards/versions",
        Some(json!({"guards": guards})),
    )
    .await;
    assert_eq!(status, 201, "{draft}");
    let v = draft["version"].as_u64().unwrap();
    let path = |a: &str| format!("/v1/guards/versions/{v}/{a}");
    assert_eq!(call(w, "alice-key", "POST", &path("propose"), None).await.0, 200);
    let (status, refused) = call(w, "alice-key", "POST", &path("approve"), None).await;
    assert_eq!(
        (status, refused["error"]["code"].clone()),
        (403, json!("two_person_rule")),
        "{refused}"
    );
    assert_eq!(call(w, "bob-key", "POST", &path("approve"), None).await.0, 200);
    v
}

fn prohibit() -> Value {
    json!({"risk_tiers": {"capabilities": {REFUND: "prohibited"}}})
}

async fn refund_status(w: &World, run: &str) -> Value {
    assert_eq!(admit(w, &run_body(run, 1200)).await.status(), 201, "{run}");
    dispatch(w, run, &refund(run, &format!("{run}_r"), "ord_881", "cus_77", 100)).await
}

async fn entries(w: &World, kind: &str) -> Vec<Value> {
    let (_, page) = call(w, "acme-key", "GET", "/v1/audit/entries?from=1&limit=1000", None).await;
    page["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["kind"] == kind)
        .map(|e| e["payload"].clone())
        .collect()
}

#[tokio::test]
async fn an_activated_version_reaches_every_replica_without_a_restart() {
    let (a, b) = replicas(1).await;
    let before = refund_status(&b, "run_gd_before").await;
    assert_eq!(before["report"]["status"], "completed", "{before}");

    let v = approved(&a, prohibit()).await;
    let (status, activated) = call(
        &a,
        "bob-key",
        "POST",
        &format!("/v1/guards/versions/{v}/activate"),
        Some(json!({"reason": "freeze refunds"})),
    )
    .await;
    assert_eq!(status, 200, "{activated}");
    assert_eq!(activated["changes"][0]["path"], "guards.risk_tiers");
    // The replica that wrote it applies it at once; the other within its poll.
    let blocked = refund_status(&a, "run_gd_a").await;
    assert!(
        blocked["report"]["reason_codes"]
            .to_string()
            .contains("risk_tier_prohibited"),
        "{blocked}"
    );
    let mut applied = Value::Null;
    for _ in 0..40 {
        applied = call(&b, "acme-key", "GET", "/v1/guards", None).await.1;
        if applied["replica"]["active_version"] == v {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(applied["replica"]["active_version"], v, "{applied}");
    let blocked = refund_status(&b, "run_gd_b").await;
    assert_eq!(blocked["result"]["status"], "blocked", "{blocked}");
    // Every guard decision under the document records the version that decided.
    let decisions = entries(&a, "risk_tier_decision").await;
    assert_eq!(decisions.len(), 2);
    assert!(
        decisions.iter().all(|d| d["guard_version"]["version"] == v),
        "{decisions:?}"
    );
    assert_eq!(entries(&a, "guards_activated").await.len(), 1);

    // Roll back to the file alone: refunds go through again on both replicas.
    let (status, back) = call(
        &b,
        "alice-key",
        "POST",
        "/v1/guards/rollback",
        Some(json!({"to_version": 0, "reason": "lifted"})),
    )
    .await;
    assert_eq!(status, 200, "{back}");
    reload::refresh(&a.state).await.unwrap();
    for (w, run) in [(&a, "run_gd_after_a"), (&b, "run_gd_after_b")] {
        let after = refund_status(w, run).await;
        assert_eq!(after["report"]["status"], "completed", "{after}");
    }
    assert_eq!(entries(&a, "guards_rolled_back").await[0]["previous_version"], v);
}

#[tokio::test]
async fn shadow_records_differences_and_a_cohort_decides() {
    let (a, _) = replicas(0).await;
    let v = approved(&a, prohibit()).await;
    let path = format!("/v1/guards/versions/{v}/stage");
    let stage = |body: Value| call(&a, "bob-key", "POST", &path, Some(body));
    let (status, _) = stage(json!({"shadow": true, "reason": "measure"})).await;
    assert_eq!(status, 200);
    let shadowed = refund_status(&a, "run_gd_shadow").await;
    assert_eq!(
        shadowed["report"]["status"], "completed",
        "shadow never decides: {shadowed}"
    );
    let diffs = entries(&a, "guard_shadow_diff").await;
    assert_eq!(diffs.len(), 1, "{diffs:?}");
    assert_eq!(diffs[0]["candidate_version"]["version"], v);
    assert_eq!(
        diffs[0]["differences"][0],
        json!({"guard": "risk_tiers", "active": "pass", "candidate": "refuse"})
    );

    let (status, _) = stage(json!({"percent": 100, "reason": "everyone"})).await;
    assert_eq!(status, 200);
    let staged = refund_status(&a, "run_gd_cohort").await;
    assert_eq!(staged["result"]["status"], "blocked", "{staged}");
    let decided = entries(&a, "risk_tier_decision").await;
    assert_eq!(decided[0]["guard_version"]["staged"], true);
    assert_eq!(
        call(
            &a,
            "bob-key",
            "POST",
            "/v1/guards/unstage",
            Some(json!({"reason": "done"}))
        )
        .await
        .0,
        200
    );
    let unstaged = refund_status(&a, "run_gd_unstaged").await;
    assert_eq!(unstaged["report"]["status"], "completed", "{unstaged}");
}

#[tokio::test]
async fn invalid_documents_are_refused_and_a_tampered_one_fails_closed() {
    let (c, a, _) = cluster(0).await;
    let (status, refused) = call(
        &a,
        "alice-key",
        "POST",
        "/v1/guards/versions",
        Some(json!({"guards": {"risk_tiers": {"capabilities": {"adp_infra.drop": "high"}}}})),
    )
    .await;
    assert_eq!(
        (status, refused["error"]["code"].clone()),
        (422, json!("guard_document_invalid")),
        "{refused}"
    );
    // Reading is `config` or `audit:read`; changing is `config` only.
    assert_eq!(call(&a, "acme-key", "GET", "/v1/guards/versions", None).await.0, 200);
    assert_eq!(
        call(
            &a,
            "acme-key",
            "POST",
            "/v1/guards/versions",
            Some(json!({"guards": prohibit()}))
        )
        .await
        .0,
        403
    );

    let v = approved(&a, json!({"identical_tool_calls": 3})).await;
    let activate = format!("/v1/guards/versions/{v}/activate");
    assert_eq!(
        call(&a, "bob-key", "POST", &activate, Some(json!({"reason": "r"})))
            .await
            .0,
        200
    );
    // Content changed in the store no longer matches its digest: a replica loading it
    // refuses the tenant's admissions and calls instead of running the file's guards.
    assert_eq!(admit(&a, &run_body("run_gd_open", 1200)).await.status(), 201);
    let key = DocKey::new(TENANT, DocKind::Governance, format!("guards/v/{v:010}"));
    let doc = a.state.store.get(&key).await.unwrap().unwrap();
    let mut tampered = doc.body.clone();
    tampered["guards"]["identical_tool_calls"] = json!(0);
    a.state
        .store
        .compare_and_swap(&key, doc.revision, &tampered)
        .await
        .unwrap();
    let restarted = c.replica().await;
    reload::refresh(&restarted.state).await.unwrap();
    let refusal = restarted.state.gateway.as_ref().unwrap().guard_document_refusal(TENANT);
    assert!(refusal.is_some_and(|r| r.contains("not the approved content")));
    assert_eq!(
        admit(&restarted, &run_body("run_gd_tampered", 1200)).await.status(),
        503
    );
    let open = dispatch(
        &restarted,
        "run_gd_open",
        &refund("run_gd_open", "k_open", "ord_881", "cus_77", 100),
    )
    .await;
    assert_eq!(
        open["report"]["reason_codes"],
        json!(["guard_document_invalid"]),
        "{open}"
    );
    let (_, status) = call(&restarted, "acme-key", "GET", "/v1/guards", None).await;
    assert!(status["replica"]["refused"].is_string(), "{status}");
}

#[tokio::test]
async fn a_version_is_simulated_on_recorded_calls() {
    let (a, _) = replicas(0).await;
    for run in ["run_gd_sim_1", "run_gd_sim_2"] {
        assert_eq!(refund_status(&a, run).await["report"]["status"], "completed");
    }
    let v = {
        let (_, draft) = call(
            &a,
            "alice-key",
            "POST",
            "/v1/guards/versions",
            Some(json!({"guards": prohibit()})),
        )
        .await;
        draft["version"].as_u64().unwrap()
    };
    let (status, report) = call(
        &a,
        "acme-key",
        "POST",
        &format!("/v1/guards/versions/{v}/simulate"),
        Some(json!({})),
    )
    .await;
    assert_eq!(status, 200, "{report}");
    assert_eq!(
        (report["calls"].clone(), report["changed_count"].clone()),
        (json!(2), json!(2)),
        "{report}"
    );
    assert_eq!(report["changed"][0]["capability_id"], REFUND);
    assert_eq!(report["changed"][0]["differences"][0]["candidate"], "refuse");
    assert_eq!(report["settings"][0]["path"], "guards.risk_tiers");
}
