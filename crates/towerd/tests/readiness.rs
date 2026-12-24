//! From live runtime evidence to ownership, a deadline and a journalled report.
mod harness;

use contextos_contract::canonical::sha256_text;
use harness::{call, runtime, tower};
use serde_json::{Value, json};

async fn setup() -> (
    String,
    std::sync::Arc<towerd::Tower<contextos_store::MemoryStore, contextos_store::MemoryLog>>,
) {
    let rt = runtime(&[(
        "run_admitted",
        json!({
            "run_id":"r1","agent_id":"agt_one","pack_ref":"ctxpack.support@5.2.0",
            "profiles":["contextos.core"],"intent":"support.refund","required_controls":[],
            "surfaced_capabilities":["adp_payments.issue_refund"]
        }),
        "2026-10-21T10:00:00Z",
    )])
    .await;
    tower(&rt, "[governance.finding_target_hours]\ncritical=2").await
}

#[tokio::test]
async fn a_pending_finding_can_be_assigned_once_and_a_stale_edit_is_refused() {
    let (base, tower) = setup().await;
    let (_, before) = call(
        &base,
        "GET",
        "/api/findings?queue=untracked&priority=true&limit=1",
        "viewer",
        None,
    )
    .await;
    let row = &before["findings"][0];
    assert_eq!(row["version"], "pending");
    assert!(row["deadline"].is_null());
    assert!(before["next_cursor"].is_string());
    let request =
        json!({"id":row["id"], "owner":"risk-a","expected_version":row["version"],"reason":"Incident triage"});
    let assign = |actor, b| call(&base, "POST", "/api/findings/assign", actor, Some(b));
    assert_eq!(assign("viewer", request.clone()).await.0, 403);
    assert_eq!(assign("risk-a", request.clone()).await.0, 200);
    assert_eq!(assign("risk-b", request).await.0, 409);
    let (_, mine) = call(&base, "GET", "/api/findings?queue=mine", "risk-a", None).await;
    assert_eq!(mine["total"], 1);
    let first = &mine["findings"][0];
    assert!(first["deadline"]["due_at"].is_string());
    assert_eq!(first["deadline"]["overdue"], false);
    let assign_to = |owner| json!({"id":first["id"],"owner":owner,"expected_version":first["version"]});
    let (a, b) = tokio::join!(
        assign("risk-b", assign_to("maya")),
        assign("oncall-a", assign_to("oncall-b"))
    );
    assert!(matches!((a.0, b.0), (200, 409) | (409, 200)));
    towerd::finding_ledger::sweep(&tower).await.unwrap();
    let (_, after) = call(&base, "GET", "/api/findings?priority=true&limit=1", "viewer", None).await;
    assert_eq!(after["findings"][0]["deadline"], first["deadline"]);
    assert_eq!(after["summary"]["untracked"], 0);
    assert_eq!(after["summary"]["unassigned"].as_u64().unwrap() + 1, after["total"]);
    let (_, journal) = call(&base, "GET", "/api/journal", "viewer", None).await;
    let entries: Vec<_> = journal["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["kind"] == "agent_finding_assigned")
        .collect();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["payload"]["reason"], "Incident triage");
    assert_eq!(entries[1]["payload"]["previous_owner"], "risk-a");
    assert_eq!(
        call(&base, "GET", "/api/findings?queue=bad", "viewer", None).await.0,
        422
    );
}

#[tokio::test]
async fn rollout_report_binds_exact_bytes_and_a_cold_or_lagging_fleet_is_blocked() {
    let (base, tower) = setup().await;
    assert_eq!(call(&base, "GET", "/api/readiness", "unknown", None).await.0, 401);
    let (_, snapshot) = call(&base, "GET", "/api/readiness", "viewer", None).await;
    assert_eq!(snapshot["scope"], "organisation");
    assert_eq!(snapshot["status"], "blocked");
    assert_eq!(snapshot["agents"]["observed"], 1);
    assert_eq!(snapshot["sources"][0]["tenant_reader"], true);
    assert_eq!(snapshot["sources"][0]["production_gateway"], false);
    assert_eq!(snapshot["target_hours"]["critical"], 2);
    assert!(snapshot["findings"]["untracked"].as_u64().unwrap() > 0);
    assert!(
        snapshot["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"] == "persistence" && r["status"] == "block")
    );
    assert!(!snapshot.to_string().contains("127.0.0.1"));
    assert_eq!(
        call(
            &base,
            "POST",
            "/api/readiness/report",
            "viewer",
            Some(json!({"scope":"other"}))
        )
        .await
        .0,
        422
    );
    let response = reqwest::Client::new()
        .post(format!("{base}/api/readiness/report"))
        .bearer_auth("viewer")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let digest = sha256_text(&response.text().await.unwrap());
    let (_, journal) = call(&base, "GET", "/api/journal", "viewer", None).await;
    let exports: Vec<_> = journal["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["kind"] == "readiness_report_exported")
        .collect();
    assert_eq!(exports.len(), 1);
    assert_eq!(exports[0]["payload"]["report_digest"], digest);
    assert_eq!(exports[0]["payload"]["by"], "ciso");
    towerd::finding_ledger::sweep(&tower).await.unwrap();
    let ledger = towerd::finding_rows::load(&tower).await.unwrap();
    for id in ledger.as_object().unwrap().keys() {
        tower
            .records
            .change(
                &towerd::finding_rows::collection(id),
                "seed",
                Value::Null,
                "2026-10-21T10:00:00Z",
                |items| {
                    items[id]["first_seen"] = json!("2000-01-01T00:00:00Z");
                    Ok(())
                },
            )
            .await
            .unwrap();
    }
    let (_, snapshot) = call(&base, "GET", "/api/readiness", "viewer", None).await;
    assert_eq!(snapshot["findings"]["overdue"], snapshot["findings"]["open"]);
    let (_, metrics) = call(&base, "GET", "/metrics", "", None).await;
    let text = metrics.as_str().unwrap();
    assert!(text.contains(&format!("towerd_findings_overdue {}", snapshot["findings"]["open"])));
    assert!(text.contains("towerd_sources_without_current_evidence 1"));
    assert!(!text.contains("agt_one"));
    let (_, overdue) = call(&base, "GET", "/api/findings?queue=overdue&limit=1", "viewer", None).await;
    assert_eq!(overdue["total"], snapshot["findings"]["overdue"]);
}

#[tokio::test]
async fn postgres_replicas_preserve_an_assignment_across_a_cold_restart() {
    use contextos_audit::AuditSigner;
    use contextos_store::postgres::PostgresStore;
    use std::sync::Arc;
    use towerd::{Tower, api, collector, finding_ledger};

    let Ok(url) = std::env::var("CONTEXTOS_READINESS_TEST_DATABASE_URL") else {
        return;
    };
    let (_, seed) = setup().await;
    let replica = || async {
        let store = Arc::new(PostgresStore::connect(&url, 4).await.unwrap());
        store.migrate().await.unwrap();
        let source = seed.sources.get(harness::SOURCE).unwrap();
        let t = Arc::new(
            Tower::assemble(
                seed.config.clone(),
                vec![source.clone()],
                store.clone(),
                (*store).clone(),
                AuditSigner::from_seed("tower-journal", [4; 32]),
                None,
            )
            .unwrap(),
        );
        assert_eq!(
            finding_ledger::sweep(&t).await.unwrap(),
            0,
            "cold replicas must never resolve findings"
        );
        assert!(collector::sync(&source, &t.fleet, &mut None, &mut None, &mut None).await);
        let app = api::router(t.clone());
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", socket.local_addr().unwrap());
        let handle = tokio::spawn(async move { axum::serve(socket, app).await.unwrap() });
        (base, t, handle)
    };
    let (a, first, server_a) = replica().await;
    assert!(
        towerd::finding_rows::load(&first).await.unwrap() == json!({}),
        "use a fresh disposable database"
    );
    assert!(finding_ledger::sweep(&first).await.unwrap() > 0);
    let (b, second, server_b) = replica().await;
    let (_, list) = call(&a, "GET", "/api/findings", "viewer", None).await;
    let f = &list["findings"][0];
    let request = |owner| Some(json!({"id":f["id"],"expected_version":f["version"],"owner":owner}));
    let (x, y) = tokio::join!(
        call(&a, "POST", "/api/findings/assign", "risk-a", request("maya")),
        call(&b, "POST", "/api/findings/assign", "risk-b", request("risk-b"))
    );
    assert!(matches!((x.0, y.0), (200, 409) | (409, 200)), "{x:?} {y:?}");
    let winner = if x.0 == 200 { "maya" } else { "risk-b" };
    server_a.abort();
    server_b.abort();
    drop((first, second));
    let (c, restarted, _) = replica().await;
    assert_eq!(finding_ledger::sweep(&restarted).await.unwrap(), 0);
    let (_, after) = call(&c, "GET", "/api/findings", "viewer", None).await;
    assert_eq!(after["findings"][0]["owner"], winner);
    assert_eq!(after["findings"][0]["first_seen"], f["first_seen"]);
    let (_, journal) = call(&c, "GET", "/api/journal", "viewer", None).await;
    assert_eq!(
        journal["entries"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["kind"] == "agent_finding_assigned")
            .count(),
        1
    );
}

#[tokio::test]
async fn a_team_can_clear_a_finding_after_review_and_verified_collection_resumes() {
    use towerd::{finding_ledger, sources_admin};

    let rt = runtime(&[(
        "run_admitted",
        json!({"run_id":"r1", "agent_id":"agt_lookup", "profiles":["contextos.core"],
            "required_controls":[], "surfaced_capabilities":[]}),
        "2026-10-21T10:00:00Z",
    )])
    .await;
    let (base, t) = tower(
        &rt,
        &format!(
            r#"
        [collector]
        poll_ms = 60000
        [[api_keys]]
        key_sha256 = "{}"
        principal_id = "team"
        roles = ["viewer"]
        sources = ["eu-support"]
    "#,
            contextosd::auth::hash_api_key("team")
        ),
    )
    .await;
    let id = "undeclared_agent:tenant_acme_prod/agt_lookup";
    let tracked = || async { towerd::finding_rows::load(&t).await.unwrap()[id]["status"].clone() };
    finding_ledger::sweep(&t).await.unwrap();
    assert_eq!(tracked().await, "open");
    let path = "/api/agents/tenant_acme_prod%2Fagt_lookup";
    let (status, body) = call(
        &base,
        "PUT",
        &format!("{path}/declaration"),
        "owner",
        Some(json!({"owner":"maya","team":"support-ai","purpose":"Order lookup",
            "users_served":"internal","lifecycle":"proposed"})),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = call(
        &base,
        "POST",
        &format!("{path}/review"),
        "risk-a",
        Some(json!({"decision":"approved","notes":"Read only pilot","conditions":[]})),
    )
    .await;
    assert_eq!(status, 200, "{body}");

    // Even a freshly synced source must not clear anything while paused.
    sources_admin::reconcile(&t).await.unwrap();
    assert!(t.sources.set_paused(harness::SOURCE, true));
    finding_ledger::sweep(&t).await.unwrap();
    assert_eq!(tracked().await, "open");
    let (_, paused) = call(&base, "GET", "/api/readiness", "team", None).await;
    assert_eq!(paused["status"], "blocked");
    assert_eq!(paused["sources"][0]["state"], "paused");

    t.fleet.write().await.source(harness::SOURCE).last_sync = None;
    sources_admin::reconcile(&t).await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while t.fleet.read().await.sources[harness::SOURCE].last_sync.is_none() {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    finding_ledger::sweep(&t).await.unwrap();
    assert_eq!(tracked().await, "resolved");
    let (_, dev) = call(&base, "GET", "/api/readiness", "team", None).await;
    assert_eq!(dev["status"], "blocked");
    // The harness is a development gateway. Simulate just its production
    // deployment metadata, preserving the real chain, scopes and reviews.
    {
        let mut fleet = t.fleet.write().await;
        let deployment = &mut fleet.source(harness::SOURCE).deployment;
        deployment["mode"] = json!("production");
        deployment["store"] = json!("postgres");
    }
    let (_, team) = call(&base, "GET", "/api/readiness", "team", None).await;
    assert_eq!(team["scope"], "limited");
    assert_eq!(team["status"], "ready", "{team}");
    let (_, org) = call(&base, "GET", "/api/readiness", "viewer", None).await;
    assert_eq!(org["status"], "blocked", "development Tower is still blocked");
}

#[tokio::test]
async fn legacy_cutover_resumes_and_recovers_a_crashed_publisher_across_pages() {
    use contextos_store::{AppendLog, DocKey, DocKind, DocumentStore};
    use towerd::{finding_ledger, finding_rows};
    let (_, t) = setup().await;
    let store = t.records.store();
    let key = |id: &str| DocKey::new("tower", DocKind::Governance, id);
    let rows: serde_json::Map<_,_> = (0..2_000).map(|i| (format!("legacy-{i}"),json!({
        "status":"open","owner":"maya","version":format!("v-{i}"),"severity":"high","first_seen":"2026-01-01T00:00:00Z"
    }))).collect();
    store
        .create(
            &key(finding_ledger::COLLECTION),
            &json!({"items":rows,"seq":35,"pending":[]}),
        )
        .await
        .unwrap();
    let copied = key(&finding_rows::collection("legacy-7"));
    store
        .create(
            &copied,
            &json!({"items":{"legacy-7":rows["legacy-7"]},"seq":0,"pending":[]}),
        )
        .await
        .unwrap();
    let (a, b) = tokio::join!(finding_rows::migrate(&t), finding_rows::migrate(&t));
    assert_eq!(a.unwrap() + b.unwrap(), 2_000);
    assert_eq!(finding_rows::migrate(&t).await.unwrap(), 0);
    assert_eq!(finding_rows::load(&t).await.unwrap(), Value::Object(rows));
    let before = t.records.journal().log().head("tower").await.unwrap().unwrap().sequence;
    assert_eq!(before, 1);
    assert!(finding_ledger::sweep(&t).await.unwrap() > 0);
    let ledger = finding_rows::load(&t).await.unwrap();
    assert!(ledger.as_object().unwrap().len() > 2_000);
    let mut row = store.get(&copied).await.unwrap().unwrap();
    row.body["pending"] = json!([{"change_id":"pending","kind":"test_recovery",
        "payload":{"change_id":"pending"},"claimed_until":0,"after":before,"at":"2026-01-01T00:00:00Z"}]);
    store.compare_and_swap(&copied, row.revision, &row.body).await.unwrap();
    let head = t.records.journal().log().head("tower").await.unwrap().unwrap().sequence;
    finding_rows::recover(&t).await.unwrap();
    finding_rows::recover(&t).await.unwrap();
    assert_eq!(
        t.records.journal().log().head("tower").await.unwrap().unwrap().sequence,
        head + 1
    );
    assert_eq!(store.get(&copied).await.unwrap().unwrap().body["pending"], json!([]));
}

#[tokio::test]
async fn divergent_legacy_ownership_blocks_migration() {
    use contextos_store::{DocKey, DocKind, DocumentStore};
    use towerd::{finding_ledger, finding_rows};
    let (_, t) = setup().await;
    for (collection, owner) in [
        (finding_ledger::COLLECTION.to_owned(), "maya"),
        (finding_rows::collection("f"), "sam"),
    ] {
        t.records
            .store()
            .create(
                &DocKey::new("tower", DocKind::Governance, collection),
                &json!({"items":{"f":{"owner":owner,"status":"open"}},"seq":0}),
            )
            .await
            .unwrap();
    }
    assert!(finding_rows::migrate(&t).await.is_err());
    assert_eq!(
        t.records.load(finding_ledger::COLLECTION).await.unwrap()["f"]["owner"],
        "maya"
    );
    assert_eq!(finding_rows::load(&t).await.unwrap()["f"]["owner"], "sam");
}
