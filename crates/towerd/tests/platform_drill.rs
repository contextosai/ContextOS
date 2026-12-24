//! Run with examples/platform/drill.py. The two phases use different databases
//! and processes. The only inputs crossing the boundary are the operator's
//! expected evidence, the backups and the known test signing identities.
mod harness;

use std::sync::Arc;
use std::time::{Duration, Instant};

use contextos_audit::{AuditSigner, KeyRing, verify_tenant_chain};
use contextos_contract::canonical::sha256_text;
use contextos_store::AppendLog;
use contextos_store::postgres::PostgresStore;
use harness::{SOURCE, TENANT, call};
use serde_json::{Value, json};
use towerd::{Tower, api, collector, finding_ledger, finding_rows, revocation_outbox};

type Server = Tower<PostgresStore, PostgresStore>;

fn parameter(name: &str) -> usize {
    std::env::var(name).unwrap().parse().unwrap()
}

async fn db(name: &str, restore: bool) -> Arc<PostgresStore> {
    let url = std::env::var(name).unwrap();
    let parsed = reqwest::Url::parse(&url).unwrap();
    let prefix = if restore { "/ctx_dr_restore_" } else { "/ctx_dr_seed_" };
    assert!(parsed.host_str() == Some("127.0.0.1") && parsed.path().starts_with(prefix) && parsed.query().is_none());
    let store = PostgresStore::connect(&url, 12).await.unwrap();
    if restore {
        assert!(store.schema_current().await.unwrap());
    } else {
        store.migrate().await.unwrap();
    }
    Arc::new(store)
}

async fn replica(rt: &str, store: Arc<PostgresStore>) -> (String, Arc<Server>) {
    let config = harness::tower_config(rt, "");
    let source = Arc::new(towerd::source::Source::with_tokens(
        config.sources[0].clone(),
        "reader-key".into(),
        Some("control-key".into()),
    ));
    let t = Arc::new(
        Tower::assemble(
            config,
            vec![source.clone()],
            store.clone(),
            (*store).clone(),
            AuditSigner::from_seed("tower-journal", [4; 32]),
            None,
        )
        .unwrap(),
    );
    finding_rows::migrate(&t).await.unwrap();
    assert!(collector::sync(&source, &t.fleet, &mut None, &mut None, &mut None).await);
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", socket.local_addr().unwrap());
    let app = api::router(t.clone());
    tokio::spawn(async move { axum::serve(socket, app).await.unwrap() });
    (base, t)
}

async fn verified(store: &PostgresStore, tenant: &str, kid: &str, seed: u8) -> Value {
    let mut keys = KeyRing::new();
    keys.insert(kid, AuditSigner::from_seed(kid, [seed; 32]).verifying_key());
    let n = verify_tenant_chain(store, tenant, &keys).await.unwrap();
    let head = store.head(tenant).await.unwrap().unwrap();
    assert_eq!(n, head.sequence);
    json!({"sequence":n,"hash":head.record_hash})
}

async fn evidence(t: &Server, gateway: &PostgresStore) -> Value {
    let store = t.records.store().as_ref();
    let rows = finding_rows::load(t).await.unwrap();
    let cases = t.records.load("cases").await.unwrap();
    let pending = revocation_outbox::pending(store).await.unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(cases.as_array().unwrap().len(), 1);
    let id = cases[0]["links"][0]["ref"].as_str().unwrap();
    assert_eq!(rows[id]["owner"], "risk-a");
    json!({"gateway":verified(gateway,TENANT,"rt-audit",3).await,
        "journal":verified(store,"tower","tower-journal",4).await,
        "count":rows.as_object().unwrap().len(),"findings":sha256_text(&rows.to_string()),
        "cases":sha256_text(&cases.to_string()),"pending":sha256_text(&serde_json::to_string(&pending).unwrap())})
}

async fn workload(bases: [String; 2], count: usize, requests: usize, workers: usize) -> Value {
    let mut tasks = tokio::task::JoinSet::new();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .build()
        .unwrap();
    let start = Instant::now();
    for worker in 0..workers {
        let client = client.clone();
        let urls = bases.clone();
        tasks.spawn(async move {
            let mut times = Vec::new();
            for i in (worker..requests).step_by(workers) {
                let base = &urls[(worker + i / workers) % 2];
                let at = Instant::now();
                let write = i % 5 == 0;
                let request = if write {
                    client.post(format!("{base}/api/findings/assign")).json(&json!({
                        "id":format!("undeclared_agent:{TENANT}/agent-{}",i/5),
                        "owner":"risk-a","reason":"pilot ownership"
                    }))
                } else if i % 2 == 0 {
                    client.get(format!("{base}/api/readiness"))
                } else {
                    client.get(format!("{base}/api/findings?priority=true&limit=25"))
                };
                let response = request.bearer_auth("risk-a").send().await.unwrap();
                let status = response.status();
                let body: Value = response.json().await.unwrap();
                assert_eq!(status, 200, "{body}");
                if write {
                    assert_eq!(body["finding"]["owner"], "risk-a");
                } else if i % 2 == 0 {
                    assert_eq!(body["agents"]["observed"], count);
                    assert_eq!(body["findings"]["untracked"], 0);
                } else {
                    assert_eq!(body["total"], count);
                    assert!(body["next_cursor"].is_string());
                }
                times.push(at.elapsed().as_millis());
            }
            times
        });
    }
    let mut times = Vec::new();
    while let Some(task) = tasks.join_next().await {
        times.extend(task.unwrap());
    }
    let elapsed = start.elapsed().as_millis().max(1);
    times.sort_unstable();
    assert_eq!(times.len(), requests);
    let percentile = |p: usize| times[(p * requests).div_ceil(100) - 1];
    let report = json!({"concurrency":workers,"requests":requests,"errors":0,
        "writes":requests.div_ceil(5),"rps":requests as u128 * 1000 / elapsed,
        "p50_ms":percentile(50),"p95_ms":percentile(95),"p99_ms":percentile(99)});
    assert!(
        percentile(95) <= parameter("DRILL_P95_MS") as u128,
        "p95 exceeded: {report}"
    );
    report
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires four disposable databases, use examples/platform/drill.py"]
async fn platform_acceptance() {
    let count = parameter("DRILL_AGENTS");
    let restore = std::env::var("DRILL_PHASE").unwrap() == "restore";
    let file = std::env::var("DRILL_EVIDENCE").unwrap();
    let gateway = db("DRILL_GATEWAY", restore).await;
    let store = db("DRILL_TOWER", restore).await;
    if !restore {
        assert!(gateway.head(TENANT).await.unwrap().is_none());
        assert!(store.head("tower").await.unwrap().is_none());
    }
    let at = collector::wall_clock();
    let runs: Vec<_> = (0..if restore { 0 } else { count })
        .map(|i| {
            (
                "run_admitted",
                json!({"run_id":format!("r-{i}"),"agent_id":format!("agent-{i}"),
            "profiles":["contextos.core"],"required_controls":[],"surfaced_capabilities":[]}),
                at.as_str(),
            )
        })
        .collect();
    let rt = harness::runtime_on(&runs, gateway.clone(), (*gateway).clone()).await;
    let (a, t) = replica(&rt, store.clone()).await;
    assert_eq!(t.fleet.read().await.sources[SOURCE].verified_to, count as u64);
    if restore {
        let saved: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        assert_eq!(evidence(&t, &gateway).await, saved["evidence"]);
        assert_eq!(finding_ledger::sweep(&t).await.unwrap(), 0);
        let (_, mine) = call(&a, "GET", "/api/findings?queue=mine&limit=1", "risk-a", None).await;
        assert_eq!(mine["total"], saved["load"]["writes"]);
        let f = &mine["findings"][0];
        let (status, _) = call(
            &a,
            "POST",
            "/api/findings/assign",
            "risk-b",
            Some(json!({"id":f["id"],"owner":"risk-b","expected_version":f["version"]})),
        )
        .await;
        assert_eq!(status, 200);
        let next = verified(&store, "tower", "tower-journal", 4).await;
        assert_eq!(
            next["sequence"],
            saved["evidence"]["journal"]["sequence"].as_u64().unwrap() + 1
        );
        // Only the isolated gateway can receive this synthetic queued change.
        for _ in 0..10 {
            if revocation_outbox::retry_due(&t).await.unwrap() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        assert_eq!(revocation_outbox::pending(&*store).await.unwrap().len(), 0);
        assert_eq!(harness::runtime_revoked(&rt).await.len(), 1);
        let next = verified(&gateway, TENANT, "rt-audit", 3).await;
        assert!(next["sequence"].as_u64().unwrap() > count as u64);
    } else {
        let start = Instant::now();
        assert_eq!(finding_ledger::sweep(&t).await.unwrap(), count);
        let sweep_ms = start.elapsed().as_millis();
        let (b, second) = replica(&rt, store.clone()).await;
        assert_eq!(finding_ledger::sweep(&second).await.unwrap(), 0);
        let report = workload(
            [a.clone(), b],
            count,
            parameter("DRILL_REQUESTS"),
            parameter("DRILL_WORKERS"),
        )
        .await;
        let (status, _) = call(
            &a,
            "POST",
            "/api/cases",
            "risk-a",
            Some(json!({
            "title":"Investigate finding","severity":"high",
            "links":[{"kind":"finding","ref":format!("undeclared_agent:{TENANT}/agent-0")}]})),
        )
        .await;
        assert_eq!(status, 201);
        revocation_outbox::settle(
            &*store,
            &mut [json!({"source":SOURCE,"ok":false,"error":"offline"})],
            true,
            "agent",
            "agent-0",
            "recovery drill",
            &collector::wall_clock(),
        )
        .await
        .unwrap();
        let proof = evidence(&t, &gateway).await;
        assert_eq!(proof["count"], count);
        assert_eq!(
            proof["journal"]["sequence"],
            count + parameter("DRILL_REQUESTS").div_ceil(5) + 1
        );
        std::fs::write(
            file,
            json!({"evidence":proof,"load":report,"initial_sweep_ms":sweep_ms}).to_string(),
        )
        .unwrap();
    }
}
