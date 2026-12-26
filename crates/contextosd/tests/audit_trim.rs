//! Trimming archived audit entries from the store: only segments read back and
//! matched, past the keep window, delivered and not under a legal hold; the store and
//! the archive then verify as one chain, and reads of a trimmed range say so.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use contextos_audit::archive::{SegmentManifest, verify_segments};
use contextos_audit::{AuditEntry, AuditSigner, AuditWriter, KeyRing, verify_chain, verify_tenant_chain};
use contextos_store::{
    AppendLog, AppendRow, DocKey, DocKind, DocumentStore, LogRow, MemoryLog, MemoryStore, StoreError,
};
use contextosd::audit_archive::{Archiver, AuditArchiveConfig, cursor, status};
use contextosd::audit_archive_store::Destination;
use contextosd::auth::hash_api_key;
use contextosd::metrics::Metrics;
use contextosd::{Config, build_state, router};
use serde_json::{Value, json};

const TENANT: &str = "tenant_acme";
/// 2026-12-21T00:00:00Z
const DAY0: i64 = 1_798_243_200_000_000;
const DAY: i64 = 86_400_000_000;

fn at(micros: i64) -> String {
    contextos_contract::validation::format_unix_micros(micros)
}

struct Setup {
    store: Arc<MemoryStore>,
    writer: Arc<AuditWriter<MemoryLog>>,
    keys: KeyRing,
    root: PathBuf,
    metrics: Arc<Metrics>,
}

impl Drop for Setup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

async fn setup(entries: u64) -> Setup {
    let writer = Arc::new(AuditWriter::new(
        MemoryLog::new(),
        AuditSigner::from_seed("audit-1", [5; 32]),
    ));
    for i in 0..entries {
        let emitted = at(DAY0 + i64::try_from(i).unwrap() * 1_000_000);
        writer
            .append(TENANT, "tool_called", json!({"n": i}), &emitted)
            .await
            .unwrap();
    }
    let mut keys = KeyRing::new();
    keys.insert("audit-1", writer.verifying_key());
    let root = std::env::temp_dir().join(format!("contextos-trim-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&root).unwrap();
    Setup {
        store: Arc::new(MemoryStore::new()),
        writer,
        keys,
        root,
        metrics: Arc::new(Metrics::default()),
    }
}

fn archiver(s: &Setup, deliveries: Vec<String>) -> Archiver<MemoryStore, MemoryLog> {
    let config: AuditArchiveConfig = serde_json::from_value(json!({"destination": "directory",
        "directory": s.root, "prefix": "audit/", "segment_entries": 100, "trim_after_archive": true,
        "keep_days": 183}))
    .unwrap();
    config.check("audit_archive", false).unwrap();
    contextosd::audit_archive::archiver(
        s.store.clone(),
        s.writer.clone(),
        s.metrics.clone(),
        Destination::Directory(s.root.clone()),
        config,
        vec![TENANT.into()],
        deliveries,
    )
}

fn read_archive(root: &Path) -> Vec<(SegmentManifest, String)> {
    let dir = root.join("audit").join(TENANT);
    let mut names: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.to_string_lossy().ends_with(".manifest.json"))
        .collect();
    names.sort();
    names
        .into_iter()
        .map(|m| {
            let manifest = serde_json::from_str(&std::fs::read_to_string(&m).unwrap()).unwrap();
            let data = std::fs::read_to_string(m.to_string_lossy().replace(".manifest.json", ".jsonl")).unwrap();
            (manifest, data)
        })
        .collect()
}

async fn trimmed_through(s: &Setup) -> u64 {
    s.writer
        .log()
        .anchor(TENANT)
        .await
        .unwrap()
        .map_or(0, |a| a.row.sequence)
}

async fn live(s: &Setup) -> Vec<AuditEntry> {
    let rows = s.writer.log().range(TENANT, 1, 10_000).await.unwrap();
    rows.into_iter()
        .map(|r| serde_json::from_value(r.body).unwrap())
        .collect()
}

#[tokio::test]
async fn archived_entries_leave_the_store_and_the_chain_verifies_across_the_boundary() {
    let s = setup(250).await;
    let mut a = archiver(&s, Vec::new());
    // Sealed at once, but younger than the keep window: nothing leaves the store.
    assert_eq!(a.tick(DAY0 + 2 * DAY).await, 3);
    assert_eq!(trimmed_through(&s).await, 0);

    a.tick(DAY0 + 200 * DAY).await;
    // Each trim is audited, so the head moves past the last segment and it goes too.
    assert_eq!(trimmed_through(&s).await, 250);
    let rest = live(&s).await;
    assert_eq!(rest.len(), 3);
    assert!(rest.iter().all(|e| e.kind == "audit_trimmed"));
    assert_eq!(rest[0].payload["first_sequence"], 1);
    assert_eq!(rest[0].payload["last_sequence"], 100);
    assert_eq!(rest[0].payload["entries"], 100);
    assert_eq!(rest[2].payload["last_sequence"], 250);
    assert!(
        s.metrics
            .render()
            .contains(r#"contextos_audit_archive_segments_total{outcome="trimmed"} 3"#)
    );

    // The store verifies from its anchor; the archive and the store are one chain.
    assert_eq!(verify_tenant_chain(s.writer.log(), TENANT, &s.keys).await.unwrap(), 253);
    let segments = read_archive(&s.root);
    let report = verify_segments(&segments, &s.keys).unwrap();
    assert_eq!(report.last_sequence, 250);
    let archived_last: AuditEntry = serde_json::from_str(segments[2].1.lines().last().unwrap()).unwrap();
    verify_chain(&rest, Some(&archived_last), &s.keys).unwrap();
    let anchor = s.writer.log().anchor(TENANT).await.unwrap().unwrap();
    let reference: Value = serde_json::from_str(&anchor.reference).unwrap();
    assert_eq!(
        reference["segment"],
        format!("audit/{TENANT}/{:020}-{:020}.manifest.json", 201, 250)
    );
    assert_eq!(reference["manifest_digest"], segments[2].0.digest().unwrap());

    // The new entries are archived and then trimmed in turn, never the head.
    let c = cursor(s.store.as_ref(), TENANT).await.unwrap().unwrap();
    assert_eq!(status(TENANT, Some(&c), 253, 250)["trimmed_through"], 250);
    a.tick(DAY0 + 400 * DAY).await;
    assert_eq!(trimmed_through(&s).await, 250, "the head stays in the store");
    s.writer
        .append(TENANT, "tool_called", json!({"n": "late"}), &at(DAY0 + 400 * DAY))
        .await
        .unwrap();
    a.tick(DAY0 + 400 * DAY + 2 * 3_600_000_000).await;
    assert_eq!(trimmed_through(&s).await, 253);
    assert_eq!(verify_tenant_chain(s.writer.log(), TENANT, &s.keys).await.unwrap(), 255);
}

#[tokio::test]
async fn trimming_waits_for_legal_holds_and_deliveries() {
    let s = setup(200).await;
    let holds = DocKey::new(TENANT, DocKind::LegalHolds, "legal_holds");
    s.store
        .create(&holds, &json!({"holds": [{"hold_id": "case-1", "released_at": null}]}))
        .await
        .unwrap();
    let cursor_key = DocKey::new(TENANT, DocKind::DeliveryCursor, "audit_sink:siem");
    let mut a = archiver(&s, vec!["audit_sink:siem".into()]);
    a.tick(DAY0 + 200 * DAY).await;
    assert_eq!(trimmed_through(&s).await, 0, "an active legal hold keeps every entry");

    s.store
        .compare_and_swap(
            &holds,
            1,
            &json!({"holds": [{"hold_id": "case-1", "released_at": at(DAY0)}]}),
        )
        .await
        .unwrap();
    a.tick(DAY0 + 200 * DAY).await;
    assert_eq!(
        trimmed_through(&s).await,
        0,
        "a sink that has not started holds it back"
    );

    s.store
        .create(&cursor_key, &json!({"next_sequence": 150}))
        .await
        .unwrap();
    a.tick(DAY0 + 200 * DAY).await;
    assert_eq!(trimmed_through(&s).await, 100, "only what the sink delivered");
    s.store
        .compare_and_swap(&cursor_key, 1, &json!({"next_sequence": 500}))
        .await
        .unwrap();
    a.tick(DAY0 + 200 * DAY).await;
    assert_eq!(trimmed_through(&s).await, 200);
}

#[tokio::test]
async fn a_segment_that_does_not_read_back_as_the_store_holds_it_is_kept() {
    let s = setup(200).await;
    let mut a = archiver(&s, Vec::new());
    a.tick(DAY0 + DAY).await;
    let first = s
        .root
        .join("audit")
        .join(TENANT)
        .join(format!("{:020}-{:020}.jsonl", 1, 100));
    let original = std::fs::read_to_string(&first).unwrap();
    std::fs::write(&first, original.replace(r#""n":7"#, r#""n":8"#)).unwrap();
    a.tick(DAY0 + 200 * DAY).await;
    assert_eq!(trimmed_through(&s).await, 0);
    assert!(s.metrics.render().contains(r#"outcome="trim_failed"} 1"#));

    // A segment missing from the archive is never assumed.
    std::fs::remove_file(&first).unwrap();
    let mut next = archiver(&s, Vec::new());
    next.tick(DAY0 + 200 * DAY).await;
    assert_eq!(trimmed_through(&s).await, 0);

    std::fs::write(&first, original).unwrap();
    let mut restored = archiver(&s, Vec::new());
    restored.tick(DAY0 + 200 * DAY).await;
    assert_eq!(trimmed_through(&s).await, 200);
}

async fn serve<L: AppendLog + 'static>(log: L, request_timeout: Duration) -> String {
    serve_with(Arc::new(MemoryStore::new()), log, request_timeout).await
}

async fn serve_with<L: AppendLog + 'static>(store: Arc<MemoryStore>, log: L, request_timeout: Duration) -> String {
    let config = Config::parse(&format!(
        r#"
        [server]
        listen = "127.0.0.1:0"
        [store]
        kind = "memory"
        [audit]
        signing_seed_env = "UNUSED"
        key_id = "audit-1"
        [support]
        implementation_id = "contextos-rs"
        implementation_version = "0.1.0"
        profiles = ["contextos.core"]
        controls = ["identity.authenticated"]
        [[api_keys]]
        key_sha256 = "{reader}"
        tenant_id = "{TENANT}"
        principal_id = "svc_reader"
        scopes = ["audit:read"]
        "#,
        reader = hash_api_key("reader-key"),
    ))
    .unwrap();
    let state = build_state(
        &config,
        store,
        log,
        AuditSigner::from_seed("audit-1", [5; 32]),
        HashMap::new(),
        None,
    )
    .unwrap();
    let app = router(state, request_timeout);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

#[tokio::test]
async fn reads_of_a_trimmed_range_answer_gone_and_verification_starts_at_the_anchor() {
    let log = Arc::new(MemoryLog::new());
    let writer = AuditWriter::new(log.clone(), AuditSigner::from_seed("audit-1", [5; 32]));
    for i in 0..5 {
        writer
            .append(TENANT, "tool_called", json!({"n": i}), &at(DAY0 + i * 1_000_000))
            .await
            .unwrap();
    }
    let third = log.range(TENANT, 3, 1).await.unwrap().remove(0);
    log.trim(TENANT, 3, &third.record_hash, r#"{"segment":"audit/x.manifest.json"}"#)
        .await
        .unwrap();
    let base = serve(log, Duration::from_secs(5)).await;
    let http = reqwest::Client::new();
    let get = |path: &str| http.get(format!("{base}{path}")).bearer_auth("reader-key").send();
    let gone = get("/v1/audit/entries").await.unwrap();
    assert_eq!(gone.status(), 410);
    let body: Value = gone.json().await.unwrap();
    assert_eq!(body["error"]["code"], "audit_trimmed");
    assert_eq!(body["error"]["detail"]["trimmed_through"], 3);
    assert_eq!(
        body["error"]["detail"]["anchor"]["record_hash"],
        json!(third.record_hash)
    );
    assert_eq!(body["error"]["detail"]["archive"]["segment"], "audit/x.manifest.json");
    let page: Value = get("/v1/audit/entries?from=4").await.unwrap().json().await.unwrap();
    let sequences: Vec<u64> = page["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["sequence"].as_u64().unwrap())
        .collect();
    assert_eq!(sequences, [4, 5]);
    let verified: Value = get("/v1/audit/verify").await.unwrap().json().await.unwrap();
    assert_eq!(verified, json!({"verified": true, "entries": 5, "trimmed_through": 3}));
    let archive: Value = get("/v1/audit/archive").await.unwrap().json().await.unwrap();
    assert_eq!(archive["trimmed_through"], 3);
}

/// A log too long to verify within one request is verified over several, and is called
/// verified only once its head is reached.
#[tokio::test]
async fn a_log_too_long_for_one_request_is_verified_in_parts() {
    const ENTRIES: u64 = 20_000;
    let log = Arc::new(MemoryLog::new());
    let writer = AuditWriter::new(log.clone(), AuditSigner::from_seed("audit-1", [5; 32]));
    for n in 0..ENTRIES {
        writer
            .append(TENANT, "tool_called", json!({"n": n}), &at(DAY0))
            .await
            .unwrap();
    }
    let base = serve(log, Duration::from_millis(600)).await;
    let http = reqwest::Client::new();
    let get = |after: String| {
        let url = format!("{base}/v1/audit/verify{after}");
        http.get(url).bearer_auth("reader-key").send()
    };
    let (mut after, mut through, mut parts) = (String::new(), 0, 0);
    loop {
        let answer = get(after).await.unwrap();
        let status = answer.status();
        let body: Value = answer.json().await.unwrap();
        parts += 1;
        // A part that ends on the last entry leaves only "nothing follows" to the next.
        assert!(body["entries"].as_u64().unwrap() > through || through == ENTRIES);
        through = body["entries"].as_u64().unwrap();
        if status == 200 {
            assert_eq!(
                body,
                json!({"verified": true, "entries": ENTRIES, "trimmed_through": 0})
            );
            break;
        }
        assert_eq!((status.as_u16(), &body["verified"]), (202, &Value::Null), "{body}");
        after = format!("?after={}", body["next"].as_str().unwrap());
    }
    assert!(
        parts > 1,
        "one part verified everything: the log is too short for this test"
    );

    // A mangled `next` is the caller's mistake, not a chain that does not verify.
    for mangled in ["nonsense", "5000:sha256:cut-short", "5000"] {
        assert_eq!(get(format!("?after={mangled}")).await.unwrap().status(), 400);
    }
    let elsewhere = get(format!("?after=5000:sha256:{}", "0".repeat(64))).await.unwrap();
    assert_eq!(elsewhere.status(), 409);
    assert_eq!(elsewhere.json::<Value>().await.unwrap()["verified"], false);
}

/// A chain whose last entries were deleted still links up; that they were archived
/// shows they existed.
#[tokio::test]
async fn a_chain_cut_before_its_last_archived_entry_does_not_verify() {
    for (archived, expected) in [(5, 200), (6, 409)] {
        let store = Arc::new(MemoryStore::new());
        let body = json!({"next_sequence": archived + 1, "previous_manifest": null, "last_record_hash": null,
            "segments": 1, "last_sealed_at": null, "pending": null});
        let key = DocKey::new(TENANT, DocKind::DeliveryCursor, "audit_archive");
        store.create(&key, &body).await.unwrap();
        let log = Arc::new(MemoryLog::new());
        let writer = AuditWriter::new(log.clone(), AuditSigner::from_seed("audit-1", [5; 32]));
        for n in 0..5 {
            let payload = json!({"n": n});
            writer.append(TENANT, "tool_called", payload, &at(DAY0)).await.unwrap();
        }
        let base = serve_with(store, log, Duration::from_secs(5)).await;
        let url = format!("{base}/v1/audit/verify");
        let answer = reqwest::Client::new().get(url).bearer_auth("reader-key").send().await;
        assert_eq!(answer.unwrap().status(), expected);
    }
}

/// A log whose reads fail with the error it holds.
struct Unreadable(StoreError);

impl AppendLog for Unreadable {
    fn head(&self, _: &str) -> impl Future<Output = Result<Option<LogRow>, StoreError>> + Send {
        std::future::ready(Err(self.0.clone()))
    }

    fn append_batch(&self, _: &str, _: &[AppendRow]) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(self.0.clone()))
    }

    fn range(&self, _: &str, _: u64, _: usize) -> impl Future<Output = Result<Vec<LogRow>, StoreError>> + Send {
        std::future::ready(Err(self.0.clone()))
    }
}

/// An outage is not tampering, and an entry the store can no longer decode is not an
/// outage.
#[tokio::test]
async fn an_outage_answers_503_and_a_corrupt_entry_409() {
    for (error, expected) in [
        (StoreError::Backend("connection refused".into()), 503),
        (StoreError::Integrity, 409),
    ] {
        let base = serve(Unreadable(error), Duration::from_secs(5)).await;
        let answer = reqwest::Client::new()
            .get(format!("{base}/v1/audit/verify"))
            .bearer_auth("reader-key")
            .send()
            .await
            .unwrap();
        assert_eq!(answer.status(), expected);
        let body: Value = answer.json().await.unwrap();
        assert_eq!(body["verified"] == false, expected == 409, "{body}");
    }
}

/// An object's bytes and the Object Lock mode and retain-until date it was written with.
type Object = (Vec<u8>, Option<(String, String)>);

/// A bucket speaking enough of the S3 API: PUT, GET (reporting Object Lock retention
/// only while `report_locks` is set) and `ListObjectsV2`.
#[derive(Default)]
struct Bucket {
    objects: std::sync::Mutex<HashMap<String, Object>>,
    report_locks: std::sync::atomic::AtomicBool,
    list_auth: std::sync::Mutex<Option<(String, axum::http::HeaderMap)>>,
}

async fn bucket(
    axum::extract::State(b): axum::extract::State<Arc<Bucket>>,
    method: axum::http::Method,
    uri: axum::http::Uri,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let key = uri.path().trim_start_matches("/acme-audit/").to_owned();
    let header = |k: &str| headers.get(k).map(|v| v.to_str().unwrap().to_owned());
    if method == axum::http::Method::PUT {
        let lock = header("x-amz-object-lock-mode").zip(header("x-amz-object-lock-retain-until-date"));
        b.objects.lock().unwrap().insert(key, (body.to_vec(), lock));
        return axum::http::StatusCode::OK.into_response();
    }
    if let Some(query) = uri.query() {
        *b.list_auth.lock().unwrap() = Some((query.to_owned(), headers.clone()));
        let prefix = query.split("prefix=").nth(1).unwrap_or_default().replace("%2F", "/");
        let mut keys: Vec<String> = b
            .objects
            .lock()
            .unwrap()
            .keys()
            .filter(|k| k.starts_with(&prefix))
            .cloned()
            .collect();
        keys.sort();
        let mut xml = String::new();
        for k in &keys {
            xml.push_str("<Contents><Key>");
            xml.push_str(k);
            xml.push_str("</Key></Contents>");
        }
        return format!("<ListBucketResult>{xml}</ListBucketResult>").into_response();
    }
    let Some((bytes, lock)) = b.objects.lock().unwrap().get(&key).cloned() else {
        return axum::http::StatusCode::NOT_FOUND.into_response();
    };
    let mut response = bytes.into_response();
    if let Some((mode, until)) = lock.filter(|_| b.report_locks.load(std::sync::atomic::Ordering::SeqCst)) {
        response
            .headers_mut()
            .insert("x-amz-object-lock-mode", mode.parse().unwrap());
        response
            .headers_mut()
            .insert("x-amz-object-lock-retain-until-date", until.parse().unwrap());
    }
    response
}

#[tokio::test]
async fn s3_segments_are_trimmed_only_under_object_lock_retention() {
    use contextosd::audit_archive_store::{Credentials, authorization_with_query};
    let s = setup(101).await;
    let state = Arc::new(Bucket::default());
    let app = axum::Router::new()
        .route("/{*key}", axum::routing::any(bucket))
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let config: AuditArchiveConfig = serde_json::from_value(json!({"destination": "s3", "prefix": "audit/",
        "segment_entries": 100, "trim_after_archive": true, "s3": {"bucket": "acme-audit",
        "region": "eu-west-1", "endpoint": endpoint, "object_lock_days": 2555}}))
    .unwrap();
    let env = |k: &str| match k {
        "AWS_ACCESS_KEY_ID" => Some("AKIDEXAMPLE".to_owned()),
        "AWS_SECRET_ACCESS_KEY" => Some("secret-example".to_owned()),
        _ => None,
    };
    // A fresh archiver each time: a failed trim backs the tenant off.
    let s3 = || {
        contextosd::audit_archive::archiver(
            s.store.clone(),
            s.writer.clone(),
            s.metrics.clone(),
            config.destination(&env, true).unwrap(),
            config.clone(),
            vec![TENANT.into()],
            Vec::new(),
        )
    };
    let mut a = s3();
    assert_eq!(a.tick(DAY0 + DAY).await, 2);
    // The bucket does not show the objects locked: nothing leaves the store.
    a.tick(DAY0 + 200 * DAY).await;
    assert_eq!(trimmed_through(&s).await, 0);
    assert!(s.metrics.render().contains(r#"outcome="trim_failed"} 1"#));

    // The listing is a signed request with its query in the signature.
    let (query, headers) = state.list_auth.lock().unwrap().clone().unwrap();
    assert_eq!(
        query,
        format!("list-type=2&max-keys=1000&prefix=audit%2F{TENANT}%2F{:020}-", 1)
    );
    let h = |k: &str| headers[k].to_str().unwrap().to_owned();
    let signed: Vec<(String, String)> = ["host", "x-amz-content-sha256", "x-amz-date"]
        .iter()
        .map(|k| ((*k).to_owned(), h(k)))
        .collect();
    let credentials = Credentials {
        access_key_id: "AKIDEXAMPLE".into(),
        secret_access_key: "secret-example".into(),
        session_token: None,
    };
    let expected = authorization_with_query(
        &credentials,
        "eu-west-1",
        "GET",
        "/acme-audit/",
        &query,
        &signed,
        &h("x-amz-content-sha256"),
        &h("x-amz-date"),
    );
    assert_eq!(h("authorization"), expected);

    state.report_locks.store(true, std::sync::atomic::Ordering::SeqCst);
    let mut a = s3();
    a.tick(DAY0 + 200 * DAY).await;
    assert_eq!(trimmed_through(&s).await, 101);
}
