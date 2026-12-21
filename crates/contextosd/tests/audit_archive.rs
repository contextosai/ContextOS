//! The audit archive seals each tenant's chain into signed segments that verify from
//! genesis; a write cut short is finished, byte for byte, by the next leader; S3
//! uploads are signed, checksummed and locked.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, Uri};
use axum::routing::put;
use base64::Engine as _;
use contextos_audit::archive::{SegmentManifest, verify_segments};
use contextos_audit::{AuditSigner, AuditWriter, KeyRing};
use contextos_store::{MemoryLog, MemoryStore};
use contextosd::audit_archive::{Archiver, AuditArchiveConfig, cursor, status};
use contextosd::audit_archive_store::{Credentials, Destination, authorization};
use contextosd::metrics::Metrics;
use serde_json::json;
use sha2::{Digest, Sha256};

const TENANT: &str = "tenant_acme";
/// 2026-12-21T00:00:00Z
const DAY: i64 = 1_798_243_200_000_000;
const MINUTE: i64 = 60_000_000;

fn at(micros: i64) -> String {
    contextos_contract::validation::format_unix_micros(micros)
}

async fn append(writer: &AuditWriter<MemoryLog>, from: u64, n: u64, start_us: i64) {
    for i in from..from + n {
        writer
            .append(
                TENANT,
                "tool_called",
                json!({"n": i}),
                &at(start_us + i64::try_from(i).unwrap() * 1_000_000),
            )
            .await
            .unwrap();
    }
}

fn config(dir: &Path) -> AuditArchiveConfig {
    serde_json::from_value(json!({"destination": "directory", "directory": dir, "prefix": "audit/",
        "segment_entries": 100, "seal_after_minutes": 60}))
    .unwrap()
}

fn scratch() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("contextos-archive-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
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

struct Setup {
    store: Arc<MemoryStore>,
    writer: Arc<AuditWriter<MemoryLog>>,
    keys: KeyRing,
}

fn setup() -> Setup {
    let writer = Arc::new(AuditWriter::new(
        MemoryLog::new(),
        AuditSigner::from_seed("audit-1", [5; 32]),
    ));
    let mut keys = KeyRing::new();
    keys.insert("audit-1", writer.verifying_key());
    Setup {
        store: Arc::new(MemoryStore::new()),
        writer,
        keys,
    }
}

fn archiver(s: &Setup, destination: Destination, config: AuditArchiveConfig) -> Archiver<MemoryStore, MemoryLog> {
    contextosd::audit_archive::archiver(
        s.store.clone(),
        s.writer.clone(),
        Arc::new(Metrics::default()),
        destination,
        config,
        vec![TENANT.into()],
        Vec::new(),
    )
}

#[tokio::test]
async fn segments_seal_by_size_and_age_and_verify_from_genesis() {
    let s = setup();
    let root = scratch();
    append(&s.writer, 0, 250, DAY).await;
    let mut a = archiver(&s, Destination::Directory(root.clone()), config(&root));
    // Two full segments at once; the last 50 wait until their oldest is an hour old.
    assert_eq!(a.tick(DAY + 10 * MINUTE).await, 2);
    assert_eq!(a.tick(DAY + 10 * MINUTE).await, 0);
    assert_eq!(a.tick(DAY + 70 * MINUTE).await, 1);
    let report = verify_segments(&read_archive(&root), &s.keys).unwrap();
    assert_eq!((report.segments, report.entries, report.last_sequence), (3, 250, 250));

    // New entries continue the archive's chain.
    append(&s.writer, 250, 30, DAY + 2 * 60 * MINUTE).await;
    assert_eq!(a.tick(DAY + 2 * 60 * MINUTE + MINUTE).await, 0);
    assert_eq!(a.tick(DAY + 4 * 60 * MINUTE).await, 1);
    let report = verify_segments(&read_archive(&root), &s.keys).unwrap();
    assert_eq!((report.segments, report.last_sequence), (4, 280));
    let c = cursor(s.store.as_ref(), TENANT).await.unwrap().unwrap();
    let st = status(TENANT, Some(&c), 285, 0);
    assert_eq!(
        (
            st["archived_through"].as_u64(),
            st["waiting"].as_u64(),
            st["segments"].as_u64()
        ),
        (Some(280), Some(5), Some(4))
    );
    std::fs::remove_dir_all(&root).unwrap();
}

#[tokio::test]
async fn a_write_cut_short_is_finished_identically_by_the_next_leader() {
    let s = setup();
    let root = scratch();
    append(&s.writer, 0, 100, DAY).await;
    // The manifest's path is taken, so the segment is written and the manifest is not.
    let blocked = root
        .join("audit")
        .join(TENANT)
        .join(format!("{:020}-{:020}.manifest.json", 1, 100));
    std::fs::create_dir_all(&blocked).unwrap();
    let mut first = archiver(&s, Destination::Directory(root.clone()), config(&root));
    assert_eq!(first.tick(DAY + MINUTE).await, 0);
    let pending = cursor(s.store.as_ref(), TENANT)
        .await
        .unwrap()
        .unwrap()
        .pending
        .unwrap();
    assert_eq!((pending.first, pending.last), (1, 100));
    let data = root
        .join("audit")
        .join(TENANT)
        .join(format!("{:020}-{:020}.jsonl", 1, 100));
    let written = std::fs::read(&data).unwrap();

    // More entries arrive; the next leader still writes exactly the pending range.
    append(&s.writer, 100, 20, DAY + 2 * MINUTE).await;
    std::fs::remove_dir(&blocked).unwrap();
    let mut next = archiver(&s, Destination::Directory(root.clone()), config(&root));
    assert_eq!(next.tick(DAY + 3 * MINUTE).await, 1);
    assert_eq!(std::fs::read(&data).unwrap(), written, "the same bytes");
    let report = verify_segments(&read_archive(&root), &s.keys).unwrap();
    assert_eq!(report.last_sequence, 100);
    std::fs::remove_dir_all(&root).unwrap();
}

type Puts = Arc<Mutex<Vec<(String, HeaderMap, Vec<u8>)>>>;

async fn s3_put(State(puts): State<Puts>, uri: Uri, headers: HeaderMap, body: Bytes) {
    puts.lock()
        .unwrap()
        .push((uri.path().to_owned(), headers, body.to_vec()));
}

#[tokio::test]
async fn s3_uploads_are_signed_checksummed_and_locked() {
    let s = setup();
    let puts: Puts = Arc::default();
    let app = Router::new().route("/{*key}", put(s3_put)).with_state(puts.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let config: AuditArchiveConfig = serde_json::from_value(json!({"destination": "s3", "prefix": "audit/",
        "segment_entries": 100, "s3": {"bucket": "acme-audit", "region": "eu-west-1", "endpoint": endpoint,
        "object_lock_days": 2555}}))
    .unwrap();
    config.check("audit_archive", false).unwrap();
    let env = |k: &str| match k {
        "AWS_ACCESS_KEY_ID" => Some("AKIDEXAMPLE".to_owned()),
        "AWS_SECRET_ACCESS_KEY" => Some("secret-example".to_owned()),
        _ => None,
    };
    assert!(config.destination(&|_| None, true).is_err(), "credentials are required");
    let destination = config.destination(&env, true).unwrap();
    append(&s.writer, 0, 100, DAY).await;
    let mut a = archiver(&s, destination, config);
    assert_eq!(a.tick(DAY + MINUTE).await, 1);
    let puts = puts.lock().unwrap();
    let paths: Vec<&str> = puts.iter().map(|(p, _, _)| p.as_str()).collect();
    assert_eq!(
        paths,
        [
            "/acme-audit/audit/tenant_acme/00000000000000000001-00000000000000000100.jsonl",
            "/acme-audit/audit/tenant_acme/00000000000000000001-00000000000000000100.manifest.json"
        ]
    );
    let credentials = Credentials {
        access_key_id: "AKIDEXAMPLE".into(),
        secret_access_key: "secret-example".into(),
        session_token: None,
    };
    for (path, headers, body) in puts.iter() {
        let h = |k: &str| headers[k].to_str().unwrap().to_owned();
        assert_eq!(
            h("x-amz-checksum-sha256"),
            base64::engine::general_purpose::STANDARD.encode(Sha256::digest(body))
        );
        assert_eq!(h("x-amz-content-sha256"), hex::encode(Sha256::digest(body)));
        assert_eq!(h("x-amz-object-lock-mode"), "COMPLIANCE");
        // Seven years from the seal.
        assert!(
            h("x-amz-object-lock-retain-until-date").starts_with("2033-12-"),
            "{}",
            h("x-amz-object-lock-retain-until-date")
        );
        // The signature covers what arrived.
        let signed: Vec<(String, String)> = [
            "content-type",
            "host",
            "x-amz-checksum-sha256",
            "x-amz-content-sha256",
            "x-amz-date",
            "x-amz-object-lock-mode",
            "x-amz-object-lock-retain-until-date",
        ]
        .iter()
        .map(|k| ((*k).to_owned(), h(k)))
        .collect();
        let expected = authorization(
            &credentials,
            "eu-west-1",
            "PUT",
            path,
            &signed,
            &h("x-amz-content-sha256"),
            &h("x-amz-date"),
        );
        assert_eq!(h("authorization"), expected);
    }
    let manifest: SegmentManifest = serde_json::from_slice(&puts[1].2).unwrap();
    let data = String::from_utf8(puts[0].2.clone()).unwrap();
    assert_eq!(verify_segments(&[(manifest, data)], &s.keys).unwrap().entries, 100);
}

#[test]
fn configuration_is_checked() {
    let check = |v: serde_json::Value| {
        serde_json::from_value::<AuditArchiveConfig>(v)
            .unwrap()
            .check("audit_archive", false)
    };
    assert!(check(json!({"destination": "directory", "directory": "/var/archive"})).is_ok());
    assert!(check(json!({"destination": "directory"})).is_err());
    assert!(check(json!({"destination": "s3", "directory": "/x", "s3": {"bucket": "b", "region": "r"}})).is_err());
    assert!(check(json!({"destination": "directory", "directory": "/x", "prefix": "../up/"})).is_err());
    assert!(check(json!({"destination": "directory", "directory": "/x", "prefix": "no-slash"})).is_err());
    assert!(check(json!({"destination": "directory", "directory": "/x", "segment_entries": 5})).is_err());
    assert!(check(json!({"destination": "s3", "s3": {"bucket": "b", "region": "r", "object_lock_days": 0}})).is_err());
    // Trimming keeps six months in the store, except in development.
    let trim = |days: u32| json!({"destination": "directory", "directory": "/x", "trim_after_archive": true, "keep_days": days});
    assert!(check(trim(183)).is_ok());
    assert!(check(trim(30)).unwrap_err().contains("EU AI Act"));
    let development = serde_json::from_value::<AuditArchiveConfig>(trim(1)).unwrap();
    assert!(development.check("audit_archive", true).is_ok());
    assert!(check(json!({"destination": "directory", "directory": "/x", "keep_days": 0})).is_err());
}
