//! Tower's journal archive: the journal sealed into signed segments and trimmed from
//! the store once read back and past the keep window, verifying as one chain with what
//! the store keeps; and a collector meeting a runtime that trimmed its own chain.

mod harness;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use contextos_audit::archive::{SegmentManifest, verify_segments};
use contextos_audit::{AuditEntry, AuditSigner, AuditWriter, KeyRing, verify_chain, verify_tenant_chain};
use contextos_store::{AppendLog, MemoryLog, MemoryStore};
use contextosd::auth::hash_api_key;
use harness::{SOURCE, TENANT, call, tower};
use serde_json::json;
use towerd::records::NAMESPACE;

/// 2027-01-01T00:00:00Z, after anything Tower journals by the wall clock.
const DAY0: i64 = 1_798_761_600_000_000;
const DAY: i64 = 86_400_000_000;

fn at(micros: i64) -> String {
    contextos_contract::validation::format_unix_micros(micros)
}

fn segments(root: &Path) -> Vec<(SegmentManifest, String)> {
    let dir = root.join("journal").join(NAMESPACE);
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

/// A runtime without dispatch whose log the test holds, so it can trim it.
async fn trimmable_runtime(log: Arc<MemoryLog>) -> String {
    let config = contextosd::Config::parse(&format!(
        r#"
        [server]
        listen = "127.0.0.1:0"
        mode = "development"
        [store]
        kind = "memory"
        [audit]
        signing_seed_env = "UNUSED"
        key_id = "rt-audit"
        [support]
        implementation_id = "contextos-rs"
        implementation_version = "0.1.0"
        profiles = ["contextos.core"]
        controls = ["identity.authenticated"]
        [[api_keys]]
        key_sha256 = "{reader}"
        tenant_id = "{TENANT}"
        principal_id = "svc_tower"
        scopes = ["audit:read"]
        "#,
        reader = hash_api_key("reader-key"),
    ))
    .unwrap();
    let state = contextosd::build_state(
        &config,
        Arc::new(MemoryStore::new()),
        log,
        AuditSigner::from_seed("rt-audit", [3; 32]),
        HashMap::new(),
        None,
    )
    .unwrap();
    let app = contextosd::router(state, Duration::from_secs(5));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

#[tokio::test]
async fn the_journal_is_archived_trimmed_and_verifies_across_the_boundary() {
    let rt = harness::runtime(&[]).await;
    let root = std::env::temp_dir().join(format!("tower-journal-{}", uuid::Uuid::new_v4()));
    let extra = format!(
        "[journal_archive]\ndestination = \"directory\"\ndirectory = \"{}\"\nprefix = \"journal/\"\n\
         segment_entries = 20\ntrim_after_archive = true\nkeep_days = 183\n",
        root.display()
    );
    let (base, tower) = tower(&rt, &extra).await;
    let journal = tower.records.journal_writer();
    assert!(journal.log().head(NAMESPACE).await.unwrap().is_none());
    for i in 0..45 {
        journal
            .append(NAMESPACE, "review_recorded", json!({"n": i}), &at(DAY0 + i * 1_000_000))
            .await
            .unwrap();
    }
    let mut archiver = towerd::journal_archive::archiver(&tower, &|_| None).unwrap().unwrap();
    assert_eq!(archiver.tick(DAY0 + DAY).await, 3);
    assert!(
        journal.log().anchor(NAMESPACE).await.unwrap().is_none(),
        "kept for keep_days"
    );
    archiver.tick(DAY0 + 200 * DAY).await;
    let anchor = journal.log().anchor(NAMESPACE).await.unwrap().unwrap();
    assert_eq!(anchor.row.sequence, 45);

    let mut keys = KeyRing::new();
    keys.insert("tower-journal", journal.verifying_key());
    let archived = segments(&root);
    assert_eq!(verify_segments(&archived, &keys).unwrap().last_sequence, 45);
    let rows = journal.log().range(NAMESPACE, 1, 100).await.unwrap();
    let live: Vec<AuditEntry> = rows
        .into_iter()
        .map(|r| serde_json::from_value(r.body).unwrap())
        .collect();
    assert!(live.iter().all(|e| e.kind == "audit_trimmed"));
    let last: AuditEntry = serde_json::from_str(archived[2].1.lines().last().unwrap()).unwrap();
    verify_chain(&live, Some(&last), &keys).unwrap();
    assert_eq!(verify_tenant_chain(journal.log(), NAMESPACE, &keys).await.unwrap(), 48);

    let (status, body) = call(&base, "GET", "/api/journal?from=1", "viewer", None).await;
    assert_eq!((status, body["error"]["code"].as_str()), (410, Some("journal_trimmed")));
    let (status, body) = call(&base, "GET", "/api/journal", "viewer", None).await;
    assert_eq!(status, 200);
    assert_eq!(body["trimmed_through"], 45);
    assert_eq!(body["entries"][0]["sequence"], 46);
    let metrics = reqwest::get(format!("{base}/metrics"))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(metrics.contains("towerd_journal_trimmed_through 45"), "{metrics}");
    assert!(metrics.contains("towerd_journal_archive_waiting 3"), "{metrics}");
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn a_short_keep_window_is_refused_outside_development() {
    let config = |development: bool| {
        towerd::Config::parse(&format!(
            r#"
            [server]
            listen = "127.0.0.1:0"
            development = {development}
            [journal]
            signing_seed_env = "UNUSED"
            key_id = "tower-journal"
            [journal_archive]
            destination = "directory"
            directory = "/var/archive"
            trim_after_archive = true
            keep_days = 30
            "#
        ))
    };
    let refused = config(false).unwrap_err().to_string();
    assert!(
        refused.contains("journal_archive") && refused.contains("EU AI Act"),
        "{refused}"
    );
    assert!(config(true).is_ok());
}

#[tokio::test]
async fn a_collector_meeting_a_trimmed_runtime_reads_on_from_its_anchor() {
    let log = Arc::new(MemoryLog::new());
    let writer = AuditWriter::new(log.clone(), AuditSigner::from_seed("rt-audit", [3; 32]));
    for i in 0..6 {
        writer
            .append(TENANT, "run_admitted", json!({"n": i}), &at(DAY0 + i * 1_000_000))
            .await
            .unwrap();
    }
    let fourth = log.range(TENANT, 4, 1).await.unwrap().remove(0);
    log.trim(TENANT, 4, &fourth.record_hash, "{}").await.unwrap();
    let rt = trimmable_runtime(log).await;
    // The harness's sync asserts the source stays readable.
    let (_, tower) = tower(&rt, "").await;
    let fleet = tower.fleet.read().await;
    let source = fleet.sources.get(SOURCE).unwrap();
    assert!(source.broken.is_none());
    assert_eq!(source.anchor.as_ref().map(|a| a.sequence), Some(6));
    assert_eq!(source.head, 6);
}
