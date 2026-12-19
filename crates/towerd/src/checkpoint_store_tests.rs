use contextos_audit::{AuditEntry, AuditSigner, AuditWriter};
use contextos_store::{MemoryLog, MemoryStore};

use super::*;
use crate::pins::{Pin, StorePins};

async fn pin(pins: &StorePins<MemoryStore>, entry: &AuditEntry) {
    pins.advance(
        "eu",
        &Pin {
            sequence: entry.sequence,
            record_hash: entry.record_hash.clone(),
        },
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn checkpoint_round_trips_fleet_and_rejects_tampered_digest() {
    let store = Arc::new(MemoryStore::new());
    let pins = StorePins::new(store.clone());
    let cp = StoreCheckpoints::new(store.clone());

    let writer = AuditWriter::new(MemoryLog::new(), AuditSigner::from_seed("k1", [3u8; 32]));
    let e1 = writer
        .append(
            "tenant_a",
            "run_admitted",
            json!({"run_id": "r1", "trace_id": "t1", "pack_ref": "p@1", "agent": {"principal_id": "agt_1"}}),
            "2026-11-27T10:00:00Z",
        )
        .await
        .unwrap();
    let mut fleet = Fleet::new(100, 48);
    fleet.apply("eu", &e1);
    fleet.source("eu").anchor = Some(e1.clone());
    pin(&pins, &e1).await;

    assert!(cp.save(&fleet).await.unwrap());

    let mut restored = Fleet::new(100, 48);
    assert_eq!(cp.restore(&mut restored, &pins).await.unwrap(), 1);
    assert_eq!(restored.source("eu").verified_to, 1);
    assert_eq!(restored.source("eu").event_counts.get("run_admitted"), Some(&1));
    assert_eq!(restored.agents.len(), 1);

    // A source configured now but absent from the checkpoint is kept.
    let mut configured = Fleet::new(100, 48);
    configured.source("us");
    assert_eq!(cp.restore(&mut configured, &pins).await.unwrap(), 1);
    assert!(configured.sources.contains_key("us"));

    // An anchor past its pin cannot be re-linked to it -> refused.
    let e2 = writer
        .append(
            "tenant_a",
            "run_completed",
            json!({"run_id": "r1"}),
            "2026-11-27T10:01:00Z",
        )
        .await
        .unwrap();
    fleet.apply("eu", &e2);
    fleet.source("eu").anchor = Some(e2.clone());
    fleet.revision += 1;
    assert!(cp.save(&fleet).await.unwrap());
    let mut ahead = Fleet::new(100, 48);
    assert_eq!(cp.restore(&mut ahead, &pins).await.unwrap(), 0);
    assert!(ahead.agents.is_empty());

    // Corrupt a stored chunk -> restore safely refuses it.
    pin(&pins, &e2).await;
    let manifest = store.get(&manifest_key()).await.unwrap().unwrap();
    let key = chunk_key(manifest.body["slot"].as_str().unwrap(), 0);
    let cur = store.get(&key).await.unwrap().unwrap();
    let mut bad = cur.body.clone();
    bad["text"] = json!(cur.body["text"].as_str().unwrap().replacen("run_", "rux_", 1));
    store.compare_and_swap(&key, cur.revision, &bad).await.unwrap();
    let mut fresh = Fleet::new(100, 48);
    assert_eq!(cp.restore(&mut fresh, &pins).await.unwrap(), 0);
    assert!(fresh.agents.is_empty());
}

/// A fleet whose snapshot is far past one document's canonical limits (10 000 JSON
/// values, 1 MiB) saves and restores across several chunks.
#[tokio::test]
async fn large_fleet_round_trips_across_chunks() {
    let store = Arc::new(MemoryStore::new());
    let pins = StorePins::new(store.clone());
    let cp = StoreCheckpoints::with_chunk_bytes(store.clone(), 64 * 1024);
    let writer = AuditWriter::new(MemoryLog::new(), AuditSigner::from_seed("k1", [3u8; 32]));
    let mut fleet = Fleet::new(50_000, 720);
    let mut last = None;
    for i in 0..1_500u32 {
        let hour = i % 24;
        let entry = writer
            .append(
                "tenant_a",
                "run_admitted",
                json!({
                    "run_id": format!("run_{i}"),
                    "trace_id": format!("trace_{i}"),
                    "pack_ref": "p@1",
                    "agent_id": format!("agt_{}", i % 600),
                }),
                &format!("2026-11-{:02}T{hour:02}:00:00Z", 1 + i % 28),
            )
            .await
            .unwrap();
        fleet.apply("eu", &entry);
        last = Some(entry);
    }
    let last = last.unwrap();
    fleet.source("eu").anchor = Some(last.clone());
    pin(&pins, &last).await;

    let text = serde_json::to_string(&crate::checkpoint::capture(&fleet)).unwrap();
    // One document could not hold it: the canonical limits refuse the whole snapshot.
    assert!(contextos_contract::canonical::sha256_canonical(&serde_json::from_str(&text).unwrap()).is_err());
    assert!(text.len() > 4 * 64 * 1024, "snapshot should need several chunks");

    assert!(cp.save(&fleet).await.unwrap());
    let mut restored = Fleet::new(50_000, 720);
    assert_eq!(cp.restore(&mut restored, &pins).await.unwrap(), 1);
    assert_eq!(restored.agents.len(), 600);
    assert_eq!(restored.runs.len(), fleet.runs.len());
    assert!(restored.agents.keys().eq(fleet.agents.keys()));
    assert!(
        restored
            .agents
            .values()
            .zip(fleet.agents.values())
            .all(|(a, b)| a.runs == b.runs && a.hours.len() == b.hours.len())
    );

    // The next save uses the other slot; a chunk left from a racing save is refused.
    fleet.revision += 1;
    assert!(cp.save(&fleet).await.unwrap());
    let manifest = store.get(&manifest_key()).await.unwrap().unwrap();
    let slot = manifest.body["slot"].as_str().unwrap().to_owned();
    let key = chunk_key(&slot, 1);
    let cur = store.get(&key).await.unwrap().unwrap();
    let mut other = cur.body.clone();
    other["save_id"] = json!("someone_else");
    store.compare_and_swap(&key, cur.revision, &other).await.unwrap();
    assert_eq!(cp.restore(&mut Fleet::new(50_000, 720), &pins).await.unwrap(), 0);
}

#[tokio::test]
async fn single_document_checkpoints_from_older_releases_are_ignored() {
    let store = Arc::new(MemoryStore::new());
    let pins = StorePins::new(store.clone());
    let cp = StoreCheckpoints::new(store.clone());
    store
        .create(
            &manifest_key(),
            &json!({"schema_version": 2, "digest": "sha256:00", "snapshot": {"revision": 9}}),
        )
        .await
        .unwrap();
    assert_eq!(cp.restore(&mut Fleet::new(10, 48), &pins).await.unwrap(), 0);
    // A save replaces the old document with a chunked manifest.
    let mut fleet = Fleet::new(10, 48);
    fleet.revision = 1;
    assert!(cp.save(&fleet).await.unwrap());
    let manifest = store.get(&manifest_key()).await.unwrap().unwrap();
    assert_eq!(manifest.body["schema_version"], json!(SCHEMA_VERSION));
}

#[test]
fn chunks_split_on_character_boundaries() {
    let text = "aé".repeat(10);
    let parts = chunks(&text, 4);
    assert_eq!(parts.concat(), text);
    assert!(parts.iter().all(|p| p.len() <= 4));
}
