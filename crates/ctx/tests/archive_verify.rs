//! `ctx audit-verify-archive --entries`: the archive and an export of a trimmed store
//! verify as one chain; a gap or a differing entry between them is refused.

use std::path::{Path, PathBuf};
use std::process::Command;

use base64::Engine as _;
use contextos_audit::archive::{SegmentManifest, segment_text};
use contextos_audit::{AuditEntry, AuditSigner, AuditWriter};
use contextos_store::{AppendLog, MemoryLog};
use serde_json::{Value, json};

const TENANT: &str = "tenant_acme";

async fn chain(entries: u64) -> (AuditWriter<MemoryLog>, Vec<AuditEntry>) {
    let writer = AuditWriter::new(MemoryLog::new(), AuditSigner::from_seed("audit-1", [5; 32]));
    for i in 0..entries {
        let at = format!("2026-12-21T10:00:{:02}Z", i % 60);
        writer
            .append(TENANT, "tool_called", json!({"n": i}), &at)
            .await
            .unwrap();
    }
    let rows = writer.log().range(TENANT, 1, 1000).await.unwrap();
    let all = rows
        .into_iter()
        .map(|r| serde_json::from_value(r.body).unwrap())
        .collect();
    (writer, all)
}

/// Writes segments of `size` entries covering `entries` into `root/<tenant>/`.
async fn archive(writer: &AuditWriter<MemoryLog>, entries: &[AuditEntry], size: usize, root: &Path) {
    let dir = root.join(TENANT);
    std::fs::create_dir_all(&dir).unwrap();
    let mut previous = None;
    for chunk in entries.chunks(size) {
        let text = segment_text(chunk);
        let mut manifest = SegmentManifest::new(chunk, &text, previous.clone(), "2026-12-21T11:00:00Z").unwrap();
        manifest.signature = Some(writer.sign_statement(&manifest.statement().unwrap()).await.unwrap());
        let (data, name) = manifest.object_names("");
        std::fs::write(root.join(data), text).unwrap();
        std::fs::write(root.join(name), serde_json::to_vec(&manifest).unwrap()).unwrap();
        previous = Some(manifest.digest().unwrap());
    }
}

fn run(root: &Path, keys: &Path, entries: &Path) -> (bool, Value) {
    let out = Command::new(env!("CARGO_BIN_EXE_ctx"))
        .arg("audit-verify-archive")
        .arg("--dir")
        .arg(root)
        .arg("--keys")
        .arg(keys)
        .args(["--tenant", TENANT, "--entries"])
        .arg(entries)
        .output()
        .unwrap();
    (
        out.status.success(),
        serde_json::from_slice(&out.stdout).unwrap_or_default(),
    )
}

fn write(path: &PathBuf, value: &Value) {
    std::fs::write(path, serde_json::to_vec(value).unwrap()).unwrap();
}

#[tokio::test]
async fn a_trimmed_store_continues_its_archive() {
    let (writer, all) = chain(30).await;
    let root = std::env::temp_dir().join(format!("ctx-archive-{}", std::process::id()));
    let archived = root.join("archive");
    archive(&writer, &all[..20], 10, &archived).await;
    let key = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(writer.verifying_key().to_bytes());
    let keys = root.join("keys.json");
    write(
        &keys,
        &json!({"keys": [{"kid": "audit-1", "alg": "ed25519", "public_key": key}]}),
    );
    let export = root.join("entries.json");

    // The store still holds some archived entries (15..=20) and the newer ones.
    write(&export, &json!({"entries": all[14..]}));
    let (ok, report) = run(&archived, &keys, &export);
    assert!(ok, "{report}");
    let tenant = &report["tenants"][0];
    assert_eq!(tenant["last_sequence"], 20);
    assert_eq!(
        tenant["store"],
        json!({"first_sequence": 15, "entries_after_archive": 10, "last_sequence": 30})
    );

    // Trimmed exactly at the archive's end.
    write(&export, &json!(all[20..]));
    assert!(run(&archived, &keys, &export).0);

    // A gap between the archive and the store.
    write(&export, &json!(all[22..]));
    let (ok, report) = run(&archived, &keys, &export);
    assert!(!ok);
    assert!(report["error"].as_str().unwrap().contains("gap"), "{report}");

    // An entry both hold, but differently.
    let mut changed = all[14..].to_vec();
    changed[1].record_hash = format!("sha256:{}", "0".repeat(64));
    write(&export, &json!(changed));
    let (ok, report) = run(&archived, &keys, &export);
    assert!(!ok);
    assert!(report["error"].as_str().unwrap().contains("differs"), "{report}");

    // A store entry that does not link on from the archive.
    let mut forged = all[20..].to_vec();
    forged[0].prev_hash = Some(format!("sha256:{}", "1".repeat(64)));
    write(&export, &json!(forged));
    assert!(!run(&archived, &keys, &export).0);
    std::fs::remove_dir_all(&root).unwrap();
}
