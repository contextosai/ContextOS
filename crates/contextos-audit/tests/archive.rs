//! Sealed segments verify from genesis, and any change to the archive is caught: a
//! byte changed, a segment missing, replaced or reordered, a forged manifest.

use contextos_audit::archive::{SegmentManifest, segment_text, verify_segments};
use contextos_audit::{AuditEntry, AuditSigner, AuditWriter, KeyRing};
use contextos_store::MemoryLog;
use serde_json::json;

async fn chain(n: u64) -> (Vec<AuditEntry>, KeyRing, AuditWriter<MemoryLog>) {
    let writer = AuditWriter::new(MemoryLog::new(), AuditSigner::from_seed("audit-1", [7; 32]));
    let mut entries = Vec::new();
    for i in 0..n {
        let at = format!("2026-12-21T00:{:02}:{:02}Z", i / 60, i % 60);
        entries.push(
            writer
                .append("tenant_acme", "tool_called", json!({"n": i}), &at)
                .await
                .unwrap(),
        );
    }
    let mut keys = KeyRing::new();
    keys.insert("audit-1", writer.verifying_key());
    (entries, keys, writer)
}

async fn seal(
    writer: &AuditWriter<MemoryLog>,
    entries: &[AuditEntry],
    sizes: &[usize],
) -> Vec<(SegmentManifest, String)> {
    let mut out = Vec::new();
    let mut previous = None;
    let mut start = 0;
    for size in sizes {
        let part = &entries[start..start + size];
        let text = segment_text(part);
        let mut manifest = SegmentManifest::new(part, &text, previous.clone(), "2026-12-21T01:00:00Z").unwrap();
        manifest.signature = Some(writer.sign_statement(&manifest.statement().unwrap()).await.unwrap());
        previous = Some(manifest.digest().unwrap());
        out.push((manifest, text));
        start += size;
    }
    out
}

fn refused(segments: &[(SegmentManifest, String)], keys: &KeyRing) -> String {
    verify_segments(segments, keys).unwrap_err().to_string()
}

#[tokio::test]
async fn segments_verify_and_tampering_is_caught() {
    let (entries, keys, writer) = chain(10).await;
    let segments = seal(&writer, &entries, &[4, 4, 2]).await;
    let report = verify_segments(&segments, &keys).unwrap();
    assert_eq!((report.segments, report.entries, report.last_sequence), (3, 10, 10));
    assert_eq!(report.last_record_hash, entries[9].record_hash);
    let (data, manifest) = segments[1].0.object_names("archive/");
    assert_eq!(
        data,
        "archive/tenant_acme/00000000000000000005-00000000000000000008.jsonl"
    );
    assert!(manifest.ends_with("-00000000000000000008.manifest.json"));

    // A changed byte.
    let mut changed = segments.clone();
    changed[1].1 = changed[1].1.replacen("\"n\":5", "\"n\":6", 1);
    assert!(refused(&changed, &keys).contains("bytes do not match"));

    // A segment missing, or the first one gone (the archive must start at genesis).
    let missing = vec![segments[0].clone(), segments[2].clone()];
    assert!(refused(&missing, &keys).contains("does not follow"));
    assert!(refused(&segments[1..], &keys).contains("does not follow"));

    // Reordered.
    let reordered = vec![segments[1].clone(), segments[0].clone(), segments[2].clone()];
    assert!(refused(&reordered, &keys).contains("does not follow"));

    // A manifest rewritten to match altered bytes, without the key: its signature fails.
    let mut forged = segments.clone();
    forged[2].1 = forged[2].1.replacen("\"n\":9", "\"n\":99", 1);
    forged[2].0.entries_sha256 = contextos_contract::canonical::sha256_text(&forged[2].1);
    assert!(refused(&forged, &keys).contains("signature does not verify"));

    // Re-signed by another key: not trusted.
    let other = AuditWriter::new(MemoryLog::new(), AuditSigner::from_seed("audit-1", [8; 32]));
    let mut resigned = segments.clone();
    resigned[0].0.signature = Some(other.sign_statement(&resigned[0].0.statement().unwrap()).await.unwrap());
    assert!(refused(&resigned, &keys).contains("signature does not verify"));

    // An entry's own signature is not a manifest signature.
    let mut swapped = segments.clone();
    swapped[0].0.signature = Some(entries[0].signature.clone());
    assert!(refused(&swapped, &keys).contains("signature does not verify"));

    // A manifest that misstates its range, even when signed, is refused.
    let mut misstated = segments.clone();
    misstated[2].0.count = 3;
    misstated[2].0.signature = Some(
        writer
            .sign_statement(&misstated[2].0.statement().unwrap())
            .await
            .unwrap(),
    );
    assert!(refused(&misstated, &keys).contains("does not describe"));
}
