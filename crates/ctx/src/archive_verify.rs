//! `ctx audit-verify-archive`: checks a copy of the audit archive offline. For each
//! tenant it reads the segments' manifests in order and checks every manifest's
//! signature and link to the one before, every segment's bytes, and every entry from the
//! genesis entry on (see `contextos_audit::archive`).
//!
//! With `--entries`, it then checks that an export of the store (`GET /v1/audit/entries`
//! from the store's first entry, or Tower's journal) continues the archive: entries
//! both hold must be identical, and the rest must link on from the archive's last
//! entry. The archive and the trimmed store then verify as one chain from genesis.
//!
//! Copy the archive first, for example `aws s3 sync s3://bucket/contextos/audit/ ./archive/`.
//! A segment written without its manifest (a writer stopped between the two) is
//! skipped: the next writer writes it again, whole.

use std::path::{Path, PathBuf};

use clap::Args;
use contextos_audit::archive::{SegmentManifest, verify_segments};
use contextos_audit::{AuditEntry, KeyRing, verify_chain};
use serde_json::{Value, json};

use crate::audit_verify::trusted_keys;
use crate::{Failure, read, typed};

#[derive(Args)]
pub struct Verify {
    /// The archive's prefix directory: one directory per tenant holding
    /// `<first>-<last>.jsonl` and `<first>-<last>.manifest.json`.
    #[arg(long)]
    dir: PathBuf,
    /// `{"keys": [...]}` as served by `GET /v1/audit/keys`, retired keys included.
    #[arg(long)]
    keys: PathBuf,
    /// Check only this tenant.
    #[arg(long)]
    tenant: Option<String>,
    /// An export of the store's entries for `--tenant` (a JSON array, or
    /// `{"entries": [...]}`) that must continue the archive.
    #[arg(long, requires = "tenant")]
    entries: Option<PathBuf>,
}

fn usage(path: &Path, e: impl std::fmt::Display) -> Failure {
    Failure::Usage(format!("{}: {e}", path.display()))
}

/// One tenant's segments, in sequence order.
fn segments(dir: &Path) -> Result<Vec<(SegmentManifest, String)>, Failure> {
    let mut names: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| usage(dir, e))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.to_string_lossy().ends_with(".manifest.json"))
        .collect();
    // Zero-padded sequence numbers sort as numbers.
    names.sort();
    let mut out = Vec::with_capacity(names.len());
    for manifest_path in names {
        let text = std::fs::read_to_string(&manifest_path).map_err(|e| usage(&manifest_path, e))?;
        let manifest: SegmentManifest = serde_json::from_str(&text).map_err(|e| usage(&manifest_path, e))?;
        let data_path = PathBuf::from(manifest_path.to_string_lossy().replace(".manifest.json", ".jsonl"));
        let data = std::fs::read_to_string(&data_path).map_err(|e| usage(&data_path, e))?;
        out.push((manifest, data));
    }
    Ok(out)
}

pub(crate) fn verify(args: &Verify) -> Result<Value, Failure> {
    let keys = trusted_keys(&args.keys)?;
    let mut tenants: Vec<PathBuf> = std::fs::read_dir(&args.dir)
        .map_err(|e| usage(&args.dir, e))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .filter(|p| {
            args.tenant
                .as_deref()
                .is_none_or(|t| p.file_name().is_some_and(|n| n == t))
        })
        .collect();
    tenants.sort();
    if tenants.is_empty() {
        return Err(Failure::Usage(format!("{}: no tenant directories", args.dir.display())));
    }
    let mut reports = Vec::new();
    for dir in tenants {
        let tenant = dir
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let found = segments(&dir)?;
        if found.iter().any(|(m, _)| m.tenant_id != tenant) {
            return Err(Failure::Rejected(json!({"verified": false, "tenant_id": tenant,
                "error": "a manifest names another tenant than its directory"})));
        }
        match verify_segments(&found, &keys) {
            Ok(r) => {
                let mut report = json!({"tenant_id": r.tenant_id, "segments": r.segments, "entries": r.entries,
                "last_sequence": r.last_sequence, "last_record_hash": r.last_record_hash});
                if let Some(path) = &args.entries {
                    report["store"] = continues(&found, path, &keys)?;
                }
                reports.push(report);
            }
            Err(e) => {
                return Err(Failure::Rejected(json!({"verified": false, "tenant_id": tenant,
                    "error": e.to_string()})));
            }
        }
    }
    Ok(json!({"verified": true, "tenants": reports}))
}

fn rejected(tenant: &str, error: impl std::fmt::Display) -> Failure {
    Failure::Rejected(json!({"verified": false, "tenant_id": tenant, "error": error.to_string()}))
}

/// Checks that the store export at `path` continues the verified `segments`.
fn continues(segments: &[(SegmentManifest, String)], path: &PathBuf, keys: &KeyRing) -> Result<Value, Failure> {
    let loaded = read(path)?;
    let live: Vec<AuditEntry> = typed(loaded.get("entries").cloned().unwrap_or(loaded), "entries")?;
    let tenant = segments.first().map(|(m, _)| m.tenant_id.clone()).unwrap_or_default();
    let archived_last = segments.last().map_or(0, |(m, _)| m.last_sequence);
    let first = live.first().map_or(archived_last + 1, |e| e.sequence);
    if first > archived_last + 1 {
        return Err(rejected(
            &tenant,
            format!("the store export starts at entry {first}, after a gap: the archive ends at {archived_last}"),
        ));
    }
    // The entries the archive and the export both hold must be the same entries.
    let mut last_archived: Option<AuditEntry> = None;
    for (_, text) in segments {
        for line in text.lines() {
            let entry: AuditEntry = serde_json::from_str(line).map_err(|e| rejected(&tenant, e))?;
            if entry.sequence >= first
                && let Some(held) = live.iter().find(|l| l.sequence == entry.sequence)
                && held.record_hash != entry.record_hash
            {
                return Err(rejected(
                    &tenant,
                    format!("entry {} differs between the archive and the store", entry.sequence),
                ));
            }
            last_archived = Some(entry);
        }
    }
    let rest: Vec<AuditEntry> = live.into_iter().filter(|e| e.sequence > archived_last).collect();
    verify_chain(&rest, last_archived.as_ref(), keys)
        .map_err(|e| rejected(&tenant, format!("the store does not continue the archive: {e}")))?;
    Ok(json!({"first_sequence": first, "entries_after_archive": rest.len(),
        "last_sequence": rest.last().map_or(archived_last, |e| e.sequence)}))
}
