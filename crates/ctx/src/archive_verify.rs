//! `ctx audit-verify-archive`: checks a copy of the audit archive offline. For each
//! tenant it reads the segments' manifests in order and checks every manifest's
//! signature and link to the one before, every segment's bytes, and every entry from the
//! genesis entry on (see `contextos_audit::archive`).
//!
//! Copy the archive first, for example `aws s3 sync s3://bucket/contextos/audit/ ./archive/`.
//! A segment written without its manifest (a writer stopped between the two) is
//! skipped: the next writer writes it again, whole.

use std::path::{Path, PathBuf};

use clap::Args;
use contextos_audit::archive::{SegmentManifest, verify_segments};
use serde_json::{Value, json};

use crate::Failure;
use crate::audit_verify::trusted_keys;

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
            Ok(r) => reports.push(
                json!({"tenant_id": r.tenant_id, "segments": r.segments, "entries": r.entries,
                "last_sequence": r.last_sequence, "last_record_hash": r.last_record_hash}),
            ),
            Err(e) => {
                return Err(Failure::Rejected(json!({"verified": false, "tenant_id": tenant,
                    "error": e.to_string()})));
            }
        }
    }
    Ok(json!({"verified": true, "tenants": reports}))
}
