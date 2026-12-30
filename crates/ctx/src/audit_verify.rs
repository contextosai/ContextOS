//! `ctx audit-verify`: checks an audit export's linkage and signatures against the
//! published keys, offline. `ctx evidence-pack` builds on the same check.

use std::path::PathBuf;

use contextos_audit::{AuditEntry, KeyRing, verify_chain_withheld};
use serde_json::{Value, json};

use crate::{Failure, read, typed};

/// Verifies the entries in `entries` (continuing `continues`, when given) against the
/// keys in `keys`. Returns the report and the verified entries.
pub(crate) fn verify(
    entries: &PathBuf,
    keys: &PathBuf,
    continues: Option<&PathBuf>,
) -> Result<(Value, Vec<AuditEntry>), Failure> {
    verify_with_ring(entries, &trusted_keys(keys)?, continues)
}

pub(crate) fn verify_with_ring(
    entries: &PathBuf,
    ring: &KeyRing,
    continues: Option<&PathBuf>,
) -> Result<(Value, Vec<AuditEntry>), Failure> {
    let loaded = read(entries)?;
    let list = loaded.get("entries").cloned().unwrap_or(loaded);
    // Entries an audit sink delivered with masked payloads carry `"masked": {...}`;
    // reject non-object values so `"masked": false` or `null` cannot skip digest checks.
    let mut withheld = Vec::new();
    if let Some(items) = list.as_array() {
        for e in items {
            match e.get("masked") {
                None => withheld.push(false),
                Some(Value::Object(_)) => withheld.push(true),
                Some(_) => {
                    return Err(Failure::Rejected(json!({
                        "verified": false,
                        "error": "malformed masked metadata on audit entry",
                    })));
                }
            }
        }
    }
    let chain: Vec<AuditEntry> = typed(list, "entries")?;
    verify_entries(chain, &withheld, ring, continues)
}

pub(crate) fn trusted_keys(keys: &PathBuf) -> Result<KeyRing, Failure> {
    KeyRing::from_published(&read(keys)?).map_err(|e| Failure::Usage(format!("{}: {e}", keys.display())))
}

fn verify_entries(
    chain: Vec<AuditEntry>,
    withheld: &[bool],
    ring: &KeyRing,
    continues: Option<&PathBuf>,
) -> Result<(Value, Vec<AuditEntry>), Failure> {
    let anchor: Option<AuditEntry> = match continues {
        Some(path) => Some(typed(read(path)?, "anchor entry")?),
        None => None,
    };
    if chain.is_empty() {
        return Err(Failure::Rejected(
            json!({"verified": false, "error": "no entries to verify"}),
        ));
    }
    let unverified: Vec<u64> = chain
        .iter()
        .zip(withheld)
        .filter(|(_, w)| **w)
        .map(|(e, _)| e.sequence)
        .collect();
    match verify_chain_withheld(&chain, anchor.as_ref(), ring, withheld) {
        // The anchor is assumed, not checked: report it so a reader sees which
        // verified prefix the result rests on.
        Ok(()) => Ok((
            json!({"verified": true, "entries": chain.len(),
            "anchor_sequence": anchor.as_ref().map(|a| a.sequence),
            "anchor_record_hash": anchor.as_ref().map(|a| a.record_hash.clone()),
            "tenant_id": chain.first().map(|e| e.tenant_id.clone()),
            "last_sequence": chain.last().map(|e| e.sequence),
            "last_record_hash": chain.last().map(|e| e.record_hash.clone()),
            "payload_unverified_sequences": unverified}),
            chain,
        )),
        Err(error) => Err(Failure::Rejected(
            json!({"verified": false, "error": error.to_string()}),
        )),
    }
}
