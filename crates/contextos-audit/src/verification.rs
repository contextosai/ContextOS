//! Verifying a stored chain: all at once, or in parts for a caller with a time limit.

use std::time::Instant;

use contextos_store::{AppendLog, LogRow};

use crate::{AuditEntry, AuditError, KeyRing, verify_chain, verify_entry};

const PAGE: usize = 1_000;

/// How far [`verify_tenant_chain_part`] got.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// The last entry verified; 0 for an empty chain.
    pub through: u64,
    /// Its record hash, which the next part must find there again.
    pub record_hash: String,
    /// Whether `through` is the head of the chain.
    pub complete: bool,
}

fn entry(row: LogRow, tenant_id: &str) -> Result<AuditEntry, AuditError> {
    let entry: AuditEntry = serde_json::from_value(row.body).map_err(|_| AuditError::Malformed)?;
    if entry.tenant_id != tenant_id || entry.sequence != row.sequence || entry.record_hash != row.record_hash {
        return Err(AuditError::Malformed);
    }
    Ok(entry)
}

/// Reads and verifies a tenant's whole chain: from genesis, or from the log's anchor
/// once its archived prefix was trimmed (the anchor entry's own hash and signature are
/// checked first). Returns the head's sequence.
pub async fn verify_tenant_chain<L: AppendLog>(log: &L, tenant_id: &str, keys: &KeyRing) -> Result<u64, AuditError> {
    Ok(verify_tenant_chain_part(log, tenant_id, keys, None, None)
        .await?
        .through)
}

/// Verifies a tenant's chain until `deadline`, always at least one page, and says how
/// far it got. `after` continues from an earlier part: the sequence and record hash it
/// ended on. The stored entry there must still have that hash and verify by itself, so
/// parts that each succeed cover the chain without a gap.
pub async fn verify_tenant_chain_part<L: AppendLog>(
    log: &L,
    tenant_id: &str,
    keys: &KeyRing,
    after: Option<(u64, &str)>,
    deadline: Option<Instant>,
) -> Result<Verified, AuditError> {
    let trimmed = log.anchor(tenant_id).await?.map(|kept| kept.row);
    let trimmed_through = trimmed.as_ref().map_or(0, |row| row.sequence);
    let start = match after {
        // Entries at or below the anchor are archived: go on from the anchor.
        Some((sequence, record_hash)) if sequence > trimmed_through => {
            let row = log.range(tenant_id, sequence, 1).await?.into_iter().next();
            let row = row.filter(|row| row.sequence == sequence && row.record_hash == record_hash);
            Some(row.ok_or(AuditError::Malformed)?)
        }
        _ => trimmed,
    };
    let mut last = start.map(|row| entry(row, tenant_id)).transpose()?;
    if let Some(first) = &last {
        verify_entry(first, keys, 0)?;
    }
    loop {
        let from = match &last {
            Some(entry) => entry.sequence.checked_add(1).ok_or(AuditError::Malformed)?,
            None => 1,
        };
        let rows = log.range(tenant_id, from, PAGE).await?;
        let complete = rows.len() < PAGE;
        let entries = rows
            .into_iter()
            .map(|row| entry(row, tenant_id))
            .collect::<Result<Vec<_>, _>>()?;
        verify_chain(&entries, last.as_ref(), keys)?;
        last = entries.into_iter().last().or(last);
        if complete || deadline.is_some_and(|d| Instant::now() >= d) {
            return Ok(Verified {
                through: last.as_ref().map_or(0, |e| e.sequence),
                record_hash: last.map(|e| e.record_hash).unwrap_or_default(),
                complete,
            });
        }
    }
}
