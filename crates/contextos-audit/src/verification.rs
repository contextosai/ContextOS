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
    /// The archived entry the log now starts after; 0 when nothing was trimmed.
    pub trimmed_through: u64,
}

fn entry(row: LogRow, tenant_id: &str) -> Result<AuditEntry, AuditError> {
    let entry: AuditEntry = serde_json::from_value(row.body).map_err(|_| AuditError::Malformed)?;
    if entry.tenant_id != tenant_id || entry.sequence != row.sequence || entry.record_hash != row.record_hash {
        return Err(AuditError::Malformed);
    }
    Ok(entry)
}

/// The log's anchor, its own hash and signature checked; `None` if nothing was trimmed.
async fn anchor<L: AppendLog>(log: &L, tenant_id: &str, keys: &KeyRing) -> Result<Option<AuditEntry>, AuditError> {
    let Some(kept) = log.anchor(tenant_id).await? else {
        return Ok(None);
    };
    let entry = entry(kept.row, tenant_id)?;
    verify_entry(&entry, keys, 0)?;
    Ok(Some(entry))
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
/// parts that each succeed cover the chain without a gap. Entries archived and trimmed
/// meanwhile are not a gap: verification goes on from the log's new anchor.
pub async fn verify_tenant_chain_part<L: AppendLog>(
    log: &L,
    tenant_id: &str,
    keys: &KeyRing,
    after: Option<(u64, &str)>,
    deadline: Option<Instant>,
) -> Result<Verified, AuditError> {
    let mut last = anchor(log, tenant_id, keys).await?;
    let mut trimmed_through = last.as_ref().map_or(0, |e| e.sequence);
    // The entry the last part ended on is read again as the first of this one, unless
    // it is archived by now.
    let mut expected = after.filter(|(sequence, _)| *sequence >= trimmed_through);
    if let (Some((sequence, record_hash)), Some(kept)) = (expected, &last)
        && sequence == kept.sequence
    {
        if kept.record_hash != record_hash {
            return Err(AuditError::Malformed);
        }
        expected = None;
    }
    loop {
        let from = match (expected, &last) {
            (Some((sequence, _)), _) => sequence,
            (None, Some(entry)) => entry.sequence.checked_add(1).ok_or(AuditError::Malformed)?,
            (None, None) => 1,
        };
        let limit = if expected.is_some() { 1 } else { PAGE };
        let rows = log.range(tenant_id, from, limit).await?;
        if rows.first().is_some_and(|row| row.sequence > from) {
            // Entries are missing. Either the archiver trimmed them since the anchor was
            // read, and the anchor now covers them, or the chain has a gap.
            let kept = anchor(log, tenant_id, keys).await?.filter(|e| e.sequence >= from);
            let kept = kept.ok_or(AuditError::Malformed)?;
            trimmed_through = kept.sequence;
            last = Some(kept);
            expected = None;
            continue;
        }
        if let Some((sequence, record_hash)) = expected.take() {
            let row = rows.into_iter().next();
            let row = row.filter(|row| row.sequence == sequence && row.record_hash == record_hash);
            let first = entry(row.ok_or(AuditError::Malformed)?, tenant_id)?;
            verify_entry(&first, keys, 0)?;
            last = Some(first);
            continue;
        }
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
                trimmed_through,
            });
        }
    }
}
