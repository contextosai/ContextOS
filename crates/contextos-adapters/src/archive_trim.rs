//! Trimming archived entries from the store (`trim_after_archive`).
//!
//! The store drops a tenant's entries one archived segment at a time, oldest first,
//! and only when all of these hold:
//!
//! - the segment's manifest and entries read back from the destination, under
//!   compliance-mode Object Lock retention when the destination sets one, and the
//!   entries are, byte for byte, what the store holds for that range;
//! - the segment continues the store's anchor (its first entry follows it) and ends
//!   below the head, which is never trimmed;
//! - its newest entry is older than `keep_days`;
//! - every delivery cursor named with [`Archiver::with_deliveries`] (audit sinks,
//!   webhooks) is past it;
//! - no legal hold is active for the tenant.
//!
//! The store keeps the segment's last entry as its anchor, with the segment's object
//! name and manifest digest, so the entries left verify from it and the archive and
//! the store verify as one chain. An `audit_trimmed` entry records each trim.

use contextos_audit::AuditEntry;
use contextos_audit::archive::{SegmentManifest, segment_text};
use contextos_contract::canonical::sha256_text;
use contextos_contract::validation::{compare_contract_times, format_unix_micros};
use contextos_store::{AppendLog, DocKey, DocKind, DocumentStore};
use serde_json::json;

use crate::archive::{Archiver, cursor};
use crate::archive_store::Stored;

/// The audit entry kind recording a trim.
pub const TRIMMED: &str = "audit_trimmed";

/// Whether the tenant has an active legal hold (`POST /v1/legal-holds`): its entries
/// then stay in the store until the hold is released.
async fn held<S: DocumentStore>(store: &S, tenant: &str) -> Result<bool, String> {
    let holds = store
        .get(&DocKey::new(tenant, DocKind::LegalHolds, "legal_holds"))
        .await
        .map_err(|e| e.to_string())?;
    Ok(holds.is_some_and(|doc| {
        doc.body["holds"]
            .as_array()
            .is_some_and(|all| all.iter().any(|hold| hold["released_at"].is_null()))
    }))
}

impl<S: DocumentStore + 'static, L: AppendLog + 'static> Archiver<S, L> {
    /// The highest sequence every delivery cursor is past (`u64::MAX` with none).
    async fn delivered_through(&self, tenant: &str) -> Result<u64, String> {
        let mut through = u64::MAX;
        for id in &self.deliveries {
            let doc = self
                .store
                .get(&DocKey::new(tenant, DocKind::DeliveryCursor, id.clone()))
                .await
                .map_err(|e| e.to_string())?;
            let next = doc.and_then(|d| d.body["next_sequence"].as_u64()).unwrap_or(1);
            through = through.min(next.saturating_sub(1));
        }
        Ok(through)
    }

    /// Reads an object back and checks its retention when the destination locks objects.
    async fn read_back(&self, name: &str, now_us: i64) -> Result<Stored, String> {
        let stored = self.destination.get(name, now_us).await?;
        if self.destination.locks_objects() {
            let now = format_unix_micros(now_us);
            let locked = stored.lock_mode.as_deref() == Some("COMPLIANCE")
                && stored
                    .retain_until
                    .as_deref()
                    .and_then(|until| compare_contract_times(until, &now))
                    == Some(std::cmp::Ordering::Greater);
            if !locked {
                return Err(format!("{name} is not under compliance-mode Object Lock retention"));
            }
        }
        Ok(stored)
    }

    /// Trims the tenant's oldest archived segment when it may be; `Ok(true)` when
    /// entries were removed.
    pub(crate) async fn trim(&self, tenant: &str, now_us: i64) -> Result<bool, String> {
        let Some(archived) = cursor(self.store.as_ref(), tenant).await? else {
            return Ok(false);
        };
        let archived_through = archived.next_sequence.saturating_sub(1);
        let log = self.audit.log();
        let anchor = log.anchor(tenant).await.map_err(|e| e.to_string())?;
        let (trimmed, anchor_hash) = anchor
            .as_ref()
            .map_or((0, None), |a| (a.row.sequence, Some(a.row.record_hash.clone())));
        let first = trimmed + 1;
        if first > archived_through || held(self.store.as_ref(), tenant).await? {
            return Ok(false);
        }
        let limit = archived_through.min(self.delivered_through(tenant).await?);
        let head = log
            .head(tenant)
            .await
            .map_err(|e| e.to_string())?
            .map_or(0, |r| r.sequence);
        let names = self
            .destination
            .list(&format!("{}{tenant}/{first:020}-", self.prefix), now_us)
            .await?;
        let manifest_name = names
            .iter()
            .find(|n| n.ends_with(".manifest.json"))
            .ok_or_else(|| format!("no archived segment starts at entry {first}"))?;
        let stored = self.read_back(manifest_name, now_us).await?;
        let manifest: SegmentManifest =
            serde_json::from_slice(&stored.bytes).map_err(|e| format!("{manifest_name}: {e}"))?;
        if manifest.tenant_id != tenant || manifest.first_sequence != first || manifest.first_prev_hash != anchor_hash {
            return Err(format!("{manifest_name} does not continue the store's anchor"));
        }
        let cutoff = format_unix_micros(now_us - i64::from(self.config.keep_days) * 86_400_000_000);
        let old_enough = compare_contract_times(&manifest.last_emitted_at, &cutoff) == Some(std::cmp::Ordering::Less);
        if !old_enough || manifest.last_sequence > limit || manifest.last_sequence >= head {
            return Ok(false);
        }
        let (data_name, _) = manifest.object_names(&self.prefix);
        let data = self.read_back(&data_name, now_us).await?.bytes;
        let text = String::from_utf8(data).map_err(|_| format!("{data_name} is not UTF-8"))?;
        let count = usize::try_from(manifest.last_sequence + 1 - first).map_err(|e| e.to_string())?;
        let rows = log.range(tenant, first, count).await.map_err(|e| e.to_string())?;
        let entries = rows
            .iter()
            .map(|r| serde_json::from_value::<AuditEntry>(r.body.clone()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("an entry does not parse: {e}"))?;
        if sha256_text(&text) != manifest.entries_sha256 || entries.len() != count || segment_text(&entries) != text {
            return Err(format!(
                "{data_name} does not hold the store's entries {first}..={}",
                manifest.last_sequence
            ));
        }
        let manifest_digest = manifest.digest().map_err(|e| e.to_string())?;
        let reference = json!({"segment": manifest_name, "manifest_digest": manifest_digest,
            "first_sequence": first, "last_sequence": manifest.last_sequence})
        .to_string();
        let removed = match log
            .trim(tenant, manifest.last_sequence, &manifest.last_record_hash, &reference)
            .await
        {
            Ok(removed) => removed,
            // Another replica trimmed it first.
            Err(e) if e.is_conflict() => return Ok(false),
            Err(e) => return Err(e.to_string()),
        };
        let payload = json!({"first_sequence": first, "last_sequence": manifest.last_sequence,
            "entries": removed, "anchor_record_hash": manifest.last_record_hash, "segment": manifest_name,
            "manifest_digest": manifest_digest, "keep_days": self.config.keep_days});
        self.audit
            .append(tenant, TRIMMED, payload, &format_unix_micros(now_us))
            .await
            .map_err(|e| format!("trimmed, but not audited: {e}"))?;
        tracing::info!(%tenant, first, last = manifest.last_sequence, segment = %manifest_name, "archived entries trimmed from the store");
        Ok(true)
    }
}
