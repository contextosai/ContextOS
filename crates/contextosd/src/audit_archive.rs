//! Long-term archive of the audit chain: each tenant's chain sealed into signed
//! segments in a directory or an S3 bucket (`[audit_archive]`).
//!
//! The leader replica seals a segment when `segment_entries` entries wait, or when the
//! oldest waiting entry is `seal_after_minutes` old. A segment is the entries as JSON
//! lines; its manifest, signed with the audit key, names the range, the hashes at both
//! edges, the SHA-256 of the segment and the digest of the previous manifest (see
//! [`contextos_audit::archive`]). The segment is written first and the manifest second,
//! so a manifest is only ever beside a whole segment.
//!
//! The range and seal time are recorded in the tenant's cursor (`audit_archive`
//! delivery document) before anything is written. A replica that stops mid-write
//! leaves them there, and the next leader writes byte-identical objects (Ed25519
//! signatures are deterministic), so a write-once bucket never holds two versions of
//! a segment. The archive starts at each tenant's genesis entry and never skips one;
//! a failed write is retried with backoff. `ctx audit-verify-archive` checks a copy of
//! the archive offline.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use contextos_audit::archive::{SegmentManifest, segment_text};
use contextos_audit::{AuditEntry, AuditWriter};
use contextos_contract::validation::{compare_contract_times, format_unix_micros};
use contextos_store::{AppendLog, DocKey, DocKind, DocumentStore};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::audit_archive_store::{Destination, S3Config};
use crate::metrics::Metrics;

const MAX_BACKOFF: Duration = Duration::from_secs(300);
/// Segments one tenant seals per tick at most, so a backlog does not starve others.
const SEGMENTS_PER_TICK: usize = 20;

#[derive(Debug, Clone, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuditArchiveConfig {
    /// `directory` or `s3`.
    pub destination: String,
    /// For `directory`: where segments are written (a mounted volume).
    #[serde(default)]
    pub directory: Option<PathBuf>,
    /// For `s3`.
    #[serde(default)]
    pub s3: Option<S3Config>,
    /// Prefix of every object name; empty, or ending in `/`.
    #[serde(default = "default_prefix")]
    pub prefix: String,
    /// Entries per segment at most.
    #[serde(default = "default_segment_entries")]
    pub segment_entries: usize,
    /// Seal a shorter segment once its oldest entry is this old.
    #[serde(default = "default_seal_after")]
    pub seal_after_minutes: u32,
    /// How often the leader looks for entries to seal.
    #[serde(default = "default_interval")]
    pub interval_ms: u64,
}

fn default_prefix() -> String {
    "contextos/audit/".into()
}
fn default_segment_entries() -> usize {
    10_000
}
fn default_seal_after() -> u32 {
    60
}
fn default_interval() -> u64 {
    30_000
}

impl AuditArchiveConfig {
    pub fn check(&self) -> Result<(), String> {
        let fail = |m: &str| Err(format!("audit_archive: {m}"));
        match (self.destination.as_str(), &self.directory, &self.s3) {
            ("directory", Some(_), None) => {}
            ("s3", None, Some(s3)) => {
                if s3.bucket.is_empty() || s3.region.is_empty() {
                    return fail("s3 needs bucket and region");
                }
                if s3.object_lock_days.is_some_and(|d| d == 0 || d > 36_500) {
                    return fail("object_lock_days must be in [1, 36500]");
                }
                if s3
                    .endpoint
                    .as_deref()
                    .is_some_and(|e| !e.starts_with("https://") && !e.starts_with("http://"))
                {
                    return fail("s3 endpoint must be a URL");
                }
            }
            _ => return fail("destination is `directory` (with directory) or `s3` (with [audit_archive.s3])"),
        }
        let prefix_ok = self.prefix.is_empty()
            || (self.prefix.ends_with('/')
                && !self.prefix.starts_with('/')
                && !self.prefix.contains("..")
                && self
                    .prefix
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_./".contains(&b)));
        if !prefix_ok {
            return fail("prefix is empty or a relative path of letters, digits, '-', '_', '.' ending in '/'");
        }
        if !(10..=100_000).contains(&self.segment_entries) {
            return fail("segment_entries must be in [10, 100000]");
        }
        if !(1..=10_080).contains(&self.seal_after_minutes) || !(1_000..=3_600_000).contains(&self.interval_ms) {
            return fail("seal_after_minutes must be in [1, 10080] and interval_ms in [1s, 1h]");
        }
        Ok(())
    }

    /// The destination, with credentials read through `env`.
    pub fn destination(&self, env: &dyn Fn(&str) -> Option<String>, development: bool) -> Result<Destination, String> {
        match (&self.directory, &self.s3) {
            (Some(dir), _) => Ok(Destination::Directory(dir.clone())),
            (None, Some(s3)) => Destination::s3(s3.clone(), env, development),
            (None, None) => Err("audit_archive: no destination".into()),
        }
    }
}

fn cursor_key(tenant: &str) -> DocKey {
    DocKey::new(tenant, DocKind::DeliveryCursor, "audit_archive")
}

/// A tenant's archive cursor.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cursor {
    pub next_sequence: u64,
    pub previous_manifest: Option<String>,
    pub last_record_hash: Option<String>,
    pub segments: u64,
    pub last_sealed_at: Option<String>,
    /// The segment being written: its range and seal time, fixed before any write.
    pub pending: Option<Pending>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pending {
    pub first: u64,
    pub last: u64,
    pub sealed_at: String,
}

/// A tenant's cursor, as `GET /v1/audit/archive` reports it.
pub async fn cursor<S: DocumentStore>(store: &S, tenant: &str) -> Result<Option<Cursor>, String> {
    Ok(store
        .get(&cursor_key(tenant))
        .await
        .map_err(|e| e.to_string())?
        .and_then(|d| serde_json::from_value(d.body).ok()))
}

/// The leader's archiver.
#[allow(missing_debug_implementations)]
pub struct Archiver<S, L> {
    store: Arc<S>,
    audit: Arc<AuditWriter<L>>,
    metrics: Arc<Metrics>,
    destination: Destination,
    config: AuditArchiveConfig,
    tenants: Vec<String>,
    backoff: HashMap<String, (u32, Instant)>,
}

impl<S: DocumentStore + 'static, L: AppendLog + 'static> Archiver<S, L> {
    pub fn new(
        store: Arc<S>,
        audit: Arc<AuditWriter<L>>,
        metrics: Arc<Metrics>,
        destination: Destination,
        config: AuditArchiveConfig,
        mut tenants: Vec<String>,
    ) -> Self {
        tenants.sort();
        tenants.dedup();
        Self {
            store,
            audit,
            metrics,
            destination,
            config,
            tenants,
            backoff: HashMap::new(),
        }
    }

    /// Seals what is due for every tenant at `now_us`; returns the segments sealed.
    pub async fn tick(&mut self, now_us: i64) -> usize {
        let mut sealed = 0;
        for tenant in self.tenants.clone() {
            if self.backoff.get(&tenant).is_some_and(|(_, at)| Instant::now() < *at) {
                continue;
            }
            for _ in 0..SEGMENTS_PER_TICK {
                match self.seal(&tenant, now_us).await {
                    Ok(true) => {
                        sealed += 1;
                        self.metrics.audit_archive("sealed");
                        self.backoff.remove(&tenant);
                    }
                    Ok(false) => break,
                    Err(error) => {
                        self.metrics.audit_archive("failed");
                        let failures = self.backoff.get(&tenant).map_or(0, |(f, _)| *f).saturating_add(1);
                        let wait = Duration::from_secs(2u64 << failures.min(8)).min(MAX_BACKOFF);
                        self.backoff.insert(tenant.clone(), (failures, Instant::now() + wait));
                        tracing::warn!(%tenant, %error, "audit segment not archived; retrying");
                        break;
                    }
                }
            }
        }
        sealed
    }

    /// Seals and writes one segment; `Ok(true)` when one was written.
    async fn seal(&self, tenant: &str, now_us: i64) -> Result<bool, String> {
        let key = cursor_key(tenant);
        let stored = self.store.get(&key).await.map_err(|e| e.to_string())?;
        let (mut cursor, revision) = if let Some(doc) = stored {
            (
                serde_json::from_value::<Cursor>(doc.body).map_err(|e| format!("cursor: {e}"))?,
                doc.revision,
            )
        } else {
            let fresh = Cursor {
                next_sequence: 1,
                ..Cursor::default()
            };
            let created = self
                .store
                .create(&key, &json!(fresh))
                .await
                .map_err(|e| e.to_string())?;
            (fresh, created.revision)
        };
        let log = self.audit.log();
        let (pending, revision) = if let Some(pending) = cursor.pending.clone() {
            (pending, revision)
        } else {
            let rows = log
                .range(tenant, cursor.next_sequence, self.config.segment_entries)
                .await
                .map_err(|e| e.to_string())?;
            let (Some(first), Some(last)) = (rows.first(), rows.last()) else {
                return Ok(false);
            };
            let cutoff = format_unix_micros(now_us - i64::from(self.config.seal_after_minutes) * 60_000_000);
            let oldest = first.body["emitted_at"].as_str().unwrap_or_default();
            let old_enough = compare_contract_times(oldest, &cutoff) != Some(std::cmp::Ordering::Greater);
            if rows.len() < self.config.segment_entries && !old_enough {
                return Ok(false);
            }
            let pending = Pending {
                first: first.sequence,
                last: last.sequence,
                sealed_at: format_unix_micros(now_us),
            };
            cursor.pending = Some(pending.clone());
            match self.store.compare_and_swap(&key, revision, &json!(cursor)).await {
                Ok(doc) => (pending, doc.revision),
                // Another leader took it.
                Err(e) if e.is_conflict() => return Ok(false),
                Err(e) => return Err(e.to_string()),
            }
        };
        let count = usize::try_from(pending.last + 1 - pending.first).map_err(|e| e.to_string())?;
        let rows = log
            .range(tenant, pending.first, count)
            .await
            .map_err(|e| e.to_string())?;
        let entries = rows
            .iter()
            .map(|r| serde_json::from_value::<AuditEntry>(r.body.clone()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("an entry does not parse: {e}"))?;
        let linked = entries.len() == count
            && entries.first().map(|e| e.sequence) == Some(pending.first)
            && entries.first().and_then(|e| e.prev_hash.clone()) == cursor.last_record_hash
            && entries
                .windows(2)
                .all(|w| w[1].sequence == w[0].sequence + 1 && w[1].prev_hash.as_deref() == Some(&w[0].record_hash));
        if !linked {
            return Err(format!(
                "entries {}..={} do not continue the archived chain",
                pending.first, pending.last
            ));
        }
        let text = segment_text(&entries);
        let mut manifest = SegmentManifest::new(&entries, &text, cursor.previous_manifest.clone(), &pending.sealed_at)
            .ok_or("an empty segment")?;
        let statement = manifest.statement().map_err(|e| e.to_string())?;
        manifest.signature = Some(self.audit.sign_statement(&statement).await?);
        let (data_name, manifest_name) = manifest.object_names(&self.config.prefix);
        let manifest_bytes = serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())?;
        self.destination
            .put(&data_name, text.into_bytes(), "application/x-ndjson", now_us)
            .await?;
        self.destination
            .put(&manifest_name, manifest_bytes, "application/json", now_us)
            .await?;
        let next = Cursor {
            next_sequence: pending.last + 1,
            previous_manifest: Some(manifest.digest().map_err(|e| e.to_string())?),
            last_record_hash: Some(manifest.last_record_hash.clone()),
            segments: cursor.segments + 1,
            last_sealed_at: Some(pending.sealed_at.clone()),
            pending: None,
        };
        match self.store.compare_and_swap(&key, revision, &json!(next)).await {
            Ok(_) => {
                tracing::info!(%tenant, first = pending.first, last = pending.last, object = %manifest_name, "audit segment archived");
                Ok(true)
            }
            Err(e) if e.is_conflict() => Ok(false),
            Err(e) => Err(e.to_string()),
        }
    }
}

/// Archives on the leader replica every `interval_ms`.
pub async fn run<S, L>(mut archiver: Archiver<S, L>, leader: Arc<AtomicBool>)
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let mut ticker = tokio::time::interval(Duration::from_millis(archiver.config.interval_ms));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        if leader.load(Ordering::Relaxed) {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_micros()).unwrap_or(i64::MAX));
            archiver.tick(now).await;
        }
    }
}

/// A tenant's archive status for the API.
#[must_use]
pub fn status(tenant: &str, cursor: Option<&Cursor>, head: u64) -> Value {
    let archived = cursor.map_or(0, |c| c.next_sequence.saturating_sub(1));
    json!({"tenant_id": tenant, "archived_through": archived, "head": head,
        "waiting": head.saturating_sub(archived), "segments": cursor.map_or(0, |c| c.segments),
        "last_sealed_at": cursor.and_then(|c| c.last_sealed_at.clone()),
        "writing": cursor.and_then(|c| c.pending.as_ref()).map(|p| json!({"first": p.first, "last": p.last}))})
}
