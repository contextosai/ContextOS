//! Long-term archive of a signed chain: each tenant's chain sealed into signed
//! segments in a directory or an S3 bucket. contextosd archives its audit chain with it
//! (`[audit_archive]`), Tower its journal (`[journal_archive]`).
//!
//! The leader replica seals a segment when `segment_entries` entries wait, or when the
//! oldest waiting entry is `seal_after_minutes` old. A segment is the entries as JSON
//! lines; its manifest, signed with the chain's key, names the range, the hashes at
//! both edges, the SHA-256 of the segment and the digest of the previous manifest (see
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
//!
//! With `trim_after_archive`, archived entries leave the store once they are older
//! than `keep_days` (see [`crate::archive_trim`]).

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

use crate::archive_store::{Destination, S3Config};

const MAX_BACKOFF: Duration = Duration::from_secs(300);
/// Segments one tenant seals (and trims) per tick at most, so a backlog does not
/// starve others.
pub(crate) const SEGMENTS_PER_TICK: usize = 20;
/// The shortest `keep_days` outside development: the six months the EU AI Act
/// (Regulation (EU) 2024/1689, Articles 19 and 26) sets as the minimum for logs.
pub const MIN_KEEP_DAYS: u32 = 183;

/// Counts a segment by outcome: `sealed`, `failed`, `trimmed` or `trim_failed`.
pub type Outcomes = Arc<dyn Fn(&str) + Send + Sync>;

#[derive(Debug, Clone, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ArchiveConfig {
    /// `directory` or `s3`.
    pub destination: String,
    /// For `directory`: where segments are written (a mounted volume).
    #[serde(default)]
    pub directory: Option<PathBuf>,
    /// For `s3`.
    #[serde(default)]
    pub s3: Option<S3Config>,
    /// Prefix of every object name; empty, or ending in `/` (default
    /// `contextos/audit/`; Tower's journal: `contextos/tower-journal/`).
    #[serde(default)]
    pub prefix: Option<String>,
    /// Entries per segment at most.
    #[serde(default = "default_segment_entries")]
    pub segment_entries: usize,
    /// Seal a shorter segment once its oldest entry is this old.
    #[serde(default = "default_seal_after")]
    pub seal_after_minutes: u32,
    /// How often the leader looks for entries to seal.
    #[serde(default = "default_interval")]
    pub interval_ms: u64,
    /// Remove entries from the store once their segment is archived, read back and
    /// matched, and they are older than `keep_days`.
    #[serde(default)]
    pub trim_after_archive: bool,
    /// Days an entry stays in the store at least, archived or not (183 at least
    /// outside development).
    #[serde(default = "default_keep_days")]
    pub keep_days: u32,
}

fn default_keep_days() -> u32 {
    MIN_KEEP_DAYS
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

impl ArchiveConfig {
    /// The object name prefix, `default` when unset.
    #[must_use]
    pub fn prefix_or<'a>(&'a self, default: &'a str) -> &'a str {
        self.prefix.as_deref().unwrap_or(default)
    }

    /// Checks the `[section]` table; a `keep_days` under [`MIN_KEEP_DAYS`] only in
    /// development.
    pub fn check(&self, section: &str, development: bool) -> Result<(), String> {
        let fail = |m: &str| Err(format!("{section}: {m}"));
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
        let prefix = self.prefix.as_deref().unwrap_or_default();
        let prefix_ok = prefix.is_empty()
            || (prefix.ends_with('/')
                && !prefix.starts_with('/')
                && !prefix.contains("..")
                && prefix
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
        if !(1..=36_500).contains(&self.keep_days) {
            return fail("keep_days must be in [1, 36500]");
        }
        if self.trim_after_archive && self.keep_days < MIN_KEEP_DAYS && !development {
            return fail(&format!(
                "keep_days under {MIN_KEEP_DAYS} (six months) trims entries the EU AI Act requires to be kept; \
                 allowed only in development"
            ));
        }
        Ok(())
    }

    /// The destination, with credentials read through `env`.
    pub fn destination(&self, env: &dyn Fn(&str) -> Option<String>, development: bool) -> Result<Destination, String> {
        match (&self.directory, &self.s3) {
            (Some(dir), _) => Ok(Destination::Directory(dir.clone())),
            (None, Some(s3)) => Destination::s3(s3.clone(), env, development),
            (None, None) => Err("archive: no destination".into()),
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
    pub(crate) store: Arc<S>,
    pub(crate) audit: Arc<AuditWriter<L>>,
    outcomes: Outcomes,
    pub(crate) destination: Destination,
    pub(crate) config: ArchiveConfig,
    /// The resolved object name prefix.
    pub(crate) prefix: String,
    tenants: Vec<String>,
    /// Delivery cursors (`DeliveryCursor` documents of each tenant, by id) an entry
    /// must have passed before it is trimmed.
    pub(crate) deliveries: Vec<String>,
    backoff: HashMap<String, (u32, Instant)>,
}

impl<S: DocumentStore + 'static, L: AppendLog + 'static> Archiver<S, L> {
    /// An archiver of `tenants`' chains; objects are named under `default_prefix` when
    /// the configuration sets none.
    pub fn new(
        store: Arc<S>,
        audit: Arc<AuditWriter<L>>,
        destination: Destination,
        config: ArchiveConfig,
        default_prefix: &str,
        mut tenants: Vec<String>,
    ) -> Self {
        tenants.sort();
        tenants.dedup();
        Self {
            store,
            audit,
            outcomes: Arc::new(|_| {}),
            destination,
            prefix: config.prefix_or(default_prefix).to_owned(),
            config,
            tenants,
            deliveries: Vec::new(),
            backoff: HashMap::new(),
        }
    }

    /// Counts each segment's outcome (a metric).
    #[must_use]
    pub fn with_outcomes(mut self, outcomes: Outcomes) -> Self {
        self.outcomes = outcomes;
        self
    }

    /// Delivery cursors (ids of each tenant's `DeliveryCursor` documents holding a
    /// `next_sequence`) that must pass an entry before it is trimmed; a cursor not yet
    /// written holds trimming back.
    #[must_use]
    pub fn with_deliveries(mut self, deliveries: Vec<String>) -> Self {
        self.deliveries = deliveries;
        self
    }

    /// Seals what is due for every tenant at `now_us`, then trims what may be;
    /// returns the segments sealed.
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
                        (self.outcomes)("sealed");
                        self.backoff.remove(&tenant);
                    }
                    Ok(false) => break,
                    Err(error) => {
                        (self.outcomes)("failed");
                        self.back_off(&tenant);
                        tracing::warn!(%tenant, %error, "chain segment not archived; retrying");
                        break;
                    }
                }
            }
            if self.config.trim_after_archive && !self.backoff.contains_key(&tenant) {
                for _ in 0..SEGMENTS_PER_TICK {
                    match self.trim(&tenant, now_us).await {
                        Ok(true) => (self.outcomes)("trimmed"),
                        Ok(false) => break,
                        Err(error) => {
                            (self.outcomes)("trim_failed");
                            self.back_off(&tenant);
                            tracing::warn!(%tenant, %error, "archived entries not trimmed; retrying");
                            break;
                        }
                    }
                }
            }
        }
        sealed
    }

    fn back_off(&mut self, tenant: &str) {
        let failures = self.backoff.get(tenant).map_or(0, |(f, _)| *f).saturating_add(1);
        let wait = Duration::from_secs(2u64 << failures.min(8)).min(MAX_BACKOFF);
        self.backoff
            .insert(tenant.to_owned(), (failures, Instant::now() + wait));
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
        let (data_name, manifest_name) = manifest.object_names(&self.prefix);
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
                tracing::info!(%tenant, first = pending.first, last = pending.last, object = %manifest_name, "chain segment archived");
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

/// A tenant's archive status for the API: `trimmed_through` is the store's anchor (0
/// when nothing was trimmed).
#[must_use]
pub fn status(tenant: &str, cursor: Option<&Cursor>, head: u64, trimmed_through: u64) -> Value {
    let archived = cursor.map_or(0, |c| c.next_sequence.saturating_sub(1));
    json!({"tenant_id": tenant, "archived_through": archived, "head": head, "trimmed_through": trimmed_through,
        "waiting": head.saturating_sub(archived), "segments": cursor.map_or(0, |c| c.segments),
        "last_sealed_at": cursor.and_then(|c| c.last_sealed_at.clone()),
        "writing": cursor.and_then(|c| c.pending.as_ref()).map(|p| json!({"first": p.first, "last": p.last}))})
}
