//! Metrics for the dependencies every governed action waits on: the document store,
//! the audit log, the KMS that signs audit entries, the PostgreSQL pool and
//! leadership.
//!
//! [`Measured`] wraps a store or log and times each operation by kind and outcome
//! (`ok`, `conflict`, `error`). A compare-and-swap conflict is normal contention, so
//! it is counted apart from errors. The counts live in one process-wide registry,
//! which `/metrics` renders after the other families.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use contextos_store::{
    AppendLog, AppendRow, DocKey, DocKind, DocumentStore, Encoded, LogRow, ScanCursor, StoreError, Versioned,
};
use serde_json::Value;

/// Upper bounds, in seconds, of store and log operation durations.
const BUCKETS: [f64; 10] = [0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 1.0, 5.0];

#[derive(Default)]
struct Hist {
    counts: [u64; BUCKETS.len()],
    sum: f64,
    count: u64,
}

#[derive(Default)]
struct Registry {
    operations: Mutex<BTreeMap<(&'static str, &'static str), Hist>>,
    kms: Mutex<BTreeMap<&'static str, u64>>,
    pool_size: AtomicU64,
    pool_idle: AtomicU64,
    pool_seen: AtomicBool,
}

static REGISTRY: std::sync::LazyLock<Registry> = std::sync::LazyLock::new(Registry::default);

fn outcome<T>(result: &Result<T, StoreError>) -> &'static str {
    match result {
        Ok(_) => "ok",
        Err(e) if e.is_conflict() => "conflict",
        Err(_) => "error",
    }
}

fn record(operation: &'static str, outcome: &'static str, started: Instant) {
    REGISTRY.time(operation, outcome, started.elapsed().as_secs_f64());
}

impl Registry {
    fn time(&self, operation: &'static str, outcome: &'static str, seconds: f64) {
        if let Ok(mut map) = self.operations.lock() {
            let h = map.entry((operation, outcome)).or_default();
            for (i, bound) in BUCKETS.iter().enumerate() {
                if seconds <= *bound {
                    h.counts[i] += 1;
                }
            }
            h.sum += seconds;
            h.count += 1;
        }
    }

    fn kms(&self, outcome: &'static str) {
        if let Ok(mut map) = self.kms.lock() {
            *map.entry(outcome).or_default() += 1;
        }
    }

    fn pool(&self, size: u32, idle: usize) {
        self.pool_size.store(u64::from(size), Ordering::Relaxed);
        self.pool_idle.store(idle as u64, Ordering::Relaxed);
        self.pool_seen.store(true, Ordering::Relaxed);
    }
}

async fn timed<T>(operation: &'static str, call: impl Future<Output = Result<T, StoreError>>) -> Result<T, StoreError> {
    let started = Instant::now();
    let result = call.await;
    record(operation, outcome(&result), started);
    result
}

/// Counts a KMS signing call by outcome (`signed`, `retried`, `failed`).
pub fn kms(outcome: &'static str) {
    REGISTRY.kms(outcome);
}

/// Records the PostgreSQL pool's open and idle connections.
pub fn pool(size: u32, idle: usize) {
    REGISTRY.pool(size, idle);
}

/// Samples the PostgreSQL pool every five seconds.
pub async fn sample_pool(store: Arc<contextos_store::postgres::PostgresStore>) {
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
    loop {
        tick.tick().await;
        pool(store.pool().size(), store.pool().num_idle());
    }
}

/// The families this module exports; `leader` is this replica's leadership.
#[must_use]
pub fn exposition(leader: bool) -> String {
    REGISTRY.render(leader)
}

/// Every family with a sample of each label, for the metric reference.
#[must_use]
pub fn reference_exposition() -> String {
    let registry = Registry::default();
    registry.time("get", "ok", 0.001);
    registry.kms("signed");
    registry.pool(10, 4);
    registry.render(true)
}

impl Registry {
    fn render(&self, leader: bool) -> String {
        let mut out = String::new();
        out.push_str("# HELP contextos_store_operation_duration_seconds Store and audit log operations by kind and outcome (ok, conflict, error).\n");
        out.push_str("# TYPE contextos_store_operation_duration_seconds histogram\n");
        if let Ok(map) = self.operations.lock() {
            for ((operation, outcome), h) in map.iter() {
                let labels = format!("operation=\"{operation}\",outcome=\"{outcome}\"");
                for (i, bound) in BUCKETS.iter().enumerate() {
                    let _ = writeln!(
                        out,
                        "contextos_store_operation_duration_seconds_bucket{{{labels},le=\"{bound}\"}} {}",
                        h.counts[i]
                    );
                }
                let _ = writeln!(
                    out,
                    "contextos_store_operation_duration_seconds_bucket{{{labels},le=\"+Inf\"}} {}",
                    h.count
                );
                let _ = writeln!(
                    out,
                    "contextos_store_operation_duration_seconds_sum{{{labels}}} {}",
                    h.sum
                );
                let _ = writeln!(
                    out,
                    "contextos_store_operation_duration_seconds_count{{{labels}}} {}",
                    h.count
                );
            }
        }
        out.push_str(
            "# HELP contextos_kms_sign_total Audit signing calls to the KMS by outcome (signed, retried, failed).\n",
        );
        out.push_str("# TYPE contextos_kms_sign_total counter\n");
        if let Ok(map) = self.kms.lock() {
            for (outcome, n) in map.iter() {
                let _ = writeln!(out, "contextos_kms_sign_total{{outcome=\"{outcome}\"}} {n}");
            }
        }
        if self.pool_seen.load(Ordering::Relaxed) {
            out.push_str(
                "# HELP contextos_store_pool_connections PostgreSQL pool connections by state (open, idle).\n",
            );
            out.push_str("# TYPE contextos_store_pool_connections gauge\n");
            let _ = writeln!(
                out,
                "contextos_store_pool_connections{{state=\"open\"}} {}",
                self.pool_size.load(Ordering::Relaxed)
            );
            let _ = writeln!(
                out,
                "contextos_store_pool_connections{{state=\"idle\"}} {}",
                self.pool_idle.load(Ordering::Relaxed)
            );
        }
        out.push_str(
            "# HELP contextos_leader Whether this replica runs the cluster's leader-only tasks (1) or not (0).\n",
        );
        out.push_str("# TYPE contextos_leader gauge\n");
        let _ = writeln!(out, "contextos_leader {}", u8::from(leader));
        out
    }
}

/// A store or log whose operations are timed.
#[derive(Debug)]
pub struct Measured<T>(pub Arc<T>);

impl<T> Clone for Measured<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T: DocumentStore> DocumentStore for Measured<T> {
    async fn get(&self, key: &DocKey) -> Result<Option<Versioned>, StoreError> {
        timed("get", self.0.get(key)).await
    }

    async fn create(&self, key: &DocKey, body: &Value) -> Result<Versioned, StoreError> {
        timed("create", self.0.create(key, body)).await
    }

    async fn compare_and_swap(&self, key: &DocKey, expected: u64, body: &Value) -> Result<Versioned, StoreError> {
        timed("compare_and_swap", self.0.compare_and_swap(key, expected, body)).await
    }

    async fn compare_and_swap_fenced(
        &self,
        key: &DocKey,
        expected: u64,
        body: &Value,
        first: (&DocKey, u64),
        second: Option<(&DocKey, u64)>,
    ) -> Result<u64, StoreError> {
        timed(
            "compare_and_swap",
            self.0.compare_and_swap_fenced(key, expected, body, first, second),
        )
        .await
    }

    fn reads_are_cheap(&self) -> bool {
        self.0.reads_are_cheap()
    }

    async fn compare_and_swap_encoded(
        &self,
        key: &DocKey,
        expected: u64,
        body: Value,
        encoded: Encoded,
    ) -> Result<u64, StoreError> {
        timed(
            "compare_and_swap",
            self.0.compare_and_swap_encoded(key, expected, body, encoded),
        )
        .await
    }

    async fn expiring(
        &self,
        kind: DocKind,
        before_us: u64,
        after: Option<&ScanCursor>,
        limit: usize,
    ) -> Result<Vec<ScanCursor>, StoreError> {
        timed("scan", self.0.expiring(kind, before_us, after, limit)).await
    }

    async fn list(
        &self,
        tenant_id: &str,
        kind: DocKind,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<String>, StoreError> {
        timed("scan", self.0.list(tenant_id, kind, after, limit)).await
    }
}

impl<T: AppendLog> AppendLog for Measured<T> {
    async fn head(&self, tenant_id: &str) -> Result<Option<LogRow>, StoreError> {
        timed("audit_head", self.0.head(tenant_id)).await
    }

    async fn append_batch(&self, tenant_id: &str, rows: &[AppendRow]) -> Result<(), StoreError> {
        timed("audit_append", self.0.append_batch(tenant_id, rows)).await
    }

    async fn range(&self, tenant_id: &str, from: u64, limit: usize) -> Result<Vec<LogRow>, StoreError> {
        timed("audit_read", self.0.range(tenant_id, from, limit)).await
    }

    async fn anchor(&self, tenant_id: &str) -> Result<Option<contextos_store::LogAnchor>, StoreError> {
        timed("audit_read", self.0.anchor(tenant_id)).await
    }

    async fn trim(&self, tenant_id: &str, through: u64, record_hash: &str, reference: &str) -> Result<u64, StoreError> {
        timed("audit_trim", self.0.trim(tenant_id, through, record_hash, reference)).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contextos_store::{MemoryLog, MemoryStore};
    use serde_json::json;

    #[tokio::test]
    async fn operations_are_timed_by_kind_and_outcome() {
        let store = Measured(Arc::new(MemoryStore::new()));
        let key = DocKey::new("t_metrics", DocKind::Governance, "x");
        store.create(&key, &json!({})).await.unwrap();
        assert!(store.create(&key, &json!({})).await.is_err());
        store.get(&key).await.unwrap();
        let log = Measured(Arc::new(MemoryLog::new()));
        log.head("t_metrics").await.unwrap();
        kms("signed");
        let text = exposition(true);
        for line in [
            "operation=\"create\",outcome=\"ok\"",
            "operation=\"create\",outcome=\"conflict\"",
            "operation=\"get\",outcome=\"ok\"",
            "operation=\"audit_head\",outcome=\"ok\"",
            "contextos_kms_sign_total{outcome=\"signed\"}",
            "contextos_leader 1",
        ] {
            assert!(text.contains(line), "{line} missing from\n{text}");
        }
    }
}
