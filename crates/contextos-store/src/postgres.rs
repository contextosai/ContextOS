//! PostgreSQL store. Each operation is a single statement, so compare-and-swap is
//! atomic under any isolation level; no explicit transaction or lock is held across
//! a kernel decision.

use std::future::Future;
use std::time::Duration;

use serde_json::Value;
use sqlx::Row;
use sqlx::postgres::{PgPool, PgPoolOptions};

use crate::{DocKey, DocumentStore, Encoded, StoreError, Versioned, decode};

const MIGRATIONS: &[&str] = &[
    include_str!("../migrations/0001_documents.sql"),
    include_str!("../migrations/0002_audit_log.sql"),
    include_str!("../migrations/0003_document_age.sql"),
    include_str!("../migrations/0004_schema_version.sql"),
];

/// Advisory lock key held while migrating (`"ctxos_mg"` as bytes).
const MIGRATION_LOCK: i64 = 0x6374_786f_735f_6d67;

#[derive(Debug, Clone)]
pub struct PostgresStore {
    pool: PgPool,
}

/// Connection pool and session limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolSettings {
    pub max_connections: u32,
    /// Longest wait for a pooled connection. Keep it below the request timeout so an
    /// exhausted pool answers 503 instead of holding requests until they time out.
    pub acquire_timeout: Duration,
    /// Server-side limit on one statement (`statement_timeout`). Migrations are exempt.
    pub statement_timeout: Duration,
}

impl PoolSettings {
    /// `max_connections` with the default timeouts (3 s to acquire, 10 s per statement).
    pub fn new(max_connections: u32) -> Self {
        Self {
            max_connections,
            acquire_timeout: Duration::from_secs(3),
            statement_timeout: Duration::from_secs(10),
        }
    }
}

fn backend(error: &sqlx::Error) -> StoreError {
    StoreError::Backend(error.to_string())
}

/// Whether `error` is a lost or refused connection (a failover, a restarted server, a
/// recycled connection) rather than an answer from the database.
fn connection_lost(error: &sqlx::Error) -> bool {
    match error {
        sqlx::Error::Io(_) | sqlx::Error::WorkerCrashed => true,
        // 08: connection exception; 57P01..57P03: admin or crash shutdown, cannot connect now.
        sqlx::Error::Database(db) => db
            .code()
            .is_some_and(|c| c.starts_with("08") || matches!(c.as_ref(), "57P01" | "57P02" | "57P03")),
        _ => false,
    }
}

/// Runs a read again after a lost connection, up to three tries with a short jittered
/// backoff, so a failover costs latency instead of an error. Writes are never retried:
/// a connection lost after commit would make a retried write report a conflict with
/// the caller's own change.
async fn read<T, F, Fut>(op: F) -> Result<T, StoreError>
where
    F: Fn() -> Fut,
    Fut: Future<Output = Result<T, sqlx::Error>>,
{
    let mut attempt = 0u32;
    loop {
        match op().await {
            Err(e) if attempt < 2 && connection_lost(&e) => {
                attempt += 1;
                let jitter = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| u64::from(d.subsec_nanos() % 25));
                tokio::time::sleep(Duration::from_millis(25 * u64::from(attempt) + jitter)).await;
            }
            other => return other.map_err(|e| backend(&e)),
        }
    }
}

fn revision_of(value: i64) -> Result<u64, StoreError> {
    u64::try_from(value).map_err(|_| StoreError::Integrity)
}

impl PostgresStore {
    /// Connects with a bounded pool and the default timeouts.
    pub async fn connect(url: &str, max_connections: u32) -> Result<Self, StoreError> {
        Self::connect_with(url, PoolSettings::new(max_connections)).await
    }

    /// Connects with a bounded pool, an acquire timeout and a per-statement timeout.
    pub async fn connect_with(url: &str, settings: PoolSettings) -> Result<Self, StoreError> {
        let statement_ms = settings.statement_timeout.as_millis();
        // No ping before every acquire: that doubles round trips. Broken connections
        // surface as errors on use, reads retry them, and idle/lifetime limits recycle them.
        let pool = PgPoolOptions::new()
            .max_connections(settings.max_connections)
            .acquire_timeout(settings.acquire_timeout)
            .after_connect(move |conn, _| {
                // A session that waits on a lock or a slow plan gives up instead of
                // holding its connection, and an abandoned transaction is ended.
                let limits =
                    format!("SET statement_timeout = {statement_ms}; SET idle_in_transaction_session_timeout = 60000");
                Box::pin(async move {
                    sqlx::Executor::execute(&mut *conn, limits.as_str()).await?;
                    Ok(())
                })
            })
            .test_before_acquire(false)
            .idle_timeout(std::time::Duration::from_secs(300))
            .max_lifetime(std::time::Duration::from_secs(1800))
            .connect(url)
            .await
            .map_err(|e| backend(&e))?;
        Ok(Self { pool })
    }

    pub fn from_pool(pool: PgPool) -> Self {
        Self { pool }
    }

    /// The connection pool, for operational queries and pool statistics.
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Applies idempotent schema migrations and records the schema version. Needs a
    /// role that may create tables; see [`PostgresStore::schema_current`].
    pub async fn migrate(&self) -> Result<(), StoreError> {
        // One transaction under an advisory lock: replicas starting together migrate
        // one at a time, and no reader sees a half-applied schema (for example the
        // audit log without its immutability trigger).
        let mut tx = self.pool.begin().await.map_err(|e| backend(&e))?;
        // Index builds on a large table can outlast the per-statement timeout.
        sqlx::query("SET LOCAL statement_timeout = 0")
            .execute(&mut *tx)
            .await
            .map_err(|e| backend(&e))?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(MIGRATION_LOCK)
            .execute(&mut *tx)
            .await
            .map_err(|e| backend(&e))?;
        for statement in MIGRATIONS {
            sqlx::raw_sql(statement)
                .execute(&mut *tx)
                .await
                .map_err(|e| backend(&e))?;
        }
        sqlx::query(
            "INSERT INTO contextos_schema_version (singleton, version) VALUES (TRUE, $1) \
             ON CONFLICT (singleton) DO UPDATE SET version = GREATEST(contextos_schema_version.version, $1)",
        )
        .bind(i32::try_from(MIGRATIONS.len()).unwrap_or(i32::MAX))
        .execute(&mut *tx)
        .await
        .map_err(|e| backend(&e))?;
        tx.commit().await.map_err(|e| backend(&e))
    }

    /// Whether the schema is migrated at least as far as this build needs, read
    /// without DDL rights, so a least-privilege runtime role can start without
    /// migrating.
    pub async fn schema_current(&self) -> Result<bool, StoreError> {
        let version: Option<i32> = sqlx::query_scalar("SELECT version FROM contextos_schema_version")
            .fetch_optional(&self.pool)
            .await
            .or_else(|e| match &e {
                // The table does not exist yet: the schema predates versioning.
                sqlx::Error::Database(db) if db.code().as_deref() == Some("42P01") => Ok(None),
                _ => Err(backend(&e)),
            })?;
        Ok(version.is_some_and(|v| usize::try_from(v).is_ok_and(|v| v >= MIGRATIONS.len())))
    }

    async fn current_revision(&self, key: &DocKey) -> Result<Option<u64>, StoreError> {
        let row = read(|| {
            sqlx::query("SELECT revision FROM contextos_documents WHERE tenant_id = $1 AND kind = $2 AND id = $3")
                .bind(&key.tenant_id)
                .bind(key.kind.as_str())
                .bind(&key.id)
                .fetch_optional(&self.pool)
        })
        .await?;
        row.map(|r| revision_of(r.get::<i64, _>(0))).transpose()
    }
}

impl DocumentStore for PostgresStore {
    async fn get(&self, key: &DocKey) -> Result<Option<Versioned>, StoreError> {
        let row = read(|| {
            sqlx::query(
                "SELECT revision, body, digest FROM contextos_documents WHERE tenant_id = $1 AND kind = $2 AND id = $3",
            )
            .bind(&key.tenant_id)
            .bind(key.kind.as_str())
            .bind(&key.id)
            .fetch_optional(&self.pool)
        })
        .await?;
        row.map(|r| {
            decode(
                revision_of(r.get::<i64, _>(0))?,
                r.get::<&str, _>(1),
                r.get::<&str, _>(2),
            )
        })
        .transpose()
    }

    async fn create(&self, key: &DocKey, body: &Value) -> Result<Versioned, StoreError> {
        let Encoded { text, digest } = Encoded::document(key, body)?;
        let inserted = sqlx::query(
            "INSERT INTO contextos_documents (tenant_id, kind, id, revision, body, digest) VALUES ($1, $2, $3, 1, $4, $5) \
             ON CONFLICT (tenant_id, kind, id) DO NOTHING RETURNING revision",
        )
        .bind(&key.tenant_id)
        .bind(key.kind.as_str())
        .bind(&key.id)
        .bind(&text)
        .bind(&digest)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| backend(&e))?;
        match inserted {
            Some(_) => Ok(Versioned {
                revision: 1,
                body: body.clone(),
                digest,
            }),
            None => Err(StoreError::Conflict {
                expected: None,
                actual: self.current_revision(key).await?,
            }),
        }
    }

    async fn compare_and_swap(
        &self,
        key: &DocKey,
        expected_revision: u64,
        body: &Value,
    ) -> Result<Versioned, StoreError> {
        let encoded = Encoded::document(key, body)?;
        let digest = encoded.digest.clone();
        let revision = self
            .compare_and_swap_encoded(key, expected_revision, body.clone(), encoded)
            .await?;
        Ok(Versioned {
            revision,
            body: body.clone(),
            digest,
        })
    }

    async fn compare_and_swap_encoded(
        &self,
        key: &DocKey,
        expected_revision: u64,
        _body: Value,
        encoded: crate::Encoded,
    ) -> Result<u64, StoreError> {
        let expected = i64::try_from(expected_revision).map_err(|_| StoreError::Integrity)?;
        let updated = sqlx::query(
            "UPDATE contextos_documents SET revision = revision + 1, body = $5, digest = $6, updated_at = now() \
             WHERE tenant_id = $1 AND kind = $2 AND id = $3 AND revision = $4 RETURNING revision",
        )
        .bind(&key.tenant_id)
        .bind(key.kind.as_str())
        .bind(&key.id)
        .bind(expected)
        .bind(&encoded.text)
        .bind(&encoded.digest)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| backend(&e))?;
        match updated {
            Some(row) => revision_of(row.get::<i64, _>(0)),
            None => match self.current_revision(key).await? {
                None => Err(StoreError::NotFound),
                actual => Err(StoreError::Conflict {
                    expected: Some(expected_revision),
                    actual,
                }),
            },
        }
    }

    async fn compare_and_swap_fenced(
        &self,
        key: &DocKey,
        expected_revision: u64,
        body: &Value,
        first: (&DocKey, u64),
        second: Option<(&DocKey, u64)>,
    ) -> Result<u64, StoreError> {
        let Encoded { text, digest } = Encoded::document(key, body)?;
        let (guard, guard_revision) = first;
        let (policy, policy_revision) = second.unwrap_or(first);
        // Hold the guard row against concurrent updates through this statement.
        // A plain EXISTS test against the statement snapshot would race a takeover.
        let row = sqlx::query(
            "WITH guard_row AS (
                SELECT revision FROM contextos_documents
                WHERE tenant_id = $7 AND kind = $8 AND id = $9 AND revision = $10 FOR SHARE
             ), policy_row AS (
                SELECT revision FROM contextos_documents
                WHERE tenant_id = $11 AND kind = $12 AND id = $13 AND revision = $14 FOR SHARE
             )
             UPDATE contextos_documents SET revision = revision + 1, body = $5, digest = $6, updated_at = now()
             WHERE tenant_id = $1 AND kind = $2 AND id = $3 AND revision = $4
             AND EXISTS (SELECT 1 FROM guard_row) AND EXISTS (SELECT 1 FROM policy_row) RETURNING revision",
        )
        .bind(&key.tenant_id)
        .bind(key.kind.as_str())
        .bind(&key.id)
        .bind(i64::try_from(expected_revision).map_err(|_| StoreError::Integrity)?)
        .bind(&text)
        .bind(&digest)
        .bind(&guard.tenant_id)
        .bind(guard.kind.as_str())
        .bind(&guard.id)
        .bind(i64::try_from(guard_revision).map_err(|_| StoreError::Integrity)?)
        .bind(&policy.tenant_id)
        .bind(policy.kind.as_str())
        .bind(&policy.id)
        .bind(i64::try_from(policy_revision).map_err(|_| StoreError::Integrity)?)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| backend(&e))?
        .ok_or(StoreError::Conflict {
            expected: None,
            actual: None,
        })?;
        revision_of(row.get::<i64, _>(0))
    }

    async fn expiring(
        &self,
        kind: crate::DocKind,
        before_us: u64,
        after: Option<&crate::ScanCursor>,
        limit: usize,
    ) -> Result<Vec<crate::ScanCursor>, StoreError> {
        // PostgreSQL `timestamptz` maxes out at year 294276 AD (~9.2e18 us), and
        // `bigint * interval '1 microsecond'` goes through `float8`, which rounds
        // `i64::MAX` up to `2^63` and overflows. Cap to year 9999 (~253_402_300_799s).
        const MAX_PG_EPOCH_US: i64 = 253_402_300_799_000_000;
        let micros = |v: u64| i64::try_from(v).unwrap_or(MAX_PG_EPOCH_US).min(MAX_PG_EPOCH_US);
        let (after_us, after_tenant, after_id) = after.map_or((-1, String::new(), String::new()), |(us, key)| {
            (micros(*us), key.tenant_id.clone(), key.id.clone())
        });
        // Tombstones start with this canonical prefix (64 hex digits of digest).
        let tombstone = format!(r#"{{"content\_digest":"sha256:{}","erased":true,%"#, "_".repeat(64));
        let rows = read(|| {
            sqlx::query(
                // The cursor compares created_at itself (exact integer microseconds), so
                // the (kind, created_at, tenant_id, id) index serves every page.
                "SELECT (extract(epoch FROM created_at) * 1000000)::bigint, tenant_id, id \
             FROM contextos_documents \
             WHERE kind = $1 \
               AND created_at < timestamptz 'epoch' + $2 * interval '1 microsecond' \
               AND (created_at, tenant_id, id) > (timestamptz 'epoch' + $3 * interval '1 microsecond', $4, $5) \
               AND body NOT LIKE $6 \
             ORDER BY created_at, tenant_id, id LIMIT $7",
            )
            .bind(kind.as_str())
            .bind(micros(before_us))
            .bind(after_us)
            .bind(&after_tenant)
            .bind(&after_id)
            .bind(&tombstone)
            .bind(i64::try_from(limit).unwrap_or(i64::MAX))
            .fetch_all(&self.pool)
        })
        .await?;
        Ok(rows
            .iter()
            .map(|r| {
                let us = u64::try_from(r.get::<i64, _>(0)).unwrap_or(0);
                (us, DocKey::new(r.get::<&str, _>(1), kind, r.get::<&str, _>(2)))
            })
            .collect())
    }

    async fn list(
        &self,
        tenant_id: &str,
        kind: crate::DocKind,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<String>, StoreError> {
        let tombstone = format!(r#"{{"content\_digest":"sha256:{}","erased":true,%"#, "_".repeat(64));
        // The primary key (tenant_id, kind, id) serves every page.
        let rows = read(|| {
            sqlx::query(
                "SELECT id FROM contextos_documents \
             WHERE tenant_id = $1 AND kind = $2 AND ($3::text IS NULL OR id > $3) AND body NOT LIKE $4 \
             ORDER BY id LIMIT $5",
            )
            .bind(tenant_id)
            .bind(kind.as_str())
            .bind(after)
            .bind(&tombstone)
            .bind(i64::try_from(limit).unwrap_or(i64::MAX))
            .fetch_all(&self.pool)
        })
        .await?;
        Ok(rows.iter().map(|r| r.get::<String, _>(0)).collect())
    }
}

impl crate::AppendLog for PostgresStore {
    async fn head(&self, tenant_id: &str) -> Result<Option<crate::LogRow>, StoreError> {
        let row = read(|| sqlx::query(
            "SELECT sequence, record_hash, body FROM contextos_audit_log WHERE tenant_id = $1 ORDER BY sequence DESC LIMIT 1",
        )
        .bind(tenant_id)
        .fetch_optional(&self.pool))
        .await?;
        row.map(|r| log_row(&r)).transpose()
    }

    async fn append_batch(&self, tenant_id: &str, batch: &[crate::AppendRow]) -> Result<(), StoreError> {
        let Some(first) = batch.first() else {
            return Ok(());
        };
        if batch
            .windows(2)
            .any(|w| w[0].sequence.checked_add(1) != Some(w[1].sequence))
        {
            return Err(StoreError::Integrity);
        }
        let sequences = batch
            .iter()
            .map(|r| i64::try_from(r.sequence).map_err(|_| StoreError::Integrity))
            .collect::<Result<Vec<_>, _>>()?;
        let hashes: Vec<&str> = batch.iter().map(|r| r.record_hash.as_str()).collect();
        let texts: Vec<&str> = batch.iter().map(|r| r.text.as_str()).collect();
        // One statement: the batch must start right after the current head, and the
        // primary key rejects a concurrent writer for any of its sequences, which
        // aborts the whole statement.
        let inserted = sqlx::query(
            "INSERT INTO contextos_audit_log (tenant_id, sequence, record_hash, body) \
             SELECT $1, r.sequence, r.record_hash, r.body FROM unnest($2::bigint[], $3::text[], $4::text[]) \
               AS r(sequence, record_hash, body) \
             WHERE $5 = COALESCE((SELECT max(sequence) FROM contextos_audit_log WHERE tenant_id = $1), 0) + 1",
        )
        .bind(tenant_id)
        .bind(&sequences)
        .bind(&hashes)
        .bind(&texts)
        .bind(sequences[0])
        .execute(&self.pool)
        .await;
        match inserted {
            Ok(done) if done.rows_affected() == batch.len() as u64 => Ok(()),
            Ok(_) => Err(StoreError::Conflict {
                expected: Some(first.sequence.saturating_sub(1)),
                actual: crate::AppendLog::head(self, tenant_id).await?.map(|h| h.sequence),
            }),
            Err(sqlx::Error::Database(e)) if e.is_unique_violation() => Err(StoreError::Conflict {
                expected: Some(first.sequence.saturating_sub(1)),
                actual: None,
            }),
            Err(e) => Err(backend(&e)),
        }
    }

    async fn range(&self, tenant_id: &str, from: u64, limit: usize) -> Result<Vec<crate::LogRow>, StoreError> {
        let from = i64::try_from(from).map_err(|_| StoreError::Integrity)?;
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let rows = read(|| {
            sqlx::query(
                "SELECT sequence, record_hash, body FROM contextos_audit_log WHERE tenant_id = $1 AND sequence >= $2 \
             ORDER BY sequence ASC LIMIT $3",
            )
            .bind(tenant_id)
            .bind(from)
            .bind(limit)
            .fetch_all(&self.pool)
        })
        .await?;
        rows.iter().map(log_row).collect()
    }
}

fn log_row(row: &sqlx::postgres::PgRow) -> Result<crate::LogRow, StoreError> {
    let body = serde_json::from_str(row.get::<&str, _>(2)).map_err(|_| StoreError::Integrity)?;
    Ok(crate::LogRow {
        sequence: revision_of(row.get::<i64, _>(0))?,
        record_hash: row.get::<String, _>(1),
        body,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_lost_connections_are_retried() {
        assert!(connection_lost(&sqlx::Error::Io(std::io::Error::from(
            std::io::ErrorKind::ConnectionReset
        ))));
        assert!(connection_lost(&sqlx::Error::WorkerCrashed));
        assert!(!connection_lost(&sqlx::Error::PoolTimedOut));
        assert!(!connection_lost(&sqlx::Error::RowNotFound));
    }

    #[tokio::test]
    async fn reads_retry_a_lost_connection_then_give_up() {
        let calls = std::sync::atomic::AtomicU32::new(0);
        let lost = || std::io::Error::from(std::io::ErrorKind::ConnectionReset);
        let ok: Result<u32, StoreError> = read(|| async {
            match calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
                0 => Err(sqlx::Error::Io(lost())),
                n => Ok(n),
            }
        })
        .await;
        assert_eq!(ok.unwrap(), 1);
        calls.store(0, std::sync::atomic::Ordering::SeqCst);
        let failed: Result<u32, StoreError> = read(|| async {
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err(sqlx::Error::Io(lost()))
        })
        .await;
        assert!(matches!(failed, Err(StoreError::Backend(_))));
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 3);
        // An answer from the database is not retried.
        calls.store(0, std::sync::atomic::Ordering::SeqCst);
        let _: Result<u32, StoreError> = read(|| async {
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err(sqlx::Error::RowNotFound)
        })
        .await;
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
}
