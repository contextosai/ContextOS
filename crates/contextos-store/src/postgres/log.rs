//! The audit log on PostgreSQL: appends that cannot fork the chain, and trimming an
//! archived prefix down to its anchor (see `migrations/0005_audit_trim.sql`).

use sqlx::Row;

use super::{PostgresStore, backend, read, revision_of};
use crate::StoreError;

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

    async fn anchor(&self, tenant_id: &str) -> Result<Option<crate::LogAnchor>, StoreError> {
        let row = read(|| {
            sqlx::query(
                "SELECT sequence, record_hash, body, reference FROM contextos_audit_anchor WHERE tenant_id = $1",
            )
            .bind(tenant_id)
            .fetch_optional(&self.pool)
        })
        .await?;
        row.map(|r| {
            Ok(crate::LogAnchor {
                row: log_row(&r)?,
                reference: r.get::<String, _>(3),
            })
        })
        .transpose()
    }

    async fn trim(&self, tenant_id: &str, through: u64, record_hash: &str, reference: &str) -> Result<u64, StoreError> {
        let through = i64::try_from(through).map_err(|_| StoreError::Integrity)?;
        let mut tx = self.pool.begin().await.map_err(|e| backend(&e))?;
        // The immutability trigger lets this transaction delete this tenant's rows at
        // or below its anchor, and nothing else.
        sqlx::query("SELECT set_config('contextos.audit_trim', $1, true)")
            .bind(tenant_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| backend(&e))?;
        // The anchor is the stored row itself, below the head, past the current anchor.
        let anchored = sqlx::query(
            "INSERT INTO contextos_audit_anchor (tenant_id, sequence, record_hash, body, reference) \
             SELECT tenant_id, sequence, record_hash, body, $4 FROM contextos_audit_log \
             WHERE tenant_id = $1 AND sequence = $2 AND record_hash = $3 \
               AND sequence < (SELECT max(sequence) FROM contextos_audit_log WHERE tenant_id = $1) \
             ON CONFLICT (tenant_id) DO UPDATE SET sequence = EXCLUDED.sequence, record_hash = EXCLUDED.record_hash, \
               body = EXCLUDED.body, reference = EXCLUDED.reference, trimmed_at = now() \
             WHERE contextos_audit_anchor.sequence < EXCLUDED.sequence",
        )
        .bind(tenant_id)
        .bind(through)
        .bind(record_hash)
        .bind(reference)
        .execute(&mut *tx)
        .await
        .map_err(|e| backend(&e))?;
        if anchored.rows_affected() != 1 {
            return Err(StoreError::Conflict {
                expected: u64::try_from(through).ok(),
                actual: None,
            });
        }
        let removed = sqlx::query("DELETE FROM contextos_audit_log WHERE tenant_id = $1 AND sequence <= $2")
            .bind(tenant_id)
            .bind(through)
            .execute(&mut *tx)
            .await
            .map_err(|e| backend(&e))?;
        tx.commit().await.map_err(|e| backend(&e))?;
        Ok(removed.rows_affected())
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
