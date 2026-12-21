//! Append-only, per-tenant hash-chained log storage, and trimming a log's archived
//! prefix down to an anchor.

use std::future::Future;

use serde_json::Value;

use crate::{StoreError, encode};

/// A shared log (several writers in one process, as separate replicas would share a
/// database).
impl<T: AppendLog> AppendLog for std::sync::Arc<T> {
    fn head(&self, tenant_id: &str) -> impl Future<Output = Result<Option<LogRow>, StoreError>> + Send {
        T::head(self, tenant_id)
    }

    fn append_batch(&self, tenant_id: &str, rows: &[AppendRow]) -> impl Future<Output = Result<(), StoreError>> + Send {
        T::append_batch(self, tenant_id, rows)
    }

    fn range(
        &self,
        tenant_id: &str,
        from: u64,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<LogRow>, StoreError>> + Send {
        T::range(self, tenant_id, from, limit)
    }

    fn anchor(&self, tenant_id: &str) -> impl Future<Output = Result<Option<LogAnchor>, StoreError>> + Send {
        T::anchor(self, tenant_id)
    }

    fn trim(
        &self,
        tenant_id: &str,
        through: u64,
        record_hash: &str,
        reference: &str,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send {
        T::trim(self, tenant_id, through, record_hash, reference)
    }
}

/// What is left of a log's trimmed prefix: the last row removed, kept so the rows
/// that remain verify from it, and where the removed rows were archived.
#[derive(Debug, Clone, PartialEq)]
pub struct LogAnchor {
    pub row: LogRow,
    /// The archive reference given to [`AppendLog::trim`] (JSON text).
    pub reference: String,
}

/// One row of a per-tenant append-only log.
#[derive(Debug, Clone, PartialEq)]
pub struct LogRow {
    pub sequence: u64,
    pub record_hash: String,
    pub body: Value,
}

/// A row to append, already in canonical JSON. Writers encode once (outside any
/// serial section they hold); logs store the text as given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppendRow {
    pub sequence: u64,
    pub record_hash: String,
    /// RFC 8785 text of the row body.
    pub text: String,
}

impl AppendRow {
    /// Encodes a [`LogRow`].
    pub fn encode(row: &LogRow) -> Result<Self, StoreError> {
        Ok(Self {
            sequence: row.sequence,
            record_hash: row.record_hash.clone(),
            text: encode(&row.body)?.0,
        })
    }
}

/// Append-only, per-tenant hash-chained log storage. `append` succeeds only for the
/// next sequence after the current head, so concurrent writers cannot fork the chain;
/// the loser gets `Conflict` and must rebuild its entry on the new head.
pub trait AppendLog: Send + Sync {
    fn head(&self, tenant_id: &str) -> impl Future<Output = Result<Option<LogRow>, StoreError>> + Send;

    fn append(&self, tenant_id: &str, row: &AppendRow) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.append_batch(tenant_id, std::slice::from_ref(row))
    }

    /// Appends consecutive rows atomically: all land, or none do. The first row must
    /// follow the current head; otherwise `Conflict`.
    fn append_batch(&self, tenant_id: &str, rows: &[AppendRow]) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Rows with `sequence >= from`, ascending, at most `limit`.
    fn range(
        &self,
        tenant_id: &str,
        from: u64,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<LogRow>, StoreError>> + Send;

    /// The anchor of a trimmed log: `None` while the log still starts at sequence 1.
    fn anchor(&self, tenant_id: &str) -> impl Future<Output = Result<Option<LogAnchor>, StoreError>> + Send {
        let _ = tenant_id;
        std::future::ready(Ok(None))
    }

    /// Removes the rows through `through` once they are archived elsewhere, keeping
    /// row `through` as the log's [`LogAnchor`] with `reference`. Returns the rows
    /// removed. Refused with `Conflict` unless row `through` is stored with
    /// `record_hash`, is below the head (the head row is never removed, so appends keep
    /// following it) and is past the current anchor.
    fn trim(
        &self,
        tenant_id: &str,
        through: u64,
        record_hash: &str,
        reference: &str,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send {
        let _ = (tenant_id, through, record_hash, reference);
        std::future::ready(Err(StoreError::Backend("this log cannot be trimmed".into())))
    }
}
