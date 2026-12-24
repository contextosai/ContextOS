//! The findings cutover commits before it journals. A journal that is unavailable at
//! that moment delays the entry and must not stop Tower from starting.
mod harness;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use contextos_audit::AuditSigner;
use contextos_store::{
    AppendLog, AppendRow, DocKey, DocKind, DocumentStore, LogRow, MemoryLog, MemoryStore, StoreError,
};
use serde_json::json;
use towerd::{Tower, finding_ledger, finding_rows};

/// A log that can be read but refuses appends while `down`.
struct Outage {
    log: MemoryLog,
    down: Arc<AtomicBool>,
}

impl AppendLog for Outage {
    async fn head(&self, tenant: &str) -> Result<Option<LogRow>, StoreError> {
        self.log.head(tenant).await
    }

    async fn append_batch(&self, tenant: &str, rows: &[AppendRow]) -> Result<(), StoreError> {
        if self.down.load(Ordering::SeqCst) {
            return Err(StoreError::Backend("journal offline".into()));
        }
        self.log.append_batch(tenant, rows).await
    }

    async fn range(&self, tenant: &str, from: u64, limit: usize) -> Result<Vec<LogRow>, StoreError> {
        self.log.range(tenant, from, limit).await
    }
}

#[tokio::test]
async fn a_journal_outage_during_the_cutover_delays_only_its_entry() {
    let down = Arc::new(AtomicBool::new(true));
    let log = Outage {
        log: MemoryLog::new(),
        down: down.clone(),
    };
    let t = Tower::assemble(
        harness::tower_config("http://127.0.0.1:1", ""),
        Vec::new(),
        Arc::new(MemoryStore::new()),
        log,
        AuditSigner::from_seed("tower-journal", [4; 32]),
        None,
    )
    .unwrap();
    let rows = json!({"f": {"status": "open", "owner": "maya", "severity": "high"}});
    t.records
        .store()
        .create(
            &DocKey::new("tower", DocKind::Governance, finding_ledger::COLLECTION),
            &json!({"items": rows, "seq": 1, "pending": []}),
        )
        .await
        .unwrap();

    assert_eq!(finding_rows::migrate(&t).await.unwrap(), 1);
    assert_eq!(finding_rows::load(&t).await.unwrap(), rows);
    assert!(t.records.journal().log().head("tower").await.unwrap().is_none());

    down.store(false, Ordering::SeqCst);
    t.records.recover(finding_ledger::COLLECTION).await.unwrap();
    let head = t.records.journal().log().head("tower").await.unwrap().unwrap();
    assert_eq!(head.sequence, 1);
    assert_eq!(head.body["kind"], "agent_findings_migrated");
    assert_eq!(finding_rows::migrate(&t).await.unwrap(), 0, "already done");
}
