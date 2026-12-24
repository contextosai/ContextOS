//! Each finding is its own compare-and-swap collection with the normal journal
//! outbox. Hashing the ID keeps even a composite finding key indexable. The
//! original ID inside is checked on every read. No collection of IDs to fill.
use contextos_contract::canonical::sha256_text;
use contextos_store::{AppendLog, DocKey, DocKind, DocumentStore, StoreError};
use serde_json::{Map, Value, json};

use crate::Tower;
use crate::collector::wall_clock;
use crate::finding_ledger::COLLECTION;
use crate::records::{NAMESPACE, RecordError};

const PREFIX: &str = "finding/";
const PAGE: usize = 256;

pub fn collection(id: &str) -> String {
    format!("{PREFIX}{}", sha256_text(id))
}

fn invalid() -> RecordError {
    RecordError::Store(StoreError::Integrity)
}

fn validate<'a>(name: &str, items: &'a Value) -> Result<Option<(&'a str, &'a Value)>, RecordError> {
    let rows = items.as_object().ok_or_else(invalid)?;
    let Some((id, row)) = rows.iter().next() else {
        return Ok(None); // expired, preserve the sequence number
    };
    if rows.len() != 1 || collection(id) != name || !matches!(row["status"].as_str(), Some("open" | "resolved")) {
        return Err(invalid());
    }
    Ok(Some((id, row)))
}

pub(crate) async fn get<S: DocumentStore, L: AppendLog>(t: &Tower<S, L>, id: &str) -> Result<Value, RecordError> {
    let name = collection(id);
    let key = DocKey::new(NAMESPACE, DocKind::Governance, &name);
    let Some(v) = t.records.store().get(&key).await? else {
        return Ok(Value::Null);
    };
    match validate(&name, &v.body["items"])? {
        Some((stored, row)) if stored == id => Ok(row.clone()),
        Some(_) => Err(invalid()),
        None => Ok(Value::Null),
    }
}

/// Cutover requires that legacy writers have been stopped. Copy first, then
/// journal the exact legacy snapshot's removal. A crash can leave only identical
/// copies. A diverging legacy write must stop startup rather than lose an owner.
pub async fn migrate<S: DocumentStore, L: AppendLog>(t: &Tower<S, L>) -> Result<usize, RecordError> {
    let old = t.records.load(COLLECTION).await?;
    if old.is_null() || old.as_object().is_some_and(Map::is_empty) {
        return Ok(0);
    }
    let rows = old.as_object().ok_or_else(invalid)?;
    for (id, record) in rows {
        let name = collection(id);
        let items = json!({id:record});
        validate(&name, &items)?;
        let key = DocKey::new(NAMESPACE, DocKind::Governance, &name);
        let body = json!({"items":items, "seq":0,"pending":[]});
        if let Err(e) = t.records.store().create(&key, &body).await {
            if !e.is_conflict() {
                return Err(e.into());
            }
            if get(t, id).await? != *record {
                if t.records.load(COLLECTION).await?.as_object().is_some_and(Map::is_empty) {
                    return Ok(0); // another replica finished the cutover
                }
                return Err(RecordError::Conflict("different finding versions during migration"));
            }
        }
    }
    let result = t
        .records
        .change(
            COLLECTION,
            "agent_findings_migrated",
            json!({"count":rows.len()}),
            &wall_clock(),
            |items| {
                if items.as_object().is_some_and(Map::is_empty) {
                    return Err(RecordError::Conflict("already migrated"));
                }
                if *items != old {
                    return Err(RecordError::Conflict("legacy findings changed during migration"));
                }
                *items = json!({});
                Ok(rows.len())
            },
        )
        .await;
    match result {
        Err(RecordError::Conflict("already migrated")) => Ok(0),
        // Committed. Journal recovery publishes the entry, so startup can go on.
        Err(RecordError::JournalPending) => Ok(rows.len()),
        other => other,
    }
}

/// Iterate verified pages. Recovery and monitoring can stream the rows without
/// retaining the whole fleet. Read-only consumers never settle pending writes.
pub(crate) async fn visit<S: DocumentStore, L: AppendLog>(
    t: &Tower<S, L>,
    recover: bool,
    mut visit: impl FnMut(&str, &Value),
) -> Result<usize, RecordError> {
    let mut after = None;
    let mut pending = 0;
    loop {
        let page = t
            .records
            .store()
            .page_by_prefix(NAMESPACE, DocKind::Governance, PREFIX, after.as_deref(), PAGE)
            .await?;
        for (name, doc) in &page {
            if let Some((id, row)) = validate(name, &doc.body["items"])? {
                visit(id, row);
            }
            if doc.body["pending"].as_array().is_some_and(|p| !p.is_empty()) {
                pending += 1;
                if recover {
                    t.records.recover(name).await?;
                }
            }
        }
        if page.len() < PAGE {
            return Ok(pending);
        }
        after = page.into_iter().last().map(|(id, _)| id);
    }
}

pub async fn load<S: DocumentStore, L: AppendLog>(t: &Tower<S, L>) -> Result<Value, RecordError> {
    let mut rows = Map::new();
    visit(t, false, |id, row| {
        rows.insert(id.to_owned(), row.clone());
    })
    .await?;
    Ok(Value::Object(rows))
}

pub async fn recover<S: DocumentStore, L: AppendLog>(t: &Tower<S, L>) -> Result<(), RecordError> {
    visit(t, true, |_, _| {}).await.map(|_| ())
}
