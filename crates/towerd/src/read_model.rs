//! The fleet's persisted read model: one row per agent (`fleet/agent/{key}` in
//! Tower's namespace), as `GET /api/agents` lists it, and a manifest naming what the
//! rows were derived from.
//!
//! Each replica folds the runtimes' verified audit chains into its own fleet model.
//! A projector on every replica ([`crate::Tower::spawn_read_model`]) writes the rows
//! from that model when they are stale: when the replica has verified more of some
//! source's chain than the rows reflect, or when a declaration, review, guardrail,
//! waiver or break-glass review changed, or the hour turned (review expiry). A replica
//! never writes rows from a fleet model behind the one they came from, so replicas
//! share the rows through the store and a lagging replica serves the rows of one that
//! is further ahead. A request that finds the rows stale and its replica ahead brings
//! them up to date first, so a single replica answers from what it has verified.
//!
//! Listing reads rows in key order a page at a time ([`crate::paging`]) and filters
//! them by the caller's scope ([`crate::tenant_scope::Visible`]) from the sources each
//! row records. Rows are compared before they are written, so an unchanged agent costs
//! a read, not a write; an agent no longer in the fleet keeps a `gone` row.

use std::collections::{BTreeMap, BTreeSet};

use contextos_store::{AppendLog, DocKey, DocKind, DocumentStore, StoreError};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::api::ApiError;
use crate::records::NAMESPACE;
use crate::tenant_scope::Visible;

/// The id prefix every agent row has.
pub const PREFIX: &str = "fleet/agent/";
const MANIFEST: &str = "fleet/manifest";
/// The cursor tag of `GET /api/agents`.
pub const LIST: &str = "agents";
/// Rows one request reads at most while filtering: a page may then hold fewer rows
/// than asked for, and `next_cursor` resumes the scan.
const MAX_SCAN: usize = 5_000;
const BATCH: usize = 500;
/// The record collections the rows depend on.
const INPUTS: [&str; 5] = [
    "declarations",
    "reviews",
    "guardrails",
    "waivers",
    "break_glass_reviews",
];

fn key(id: &str) -> DocKey {
    DocKey::new(NAMESPACE, DocKind::Governance, id)
}

/// What a projection was derived from: how far each source's chain was verified, and a
/// digest of the records and the hour.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Basis {
    pub watermark: BTreeMap<String, u64>,
    pub inputs: String,
}

/// Whether `mine` has verified at least as far as `theirs` on every source of theirs.
pub fn dominates(mine: &BTreeMap<String, u64>, theirs: &BTreeMap<String, u64>) -> bool {
    theirs.iter().all(|(s, v)| mine.get(s).is_some_and(|m| m >= v))
}

async fn basis<S: DocumentStore, L: AppendLog>(t: &crate::Tower<S, L>) -> Result<Basis, ApiError> {
    let mut inputs = Vec::with_capacity(INPUTS.len() + 1);
    for c in INPUTS {
        inputs.push(t.records.load(c).await?);
    }
    let now = crate::collector::wall_clock();
    inputs.push(json!(now.get(..13).unwrap_or(&now)));
    let watermark = t
        .fleet
        .read()
        .await
        .sources
        .iter()
        .map(|(id, s)| (id.clone(), s.verified_to))
        .collect();
    let inputs = contextos_contract::canonical::sha256_text(&Value::Array(inputs).to_string());
    Ok(Basis { watermark, inputs })
}

/// Writes `body` at `id` unless it is already there. A concurrent writer wins.
async fn put<S: DocumentStore>(store: &S, id: &str, body: &Value) -> Result<(), StoreError> {
    let written = match store.get(&key(id)).await? {
        Some(v) if v.body == *body => return Ok(()),
        Some(v) => store.compare_and_swap(&key(id), v.revision, body).await.map(|_| ()),
        None => store.create(&key(id), body).await.map(|_| ()),
    };
    match written {
        Err(e) if e.is_conflict() => Ok(()),
        other => other,
    }
}

/// Brings the rows up to date with this replica's fleet model when they are stale and
/// this replica is not behind them. Returns whether it wrote them.
pub async fn refresh<S: DocumentStore, L: AppendLog>(t: &crate::Tower<S, L>) -> Result<bool, ApiError> {
    let current = basis(t).await?;
    let store = t.records.store().as_ref();
    let manifest = store
        .get(&key(MANIFEST))
        .await
        .map_err(crate::records::RecordError::from)?;
    let stored: Option<Basis> = manifest
        .as_ref()
        .and_then(|m| serde_json::from_value(m.body["basis"].clone()).ok());
    if let Some(s) = &stored
        && (*s == current || !dominates(&current.watermark, &s.watermark))
    {
        return Ok(false);
    }
    let snap = crate::api::snapshot(t).await?;
    let store_err = |e: StoreError| ApiError::from(crate::records::RecordError::from(e));
    let mut keep = BTreeSet::new();
    for v in &snap.views {
        let row = crate::api::inventory::agent_row(v, &snap.findings);
        let id = format!("{PREFIX}{}", v.key);
        put(store, &id, &json!({"row": row, "sources": v.activity.sources}))
            .await
            .map_err(store_err)?;
        keep.insert(id);
    }
    let mut after = PREFIX.to_owned();
    loop {
        let ids = store
            .list(NAMESPACE, DocKind::Governance, Some(&after), BATCH)
            .await
            .map_err(store_err)?;
        for id in ids.iter().take_while(|id| id.starts_with(PREFIX)) {
            if !keep.contains(id) {
                put(store, id, &json!({"gone": true})).await.map_err(store_err)?;
            }
        }
        match ids.last() {
            Some(id) if ids.len() == BATCH && id.starts_with(PREFIX) => id.clone_into(&mut after),
            _ => break,
        }
    }
    let body = json!({"basis": current, "agents": keep.len(), "at": snap.now});
    let written = match manifest {
        Some(m) => store
            .compare_and_swap(&key(MANIFEST), m.revision, &body)
            .await
            .map(|_| ()),
        None => store.create(&key(MANIFEST), &body).await.map(|_| ()),
    };
    match written {
        Ok(()) => Ok(true),
        // Another replica wrote its projection first; the next refresh compares again.
        Err(e) if e.is_conflict() => Ok(false),
        Err(e) => Err(store_err(e)),
    }
}

/// Agent rows in key order after `after` that `visible` and `keep` let through: at
/// most `limit`, and the cursor to resume from when more may remain.
pub async fn agents<S: DocumentStore, L: AppendLog>(
    t: &crate::Tower<S, L>,
    visible: &Visible,
    keep: &(dyn Fn(&Value) -> bool + Sync),
    after: Option<&str>,
    limit: usize,
) -> Result<(Vec<Value>, Option<String>), ApiError> {
    let store = t.records.store().as_ref();
    let store_err = |e: StoreError| ApiError::from(crate::records::RecordError::from(e));
    let mut cursor = format!("{PREFIX}{}", after.unwrap_or_default());
    let (mut rows, mut scanned) = (Vec::new(), 0usize);
    loop {
        let ids = store
            .list(NAMESPACE, DocKind::Governance, Some(&cursor), BATCH)
            .await
            .map_err(store_err)?;
        let end = ids.len() < BATCH;
        for id in &ids {
            if !id.starts_with(PREFIX) {
                return Ok((rows, None));
            }
            if rows.len() == limit || scanned == MAX_SCAN {
                // More rows may follow: resume after the last one read.
                let last = cursor.strip_prefix(PREFIX).unwrap_or_default();
                return Ok((rows, Some(crate::paging::encode(LIST, last))));
            }
            scanned += 1;
            id.clone_into(&mut cursor);
            let Some(doc) = store.get(&key(id)).await.map_err(store_err)? else {
                continue;
            };
            let sources: BTreeSet<String> = serde_json::from_value(doc.body["sources"].clone()).unwrap_or_default();
            if doc.body["gone"] != true && visible.agent_sources(&sources) && keep(&doc.body["row"]) {
                rows.push(doc.body["row"].clone());
            }
        }
        if end {
            return Ok((rows, None));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_replica_writes_rows_only_from_a_fleet_model_not_behind_them() {
        let w = |pairs: &[(&str, u64)]| pairs.iter().map(|(s, v)| ((*s).to_owned(), *v)).collect();
        assert!(dominates(&w(&[("eu", 5), ("us", 3)]), &w(&[("eu", 5), ("us", 2)])));
        assert!(dominates(&w(&[("eu", 5), ("us", 3)]), &w(&[])));
        assert!(!dominates(&w(&[("eu", 4), ("us", 9)]), &w(&[("eu", 5)])));
        assert!(!dominates(&w(&[("eu", 5)]), &w(&[("eu", 5), ("us", 1)])));
    }
}
