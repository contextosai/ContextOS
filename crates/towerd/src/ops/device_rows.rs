//! Enrolled devices, one document each (`device/{id}` in Tower's namespace).
//!
//! Each device row is a journaled record of its own: enrollment, state changes and
//! revocation commit to that one document with their journal entry (see
//! [`crate::records`]), so reports from many devices never contend on a shared
//! document and no fleet size approaches a document's limits. The rows are listed in
//! id order by key prefix, which is what pages `GET /api/endpoints`.
//!
//! Devices used to live in the `endpoints` collection's `devices` map. [`migrate`]
//! copies each into its row and then removes it from the map, once at startup and on
//! every journal-recovery sweep, so a replica still running the older version during
//! a rolling upgrade has the devices it enrolls moved too. Until a device is moved,
//! reads fall back to its legacy entry and a write to it moves it first. Migration is
//! idempotent and safe on several replicas: rows are created only if absent, and a
//! legacy entry is removed only while it still equals what was copied.

use contextos_store::{AppendLog, DocKey, DocKind, DocumentStore};
use serde_json::{Map, Value, json};

use super::endpoints::COLLECTION;
use crate::collector::wall_clock;
use crate::records::{NAMESPACE, RecordError};

/// The id prefix every device row has.
pub(crate) const PREFIX: &str = "device/";
/// Ids read per store listing.
const BATCH: usize = 500;

fn doc_id(id: &str) -> String {
    format!("{PREFIX}{id}")
}

fn key(id: &str) -> DocKey {
    DocKey::new(NAMESPACE, DocKind::Governance, doc_id(id))
}

/// The legacy `devices` map of the registry's items, if any device is still there.
pub(crate) fn legacy(items: &Value) -> Option<&Map<String, Value>> {
    items["devices"].as_object().filter(|m| !m.is_empty())
}

/// A device's record: its row, or its legacy entry while not yet migrated.
pub(crate) async fn get<S: DocumentStore, L: AppendLog>(
    t: &crate::Tower<S, L>,
    id: &str,
) -> Result<Option<Value>, RecordError> {
    if let Some(doc) = t.records.store().get(&key(id)).await? {
        return Ok(Some(doc.body["items"].clone()));
    }
    Ok(t.records.load(COLLECTION).await?["devices"].get(id).cloned())
}

/// Up to `limit` devices with ids after `after`, in id order: rows, and the legacy
/// entries of `items` (the registry's) not yet migrated.
pub(crate) async fn page<S: DocumentStore, L: AppendLog>(
    t: &crate::Tower<S, L>,
    items: &Value,
    after: Option<&str>,
    limit: usize,
) -> Result<Vec<(String, Value)>, RecordError> {
    let store = t.records.store();
    let start = doc_id(after.unwrap_or_default());
    let mut found: std::collections::BTreeMap<String, Value> = legacy(items)
        .into_iter()
        .flatten()
        .filter(|(id, _)| after.is_none_or(|a| id.as_str() > a))
        .map(|(id, d)| (id.clone(), d.clone()))
        .collect();
    let mut cursor = start;
    let mut rows = 0;
    while rows < limit {
        let ids = store
            .list(NAMESPACE, DocKind::Governance, Some(&cursor), BATCH.min(limit - rows))
            .await?;
        let last = ids.len() < BATCH.min(limit - rows);
        for doc in &ids {
            let Some(id) = doc.strip_prefix(PREFIX) else {
                return Ok(first(found, limit));
            };
            if let Some(v) = store.get(&key(id)).await? {
                found.insert(id.to_owned(), v.body["items"].clone());
                rows += 1;
            }
        }
        match ids.last() {
            Some(id) if !last => id.clone_into(&mut cursor),
            _ => break,
        }
    }
    Ok(first(found, limit))
}

fn first(found: std::collections::BTreeMap<String, Value>, limit: usize) -> Vec<(String, Value)> {
    found.into_iter().take(limit).collect()
}

/// Every device as a map of id to record, for fleet-wide views and checks.
pub(crate) async fn all<S: DocumentStore, L: AppendLog>(
    t: &crate::Tower<S, L>,
    items: &Value,
) -> Result<Map<String, Value>, RecordError> {
    let mut out = Map::new();
    let mut after: Option<String> = None;
    loop {
        let page = page(t, items, after.as_deref(), BATCH).await?;
        let done = page.len() < BATCH;
        after = page.last().map(|(id, _)| id.clone());
        out.extend(page);
        if done {
            return Ok(out);
        }
    }
}

/// Changes one device's row by compare-and-swap and journals `kind` with `payload`
/// in the same commit. The change sees the device's record (`null` for a device not
/// enrolled) and may refuse. A device still in the legacy map is migrated first.
pub(crate) async fn change<S: DocumentStore, L: AppendLog, R>(
    t: &crate::Tower<S, L>,
    id: &str,
    kind: &str,
    payload: Value,
    at: &str,
    change: impl FnMut(&mut Value) -> Result<R, RecordError>,
) -> Result<R, RecordError> {
    if t.records.store().get(&key(id)).await?.is_none()
        && t.records.load(COLLECTION).await?["devices"].get(id).is_some()
    {
        migrate(t).await?;
    }
    t.records.change(&doc_id(id), kind, payload, at, change).await
}

/// Moves the devices still in the registry's legacy map into their rows. Returns how
/// many it removed from the map.
pub async fn migrate<S: DocumentStore, L: AppendLog>(t: &crate::Tower<S, L>) -> Result<usize, RecordError> {
    let items = t.records.load(COLLECTION).await?;
    let Some(devices) = legacy(&items) else {
        return Ok(0);
    };
    let store = t.records.store();
    let mut copied = Map::new();
    for (id, record) in devices {
        let key = key(id);
        let written = match store.get(&key).await? {
            None => store
                .create(&key, &json!({"items": record, "seq": 0}))
                .await
                .map(|_| ()),
            // Copied already. A row no new replica has changed yet takes the legacy
            // entry, which an older replica may have changed since; otherwise only a
            // revocation is carried, so it is never lost.
            Some(row) if row.body["items"] == *record => Ok(()),
            Some(row) if row.body["seq"].as_u64().unwrap_or(0) == 0 => store
                .compare_and_swap(&key, row.revision, &json!({"items": record, "seq": 0}))
                .await
                .map(|_| ()),
            Some(mut row) => {
                if record["revoked"].is_object() && !row.body["items"]["revoked"].is_object() {
                    row.body["items"]["revoked"] = record["revoked"].clone();
                    store.compare_and_swap(&key, row.revision, &row.body).await.map(|_| ())
                } else {
                    Ok(())
                }
            }
        };
        match written {
            Ok(()) => {
                copied.insert(id.clone(), record.clone());
            }
            // Another replica is writing this row: the next sweep settles it.
            Err(e) if e.is_conflict() => {}
            Err(e) => return Err(e.into()),
        }
    }
    if copied.is_empty() {
        return Ok(0);
    }
    let journaled = json!({"devices": copied.len()});
    let removed = t
        .records
        .change(
            COLLECTION,
            "endpoint_devices_migrated",
            journaled,
            &wall_clock(),
            |items| {
                let Some(map) = items.get_mut("devices").and_then(Value::as_object_mut) else {
                    return Err(RecordError::Conflict("nothing to migrate"));
                };
                let before = map.len();
                map.retain(|id, d| copied.get(id) != Some(d));
                let removed = before - map.len();
                if map.is_empty()
                    && let Some(o) = items.as_object_mut()
                {
                    o.remove("devices");
                }
                if removed == 0 {
                    return Err(RecordError::Conflict("nothing to migrate"));
                }
                Ok(removed)
            },
        )
        .await;
    match removed {
        Ok(n) => Ok(n),
        Err(RecordError::Conflict("nothing to migrate")) => Ok(0),
        Err(e) => Err(e),
    }
}

/// Journals the device rows' entries left pending by a writer that stopped.
pub async fn recover<S: DocumentStore, L: AppendLog>(t: &crate::Tower<S, L>) -> Result<(), RecordError> {
    let store = t.records.store();
    let mut cursor = PREFIX.to_owned();
    loop {
        let ids = store.list(NAMESPACE, DocKind::Governance, Some(&cursor), BATCH).await?;
        for id in ids.iter().take_while(|id| id.starts_with(PREFIX)) {
            let pending = store
                .get(&DocKey::new(NAMESPACE, DocKind::Governance, id.clone()))
                .await?
                .is_some_and(|d| d.body["pending"].as_array().is_some_and(|p| !p.is_empty()));
            if pending {
                t.records.recover(id).await?;
            }
        }
        match ids.last() {
            Some(id) if ids.len() == BATCH && id.starts_with(PREFIX) => id.clone_into(&mut cursor),
            _ => return Ok(()),
        }
    }
}

/// Runs `f` on the registry's stored `items` with `devices` (read just before, from
/// [`all`]) under `devices`, for checks that need the fleet inside a registry change,
/// and takes them out again so they are never written back into the registry.
pub(crate) fn lend<R>(items: &mut Value, devices: &Value, f: impl FnOnce(&mut Value) -> R) -> R {
    let legacy = items.get_mut("devices").map(Value::take);
    let mut merged = legacy.clone().filter(Value::is_object).unwrap_or_else(|| json!({}));
    for (id, d) in devices.as_object().into_iter().flatten() {
        merged[id] = d.clone();
    }
    crate::records::object(items).insert("devices".into(), merged);
    let out = f(items);
    let o = crate::records::object(items);
    match legacy {
        Some(l) => o.insert("devices".into(), l),
        None => o.remove("devices"),
    };
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lent_devices_are_seen_inside_and_never_written_back() {
        let mut items = json!({"policy": {"digest": "sha256:a"}});
        let seen = lend(&mut items, &json!({"dev_1": {"hostname": "a"}}), |items| {
            items["device_policies"] = json!({"dev_1": "sha256:b"});
            items["devices"]["dev_1"]["hostname"].clone()
        });
        assert_eq!(seen, "a");
        assert_eq!(
            items,
            json!({"policy": {"digest": "sha256:a"}, "device_policies": {"dev_1": "sha256:b"}})
        );
        // A device still in the legacy map stays there; a row read for it wins inside.
        let mut items = json!({"devices": {"dev_1": {"hostname": "old"}, "dev_2": {}}});
        let inside = lend(&mut items, &json!({"dev_1": {"hostname": "new"}}), |i| {
            i["devices"].clone()
        });
        assert_eq!(inside, json!({"dev_1": {"hostname": "new"}, "dev_2": {}}));
        assert_eq!(items, json!({"devices": {"dev_1": {"hostname": "old"}, "dev_2": {}}}));
    }
}
