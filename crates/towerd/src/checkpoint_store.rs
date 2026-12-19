//! Chunked persistence for fleet checkpoints.
//!
//! A fleet snapshot grows with agents, hourly buckets and run summaries, so it does
//! not fit the store's per-document limits. The snapshot is serialized once and
//! saved as text chunks under one of two slots. A manifest document names the active
//! slot, the save that wrote it, the byte length and a SHA-256 digest of the text.
//! A save writes the inactive slot first, then swaps the manifest, so a crash
//! mid-save leaves the previous checkpoint intact.
//!
//! Two replicas saving at once can overwrite each other's chunks. Every chunk
//! carries its save id, and restore refuses a checkpoint whose chunks or digest do
//! not match its manifest, so a race costs one checkpoint and never yields a mixed
//! one. Restore then rebuilds from the pinned anchors, as it does with no checkpoint.

use std::sync::Arc;

use contextos_contract::canonical::sha256_text;
use contextos_store::{DocKey, DocKind, DocumentStore};
use serde_json::{Value, json};

use crate::checkpoint::{FleetSnapshot, SCHEMA_VERSION, anchor_is_pinned, apply_snapshot};
use crate::fleet::Fleet;
use crate::pins::Pins;
use crate::records::NAMESPACE;

/// Largest snapshot Tower persists (256 MiB of serialized text). A larger fleet skips
/// the save with a warning and rebuilds from pinned anchors on restart.
pub const MAX_CHECKPOINT_BYTES: usize = 256 * 1024 * 1024;
/// Text per chunk. JSON escaping at most doubles ASCII text, so a chunk stays inside
/// the store's 1 MiB canonical document limit.
const CHUNK_BYTES: usize = 384 * 1024;
const SLOTS: [&str; 2] = ["a", "b"];

fn manifest_key() -> DocKey {
    DocKey::new(NAMESPACE, DocKind::Governance, "collector_fleet_checkpoint")
}

fn chunk_key(slot: &str, index: usize) -> DocKey {
    DocKey::new(
        NAMESPACE,
        DocKind::Governance,
        format!("collector_fleet_checkpoint/{slot}/{index}"),
    )
}

/// Splits `text` into chunks of at most `size` bytes on character boundaries.
fn chunks(text: &str, size: usize) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        let mut end = size.min(rest.len());
        while !rest.is_char_boundary(end) {
            end -= 1;
        }
        let (head, tail) = rest.split_at(end);
        out.push(head);
        rest = tail;
    }
    out
}

/// Persists and restores checksummed fleet checkpoints in a [`DocumentStore`].
#[derive(Debug)]
pub struct StoreCheckpoints<S> {
    store: Arc<S>,
    chunk_bytes: usize,
}

impl<S: DocumentStore + 'static> StoreCheckpoints<S> {
    pub fn new(store: Arc<S>) -> Self {
        Self {
            store,
            chunk_bytes: CHUNK_BYTES,
        }
    }

    #[cfg(test)]
    fn with_chunk_bytes(store: Arc<S>, chunk_bytes: usize) -> Self {
        Self { store, chunk_bytes }
    }

    /// Saves `fleet` as a checksummed checkpoint.
    pub async fn save(&self, fleet: &Fleet) -> Result<bool, String> {
        self.save_snapshot(crate::checkpoint::capture(fleet)).await
    }

    /// Saves a pre-captured `snapshot` so callers do not hold `fleet.read()` across I/O.
    /// Returns `false` when the save was skipped: the snapshot is over
    /// [`MAX_CHECKPOINT_BYTES`], or another replica swapped the manifest first.
    pub(crate) async fn save_snapshot(&self, snapshot: FleetSnapshot) -> Result<bool, String> {
        let revision = snapshot.revision;
        let text = serde_json::to_string(&snapshot).map_err(|e| e.to_string())?;
        if text.len() > MAX_CHECKPOINT_BYTES {
            tracing::warn!(bytes = text.len(), "fleet checkpoint exceeds size cap; skipping save");
            return Ok(false);
        }
        let current = self.store.get(&manifest_key()).await.map_err(|e| e.to_string())?;
        let active = current
            .as_ref()
            .filter(|c| c.body["schema_version"].as_u64() == Some(u64::from(SCHEMA_VERSION)));
        if active.is_some_and(|c| c.body["revision"].as_u64().is_some_and(|r| r >= revision)) {
            return Ok(true);
        }
        let slot = match active.and_then(|c| c.body["slot"].as_str()) {
            Some("a") => SLOTS[1],
            _ => SLOTS[0],
        };
        let save_id = uuid::Uuid::now_v7().simple().to_string();
        let parts = chunks(&text, self.chunk_bytes);
        for (index, part) in parts.iter().enumerate() {
            let body = json!({"save_id": save_id, "index": index, "text": part});
            self.put(&chunk_key(slot, index), &body).await?;
        }
        let manifest = json!({
            "schema_version": SCHEMA_VERSION,
            "revision": revision,
            "slot": slot,
            "save_id": save_id,
            "chunks": parts.len(),
            "bytes": text.len(),
            "digest": sha256_text(&text),
        });
        let written = match &current {
            Some(c) => self
                .store
                .compare_and_swap(&manifest_key(), c.revision, &manifest)
                .await
                .map(|_| ()),
            None => self.store.create(&manifest_key(), &manifest).await.map(|_| ()),
        };
        match written {
            Ok(()) => Ok(true),
            Err(e) if e.is_conflict() => Ok(false),
            Err(e) => Err(e.to_string()),
        }
    }

    /// Creates or replaces one chunk document.
    async fn put(&self, key: &DocKey, body: &Value) -> Result<(), String> {
        for _ in 0..4 {
            let written = match self.store.get(key).await.map_err(|e| e.to_string())? {
                Some(c) => self.store.compare_and_swap(key, c.revision, body).await.map(|_| ()),
                None => self.store.create(key, body).await.map(|_| ()),
            };
            match written {
                Ok(()) => return Ok(()),
                Err(e) if e.is_conflict() => {}
                Err(e) => return Err(e.to_string()),
            }
        }
        Err("checkpoint chunk kept changing during the save".into())
    }

    /// Reads the active checkpoint text, or `None` if it is missing, from another
    /// schema, incomplete, mixed between saves or fails its digest.
    async fn read_text(&self) -> Result<Option<String>, String> {
        let Some(doc) = self.store.get(&manifest_key()).await.map_err(|e| e.to_string())? else {
            return Ok(None);
        };
        let m = &doc.body;
        if m["schema_version"].as_u64() != Some(u64::from(SCHEMA_VERSION)) {
            return Ok(None);
        }
        let (Some(slot), Some(save_id), Some(count), Some(bytes), Some(digest)) = (
            m["slot"].as_str().filter(|s| SLOTS.contains(s)),
            m["save_id"].as_str(),
            m["chunks"].as_u64().and_then(|n| usize::try_from(n).ok()),
            m["bytes"].as_u64().and_then(|n| usize::try_from(n).ok()),
            m["digest"].as_str(),
        ) else {
            return Ok(None);
        };
        if count > MAX_CHECKPOINT_BYTES.div_ceil(self.chunk_bytes) || bytes > MAX_CHECKPOINT_BYTES {
            return Ok(None);
        }
        let mut text = String::with_capacity(bytes);
        for index in 0..count {
            let Some(chunk) = self
                .store
                .get(&chunk_key(slot, index))
                .await
                .map_err(|e| e.to_string())?
            else {
                return Ok(None);
            };
            let c = &chunk.body;
            let (Some(id), Some(at), Some(part)) = (c["save_id"].as_str(), c["index"].as_u64(), c["text"].as_str())
            else {
                return Ok(None);
            };
            if id != save_id || at != index as u64 || text.len() + part.len() > bytes {
                tracing::warn!("discarding fleet checkpoint whose chunks belong to another save");
                return Ok(None);
            }
            text.push_str(part);
        }
        if text.len() != bytes || sha256_text(&text) != digest {
            tracing::warn!("discarding fleet checkpoint with mismatched digest");
            return Ok(None);
        }
        Ok(Some(text))
    }

    /// Restores the last valid checkpoint into `fleet`, verifying its digest and
    /// checking every checkpointed anchor against `pins`. Returns how many sources
    /// had verified anchors restored, or `0` if no valid checkpoint could be restored.
    pub async fn restore(&self, fleet: &mut Fleet, pins: &dyn Pins) -> Result<usize, String> {
        let Some(text) = self.read_text().await? else {
            return Ok(0);
        };
        let Ok(snap) = serde_json::from_str::<FleetSnapshot>(&text) else {
            tracing::warn!("discarding unreadable fleet checkpoint");
            return Ok(0);
        };
        for src in snap.sources() {
            let Some(anchor) = src.anchor() else {
                continue;
            };
            if !anchor_is_pinned(anchor, pins.get(src.id()).await?.as_ref()) {
                tracing::warn!(source = %src.id(), "checkpoint anchor is not covered by its pin; rebuilding from genesis");
                return Ok(0);
            }
        }
        let restored_sources = snap.sources().iter().filter(|s| s.anchor().is_some()).count();
        let known: Vec<String> = fleet.sources.keys().cloned().collect();
        apply_snapshot(fleet, snap);
        // Sources configured now but absent from the checkpoint start from genesis.
        for id in known {
            fleet.source(&id);
        }
        Ok(restored_sources)
    }
}

#[cfg(test)]
#[path = "checkpoint_store_tests.rs"]
mod tests;
