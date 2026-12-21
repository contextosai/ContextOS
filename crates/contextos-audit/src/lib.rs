//! Tamper-evident audit for ContextOS runtimes: a per-tenant, ed25519-signed hash
//! chain of governed events, typed DecisionRecords and replay packets.

pub mod archive;
pub mod chain;
pub mod decision;
pub mod evaluation_signature;
pub mod incident;
pub mod pack_signature;
pub mod workload_signature;
pub mod workload_window;

pub use chain::{
    AuditEntry, AuditSigner, ChainError, ChainHead, EntrySignature, KeyRing, Link, RemoteSigner, UnsignedLink,
    assemble_entry, link, link_entry, link_unsigned, next_entry, verify_chain, verify_chain_withheld, verify_entry,
    verify_spine,
};
pub use decision::{DecisionDraft, DecisionError, assemble_decision, decision_record_hash, replay_packet};

use std::collections::HashMap;
use std::sync::Arc;

use contextos_contract::canonical::{canonicalize, canonicalize_serialize, sha256_text};
use contextos_contract::types::{DecisionAudit, DecisionRecord};
use contextos_contract::validation::compare_contract_times;
use contextos_store::{AppendLog, AppendRow, StoreError};
use serde_json::Value;

#[derive(Debug, Clone, thiserror::Error)]
pub enum AuditError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Chain(#[from] ChainError),
    #[error("stored audit entry is malformed")]
    Malformed,
    #[error("the audit append was interrupted before its outcome was known")]
    Interrupted,
    #[error("the audit signer failed: {0}")]
    Signing(String),
}

/// Appends signed entries to a tenant's chain in an [`AppendLog`].
#[derive(Debug)]
pub struct AuditWriter<L> {
    log: L,
    signer: AuditSigner,
    tenants: std::sync::Mutex<HashMap<String, Arc<TenantChain>>>,
    /// Key ids this writer's key replaced (see [`AuditWriter::with_retired_kids`]).
    retired: std::collections::HashSet<String>,
    /// Tenants whose chain this writer has already recorded the rotation in.
    rotation_noted: std::sync::Mutex<std::collections::HashSet<String>>,
}

/// One tenant's chain in this process.
///
/// A hash chain is serial by construction, so appends use group commit: each
/// appender queues its encoded entry, and whichever appender holds the chain links
/// everything queued and writes it to the log in one atomic batch. Throughput no
/// longer depends on a lock handoff (and, with PostgreSQL, a round trip) per entry.
/// The chain head is cached and re-read only after another process has appended;
/// the log's sequence check arbitrates between processes. Tenants never wait on
/// each other.
#[derive(Default)]
struct TenantChain {
    queue: std::sync::Mutex<Vec<Pending>>,
    head: tokio::sync::Mutex<Head>,
}

impl std::fmt::Debug for TenantChain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TenantChain").finish_non_exhaustive()
    }
}

/// This process's view of a tenant's chain head.
#[derive(Debug, Clone, Default)]
enum Head {
    /// Not known: read it from the log before linking.
    #[default]
    Unknown,
    /// Known; `None` for an empty chain.
    Known(Option<ChainHead>),
}

struct Pending {
    kind: String,
    emitted_at: String,
    payload_digest: String,
    payload_text: String,
    /// The linkage and the effective `emitted_at` of the committed entry.
    reply: tokio::sync::oneshot::Sender<Result<(Link, String), AuditError>>,
}

/// An entry linked but not yet signed, within one commit.
struct Linked {
    link: UnsignedLink,
    kind: String,
    emitted_at: String,
    digest: String,
    text: String,
}

/// Kind of the entry recording a signing-key rotation (`{from_kid, to_kid}`).
pub const ROTATION_KIND: &str = "signing_key_rotated";

/// Entries one group commit writes at most.
pub const MAX_BATCH: usize = 256;

/// Cross-process append attempts before reporting contention.
pub const MAX_APPEND_ATTEMPTS: u32 = 64;

impl<L: AppendLog> AuditWriter<L> {
    pub fn new(log: L, signer: AuditSigner) -> Self {
        Self {
            log,
            signer,
            tenants: std::sync::Mutex::default(),
            retired: std::collections::HashSet::new(),
            rotation_noted: std::sync::Mutex::default(),
        }
    }

    /// The key ids this writer's signing key replaced. When it first appends to a
    /// tenant chain whose head one of them signed, it records the rotation there
    /// (`signing_key_rotated`), once per tenant. Writers with unrelated keys (or old
    /// replicas during a rolling rotation) record nothing, so entries do not flap.
    #[must_use]
    pub fn with_retired_kids(mut self, kids: impl IntoIterator<Item = String>) -> Self {
        self.retired = kids.into_iter().collect();
        self
    }

    fn slot(&self, tenant_id: &str) -> Arc<TenantChain> {
        let mut tenants = self.tenants.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        tenants.entry(tenant_id.to_owned()).or_default().clone()
    }

    /// Allows embedded gateways to reject a shared governance and runtime signer.
    pub fn verifying_key(&self) -> ed25519_dalek::VerifyingKey {
        self.signer.verifying_key()
    }

    /// Signs a statement that is not an entry (such as an archive manifest) with the
    /// audit key. The statement must carry its own domain prefix.
    pub async fn sign_statement(&self, statement: &str) -> Result<EntrySignature, String> {
        let mut signed = self.signer.sign_batch(&[statement.to_owned()]).await?;
        signed.pop().ok_or_else(|| "the signer returned nothing".to_owned())
    }

    pub fn log(&self) -> &L {
        &self.log
    }

    /// Appends `payload` as the next entry. Concurrent writers never fork the chain:
    /// entries are linked in commit order, and a batch that loses a race with another
    /// process is re-linked on the new head.
    pub async fn append(
        &self,
        tenant_id: &str,
        kind: &str,
        payload: Value,
        emitted_at: &str,
    ) -> Result<AuditEntry, AuditError> {
        let mut entries = self
            .append_all(tenant_id, vec![(kind.to_owned(), payload, emitted_at.to_owned())])
            .await?;
        entries.pop().ok_or(AuditError::Interrupted)
    }

    /// Appends several entries as consecutive chain entries, normally in one batch
    /// (one round trip on a remote log). Returns them in order. If any fails, the
    /// error is returned; entries before it may have been committed.
    pub async fn append_all(
        &self,
        tenant_id: &str,
        items: Vec<(String, Value, String)>,
    ) -> Result<Vec<AuditEntry>, AuditError> {
        let mut prepared = Vec::with_capacity(items.len());
        let mut pending = Vec::with_capacity(items.len());
        for (kind, payload, emitted_at) in items {
            if !contextos_contract::validation::is_contract_timestamp(&emitted_at) {
                return Err(ChainError::Invalid {
                    index: 0,
                    reason: "emitted_at is not a contract timestamp",
                }
                .into());
            }
            // Encode and hash each payload before joining the tenant's queue.
            let payload_text = canonicalize(&payload).map_err(ChainError::from)?;
            let payload_digest = sha256_text(&payload_text);
            let (reply, committed) = tokio::sync::oneshot::channel();
            pending.push(Pending {
                kind: kind.clone(),
                emitted_at,
                payload_digest: payload_digest.clone(),
                payload_text,
                reply,
            });
            prepared.push((kind, payload, payload_digest, committed));
        }
        let Some(mut last) = prepared.pop() else {
            return Ok(Vec::new());
        };
        let chain = self.slot(tenant_id);
        chain
            .queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend(pending);
        // Batches commit in queue order, so once the last entry is committed every
        // earlier one has been answered too.
        let last_outcome = loop {
            tokio::select! {
                biased;
                outcome = &mut last.3 => break outcome,
                mut head = chain.head.lock() => {
                    let batch: Vec<Pending> = {
                        let mut queue = chain.queue.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                        let take = queue.len().min(MAX_BATCH);
                        queue.drain(..take).collect()
                    };
                    if batch.is_empty() {
                        // Another holder already took these entries; the reply is coming.
                        drop(head);
                        break (&mut last.3).await;
                    }
                    self.commit(tenant_id, &mut head, batch).await;
                }
            }
        };
        let mut entries = Vec::with_capacity(prepared.len() + 1);
        for (kind, payload, payload_digest, mut committed) in prepared {
            let (link, emitted_at) = committed.try_recv().map_err(|_| AuditError::Interrupted)??;
            entries.push(assemble_entry(
                link,
                tenant_id,
                &kind,
                &emitted_at,
                payload,
                payload_digest,
            ));
        }
        let (kind, payload, payload_digest, _) = last;
        let (link, emitted_at) = last_outcome.map_err(|_| AuditError::Interrupted)??;
        entries.push(assemble_entry(
            link,
            tenant_id,
            &kind,
            &emitted_at,
            payload,
            payload_digest,
        ));
        Ok(entries)
    }

    /// Links and writes one batch, then answers every appender in it.
    async fn commit(&self, tenant_id: &str, head: &mut Head, batch: Vec<Pending>) {
        let mut failure = AuditError::Store(StoreError::Conflict {
            expected: None,
            actual: None,
        });
        for attempt in 0..MAX_APPEND_ATTEMPTS {
            if attempt > 0 {
                // Another process appended. The first retry just re-reads the head (the
                // cache was stale); repeated losses back off, bounded.
                if attempt > 1 {
                    // Database round trips are sub-millisecond: back off on that scale,
                    // jittered so contending replicas do not retry in lockstep.
                    let jitter = u64::from(
                        std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map_or(0, |d| d.subsec_nanos())
                            % 200,
                    );
                    let micros = (100_u64 << attempt.min(5)) + jitter;
                    tokio::time::sleep(std::time::Duration::from_micros(micros)).await;
                }
                *head = Head::Unknown;
            }
            // A head signed by another key means the signing key was rotated: the chain
            // records the change (signed by the new key) before anything else it signs.
            let mut rotated_from = None;
            if matches!(head, Head::Unknown) {
                match self.read_head(tenant_id).await {
                    Ok(stored) => {
                        let noted = self
                            .rotation_noted
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .contains(tenant_id);
                        rotated_from = stored
                            .as_ref()
                            .map(|(_, kid)| kid.clone())
                            .filter(|kid| !noted && kid != self.signer.kid() && self.retired.contains(kid));
                        *head = Head::Known(stored.map(|(h, _)| h));
                    }
                    Err(error) => {
                        failure = error;
                        break;
                    }
                }
            }
            let mut current = match head {
                Head::Known(known) => known.clone(),
                Head::Unknown => None,
            };
            // Pass 1: link every entry (the rotation record first, if any) without
            // signing. Pass 2: sign all record hashes in one call (one KMS round trip
            // for a remote signer). Pass 3: encode the rows.
            let mut planned: Vec<Linked> = Vec::with_capacity(batch.len() + 1);
            let mut outcomes: Vec<Result<usize, AuditError>> = Vec::with_capacity(batch.len());
            let mut with_rotation = false;
            if let Some(from) = rotated_from {
                let payload = serde_json::json!({"from_kid": from, "to_kid": self.signer.kid()});
                let emitted_at = match (&current, batch.first()) {
                    (Some(h), Some(p))
                        if compare_contract_times(&p.emitted_at, &h.emitted_at) == Some(std::cmp::Ordering::Less) =>
                    {
                        h.emitted_at.clone()
                    }
                    (_, Some(p)) => p.emitted_at.clone(),
                    (Some(h), None) => h.emitted_at.clone(),
                    (None, None) => String::new(),
                };
                if let Ok(text) = canonicalize(&payload) {
                    let digest = sha256_text(&text);
                    if let Ok(link) = link_unsigned(current.as_ref(), tenant_id, ROTATION_KIND, &digest, &emitted_at) {
                        current = Some(ChainHead {
                            sequence: link.sequence,
                            record_hash: link.record_hash.clone(),
                            emitted_at: emitted_at.clone(),
                        });
                        planned.push(Linked {
                            link,
                            kind: ROTATION_KIND.into(),
                            emitted_at,
                            digest,
                            text,
                        });
                        with_rotation = true;
                    }
                }
            }
            for pending in &batch {
                // Appenders read the clock before queueing; an entry never records a
                // time before the entry it follows.
                let emitted_at = match &current {
                    Some(h)
                        if compare_contract_times(&pending.emitted_at, &h.emitted_at)
                            == Some(std::cmp::Ordering::Less) =>
                    {
                        h.emitted_at.clone()
                    }
                    _ => pending.emitted_at.clone(),
                };
                match link_unsigned(
                    current.as_ref(),
                    tenant_id,
                    &pending.kind,
                    &pending.payload_digest,
                    &emitted_at,
                ) {
                    Ok(link) => {
                        current = Some(ChainHead {
                            sequence: link.sequence,
                            record_hash: link.record_hash.clone(),
                            emitted_at: emitted_at.clone(),
                        });
                        outcomes.push(Ok(planned.len()));
                        planned.push(Linked {
                            link,
                            kind: pending.kind.clone(),
                            emitted_at,
                            digest: pending.payload_digest.clone(),
                            text: pending.payload_text.clone(),
                        });
                    }
                    Err(error) => outcomes.push(Err(error.into())),
                }
            }
            let hashes: Vec<String> = planned.iter().map(|l| l.link.record_hash.clone()).collect();
            let signatures = match self.signer.sign_batch(&hashes).await {
                Ok(signatures) => signatures,
                Err(error) => {
                    // Nothing unsigned or mis-signed is ever written.
                    failure = AuditError::Signing(error);
                    *head = Head::Unknown;
                    break;
                }
            };
            let mut rows = Vec::with_capacity(planned.len());
            let mut encode_failed = false;
            let mut links: Vec<Result<(Link, String), AuditError>> = Vec::with_capacity(planned.len());
            for (planned, signature) in planned.into_iter().zip(signatures) {
                let link = planned.link.signed(signature);
                match entry_text(
                    &link,
                    tenant_id,
                    &planned.kind,
                    &planned.emitted_at,
                    &planned.digest,
                    &planned.text,
                ) {
                    Ok(text) => {
                        rows.push(AppendRow {
                            sequence: link.sequence,
                            record_hash: link.record_hash.clone(),
                            text,
                        });
                        links.push(Ok((link, planned.emitted_at)));
                    }
                    Err(error) => {
                        // A later row would skip this sequence: fail the whole batch.
                        failure = error;
                        encode_failed = true;
                        break;
                    }
                }
            }
            if encode_failed {
                *head = Head::Unknown;
                break;
            }
            let linked: Vec<Result<(Link, String), AuditError>> = outcomes
                .into_iter()
                .map(|outcome| outcome.and_then(|i| std::mem::replace(&mut links[i], Err(AuditError::Malformed))))
                .collect();
            // Unknown until the write is confirmed, so an interrupted commit re-reads.
            *head = Head::Unknown;
            match self.log.append_batch(tenant_id, &rows).await {
                Ok(()) => {
                    if with_rotation {
                        self.rotation_noted
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .insert(tenant_id.to_owned());
                    }
                    *head = Head::Known(current);
                    for (pending, outcome) in batch.into_iter().zip(linked) {
                        let _ = pending.reply.send(outcome);
                    }
                    return;
                }
                Err(error) if error.is_conflict() => failure = error.into(),
                Err(error) => {
                    // The batch may or may not have landed; nothing is reported as written.
                    failure = error.into();
                    break;
                }
            }
        }
        for pending in batch {
            let _ = pending.reply.send(Err(failure.clone()));
        }
    }

    /// The stored head and the key id that signed it.
    async fn read_head(&self, tenant_id: &str) -> Result<Option<(ChainHead, String)>, AuditError> {
        match self.log.head(tenant_id).await? {
            Some(row) => {
                let entry: AuditEntry = serde_json::from_value(row.body).map_err(|_| AuditError::Malformed)?;
                if entry.tenant_id != tenant_id {
                    return Err(AuditError::Malformed);
                }
                Ok(Some((ChainHead::from(&entry), entry.signature.kid)))
            }
            None => Ok(None),
        }
    }

    /// Records a DecisionRecord and returns it with its `audit` block filled from
    /// the chain entry. The chained payload is the record without `audit`.
    pub async fn record_decision(
        &self,
        tenant_id: &str,
        mut record: DecisionRecord,
        emitted_at: &str,
    ) -> Result<DecisionRecord, AuditError> {
        record.audit = None;
        let payload = serde_json::to_value(&record).map_err(|_| AuditError::Malformed)?;
        let entry = self.append(tenant_id, "decision_record", payload, emitted_at).await?;
        record.audit = Some(DecisionAudit {
            prev_hash: entry.prev_hash,
            record_hash: Some(entry.record_hash),
            signed_by: Some(entry.signature.kid),
            emitted_at: Some(entry.emitted_at),
        });
        Ok(record)
    }
}

/// The RFC 8785 text of an entry, splicing in the payload's pre-computed canonical
/// text. Keys sort `kind` < `payload` < `payload_digest`, and every string value is
/// JSON-escaped, so `"payload":null` occurs exactly once in the placeholder encoding.
fn entry_text(
    link: &Link,
    tenant_id: &str,
    kind: &str,
    emitted_at: &str,
    payload_digest: &str,
    payload_text: &str,
) -> Result<String, AuditError> {
    let spine = assemble_entry(
        link.clone(),
        tenant_id,
        kind,
        emitted_at,
        Value::Null,
        payload_digest.to_owned(),
    );
    let placeholder = canonicalize_serialize(&spine).map_err(ChainError::from)?;
    let at = placeholder.find("\"payload\":null").ok_or(AuditError::Malformed)?;
    let mut text = String::with_capacity(placeholder.len() + payload_text.len());
    text.push_str(&placeholder[..at + "\"payload\":".len()]);
    text.push_str(payload_text);
    text.push_str(&placeholder[at + "\"payload\":null".len()..]);
    Ok(text)
}

/// Reads and verifies a tenant's whole chain: from genesis, or from the log's anchor
/// once its archived prefix was trimmed (the anchor entry's own hash and signature are
/// checked first). Returns the head's sequence.
pub async fn verify_tenant_chain<L: AppendLog>(log: &L, tenant_id: &str, keys: &KeyRing) -> Result<u64, AuditError> {
    const PAGE: usize = 1_000;
    let mut anchor: Option<AuditEntry> = match log.anchor(tenant_id).await? {
        Some(kept) => {
            let entry: AuditEntry = serde_json::from_value(kept.row.body).map_err(|_| AuditError::Malformed)?;
            if entry.tenant_id != tenant_id
                || entry.sequence != kept.row.sequence
                || entry.record_hash != kept.row.record_hash
            {
                return Err(AuditError::Malformed);
            }
            verify_entry(&entry, keys, 0)?;
            Some(entry)
        }
        None => None,
    };
    let mut from = anchor.as_ref().map_or(1, |a| a.sequence + 1);
    loop {
        let rows = log.range(tenant_id, from, PAGE).await?;
        if rows.is_empty() {
            return Ok(anchor.map_or(0, |a| a.sequence));
        }
        let entries: Vec<AuditEntry> = rows
            .into_iter()
            .map(|row| {
                let entry: AuditEntry = serde_json::from_value(row.body).map_err(|_| AuditError::Malformed)?;
                if entry.tenant_id != tenant_id
                    || entry.sequence != row.sequence
                    || entry.record_hash != row.record_hash
                {
                    return Err(AuditError::Malformed);
                }
                Ok(entry)
            })
            .collect::<Result<_, _>>()?;
        verify_chain(&entries, anchor.as_ref(), keys)?;
        from = entries
            .last()
            .map(|e| e.sequence.checked_add(1).ok_or(AuditError::Malformed))
            .transpose()?
            .unwrap_or(from);
        anchor = entries.into_iter().last();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn spliced_entry_text_is_the_canonical_encoding() {
        let signer = AuditSigner::from_seed("k", [9; 32]);
        let payload = json!({"z": [1, 2.5, "\u{e9}"], "payload": null, "a": {"payload": "x"}});
        let payload_text = canonicalize(&payload).unwrap();
        let digest = sha256_text(&payload_text);
        let kind = "kind \"payload\":null";
        let link = link(None, "tenant", kind, &digest, "2026-10-20T10:00:00Z", &signer).unwrap();
        let text = entry_text(&link, "tenant", kind, "2026-10-20T10:00:00Z", &digest, &payload_text).unwrap();
        let entry = assemble_entry(link, "tenant", kind, "2026-10-20T10:00:00Z", payload, digest);
        assert_eq!(text, canonicalize_serialize(&entry).unwrap());
    }
}
