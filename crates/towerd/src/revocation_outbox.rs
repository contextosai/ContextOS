//! The fleet kill switch reaches every runtime, even one that is down when it is used.
//!
//! A revocation or restore goes to every selected runtime in parallel. A runtime that
//! does not confirm (unreachable, timing out, answering with an error) is queued in a
//! durable outbox and retried with backoff until it confirms. Revoking and restoring
//! are idempotent at the runtime, so a retry after a lost answer, or two replicas
//! retrying the same item, changes nothing. A later change for the same kind, target
//! and runtime replaces the queued one, so a restore never lands before a revocation
//! it followed. `GET /api/revocations/pending` lists what has not reached a runtime yet.

use std::sync::Arc;
use std::time::Duration;

use contextos_store::{AppendLog, DocKey, DocKind, DocumentStore};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::Tower;
use crate::records::NAMESPACE;
use crate::source::Source;

/// Queued deliveries kept at most; past it the oldest are dropped with an error log.
pub const MAX_PENDING: usize = 400;
/// How often queued deliveries are retried at most.
const TICK: Duration = Duration::from_secs(5);

fn outbox_key() -> DocKey {
    DocKey::new(NAMESPACE, DocKind::Governance, "revocation_outbox")
}

/// A change that has not reached one runtime yet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pending {
    pub source: String,
    pub revoke: bool,
    pub kind: String,
    pub target: String,
    pub reason: String,
    pub queued_at: String,
    /// `queued_at` in Unix seconds, for the oldest-change gauge (0 on items queued
    /// before it was recorded).
    #[serde(default)]
    pub queued_unix: u64,
    pub attempts: u32,
    /// Unix seconds before which it is not retried.
    pub retry_after: u64,
    pub last_error: String,
}

impl Pending {
    fn same_change(&self, other: &Pending) -> bool {
        self.source == other.source && self.kind == other.kind && self.target == other.target
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Seconds the oldest queued change has waited, 0 when none has a recorded time.
pub fn oldest_age_seconds(pending: &[Pending]) -> u64 {
    let now = unix_now();
    pending
        .iter()
        .filter(|p| p.queued_unix > 0)
        .map(|p| now.saturating_sub(p.queued_unix))
        .max()
        .unwrap_or(0)
}

/// Seconds to wait after `attempts` failures: 5 s doubling to 5 minutes.
fn backoff(attempts: u32) -> u64 {
    (5u64 << attempts.min(6)).min(300)
}

/// Sends a change to every target at once; one result per target, in order.
pub async fn deliver(targets: &[Arc<Source>], revoke: bool, kind: &str, target: &str, reason: &str) -> Vec<Value> {
    let sends = targets.iter().map(|s| {
        let s = s.clone();
        let (kind, target, reason) = (kind.to_owned(), target.to_owned(), reason.to_owned());
        tokio::spawn(async move {
            s.revocation(revoke, &kind, &target, &reason)
                .await
                .map_err(|e| e.to_string())
        })
    });
    let mut results = Vec::with_capacity(targets.len());
    for (s, sent) in targets.iter().zip(futures_join(sends).await) {
        results.push(match sent {
            Ok(Ok(_)) => json!({"source": s.id(), "ok": true}),
            Ok(Err(error)) => json!({"source": s.id(), "ok": false, "error": error}),
            Err(_) => json!({"source": s.id(), "ok": false, "error": "delivery task failed"}),
        });
    }
    results
}

async fn futures_join<T>(
    handles: impl Iterator<Item = tokio::task::JoinHandle<T>>,
) -> Vec<Result<T, tokio::task::JoinError>> {
    let handles: Vec<_> = handles.collect();
    let mut out = Vec::with_capacity(handles.len());
    for handle in handles {
        out.push(handle.await);
    }
    out
}

/// The queued deliveries.
pub async fn pending<S: DocumentStore>(store: &S) -> Result<Vec<Pending>, String> {
    Ok(store
        .get(&outbox_key())
        .await
        .map_err(|e| e.to_string())?
        .and_then(|doc| serde_json::from_value(doc.body["pending"].clone()).ok())
        .unwrap_or_default())
}

/// Applies `change` to the outbox under compare-and-swap.
async fn update<S: DocumentStore>(store: &S, change: impl Fn(&mut Vec<Pending>)) -> Result<(), String> {
    for _ in 0..16 {
        let current = store.get(&outbox_key()).await.map_err(|e| e.to_string())?;
        let mut items: Vec<Pending> = current
            .as_ref()
            .and_then(|doc| serde_json::from_value(doc.body["pending"].clone()).ok())
            .unwrap_or_default();
        change(&mut items);
        if items.len() > MAX_PENDING {
            let dropped = items.len() - MAX_PENDING;
            tracing::error!(
                dropped,
                "revocation outbox is full; dropping the oldest queued deliveries"
            );
            items.drain(..dropped);
        }
        let body = json!({"pending": items});
        let written = match &current {
            Some(doc) => store
                .compare_and_swap(&outbox_key(), doc.revision, &body)
                .await
                .map(|_| ()),
            None => store.create(&outbox_key(), &body).await.map(|_| ()),
        };
        match written {
            Ok(()) => return Ok(()),
            Err(e) if e.is_conflict() => {}
            Err(e) => return Err(e.to_string()),
        }
    }
    Err("the revocation outbox kept changing".into())
}

/// Records the outcome of a change sent to `targets`: deliveries that failed are
/// queued, and any older queued change for the same kind, target and runtime is
/// replaced (or cleared when this one was confirmed). Marks queued results.
pub async fn settle<S: DocumentStore>(
    store: &S,
    results: &mut [Value],
    revoke: bool,
    kind: &str,
    target: &str,
    reason: &str,
    now: &str,
) -> Result<(), String> {
    let outcomes: Vec<Pending> = results
        .iter()
        .map(|r| Pending {
            source: r["source"].as_str().unwrap_or_default().to_owned(),
            revoke,
            kind: kind.to_owned(),
            target: target.to_owned(),
            reason: reason.to_owned(),
            queued_at: now.to_owned(),
            queued_unix: unix_now(),
            attempts: u32::from(r["ok"] != true),
            retry_after: unix_now() + backoff(0),
            last_error: r["error"].as_str().unwrap_or_default().to_owned(),
        })
        .collect();
    update(store, |items| {
        items.retain(|p| !outcomes.iter().any(|o| o.same_change(p)));
        items.extend(outcomes.iter().filter(|o| o.attempts > 0).cloned());
    })
    .await?;
    for r in results.iter_mut().filter(|r| r["ok"] != true) {
        r["queued"] = json!(true);
    }
    Ok(())
}

/// Retries the queued deliveries that are due; returns how many were confirmed.
pub async fn retry_due<S, L>(tower: &Tower<S, L>) -> Result<usize, String>
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let store = tower.records.store();
    let now = unix_now();
    let due: Vec<Pending> = pending(store.as_ref())
        .await?
        .into_iter()
        .filter(|p| p.retry_after <= now)
        .collect();
    let mut confirmed = Vec::new();
    let mut failed = Vec::new();
    for item in due {
        let sent = match tower.sources.get(&item.source) {
            Some(source) => source
                .revocation(item.revoke, &item.kind, &item.target, &item.reason)
                .await
                .map_err(|e| e.to_string()),
            None => Err("the source is no longer configured".into()),
        };
        match sent {
            Ok(_) => confirmed.push(item),
            Err(error) => failed.push((item, error)),
        }
    }
    if confirmed.is_empty() && failed.is_empty() {
        return Ok(0);
    }
    let count = confirmed.len();
    for item in &confirmed {
        tracing::info!(source = %item.source, kind = %item.kind, target = %item.target,
            attempts = item.attempts + 1, "queued kill-switch change reached the runtime");
    }
    update(store.as_ref(), |items| {
        // Only the exact item retried is touched: a newer change queued meanwhile stays.
        items.retain(|p| !confirmed.contains(p));
        for (item, error) in &failed {
            if let Some(p) = items.iter_mut().find(|p| *p == item) {
                p.attempts += 1;
                p.retry_after = unix_now() + backoff(p.attempts);
                p.last_error.clone_from(error);
            }
        }
    })
    .await?;
    Ok(count)
}

/// Retries queued kill-switch deliveries in the background.
pub fn spawn<S, L>(tower: &Arc<Tower<S, L>>)
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let tower = tower.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(TICK);
        loop {
            tick.tick().await;
            if let Err(error) = retry_due(&tower).await {
                tracing::warn!(%error, "could not retry queued kill-switch deliveries");
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use contextos_store::MemoryStore;

    use super::*;

    fn result(source: &str, ok: bool) -> Value {
        if ok {
            json!({"source": source, "ok": true})
        } else {
            json!({"source": source, "ok": false, "error": "connection refused"})
        }
    }

    #[tokio::test]
    async fn failed_deliveries_are_queued_and_later_changes_replace_them() {
        let store = MemoryStore::new();
        let mut results = vec![result("eu", true), result("us", false)];
        settle(
            &store,
            &mut results,
            true,
            "agent",
            "agt_1",
            "INC-1",
            "2026-12-19T00:00:00Z",
        )
        .await
        .unwrap();
        assert_eq!(results[1]["queued"], true);
        assert!(results[0].get("queued").is_none());
        let queued = pending(&store).await.unwrap();
        assert_eq!(queued.len(), 1);
        assert!(queued[0].revoke && queued[0].source == "us");

        // A restore that also fails replaces the queued revocation for that runtime.
        let mut results = vec![result("us", false)];
        settle(
            &store,
            &mut results,
            false,
            "agent",
            "agt_1",
            "fixed",
            "2026-12-19T01:00:00Z",
        )
        .await
        .unwrap();
        let queued = pending(&store).await.unwrap();
        assert_eq!(queued.len(), 1);
        assert!(!queued[0].revoke);

        // A confirmed change clears what was queued for that runtime.
        let mut results = vec![result("us", true)];
        settle(
            &store,
            &mut results,
            true,
            "agent",
            "agt_1",
            "again",
            "2026-12-19T02:00:00Z",
        )
        .await
        .unwrap();
        assert_eq!(pending(&store).await.unwrap(), []);
    }

    #[test]
    fn backoff_doubles_to_five_minutes() {
        assert_eq!(backoff(0), 5);
        assert_eq!(backoff(1), 10);
        assert_eq!(backoff(10), 300);
    }
}
