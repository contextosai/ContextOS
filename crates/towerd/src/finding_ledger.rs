//! Agent findings with a lifecycle: when each opened, whether it got worse, who owns
//! it, and when it cleared.
//!
//! Findings are computed from the fleet, declarations, reviews, guardrails and waivers
//! whenever they are read. Every minute Tower compares them with the `agent_findings`
//! collection and records each change in its signed journal:
//!
//! - `agent_finding_opened`: a finding appeared;
//! - `agent_finding_escalated`: an open finding became more severe;
//! - `agent_finding_reopened`: a cleared finding came back;
//! - `agent_finding_resolved`: an open finding no longer holds (`resolution`
//!   `cleared`), or was waived (`waived`).
//!
//! `POST /api/findings/assign` (operator or risk) records an owner
//! (`agent_finding_assigned`). `GET /api/findings` reports each finding's `status`,
//! `first_seen` and `owner`. Risk alerts (`[[endpoints.alerts]]`) send opened,
//! escalated and reopened findings at or above their severity. Resolved findings are
//! kept for 30 days.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::HeaderMap;
use contextos_store::{AppendLog, DocumentStore};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::Tower;
use crate::api::{ApiResult, Shared, body, caller_any, ok};
use crate::collector::wall_clock;
use crate::governance::{Finding, SEVERITIES};
use crate::records::{RecordError, new_id, object};

pub const COLLECTION: &str = "agent_findings";
const TICK: Duration = Duration::from_secs(60);
/// Findings tracked at most; the oldest resolved ones make room.
pub(crate) const MAX_TRACKED: usize = 2_000;
const KEEP_RESOLVED_DAYS: u64 = 30;

/// One change to record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transition {
    pub id: String,
    pub kind: &'static str,
    /// The status the finding must have for the change to apply (`None`: untracked).
    pub from: Option<String>,
    pub entry: Value,
}

/// Lower is more severe.
fn rank(severity: &str) -> usize {
    SEVERITIES
        .iter()
        .position(|s| *s == severity)
        .unwrap_or(SEVERITIES.len())
}

/// The changes that bring `ledger` in line with `current`.
#[must_use]
pub fn transitions(ledger: &Map<String, Value>, current: &[Finding], now: &str) -> Vec<Transition> {
    let mut out = Vec::new();
    for finding in current {
        let waived = finding.waiver.is_some();
        let tracked = ledger.get(&finding.id);
        let status = tracked.and_then(|t| t["status"].as_str());
        let entry = |status: &str, first_seen: &str| {
            json!({"rule": finding.rule, "severity": finding.severity, "agent": finding.agent, "source": finding.source,
                "title": finding.title, "status": status, "first_seen": first_seen,
                "owner": tracked.map_or(Value::Null, |t| t["owner"].clone())})
        };
        let first_seen = tracked.and_then(|t| t["first_seen"].as_str()).unwrap_or(now).to_owned();
        match (status, waived) {
            (Some("open"), true) => {
                let mut e = entry("resolved", &first_seen);
                e["resolution"] = json!("waived");
                e["resolved_at"] = json!(now);
                out.push(Transition {
                    id: finding.id.clone(),
                    kind: "agent_finding_resolved",
                    from: Some("open".into()),
                    entry: e,
                });
            }
            (_, true) => {}
            (None, false) => out.push(Transition {
                id: finding.id.clone(),
                kind: "agent_finding_opened",
                from: None,
                entry: entry("open", now),
            }),
            (Some("resolved"), false) => out.push(Transition {
                id: finding.id.clone(),
                kind: "agent_finding_reopened",
                from: Some("resolved".into()),
                entry: entry("open", &first_seen),
            }),
            (Some("open"), false) => {
                let before = tracked.and_then(|t| t["severity"].as_str()).unwrap_or("low");
                if rank(finding.severity) < rank(before) {
                    out.push(Transition {
                        id: finding.id.clone(),
                        kind: "agent_finding_escalated",
                        from: Some("open".into()),
                        entry: entry("open", &first_seen),
                    });
                }
            }
            (Some(_), false) => {}
        }
    }
    let present: std::collections::BTreeSet<_> = current.iter().map(|f| &f.id).collect();
    for (id, tracked) in ledger {
        if tracked["status"] == "open" && !present.contains(id) {
            let mut e = tracked.clone();
            e["status"] = json!("resolved");
            e["resolution"] = json!("cleared");
            e["resolved_at"] = json!(now);
            out.push(Transition {
                id: id.clone(),
                kind: "agent_finding_resolved",
                from: Some("open".into()),
                entry: e,
            });
        }
    }
    out
}

/// Removes resolved findings past retention, then the oldest resolved ones while the
/// collection is full.
fn prune(items: &mut Map<String, Value>, now_unix: u64) {
    let cutoff = now_unix.saturating_sub(KEEP_RESOLVED_DAYS * 86_400);
    items.retain(|_, v| {
        v["status"] != "resolved"
            || v["resolved_at"]
                .as_str()
                .and_then(|at| contextos_contract::validation::elapsed_millis("1970-01-01T00:00:00Z", at))
                .map(|ms| ms / 1000)
                .is_none_or(|at| at >= cutoff)
    });
    while items.len() >= MAX_TRACKED {
        let oldest = items
            .iter()
            .filter(|(_, v)| v["status"] == "resolved")
            .min_by(|a, b| a.1["resolved_at"].as_str().cmp(&b.1["resolved_at"].as_str()))
            .map(|(id, _)| id.clone());
        match oldest {
            Some(id) => {
                items.remove(&id);
            }
            None => break,
        }
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

// The signed payload and stored row must describe the same owner. Comparing
// just the status would let a delayed sweep overwrite a concurrent assignment.
async fn record<S: DocumentStore, L: AppendLog>(
    tower: &Tower<S, L>,
    mut change: Transition,
    before: Option<&Value>,
    now: &str,
) -> Result<Value, RecordError> {
    change.entry["version"] = json!(new_id());
    let mut payload = change.entry.clone();
    payload["id"] = json!(change.id);
    payload["category"] = change.entry["rule"].clone();
    tower
        .records
        .change(COLLECTION, change.kind, payload, now, |items| {
            let items = object(items);
            if items.get(&change.id) != before {
                return Err(RecordError::Conflict("the finding changed"));
            }
            if change.from.is_none() {
                prune(items, unix_now());
                if items.len() >= MAX_TRACKED {
                    return Err(RecordError::Conflict("too many open findings are tracked"));
                }
            }
            items.insert(change.id.clone(), change.entry.clone());
            Ok(change.entry.clone())
        })
        .await
}

/// Records every finding change since the last sweep.
pub async fn sweep<S, L>(tower: &Tower<S, L>) -> Result<usize, String>
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let mut ledger = tower.records.load(COLLECTION).await.map_err(|e| e.to_string())?;
    // A cold replica has an empty fleet until its collectors catch up. Absence
    // there cannot clear another replica's findings. Check before the snapshot.
    let complete = crate::ops::readiness::can_clear(tower).await;
    let snapshot = crate::api::snapshot(tower)
        .await
        .map_err(|_| "the fleet snapshot is unavailable".to_owned())?;
    let now = &snapshot.now;
    let mut recorded = 0;
    let changes = transitions(object(&mut ledger), &snapshot.findings, now);
    let mut full = false;
    for change in changes {
        if (!complete && change.entry["resolution"] == "cleared") || (full && change.from.is_none()) {
            continue;
        }
        let before = ledger.get(&change.id);
        match record(tower, change, before, now).await {
            Ok(_) | Err(RecordError::JournalPending) => recorded += 1,
            Err(RecordError::Conflict("the finding changed")) => {}
            Err(RecordError::Conflict("too many open findings are tracked")) => {
                // Still process resolutions so space can be reclaimed on the next pass.
                full = true;
                tracing::warn!("finding ledger at capacity");
            }
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(recorded)
}

/// Sweeps every minute while Tower runs.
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
            if let Err(error) = sweep(&tower).await {
                tracing::warn!(%error, "could not record finding changes");
            }
        }
    });
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Assign {
    id: String,
    owner: String,
    expected_version: Option<String>,
    reason: Option<String>,
}

pub(crate) fn version(row: &Value) -> &str {
    if row.is_null() {
        "pending"
    } else {
        row["version"].as_str().unwrap_or("legacy")
    }
}

/// `POST /api/findings/assign` with `{"id", "owner"}` (operator or risk). Finding ids
/// name agents (`tenant/agent`), so the id is in the body rather than the path.
pub(crate) async fn assign<S, L>(State(t): State<Shared<S, L>>, headers: HeaderMap, bytes: Bytes) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let c = caller_any(&t, &headers, &["operator", "risk"])?;
    let request: Assign = body(&bytes)?;
    let id = request.id;
    let (snap, _) = crate::tenant_scope::snapshot(&t, &c).await?;
    let current = snap
        .findings
        .iter()
        .find(|f| f.id == id && f.waiver.is_none())
        .ok_or(RecordError::NotFound)?;
    let owner = request.owner.trim();
    if owner.is_empty() || owner.len() > 128 || owner.chars().any(char::is_control) {
        return Err(RecordError::Invalid("owner is 1 to 128 bytes without control characters".into()).into());
    }
    if request
        .reason
        .as_ref()
        .is_some_and(|r| r.trim().is_empty() || r.len() > 2048)
    {
        return Err(RecordError::Invalid("reason is 1 to 2048 bytes".into()).into());
    }
    let now = wall_clock();
    let ledger = t.records.load(COLLECTION).await?;
    let before = &ledger[&id];
    if request
        .expected_version
        .as_deref()
        .is_some_and(|v| v != version(before))
    {
        return Err(RecordError::Conflict("the finding changed, refresh it before assigning").into());
    }
    // A newly detected finding need not wait for the minute sweep. Open it
    // through the same outbox first so notification and journal semantics hold.
    let mut one = Map::new();
    if !before.is_null() {
        one.insert(id.clone(), before.clone());
    }
    let mut expected = before.clone();
    if let Some(change) = transitions(&one, std::slice::from_ref(current), &now).pop() {
        expected = record(&t, change, ledger.get(&id), &now).await?;
    }
    let next = new_id();
    let payload = json!({"id": id, "owner": owner, "assigned_by": c.principal_id,
        "previous_owner": expected["owner"], "reason": request.reason, "version": next});
    let entry = t
        .records
        .change(COLLECTION, "agent_finding_assigned", payload, &now, |items| {
            let finding = object(items).get_mut(&id).ok_or(RecordError::NotFound)?;
            if finding != &expected || finding["status"] != "open" {
                return Err(RecordError::Conflict("the finding changed, refresh before assigning"));
            }
            finding["owner"] = json!(owner);
            finding["version"] = json!(next);
            Ok(finding.clone())
        })
        .await?;
    ok(json!({"id": id, "finding": entry}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(id: &str, severity: &'static str, waived: bool) -> Finding {
        Finding {
            id: id.into(),
            rule: "unreviewed_agent".into(),
            severity,
            agent: Some("a".into()),
            source: None,
            title: "t".into(),
            detail: String::new(),
            remediation: String::new(),
            evidence: Value::Null,
            waiver: waived.then(|| json!({"id": "w"})),
        }
    }

    fn apply(ledger: &mut Map<String, Value>, changes: &[Transition]) {
        for t in changes {
            ledger.insert(t.id.clone(), t.entry.clone());
        }
    }

    #[test]
    fn findings_open_escalate_clear_reopen_and_are_waived() {
        let mut ledger = Map::new();
        let opened = transitions(&ledger, &[finding("f1", "medium", false)], "2026-12-19T10:00:00Z");
        assert_eq!(opened[0].kind, "agent_finding_opened");
        apply(&mut ledger, &opened);
        assert_eq!(
            transitions(&ledger, &[finding("f1", "medium", false)], "2026-12-19T10:01:00Z"),
            []
        );

        let escalated = transitions(&ledger, &[finding("f1", "critical", false)], "2026-12-19T10:02:00Z");
        assert_eq!(escalated[0].kind, "agent_finding_escalated");
        assert_eq!(escalated[0].entry["first_seen"], "2026-12-19T10:00:00Z");
        apply(&mut ledger, &escalated);

        let cleared = transitions(&ledger, &[], "2026-12-19T10:03:00Z");
        assert_eq!(
            (cleared[0].kind, &cleared[0].entry["resolution"]),
            ("agent_finding_resolved", &json!("cleared"))
        );
        apply(&mut ledger, &cleared);
        let reopened = transitions(&ledger, &[finding("f1", "critical", false)], "2026-12-19T10:04:00Z");
        assert_eq!(reopened[0].kind, "agent_finding_reopened");
        apply(&mut ledger, &reopened);

        let waived = transitions(&ledger, &[finding("f1", "critical", true)], "2026-12-19T10:05:00Z");
        assert_eq!(waived[0].entry["resolution"], "waived");
        apply(&mut ledger, &waived);
        assert_eq!(
            transitions(&ledger, &[finding("f1", "critical", true)], "2026-12-19T10:06:00Z"),
            []
        );
    }

    #[test]
    fn old_resolved_findings_make_room() {
        let mut items = Map::new();
        items.insert(
            "old".into(),
            json!({"status": "resolved", "resolved_at": "2020-01-01T00:00:00Z"}),
        );
        items.insert("open".into(), json!({"status": "open"}));
        prune(&mut items, unix_now());
        assert!(!items.contains_key("old"));
        assert!(items.contains_key("open"));
    }
}
