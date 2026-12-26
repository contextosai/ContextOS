//! Health events: what changed on a device between two of its reports.
//!
//! Tower compares each accepted report with the one before and journals what an
//! operator acts on:
//!
//! | Event | When |
//! |---|---|
//! | `configuration_applied` | the device applied a policy bundle it did not have |
//! | `drift_detected` | an agent hooked at the last report is now `degraded` or `not_installed`, or the endpoint found and repaired the gap itself |
//! | `repair_succeeded` / `repair_failed` | the endpoint reinstalled lost hooks (`[fleet] repair_hooks`), and whether they came back |
//! | `protection_restored` | a drifted agent is hooked again without an endpoint repair |
//! | `health_degraded` / `health_recovered` | health checks or profile guarantees started or stopped failing |
//! | `protection_paused` / `protection_resumed` | a developer paused enforcement (`[pause]`), with `until`, `reason` and `by`; or the pause ended |
//!
//! Events go to the fleet's journal (`tower:endpoint-events`) and the device's
//! (`tower:endpoint-events:device:{id}`), signed and hash-chained like every
//! Tower journal. They are appended before the report is stored, so a report that
//! fails to store and is sent again can repeat events, never lose them.
//!
//! | Route | Role | Answer |
//! |---|---|---|
//! | `GET /api/endpoints/events` | viewer | `?device=&event=&before=&limit=` (≤200): events newest first, `next_before` |

use std::collections::BTreeSet;

use axum::Router;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::get;
use contextos_endpoint::coverage::Status;
use contextos_endpoint::drift::hooked;
use contextos_endpoint::fleet::Report;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::api::{ApiError, ApiResult, Shared, caller, ok};
use contextos_store::{AppendLog, DocumentStore};

pub(crate) const ALL: &str = "tower:endpoint-events";
const KIND: &str = "endpoint_health_event";
const STEP: u64 = 200;
const MAX_SCAN: u64 = 2_000;

pub(crate) fn device_log(id: &str) -> String {
    format!("tower:endpoint-events:device:{id}")
}

pub(super) fn routes<S, L>() -> Router<Shared<S, L>>
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    Router::new().route("/api/endpoints/events", get(list::<S, L>))
}

fn lost(s: Status) -> bool {
    matches!(s, Status::Degraded | Status::NotInstalled)
}

fn strings(v: &Value) -> BTreeSet<String> {
    v.as_array()
        .map(|a| a.iter().filter_map(|s| s.as_str().map(str::to_owned)).collect())
        .unwrap_or_default()
}

/// The events between the stored `previous` record (`{report, drifted}`) and `r`,
/// and the agents still drifted afterwards.
pub(crate) fn between(previous: Option<&Value>, r: &Report) -> (Vec<Value>, Vec<String>) {
    let mut out = Vec::new();
    let before = previous.map(|p| &p["report"]);
    let mut drifted = previous.map(|p| strings(&p["drifted"])).unwrap_or_default();
    let status_before = |agent: &str| -> Option<Status> {
        before?["integrations"]
            .as_array()?
            .iter()
            .find(|i| i["agent"] == agent)
            .and_then(|i| serde_json::from_value(i["status"].clone()).ok())
    };
    if let Some(applied) = &r.policy.bundle_digest
        && before.is_none_or(|b| b["policy"]["bundle_digest"].as_str() != Some(applied))
    {
        out.push(json!({"event": "configuration_applied", "bundle": applied,
            "policy_digest": r.policy.policy_digest, "mode": r.policy.mode}));
    }
    for repair in &r.repairs {
        out.push(
            json!({"event": "drift_detected", "agent": repair.agent, "from": repair.from,
            "to": "not_installed", "detected_by": "endpoint"}),
        );
        let event = if repair.succeeded() {
            "repair_succeeded"
        } else {
            "repair_failed"
        };
        out.push(json!({"event": event, "agent": repair.agent, "status": repair.to}));
        if repair.succeeded() {
            drifted.remove(&repair.agent);
        } else {
            drifted.insert(repair.agent.clone());
        }
    }
    for i in &r.integrations {
        if r.repairs.iter().any(|x| x.agent == i.agent) {
            continue;
        }
        let was = status_before(&i.agent);
        if lost(i.status) && was.is_some_and(|w| hooked(w) && !lost(w)) {
            out.push(
                json!({"event": "drift_detected", "agent": i.agent, "from": was, "to": i.status,
                "detected_by": "tower"}),
            );
            drifted.insert(i.agent.clone());
        } else if !lost(i.status) && hooked(i.status) && drifted.remove(&i.agent) {
            out.push(json!({"event": "protection_restored", "agent": i.agent, "status": i.status}));
        }
    }
    let paused_before = before.is_some_and(|b| b["paused"].is_object());
    match &r.paused {
        Some(p) if !paused_before || before.is_some_and(|b| b["paused"]["at"].as_u64() != Some(p.at)) => {
            out.push(json!({"event": "protection_paused", "until": p.until, "reason": p.reason, "by": p.by}));
        }
        None if paused_before => out.push(json!({"event": "protection_resumed"})),
        _ => {}
    }
    let health_before = before.map(|b| strings(&b["health_failed"])).unwrap_or_default();
    let guarantees_before = before.map(|b| strings(&b["degraded"])).unwrap_or_default();
    let health: BTreeSet<String> = r.health_failed.iter().cloned().collect();
    let guarantees: BTreeSet<String> = r.degraded.iter().cloned().collect();
    let started: Vec<&String> = health.difference(&health_before).collect();
    let broke: Vec<&String> = guarantees.difference(&guarantees_before).collect();
    if !started.is_empty() || !broke.is_empty() {
        out.push(json!({"event": "health_degraded", "checks": started, "guarantees": broke}));
    }
    let stopped: Vec<&String> = health_before.difference(&health).collect();
    let kept: Vec<&String> = guarantees_before.difference(&guarantees).collect();
    if !stopped.is_empty() || !kept.is_empty() {
        out.push(json!({"event": "health_recovered", "checks": stopped, "guarantees": kept}));
    }
    (out, drifted.into_iter().collect())
}

/// Journals `events` for a device in the fleet's and the device's journals.
pub(crate) async fn record<S: DocumentStore, L: AppendLog>(
    t: &crate::Tower<S, L>,
    device_id: &str,
    hostname: &Value,
    events: Vec<Value>,
    emitted_at: &str,
) -> Result<(), ApiError> {
    if events.is_empty() {
        return Ok(());
    }
    let rows: Vec<(String, Value, String)> = events
        .into_iter()
        .map(|mut e| {
            e["device_id"] = json!(device_id);
            e["hostname"] = hostname.clone();
            (KIND.to_owned(), e, emitted_at.to_owned())
        })
        .collect();
    let journal = t.records.journal();
    let unavailable = |_| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            "The event log is unavailable.",
        )
    };
    journal
        .append_all(&device_log(device_id), rows.clone())
        .await
        .map_err(unavailable)?;
    journal.append_all(ALL, rows).await.map_err(unavailable)?;
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EventsQuery {
    device: Option<String>,
    event: Option<String>,
    before: Option<u64>,
    limit: Option<usize>,
}

async fn list<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    Query(q): Query<EventsQuery>,
) -> ApiResult {
    caller(&t, &headers, "viewer")?;
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let tenant = q
        .device
        .as_deref()
        .filter(|d| !d.is_empty())
        .map_or_else(|| ALL.to_owned(), device_log);
    let want = q.event.as_deref().filter(|e| !e.is_empty());
    let log = t.records.journal().log();
    let unavailable = |_| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            "The event log is unavailable.",
        )
    };
    let head = log.head(&tenant).await.map_err(unavailable)?.map_or(0, |r| r.sequence);
    let mut upper = q.before.unwrap_or(head + 1).min(head + 1);
    let (mut events, mut scanned) = (Vec::new(), 0u64);
    while upper > 1 && events.len() < limit && scanned < MAX_SCAN {
        let from = upper.saturating_sub(STEP).max(1);
        let rows = log
            .range(&tenant, from, usize::try_from(upper - from).unwrap_or(200))
            .await
            .map_err(unavailable)?;
        if rows.is_empty() {
            break;
        }
        for row in rows.iter().rev() {
            scanned += 1;
            upper = row.sequence;
            let mut e = row.body["payload"].clone();
            if row.body["kind"] != KIND || want.is_some_and(|w| e["event"] != w) {
                continue;
            }
            e["log_sequence"] = json!(row.sequence);
            e["at"] = row.body["emitted_at"].clone();
            events.push(e);
            if events.len() >= limit {
                break;
            }
        }
    }
    let next_before = (upper > 1).then_some(upper);
    ok(json!({"events": events, "next_before": next_before, "scanned": scanned}))
}

#[cfg(test)]
mod tests {
    use contextos_endpoint::drift::RepairReport;
    use contextos_endpoint::fleet::{IntegrationReport, PolicyReport};

    use super::*;

    fn report(statuses: &[(&str, Status)], bundle: Option<&str>, health: &[&str]) -> Report {
        Report {
            device_id: "dev_1".into(),
            sequence: 1,
            sent_at: 0,
            version: "0.1.0".into(),
            policy: PolicyReport {
                state: "active".into(),
                mode: contextos_endpoint::policy::Mode::Enforce,
                policy_digest: "sha256:p".into(),
                bundle_digest: bundle.map(Into::into),
                valid_until: None,
                error: None,
            },
            integrations: statuses
                .iter()
                .map(|(a, s)| IntegrationReport {
                    agent: (*a).into(),
                    status: *s,
                })
                .collect(),
            holds: 0,
            authorizations: 0,
            profile: contextos_endpoint::policy::Profile::default(),
            degraded: Vec::new(),
            unverified: Vec::new(),
            health_failed: health.iter().map(|s| (*s).to_owned()).collect(),
            repairs: Vec::new(),
            mcp_servers: Vec::new(),
            resources: None,
            paused: None,
            plugins: Vec::new(),
            skills: Vec::new(),
        }
    }

    fn stored(r: &Report, drifted: &[String]) -> Value {
        json!({"report": r, "drifted": drifted})
    }

    fn names(events: &[Value]) -> Vec<&str> {
        events.iter().map(|e| e["event"].as_str().unwrap()).collect()
    }

    #[test]
    fn drift_is_detected_and_restored_once() {
        let first = report(&[("claude-code", Status::PartiallyProtected)], Some("sha256:b1"), &[]);
        let (events, drifted) = between(None, &first);
        assert_eq!(names(&events), ["configuration_applied"]);
        let gone = report(
            &[("claude-code", Status::NotInstalled)],
            Some("sha256:b1"),
            &["state_integrity"],
        );
        let (events, drifted) = between(Some(&stored(&first, &drifted)), &gone);
        assert_eq!(names(&events), ["drift_detected", "health_degraded"]);
        assert_eq!(events[0]["detected_by"], "tower");
        assert_eq!(drifted, ["claude-code"]);
        // Still gone: nothing new.
        let (events, drifted) = between(Some(&stored(&gone, &drifted)), &gone);
        assert_eq!(names(&events), Vec::<&str>::new());
        let back = report(&[("claude-code", Status::PartiallyProtected)], Some("sha256:b2"), &[]);
        let (events, drifted) = between(Some(&stored(&gone, &drifted)), &back);
        assert_eq!(
            names(&events),
            ["configuration_applied", "protection_restored", "health_recovered"]
        );
        assert_eq!(drifted.len(), 0);
    }

    #[test]
    fn a_first_install_is_not_a_restoration_and_endpoint_repairs_are_reported() {
        let none = report(&[("codex", Status::NotInstalled)], None, &[]);
        let (events, drifted) = between(None, &none);
        assert_eq!(events.len(), 0);
        let installed = report(&[("codex", Status::PartiallyProtected)], None, &[]);
        let (events, drifted) = between(Some(&stored(&none, &drifted)), &installed);
        assert_eq!(events.len(), 0);
        let mut repaired = installed.clone();
        repaired.repairs = vec![RepairReport {
            agent: "codex".into(),
            from: Status::PartiallyProtected,
            to: Status::PartiallyProtected,
        }];
        let (events, _) = between(Some(&stored(&installed, &drifted)), &repaired);
        assert_eq!(names(&events), ["drift_detected", "repair_succeeded"]);
        assert_eq!(events[0]["detected_by"], "endpoint");
        let mut failed = report(&[("codex", Status::NotInstalled)], None, &[]);
        failed.repairs = vec![RepairReport {
            agent: "codex".into(),
            from: Status::PartiallyProtected,
            to: Status::NotInstalled,
        }];
        let (events, drifted) = between(Some(&stored(&installed, &[])), &failed);
        assert_eq!(names(&events), ["drift_detected", "repair_failed"]);
        assert_eq!(drifted, ["codex"]);
    }

    #[test]
    fn a_pause_and_its_end_are_events_once() {
        let plain = report(&[("codex", Status::PartiallyProtected)], None, &[]);
        let mut paused = plain.clone();
        paused.paused = Some(contextos_endpoint::pause::Pause {
            at: 100,
            until: 1900,
            reason: "debugging the build".into(),
            by: "ana".into(),
            kid: None,
            signature: None,
        });
        let (events, drifted) = between(Some(&stored(&plain, &[])), &paused);
        assert_eq!(names(&events), ["protection_paused"]);
        assert_eq!(events[0]["by"], "ana");
        let (events, drifted) = between(Some(&stored(&paused, &drifted)), &paused);
        assert_eq!(events.len(), 0);
        let (events, _) = between(Some(&stored(&paused, &drifted)), &plain);
        assert_eq!(names(&events), ["protection_resumed"]);
    }
}
