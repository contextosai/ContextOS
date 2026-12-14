//! Coding-agent risk findings: refused, flagged and workaround activity grouped per
//! device, session and category, with severity, an evidence timeline, a suggested
//! policy change, a status history and an optional AI-drafted analysis.
//!
//! Activity ingest opens or updates findings (see [`ingest`]). Each finding is a
//! status document (`endpoint-finding/{id}`), at most [`MAX_EVIDENCE`] events of
//! evidence; the `endpoint-findings` collection indexes them, and every change an
//! operator acts on is journaled there: `endpoint_finding_opened` (with its
//! severity), `endpoint_finding_escalated`, `endpoint_finding_reopened` and
//! `endpoint_finding_status`. An analysis is a draft for a person; it changes nothing.
//!
//! | Route | Role | Answer |
//! |---|---|---|
//! | `GET /api/endpoints/findings` | viewer | `?status=&severity=&category=&device=&limit=` (≤500): findings newest first, and per category the counts and affected devices |
//! | `GET /api/endpoints/findings/{id}` | viewer | the finding; `?format=markdown` its report |
//! | `POST /api/endpoints/findings/{id}/status` | operator | `{status: open\|acknowledged\|resolved\|false_positive, note}` |
//! | `POST /api/endpoints/findings/{id}/analysis` | viewer | an AI draft of what happened and what to change (intelligence on) |

use std::collections::BTreeMap;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use contextos_endpoint::activity::ActivityEvent;
use contextos_store::{AppendLog, DocumentStore};
use serde::Deserialize;
use serde_json::{Value, json};

use super::endpoint_findings_rules::{SEVERITIES, classify, markdown, suggestion, title};
use crate::api::{ApiError, ApiResult, Shared, body, caller, ok};
use crate::collector::wall_clock;
use crate::records::{RecordError, object};

const COLLECTION: &str = "endpoint-findings";
pub(crate) const MAX_EVIDENCE: usize = 50;
const ATTEMPTS: usize = 16;
const STATUSES: [&str; 4] = ["open", "acknowledged", "resolved", "false_positive"];

pub(super) fn routes<S, L>() -> Router<Shared<S, L>>
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    Router::new()
        .route("/api/endpoints/findings", get(list::<S, L>))
        .route("/api/endpoints/findings/{id}", get(one::<S, L>))
        .route("/api/endpoints/findings/{id}/status", post(set_status::<S, L>))
        .route("/api/endpoints/findings/{id}/analysis", post(analysis::<S, L>))
}

fn finding_id(device: &str, session: &str, category: &str) -> String {
    let digest = contextos_contract::canonical::sha256_text(&format!("{device}\n{session}\n{category}"));
    let hex = digest.trim_start_matches("sha256:");
    format!("ef_{}", &hex[..16])
}

fn doc_id(id: &str) -> String {
    format!("endpoint-finding/{id}")
}

fn rank(severity: &Value) -> usize {
    SEVERITIES.iter().position(|s| severity == s).unwrap_or(0)
}

fn evidence(e: &ActivityEvent) -> Value {
    json!({"at": e.at, "seq": e.seq, "kind": e.kind, "tool": e.tool, "status": e.status, "enforced": e.enforced,
        "reasons": e.reasons, "operations": e.operations, "risk": e.risk, "preview": e.preview})
}

/// Opens or updates the findings a batch of fresh activity implies.
pub(crate) async fn ingest<S: DocumentStore, L: AppendLog>(
    t: &crate::Tower<S, L>,
    device_id: &str,
    hostname: &Value,
    events: &[&ActivityEvent],
) -> Result<(), ApiError> {
    let mut groups: BTreeMap<String, (&'static str, usize, Vec<&ActivityEvent>)> = BTreeMap::new();
    for e in events {
        if let Some((category, rank)) = classify(e) {
            let g = groups
                .entry(finding_id(device_id, &e.session_id, category))
                .or_insert((category, 0, Vec::new()));
            g.1 = g.1.max(rank);
            g.2.push(e);
        }
    }
    for (id, (category, severity, found)) in groups {
        upsert(t, &id, device_id, hostname, category, severity, &found).await?;
    }
    Ok(())
}

async fn upsert<S: DocumentStore, L: AppendLog>(
    t: &crate::Tower<S, L>,
    id: &str,
    device_id: &str,
    hostname: &Value,
    category: &str,
    severity: usize,
    found: &[&ActivityEvent],
) -> Result<(), ApiError> {
    let now = wall_clock();
    for _ in 0..ATTEMPTS {
        let current = t.records.status(&doc_id(id)).await?;
        let (revision, mut f) = if let Some((rev, body)) = current {
            (Some(rev), body)
        } else {
            {
                let first = found[0];
                let f = json!({"id": id, "category": category, "severity": SEVERITIES[severity], "status": "open",
                    "title": title(category, &first.agent, hostname.as_str().unwrap_or("unknown device")),
                    "device_id": device_id, "hostname": hostname, "session_id": first.session_id,
                    "agent": first.agent, "first_at": now, "last_at": now, "count": 0, "evidence": [],
                    "codes": [], "history": [{"at": now, "by": "tower", "from": null, "to": "open"}]});
                (None, f)
            }
        };
        let before = (f["status"].clone(), rank(&f["severity"]));
        let evidence_list = f["evidence"].as_array_mut().map(std::mem::take).unwrap_or_default();
        let mut list = evidence_list;
        list.extend(found.iter().map(|e| evidence(e)));
        let drop = list.len().saturating_sub(MAX_EVIDENCE);
        list.drain(..drop);
        f["evidence"] = json!(list);
        f["count"] = json!(f["count"].as_u64().unwrap_or(0) + found.len() as u64);
        f["last_at"] = json!(now);
        let mut codes: Vec<String> = serde_json::from_value(f["codes"].clone()).unwrap_or_default();
        for e in found {
            for r in &e.reasons {
                if !codes.contains(r) && codes.len() < 32 {
                    codes.push(r.clone());
                }
            }
        }
        let shadow = found.iter().any(|e| e.enforced == Some(false));
        f["suggested_policy"] = suggestion(
            category,
            &codes,
            shadow
                || f["suggested_policy"]["toml"]
                    .as_str()
                    .is_some_and(|t| t.starts_with("mode =")),
        );
        f["codes"] = json!(codes);
        let escalated = severity > before.1 && revision.is_some();
        if escalated {
            f["severity"] = json!(SEVERITIES[severity]);
        }
        let reopened = before.0 == "resolved";
        if reopened {
            f["status"] = json!("open");
            if let Some(h) = f["history"].as_array_mut() {
                h.push(json!({"at": now, "by": "tower", "from": "resolved", "to": "open", "note": "new activity"}));
            }
        }
        match t.records.set_status(&doc_id(id), revision, &f).await {
            Ok(()) => {}
            Err(RecordError::Conflict(_)) => continue,
            Err(e) => return Err(e.into()),
        }
        let kind = match (revision.is_none(), escalated, reopened) {
            (true, _, _) => Some("endpoint_finding_opened"),
            (_, _, true) => Some("endpoint_finding_reopened"),
            (_, true, _) => Some("endpoint_finding_escalated"),
            _ => None,
        };
        if let Some(kind) = kind {
            index(t, kind, &f).await?;
        }
        return Ok(());
    }
    Err(ApiError::new(
        StatusCode::CONFLICT,
        "busy",
        "The finding changed concurrently; the batch can be sent again.",
    ))
}

/// Records a finding's indexed fields in the collection, journaled as `kind`.
async fn index<S: DocumentStore, L: AppendLog>(t: &crate::Tower<S, L>, kind: &str, f: &Value) -> Result<(), ApiError> {
    let row = json!({"id": f["id"], "category": f["category"], "severity": f["severity"], "status": f["status"],
        "title": f["title"], "device_id": f["device_id"], "hostname": f["hostname"], "session_id": f["session_id"],
        "agent": f["agent"], "first_at": f["first_at"]});
    let id = f["id"].as_str().unwrap_or_default().to_owned();
    let now = wall_clock();
    t.records
        .change(COLLECTION, kind, row.clone(), &now, |items| {
            object(items).insert(id.clone(), row.clone());
            Ok(())
        })
        .await?;
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListQuery {
    status: Option<String>,
    severity: Option<String>,
    category: Option<String>,
    device: Option<String>,
    limit: Option<usize>,
}

async fn list<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    Query(q): Query<ListQuery>,
) -> ApiResult {
    caller(&t, &headers, "viewer")?;
    let items = t.records.load(COLLECTION).await?;
    let all: Vec<&Value> = items.as_object().map(|m| m.values().collect()).unwrap_or_default();
    let want = |v: &Value, f: &Option<String>| f.as_deref().filter(|s| !s.is_empty()).is_none_or(|s| v == s);
    let mut rows: Vec<&Value> = all
        .iter()
        .copied()
        .filter(|r| want(&r["status"], &q.status) && want(&r["severity"], &q.severity))
        .filter(|r| want(&r["category"], &q.category) && want(&r["device_id"], &q.device))
        .collect();
    rows.sort_by(|a, b| b["first_at"].as_str().cmp(&a["first_at"].as_str()));
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let mut out = Vec::new();
    for r in rows.iter().take(limit) {
        let mut row = (*r).clone();
        if let Some((_, f)) = t.records.status(&doc_id(r["id"].as_str().unwrap_or_default())).await? {
            row["count"] = f["count"].clone();
            row["last_at"] = f["last_at"].clone();
            row["status"] = f["status"].clone();
            row["severity"] = f["severity"].clone();
        }
        out.push(row);
    }
    let mut categories: BTreeMap<String, (u64, u64, std::collections::BTreeSet<String>)> = BTreeMap::new();
    for r in all
        .iter()
        .filter(|r| r["status"] == "open" || r["status"] == "acknowledged")
    {
        let c = categories
            .entry(r["category"].as_str().unwrap_or("other").to_owned())
            .or_default();
        c.0 += 1;
        c.1 = c.1.max(rank(&r["severity"]) as u64);
        c.2.insert(r["hostname"].as_str().unwrap_or_default().to_owned());
    }
    let by_category: Vec<Value> = categories
        .into_iter()
        .map(|(category, (open, worst, devices))| {
            json!({"category": category, "open": open, "worst": SEVERITIES[usize::try_from(worst).unwrap_or(0)],
                "devices": devices.into_iter().take(50).collect::<Vec<_>>()})
        })
        .collect();
    ok(json!({"findings": out, "total": rows.len(), "by_category": by_category}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OneQuery {
    format: Option<String>,
}

async fn load<S: DocumentStore, L: AppendLog>(t: &crate::Tower<S, L>, id: &str) -> Result<(u64, Value), ApiError> {
    t.records
        .status(&doc_id(id))
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "No finding with this id."))
}

async fn one<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<OneQuery>,
) -> Result<axum::response::Response, ApiError> {
    caller(&t, &headers, "viewer")?;
    let (_, f) = load(&t, &id).await?;
    if q.format.as_deref() == Some("markdown") {
        let disposition = format!("attachment; filename=\"{id}.md\"");
        return Ok((
            [
                (header::CONTENT_TYPE, "text/markdown; charset=utf-8".to_owned()),
                (header::CONTENT_DISPOSITION, disposition),
            ],
            markdown(&f),
        )
            .into_response());
    }
    Ok(ok(f)?.into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StatusBody {
    status: String,
    note: Option<String>,
}

async fn set_status<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    bytes: Bytes,
) -> ApiResult {
    let c = caller(&t, &headers, "operator")?;
    let b: StatusBody = body(&bytes)?;
    if !STATUSES.contains(&b.status.as_str()) {
        return Err(ApiError::bad(
            "status is one of open, acknowledged, resolved, false_positive",
        ));
    }
    let note = b.note.unwrap_or_default();
    if note.len() > 2000 || (matches!(b.status.as_str(), "resolved" | "false_positive") && note.trim().len() < 5) {
        return Err(ApiError::bad(
            "say why (at least 5 characters, at most 2000) when resolving or dismissing",
        ));
    }
    for _ in 0..ATTEMPTS {
        let (rev, mut f) = load(&t, &id).await?;
        let from = f["status"].clone();
        if from == b.status.as_str() {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "unchanged",
                "The finding already has this status.",
            ));
        }
        let now = wall_clock();
        let entry = json!({"at": now, "by": c.principal_id, "from": from, "to": b.status, "note": note});
        f["status"] = json!(b.status);
        if let Some(h) = f["history"].as_array_mut() {
            h.push(entry.clone());
        }
        match t.records.set_status(&doc_id(&id), Some(rev), &f).await {
            Ok(()) => {
                let mut payload = entry;
                payload["id"] = json!(id);
                let status = b.status.clone();
                t.records
                    .change(COLLECTION, "endpoint_finding_status", payload, &now, |items| {
                        if let Some(row) = object(items).get_mut(&id) {
                            row["status"] = json!(status);
                        }
                        Ok(())
                    })
                    .await?;
                return ok(f);
            }
            Err(RecordError::Conflict(_)) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Err(ApiError::new(
        StatusCode::CONFLICT,
        "busy",
        "The finding changed concurrently; try again.",
    ))
}

async fn analysis<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult {
    let c = caller(&t, &headers, "viewer")?;
    let model = crate::api::model(&t)?;
    let (_, f) = load(&t, &id).await?;
    let out = crate::intel::jobs::explain_endpoint_finding(model, &f).await?;
    crate::api::journal_use(&t, &c, "explain_endpoint_finding", &id, &out).await?;
    let at = wall_clock();
    for _ in 0..ATTEMPTS {
        let (rev, mut f) = load(&t, &id).await?;
        f["analysis"] = json!({"text": out["explanation"], "model": out["model"], "at": at, "by": c.principal_id,
            "generated": "ai_draft"});
        match t.records.set_status(&doc_id(&id), Some(rev), &f).await {
            Ok(()) => return ok(f["analysis"].clone()),
            Err(RecordError::Conflict(_)) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Err(ApiError::new(
        StatusCode::CONFLICT,
        "busy",
        "The finding changed concurrently; try again.",
    ))
}
