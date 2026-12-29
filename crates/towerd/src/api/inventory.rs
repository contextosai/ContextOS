use super::Caller;
use super::{ApiError, ApiResult, Shared, Tower, caller, ok};
use crate::collector::wall_clock;
use crate::governance::{self, AgentView, Finding};
use crate::paging::PageQuery;
use crate::read_model;
use crate::tenant_scope::{self, Visible};
use axum::extract::Query;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use contextos_store::{AppendLog, DocumentStore};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn open(findings: &[Finding]) -> impl Iterator<Item = &Finding> {
    findings.iter().filter(|f| f.waiver.is_none())
}

/// Open findings, worst first. Among findings of one severity every agent's first comes
/// before any agent's second, and the agent most at risk leads, so the first few rows name
/// the agents that need someone instead of one agent several times. `ranked` lists the
/// agents' keys, the most exposed first; a finding about a whole runtime precedes them, and
/// each runtime's first counts as a first, so a second broken runtime is not left behind.
fn by_urgency<'a>(findings: &'a [Finding], ranked: &[&str]) -> Vec<&'a Finding> {
    let ranks: BTreeMap<&str, usize> = ranked.iter().enumerate().map(|(i, key)| (*key, i + 1)).collect();
    let mut seen: BTreeMap<(&str, Option<&str>, Option<&str>), usize> = BTreeMap::new();
    let mut rows: Vec<_> = open(findings)
        .map(|f| {
            let severity = governance::SEVERITIES.iter().position(|s| *s == f.severity);
            let agent = f.agent.as_deref();
            let runtime = f.source.as_deref().filter(|_| agent.is_none());
            let nth = seen.entry((f.severity, agent, runtime)).or_default();
            *nth += 1;
            let rank = agent.map_or(0, |a| ranks.get(a).copied().unwrap_or(usize::MAX));
            ((severity, *nth, rank), f)
        })
        .collect();
    rows.sort_by_key(|(order, _)| *order);
    rows.into_iter().map(|(_, f)| f).collect()
}

pub(crate) fn agent_row(view: &AgentView, findings: &[Finding]) -> Value {
    let mine: Vec<&Finding> = open(findings)
        .filter(|f| f.agent.as_deref() == Some(&view.key))
        .collect();
    let count = |s: &str| mine.iter().filter(|f| f.severity == s).count();
    let d = view.declaration.as_ref();
    json!({
        "key": view.key, "agent_id": view.activity.agent_id, "agent_urn": view.activity.agent_urn,
        "owner": d.map(|d| d["owner"].clone()), "team": d.map(|d| d["team"].clone()),
        "business_unit": d.map(|d| d["business_unit"].clone()),
        "lifecycle": d.map_or(json!("undeclared"), |d| d["lifecycle"].clone()),
        "purpose": d.map(|d| d["purpose"].clone()),
        "reviewed": view.approved,
        "review_expired": view.review_expired,
        "required_profile": view.requirement.profile,
        "capabilities": view.graph.len(),
        "external": view.graph.iter().filter(|c| c.external()).count(),
        "irreversible": view.graph.iter().filter(|c| c.external() && c.irreversible()).count(),
        "models": view.activity.models, "sources": view.activity.sources,
        "runs": view.activity.runs, "last_seen": view.activity.last_seen,
        "findings": {"critical": count("critical"), "high": count("high"), "medium": count("medium"), "low": count("low")},
    })
}

// ---- read routes ----

pub(super) async fn me<S, L>(State(t): State<Shared<S, L>>, headers: HeaderMap) -> ApiResult {
    let c = caller(&t, &headers, "viewer")?;
    let visible = tenant_scope::visible(&t, &c);
    ok(
        json!({"principal_id": c.principal_id, "roles": c.roles, "teams": c.teams,
        "scope": c.scope, "visible_sources": visible.sources(),
        "intelligence": t.model.as_ref().map(|m| m.name().to_owned()),
        "two_person_restore": t.config.governance.two_person_restore,
        "lifecycle_approval": t.config.governance.lifecycle_approval}),
    )
}

pub(super) async fn posture<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
) -> ApiResult {
    let c = caller(&t, &headers, "viewer")?;
    let (snap, visible) = tenant_scope::snapshot(&t, &c).await?;
    let fleet = t.fleet.read().await;
    let n = snap.views.len();
    let count = |pred: &dyn Fn(&AgentView) -> bool| snap.views.iter().filter(|v| pred(v)).count();
    let mut by_profile: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_lifecycle: BTreeMap<String, usize> = BTreeMap::new();
    for v in &snap.views {
        *by_profile.entry(v.requirement.profile.clone()).or_default() += 1;
        let l = v
            .declaration
            .as_ref()
            .and_then(|d| d["lifecycle"].as_str())
            .unwrap_or("undeclared");
        *by_lifecycle.entry(l.to_owned()).or_default() += 1;
    }
    let mut severities = BTreeMap::new();
    let mut rules: BTreeMap<String, usize> = BTreeMap::new();
    for f in open(&snap.findings) {
        *severities.entry(f.severity).or_insert(0usize) += 1;
        *rules.entry(f.rule.clone()).or_default() += 1;
    }
    let sources: Vec<Value> = fleet
        .sources
        .values()
        .filter(|s| visible.source(&s.id))
        .map(|s| {
            json!({"id": s.id, "verified_to": s.verified_to, "head": s.head,
        "broken": s.broken, "last_error": s.last_error, "last_sync": s.last_sync, "revoked": s.revoked.len()})
        })
        .collect();
    let mut riskiest: Vec<Value> = snap.views.iter().map(|v| agent_row(v, &snap.findings)).collect();
    riskiest.sort_by_key(|r| {
        std::cmp::Reverse((
            r["findings"]["critical"].as_u64().unwrap_or(0),
            r["findings"]["high"].as_u64().unwrap_or(0),
            r["irreversible"].as_u64().unwrap_or(0),
        ))
    });
    let ranked: Vec<&str> = riskiest.iter().filter_map(|r| r["key"].as_str()).collect();
    let top_findings: Vec<Finding> = by_urgency(&snap.findings, &ranked)
        .into_iter()
        .take(8)
        .cloned()
        .collect();
    riskiest.truncate(8);
    // One target switched off on three runtimes is one target.
    let revoked: BTreeSet<&String> = fleet
        .sources
        .values()
        .filter(|s| visible.source(&s.id))
        .flat_map(|s| s.revoked.keys())
        .collect();
    let external = count(&|v| v.graph.iter().any(crate::authority::Capability::external));
    ok(json!({
        "now": snap.now,
        "agents": {"total": n, "declared": count(&|v| v.declaration.is_some()),
            "reviewed": count(&|v| v.approved),
            "external_effects": external,
            "irreversible_external": count(&|v| v.graph.iter().any(|c| c.external() && c.irreversible())),
            "by_required_profile": by_profile, "by_lifecycle": by_lifecycle},
        "findings": {"by_severity": severities, "by_rule": rules, "waived": snap.findings.iter().filter(|f| f.waiver.is_some()).count()},
        "anomalies": snap.anomalies.len(),
        "revoked_targets": revoked.len(),
        "riskiest": riskiest,
        "top_findings": top_findings,
        "sources": sources,
        "unattributed": fleet.sources.values().filter(|s| visible.source(&s.id)).map(|s| s.unattributed).sum::<u64>(),
        "guardrails": snap.guardrails.as_array().map_or(0, |g| g.iter().filter(|g| g["status"] == "active").count()),
        "intelligence": t.model.as_ref().map(|m| m.name().to_owned()),
    }))
}

#[derive(Deserialize)]
pub(super) struct AgentQuery {
    #[serde(default)]
    pub(super) limit: Option<usize>,
    #[serde(default)]
    pub(super) cursor: Option<String>,
    #[serde(default)]
    pub(super) query: Option<String>,
    #[serde(default)]
    pub(super) profile: Option<String>,
    #[serde(default)]
    pub(super) lifecycle: Option<String>,
}

pub(super) fn matches_agent(row: &Value, q: &AgentQuery) -> bool {
    let text = q.query.as_deref().map(str::to_lowercase);
    text.is_none_or(|t| {
        ["key", "owner", "team", "purpose", "business_unit"]
            .iter()
            .any(|k| row[*k].as_str().is_some_and(|v| v.to_lowercase().contains(&t)))
    }) && q.profile.as_deref().is_none_or(|p| row["required_profile"] == p)
        && q.lifecycle.as_deref().is_none_or(|l| row["lifecycle"] == l)
}

pub(super) async fn agents<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    Query(q): Query<AgentQuery>,
) -> ApiResult {
    let c = caller(&t, &headers, "viewer")?;
    let page = PageQuery {
        limit: q.limit,
        cursor: q.cursor.clone(),
    };
    let (limit, after) = (page.limit()?, page.after(read_model::LIST)?);
    // Rows a replica further ahead wrote stand; stale rows this replica can bring up
    // to date are written before they are read.
    if let Err(e) = read_model::refresh(&t).await {
        tracing::warn!(
            error = e.message(),
            "agent rows not refreshed; answering from the stored rows"
        );
    }
    let visible = tenant_scope::visible(&t, &c);
    let (rows, next) = read_model::agents(&t, &visible, &|r| matches_agent(r, &q), after.as_deref(), limit).await?;
    ok(json!({"agents": rows, "next_cursor": next}))
}

pub(super) async fn agent<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> ApiResult {
    let c = caller(&t, &headers, "viewer")?;
    let (snap, visible) = tenant_scope::snapshot(&t, &c).await?;
    let view = snap
        .views
        .iter()
        .find(|v| v.key == key)
        .ok_or_else(|| ApiError::not_found("agent"))?;
    let fleet = t.fleet.read().await;
    let now = governance::fleet_hour(&fleet).max(crate::fleet::hour_index(&snap.now));
    let series: Vec<Value> = view
        .activity
        .series(now - 24 * 7 + 1, now + 1)
        .into_iter()
        .map(|(h, b)| json!({"hour": h, "runs": b.runs, "effects": b.effects, "applied": b.applied, "refused": b.refused, "unknown": b.unknown, "approvals": b.approvals}))
        .collect();
    let runs: Vec<Value> = fleet
        .recent_runs(|r| r.agent == key && visible.source(&r.source))
        .take(25)
        .map(|r| json!(r))
        .collect();
    ok(json!({
        "row": agent_row(view, &snap.findings),
        "facts": governance::facts(view),
        "requirement": view.requirement,
        "graph": view.graph,
        "digest": view.digest,
        "findings": snap.findings.iter().filter(|f| f.agent.as_deref() == Some(&key)).collect::<Vec<_>>(),
        "anomalies": snap.anomalies.iter().filter(|a| a.agent == key).collect::<Vec<_>>(),
        "series": series,
        "runs": runs,
        "can_revoke": t.sources.active().iter().any(|s| s.can_control()),
    }))
}

#[derive(Deserialize, Default)]
pub(super) struct FindingQuery {
    pub(super) queue: Option<String>,
    pub(super) owner: Option<String>,
    pub(super) team: Option<String>,
    pub(super) priority: Option<bool>,
    #[serde(default)]
    pub(super) severity: Option<String>,
    #[serde(default)]
    pub(super) agent: Option<String>,
    #[serde(default)]
    pub(super) rule: Option<String>,
    #[serde(default)]
    pub(super) include_waived: Option<bool>,
    #[serde(default)]
    pub(super) limit: Option<usize>,
    #[serde(default)]
    pub(super) cursor: Option<String>,
}

/// The cursor tag of `GET /api/findings`.
const FINDINGS_LIST: &str = "findings";

pub(super) fn filter_findings<'a>(
    findings: &'a [Finding],
    q: &'a FindingQuery,
) -> impl Iterator<Item = &'a Finding> + 'a {
    findings.iter().filter(move |f| {
        (q.include_waived.unwrap_or(false) || f.waiver.is_none())
            && q.severity.as_deref().is_none_or(|s| f.severity == s)
            && q.agent.as_deref().is_none_or(|a| f.agent.as_deref() == Some(a))
            && q.rule.as_deref().is_none_or(|r| f.rule == r)
    })
}

pub(super) async fn findings<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    Query(q): Query<FindingQuery>,
) -> ApiResult {
    let c = caller(&t, &headers, "viewer")?;
    let page = PageQuery {
        limit: q.limit,
        cursor: q.cursor.clone(),
    };
    let priority = q.priority.unwrap_or(false);
    let list = if priority { "findings-priority" } else { FINDINGS_LIST };
    let (limit, after) = (page.limit()?, page.after(list)?);
    let queue = q.queue.as_deref().unwrap_or("all");
    if !matches!(
        queue,
        "all" | "mine" | "unassigned" | "overdue" | "untracked" | "urgent"
    ) {
        return Err(ApiError::bad("unknown findings queue"));
    }
    let (snap, _) = tenant_scope::snapshot(&t, &c).await?;
    let ledger = crate::finding_rows::load(&t).await?;
    let targets = &t.config.governance.finding_target_hours;
    let teams = crate::remediation::teams(&snap.views);
    let mut summary = crate::remediation::Summary::default();
    let mut matching = Vec::new();
    for f in filter_findings(&snap.findings, &q) {
        let team = f.agent.as_deref().and_then(|key| teams.get(key)).copied();
        if q.team.as_deref().is_some_and(|name| Some(name) != team) {
            continue;
        }
        let row = &ledger[&f.id];
        let owner = row["owner"].as_str();
        let open = f.waiver.is_none();
        let deadline = targets.deadline(f.severity, row, &snap.now).filter(|_| open);
        if open {
            summary.count(f.severity, owner, deadline.as_ref());
        }
        let selected = match queue {
            "mine" => open && owner == Some(&c.principal_id),
            "unassigned" => open && owner.is_none(),
            "overdue" => deadline.as_ref().is_some_and(|d| d.overdue),
            "untracked" => open && deadline.is_none(),
            "urgent" => open && matches!(f.severity, "high" | "critical"),
            _ => true,
        };
        if !selected || q.owner.as_deref().is_some_and(|name| Some(name) != owner) {
            continue;
        }
        let key = if priority {
            let rank = governance::SEVERITIES
                .iter()
                .position(|s| *s == f.severity)
                .unwrap_or(4);
            format!("{rank}/{}", f.id)
        } else {
            f.id.clone()
        };
        matching.push((key, (f, row, team, deadline)));
    }
    let total = matching.len();
    let (rows, next) = crate::paging::slice(matching, list, after.as_deref(), limit);
    let findings: Vec<Value> = rows
        .into_iter()
        .map(|(f, row, team, deadline)| {
            let mut v = json!(f);
            v["status"] = json!(if f.waiver.is_some() { "resolved" } else { "open" });
            v["first_seen"] = row["first_seen"].clone();
            v["owner"] = row["owner"].clone();
            v["team"] = json!(team);
            v["version"] = json!(crate::finding_ledger::version(row));
            v["deadline"] = json!(deadline);
            v
        })
        .collect();
    ok(json!({"findings": findings, "total": total, "summary": summary, "next_cursor": next}))
}

pub(super) async fn anomalies<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
) -> ApiResult {
    let c = caller(&t, &headers, "viewer")?;
    let visible = tenant_scope::visible(&t, &c);
    let fleet = t.fleet.read().await;
    let anomalies: Vec<_> = governance::anomalies(&fleet)
        .into_iter()
        .filter(|a| fleet.agents.get(&a.agent).is_some_and(|x| visible.agent(x)))
        .collect();
    ok(json!({"anomalies": anomalies}))
}

#[derive(Deserialize)]
pub(super) struct RunQuery {
    #[serde(default)]
    pub(super) agent: Option<String>,
    #[serde(default)]
    pub(super) status: Option<String>,
    #[serde(default)]
    pub(super) capability: Option<String>,
    #[serde(default)]
    pub(super) refused: Option<bool>,
    #[serde(default)]
    pub(super) limit: Option<usize>,
}

pub(super) fn run_rows(fleet: &crate::fleet::Fleet, q: &RunQuery, visible: &Visible) -> Vec<Value> {
    fleet
        .recent_runs(|r| {
            visible.source(&r.source)
                && q.agent.as_deref().is_none_or(|a| r.agent == a)
                && q.status.as_deref().is_none_or(|s| r.status == s)
                && q.capability.as_deref().is_none_or(|c| r.capabilities.contains(c))
                && (!q.refused.unwrap_or(false) || r.refused > 0)
        })
        .take(q.limit.unwrap_or(100).min(500))
        .map(|r| json!(r))
        .collect()
}

pub(super) async fn runs<S, L>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    Query(q): Query<RunQuery>,
) -> ApiResult {
    let c = caller(&t, &headers, "viewer")?;
    let visible = tenant_scope::visible(&t, &c);
    let fleet = t.fleet.read().await;
    ok(json!({"runs": run_rows(&fleet, &q, &visible)}))
}

pub(super) async fn fetch_evidence<S: DocumentStore, L: AppendLog>(
    t: &Tower<S, L>,
    c: &Caller,
    source: &str,
    run: &str,
) -> Result<Value, ApiError> {
    tenant_scope::require_source(t, c, source)?;
    let src = t.sources.get(source).ok_or_else(|| ApiError::not_found("source"))?;
    // Evidence leaves the runtime only on request, and every request is journalled.
    t.records
        .note(
            "evidence_accessed",
            json!({"source": source, "run_id": run, "by": c.principal_id}),
            &wall_clock(),
        )
        .await?;
    src.evidence(run)
        .await
        .map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, "runtime", e.to_string()))
}

pub(super) async fn evidence<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    Path((source, run)): Path<(String, String)>,
) -> ApiResult {
    let c = caller(&t, &headers, "viewer")?;
    ok(fetch_evidence(&t, &c, &source, &run).await?)
}

pub(super) async fn changes<S, L>(State(t): State<Shared<S, L>>, headers: HeaderMap) -> ApiResult {
    let c = caller(&t, &headers, "viewer")?;
    let visible = tenant_scope::visible(&t, &c);
    let fleet = t.fleet.read().await;
    let changes: Vec<_> = fleet
        .changes
        .iter()
        .rev()
        .filter(|ch| visible.source(&ch.source))
        .take(200)
        .collect();
    ok(json!({"changes": changes}))
}

pub(super) async fn sources<S, L>(State(t): State<Shared<S, L>>, headers: HeaderMap) -> ApiResult {
    let c = caller(&t, &headers, "viewer")?;
    let visible = tenant_scope::visible(&t, &c);
    let fleet = t.fleet.read().await;
    let list: Vec<Value> = t
        .sources
        .listed()
        .into_iter()
        .filter(|l| visible.source(l.source.id()))
        .map(|l| {
            let s = &l.source;
            let state = fleet.sources.get(s.id());
            let d = state.map(|s| &s.deployment);
            json!({"id": s.id(), "url": s.config.url, "business_unit": s.config.business_unit, "region": s.config.region,
                "environment": s.config.environment, "can_revoke": s.can_control(),
                "origin": l.origin, "paused": l.paused, "collecting": l.collecting,
                "state": state, "mode": d.map(|d| d["mode"].clone()), "tenant": d.map(|d| d["caller"]["tenant_id"].clone()),
                "packs": d.map(|d| d["packs"].clone()), "guards": d.map(|d| d["guards"].clone()),
                "controls": d.map(|d| d["support"]["supported_controls"].clone())})
        })
        .collect();
    ok(json!({"sources": list}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(severity: &'static str, agent: Option<&str>, n: usize) -> Finding {
        Finding {
            id: format!("{severity}:{}:{n}", agent.unwrap_or("runtime")),
            rule: "rule".into(),
            severity,
            agent: agent.map(str::to_owned),
            source: None,
            title: String::new(),
            detail: String::new(),
            remediation: String::new(),
            evidence: Value::Null,
            waiver: None,
        }
    }

    #[test]
    fn the_first_findings_name_the_agents_most_at_risk_not_the_first_in_the_alphabet() {
        let mut findings: Vec<Finding> = (0..3).map(|n| finding("critical", Some("accounts"), n)).collect();
        findings.extend((0..5).map(|n| finding("critical", Some("exports"), n)));
        findings.push(finding("critical", Some("payouts"), 0));
        findings.push(finding("critical", None, 0));
        findings.push(finding("high", Some("exports"), 0));
        let mut waived = finding("critical", Some("waived"), 0);
        waived.waiver = Some(json!({}));
        findings.push(waived);

        let order: Vec<&str> = by_urgency(&findings, &["exports", "accounts", "payouts"])
            .into_iter()
            .map(|f| f.id.as_str())
            .collect();
        assert_eq!(
            order[..5],
            [
                "critical:runtime:0",
                "critical:exports:0",
                "critical:accounts:0",
                "critical:payouts:0",
                "critical:exports:1"
            ]
        );
        assert_eq!(order.last(), Some(&"high:exports:0"));
        assert_eq!(order.len(), findings.len() - 1, "a waived finding is not open");
    }

    #[test]
    fn every_broken_runtime_comes_before_the_agents() {
        let on = |source: &str, n| Finding {
            id: format!("{source}:{n}"),
            source: Some(source.to_owned()),
            ..finding("critical", None, n)
        };
        // An agent's finding may name a source too; it still counts per agent.
        let of_agent = |source: &str, n| Finding {
            source: Some(source.to_owned()),
            ..finding("critical", Some("exports"), n)
        };
        let findings = [
            of_agent("eu", 0),
            of_agent("us", 1),
            on("eu", 0),
            on("eu", 1),
            on("us", 0),
        ];

        let order: Vec<&str> = by_urgency(&findings, &["exports"])
            .into_iter()
            .map(|f| f.id.as_str())
            .collect();
        assert_eq!(
            order,
            ["eu:0", "us:0", "critical:exports:0", "eu:1", "critical:exports:1"]
        );
    }
}
