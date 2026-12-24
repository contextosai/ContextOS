//! An advisory rollout assessment. Pod readiness stays a separate store probe.
//! Derive team totals only after applying the caller's complete visibility filter.

use std::collections::BTreeMap;

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use contextos_contract::canonical::sha256_text;
use contextos_contract::validation::elapsed_millis;
use contextos_store::{AppendLog, DocumentStore};
use serde::Serialize;
use serde_json::{Value, json};

use crate::api::{ApiError, ApiResult, Caller, Shared, caller, ok};
use crate::config::StoreConfig;
use crate::remediation::{Summary, teams};
use crate::{Tower, finding_rows, revocation_outbox, tenant_scope};

pub fn routes<S: DocumentStore + 'static, L: AppendLog + 'static>() -> Router<Shared<S, L>> {
    Router::new()
        .route("/api/readiness", get(view::<S, L>))
        .route("/api/readiness/report", post(report::<S, L>))
}

#[derive(Default, Serialize)]
struct Team {
    agents: usize,
    reviewed: usize,
    findings: Summary,
}

#[derive(Default)]
struct Checks {
    rows: Vec<Value>,
    blockers: usize,
    advice: usize,
}

impl Checks {
    fn check(&mut self, id: &str, affected: usize, required: bool) {
        let status = if affected == 0 {
            "pass"
        } else if required {
            self.blockers += 1;
            "block"
        } else {
            self.advice += 1;
            "advise"
        };
        self.rows.push(json!({"id":id, "status":status, "affected":affected}));
    }

    fn result(&self) -> &'static str {
        if self.blockers > 0 {
            "blocked"
        } else if self.advice > 0 {
            "attention"
        } else {
            "ready"
        }
    }
}

pub(super) fn production_gateway(deployment: &Value) -> bool {
    deployment["mode"] == "production"
        && deployment["store"] == "postgres"
        && deployment["dispatch"] == true
        && deployment["packs"].as_array().is_some_and(|packs| !packs.is_empty())
}

pub(super) fn tenant_reader(deployment: &Value, verified_tenant: Option<&str>) -> bool {
    let caller = &deployment["caller"];
    verified_tenant.is_some_and(|id| !id.is_empty() && caller["tenant_id"] == id)
        && caller["deployment_wide"] == false
        && caller["scopes"] == json!(["audit:read"])
}

fn current(row: &Value) -> bool {
    row["state"] == "current" && row["verified_to"].as_u64().is_some_and(|n| n > 0) && row["head"] == row["verified_to"]
}

fn registry_current<S, L>(t: &Tower<S, L>) -> bool {
    let (at, error) = t.source_admin.status();
    error.is_none()
        && t.source_admin.unavailable().is_empty()
        && at
            .as_deref()
            .and_then(|s| elapsed_millis(s, &crate::collector::wall_clock()))
            .is_some_and(|age| age <= t.config.collector.reconcile_ms.saturating_mul(5).max(60_000))
}

/// Use the entire registry here. A paused or newly added source can have no
/// fleet row yet, or still have a recent timestamp from its last collector.
pub(crate) async fn can_clear<S: DocumentStore, L: AppendLog>(t: &Tower<S, L>) -> bool {
    registry_current(t)
        && super::sources::rows(t, false)
            .await
            .is_ok_and(|rows| !rows.is_empty() && rows.iter().all(current))
}

/// Scrapes read the persisted ledger and source health only. Do not run the
/// governance engine or publish tenant, team or principal labels on /metrics.
pub(crate) async fn metrics<S: DocumentStore, L: AppendLog>(t: &Tower<S, L>) -> String {
    use std::fmt::Write as _;
    let mut text = String::new();
    let mut gauge = |name: &str, value: usize| {
        let _ = writeln!(text, "# TYPE towerd_{name} gauge\ntowerd_{name} {value}");
    };
    if let Some(sso) = &t.sso {
        gauge("sso_available", usize::from(sso.available()));
    }
    let mut summary = Summary::default();
    let now = crate::collector::wall_clock();
    let (Ok(sources), Ok(pending)) = (
        super::sources::rows(t, false).await,
        finding_rows::visit(t, false, |_, row| {
            if row["status"] == "open" {
                let severity = row["severity"].as_str().unwrap_or_default();
                let deadline = t.config.governance.finding_target_hours.deadline(severity, row, &now);
                summary.count(severity, row["owner"].as_str(), deadline.as_ref());
            }
        })
        .await,
    ) else {
        gauge("governance_metrics_available", 0);
        return text;
    };
    gauge("governance_metrics_available", 1);
    gauge("sources_configured", sources.len());
    gauge(
        "sources_without_current_evidence",
        sources.iter().filter(|row| !current(row)).count(),
    );
    gauge("findings_pending_journal", pending);
    gauge("findings_open", summary.open);
    gauge("findings_unassigned", summary.unassigned);
    gauge("findings_overdue", summary.overdue);
    text
}

async fn assess<S: DocumentStore, L: AppendLog>(t: &Tower<S, L>, c: &Caller) -> Result<Value, ApiError> {
    let (snap, visible) = tenant_scope::snapshot(t, c).await?;
    let organisation = visible.is_everything();
    let ledger = finding_rows::load(t).await?;
    let targets = &t.config.governance.finding_target_hours;
    let mut checks = Checks::default();
    let mut sources = Vec::new();
    let mut missing = visible.sources().cloned().unwrap_or_default();
    let mut missing_units = c.scope.as_ref().map(|s| s.business_units.clone()).unwrap_or_default();
    let mut unavailable = 0;
    let mut read_only = 0;
    let mut tenants = std::collections::BTreeSet::new();
    let mut duplicate_tenants = 0;
    for row in super::sources::rows(t, false).await? {
        let id = row["id"].as_str().unwrap_or_default();
        let unit = row["business_unit"].as_str();
        if !visible.source(id) {
            // A console source whose key is missing isn't in the active registry.
            // Block the affected unit's rollout without disclosing the source.
            if unit.is_some_and(|u| c.scope.as_ref().is_some_and(|s| s.business_units.contains(u))) {
                unavailable += 1;
            }
            continue;
        }
        missing.remove(id);
        if let Some(unit) = unit {
            missing_units.remove(unit);
        }
        read_only += usize::from(row["can_revoke"] != true);
        if let Some(tenant) = row["tenant_id"].as_str() {
            duplicate_tenants += usize::from(!tenants.insert(tenant.to_owned()));
        }
        sources.push(json!({"id":id, "state":row["state"], "verified_to":row["verified_to"],
            "production_gateway":row["production_gateway"], "tenant_reader":row["tenant_reader"],
            "head":row["head"], "last_sync":row["last_sync"], "current":current(&row)}));
    }
    checks.check(
        "sources",
        (missing.len() + missing_units.len() + unavailable).max(usize::from(sources.is_empty())),
        true,
    );
    checks.check(
        "evidence",
        sources.iter().filter(|s| s["current"] != true).count(),
        true,
    );
    checks.check(
        "gateways",
        sources.iter().filter(|s| s["production_gateway"] != true).count(),
        true,
    );
    checks.check(
        "tenant_readers",
        sources.iter().filter(|s| s["tenant_reader"] != true).count(),
        true,
    );
    checks.check("unique_tenants", duplicate_tenants, true);
    if organisation {
        checks.check("registry", usize::from(!registry_current(t)), true);
        let pending = revocation_outbox::pending(t.records.store().as_ref())
            .await
            .map_err(|_| {
                ApiError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "unavailable",
                    "Cannot read kill-switch delivery.",
                )
            })?;
        checks.check("delivery", pending.len(), true);
        checks.check(
            "persistence",
            usize::from(t.config.server.development || !matches!(t.config.store, StoreConfig::Postgres { .. })),
            true,
        );
        let g = &t.config.governance;
        checks.check(
            "oversight",
            usize::from(!g.two_person_restore) + usize::from(!g.lifecycle_approval),
            true,
        );
        checks.check(
            "sso",
            usize::from(t.sso.as_ref().is_none_or(|s| !s.available())),
            t.sso.is_some(),
        );
        checks.check("archive", usize::from(t.config.journal_archive.is_none()), false);
        checks.check("alerts", usize::from(t.config.endpoints.alerts.is_empty()), false);
    }
    checks.check("control", read_only, false);

    let by_agent = teams(&snap.views);
    let mut groups: BTreeMap<Option<&str>, Team> = BTreeMap::new();
    let mut reviewed = 0;
    for agent in &snap.views {
        let team = groups.entry(by_agent.get(agent.key.as_str()).copied()).or_default();
        team.agents += 1;
        team.reviewed += usize::from(agent.approved);
        reviewed += usize::from(agent.approved);
    }
    let mut findings = Summary::default();
    let mut waived = 0;
    for f in &snap.findings {
        if f.waiver.is_some() {
            waived += 1;
            continue;
        }
        let tracked = &ledger[&f.id];
        let owner = tracked["owner"].as_str();
        let deadline = targets.deadline(f.severity, tracked, &snap.now);
        let name = f.agent.as_deref().and_then(|k| by_agent.get(k)).copied();
        groups
            .entry(name)
            .or_default()
            .findings
            .count(f.severity, owner, deadline.as_ref());
        findings.count(f.severity, owner, deadline.as_ref());
    }
    let observed = snap.views.iter().filter(|v| v.activity.runs > 0).count();
    checks.check("activity", usize::from(observed == 0), true);
    checks.check("ownership", snap.views.len() - by_agent.len(), true);
    checks.check("review", snap.views.len() - reviewed, true);
    checks.check("urgent", findings.critical + findings.high, true);
    checks.check("untracked", findings.untracked, true);
    checks.check("overdue", findings.overdue, true);
    checks.check("unassigned", findings.unassigned, true);
    let groups: Vec<_> = groups
        .into_iter()
        .map(|(team, row)| {
            json!({
                "team":team, "agents":row.agents, "reviewed":row.reviewed, "findings":row.findings,
            })
        })
        .collect();
    Ok(json!({
        "schema_version": 1, "generated_at":snap.now, "scope":if organisation {"organisation"} else {"limited"},
        "status":checks.result(), "blockers":checks.blockers, "advisories":checks.advice, "checks":checks.rows,
        "agents": {"total":snap.views.len(), "observed":observed, "reviewed":reviewed, "declared":by_agent.len()},
        "sources":sources, "teams":groups, "findings":findings, "waived":waived, "target_hours":targets,
    }))
}

async fn view<S: DocumentStore, L: AppendLog>(State(t): State<Shared<S, L>>, headers: HeaderMap) -> ApiResult {
    let c = caller(&t, &headers, "viewer")?;
    ok(assess(&t, &c).await?)
}

async fn report<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    bytes: Bytes,
) -> ApiResult {
    let c = caller(&t, &headers, "viewer")?;
    if !bytes.is_empty() {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Empty {}
        crate::api::body::<Empty>(&bytes)?;
    }
    let report = assess(&t, &c).await?;
    // Bind the exact downloadable bytes, including whitespace, so the file can
    // be checked against an independently verified journal with a file hash.
    let text = serde_json::to_string_pretty(&report).expect("JSON value");
    t.records
        .note(
            "readiness_report_exported",
            json!({
                "by":c.principal_id, "report_digest":sha256_text(&text), "scope":report["scope"],
                "status":report["status"], "generated_at":report["generated_at"],
            }),
            &crate::collector::wall_clock(),
        )
        .await?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/json; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"contextos-readiness.json\"",
            ),
            (header::CACHE_CONTROL, "no-store"),
        ],
        text,
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_runtime_needs_production_dispatch_and_a_reader_bound_to_the_verified_tenant() {
        let mut d = json!({"mode":"production","store":"postgres","dispatch":true,"packs":["a"],
            "caller":{"tenant_id":"a","deployment_wide":false,"scopes":["audit:read"]}});
        assert!(production_gateway(&d));
        assert!(tenant_reader(&d, Some("a")));
        assert!(!tenant_reader(&d, Some("b")));
        d["caller"]["scopes"] = json!(["audit:read", "control"]);
        assert!(!tenant_reader(&d, Some("a")));
        d["dispatch"] = json!(false);
        assert!(!production_gateway(&d));
        d["dispatch"] = json!(true);
        d["packs"] = json!([]);
        assert!(!production_gateway(&d));
    }

    #[test]
    fn evidence_requires_a_current_nonempty_chain_at_its_head() {
        for state in [
            "paused",
            "stale",
            "broken",
            "stopped",
            "error",
            "unavailable",
            "starting",
        ] {
            assert!(!current(&json!({"state":state, "verified_to":5,"head":5})));
        }
        assert!(!current(&json!({"state":"current","verified_to":0,"head":0})));
        assert!(!current(&json!({"state":"current","verified_to":4,"head":5})));
        assert!(current(&json!({"state":"current","verified_to":5,"head":5})));
        let mut checks = Checks::default();
        checks.check("review", 0, true);
        assert_eq!(checks.result(), "ready");
        checks.check("sso", 1, false);
        assert_eq!(checks.result(), "attention");
        checks.check("sources", 1, true);
        assert_eq!(checks.result(), "blocked");
    }
}
