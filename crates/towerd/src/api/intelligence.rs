use super::inventory::{
    AgentQuery, FindingQuery, RunQuery, agent_row, fetch_evidence, filter_findings, matches_agent, open, run_rows,
};
use super::{ApiError, ApiResult, Caller, Shared, Snapshot, Tower, body, caller, caller_any, ok};
use crate::collector::wall_clock;
use crate::governance::{self, Finding};
use crate::intel::{self, IntelError, jobs};
use crate::tenant_scope::{self, Visible};
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use contextos_store::{AppendLog, DocumentStore};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;

// ---- intelligence ----

pub(crate) fn model<S, L>(t: &Tower<S, L>) -> Result<&dyn intel::Model, ApiError> {
    t.model.as_deref().ok_or_else(|| ApiError::from(IntelError::Off))
}

pub(crate) async fn journal_use<S: DocumentStore, L: AppendLog>(
    t: &Tower<S, L>,
    c: &Caller,
    job: &str,
    input: &str,
    output: &Value,
) -> Result<(), ApiError> {
    let digest = |s: &str| contextos_contract::canonical::sha256_text(s);
    t.records
        .note(
            "intelligence_used",
            json!({"job": job, "by": c.principal_id, "model": output["model"],
            "input_digest": digest(input), "output_digest": digest(&output.to_string()), "usage": output["usage"]}),
            &wall_clock(),
        )
        .await
        .map_err(ApiError::from)
}

/// The analyst's read-only tools, answered from one snapshot, limited to what the
/// caller may see.
pub(super) struct Host<'a, S, L> {
    pub(super) tower: &'a Tower<S, L>,
    pub(super) snap: Snapshot,
    pub(super) runs: Vec<Value>,
    pub(super) visible: Visible,
}

impl<'a, S: DocumentStore, L: AppendLog> Host<'a, S, L> {
    pub(super) async fn new(tower: &'a Tower<S, L>, c: &Caller) -> Result<Self, ApiError> {
        let (snap, visible) = tenant_scope::snapshot(tower, c).await?;
        let recent = RunQuery {
            agent: None,
            status: None,
            capability: None,
            refused: None,
            limit: Some(500),
        };
        let runs = run_rows(&*tower.fleet.read().await, &recent, &visible);
        Ok(Self {
            tower,
            snap,
            runs,
            visible,
        })
    }
}

impl<S, L> Host<'_, S, L> {
    /// The key of the agent a model or a person named, by its key or its id alone.
    /// Otherwise what to tell the model, so it does not report an agent as missing.
    fn agent_key(&self, name: &str) -> Result<String, Value> {
        let keys = || self.snap.views.iter().map(|v| v.key.as_str());
        if keys().any(|k| k == name) {
            return Ok(name.to_owned());
        }
        let named: Vec<&str> = keys()
            .filter(|k| k.split_once('/').is_some_and(|(_, id)| id == name))
            .collect();
        match named[..] {
            [key] => Ok(key.to_owned()),
            [] => Err(json!({"error": "no agent has this key or id; find it with list_agents and `query`"})),
            _ => Err(json!({"error": "several agents have this id; use one key", "keys": named})),
        }
    }
}

#[async_trait::async_trait]
impl<S: DocumentStore + 'static, L: AppendLog + 'static> jobs::Tools for Host<'_, S, L> {
    async fn call(&self, name: &str, input: &Value) -> Value {
        // Models send "" for a filter they do not use, although null is offered.
        let s = |k: &str| input[k].as_str().filter(|v| !v.is_empty()).map(str::to_owned);
        let agent = match s("agent").map(|name| self.agent_key(&name)).transpose() {
            Ok(agent) => agent,
            Err(unresolved) => return unresolved,
        };
        match name {
            "fleet_summary" => {
                let fleet = self.tower.fleet.read().await;
                let mut sev = BTreeMap::new();
                for f in open(&self.snap.findings) {
                    *sev.entry(f.severity).or_insert(0usize) += 1;
                }
                json!({"agents": self.snap.views.len(), "findings": sev, "anomalies": self.snap.anomalies,
                    "sources": fleet.sources.values().filter(|s| self.visible.source(&s.id)).map(|s| json!({"id": s.id, "verified_to": s.verified_to, "broken": s.broken})).collect::<Vec<_>>()})
            }
            "list_agents" => {
                let q = AgentQuery {
                    limit: None,
                    cursor: None,
                    query: s("query"),
                    profile: s("required_profile"),
                    lifecycle: s("lifecycle"),
                };
                json!(
                    self.snap
                        .views
                        .iter()
                        .map(|v| agent_row(v, &self.snap.findings))
                        .filter(|r| matches_agent(r, &q))
                        .take(100)
                        .collect::<Vec<_>>()
                )
            }
            "get_agent" => match self.snap.views.iter().find(|v| Some(&v.key) == agent.as_ref()) {
                Some(v) => json!({"facts": governance::facts(v), "requirement": v.requirement,
                    "findings": self.snap.findings.iter().filter(|f| f.agent.as_deref() == Some(&v.key)).collect::<Vec<_>>(),
                    "anomalies": self.snap.anomalies.iter().filter(|a| a.agent == v.key).collect::<Vec<_>>()}),
                None => json!({"error": "name an agent"}),
            },
            "list_findings" => {
                let q = FindingQuery {
                    severity: s("severity"),
                    agent,
                    rule: s("rule"),
                    include_waived: Some(false),
                    ..FindingQuery::default()
                };
                json!(filter_findings(&self.snap.findings, &q).take(100).collect::<Vec<_>>())
            }
            "search_runs" => {
                let q = RunQuery {
                    agent,
                    status: s("status"),
                    capability: s("capability"),
                    refused: input["refused_only"].as_bool(),
                    limit: input["limit"]
                        .as_u64()
                        .map(|n| usize::try_from(n.min(50)).unwrap_or(50)),
                };
                let fleet = self.tower.fleet.read().await;
                json!(run_rows(&fleet, &q, &self.visible))
            }
            "recent_changes" => {
                let fleet = self.tower.fleet.read().await;
                let n = usize::try_from(input["limit"].as_u64().unwrap_or(30).min(100)).unwrap_or(30);
                json!(
                    fleet
                        .changes
                        .iter()
                        .rev()
                        .filter(|c| self.visible.source(&c.source))
                        .take(n)
                        .collect::<Vec<_>>()
                )
            }
            // Guardrails are the organisation's policy, outside a limited scope.
            "list_guardrails" if !self.visible.is_everything() => json!({"error": "guardrails are not in your scope"}),
            "list_guardrails" => self.snap.guardrails.clone(),
            _ => json!({"error": "unknown tool"}),
        }
    }

    fn exists(&self, kind: &str, id: &str) -> bool {
        match kind {
            "agent" => self.snap.views.iter().any(|v| v.key == id),
            "finding" => self.snap.findings.iter().any(|f| f.id == id),
            "run" => self.runs.iter().any(|r| {
                format!(
                    "{}/{}",
                    r["source"].as_str().unwrap_or(""),
                    r["run_id"].as_str().unwrap_or("")
                ) == id
            }),
            _ => false,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AskBody {
    question: String,
}

pub(super) async fn ask<S: DocumentStore + 'static, L: AppendLog + 'static>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    bytes: Bytes,
) -> ApiResult {
    let c = caller(&t, &headers, "viewer")?;
    let request: AskBody = body(&bytes)?;
    if request.question.trim().is_empty() || request.question.len() > 4000 {
        return Err(ApiError::bad("a question of up to 4000 characters is required"));
    }
    let m = model(&t)?;
    let host = Host::new(&*t, &c).await?;
    let out = jobs::ask(m, &host, &request.question, t.config.intelligence.max_turns).await?;
    journal_use(&t, &c, "ask", &request.question, &out).await?;
    ok(out)
}

pub(super) async fn assess<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> ApiResult {
    let c = caller_any(&t, &headers, &["owner", "risk"])?;
    let m = model(&t)?;
    let (snap, _) = tenant_scope::snapshot(&t, &c).await?;
    let view = snap
        .views
        .iter()
        .find(|v| v.key == key)
        .ok_or_else(|| ApiError::not_found("agent"))?;
    let findings: Vec<&Finding> = snap
        .findings
        .iter()
        .filter(|f| f.agent.as_deref() == Some(&key))
        .collect();
    let out = jobs::assess_agent(m, &governance::facts(view), &json!(findings)).await?;
    journal_use(&t, &c, "assess_agent", &key, &out).await?;
    ok(out)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BriefBody {
    agent: String,
    metric: String,
}

pub(super) async fn brief<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    bytes: Bytes,
) -> ApiResult {
    let c = caller_any(&t, &headers, &["operator", "risk"])?;
    let request: BriefBody = body(&bytes)?;
    let m = model(&t)?;
    let (snap, visible) = tenant_scope::snapshot(&t, &c).await?;
    let anomaly = snap
        .anomalies
        .iter()
        .find(|a| a.agent == request.agent && a.metric == request.metric)
        .ok_or_else(|| ApiError::not_found("anomaly"))?;
    let view = snap
        .views
        .iter()
        .find(|v| v.key == request.agent)
        .ok_or_else(|| ApiError::not_found("agent"))?;
    let runs = run_rows(
        &*t.fleet.read().await,
        &RunQuery {
            agent: Some(request.agent.clone()),
            status: None,
            capability: None,
            refused: None,
            limit: Some(20),
        },
        &visible,
    );
    let mut out = jobs::brief_anomaly(m, &json!(anomaly), &governance::facts(view), &json!(runs)).await?;
    for option in out["brief"]["options"].as_array_mut().into_iter().flatten() {
        let kind = match option["action"].as_str() {
            Some("revoke_agent") => "agent",
            Some("revoke_capability") => "capability",
            _ => continue,
        };
        let target = option["target"].as_str().unwrap_or_default();
        let found = super::investigate::switch_off(&snap.views, kind, target).map(|(exact, _)| exact);
        option["exists"] = json!(found.is_some());
        if let Some(exact) = found {
            option["target"] = json!(exact);
        }
    }
    journal_use(
        &t,
        &c,
        "brief_anomaly",
        &format!("{}:{}", request.agent, request.metric),
        &out,
    )
    .await?;
    ok(out)
}

pub(super) async fn explain<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    Path((source, run)): Path<(String, String)>,
) -> ApiResult {
    let c = caller(&t, &headers, "viewer")?;
    tenant_scope::require_source(&t, &c, &source)?;
    let m = model(&t)?;
    let summary = t
        .fleet
        .read()
        .await
        .run(&source, &run)
        .map_or(Value::Null, |r| json!(r));
    let evidence = fetch_evidence(&t, &c, &source, &run).await?;
    let out = jobs::explain_run(m, &summary, &evidence).await?;
    journal_use(&t, &c, "explain_run", &format!("{source}/{run}"), &out).await?;
    ok(out)
}
