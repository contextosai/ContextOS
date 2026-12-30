//! `POST /api/cases/{id}/investigate`: what the investigator may read, and what Tower
//! itself knows about each switch-off it suggests.

use std::collections::BTreeSet;
use std::sync::Mutex;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use contextos_store::{AppendLog, DocumentStore};
use serde_json::{Value, json};

use super::intelligence::{Host, journal_use, model};
use super::inventory::fetch_evidence;
use super::{ApiError, ApiResult, Caller, Shared, caller_any, ok};
use crate::governance::AgentView;
use crate::intel::investigate::{self, Impact};
use crate::intel::jobs::Tools;

/// Evidence bundles one investigation may read: each is fetched from a runtime and
/// recorded in the journal.
const MAX_BUNDLES: usize = 12;
/// The largest bundle shown to the model, in bytes of JSON.
const MAX_BUNDLE: usize = 96 * 1024;
/// Agents named in an impact.
const NAMED: usize = 20;

struct Investigator<'a, S, L> {
    host: Host<'a, S, L>,
    caller: &'a Caller,
    /// `kind:target` to the sources where it is already switched off.
    revoked: Vec<(String, String)>,
    changes: BTreeSet<String>,
    /// Runs whose evidence was read, which can be older than Tower's recent window.
    read: Mutex<BTreeSet<String>>,
}

impl<S: DocumentStore + 'static, L: AppendLog + 'static> Investigator<'_, S, L> {
    async fn run(&self, input: &Value) -> Value {
        let (Some(source), Some(run)) = (input["source"].as_str(), input["run_id"].as_str()) else {
            return json!({"error": "name a source and a run_id"});
        };
        let id = format!("{source}/{run}");
        let full = {
            let read = self.read.lock().expect("lock");
            !read.contains(&id) && read.len() >= MAX_BUNDLES
        };
        if full {
            return json!({"error": "no more evidence bundles can be read in this investigation"});
        }
        let tower = self.host.tower;
        // The scope check comes first: outside it, a run does not exist.
        let Ok(evidence) = fetch_evidence(tower, self.caller, source, run).await else {
            return json!({"error": "this run's evidence is not available"});
        };
        self.read.lock().expect("lock").insert(id);
        let summary = tower
            .fleet
            .read()
            .await
            .run(source, run)
            .map_or(Value::Null, |r| json!(r));
        let size = evidence.to_string().len();
        if size > MAX_BUNDLE {
            return json!({"source": source, "run_id": run, "summary": summary,
                "evidence": "too large to show; a person can open it in Tower", "bytes": size});
        }
        json!({"source": source, "run_id": run, "summary": summary, "evidence": evidence})
    }
}

#[async_trait::async_trait]
impl<S: DocumentStore + 'static, L: AppendLog + 'static> Tools for Investigator<'_, S, L> {
    async fn call(&self, name: &str, input: &Value) -> Value {
        match name {
            "get_run" => self.run(input).await,
            _ => self.host.call(name, input).await,
        }
    }

    fn exists(&self, kind: &str, id: &str) -> bool {
        match kind {
            "change" => self.changes.contains(id),
            "run" => self.read.lock().expect("lock").contains(id) || self.host.exists(kind, id),
            _ => self.host.exists(kind, id),
        }
    }
}

/// The exact id a runtime matches when `target` is switched off, and the agents that
/// stops. A runtime knows an agent by its id alone, not by Tower's `tenant/id` key: a
/// revoked key would stop nothing, and a revoked id stops that id in every tenant.
pub(super) fn switch_off<'a>(views: &'a [AgentView], kind: &str, target: &str) -> Option<(String, Vec<&'a AgentView>)> {
    let (exact, stopped): (String, Vec<&AgentView>) = match kind {
        "agent" => {
            let id = views
                .iter()
                .find(|v| v.key == target)
                .map_or_else(|| target.to_owned(), |v| v.activity.agent_id.clone());
            let stopped = views.iter().filter(|v| v.activity.agent_id == id).collect();
            (id, stopped)
        }
        "capability" => (
            target.to_owned(),
            views
                .iter()
                .filter(|v| v.graph.iter().any(|c| c.id == target))
                .collect(),
        ),
        _ => return None,
    };
    (!stopped.is_empty()).then_some((exact, stopped))
}

impl<S: Send + Sync, L: Send + Sync> Impact for Investigator<'_, S, L> {
    fn impact(&self, kind: &str, target: &str) -> Option<(String, Value)> {
        let (exact, stopped) = switch_off(&self.host.snap.views, kind, target)?;
        let using = stopped
            .iter()
            .filter(|v| kind == "agent" || v.graph.iter().any(|c| c.id == exact && c.used))
            .count();
        let what = format!("{kind}:{exact}");
        let off: Vec<&String> = self
            .revoked
            .iter()
            .filter(|(revoked, _)| *revoked == what)
            .map(|(_, source)| source)
            .collect();
        let impact = json!({
            "agents": stopped.len(), "agents_using_it": using,
            "named": stopped.iter().take(NAMED).map(|v| &v.key).collect::<Vec<_>>(),
            "already_off_on": off,
            // Whoever sees only some sources is shown only the agents in them.
            "limited": !self.host.visible.is_everything(),
        });
        Some((exact, impact))
    }
}

pub(super) async fn investigate<S: DocumentStore + 'static, L: AppendLog + 'static>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult {
    let c = caller_any(&t, &headers, &["operator", "risk"])?;
    let case = crate::ops::cases::visible_case(&t, &c, &id).await?;
    if case["status"] == "closed" {
        return Err(ApiError::new(StatusCode::CONFLICT, "conflict", "the case is closed"));
    }
    let m = model(&t)?;
    let host = Host::new(&*t, &c).await?;
    let (mut revoked, mut unverified, changes) = {
        let fleet = t.fleet.read().await;
        let sources: Vec<_> = fleet.sources.values().filter(|s| host.visible.source(&s.id)).collect();
        (
            sources
                .iter()
                .flat_map(|s| s.revoked.keys().map(|what| (what.clone(), s.id.clone())))
                .collect::<Vec<_>>(),
            sources
                .iter()
                .filter(|s| s.broken.is_some())
                .map(|s| s.id.clone())
                .collect::<Vec<_>>(),
            fleet
                .changes
                .iter()
                .filter(|ch| host.visible.source(&ch.source))
                .map(|ch| format!("{}/{}", ch.source, ch.sequence))
                .collect(),
        )
    };
    revoked.sort();
    unverified.sort();
    let investigator = Investigator {
        host,
        caller: &c,
        revoked,
        changes,
        read: Mutex::default(),
    };
    // A case takes more lookups than a question.
    let turns = t.config.intelligence.max_turns.saturating_mul(2);
    let mut out = investigate::investigate(m, &investigator, &case, turns).await?;
    // Evidence from these does not count as proof, whatever the report says.
    out["unverified_sources"] = json!(unverified);
    journal_use(&t, &c, "investigate_case", &id, &out).await?;
    ok(out)
}
