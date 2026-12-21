//! The tenant boundary: which runtime sources a caller may see and act on.
//!
//! A key or a single sign-on group can be limited to some sources, by id or by the
//! business unit a source is configured with:
//!
//! ```toml
//! [[api_keys]]
//! principal_id = "payments-risk"
//! roles = ["risk"]
//! sources = ["payments-eu"]
//! business_units = ["payments"]
//! ```
//!
//! A caller without a limit sees the whole organisation. A limited caller:
//!
//! - sees only the agents that run solely on its sources. An agent that also runs on a
//!   source outside the scope carries that source's activity in its counts, so it is
//!   shown only to callers who can see every source it runs on;
//! - sees the findings of those agents and of its sources, the runs, changes and
//!   escalations of its sources, and only its sources;
//! - can open evidence, declare, review, assign and resolve only inside the scope; a
//!   target outside it answers as if it did not exist;
//! - cannot use any other route. Each route is opened to limited callers only after it
//!   filters by scope ([`ROUTES`]), so a new view never leaks across tenants by default.

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::extract::{MatchedPath, Request, State};
use axum::http::{Method, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde::Serialize;

use crate::api::{ApiError, Caller, Snapshot};
use crate::fleet::AgentActivity;
use crate::governance::Finding;

/// The sources a key or group is limited to.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Scope {
    /// Source ids.
    pub sources: BTreeSet<String>,
    /// Business units: every source configured with one of them.
    pub business_units: BTreeSet<String>,
}

impl Scope {
    /// `None` when both lists are empty: no limit.
    pub fn from_lists(sources: &[String], business_units: &[String]) -> Option<Self> {
        if sources.is_empty() && business_units.is_empty() {
            return None;
        }
        Some(Self {
            sources: sources.iter().cloned().collect(),
            business_units: business_units.iter().cloned().collect(),
        })
    }

    /// Checks a key's or group's limit: no empty names, and no `admin` role, which
    /// manages the whole organisation's sources and passes every role check.
    pub fn check(owner: &str, roles: &[String], sources: &[String], business_units: &[String]) -> Result<(), String> {
        if sources.iter().chain(business_units).any(|s| s.trim().is_empty()) {
            return Err(format!("{owner}: sources and business_units must not hold empty names"));
        }
        if (!sources.is_empty() || !business_units.is_empty()) && roles.iter().any(|r| r == "admin") {
            return Err(format!(
                "{owner}: the admin role covers the whole organisation and cannot be limited to sources"
            ));
        }
        Ok(())
    }
}

/// What one caller may see: `None` is the whole organisation.
#[derive(Debug, Clone)]
pub struct Visible(Option<BTreeSet<String>>);

impl Visible {
    /// The whole organisation.
    pub fn everything() -> Self {
        Self(None)
    }

    /// The caller's sources, resolving business units against the sources Tower has.
    pub fn of(caller: &Caller, sources: &crate::registry::Registry) -> Self {
        let Some(scope) = &caller.scope else {
            return Self(None);
        };
        let mut ids = scope.sources.clone();
        for listed in sources.listed() {
            if listed
                .source
                .config
                .business_unit
                .as_ref()
                .is_some_and(|bu| scope.business_units.contains(bu))
            {
                ids.insert(listed.source.id().to_owned());
            }
        }
        Self(Some(ids))
    }

    pub fn is_everything(&self) -> bool {
        self.0.is_none()
    }

    pub fn source(&self, id: &str) -> bool {
        self.0.as_ref().is_none_or(|ids| ids.contains(id))
    }

    /// An agent is visible when every source it runs on is.
    pub fn agent(&self, activity: &AgentActivity) -> bool {
        self.agent_sources(&activity.sources)
    }

    /// An agent that runs on `sources` is visible when every one of them is.
    pub fn agent_sources(&self, sources: &BTreeSet<String>) -> bool {
        self.0
            .as_ref()
            .is_none_or(|ids| !sources.is_empty() && sources.iter().all(|s| ids.contains(s)))
    }

    /// A finding is visible when its agent and its source are; a finding about
    /// neither (an organisation-wide one) only to an unlimited caller.
    pub fn finding(&self, finding: &Finding, agents: &BTreeSet<&str>) -> bool {
        if self.0.is_none() {
            return true;
        }
        let source_ok = finding.source.as_deref().is_none_or(|s| self.source(s));
        match finding.agent.as_deref() {
            Some(agent) => agents.contains(agent) && source_ok,
            None => finding.source.is_some() && source_ok,
        }
    }

    /// Keeps only what the caller may see.
    pub(crate) fn snapshot(&self, snap: &mut Snapshot) {
        if self.0.is_none() {
            return;
        }
        snap.views.retain(|v| self.agent(&v.activity));
        let keys: BTreeSet<String> = snap.views.iter().map(|v| v.key.clone()).collect();
        let agents: BTreeSet<&str> = keys.iter().map(String::as_str).collect();
        snap.findings.retain(|f| self.finding(f, &agents));
        snap.anomalies.retain(|a| agents.contains(a.agent.as_str()));
    }

    /// The scope as `/api/me` reports it.
    pub fn sources(&self) -> Option<&BTreeSet<String>> {
        self.0.as_ref()
    }
}

/// Routes a limited caller may use: each filters by [`Visible`] or checks its target.
pub const ROUTES: &[(&str, &str)] = &[
    ("GET", "/api/me"),
    ("GET", "/api/posture"),
    ("GET", "/api/agents"),
    ("GET", "/api/agents/{key}"),
    ("PUT", "/api/agents/{key}/declaration"),
    ("POST", "/api/agents/{key}/review"),
    ("GET", "/api/findings"),
    ("POST", "/api/findings/assign"),
    ("GET", "/api/anomalies"),
    ("GET", "/api/runs"),
    ("GET", "/api/runs/{source}/{run}/evidence"),
    ("GET", "/api/changes"),
    ("GET", "/api/sources"),
    ("GET", "/api/inbox"),
    ("POST", "/api/inbox/{source}/{escalation_id}/resolve"),
    ("GET", "/api/journal/keys"),
    ("GET", "/api/approval-requests"),
    ("POST", "/api/approval-requests/{id}/decide"),
];

fn opened(method: &Method, path: &str) -> bool {
    ROUTES.iter().any(|(m, p)| *m == method.as_str() && *p == path)
}

/// Refuses a limited caller on every `/api` route not in [`ROUTES`].
pub(crate) async fn gate<S, L>(
    State(t): State<Arc<crate::Tower<S, L>>>,
    path: Option<MatchedPath>,
    request: Request,
    next: Next,
) -> Response {
    if let Some(path) = &path
        && path.as_str().starts_with("/api/")
        && !opened(request.method(), path.as_str())
    {
        let header = request
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok());
        if t.callers.authenticate(header).is_some_and(|c| c.scope.is_some()) {
            return ApiError::forbidden(
                "This view covers the whole organisation; your access is limited to some sources.",
            )
            .into_response();
        }
    }
    next.run(request).await
}

/// What `t` lets `caller` see.
pub(crate) fn visible<S, L>(t: &crate::Tower<S, L>, caller: &Caller) -> Visible {
    Visible::of(caller, &t.sources)
}

/// The caller's snapshot, filtered to its scope.
pub(crate) async fn snapshot<S, L>(t: &crate::Tower<S, L>, caller: &Caller) -> Result<(Snapshot, Visible), ApiError>
where
    S: contextos_store::DocumentStore,
    L: contextos_store::AppendLog,
{
    let mut snap = crate::api::snapshot(t).await?;
    let visible = visible(t, caller);
    visible.snapshot(&mut snap);
    Ok((snap, visible))
}

/// The agent `key`, if the caller may see it; otherwise "not found".
pub(crate) async fn require_agent<S, L>(t: &crate::Tower<S, L>, caller: &Caller, key: &str) -> Result<(), ApiError> {
    let visible = visible(t, caller);
    if visible.is_everything() {
        return Ok(());
    }
    let fleet = t.fleet.read().await;
    match fleet.agents.get(key) {
        Some(a) if visible.agent(a) => Ok(()),
        _ => Err(ApiError::not_found("agent")),
    }
}

/// The source `id`, if the caller may see it; otherwise "not found".
pub(crate) fn require_source<S, L>(t: &crate::Tower<S, L>, caller: &Caller, id: &str) -> Result<(), ApiError> {
    if visible(t, caller).source(id) {
        Ok(())
    } else {
        Err(ApiError::not_found("source"))
    }
}
