//! Tower's HTTP API (`/api/*`), role-checked, with separation of duties enforced here:
//! nobody approves their own review, waiver or guardrail, and the model approves nothing.
//!
//! | Route | Role | Purpose |
//! |---|---|---|
//! | `GET /api/me` | any | the caller's principal, roles and teams |
//! | `GET /api/posture` | viewer | the organisation's governance posture |
//! | `GET /api/agents` | viewer | the inventory |
//! | `GET /api/agents/{key}` | viewer | one agent: facts, authority, findings, activity |
//! | `PUT /api/agents/{key}/declaration` | owner (team) or risk | declare owner, purpose, risk tier, models (a new agent at `proposed`) |
//! | `POST /api/agents/{key}/lifecycle`, `GET /api/lifecycle-requests`, `POST /api/lifecycle-requests/{id}/approve\|reject\|cancel` | owner or risk; approve and reject: risk, not the requester (approve: nor the owner) | lifecycle changes ([`crate::ops::lifecycle`]) |
//! | `POST /api/agents/{key}/review` | risk (not the declarer) | record a risk review of the current authority |
//! | `GET /api/findings` | viewer | findings, most severe first, with status, first seen and owner |
//! | `POST /api/findings/assign` | operator or risk | record a finding's owner (`{"id", "owner"}`) |
//! | `GET /api/anomalies` | viewer | behaviour against each agent's own baseline |
//! | `GET /api/runs` | viewer | recent runs across the fleet |
//! | `GET /api/runs/{source}/{run}/evidence` | viewer | a run's evidence, fetched from its runtime (journalled) |
//! | `GET /api/changes` | viewer | governance changes across the fleet |
//! | `GET /api/access-review`, `POST /api/access-review/attest` | viewer / risk | grants held vs used, stale delegations, dormant agents, expiring waivers and reviews; attest by digest ([`crate::ops::access_review`]) |
//! | `GET /api/break-glass`, `POST /api/break-glass/review` | viewer / risk (not the opener) | break-glass grants and their post-incident review ([`crate::ops::break_glass`]) |
//! | `GET /api/dashboard` | viewer | the governance dashboard: held, denied, waiting, ceilings, drift, evidence ([`crate::ops::dashboard`]) |
//! | `GET/POST /api/cases`, `…/{id}`, `…/{id}/notes\|links\|status`, `…/{id}/report` | viewer / operator or risk | incident cases with a timeline, linked evidence and an exportable report ([`crate::ops::cases`]) |
//! | `GET /api/inventory` | viewer | agents, capabilities, adapters, models and owners, declared or seen ([`crate::ops::inventory`]) |
//! | `GET /api/spend`, `GET /api/agents/{key}/spend` | viewer | model spend, measured vs self-reported ([`crate::ops::spend`]) |
//! | `GET /api/sources` | viewer | runtimes and their verification state |
//! | `GET /api/sources/health` | viewer (key references: admin) | each source's collector state, lag and errors |
//! | `POST /api/sources/probe`, `POST /api/sources` | admin | check, then add, a runtime source (keys by reference only) |
//! | `POST /api/sources/{id}/{pause,resume,retry,reload,remove}` | admin | manage a source, with a reason (journalled) |
//! | `GET/POST /api/guardrails`, `POST …/{id}/activate`, `…/retire` | risk (activate: not the author) | organisation guardrails |
//! | `POST /api/guardrails/preview` | risk | a rule's impact on the current inventory |
//! | `GET/POST /api/waivers`, `POST …/{id}/decide` | owner/risk (decide: risk, not the requester) | time-boxed exceptions |
//! | `POST /api/fleet/revoke`, `POST /api/fleet/restore` | operator | kill switch on every runtime (restore: only without `two_person_restore`) |
//! | `GET /api/revocations` | viewer | what is revoked on every runtime, who did it and what it stops |
//! | `GET/POST /api/revocations/restore-requests`, `POST …/{id}/approve`, `…/{id}/cancel` | operator (approve: not the requester; cancel: the requester) | two-person restore |
//! | `GET /api/inbox` | viewer | open escalations of every runtime, oldest first ([`crate::ops::inbox`]) |
//! | `POST /api/inbox/{source}/{escalation_id}/resolve` | risk or operator (not the agent's declarer or owner) | record how a person resolved an escalation, on its runtime |
//! | `POST /api/ask` | viewer | ask the analyst |
//! | `POST /api/guardrails/draft` | risk | draft a guardrail from an intent |
//! | `POST /api/agents/{key}/assess` | risk or owner | draft an intake review |
//! | `POST /api/anomalies/brief` | operator or risk | brief an anomaly |
//! | `POST /api/cases/{id}/investigate` | operator or risk | investigate an incident case |
//! | `POST /api/runs/{source}/{run}/explain` | viewer | explain a run |
//! | `GET /api/journal`, `GET /api/journal/keys` | viewer / public | Tower's signed journal |

mod decisions;
mod guardrails;
mod intelligence;
pub(crate) mod inventory;
mod investigate;

pub(crate) use decisions::{apply_revocation, revocation_targets};
pub(crate) use intelligence::{journal_use, model};

use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use contextos_store::{AppendLog, DocumentStore};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::Tower;
use crate::collector::wall_clock;
use crate::governance::{self, AgentView, Anomaly, Finding};
use crate::intel::IntelError;
use crate::records::RecordError;

pub(crate) type Shared<S, L> = Arc<Tower<S, L>>;

pub use crate::callers::{Caller, Callers};

// ---- errors ----

#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
}

impl ApiError {
    pub(crate) fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }
    pub(crate) fn bad(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNPROCESSABLE_ENTITY, "invalid", message)
    }
    pub(crate) fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "forbidden", message)
    }
    /// What the caller is told.
    pub(crate) fn message(&self) -> &str {
        &self.message
    }
    pub(crate) fn not_found(what: &str) -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found", format!("No such {what}."))
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut response = (
            self.status,
            axum::Json(json!({"error": {"code": self.code, "message": self.message}})),
        )
            .into_response();
        if self.status == StatusCode::UNAUTHORIZED {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, "Bearer".parse().expect("static"));
        }
        response
    }
}

impl From<RecordError> for ApiError {
    fn from(e: RecordError) -> Self {
        match e {
            RecordError::Invalid(m) => Self::bad(m),
            RecordError::NotFound => Self::not_found("record"),
            RecordError::Forbidden(m) => Self::forbidden(m),
            RecordError::Conflict(m) => Self::new(StatusCode::CONFLICT, "conflict", m),
            RecordError::Store(_) | RecordError::Journal => Self::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "unavailable",
                "Tower's store or journal is unavailable.",
            ),
            RecordError::JournalPending => Self::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "journal_pending",
                "The change is saved, but its journal entry could not be written yet. It is journaled \
                 before this collection changes again; no other change is accepted until then.",
            ),
        }
    }
}

impl From<IntelError> for ApiError {
    fn from(e: IntelError) -> Self {
        let status = match e {
            IntelError::Off => StatusCode::NOT_IMPLEMENTED,
            IntelError::Refusal(_) | IntelError::Truncated | IntelError::Malformed(_) => {
                StatusCode::UNPROCESSABLE_ENTITY
            }
            IntelError::Http(_) | IntelError::Api { .. } => StatusCode::BAD_GATEWAY,
        };
        Self::new(status, "intelligence", e.to_string())
    }
}

pub(crate) type ApiResult = Result<Response, ApiError>;

#[allow(clippy::unnecessary_wraps)] // handlers return ApiResult throughout
pub(crate) fn ok(value: Value) -> ApiResult {
    Ok(axum::Json(value).into_response())
}

pub(crate) fn caller<S, L>(t: &Tower<S, L>, headers: &HeaderMap, role: &str) -> Result<Caller, ApiError> {
    let header = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok());
    let caller = t
        .callers
        .authenticate(header)
        .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "unauthorized", "Authentication required."))?;
    if !caller.has(role) {
        return Err(ApiError::forbidden(format!("This needs the {role} role.")));
    }
    Ok(caller)
}

/// A caller holding any of `roles`.
pub(crate) fn caller_any<S, L>(t: &Tower<S, L>, headers: &HeaderMap, roles: &[&str]) -> Result<Caller, ApiError> {
    let c = caller(t, headers, "viewer")?;
    if roles.iter().any(|r| c.has(r)) {
        Ok(c)
    } else {
        Err(ApiError::forbidden(format!(
            "This needs one of the roles: {}.",
            roles.join(", ")
        )))
    }
}

pub(crate) fn body<T: serde::de::DeserializeOwned>(bytes: &Bytes) -> Result<T, ApiError> {
    if bytes.len() > 512 * 1024 {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "too_large",
            "The body is too large.",
        ));
    }
    let value =
        contextos_contract::ingress::parse_strict(bytes, 512 * 1024).map_err(|e| ApiError::bad(e.to_string()))?;
    serde_json::from_value(value).map_err(|e| ApiError::bad(e.to_string()))
}

// ---- snapshot ----

pub(crate) struct Snapshot {
    pub(crate) views: Vec<AgentView>,
    pub(crate) findings: Vec<Finding>,
    pub(crate) anomalies: Vec<Anomaly>,
    pub(crate) guardrails: Value,
    pub(crate) now: String,
}

pub(crate) async fn snapshot<S: DocumentStore, L: AppendLog>(t: &Tower<S, L>) -> Result<Snapshot, ApiError> {
    let declarations = t.records.load("declarations").await?;
    let reviews = t.records.load("reviews").await?;
    let guardrails = t.records.load("guardrails").await?;
    let waivers = t.records.load("waivers").await?;
    let break_glass_reviews = t.records.load("break_glass_reviews").await?;
    let now = wall_clock();
    let fleet = t.fleet.read().await;
    let views = governance::views(&fleet, &declarations, &reviews, &now);
    let mut findings = governance::findings(&fleet, &views, &guardrails, &waivers, &now);
    findings.extend(governance::break_glass::findings(&fleet, &break_glass_reviews));
    let anomalies = governance::anomalies(&fleet);
    Ok(Snapshot {
        views,
        findings,
        anomalies,
        guardrails,
        now,
    })
}

pub(crate) fn add_days(now: &str, days: u32) -> String {
    let micros = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_micros()).unwrap_or(0))
        + i64::from(days) * 86_400_000_000;
    let _ = now;
    contextos_contract::validation::format_unix_micros(micros)
}

// ---- journal ----

#[derive(Deserialize)]
struct JournalQuery {
    #[serde(default)]
    from: Option<u64>,
    #[serde(default)]
    limit: Option<usize>,
}

async fn journal<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    Query(q): Query<JournalQuery>,
) -> ApiResult {
    caller(&t, &headers, "viewer")?;
    let log = t.records.journal().log();
    let head = log
        .head(crate::records::NAMESPACE)
        .await
        .ok()
        .flatten()
        .map_or(0, |r| r.sequence);
    let unavailable = |_| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            "The journal is unavailable.",
        )
    };
    // Entries archived and trimmed from the store are read from the archive.
    let trimmed = log
        .anchor(crate::records::NAMESPACE)
        .await
        .map_err(unavailable)?
        .map_or(0, |a| a.row.sequence);
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let from = match q.from {
        Some(from) if from <= trimmed => {
            return Err(ApiError::new(
                StatusCode::GONE,
                "journal_trimmed",
                format!(
                    "Journal entries through {trimmed} are archived and trimmed from the store; read them from the \
                     journal archive, or page from {}.",
                    trimmed + 1
                ),
            ));
        }
        Some(from) => from,
        None => head.saturating_sub(limit as u64 - 1).max(trimmed + 1),
    };
    let rows = log
        .range(crate::records::NAMESPACE, from, limit)
        .await
        .map_err(unavailable)?;
    ok(
        json!({"entries": rows.into_iter().map(|r| r.body).collect::<Vec<_>>(), "head": head,
        "trimmed_through": trimmed}),
    )
}

async fn journal_keys<S, L>(State(t): State<Shared<S, L>>) -> ApiResult {
    ok(t.journal_keys.clone())
}

pub fn router<S, L>(tower: Arc<Tower<S, L>>) -> Router
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let console = tower.console.clone().map_or_else(Router::new, crate::console::routes);
    let router = Router::new()
        .merge(console)
        .merge(crate::ops::routes::<S, L>())
        .route("/healthz", get(|| async { "ok" }))
        .route("/api/me", get(inventory::me::<S, L>))
        .route("/api/posture", get(inventory::posture::<S, L>))
        .route("/api/agents", get(inventory::agents::<S, L>))
        .route("/api/agents/{key}", get(inventory::agent::<S, L>))
        .route("/api/agents/{key}/declaration", put(decisions::declare::<S, L>))
        .route("/api/agents/{key}/review", post(decisions::review::<S, L>))
        .route("/api/agents/{key}/assess", post(intelligence::assess::<S, L>))
        .route("/api/findings", get(inventory::findings::<S, L>))
        .route("/api/findings/assign", post(crate::finding_ledger::assign::<S, L>))
        .route("/api/anomalies", get(inventory::anomalies::<S, L>))
        .route("/api/anomalies/brief", post(intelligence::brief::<S, L>))
        .route("/api/runs", get(inventory::runs::<S, L>))
        .route("/api/runs/{source}/{run}/evidence", get(inventory::evidence::<S, L>))
        .route("/api/runs/{source}/{run}/explain", post(intelligence::explain::<S, L>))
        .route("/api/changes", get(inventory::changes::<S, L>))
        .route("/api/sources", get(inventory::sources::<S, L>))
        .route(
            "/api/guardrails",
            get(guardrails::guardrails::<S, L>).post(guardrails::create_guardrail::<S, L>),
        )
        .route("/api/guardrails/preview", post(guardrails::preview::<S, L>))
        .route("/api/guardrails/draft", post(guardrails::draft_guardrail::<S, L>))
        .route("/api/guardrails/{id}/activate", post(guardrails::activate::<S, L>))
        .route("/api/guardrails/{id}/retire", post(guardrails::retire::<S, L>))
        .route(
            "/api/waivers",
            get(decisions::waivers::<S, L>).post(decisions::request_waiver::<S, L>),
        )
        .route("/api/waivers/{id}/decide", post(decisions::decide_waiver::<S, L>))
        .route("/api/fleet/revoke", post(decisions::revoke::<S, L>))
        .route("/api/fleet/restore", post(decisions::restore::<S, L>))
        .route("/api/ask", post(intelligence::ask::<S, L>))
        .route("/api/cases/{id}/investigate", post(investigate::investigate::<S, L>))
        .route("/api/journal", get(journal::<S, L>))
        .route("/api/journal/keys", get(journal_keys::<S, L>))
        .route_layer(axum::middleware::from_fn_with_state(
            tower.clone(),
            crate::tenant_scope::gate::<S, L>,
        ))
        .layer(tower_http::set_header::SetResponseHeaderLayer::overriding(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static("no-store"),
        ))
        .layer(tower_http::set_header::SetResponseHeaderLayer::overriding(
            header::X_CONTENT_TYPE_OPTIONS,
            header::HeaderValue::from_static("nosniff"),
        ))
        .layer(tower_http::limit::RequestBodyLimitLayer::new(1024 * 1024))
        .layer(tower_http::catch_panic::CatchPanicLayer::new())
        .with_state(tower.clone());
    crate::operations::wrap(router, &tower)
}
