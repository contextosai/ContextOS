//! HTTP API.
//!
//! | Route | Scope | Purpose |
//! |---|---|---|
//! | `GET /healthz` | – | liveness |
//! | `GET /readyz` | – | store reachable and OIDC keys loaded |
//! | `GET /metrics` | – | Prometheus metrics |
//! | `GET /v1/openapi.json` | – | this API as OpenAPI 3.1 (`openapi/contextosd.v1.json`) |
//! | `POST /v1/compile` | `compile` | compile a pinned Context Pack for a request |
//! | `POST /v1/plan` | `compile` | a decision plan: what a pack lets the run context's principal do for an intent, before any request |
//! | `POST /v1/contracts/negotiate` | `admit` | negotiate an execution contract against this deployment |
//! | `POST /v1/schemas/{doc}/validate` | – (authenticated) | validate a payload against a published schema |
//! | `GET /v1/audit/verify` | `audit:read` | verify the caller tenant's audit chain |
//! | `GET /v1/audit/archive` | `audit:read` | how far the caller tenant's chain is sealed into the archive ([`crate::audit_archive`]) |
//! | `GET /v1/deployment` | – (authenticated) | the caller's identity and scopes, and what this deployment enforces |
//! | `GET /v1/packs` | `audit:read` | the caller tenant's loaded Context Packs |
//! | `POST /v1/packs/reload` | `control` | re-read the pack sources and add new pack versions (see [`crate::pack_registry`]) |
//! | `GET /v1/config` | `config` | the configuration this replica runs: text, digest, effective values, posture |
//! | `POST /v1/config/validate` | `config` | dry-run a proposed configuration: errors, effective values, classified changes |
//! | `/v1/guards…` | `config` / `config` or `audit:read` | versioned guard documents: draft, two-person approval, staging, activation, rollback, simulation ([`crate::guard_documents`]) |
//! | `POST /v1/runs/{run_id}/checkpoint` | `dispatch` | save the orchestrator's checkpoint (current executor; optimistic on revision) |
//! | `GET /v1/runs/{run_id}/checkpoint` | `dispatch` | the latest checkpoint, for the executor that takes over |
//! | `GET/POST /v1/runs/{run_id}/work` | `dispatch` | discover/publish advisory peer tasks |
//! | `GET/POST /v1/runs/{run_id}/work/{task_id}` | `dispatch` | inspect or conditionally claim, renew, release, complete |
//! | `GET/POST /v1/runs/{run_id}/findings` | `dispatch` | list or publish the team's findings (claims, or observations bound to recorded tool calls) |
//! | `POST /v1/runs/{run_id}/findings/{finding_id}/invalidate` | `dispatch` | falsify a finding (author, or citing an observed refutation); dependents become suspect |
//! | `GET /v1/runs/{run_id}/notices` | `dispatch` | this run's unacknowledged peer notices (also attached to its tool results) |
//! | `POST /v1/runs/{run_id}/notices/ack` | `dispatch` | acknowledge notices through a sequence |
//! | `POST /v1/runs/{run_id}/usage/reserve` | `dispatch` | reserve budget for a model call or a replan |
//! | `POST /v1/runs/{run_id}/usage/claim` | `meter` | claim a model-call reservation for the one call a metering gateway forwards; returns what it covers |
//! | `POST /v1/runs/{run_id}/usage/settle` | `meter` or `dispatch` | settle it: measured by a meter, or the whole reservation if self-reported |
//! | `GET/POST /v1/legal-holds`, `POST /v1/legal-holds/{hold_id}/release` | `control` | legal holds that keep runs from erasure ([`crate::privacy_api`]) |
//! | `GET /v1/break-glass`, `POST /v1/break-glass`, `POST /v1/break-glass/{grant_id}/close` | `control` / `break_glass` | incident grants that lift change windows or open breakers ([`crate::break_glass_api`]) |
//! | `POST /v1/agent-releases/evaluations`, `…/query` | `evaluate` / `audit:read` | evaluation results on agent releases ([`crate::release_evaluations_api`]) |
//! | `POST /v1/subjects/runs`, `POST /v1/subjects/erase` | `control` | a data subject's runs, and erasing them (deletion requests) |
//! | `POST /v1/runs/{run_id}/erase` | `control` | erase a finished run's personal content (replay case, compiled context), leaving audited tombstones |
//! | `GET /v1/rollouts` | `control` | the tenant's staged rollouts |
//! | `POST /v1/rollouts` | `control` | route a percentage of a baseline pack's new runs to a candidate pack (optionally shadow-diffing the rest) |
//! | `POST /v1/rollouts/clear` | `control` | return all of a baseline's new runs to it |
//! | `POST /v1/runs/{run_id}/feedback` | `evaluate` (independent) | file an operator correction or override, with the run's replay case as obligation |
//! | `POST /v1/escalations/{escalation_id}/recover-workload` | `control` | lift a run hold with fresh evidence and independent review |
//! | `GET /v1/escalations` | `audit:read` | the tenant's open policy escalations, oldest first |
//! | `POST /v1/escalations/{escalation_id}/resolve` | `control` | record how a human resolved an escalation (`handled`/`dismissed`); grants nothing |
//! | `GET /v1/feedback` | `audit:read` | the tenant's open feedback (the replay corpus a change must pass) |
//! | `POST /v1/feedback/{feedback_id}/close` | `control` | close feedback as fixed/still_failing/invalid/superseded, with evidence |
//! | `POST /v1/conformance/assess` | `audit:read` | assess a conformance report for this deployment against configured trust anchors; audited |
//! | `GET /v1/audit/keys` | – | the audit signing public keys, for independent verification (`ctx audit-verify`) |
//! | `GET /v1/revocations` | `control` | the tenant's revoked targets (kill switch) |
//! | `POST /v1/revocations` | `control` | revoke a `tenant`, `pack`, `agent`, `adapter` or `capability`: refused at the next dispatch and admission |
//! | `POST /v1/revocations/restore` | `control` | restore a revoked target |
//! | `GET /v1/audit/entries?from=&limit=` | `audit:read` | page the signed audit chain out (with the chain's `head`) |
//! | `POST /v1/runs/{run_id}/decisions` | `dispatch` | record a DecisionRecord (lineage verified, evidence gate enforced) and its replay packet |
//! | `POST /v1/runs/{run_id}/decisions/{record_id}/scores` | `evaluate` (without `admit`/`dispatch`) | an independent evaluator's score of a decision, signed into the audit chain |
//! | `POST /v1/runs/{run_id}/operations/{operation_id}/evaluations` | `evaluate` (without `admit`/`dispatch`) | an independent evaluator's verdict on one tool call (OpenTelemetry evaluation fields), signed into the audit chain |
//! | `GET /v1/runs/{run_id}/replay-case` | `audit:read` | the run's admission inputs as a release-gate case (`ctx gate`) |
//! | `GET /v1/runs/{run_id}/evidence` | `audit:read` | the run's evidence bundle |
//! | `POST /v1/runs` | `admit` | compile, negotiate and admit a run (pins policy, opens ledgers) |
//! | `POST /v1/runs` with `delegation` | `admit` | admit a delegated child run (narrowed lane, sub-budget reserved from the parent) |
//! | `POST /v1/runs/{run_id}/mcp` | `dispatch` | MCP server for the run: `tools/list` of surfaced capabilities, governed `tools/call` |
//! | `POST/DELETE /v1/mcp/{profile}` | `admit` + `dispatch` | stable MCP endpoint: `initialize` admits a run from the profile, `Mcp-Session-Id` names it, `DELETE` completes it |
//! | `POST /v1/runs/{run_id}/memory` | `dispatch` | govern a memory lifecycle operation against trusted memory policy |
//! | `GET /v1/memory/{record_id}` | `audit:read` | a memory's current governed lifecycle state |
//! | `GET /v1/runs/{run_id}` | `dispatch` | lifecycle status and current executor generation |
//! | `GET /v1/runs/{run_id}/workload/schedule` | `dispatch` | plan the next verifier measurement |
//! | `GET/PUT /v1/runs/{run_id}/workload` | `dispatch` | inspect or renew a verifier-bound workload |
//! | `POST /v1/runs/{run_id}/takeover` | `dispatch` | move the run to a new executor; the old generation goes stale |
//! | `POST /v1/runs/{run_id}/complete` | `dispatch` | complete the run (no unresolved effect, open child or work in flight) |
//! | `POST /v1/runs/{run_id}/fail` | `dispatch` | mark the run failed |
//! | `POST /v1/runs/{run_id}/cancel` | `admit` | cancel the run and its children; stops dispatch, settles children |
//! | `POST /v1/runs/{run_id}/close` | `admit` | close a delegated child (`accept`/`reject`) and settle its usage into the parent |
//! | `POST /v1/runs/{run_id}/tool-calls` | `dispatch` | govern and dispatch one tool call |
//! | `POST /v1/runs/{run_id}/tool-calls/check` | `dispatch` | govern one tool call without effect: would dispatch proceed, and why not (audited) |
//! | `POST /v1/runs/{run_id}/operations/{operation_id}/input` | `dispatch` | answer a tool's `input_required` and continue the same operation |
//! | `POST /v1/runs/{run_id}/operations/{operation_id}/reconcile` | `reconcile` | resolve an unknown effect by provider query or evidenced operator assertion |
//! | `POST /v1/runs/{run_id}/operations/{operation_id}/outcome` | `outcome:report` | a witness's signed observation that an applied effect reached its postcondition |
//! | `GET /v1/runs/{run_id}/compensations` | `dispatch` | the run's compensable effects and where each stands |
//! | `POST /v1/runs/{run_id}/operations/{operation_id}/compensate` | `dispatch` | compensate one applied effect with its declared capability, governed as a new operation |
//! | `POST /v1/runs/{run_id}/compensate` | `dispatch` | compensate the run's applied effects newest first, stopping at any in doubt |
//!
//! Effectful routes (tool calls, input, reconcile, compensate, close, complete, fail) require the
//! `ContextOS-Executor-Generation` header returned by admission or takeover.
//!
//! Every body is parsed with strict ingress (duplicate keys rejected). Every request is
//! bound to the caller's tenant; a mismatched tenant is refused without detail.

use std::sync::Arc;
use std::time::Instant;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{MatchedPath, Path, Query, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use contextos_audit::{AuditWriter, DecisionError, KeyRing, verify_tenant_chain_part};
use contextos_contract::ingress::parse_strict;
use contextos_contract::schema::{SchemaDoc, SchemaTarget, validate};
use contextos_contract::types::{ContextPack, InvokeRequest, RunContext};
use contextos_contract::validation::is_contract_timestamp;
use contextos_gateway::{
    AdmissionError, AdmissionRequest, BudgetLimits, CheckpointRefusal, CloseDecision, Continuation, DecisionRefusal,
    DecisionReport, ErasureError, Gateway, MAX_CHECKPOINT_BYTES, Ownership, REVOCATION_KINDS, RevocationError,
    RunAdmission, ScoreRefusal, ScoreReport, TaskAuthorization, WorkCommand, WorkError, WorkTaskInput, admit_run,
    is_erased,
};
use contextos_kernel::{
    CompileDeps, CompileError, ContextPackCompiler, STANDARD_PROFILE_REGISTRY, negotiate_execution_contract,
};
use contextos_store::{AppendLog, DocKey, DocKind, DocumentStore};
use serde_json::{Value, json};

use crate::auth::{Authenticator, Caller};
use crate::guard_documents::api as guard_api;
use crate::metrics::Metrics;

/// A loaded, validated Context Pack.
#[derive(Debug)]
pub struct LoadedPack {
    pub tenant_id: String,
    /// Canonical digest of the pack document: one reference, one content.
    pub sha256: String,
    pub compiler: ContextPackCompiler,
    /// The trusted key that signed it, when `[pack_signing]` is set.
    pub signed_by: Option<String>,
}

pub struct AppState<S, L> {
    pub store: Arc<S>,
    pub audit: Arc<AuditWriter<L>>,
    pub audit_keys: KeyRing,
    pub auth: Authenticator,
    pub metrics: Arc<Metrics>,
    pub packs: crate::pack_registry::PackRegistry,
    /// `RuntimeSupportDeclaration` for this deployment.
    pub support: Value,
    pub max_body_bytes: usize,
    /// Governed dispatch; `None` when no fact providers are configured.
    pub gateway: Option<Arc<Gateway<S, L>>>,
    pub trust_domain: String,
    pub gateway_principal_id: String,
    pub limits: Arc<crate::limits::Limiter>,
    /// Conformance trust anchors.
    pub conformance: crate::config::ConformanceConfig,
    /// Concurrent shadow diffs at most; beyond it a diff is skipped, never queued.
    pub shadow_slots: Arc<tokio::sync::Semaphore>,
    /// `[guards] required_release_refs` (resolved for the mode).
    pub required_release_refs: Vec<String>,
    /// `[guards] require_user_role` (resolved for the mode).
    pub require_user_role: bool,
    /// `[guards] require_task_authorization`.
    pub require_task_authorization: bool,
    /// Whether recalled memory without a memory-governance service is admitted.
    pub trust_supplied_memory: bool,
    /// Whether a run's declared agent must be one its caller's credential names.
    pub agent_binding: crate::agent_binding::AgentBinding,
    /// Whether a run's declared user must be the user its caller acts for.
    pub user_binding: crate::user_binding::UserBinding,
    /// Whether a run's intent must be one its Context Pack governs.
    pub pack_intents: crate::pack_intents::PackIntents,
    /// What may satisfy a decision's evidence gate.
    pub evidence: crate::evidence_admission::EvidenceMode,
    /// Issuers whose attestations set evidence labels under strict evidence.
    pub evidence_issuers: Arc<crate::evidence_issuers::Issuers>,
    /// What each gated requirement's evidence must be about.
    pub evidence_subjects: Arc<Vec<crate::evidence_subjects::EvidenceSubject>>,
    /// Evaluator releases with a fit calibration record; `None` without the guard.
    pub calibrated_evaluators: Option<Arc<std::collections::BTreeSet<String>>>,
    /// `[server] public_url`, for protected resource metadata.
    pub public_url: Option<String>,
    /// `[guards.models]`: which models runs may use.
    pub models: Option<contextos_gateway::model_allowlist::ModelPolicy>,
    /// `[kill_switch] global_principals`: who may revoke every tenant at once.
    pub global_kill_switch: Vec<crate::config::TenantPrincipal>,
    /// `[guards] quarantine_releasers`: who may release a quarantine (empty: any `control`).
    pub quarantine_releasers: Vec<crate::config::TenantPrincipal>,
    /// `[server.tls] spiffe_agents` (see [`crate::svid`]).
    pub spiffe_agents: Option<std::collections::BTreeMap<String, String>>,
    /// Stable MCP endpoints by profile id ([`crate::mcp_profiles`]).
    pub mcp_profiles: std::collections::BTreeMap<String, crate::mcp_profiles::McpProfile>,
    /// Browser origins that may call the MCP endpoint.
    pub mcp_origins: crate::mcp_transport::AllowedOrigins,
    /// [`crate::deployment_summary`], served at `GET /v1/deployment`.
    pub deployment: Value,
    /// The configuration this replica runs (see [`crate::configs`]).
    pub running: Arc<crate::configs::Running>,
    /// Tool calls running on their own tasks (see [`crate::in_flight`]).
    pub in_flight: Arc<crate::in_flight::InFlight>,
    /// Whether this replica runs the leader-only tasks.
    pub leader: Arc<std::sync::atomic::AtomicBool>,
    /// Tenants' guard documents: what they are checked against, what this replica
    /// applied (see [`crate::guard_documents`]).
    pub guard_documents: Arc<crate::guard_documents::GuardRuntime>,
}

impl<S, L> std::fmt::Debug for AppState<S, L> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppState")
            .field("packs", &self.packs)
            .finish_non_exhaustive()
    }
}

pub use crate::http::{ApiError, OPENAPI};
pub(crate) use crate::http::{
    ApiResult, audit_keys, authorize, healthz, metrics, openapi, parse_body, readyz, request_span, same_tenant,
    schema_check,
};

pub(crate) fn dispatch_gateway<S, L>(state: &AppState<S, L>) -> Result<&Arc<Gateway<S, L>>, ApiError> {
    state.gateway.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_IMPLEMENTED,
            "dispatch_disabled",
            "Governed dispatch is not configured on this deployment.",
        )
    })
}

async fn observe<S, L>(State(state): State<Arc<AppState<S, L>>>, request: Request, next: Next) -> Response {
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map_or_else(|| "unmatched".to_owned(), |p| p.as_str().to_owned());
    let started = Instant::now();
    let response = next.run(request).await;
    state
        .metrics
        .observe(&route, response.status().as_u16(), started.elapsed());
    response
}

/// Builds the router with security middleware: body limit, timeout, panic isolation
/// and per-route metrics.
pub fn router<S, L>(state: Arc<AppState<S, L>>, request_timeout: std::time::Duration) -> Router
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let max_body = state.max_body_bytes;
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz::<S, L>))
        .route("/metrics", get(metrics::<S, L>))
        .route("/v1/openapi.json", get(openapi))
        .route("/v1/compile", post(compile::<S, L>))
        .route("/v1/plan", post(crate::decision_plans::plan::<S, L>))
        .route("/v1/contracts/negotiate", post(negotiate::<S, L>))
        .route("/v1/schemas/{doc}/validate", post(validate_schema::<S, L>))
        .route(
            "/v1/audit/verify",
            get(audit_verify::<S, L>).layer(axum::Extension(validation::VerifyBudget(request_timeout / 2))),
        )
        .route("/v1/audit/archive", get(audit_archive::<S, L>))
        .route("/v1/audit/entries", get(audit_entries::<S, L>))
        .route("/v1/audit/keys", get(audit_keys::<S, L>))
        .route("/v1/deployment", get(deployment::<S, L>))
        .route("/v1/packs", get(list_packs::<S, L>))
        .route("/v1/packs/reload", post(crate::pack_registry::reload_handler::<S, L>))
        .route("/v1/guarantees", get(list_guarantees::<S, L>))
        .route(
            "/v1/guarantees/{id}/resources/{resource_digest}",
            get(shared_exposure::<S, L>),
        )
        .route(
            "/v1/guarantees/{id}/holds",
            get(crate::exposure::resources_with_holds::<S, L>),
        )
        .route(
            "/v1/guarantees/{id}/imports",
            post(crate::exposure_import::import_exposure::<S, L>),
        )
        .route(
            "/v1/guarantees/{id}/resources/{resource_digest}/holds",
            get(crate::exposure::exposure_holds::<S, L>),
        )
        .route("/v1/config", get(running_config::<S, L>))
        .route("/v1/api-keys", get(crate::api_keys::list::<S, L>))
        .route("/v1/api-keys/revoke", post(crate::api_keys::revoke::<S, L>))
        .route("/v1/config/validate", post(validate_config::<S, L>))
        .route("/v1/guards", get(guard_api::status::<S, L>))
        .route(
            "/v1/guards/versions",
            get(guard_api::list::<S, L>).post(guard_api::draft::<S, L>),
        )
        .route("/v1/guards/versions/{version}", get(guard_api::get::<S, L>))
        .route(
            "/v1/guards/versions/{version}/propose",
            post(guard_api::propose::<S, L>),
        )
        .route(
            "/v1/guards/versions/{version}/approve",
            post(guard_api::approve::<S, L>),
        )
        .route("/v1/guards/versions/{version}/reject", post(guard_api::reject::<S, L>))
        .route("/v1/guards/versions/{version}/stage", post(guard_api::stage::<S, L>))
        .route(
            "/v1/guards/versions/{version}/activate",
            post(guard_api::activate::<S, L>),
        )
        .route(
            "/v1/guards/versions/{version}/simulate",
            post(guard_api::simulate::<S, L>),
        )
        .route("/v1/guards/unstage", post(guard_api::unstage::<S, L>))
        .route("/v1/guards/rollback", post(guard_api::rollback::<S, L>))
        .route("/v1/revocations", get(list_revocations::<S, L>).post(revoke::<S, L>))
        .route("/v1/revocations/restore", post(restore::<S, L>))
        .route("/v1/conformance/assess", post(assess_conformance::<S, L>))
        .route("/v1/runs/{run_id}/feedback", post(file_feedback::<S, L>))
        .route("/v1/feedback", get(list_feedback::<S, L>))
        .route("/v1/escalations", get(list_escalations::<S, L>))
        .route(
            "/v1/escalations/{escalation_id}/recover-workload",
            post(workload::recover::<S, L>),
        )
        .route(
            "/v1/escalations/{escalation_id}/resolve",
            post(resolve_escalation::<S, L>),
        )
        .route("/v1/feedback/{feedback_id}/close", post(close_feedback::<S, L>))
        .route("/v1/rollouts", get(list_rollouts::<S, L>).post(set_rollout::<S, L>))
        .route("/v1/rollouts/clear", post(clear_rollout::<S, L>))
        .route("/v1/runs", post(admit::<S, L>))
        .route("/v1/runs/{run_id}/tool-calls", post(tool_call::<S, L>))
        .route(
            "/v1/runs/{run_id}/tool-calls/check",
            post(crate::tool_call_check::check::<S, L>),
        )
        .route("/v1/runs/{run_id}", get(run_status::<S, L>))
        .route(
            "/v1/runs/{run_id}/task-authorization",
            put(crate::task_amendment::amend_task_authorization::<S, L>),
        )
        .route(
            "/v1/runs/{run_id}/workload",
            get(workload::status::<S, L>).put(workload::renew::<S, L>),
        )
        .route("/v1/runs/{run_id}/workload/schedule", get(workload::schedule::<S, L>))
        .route("/v1/runs/{run_id}/takeover", post(take_over::<S, L>))
        .route(
            "/v1/runs/{run_id}/work",
            get(list_work::<S, L>).post(publish_work::<S, L>),
        )
        .route(
            "/v1/runs/{run_id}/work/{task_id}",
            get(inspect_work::<S, L>).post(update_work::<S, L>),
        )
        .route("/v1/runs/{run_id}/close", post(close_child::<S, L>))
        .route("/v1/runs/{run_id}/memory", post(govern_memory::<S, L>))
        .route("/v1/memory/{record_id}", get(memory_state::<S, L>))
        .route("/v1/runs/{run_id}/mcp", post(mcp_endpoint::<S, L>))
        .route(
            "/v1/mcp/{profile}",
            post(mcp_sessions::profile_endpoint::<S, L>).delete(mcp_sessions::end_session::<S, L>),
        )
        .route(
            "/.well-known/oauth-protected-resource/v1/mcp/{profile}",
            get(crate::protected_resource::profile_metadata::<S, L>),
        )
        .route(
            "/.well-known/oauth-protected-resource",
            get(crate::protected_resource::api_metadata::<S, L>),
        )
        .route(
            "/.well-known/oauth-protected-resource/v1/runs/{run_id}/mcp",
            get(crate::protected_resource::mcp_metadata::<S, L>),
        )
        .route("/v1/runs/{run_id}/decisions", post(record_decision::<S, L>))
        .route("/v1/runs/{run_id}/evidence", get(run_evidence::<S, L>))
        .route(
            "/v1/runs/{run_id}/decisions/{record_id}/scores",
            post(score_decision::<S, L>),
        )
        .route(
            "/v1/runs/{run_id}/operations/{operation_id}/evaluations",
            post(crate::evaluations_api::evaluate_operation::<S, L>),
        )
        .route("/v1/runs/{run_id}/replay-case", get(replay_case::<S, L>))
        .route("/v1/runs/{run_id}/erase", post(erase_run::<S, L>))
        .route(
            "/v1/legal-holds",
            get(crate::privacy_api::list_holds::<S, L>).post(crate::privacy_api::place_hold::<S, L>),
        )
        .route(
            "/v1/legal-holds/{hold_id}/release",
            post(crate::privacy_api::release_hold::<S, L>),
        )
        .route("/v1/subjects/runs", post(crate::privacy_api::subject_runs::<S, L>))
        .route(
            "/v1/upstream/quarantine/release",
            post(crate::quarantine_api::release::<S, L>),
        )
        .route(
            "/v1/agent-releases/policy",
            post(crate::release_evaluations_api::activate::<S, L>),
        )
        .route(
            "/v1/agent-releases/evaluations",
            post(crate::release_evaluations_api::record::<S, L>),
        )
        .route(
            "/v1/agent-releases/evaluations/query",
            post(crate::release_evaluations_api::query::<S, L>),
        )
        .route(
            "/v1/break-glass",
            get(crate::break_glass_api::list::<S, L>).post(crate::break_glass_api::open::<S, L>),
        )
        .route(
            "/v1/break-glass/{grant_id}/close",
            post(crate::break_glass_api::close::<S, L>),
        )
        .route("/v1/subjects/erase", post(crate::privacy_api::erase_subject::<S, L>))
        .route(
            "/v1/runs/{run_id}/usage/reserve",
            post(crate::usage_api::reserve_usage::<S, L>),
        )
        .route(
            "/v1/runs/{run_id}/usage/claim",
            post(crate::usage_api::claim_usage::<S, L>),
        )
        .route(
            "/v1/runs/{run_id}/checkpoint",
            get(latest_checkpoint::<S, L>).post(save_checkpoint::<S, L>),
        )
        .route(
            "/v1/runs/{run_id}/usage/settle",
            post(crate::usage_api::settle_usage::<S, L>),
        )
        .route("/v1/runs/{run_id}/{action}", post(lifecycle::<S, L>))
        .route(
            "/v1/runs/{run_id}/operations/{operation_id}/input",
            post(provide_input::<S, L>),
        )
        .route(
            "/v1/runs/{run_id}/findings",
            get(crate::findings::list::<S, L>).post(crate::findings::publish::<S, L>),
        )
        .route(
            "/v1/runs/{run_id}/findings/{finding_id}/invalidate",
            post(crate::findings::invalidate::<S, L>),
        )
        .route("/v1/runs/{run_id}/notices", get(crate::findings::notices::<S, L>))
        .route(
            "/v1/runs/{run_id}/notices/ack",
            post(crate::findings::acknowledge::<S, L>),
        )
        .route(
            "/v1/runs/{run_id}/compensations",
            get(crate::compensation::list::<S, L>),
        )
        .route(
            "/v1/runs/{run_id}/compensate",
            post(crate::compensation::compensate_run::<S, L>),
        )
        .route(
            "/v1/runs/{run_id}/operations/{operation_id}/compensate",
            post(crate::compensation::compensate::<S, L>),
        )
        .route(
            "/v1/runs/{run_id}/operations/{operation_id}/reconcile",
            post(crate::reconcile::reconcile::<S, L>),
        )
        .route(
            "/v1/runs/{run_id}/operations/{operation_id}/outcome",
            post(crate::outcome_witness::report_outcome::<S, L>),
        )
        .route(
            "/v1/runs/{run_id}/operations/{operation_id}/attest-absence",
            post(crate::absence::attest_absence::<S, L>),
        )
        .route("/v1/ext-authz", post(crate::ext_authz::check::<S, L>))
        .route("/v1/ext-authz/{*path}", post(crate::ext_authz::check_prefixed::<S, L>))
        .layer(middleware::from_fn_with_state(state.clone(), shed::<S, L>))
        .layer(tower_http::set_header::SetResponseHeaderLayer::overriding(
            header::X_CONTENT_TYPE_OPTIONS,
            header::HeaderValue::from_static("nosniff"),
        ))
        .layer(tower_http::set_header::SetResponseHeaderLayer::overriding(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static("no-store"),
        ))
        .layer(axum::extract::DefaultBodyLimit::max(max_body))
        .layer(tower_http::limit::RequestBodyLimitLayer::new(max_body))
        .layer(tower_http::timeout::TimeoutLayer::with_status_code(
            StatusCode::GATEWAY_TIMEOUT,
            request_timeout,
        ))
        .layer(tower_http::trace::TraceLayer::new_for_http().make_span_with(request_span))
        .layer(tower_http::catch_panic::CatchPanicLayer::new())
        // Outside timeout and catch-panic so 504s and 500s are observed in metrics.
        .layer(middleware::from_fn_with_state(state.clone(), observe::<S, L>))
        // Outermost: the peer identity header comes only from the TLS connection.
        .layer(middleware::from_fn(crate::svid::propagate))
        .with_state(state)
}

/// Loads and validates a Context Pack file.
pub fn load_pack(text: &str) -> Result<(String, LoadedPack), String> {
    let value = parse_strict(text.as_bytes(), 16 * 1024 * 1024).map_err(|e| e.to_string())?;
    validate(&SchemaTarget::document(SchemaDoc::ContextPack), &value).map_err(|e| {
        format!(
            "pack does not conform to context-pack.v2: {} violation(s)",
            e.violations.len()
        )
    })?;
    let sha256 = contextos_contract::canonical::sha256_canonical(&value).map_err(|e| e.to_string())?;
    let pack: ContextPack = serde_json::from_value(value).map_err(|e| e.to_string())?;
    let pack_ref = pack.pack_meta.pack_ref();
    let tenant_id = pack.pack_meta.tenant.tenant_id.clone();
    let compiler = ContextPackCompiler::new(pack).map_err(|e| e.to_string())?;
    Ok((
        pack_ref,
        LoadedPack {
            tenant_id,
            sha256,
            compiler,
            signed_by: None,
        },
    ))
}

mod validation;
use validation::{audit_archive, audit_verify, compile, negotiate, validate_schema};

mod admission;
use admission::admit;

mod execution;
pub use execution::EXECUTOR_GENERATION_HEADER;
pub(crate) use execution::{executor_generation, load_admission, load_owned_admission, require_owner};
use execution::{mcp_endpoint, provide_input, shed, tool_call};

mod lifecycle;
mod mcp_sessions;
mod workload;
use lifecycle::{close_child, lifecycle, run_status, take_over};

mod decisions;
use decisions::{assess_conformance, record_decision, score_decision};

mod work;
use work::{inspect_work, latest_checkpoint, list_work, publish_work, save_checkpoint, update_work};

mod feedback;
use feedback::{FeedbackQuery, close_feedback, feedback_error, file_feedback, list_feedback};

mod rollouts;
use rollouts::{clear_rollout, list_rollouts, set_rollout, shadow_diff};

mod memory;
use memory::{check_recalled_memory, govern_memory, memory_state};

mod intervention;
use intervention::{erase_run, list_escalations, list_revocations, resolve_escalation, restore, revoke};

mod inspection;
use inspection::{
    audit_entries, deployment, list_guarantees, list_packs, replay_case, run_evidence, running_config, shared_exposure,
    validate_config,
};
