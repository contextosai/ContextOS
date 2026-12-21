//! The ContextOS Tool Gateway.
//!
//! Every effect an agent requests passes one pipeline, immediately before dispatch:
//!
//! 1. **Surface** — the capability must be pinned and surfaced by this run's compiled
//!    context; cited evidence must be admitted evidence.
//! 2. **Bind** — an RFC 8785 action binding covers the complete proposal.
//! 3. **Authorize** — current authority ∧ composed policy ∧ independent constraints ∧
//!    (when required) an exactly bound, entitled approval, redeemed once by CAS.
//! 4. **Reserve** — budget is reserved in the run's conserved ledger.
//! 5. **Claim** — the operation is claimed in the operation ledger under the current
//!    executor generation; unsafe retries and in-flight duplicates are refused.
//! 6. **Dispatch** — the adapter is invoked with a deadline. A timeout is an
//!    *unknown* outcome, never a failure.
//! 7. **Observe & settle** — the outcome is recorded as a verified observation and the
//!    budget settled; unknown usage keeps its reservation.
//! 8. **Audit** — decision, claim and observation are appended to the signed chain.
//!
//! Every step fails closed. Nothing the model supplies can widen authority: the model
//! chooses a capability and arguments; manifests, admission, providers and the kernel
//! decide everything else.

pub mod action_monitor;
pub mod admission;
mod applied;
mod approval_events;
pub mod approval_review;
pub mod approval_timeout;
mod attestation;
pub mod break_glass;
pub mod change_windows;
mod checkpoints;
pub mod circuit_breakers;
mod compensation;
pub mod content_scan;
mod coordination;
mod decisions;
mod delegation;
pub mod delegation_chain;
pub mod environment_guard;
mod erasure;
mod escalation;
mod evaluations;
mod exposure_import;
mod findings;
mod findings_api;
pub mod guarantee_sources;
pub mod guard_policy;
pub mod hold_census;
pub mod hold_owners;
pub mod information_flow;
mod input;
pub mod intent_guard;
mod lifecycle;
mod loop_guard;
pub mod manifest;
pub mod manifest_review;
pub mod mcp_uri;
mod memory;
pub mod model_allowlist;
mod observe;
pub mod outcome_fence;
mod outcome_sweep;
pub mod outcomes;
mod ownership;
pub mod ports;
pub mod privacy;
pub mod privilege;
mod reconcile;
pub mod release_evaluations;
pub mod resource_identity;
pub mod result_screening;
mod retired;
mod revocations;
pub mod risk_tiers;
mod scores;
mod shared_guarantees;
mod shared_inspection;
pub mod step_up;
pub mod task_authorization;
pub mod tool_call_check;
pub mod upstream_drift;
pub mod upstream_quarantine;
mod usage;
pub mod usage_ceilings;
mod usage_claim;

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use contextos_audit::AuditWriter;
use contextos_contract::canonical::sha256_canonical;
use contextos_contract::schema::{SchemaDoc, SchemaTarget, validate};
use contextos_contract::types::ActionEffect;
use contextos_contract::validation::{add_contract_seconds, compare_contract_times};
use contextos_kernel::TransitionResult;
use contextos_kernel::authorization::{digest_action_binding, evaluate_authorization, transition_approval_redemption};
use contextos_kernel::budget_compaction::compact_budget_ledger;
use contextos_kernel::budget_ledger::{reserve_budget, settle_budget, settlement_intent_digest};
use contextos_kernel::execution_boundary::evaluate_data_flow;
use contextos_kernel::operation_ledger::{claim_operation, record_effect_observation};
use contextos_store::{
    AppendLog, Commit, DocKey, DocKind, DocumentStore, StoreError, transact, transact_from, transact_state,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

pub use admission::{AdmissionError, AdmissionRequest, BudgetLimits, RunAdmission, admit_run};
pub use approval_timeout::{OnTimeout, TimeoutPolicy};
pub use attestation::{ATTESTATION_MARGIN_SECONDS, DISPATCH_STALL_SECONDS};
pub use checkpoints::{CheckpointRefusal, MAX_CHECKPOINT_BYTES};
pub use compensation::{COMPENSATION_OPERATION_PREFIX, MAX_COMPENSABLE_EFFECTS, compensation_operation_id};
pub use coordination::{MAX_WORK_BOARD_BYTES, MAX_WORK_TASKS, WorkCommand, WorkError, WorkEvidence, WorkTaskInput};
pub use decisions::{DecisionRefusal, DecisionReport, MAX_DECISIONS_PER_RUN, RecordedDecision, ReportedToolCall};
pub use delegation::{CloseDecision, CloseOutcome, Lineage, RunLink, delegation_reservation_id};
pub use delegation_chain::DelegationChain;
pub use erasure::{ErasureError, is_erased};
pub use escalation::EscalationError;
pub use evaluations::{EvaluationRefusal, EvaluationReport, MAX_EVALUATED_OPERATIONS, MAX_EVALUATIONS_PER_OPERATION};
pub use exposure_import::ImportRow;
pub use findings::{
    BasisInput, FindingInput, FindingKind, MAX_FINDINGS, MAX_FINDINGS_BYTES, MAX_NOTICES, MAX_STATEMENT_BYTES,
    NOTICES_PER_RESULT,
};
pub use input::{Continuation, MAX_INPUT_RESPONSE_BYTES};
pub use lifecycle::{LifecycleOutcome, MAX_UNRESOLVED_EFFECTS};
pub use manifest::{
    CapabilityManifest, Compensation, CompletionCheck, ManifestError, McpPrimitive, RecoveryStrategy, is_path_segment,
};
pub use manifest_review::{REVIEW_MARKER, destructive_verb, unreviewed};
pub use memory::MemoryPolicyProvider;
pub use ownership::Ownership;
pub use ports::{
    Adapter, AdapterCall, AdapterResponse, ApprovalProvider, AuthorityFacts, AuthorityProvider, Clock,
    ConstraintProvider, EffectOutcome, IdSource, PolicyProvider, PortError,
};
pub use reconcile::{ReconcileOutcome, Resolution};
pub use resource_identity::{ResourceCanonicalizer, ResourceIdentityProvider};
pub use revocations::{AdmissionTargets, MAX_REVOCATIONS, REVOCATION_KINDS, RevocationError, Revoked, run_targets};
pub use scores::{MAX_SCORES_PER_DECISION, ScoreRefusal, ScoreReport};
pub use shared_guarantees::{EXPOSURE_RECEIPT_RETENTION_SECONDS, SharedGuarantee};
pub use shared_inspection::MAX_INSPECTION_SCAN;
pub use task_authorization::{Amount, Change, OutOfScope, ReadOnly, TaskAuthorization, TaskLimits};
pub use usage::{TokenBreakdown, UsageKind, UsageRefusal};
pub use usage_claim::ClaimedUsage;

/// Receipts at which the run's budget ledger is compacted before the next
/// reservation (ADR-0003). Keeps the ledger, and its per-effect validation cost, small,
/// and lifts the 128-receipt (about 64-effect) ceiling of a single ledger.
pub const BUDGET_COMPACT_AT: usize = 32;

/// How long the gateway's own observations remain valid.
pub const OBSERVATION_VALIDITY_SECONDS: u64 = 300;

/// Verified provider idempotency proof (`ProviderIdempotencyObservation`) for
/// capabilities whose recovery strategy is `idempotent_retry`.
#[async_trait::async_trait]
pub trait IdempotencyProvider: Send + Sync {
    async fn proof(
        &self,
        manifest: &CapabilityManifest,
        operation_id: &str,
        action_digest: &str,
        key: &str,
    ) -> Result<Option<Value>, PortError>;
}

/// Authorizes effects against the policy outcomes pinned at admission.
#[derive(Debug, Clone, Copy, Default)]
pub struct PinnedPolicy;

#[async_trait::async_trait]
impl PolicyProvider for PinnedPolicy {
    async fn outcomes(&self, admission: &RunAdmission, _binding: &Value) -> Result<Vec<Value>, PortError> {
        Ok(admission.policy_outcomes.clone())
    }
}

/// Deployment-supplied ports.
#[derive(Clone)]
pub struct Ports {
    pub clock: Arc<dyn Clock>,
    pub ids: Arc<dyn IdSource>,
    pub authority: Arc<dyn AuthorityProvider>,
    pub policy: Arc<dyn PolicyProvider>,
    pub constraints: Arc<dyn ConstraintProvider>,
    pub approvals: Arc<dyn ApprovalProvider>,
    pub idempotency: Option<Arc<dyn IdempotencyProvider>>,
    /// Data-governance facts. When present, every capability that sends data to a
    /// destination must pass the kernel's data-flow evaluation.
    pub data_flow: Option<Arc<dyn DataFlowProvider>>,
    /// Execution-boundary controller. When present, run start, resume and every
    /// dispatch require the kernel to find the run's boundary active now.
    pub boundary: Option<Arc<dyn BoundaryProvider>>,
    /// Memory-governance context for memory lifecycle operations.
    pub memory: Option<Arc<dyn MemoryPolicyProvider>>,
}

/// The run's `BoundaryRequirement` and the controller's current verified
/// `BoundaryObservation` for it.
#[async_trait::async_trait]
pub trait BoundaryProvider: Send + Sync {
    async fn boundary(&self, admission: &RunAdmission) -> Result<(Value, Value), PortError>;
}

/// The facts a data-governance service supplies for one authorized action: a
/// `DataFlowRequest` describing the data the action sends and the pinned
/// `DataFlowPolicy` that governs it. `None` means the provider knows of no data
/// leaving with this action; for a capability that sends data, that blocks.
#[async_trait::async_trait]
pub trait DataFlowProvider: Send + Sync {
    async fn data_flow(
        &self,
        admission: &RunAdmission,
        binding: &Value,
        action_digest: &str,
    ) -> Result<Option<(Value, Value)>, PortError>;
}

impl std::fmt::Debug for Ports {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ports").finish_non_exhaustive()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum GatewayError {
    #[error("shared guarantee: {0}")]
    Guarantee(String),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Audit(#[from] contextos_audit::AuditError),
    #[error(transparent)]
    Manifest(#[from] ManifestError),
    #[error("outcome contract: {0}")]
    Outcome(String),
}

/// Governance facts for a dispatch, alongside the tool result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DispatchReport {
    pub status: String,
    pub action_digest: Option<String>,
    pub operation_id: Option<String>,
    pub attempt_id: Option<String>,
    pub reason_codes: Vec<String>,
    pub obligations: Vec<String>,
    pub approval_request_id: Option<String>,
    pub audit_sequences: Vec<u64>,
    /// An approval this dispatch asked for or redeemed, for metrics; not serialized.
    #[serde(skip)]
    pub approval: Option<ApprovalNote>,
    /// The call was handed to its provider's adapter (an attempt id is assigned
    /// earlier, before the refusals that keep a call from being sent); not serialized.
    #[serde(skip)]
    pub sent: bool,
}

/// An approval event of one dispatch (the audit chain has the full record).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalNote {
    /// The gateway asked for an approval it had not asked for before.
    Requested,
    /// An approval was redeemed, decided this many seconds after the request.
    Redeemed { decision_seconds: Option<u64> },
}

#[derive(Debug, Clone, PartialEq)]
pub struct DispatchOutcome {
    /// A `contextos.tool_result.v1` envelope.
    pub result: Value,
    pub report: DispatchReport,
}

pub struct Gateway<S, L> {
    store: Arc<S>,
    audit: Arc<AuditWriter<L>>,
    ports: Ports,
    adapters: HashMap<String, Arc<dyn Adapter>>,
    manifests: HashMap<String, CapabilityManifest>,
    /// Replaced versions, read only for operations claimed under them (see [`retired`]).
    retired: Vec<CapabilityManifest>,
    schemas: HashMap<String, contextos_contract::schema::ArgumentSchema>,
    output_schemas: HashMap<String, contextos_contract::schema::ArgumentSchema>,
    /// Schemas delegated runs' results must meet, by `output_schema_ref`.
    result_schemas: HashMap<String, contextos_contract::schema::ArgumentSchema>,
    /// Identical tool calls (same capability and arguments, new operation) a run may
    /// make before the loop guard refuses the next; `None` disables it.
    loop_limit: Option<u64>,
    /// Refuse a new operation whose effect is identical to one the run already applied
    /// (see [`loop_guard`]); capabilities marked `repeatable` are exempt.
    refuse_repeated_effects: bool,
    /// Tokens every model-call reservation covers at least.
    model_call_floor: u64,
    /// Scores every effectful decision needs from an independent evaluator before the
    /// run may complete (`policy`, `safety` floors); `None` requires none.
    completion_floor: Option<(f64, f64)>,
    /// Refuse delegations that name no registered result schema, even before any is
    /// registered (production).
    require_result_schemas: bool,
    shared_guarantees: Vec<SharedGuarantee>,
    /// Capabilities refused because their upstream tool changed (see [`upstream_drift`]).
    drift: upstream_drift::DriftState,
    /// Keep drifted tools refused until re-pinned or released (see [`upstream_quarantine`]).
    quarantine_drifted: bool,
    /// Judges confirmed effects' output before the agent sees it (see [`result_screening`]).
    result_screening: Option<Arc<dyn result_screening::ResultScreeningProvider>>,
    /// Built-in secret scanning of arguments and results (see [`content_scan`]).
    secret_scan: content_scan::SecretScan,
    /// Maps resource identifiers to canonical ids (see [`resource_identity`]).
    resource_identity: Option<Arc<dyn resource_identity::ResourceIdentityProvider>>,
    /// Approvals that count only after the approver's step-up (see [`step_up`]).
    approval_step_up: Option<step_up::StepUpPolicy>,
    /// Information-flow labels and the rules on them (see [`information_flow`]).
    information_flow: Option<information_flow::FlowPolicy>,
    /// The environment this gateway serves and how to tell a call's target (see
    /// [`environment_guard`]).
    environments: Option<environment_guard::EnvironmentPolicy>,
    /// What each capability's risk tier needs (see [`risk_tiers`]).
    risk_tiers: Option<risk_tiers::TierPolicy>,
    /// Times some capabilities are refused or need approval (see [`change_windows`]).
    change_windows: Vec<change_windows::ChangeWindow>,
    /// JSON pointers to data-subject identifiers in run requests (see [`privacy`]).
    subject_pointers: Vec<String>,
    /// Key for subject digests (HMAC-SHA256), and whether unkeyed digests still match.
    subject_key: Option<privacy::SubjectKey>,
    /// Who may lift which guards in an incident (see [`break_glass`]).
    break_glass: Option<break_glass::BreakGlassPolicy>,
    /// Which evaluation suites agent releases must pass (see [`release_evaluations`]).
    release_evaluations: Option<release_evaluations::ReleaseEvaluationPolicy>,
    /// Model usage ceilings per agent or tenant per window (see [`usage_ceilings`]).
    usage_ceilings: Vec<usage_ceilings::UsageCeiling>,
    /// Rate-based stops across runs (see [`circuit_breakers`]).
    breakers: Vec<circuit_breakers::BreakerRule>,
    /// Scores consequential calls before they are sent (see [`action_monitor`]).
    action_monitor: Option<(
        Arc<dyn action_monitor::ActionMonitorProvider>,
        action_monitor::MonitorPolicy,
    )>,
    /// A floor on how fast an approval may be decided (see [`approval_review`]).
    approval_review: Option<approval_review::ReviewPolicy>,
    /// Approval requests nobody decides in time (see [`approval_timeout`]).
    approval_timeout: Option<approval_timeout::TimeoutPolicy>,
}

impl<S, L> std::fmt::Debug for Gateway<S, L> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Gateway")
            .field("capabilities", &self.manifests.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

mod dispatch;
mod settlement;
mod setup;
struct Pipeline<'a> {
    admission: &'a RunAdmission,
    envelope: &'a Value,
    report: DispatchReport,
    started: std::time::Instant,
    /// The action's risk (from its manifest) and whether a human approved it.
    risk_tags: Vec<String>,
    /// The authorization decision the result rests on.
    policy_decision_id: Option<String>,
    /// The escalation opened for a call policy escalated.
    escalation_id: Option<String>,
    /// The operation this call compensates.
    compensates: Option<String>,
    /// The applied operation a refused retry repeats (see [`applied`]).
    applied_operation: Option<Value>,
    /// Only check the call (see [`tool_call_check`]): nothing is written, requested or
    /// claimed, and the pipeline stops before approval redemption.
    check: bool,
    /// The stages reached, for the call's span and access event.
    stages: observe::Stages,
}

impl<'a> Pipeline<'a> {
    fn new(admission: &'a RunAdmission, envelope: &'a Value) -> Self {
        Pipeline {
            admission,
            envelope,
            report: DispatchReport {
                status: String::new(),
                action_digest: None,
                operation_id: None,
                attempt_id: None,
                reason_codes: vec![],
                obligations: vec![],
                approval_request_id: None,
                audit_sequences: vec![],
                approval: None,
                sent: false,
            },
            started: std::time::Instant::now(),
            risk_tags: Vec::new(),
            policy_decision_id: None,
            escalation_id: None,
            compensates: None,
            applied_operation: None,
            check: false,
            stages: observe::Stages::new(),
        }
    }

    fn finish(
        mut self,
        status: &str,
        output: Map<String, Value>,
        error: Option<String>,
        mutations: Vec<String>,
    ) -> DispatchOutcome {
        status.clone_into(&mut self.report.status);
        let elapsed = self.started.elapsed();
        let latency_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
        let stages = self.stages.summary();
        observe::finished(&observe::Finished {
            tenant_id: &self.admission.tenant_id,
            run_id: &self.admission.run_id,
            capability_id: self.envelope["capability_id"].as_str().unwrap_or_default(),
            tool_call_id: self.envelope["tool_call_id"].as_str().unwrap_or_default(),
            operation_id: self.report.operation_id.as_deref(),
            action_digest: self.report.action_digest.as_deref(),
            status,
            reason_codes: &self.report.reason_codes,
            stage: self.stages.current(),
            stages: &stages,
            duration_ms: elapsed.as_secs_f64() * 1000.0,
            check: self.check,
        });
        let mut metadata = Map::new();
        if let Some(digest) = &self.report.action_digest {
            metadata.insert("action_digest".into(), json!(digest));
        }
        if !self.report.reason_codes.is_empty() {
            metadata.insert("reason_codes".into(), json!(self.report.reason_codes));
        }
        if let Some(id) = &self.report.approval_request_id {
            metadata.insert("approval_request_id".into(), json!(id));
        }
        if let Some(id) = &self.escalation_id {
            metadata.insert("escalation_id".into(), json!(id));
        }
        if let Some(id) = &self.compensates {
            metadata.insert("compensates_operation_id".into(), json!(id));
        }
        if let Some(applied) = self.applied_operation.take() {
            metadata.insert("applied_operation".into(), applied);
        }
        // Tool output is evidence, never instructions: it cannot grant authority.
        metadata.insert("instruction_treatment".into(), json!("data_only"));
        let result = json!({
            "envelope_version": "contextos.tool_result.v1",
            "tool_call_id": self.envelope["tool_call_id"],
            "run_id": self.admission.run_id,
            "trace_id": self.admission.trace_id,
            "capability_id": self.envelope["capability_id"],
            "status": status,
            "output": output,
            "error": error,
            "artifacts": [],
            "citations": [],
            "mutations": mutations,
            "risk_tags": self.risk_tags,
            "policy_decision_id": self.policy_decision_id,
            "latency_ms": latency_ms,
            "metadata": metadata,
        });
        DispatchOutcome {
            result,
            report: self.report,
        }
    }

    fn stop(mut self, status: &str, reasons: Vec<String>, message: &str) -> DispatchOutcome {
        self.report.reason_codes.extend(reasons);
        self.finish(status, Map::new(), Some(message.to_owned()), vec![])
    }
}

/// The provider idempotency key for a new operation. Operation ids are unique only
/// within a run, so the key is a domain-separated digest of tenant, run and operation:
/// distinct operations stay independent in a provider namespace shared across runs and
/// tenants, and the key exposes none of those identifiers. The `v1` label versions the
/// derivation; retries reuse the key persisted with the operation instead.
pub fn provider_idempotency_key(tenant_id: &str, run_id: &str, operation_id: &str) -> String {
    use contextos_contract::canonical::{quote, sha256_text};
    // JSON strings are self-delimiting, so no identifier can shift a field boundary.
    let digest = sha256_text(&format!(
        "[\"contextos.provider-key.v1\",{},{},{}]",
        quote(tenant_id),
        quote(run_id),
        quote(operation_id)
    ));
    format!("ctxos:v1:{}", &digest[7..])
}

/// Each operation has its own ledger document, so per-effect cost is independent of
/// how many effects the run has made and parallel operations never contend. The
/// kernel evaluates the projection holding just this operation; the cross-operation
/// checks it would otherwise perform hold by construction here: attempt ids are
/// fresh, provider idempotency keys derive from the run-scoped operation identity, and a
/// compensation's claim is evaluated with its original operation alongside (see
/// [`compensation`]).
pub fn operation_ledger_key(admission: &RunAdmission, operation_id: &str) -> DocKey {
    run_operation_key(&admission.tenant_id, &admission.run_id, operation_id)
}

fn run_operation_key(tenant_id: &str, run_id: &str, operation_id: &str) -> DocKey {
    let digest = contextos_contract::canonical::sha256_text(&format!("{run_id}\u{0}{operation_id}"));
    DocKey::new(tenant_id, DocKind::OperationLedger, format!("op_{}", &digest[7..39]))
}

/// An attempt's dispatch gate, created once: `started` by the dispatch before the
/// provider is called (for a shared guarantee, before its receipt is marked started),
/// or `aborted` by a reconciliation recording that an
/// attempt claimed without any fact was never sent. Of a stranded dispatch resuming
/// and an operator resolving it, exactly one creates the gate, so the attempt is either
/// sent or provably not sent.
pub fn dispatch_gate_key(admission: &RunAdmission, attempt_id: &str) -> DocKey {
    let digest = contextos_contract::canonical::sha256_text(&format!("{}\u{0}{attempt_id}", admission.run_id));
    DocKey::new(
        &admission.tenant_id,
        DocKind::DispatchGate,
        format!("gate_{}", &digest[7..39]),
    )
}

/// The budget reservation of one attempt of an operation. It names the operation, so
/// a retry can find a reservation that a crash left without its claim.
pub(crate) fn attempt_reservation_id(admission: &RunAdmission, operation_id: &str, attempt_id: &str) -> String {
    format!("{}{attempt_id}", reservation_prefix(admission, operation_id))
}

fn reservation_prefix(admission: &RunAdmission, operation_id: &str) -> String {
    let digest = contextos_contract::canonical::sha256_text(&format!("{}\u{0}{operation_id}", admission.run_id));
    format!("reservation:{}:", &digest[7..23])
}

/// Whether `id` is the reservation of this attempt, including the form used before
/// reservation ids named their operation (`reservation:<attempt_id>`).
pub(crate) fn is_attempt_reservation(id: &str, admission: &RunAdmission, operation_id: &str, attempt_id: &str) -> bool {
    id == attempt_reservation_id(admission, operation_id, attempt_id) || id == format!("reservation:{attempt_id}")
}

fn operation_ledger_template(admission: &RunAdmission, ledger_id: &str) -> Value {
    json!({
        "ledger_id": ledger_id, "contract_id": admission.contract_id, "run_id": admission.run_id,
        "tenant_id": admission.tenant_id, "revision": 0, "executor_generation": admission.executor_generation,
        "deadline": admission.deadline, "trusted_observers": [admission.gateway_observer], "operations": [],
    })
}

fn pointer_string(arguments: &Value, pointer: &str) -> Option<String> {
    arguments.pointer(pointer).and_then(Value::as_str).map(str::to_owned)
}

fn later(a: String, b: &str) -> String {
    if compare_contract_times(&a, b) == Some(std::cmp::Ordering::Less) {
        b.to_owned()
    } else {
        a
    }
}
