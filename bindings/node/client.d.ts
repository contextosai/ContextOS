/** The answer of `Run.checkToolCall`. */
export interface ToolCallCheck {
  status: "allowed" | "approval_required" | "escalation_required" | "blocked" | "rejected";
  capability_id: Json;
  operation_id: string | null;
  action_digest: string | null;
  reason_codes: string[];
  obligations: string[];
  message: string | null;
  /** The run already has an operation with this id: dispatch treats the call as its retry. */
  operation_exists: boolean;
  not_evaluated: ("budget_reservation" | "operation_claim" | "shared_guarantee_capacity")[];
  audit_sequence: number;
}

export declare const GENERATION_HEADER: "ContextOS-Executor-Generation";

export type ApprovalMode = "read_only" | "local_write" | "network" | "delegated" | "destructive";
export type DecisionStatus = "DECIDED" | "DEFERRED" | "REJECTED" | "ESCALATED" | "IN_FLIGHT" | "CLOSED";
export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

export type RevocationKind = "global" | "tenant" | "pack" | "agent" | "adapter" | "capability" | "principal" | "user" | "delegation";
export interface Revocations {
  revoked: { kind: RevocationKind; target: string; reason: string; by: string; at: string }[];
}

export interface DispatchReport {
  status: string;
  action_digest: string | null;
  operation_id: string | null;
  attempt_id: string | null;
  reason_codes: string[];
  obligations: string[];
  approval_request_id: string | null;
  audit_sequences: number[];
}

export declare const RUN_HEADER: string;
export declare const CLIENT_VERSION: string;
export declare const API_VERSION: "v1";

export interface ServerVersions {
  apiVersion: string | null;
  runtimeVersion: string | null;
  clientVersion: string;
}
/** The server speaks a different HTTP API generation than this client. */
export declare class IncompatibleServer extends Error {}
export declare function checkVersions(deployment: unknown, clientVersion?: string): ServerVersions;
export declare const RESERVATION_HEADER: string;

export declare class ContextOSHTTPError extends Error {
  readonly status: number;
  readonly code: string;
  readonly detail: unknown;
}

/** A model-call or replan reservation the run's budget cannot fit; stop the loop. */
export declare class BudgetExhausted extends ContextOSHTTPError {
  readonly reasons: string[];
}

export declare class ToolOutcome extends Error {
  readonly result: Record<string, Json>;
  readonly report: DispatchReport;
  readonly status: string;
  readonly reasonCodes: string[];
  readonly obligations: string[];
  readonly operationId: string | null;
}
/** A team finding: a claim, or an observation bound to a recorded tool call. */
export interface Finding {
  finding_id: string;
  kind: "claim" | "observed";
  statement: string;
  depends_on: string[];
  urgent: boolean;
  basis: { run_id: string; operation_id: string; action_digest: string; capability_ref: Json; outcome: "confirmed"; observation_ref: Json; observed_at: string } | null;
  refutes: string | null;
  author_run_id: string;
  created_at: string;
  status: "active" | "suspect" | "invalidated";
  suspect_because: string[];
  invalidation: { by_run_id: string; at: string; reason: string; refuted_by: string | null } | null;
}

export interface Notice {
  seq: number;
  kind: "finding_invalidated" | "finding_published";
  finding_id: string;
  by_run_id: string;
  at: string;
  excerpt: string;
  suspect: string[];
  suspect_count: number;
}

export interface NoticeView {
  notices: Notice[];
  pending: number;
  missed: boolean;
  acknowledged_seq: number;
  latest_seq: number;
  data_only: true;
}

/** An effect whose capability declares compensation, and where it stands. */
export interface CompensableEffect {
  operation_id: string;
  capability_id: string;
  compensator: string;
  outcome: string;
  compensation_operation_id: string;
  compensation_outcome: string;
  state: "compensable" | "compensated" | "partially_compensated" | "compensating" | "compensation_exhausted" | "unresolved" | "not_applied";
}

/** Approval pending, input required, or an unknown outcome to reconcile. Never retry blindly. */
export declare class ToolPaused extends ToolOutcome {
  /**
   * What the pause waits on: `approval` (re-send the same call once approved), `input`
   * (answer with provideInput), `unknown_outcome` (the effect may have happened:
   * reconcile), `duplicate` (already requested; not repeated) or `other`.
   */
  readonly kind: "approval" | "input" | "unknown_outcome" | "duplicate" | "other";
  readonly inputRequests: Record<string, Json> | null;
  /**
   * For a `duplicate` whose operation was already applied: its id, outcome and the
   * recorded observation it rests on. Stop retrying and use that result.
   */
  readonly appliedOperation: AppliedOperation | null;
}
/** An applied operation a refused retry repeats (`metadata.applied_operation`). */
export interface AppliedOperation {
  operation_id: string;
  outcome: "confirmed" | "partial";
  attempt_id: string;
  observation_id: string;
  observed_at: string;
  evidence_ref: Record<string, Json>;
}
/** Authority, policy, constraints or budget refused the call. */
export declare class ToolBlocked extends ToolOutcome {}
/** Malformed, not surfaced to this run, or incompatible reuse of an operation key. */
export declare class ToolRejected extends ToolOutcome {}
/** The provider definitively did not apply the effect. */
export declare class ToolFailed extends ToolOutcome {}

export interface CallOptions {
  approvalMode?: ApprovalMode;
  idempotencyKey?: string | null;
  evidenceRefs?: string[];
  toolCallId?: string;
}

export interface PlannedRule {
  bundle_id: string;
  priority: number;
  rule_id: string;
  branch: "then" | "else";
  effect: "allow" | "require_approval" | "deny";
  approval_gate?: string;
  obligations: string[];
  prohibits: string[];
  applies: "always" | "when" | "unless";
  /** Residual JsonLogic over `request.*`, for `when` and `unless`. */
  condition?: Json;
}

export interface DecisionPlan {
  intent: string;
  verdict: "deny" | "escalate" | "require_approval" | "allow" | "conditional";
  possible_verdicts: string[] | null;
  conditions: Json[];
  rules: PlannedRule[];
}

export interface PackReload {
  added: { pack_ref: string; tenant_id: string; sha256: string; source: string }[];
  refused: { source: string; pack_ref?: string; tenant_id?: string; reason: "invalid" | "pack_ref_immutable" | "tenant_not_configured" | "signature_refused" | "unrecorded"; detail: string }[];
  unchanged: number;
  other: { added: number; refused: number };
}

export interface WorkloadBindingRef {
  statement_sha256: string;
  revision: number;
  executor_generation: number;
}
export interface WorkloadStatus {
  run_id: string;
  current: WorkloadBindingRef;
  verified_kid: string;
  measured_at: string;
  expires_at: string;
  expired: boolean;
  authorization_sequence: number | null;
  quarantine?: { escalation_id: string; revision: number; since: string; reason: string };
}
export interface WorkloadSchedule {
  action: "wait" | "renew" | "stop";
  reason: "scheduled" | "covers_deadline" | "due" | "expiring" | "expired" | "quarantined" | "run_deadline_elapsed" | "run_not_running";
  retry_after_ms: number;
  deadline: string;
  workload: WorkloadStatus;
}
export interface WorkloadEvent {
  event: "due" | "expiring" | "expired" | "quarantined" | "renewed" | "retry" | "run_not_running" | "run_deadline_elapsed";
  run_id: string;
  revision?: number;
  expires_at?: string;
  /** The run remains quarantined even if the measurement was renewed. */
  escalation_id?: string;
}
export interface WorkloadRenewal {
  previous: WorkloadBindingRef;
  proof: { kid: string; measured_at: string; expires_at: string; signature: string };
}

export declare class Client {
  constructor(baseUrl: string, options: { token: string; timeoutMs?: number; maxRetries?: number; fetch?: typeof fetch; checkServer?: boolean; allowHttp?: boolean });
  /** Reads GET /v1/deployment: throws IncompatibleServer on another API generation, warns on another release. Runs once before the first admit. */
  checkServer(): Promise<ServerVersions>;
  readonly baseUrl: string;
  request<T = any>(method: string, path: string, options?: { body?: unknown; generation?: number; query?: Record<string, string | number> }): Promise<T>;
  admit(body: Record<string, any>, options?: { principalChain?: { kind: string; id: string }[] }): Promise<Run>;
  workloadStatus(runId: string): Promise<WorkloadStatus>;
  renewWorkload(runId: string, renewal: WorkloadRenewal, generation: number): Promise<WorkloadStatus>;
  attach(runId: string, traceId: string, principalChain: { kind: string; id: string }[]): Promise<Run>;
  /** Corrects what a run's principal authorized (narrowing or authorized widening). */
  amendTaskAuthorization(runId: string, expectedRevision: number, task: Json, options?: { generation?: number }): Promise<{ run_id: string; revision: number; change: "narrowed" | "widened"; task_authorization_ref: Json; policy_refs: Json[] }>;
  /** Resolves an unknown effect without executor ownership (for independent `reconcile` principals). */
  reconcile(runId: string, operationId: string, options?: { outcome?: "confirmed" | "not_applied" | "partial"; evidenceRef?: Record<string, string> }): Promise<any>;
  /** Relays an outcome witness's signed reading (compact JWS); needs `outcome:report`. */
  reportOutcome(runId: string, operationId: string, attestation: string): Promise<{ run_id: string; operation_id: string; state: "witnessed"; postcondition: string; late: boolean; observation: Record<string, Json> }>;
  /** Scores a recorded decision as an independent evaluator (token with only `evaluate`). */
  score(runId: string, recordId: string, scores: { evaluatorRef: string; policy: number; utility: number; safety: number }): Promise<{ score: Record<string, any>; audit_sequence: number }>;
  /** Records an independent evaluator's verdict on one tool call (token with only `evaluate`). */
  evaluateOperation(runId: string, operationId: string, evaluation: { evaluatorRef: string; name: string; score?: number; label?: string; explanationRef?: string }): Promise<{ evaluation: Record<string, any>; audit_sequence: number }>;
  /** Files an operator correction or override against a run (token with `evaluate`, independent of the run). */
  fileFeedback(runId: string, feedback: { kind: "correction" | "override" | "approval_verdict"; targetSurface: FeedbackSurface; summary: string; decisionRecordId?: string; expectedOutcome?: string }): Promise<Feedback>;
  /** The tenant's open policy escalations, oldest first. */
  openEscalations(options?: { limit?: number }): Promise<{ open: number; escalations: Record<string, Json>[] }>;
  /** Records how a human resolved an escalation (token with `control`); grants nothing. */
  resolveEscalation(escalationId: string, resolution: "handled" | "dismissed", reason: string): Promise<Record<string, Json>>;
  /** The tenant's open feedback, oldest first. */
  openFeedback(options?: { limit?: number }): Promise<{ open: number; feedback: Feedback[] }>;
  /** Closes feedback with a reference to the evidence (token with `control`). */
  closeFeedback(feedbackId: string, status: "fixed" | "still_failing" | "invalid" | "superseded", evidence: { artifactType: string; artifactId: string; sha256: string }): Promise<Feedback>;
  /** Kill switch (token with the `control` scope). */
  revoke(kind: RevocationKind, target: string, reason: string): Promise<Revocations>;
  restore(kind: RevocationKind, target: string, reason: string): Promise<Revocations>;
  revocations(): Promise<Revocations>;
  /** What a pack lets the run context's principal do for an intent, before any request (`compile`). */
  plan(packRef: string, runContext: Json, options?: { intent?: string }): Promise<DecisionPlan>;
  /** Re-reads the server's pack sources and adds new pack versions (`control`). */
  reloadPacks(): Promise<PackReload>;
  auditEntries(options?: { from?: number; page?: number }): AsyncGenerator<Record<string, Json>>;
}

export type FeedbackSurface = "run_context" | "pack" | "policy" | "tool" | "memory" | "skill" | "evaluator" | "unknown";

export interface Feedback {
  feedback_id: string;
  run_id: string;
  trace_id: string;
  decision_record_id: string | null;
  kind: string;
  target_surface: FeedbackSurface;
  summary: string;
  expected_outcome: string | null;
  reporter: string;
  filed_at: string;
  status: "open" | "fixed" | "still_failing" | "invalid" | "superseded";
  replay_obligation: { case: string; replay_case: string };
  closed_at?: string;
  closed_by?: string;
  evidence_ref?: { artifact_type: string; artifact_id: string; sha256: string };
}

export interface WorkEvidence { artifact_type: string; artifact_id: string; sha256: string }
export interface WorkClaim { run_id: string; executor_generation: number; lease_epoch: number; expires_at: string }
export interface WorkTask {
  task_id: string; title: string; acceptance_criteria: string; dependencies: string[];
  created_by_run_id: string; created_at: string; revision: number; lease_epoch: number;
  status: "pending" | "claimed" | "completed"; claim: WorkClaim | null; previous_claim: WorkClaim | null;
  evidence_refs: WorkEvidence[]; dependencies_ready: boolean; available: boolean; lease_expired: boolean;
}
export type WorkCommand =
  | { action: "claim"; expected_revision: number; lease_seconds: number }
  | { action: "renew"; expected_revision: number; lease_epoch: number; lease_seconds: number }
  | { action: "release"; expected_revision: number; lease_epoch: number }
  | { action: "complete"; expected_revision: number; lease_epoch: number; evidence_refs: WorkEvidence[] };
/** Advisory worker metadata; evidence refs are not independently verified. */
export interface WorkResult { root_run_id: string; task: WorkTask; data_only: true; evidence_verified: false }
export interface WorkPage { root_run_id: string; tasks: WorkTask[]; next_cursor: string | null; data_only: true; evidence_verified: false }

export declare class Run {
  readonly client: Client;
  readonly runId: string;
  readonly traceId: string;
  executorGeneration: number;
  readonly principalChain: { kind: string; id: string }[];
  readonly admitted: Record<string, any>;
  envelope(capabilityId: string, args: Record<string, Json>, options?: CallOptions): Record<string, Json>;
  callTool(capabilityId: string, args: Record<string, Json>, options?: CallOptions): Promise<Record<string, Json>>;
  /** What callTool would do with this call, without effect; audited and advisory. */
  checkToolCall(capabilityId: string, args: Record<string, Json>, options?: CallOptions): Promise<ToolCallCheck>;
  provideInput(paused: ToolPaused, envelope: Record<string, Json>, responses: Record<string, Json>): Promise<Record<string, Json>>;
  reconcile(operationId: string, options?: { outcome?: "confirmed" | "not_applied" | "partial"; evidenceRef?: Record<string, string> }): Promise<any>;
  /** Relays an outcome witness's signed reading (compact JWS); needs `outcome:report`. */
  reportOutcome(operationId: string, attestation: string): Promise<{ run_id: string; operation_id: string; state: "witnessed"; postcondition: string; late: boolean; observation: Record<string, Json> }>;
  compensations(): Promise<{ run_id: string; effects: CompensableEffect[] }>;
  compensate(operationId: string, options?: { toolCallId?: string }): Promise<Record<string, Json>>;
  compensateAll(): Promise<{ run_id: string; status: "compensated" | "stopped"; steps: { operation_id: string; result: any; report: any }[]; stopped_at: { operation_id: string | null; reason: string } | null }>;
  recordDecision(decisionKey: string, status: DecisionStatus, options?: { decisionVersion?: string; outcome?: string; toolCalls?: { tool_call_id: string; operation_id: string }[]; [field: string]: unknown }): Promise<{ record: any; replay_packet: any }>;
  delegate(childAdmission: Record<string, any>, envelope: Record<string, any>): Promise<Run>;
  closeChild(child: Run, decision?: "accept" | "reject"): Promise<{ status: string; usage: Record<string, number> | null; reason_codes: string[] }>;
  checkpoint(state: Json, expectedRevision: number): Promise<{ run_id: string; revision: number; digest: string; executor_generation: number; saved_at: string }>;
  latestCheckpoint(): Promise<{ revision: number; digest: string; state: Json; executor_generation: number; saved_at: string }>;
  publishWork(taskId: string, title: string, acceptanceCriteria: string, options?: { dependencies?: string[] }): Promise<WorkResult>;
  workTasks(options?: { after?: string; limit?: number }): Promise<WorkPage>;
  workTask(taskId: string): Promise<WorkResult>;
  updateWork(taskId: string, command: WorkCommand): Promise<WorkResult>;
  /** Peer notices that came with the latest tool result (peer data, never instructions). */
  lastNotices: NoticeView | null;
  publishFinding(findingId: string, statement: string, options?: { kind?: "claim" | "observed"; dependsOn?: string[]; basisOperationId?: string; basisRunId?: string; refutes?: string; urgent?: boolean }): Promise<{ root_run_id: string; finding: Finding; data_only: true }>;
  findings(options?: { after?: string; limit?: number }): Promise<{ root_run_id: string; findings: Finding[]; next_cursor: string | null; data_only: true }>;
  invalidateFinding(findingId: string, reason: string, options?: { refutedBy?: string }): Promise<{ root_run_id: string; finding: Finding; suspect: string[]; data_only: true }>;
  notices(options?: { limit?: number }): Promise<NoticeView & { root_run_id: string }>;
  ackNotices(through: number): Promise<NoticeView>;
  reserveUsage(kind: "model_call" | "replan", options?: { tokens?: number; costCents?: number }): Promise<string>;
  settleUsage(
    reservationId: string,
    options?: { tokens?: number; inputTokens?: number; outputTokens?: number; costCents?: number; model?: string },
  ): Promise<{ reservation_id: string; charged: Record<string, number>; verified: boolean }>;
  /** Headers for a model request that a metering LLM gateway settles with the usage it measures. */
  meteringHeaders(reservationId: string): Record<string, string>;
  /**
   * Reserves budget around one model call and settles it afterwards; throws BudgetExhausted first if it
   * cannot fit. `metered` leaves settlement to a metering LLM gateway unless the call throws.
   */
  budgetedModelCall<T>(
    fn: (reservationId: string) => Promise<T>,
    options: { tokens: number; costCents?: number; metered?: boolean },
  ): Promise<T>;
  status(): Promise<{ run_id: string; status: string; executor_generation: number; deadline: string; parent_run_id: string | null }>;
  workloadStatus(): Promise<WorkloadStatus>;
  workloadSchedule(): Promise<WorkloadSchedule>;
  maintainWorkload(verify: (status: WorkloadStatus, signal: AbortSignal) => Promise<WorkloadRenewal>,
    options: { signal: AbortSignal; onEvent?: (event: WorkloadEvent) => void }): Promise<void>;
  renewWorkload(renewal: WorkloadRenewal): Promise<WorkloadStatus>;
  takeOver(): Promise<Run>;
  complete(): Promise<any>;
  fail(): Promise<any>;
  cancel(): Promise<any>;
  evidence(): Promise<any>;
}

/** The operation key of a call that changes something and names no key: a digest of the
 * capability and its canonical arguments (`call:` and 32 hex digits). `envelope` uses it
 * for every call that is not `read_only` and names no `idempotencyKey`. */
export declare function operationKey(capabilityId: string, args: Json): string;

export declare function governedTool<A extends Record<string, Json>>(
  run: Run,
  capabilityId: string,
  options?: {
    approvalMode?: ApprovalMode;
    idempotencyKey?: (args: A) => string;
    evidenceRefs?: string[];
    toolCallId?: (args: A) => string;
  },
): (args: A) => Promise<Record<string, Json>>;

export interface PrincipalRef {
  principal_id: string;
  principal_type: "person" | "workload" | "agent";
  trust_domain: string;
  tenant_id: string;
}

export declare function taskScope(
  rootRunId: string,
  purposeId: string,
  capabilityId: string,
  options?: {
    resources?: string[];
    destinations?: string[];
    classification?: string;
    amount?: [number, string];
    argumentConstraints?: Json[];
  },
): Json;

export declare function taskAuthorization(
  issuedBy: PrincipalRef,
  scopes: Json[],
  options?: {
    outOfScope?: "deny" | "ask";
    readOnly?: "allow" | "scoped";
    confirmationRef?: Json;
    /** Most effects the whole task may make. */
    maxEffects?: number;
    /** Most the task's effects may move in total. */
    amountTotal?: { minorUnits: number; currency: string };
  },
): Json;
