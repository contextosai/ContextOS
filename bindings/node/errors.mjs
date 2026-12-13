// Public exceptions and the status mapping used by the HTTP client.
export class ContextOSHTTPError extends Error {
  constructor(status, code, message, detail) {
    super(`${status} ${code}: ${message}`);
    this.status = status;
    this.code = code;
    this.detail = detail;
  }
}

/** The run's budget cannot fit a model-call or replan reservation; `reasons` says which
 * limit. Stop the loop: retrying the same reservation cannot succeed. */
export class BudgetExhausted extends ContextOSHTTPError {
  get reasons() {
    return Array.isArray(this.detail) ? this.detail : [];
  }
}
export const HTTP_ERRORS = { budget_exhausted: BudgetExhausted };

export class ToolOutcome extends Error {
  constructor(result, report) {
    const reasons = report.reason_codes ?? [];
    super(`${result.status}: ${reasons.join(", ") || result.error || ""}`);
    this.result = result;
    this.report = report;
    this.status = result.status;
    this.reasonCodes = reasons;
    this.obligations = report.obligations ?? [];
    this.operationId = report.operation_id ?? null;
  }
}
export class ToolPaused extends ToolOutcome {
  /** What the pause waits on; see client.d.ts. */
  get kind() {
    const { obligations: o, reasonCodes: r } = this;
    if (o.includes("await_approval")) return "approval";
    if (o.includes("provide_requested_input")) return "input";
    if (o.includes("reconcile_effect_before_retry")) return "unknown_outcome";
    if (r.includes("retry_unsafe") || o.includes("reconcile_existing_operation")) return "duplicate";
    return "other";
  }
  get inputRequests() {
    return this.result.output?.result?.inputRequests ?? null;
  }
  /** For a `duplicate` whose operation was already applied: its id, outcome and the
   * recorded observation it rests on. Stop retrying and use that result. */
  get appliedOperation() {
    return this.result.metadata?.applied_operation ?? null;
  }
}
export class ToolBlocked extends ToolOutcome {}
export class ToolRejected extends ToolOutcome {}
export class ToolFailed extends ToolOutcome {}

const OUTCOMES = { paused: ToolPaused, blocked: ToolBlocked, rejected: ToolRejected, failed: ToolFailed };

export function outcome(response) {
  const { result, report } = response;
  if (result.status === "ok" || result.status === "completed") return result.output ?? {};
  throw new (OUTCOMES[result.status] ?? ToolOutcome)(result, report);
}
