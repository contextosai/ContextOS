import { createHash } from "node:crypto";

/** The operation key of a call that changes something and names no key: a digest of
 * the capability and its canonical arguments, so the same call re-sent (a retried step,
 * a call re-sent once its approval is granted) is the same operation and cannot apply
 * twice. Identical calls that are distinct effects (two equal top-ups) need keys of
 * their own. */
export function operationKey(capabilityId, args) {
  const canonical = (value) => {
    if (typeof value === "number" && !Number.isFinite(value)) {
      throw new RangeError("operationKey cannot canonicalize non-finite numbers");
    }
    if (Array.isArray(value)) {
      return `[${value.map((item) => (item === undefined || typeof item === "function" || typeof item === "symbol" ? "null" : canonical(item))).join(",")}]`;
    }
    if (value && typeof value === "object") {
      const entries = Object.keys(value)
        .sort()
        .filter((k) => value[k] !== undefined && typeof value[k] !== "function" && typeof value[k] !== "symbol")
        .map((k) => `${JSON.stringify(k)}:${canonical(value[k])}`);
      return `{${entries.join(",")}}`;
    }
    return JSON.stringify(value);
  };
  const digest = createHash("sha256").update(canonical({ capability: capabilityId, arguments: args })).digest("hex");
  return `call:${digest.slice(0, 32)}`;
}

/**
 * One `AuthorityGrant` scope for a task authorization: this capability, on these
 * resources, to these destinations, up to `amount` = `[minorUnits, currency]`.
 */
export function taskScope(rootRunId, purposeId, capabilityId, {
  resources = [], destinations = [], classification = "CONFIDENTIAL", amount, argumentConstraints = [],
} = {}) {
  const scope = {
    root_run_id: rootRunId, purpose_ids: [purposeId], capability_ids: [capabilityId],
    resource_ids: [...resources], destination_ids: [...destinations], classification_labels: [classification],
    argument_constraints: [...argumentConstraints],
  };
  if (amount) scope.amount_ceiling = { minor_units: amount[0], currency: amount[1] };
  return scope;
}

/**
 * What the principal authorized for a run, for `admit(body)` as
 * `body.task_authorization`. Effects outside every scope are refused
 * (`outOfScope: "deny"`) or wait for an exact approval (`"ask"`, thrown as
 * `ToolPaused` with `kind === "approval"`).
 */
export function taskAuthorization(issuedBy, scopes, { outOfScope = "deny", readOnly = "allow", confirmationRef, maxEffects, amountTotal } = {}) {
  const task = { issued_by: issuedBy, scopes, out_of_scope: outOfScope, read_only: readOnly };
  if (confirmationRef) task.confirmation_ref = confirmationRef;
  // Bounds on the task as a whole, across all its effects.
  const limits = {};
  if (maxEffects !== undefined) limits.max_effects = maxEffects;
  if (amountTotal) limits.amount_total = { minor_units: amountTotal.minorUnits, currency: amountTotal.currency };
  if (Object.keys(limits).length) task.limits = limits;
  return task;
}
