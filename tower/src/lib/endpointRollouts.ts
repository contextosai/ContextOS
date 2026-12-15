import { can, type Me } from "./api";

export const ROOT = "/api/endpoints/rollouts";
export const PAGE = "/endpoints/rollouts";
export const invalidate = [["endpoint-rollouts"], ["endpoint-policies"], ["endpoints"], ["inbox"], ["journal"]];

export interface Work {
  id: string;
  ticket: string;
  by: string;
  since: string;
  action: "review" | "start" | "observe" | "investigate" | "promote" | "verify";
  completed: number;
  total: number;
}

export type Stage = "pending" | "approved" | "pilot" | "promoted" | "cancelled" | "rejected" | "rolled_back";
export type Decision = "approve" | "reject" | "cancel" | "start" | "promote" | "rollback";

export interface Plan {
  digest: string;
  previous: string | null;
  kind: "bootstrap" | "staged" | "suspend";
  pilot: string[];
  uploaded_by: string;
  observation_seconds: number;
  require_protected: boolean;
  max_gap_seconds: number;
}
export interface Impact {
  fleet: string | null;
  eligible: number;
  applied: number;
  pinned: number;
  revoked: number;
}
export interface Change { field: string; before: unknown; after: unknown }
export interface Preview { plan: Plan; plan_digest: string; changes: Change[]; impact: Impact }
export interface Event { action: string; state: Stage; by: string; at: string; note: string; impact: Impact }
export interface Request {
  id: string;
  state: Stage;
  ticket: string;
  by: string;
  plan: Plan;
  plan_digest: string;
  history: Event[];
}
export interface Gate {
  ready: boolean;
  healthy: number;
  devices: {
    id: string;
    hostname: string;
    reason: string;
    sequence: number | null;
    received_at: number | null;
    healthy_since: number | null;
  }[];
}
export interface Detail {
  rollout: Request;
  changes: Change[];
  impact: Impact;
  gate: Gate | null;
  can_rollback: boolean;
  blocked: string | null;
}
export interface RegistrySize {
  item_bytes: number;
  max_bytes: number;
  item_values: number;
  max_values: number;
}
export interface Index {
  registry: RegistrySize;
  rollouts: (Pick<Request, "id" | "state" | "ticket" | "by"> & { digest: string; last: Event })[];
  open_rollout: string | null;
  impact: Impact;
  releases: { digest: string; policy_id: string; mode: string; suspended: boolean; expired: boolean }[];
  max_pilot: number;
  require_rollout: boolean;
}

export const STAGE: Record<Stage, string> = {
  pending: "Awaiting review", approved: "Approved", pilot: "Pilot running", promoted: "Published",
  cancelled: "Cancelled", rejected: "Rejected", rolled_back: "Rolled back",
};

/** Keep off-page selections. Never pick an arbitrary subset when a page exceeds the limit. */
export function pilotPage(selected: string[], visible: string[], limit: number) {
  const page = new Set(visible);
  const all = new Set([...selected, ...visible]);
  if (all.size === selected.length) return { remove: true, next: selected.filter((id) => !page.has(id)) };
  return { remove: false, next: all.size <= limit ? [...all] : null };
}

export function available(me: Me | undefined, r: Pick<Request, "state" | "by" | "plan">,
  ready: boolean, blocked: boolean, rollback: boolean): Decision[] {
  const actions: Decision[] = [];
  if (r.state === "pending" && can(me, "risk") && me?.principal_id !== r.by && me?.principal_id !== r.plan.uploaded_by) {
    if (!blocked) actions.push("approve");
    actions.push("reject");
  }
  if (can(me, "operator")) {
    if (r.state === "approved" && !blocked) actions.push("start");
    if (r.state === "pending" || r.state === "approved") actions.push("cancel");
    if (r.state === "pilot" && ready && !blocked) actions.push("promote");
    if ((r.state === "pilot" || r.state === "promoted") && rollback) actions.push("rollback");
  }
  return actions;
}

export const REASON: Record<string, string> = {
  ready: "Ready", waiting: "Waiting for first report", observing: "Waiting for another healthy report",
  stale: "Report is stale", revoked: "Device revoked", assignment_changed: "Assignment changed",
  awaiting_release: "Waiting for release", policy_mismatch: "Policy details differ", paused: "Protection paused",
  health_failed: "Health check failed", guarantees_degraded: "Profile guarantee failed", open_holds: "Unresolved holds",
  hook_drift: "Hook changed", degraded: "Protection degraded", observation_only: "Enforcement missing",
  no_active_hook: "No active hook",
  predates_pilot: "Reported before pilot start", partial_coverage: "Full protection required",
  unverified: "Unverified guarantee",
};
