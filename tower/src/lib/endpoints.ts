// Coding-agent endpoints: the fleet (GET /api/endpoints), one device
// (GET /api/endpoints/{id}), usage (GET /api/endpoints/usage) and the activity
// stream (GET /api/endpoints/activity). Counting and filtering of activity happen in
// towerd; these helpers only shape what it returns. Health events
// (GET /api/endpoints/events) are what changed between a device's reports.

import { short, unixTime } from "./format";

export type Coverage =
  | "confined_execution_verified"
  | "protected"
  | "partially_protected"
  | "observation_only"
  | "degraded"
  | "not_installed"
  | "unknown";

export interface EndpointRow {
  id: string;
  hostname: string;
  os: string | null;
  version: string | null;
  enrolled_at: string | null;
  enrolled_by: string | null;
  last_seen: string | null;
  coverage: Coverage;
  unsupported_agents: string[];
  policy: { state: string | null; mode: string | null; applied_bundle: string | null; acknowledged: boolean | null };
  holds: number | null;
  profile: string | null;
  guarantees: { degraded: string[]; unverified: string[] };
  health: { failed: string[] };
  stale: boolean;
  revoked: { at?: string; by?: string; reason?: string } | null;
  /** A pause a developer started, as of the last report; `in_force` against Tower's clock. */
  paused?: { at: number; until: number; reason: string; by: string; in_force: boolean } | null;
  issues: string[];
}

export interface EndpointsView {
  /** Every page's devices, in id order; the totals come with the first page. */
  devices: EndpointRow[];
  next_cursor?: string | null;
  totals: { devices: number; revoked: number; coverage: Record<string, number>; issues: Record<string, number>; open_holds: number };
  policy: { digest: string; policy_id: string | null; issuer: string | null; suspended: boolean | null; expired: boolean; assigned_at: string } | null;
}

export interface UsagePoint {
  date: string;
  tool_calls: number;
  prompts: number;
  sessions: number;
  blocked: number;
  asked: number;
  flagged: number;
  workarounds: number;
  devices: number;
}

export interface UsageDevice {
  device_id: string;
  hostname: string;
  tool_calls?: number;
  prompts?: number;
  sessions?: number;
  blocked?: number;
  asked?: number;
  flagged?: number;
  workarounds?: number;
  agents: string[];
}

export interface Usage {
  days: number;
  series: UsagePoint[];
  totals: Partial<Record<keyof Omit<UsagePoint, "date" | "devices">, number>>;
  active_devices: number;
  daily_average: number;
  devices: UsageDevice[];
}

export interface ActivityEvent {
  session_id: string;
  agent: string;
  seq: number;
  at: number;
  kind: "session" | "prompt" | "tool_call" | "outcome" | "hold" | "workaround";
  tool?: string;
  status?: "allowed" | "flagged" | "asked" | "blocked";
  enforced?: boolean;
  reasons?: string[];
  operations?: string[];
  risk?: number;
  failed?: boolean;
  preview?: string;
  device_id: string;
  hostname: string;
  log_sequence: number;
}

export interface ActivityPage {
  events: ActivityEvent[];
  next_before: number | null;
  scanned: number;
  complete: boolean;
}

export type Connection = "online" | "stale" | "revoked" | "never";

/** Whether a device is reporting: `stale` past the fleet's threshold. */
export function connection(d: EndpointRow): Connection {
  if (d.revoked) return "revoked";
  if (!d.last_seen) return "never";
  return d.stale ? "stale" : "online";
}

/** Protection, best first, as an operator reads it. */
export const COVERAGE_LABEL: Record<Coverage, string> = {
  confined_execution_verified: "Confined",
  protected: "Protected",
  partially_protected: "Partial",
  observation_only: "Shadow",
  degraded: "Degraded",
  not_installed: "Not installed",
  unknown: "Unknown",
};

export function coverageTone(c: Coverage): "ok" | "warn" | "bad" | "" {
  if (c === "protected" || c === "confined_execution_verified") return "ok";
  if (c === "partially_protected" || c === "observation_only") return "warn";
  if (c === "degraded" || c === "not_installed") return "bad";
  return "";
}

/** Issues as a sentence fragment an operator acts on. */
export const ISSUE_LABEL: Record<string, string> = {
  revoked: "revoked",
  never_reported: "never reported",
  stale: "stopped reporting",
  unprotected: "agent not hooked",
  partial_coverage: "partial coverage",
  unsupported_agents: "unsupported agent present",
  policy_invalid: "policy invalid",
  policy_expired: "policy expired",
  suspended: "suspended",
  policy_not_acknowledged: "policy not applied",
  shadow_mode: "shadow mode",
  observation_only: "observes only, blocks nothing",
  degraded: "protection degraded",
  protection_paused: "protection paused",
  open_holds: "open holds",
  guarantees_degraded: "profile guarantee failed",
  health_failed: "health check failed",
};

export interface DeviceFilter {
  text: string;
  connection: Connection | "all";
  /** An issue code, `attention` (any issue), or `all`. */
  issue: string;
}

export function filterDevices(rows: EndpointRow[], f: DeviceFilter): EndpointRow[] {
  const q = f.text.trim().toLowerCase();
  return rows.filter((d) => {
    if (f.connection !== "all" && connection(d) !== f.connection) return false;
    if (f.issue === "attention" && d.issues.length === 0) return false;
    if (f.issue !== "all" && f.issue !== "attention" && !d.issues.includes(f.issue)) return false;
    if (!q) return true;
    return [d.hostname, d.id, d.os ?? "", d.version ?? ""].some((v) => v.toLowerCase().includes(q));
  });
}

/** Devices needing attention first (most issues), then by host name. */
export function byAttention(rows: EndpointRow[]): EndpointRow[] {
  return [...rows].sort((a, b) => b.issues.length - a.issues.length || a.hostname.localeCompare(b.hostname));
}

/** The query string of an activity request. */
export function activityQuery(p: { device?: string; status?: string; kind?: string; q?: string; before?: number | null; limit?: number }): string {
  const params = new URLSearchParams();
  if (p.device) params.set("device", p.device);
  if (p.status) params.set("status", p.status);
  if (p.kind) params.set("kind", p.kind);
  if (p.q?.trim()) params.set("q", p.q.trim());
  if (p.before) params.set("before", String(p.before));
  params.set("limit", String(p.limit ?? 50));
  return `/api/endpoints/activity?${params}`;
}

/** One line describing an event. */
export function describe(e: ActivityEvent): string {
  switch (e.kind) {
    case "session":
      return `${e.agent} session started`;
    case "prompt":
      return e.preview ? `Prompt: ${e.preview}` : "Prompt submitted";
    case "tool_call":
      return [e.tool ?? "tool", e.preview].filter(Boolean).join(" · ");
    case "outcome":
      return `${e.tool ?? "tool"} ${e.failed ? "failed or was interrupted" : "completed"}`;
    case "hold":
      return `Held: ${e.reasons?.[0] ?? "outcome unknown"}`;
    case "workaround":
      return `Possible workaround after a block: ${(e.reasons ?? []).join(", ")}`;
  }
}

export function statusTone(s: ActivityEvent["status"]): "ok" | "warn" | "bad" | "" {
  if (s === "blocked") return "bad";
  if (s === "asked" || s === "flagged") return "warn";
  return "";
}

export type HealthEventName =
  | "configuration_applied"
  | "drift_detected"
  | "repair_succeeded"
  | "repair_failed"
  | "protection_restored"
  | "health_degraded"
  | "health_recovered"
  | "protection_paused"
  | "protection_resumed";

export interface HealthEvent {
  event: HealthEventName;
  device_id: string;
  hostname: string;
  at: string;
  log_sequence: number;
  agent?: string;
  from?: string;
  to?: string;
  status?: string;
  detected_by?: "tower" | "endpoint";
  bundle?: string;
  mode?: string;
  checks?: string[];
  guarantees?: string[];
  until?: number;
  reason?: string;
  by?: string;
}

export interface HealthEventPage {
  events: HealthEvent[];
  next_before: number | null;
  scanned: number;
}

export function eventTone(e: HealthEventName): "ok" | "warn" | "bad" | "" {
  if (e === "drift_detected" || e === "repair_failed" || e === "health_degraded") return "bad";
  if (e === "protection_paused") return "warn";
  if (e === "repair_succeeded" || e === "protection_restored" || e === "health_recovered") return "ok";
  return "";
}

const COVERAGE_WORD = (s: string | undefined) => (s ? (COVERAGE_LABEL[s as Coverage] ?? s).toLowerCase() : "—");

/** One sentence per health event. */
export function describeEvent(e: HealthEvent): string {
  const list = (xs?: string[]) => (xs ?? []).join(", ");
  switch (e.event) {
    case "configuration_applied":
      return `Applied policy bundle ${short(e.bundle)}${e.mode === "shadow" ? " (shadow mode)" : ""}`;
    case "drift_detected":
      return `${e.agent} hooks went from ${COVERAGE_WORD(e.from)} to ${COVERAGE_WORD(e.to)}${e.detected_by === "endpoint" ? ", found by the endpoint" : ""}`;
    case "repair_succeeded":
      return `${e.agent} hooks reinstalled: ${COVERAGE_WORD(e.status)}`;
    case "repair_failed":
      return `${e.agent} hooks could not be reinstalled`;
    case "protection_restored":
      return `${e.agent} hooked again: ${COVERAGE_WORD(e.status)}`;
    case "health_degraded":
      return `Started failing: ${[list(e.checks), list(e.guarantees)].filter(Boolean).join("; ")}`;
    case "health_recovered":
      return `Passing again: ${[list(e.checks), list(e.guarantees)].filter(Boolean).join("; ")}`;
    case "protection_paused":
      return `${e.by ?? "A developer"} paused protection until ${unixTime(e.until)}: ${e.reason ?? ""}`;
    case "protection_resumed":
      return "Protection resumed";
  }
}

export type FindingSeverity = "low" | "medium" | "high" | "critical";
export type FindingStatus = "open" | "acknowledged" | "resolved" | "false_positive";

export interface EndpointFindingRow {
  id: string;
  category: string;
  severity: FindingSeverity;
  status: FindingStatus;
  title: string;
  device_id: string;
  hostname: string;
  session_id: string;
  agent: string;
  first_at: string;
  last_at?: string;
  count?: number;
}

export interface EndpointFinding extends EndpointFindingRow {
  evidence: (Omit<ActivityEvent, "device_id" | "hostname" | "log_sequence" | "session_id" | "agent">)[];
  codes: string[];
  suggested_policy: { edits: import("../policies/studio").Edit[]; toml: string; why: string };
  history: { at: string; by: string; from: FindingStatus | null; to: FindingStatus; note?: string }[];
  analysis?: { text: string; model: string; at: string; by: string };
}

export interface FindingList {
  findings: EndpointFindingRow[];
  total: number;
  by_category: { category: string; open: number; worst: FindingSeverity; devices: string[] }[];
}

/** Category names as a reviewer reads them. */
export const CATEGORY_LABEL: Record<string, string> = {
  secret_exposure: "Secret exposure",
  data_exfiltration: "Data exfiltration",
  destructive_action: "Destructive action",
  privilege_escalation: "Privilege escalation",
  prompt_injection: "Prompt injection",
  policy_evasion: "Policy evasion",
  repository_integrity: "Repository integrity",
  production_change: "Production change",
  supply_chain: "Supply chain",
  other: "Other",
};

export const STATUS_LABEL: Record<FindingStatus, string> = {
  open: "Open",
  acknowledged: "Acknowledged",
  resolved: "Resolved",
  false_positive: "False positive",
};

const SEVERITY_ORDER: FindingSeverity[] = ["critical", "high", "medium", "low"];

/** Worst first, then most recent. */
export function bySeverity(rows: EndpointFindingRow[]): EndpointFindingRow[] {
  return [...rows].sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity) || (b.last_at ?? b.first_at).localeCompare(a.last_at ?? a.first_at));
}

export function findingsQuery(p: { status?: string; severity?: string; category?: string; device?: string }): string {
  const params = new URLSearchParams();
  for (const [k, v] of Object.entries(p)) if (v) params.set(k, v);
  params.set("limit", "500");
  return `/api/endpoints/findings?${params}`;
}

export interface Suggestion {
  id: string;
  kind: "enforce_readiness" | "friction" | "agent_guidance";
  title: string;
  why: string;
  code?: string;
  toml?: string;
  edits?: import("../policies/studio").Edit[];
  text?: string;
  evidence: { events: number; devices: number; sessions?: number; agents?: string[]; per_device_day?: string };
  codes?: { code: string; would_interrupt: number; devices: number }[];
}

export const SUGGESTION_KIND: Record<Suggestion["kind"], string> = {
  enforce_readiness: "Ready to enforce",
  friction: "Approval friction",
  agent_guidance: "Agent instructions",
};

/** The TOML of several suggestions, merged by table so it can be pasted at once. */
export function mergeToml(parts: string[]): string {
  const top: string[] = [];
  const tables = new Map<string, string[]>();
  for (const part of parts) {
    let table = "";
    for (const line of part.split("\n")) {
      const header = /^\[(.+)\]$/.exec(line.trim());
      if (header) table = header[1]!;
      else if (line.trim()) (table ? tables.set(table, [...(tables.get(table) ?? []), line]) : top.push(line));
    }
  }
  const out = [...new Set(top)];
  for (const [table, lines] of tables) out.push("", `[${table}]`, ...new Set(lines));
  return out.join("\n").trim();
}
