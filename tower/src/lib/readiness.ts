import type { Finding, Severity } from "./types";

export interface Workload {
  open: number;
  overdue: number;
  unassigned: number;
  untracked: number;
  critical: number;
  high: number;
}

export interface WorkItem extends Finding {
  owner: string | null;
  team: string | null;
  first_seen: string | null;
  version: string;
  deadline: { due_at: string; overdue: boolean } | null;
}

export interface WorkPage {
  findings: WorkItem[];
  summary: Workload;
  next_cursor: string | null;
  total: number;
}

export interface Check {
  id: string;
  affected: number;
  status: "pass" | "block" | "advise";
}

export interface Assessment {
  generated_at: string;
  scope: "organisation" | "limited";
  status: "ready" | "attention" | "blocked";
  blockers: number;
  advisories: number;
  checks: Check[];
  sources: { id: string; last_sync: string | null; state: string; production_gateway: boolean; tenant_reader: boolean; verified_to: number; head: number; current: boolean }[];
  teams: { team: string | null; agents: number; reviewed: number; findings: Workload }[];
  agents: { total: number; reviewed: number; declared: number; observed: number };
  findings: Workload;
  waived: number;
  target_hours: Record<Severity, number>;
}

export const guidance: Record<string, [title: string, action: string, to?: string]> = {
  sources: ["Runtime coverage", "Connect a runtime for every configured source and business unit.", "/fleet"],
  evidence: ["Verified evidence", "Restore sync and verify each chain through its latest entry.", "/fleet"],
  gateways: ["Production gateways", "Check production mode, PostgreSQL, dispatch providers and loaded packs.", "/fleet"],
  tenant_readers: ["Tenant credentials", "Use a tenant-bound audit reader that matches the verified chain.", "/fleet"],
  unique_tenants: ["Distinct tenants", "Keep one source per gateway tenant.", "/fleet"],
  registry: ["Source registry", "Check the last successful source reconciliation.", "/fleet"],
  delivery: ["Kill switch delivery", "Check pending revocations and restores.", "/revocations"],
  persistence: ["Durable storage", "Deploy Tower in production mode with PostgreSQL."],
  oversight: ["Independent approval", "Enable two-person restores and agent lifecycle approval."],
  sso: ["Single sign-on", "Check issuer discovery, signing keys and group mappings."],
  archive: ["Journal archive", "Configure an archive destination for signed journal segments."],
  alerts: ["Risk notifications", "Configure a risk alert webhook in Tower."],
  control: ["Emergency access", "Review which runtimes need a separate control credential.", "/fleet"],
  activity: ["Agent activity", "Run a governed task and confirm that Tower received the evidence.", "/agents"],
  ownership: ["Agent ownership", "Declare an owner and team for every agent.", "/agents?filter=undeclared"],
  review: ["Risk review", "Review the current capabilities of each agent.", "/agents?filter=unreviewed"],
  urgent: ["Critical and high findings", "Resolve the highest severity findings first.", "/findings?queue=urgent"],
  untracked: ["Tracking coverage", "Check the next sweep, store health and pending journal writes.", "/findings?queue=untracked"],
  overdue: ["Overdue findings", "Confirm an owner and incident plan for each missed target.", "/findings?queue=overdue"],
  unassigned: ["Finding ownership", "Assign each open finding to a person.", "/findings?queue=unassigned"],
};

export function findingsPath(filters: URLSearchParams, cursor: string | null) {
  const query = new URLSearchParams({ limit: "25", priority: "true" });
  for (const key of ["queue", "owner", "team", "severity", "rule", "agent"]) {
    const value = filters.get(key);
    if (value) query.set(key, value);
  }
  if (filters.get("waived") === "1" && !filters.get("queue")) query.set("include_waived", "true");
  if (cursor) query.set("cursor", cursor);
  return "/api/findings?" + query;
}
