import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router";
import { AssessmentView } from "../pages/Readiness";
import { FindingWork } from "../pages/FindingsPage";
import { findingsPath, type Assessment, type WorkItem } from "./readiness";

const counts = { open: 2, unassigned: 1, overdue: 1, untracked: 0, critical: 1, high: 0 };
const report: Assessment = {
  generated_at: "2026-12-23T12:00:00Z", scope: "limited", status: "blocked", blockers: 1, advisories: 0,
  checks: [{ id: "overdue", status: "block", affected: 1 }, { id: "ownership", status: "pass", affected: 0 }],
  agents: { total: 2, observed: 2, reviewed: 1, declared: 2 },
  teams: [{ team: "Risk & Sales", reviewed: 1, agents: 2, findings: counts }],
  sources: [{ id: "eu", current: false, last_sync: null, state: "paused", production_gateway: true, tenant_reader: true, verified_to: 4, head: 8 }],
  findings: counts, waived: 1, target_hours: { critical: 24, high: 72, medium: 336, low: 720 },
};
const finding: WorkItem = {
  id: "unreviewed:team/a", agent: "team/a", team: "Risk & Sales", source: null,
  rule: "unreviewed", title: "Review required", severity: "high", detail: "", remediation: "Review this agent.",
  owner: "maya", first_seen: "2026-10-01T00:00:00Z", version: "v1", evidence: null, waiver: null,
  deadline: { due_at: "2026-10-04T00:00:00Z", overdue: true },
};

describe("rollout readiness and finding ownership", () => {
  it("labels scoped reports and links directly to the applicable queue", () => {
    const markup = renderToStaticMarkup(<MemoryRouter><AssessmentView report={report} /></MemoryRouter>);
    expect(markup).toContain("Your sources");
    expect(markup).toContain("paused");
    expect(markup).toContain("/findings?queue=overdue");
    expect(markup).toContain("/findings?team=Risk%20%26%20Sales");
    expect(markup).toContain("1 of 2 checks passed");
  });

  it("keeps the server in charge of paging, scope and queue filtering", () => {
    const params = new URLSearchParams("queue=mine&team=Risk%20%26%20Sales&waived=1&limit=999&scope=all&cursor=old");
    const query = new URL(findingsPath(params, "next"), "https://tower.example").searchParams;
    expect(Object.fromEntries(query)).toEqual({ queue: "mine", team: "Risk & Sales", cursor: "next", limit: "25", priority: "true" });
    expect(findingsPath(new URLSearchParams("waived=1"), null)).toContain("include_waived=true");
  });

  it("distinguishes deadlines from tracking gaps and hides writes from viewers", () => {
    const row = (item: WorkItem, role?: string) =>
      renderToStaticMarkup(<MemoryRouter><FindingWork item={item} principal="maya" role={role} /></MemoryRouter>);
    expect(row(finding)).toContain("Overdue");
    expect(row(finding)).not.toContain("Reassign");
    expect(row(finding, "operator")).toContain("Reassign");
    expect(row(finding, "risk")).toContain("Open case");
    expect(row({ ...finding, deadline: null })).toContain("Awaiting tracking");
    const waived = row({ ...finding, waiver: { id: "w" } as WorkItem["waiver"] }, "risk");
    expect(waived).toContain("Waived");
    expect(waived).not.toContain("Open case");
  });
});
