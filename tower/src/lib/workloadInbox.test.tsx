import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router";
import { describe, expect, it, vi } from "vitest";
import { Inbox } from "../pages/Inbox";
import type { InboxItem, WorkloadRecovery } from "./types";

const person = vi.hoisted(() => ({ principal_id: "sam", roles: ["operator"] }));
vi.mock("../lib/api", async (load) => ({
  ...await load<typeof import("../lib/api")>(),
  useMe: () => ({ data: person }),
}));

const incident: InboxItem = {
  source: "eu", escalation_id: "wq_123", kind: "workload_quarantine", run_id: "run_1",
  opened_at: "2026-10-21T10:00:00Z", age_seconds: 120, reopened: 0, agent: "tenant/support",
  agent_id: "support", owner: "maya", team: "support", declared: true, can_resolve: true,
  reason_codes: ["workload_quarantined", "workload_attestation_expired"],
  workload_review: {
    state: "review_required", revision: 2, executor_generation: 1, verified_kid: "platform",
    measured_at: "2026-10-21T10:01:00Z", expires_at: "2026-10-21T10:06:00Z",
    statement_sha256: "sha256:abc",
  },
};

function render(item: InboxItem, role = "operator", recoveries: WorkloadRecovery[] = []) {
  const client = new QueryClient();
  client.setQueryData(["inbox"], { items: [item], sources: [], open: 1, recoveries });
  person.roles = [role];
  return renderToStaticMarkup(
    <MemoryRouter><QueryClientProvider client={client}><Inbox /></QueryClientProvider></MemoryRouter>,
  );
}

describe("workload inbox", () => {
  it("limits export to reviewers with a confirmed closure and intact chain", () => {
    const row: WorkloadRecovery = {
      source: "eu", tenant_id: "acme", run_id: "r<2>", escalation_id: "wq_456", agent: null,
      released_at: "2026-10-21T10:02:00Z", closed: true, chain_broken: false, team: null,
    };
    const history = render(incident, "risk", [row]);
    expect(history).toContain("Runtime only");
    expect(history).not.toContain("Export with Tower review");
    const linked = render(incident, "operator", [{ ...row, tower_linked: true }]);
    expect(linked).toContain("Export with Tower review");
    expect(linked).toContain("Runtime only");
    expect(history).toContain("r&lt;2&gt;");
    expect(history).toContain("ctx incident-verify");
    expect(render(incident, "viewer", [row])).not.toContain("Recent workload recoveries");
    const pending = render(incident, "operator", [{ ...row, closed: false }]);
    expect(pending).toContain("Awaiting closure");
    expect(pending).not.toContain("Runtime only");
    const broken = render(incident, "operator", [{ ...row, chain_broken: true }]);
    expect(broken).toContain("Check audit chain");
    expect(broken).not.toContain("Runtime only");
  });

  it("offers independent review in place of ordinary dismissal for a live hold", () => {
    const html = render(incident);
    expect(html).toContain("Workload attestation expired");
    expect(html).toContain("Ready for independent review");
    expect(html).toContain("Review recovery");
    expect(html).not.toMatch(/disabled=""[^>]*>Review recovery/);
    expect(html).not.toMatch(/>Dismiss|>Handled/);
  });

  it("shows required signed reviews and blocks a different source or the control identity", () => {
    const policy = { source: "eu", audience: "prod", control_principal: "svc", max_age_seconds: 60 };
    const protectedItem = { ...incident, workload_review: { ...incident.workload_review!, tower_policy: policy } };
    expect(render(protectedItem)).toContain("Signed Tower approval required");
    expect(render(protectedItem)).not.toMatch(/disabled=""[^>]*>Review recovery/);
    const wrongSource = render({ ...protectedItem, source: "us" });
    expect(wrongSource).toContain("Check Tower source configuration");
    expect(wrongSource).toMatch(/disabled=""[^>]*>Review recovery/);
    expect(render({ ...incident, workload_review: { ...incident.workload_review!,
      tower_policy: { ...policy, control_principal: person.principal_id } } })).toMatch(/disabled=""[^>]*>Review recovery/);
  });

  it("keeps incompatible recovery policies visible and refuses to offer release", () => {
    const original = { ...incident.workload_review!, tower_required_at_open: true,
      tower_policy: { source: "eu", audience: "prod", control_principal: "svc", max_age_seconds: 60 } };
    expect(render({ ...incident, workload_review: original })).toContain("Tower approval required since quarantine");
    const html = render({ ...incident, workload_review: { ...original, state: "policy_mismatch" } });
    expect(html).toContain("Recovery policy mismatch");
    expect(html).toContain("journal key");
    expect(html).toMatch(/disabled=""[^>]*>Review recovery/);
    expect(html).not.toMatch(/>Dismiss|>Handled/);
  });

  it("keeps recovery disabled for risk reviewers and for missing measurements", () => {
    const waiting = { ...incident, workload_review: { ...incident.workload_review!, state: "awaiting_measurement" as const } };
    expect(render(waiting)).toContain("Waiting for a fresh measurement");
    expect(render(waiting)).toMatch(/disabled=""[^>]*>Review recovery/);
    expect(render(incident, "risk")).toMatch(/disabled=""[^>]*>Review recovery/);
  });

  it("allows ordinary cleanup once the runtime reports the hold is over", () => {
    const html = render({ ...incident, workload_review: null }, "risk");
    expect(html).toContain(">Handled");
    expect(html).not.toContain("Review recovery");
  });
});
