import { describe, expect, it } from "vitest";
import { NEAR_CEILING, nearCeiling } from "../components/Governance";

import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { WorkloadRenewals } from "../components/WorkloadRenewals";
import { ReleaseRefusals, releaseCoverage, releaseReason } from "../components/ReleaseRefusals";

describe("governance dashboard", () => {
  it("distinguishes an older runtime from a disabled or scoped guard", () => {
    expect(releaseCoverage()).toBe("Not reported");
    expect(releaseCoverage(null)).toBe("Off");
    expect(releaseCoverage({ rules: 2, all_agents: false, expires: 1, evaluator_restricted: 2 }))
      .toBe("Selected agents · 2 rules · 1 with expiry · 2 with evaluator lists");
  });
  it("reports signing coverage and separates signature errors from a failing suite", () => {
    expect(releaseCoverage({ rules: 1, all_agents: true, expires: 1, evaluator_restricted: 1, signed_suites: 1 }))
      .toContain("1 signed suite");
    expect(releaseReason("signature_invalid")).toBe("Evaluation signature invalid");
    expect(releaseReason("signer_untrusted")).toBe("Evaluator key not trusted");
  });
  it("distinguishes workload expiry from a failed release evaluation", () => {
    expect(releaseCoverage({ rules: 1, all_agents: true, expires: 0, evaluator_restricted: 0, workload_max_age_seconds: 300 }))
      .toContain("Workload attestation required (max age 300s)");
    const history = { total: 1, recent: [{
      source: "west", sequence: 7, at: "2026-12-01T11:00:00Z", agent_id: "support",
      version: "5", sha256: null, phase: "dispatch", reason: "workload_attestation_expired",
      run_id: "r", evaluated_run_id: "r", missing: 0, suites: [],
      workload: { verified_kid: "platform-2", measured_at: "2026-12-01T10:54:00Z",
        expires_at: "2026-12-01T10:59:00Z", statement_sha256: null },
    }] };
    const html = renderToStaticMarkup(createElement(ReleaseRefusals, { history }));
    expect(html).toContain("Workload attestation expired");
    expect(html).toContain("platform-2");
    expect(html).not.toContain("Suite failed");
  });
  it("identifies the verified certificate handoff and both audit references", () => {
    expect(renderToStaticMarkup(createElement(WorkloadRenewals, {}))).toBe("");
    const history = { total: 1, recent: [{
      source: "east", sequence: 16, at: "2026-12-01T11:00:00Z", agent_id: "support",
      run_id: "r", revision: 3, certificate_rotated: true, verified_kid: "platform-3",
      expires_at: "2026-12-01T11:05:00Z", authorization_sequence: 14,
    }] };
    const html = renderToStaticMarkup(createElement(WorkloadRenewals, { history }));
    for (const detail of ["Certificate rotated", "platform-3", "authorization #14", "confirmation #16"]) {
      expect(html).toContain(detail);
    }
  });
  it("renders the failed parent and audit reference without implying an active incident", () => {
    expect(renderToStaticMarkup(createElement(ReleaseRefusals, {}))).toBe("");
    const history = { total: 1, recent: [{
      source: "eu", sequence: 82, at: "2026-11-30T10:00:00Z", agent_id: "support",
      version: "3", sha256: null, phase: "before_send", reason: "release_unevaluated",
      run_id: "child", evaluated_run_id: "parent", missing: 1,
      suites: [{ suite_id: "safety", status: "failed", audit_sequence: 81, expires_at: null,
        verified_kid: "quality-1", completed_at: "2026-11-30T09:00:00Z" }],
    }] };
    const html = renderToStaticMarkup(createElement(ReleaseRefusals, { history }));
    for (const detail of ["Blocked by parent run", "Suite failed", "evaluation #81", "eu #82", "quality-1", "may have restored access"]) {
      expect(html).toContain(detail);
    }
  });
  it("distinguishes failed suites, expired evidence and unknown reasons", () => {
    expect(releaseReason("expired")).toBe("Evidence expired");
    expect(releaseReason("failed")).toBe("Suite failed");
    expect(releaseReason("other")).toBe("other");
    expect(releaseReason(null)).toBe("Unknown reason");
  });
  it("flags ceilings at or above the threshold and skips unavailable sources", () => {
    const rows = [
      { source: "eu", guarantee: "a", fullest_share: 0.95 },
      { source: "eu", guarantee: "b", fullest_share: NEAR_CEILING },
      { source: "eu", guarantee: "c", fullest_share: 0.2 },
      { source: "us", unavailable: "timed out" },
    ];
    expect(nearCeiling(rows).map((r) => r.guarantee)).toEqual(["a", "b"]);
  });
});
