import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router";
import { describe, expect, it } from "vitest";
import { WorkloadPanel, type WorkloadReport } from "../components/WorkloadAlerts";

const report: WorkloadReport = {
  generated_at: "2026-10-21T10:02:30Z",
  monitored: 3,
  enabled_sources: 1,
  stale_sources: [],
  window_limited: false,
  total: 1,
  counts: { expiring: 1, expired: 0, unconfirmed: 0, unknown: 0 },
  alerts: [{ source: "eu", state: "expiring", agent: "tenant/support", run_id: "r<1>", revision: 2,
    expires_at: "2026-10-21T10:03:00Z", stale: false }],
};

function panel(fields: Partial<WorkloadReport> = {}) {
  return renderToStaticMarkup(<MemoryRouter><WorkloadPanel report={{ ...report, ...fields }} /></MemoryRouter>);
}

describe("workload alerts", () => {
  it("uses the report clock and links to the affected agent", () => {
    const html = panel();
    expect(html).toContain("Expiring soon");
    expect(html).toContain("In 30.0 s");
    expect(html).toContain("/agents/tenant%2Fsupport");
    expect(html).toContain("r&lt;1&gt;");
  });

  it("distinguishes missing confirmation from expiry and discloses coverage", () => {
    const html = panel({ stale_sources: ["eu"], window_limited: true,
      counts: { expiring: 0, expired: 0, unconfirmed: 1, unknown: 0 },
      alerts: [{ ...report.alerts[0]!, state: "unconfirmed", stale: true }] });
    expect(html).toContain("Last seen · Renewal unconfirmed");
    expect(html).toContain("Check the active revision");
    expect(html).toContain("Older runs are outside this view");
    expect(html).not.toContain("Expired");
  });

  it("hides the panel on a fleet without workload attestation", () => {
    expect(panel({ monitored: 0, enabled_sources: 0, total: 0, alerts: [] })).toBe("");
  });
});
