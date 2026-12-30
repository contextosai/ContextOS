import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router";
import { Report } from "../components/Investigation";
import { asNote, stops, type Investigated, type SwitchOff } from "./investigation";

const run = { kind: "run", id: "eu/r1", exists: true };
const ghost = { kind: "run", id: "eu/r404", exists: false };
const off: SwitchOff = {
  kind: "capability", target: "pay.refund", why: "Stops refunds.", exists: true,
  impact: { agents: 3, agents_using_it: 1, named: ["acme/bot"], already_off_on: ["us"], limited: false },
};
const out: Investigated = {
  model: "m", steps: [{ tool: "get_run" }], unverified_sources: ["us"],
  investigation: {
    summary: "A refund is stuck.",
    timeline: [{ at: "2026-12-30T10:00:00Z", what: "Sent.", evidence: [run], supported: true }],
    causes: [
      { cause: "No answer", likelihood: "likely", supported: true, for: [{ what: "Unknown outcome.", evidence: [run, ghost], supported: true }], against: [] },
      { cause: "Stolen key", likelihood: "possible", supported: false, for: [{ what: "A guess.", evidence: [], supported: false }], against: [] },
    ],
    unknown: ["Was it paid?"],
    containment: [off, { ...off, target: "acme.ghost", exists: false, impact: null }],
    next_checks: ["Ask the provider."],
  },
};

describe("an investigation", () => {
  it("says what a switch-off stops", () => {
    expect(stops(off)).toBe("Stops 3 agents; 1 used it. Already off on us.");
    expect(stops({ ...off, kind: "agent", impact: { ...off.impact!, agents: 1, already_off_on: [], limited: true } })).toBe("Stops 1 agent in your sources, perhaps more in others.");
    expect(stops({ ...off, impact: null })).toContain("Not in the inventory");
  });

  it("becomes a note that keeps what is confirmed apart from what is not", () => {
    const note = asNote(out);
    expect(note).toContain("+ Unknown outcome. (run:eu/r1)");
    expect(note).not.toContain("r404");
    expect(note).toContain("without evidence: Stolen key");
    const long = asNote({ ...out, investigation: { ...out.investigation, summary: "é".repeat(9000) } });
    expect(new TextEncoder().encode(long).length).toBeLessThanOrEqual(8192);
  });

  it("offers a switch-off only for what Tower knows, and only to an operator", () => {
    const html = (operator: boolean) => renderToStaticMarkup(<MemoryRouter><Report out={out} operator={operator} reason="case" /></MemoryRouter>);
    expect(html(true).match(/Switch off…/g)).toHaveLength(1);
    expect(html(true)).not.toContain("disabled");
    expect(html(false)).toContain("disabled");
    expect(html(true)).toContain("not confirmed");
    expect(html(true)).toContain("chain of us could not be verified");
  });
});
