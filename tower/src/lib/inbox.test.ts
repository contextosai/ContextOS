import { describe, expect, it } from "vitest";
import { facets, recoverable, resolvable, urgency, waited } from "./inbox";
import type { InboxItem } from "./types";

const item = (over: Partial<InboxItem>): InboxItem => ({
  source: "eu",
  escalation_id: "esc_1",
  kind: "policy",
  run_id: "r1",
  opened_at: "2026-10-21T10:00:00Z",
  age_seconds: 10,
  reopened: 0,
  agent: "t/a",
  agent_id: "a",
  owner: null,
  team: null,
  declared: false,
  can_resolve: true,
  ...over,
});

describe("waited", () => {
  it("reads like a duration", () => {
    expect(waited(42)).toBe("42s");
    expect(waited(17 * 60)).toBe("17m");
    expect(waited(5 * 3600 + 3 * 60)).toBe("5h 3m");
    expect(waited(3600)).toBe("1h");
    expect(waited(3 * 86_400 + 4 * 3600)).toBe("3d 4h");
    expect(waited(null)).toBe("—");
  });
});

describe("urgency", () => {
  it("escalates with age, and an unknown age needs attention", () => {
    expect(urgency(59)).toBe("ok");
    expect(urgency(3600)).toBe("warn");
    expect(urgency(86_400)).toBe("bad");
    expect(urgency(null)).toBe("warn");
  });
});

describe("facets", () => {
  it("counts per source and team, most first", () => {
    const f = facets([item({ source: "us", team: "ops" }), item({ source: "eu", team: "ops" }), item({ source: "eu" })]);
    expect(f.sources).toEqual([
      ["eu", 2],
      ["us", 1],
    ]);
    expect(f.teams).toEqual([
      ["ops", 2],
      ["undeclared", 1],
    ]);
  });
});

describe("resolvable", () => {
  it("mirrors the server's owner and control-key rules", () => {
    expect(resolvable(item({}), "risk-a")).toBe(true);
    expect(resolvable(item({ owner: "risk-a" }), "risk-a")).toBe(false);
    expect(resolvable(item({ can_resolve: false }), "risk-a")).toBe(false);
    expect(resolvable(item({ agent: null }), "risk-a")).toBe(false);
    expect(resolvable(item({}), undefined)).toBe(false);
  });
});

describe("recoverable", () => {
  const proof = {
    state: "review_required" as const, revision: 1, executor_generation: 2,
    verified_kid: "platform", statement_sha256: "sha256:abc",
    measured_at: "2026-10-21T10:01:00Z", expires_at: "2026-10-21T10:06:00Z",
  };
  const incident = item({ kind: "workload_quarantine", owner: "owner", workload_review: proof });

  it("requires an independent operator and an attributed incident with a control key", () => {
    expect(recoverable(incident, "ops", true)).toBe(true);
    expect(recoverable(incident, "owner", true)).toBe(false);
    expect(recoverable(incident, "risk", false)).toBe(false);
    expect(recoverable({ ...incident, can_resolve: false }, "ops", true)).toBe(false);
    expect(recoverable({ ...incident, agent: null }, "ops", true)).toBe(false);
    expect(recoverable({ ...incident, kind: "policy" }, "ops", true)).toBe(false);
  });

  it("requires a complete proof ready for review", () => {
    for (const state of ["awaiting_measurement", "unverified", "not_running"] as const) {
      expect(recoverable({ ...incident, workload_review: { ...proof, state } }, "ops", true)).toBe(false);
    }
    expect(recoverable({ ...incident, workload_review: null }, "ops", true)).toBe(false);
    expect(recoverable({ ...incident, workload_review: { ...proof, statement_sha256: null } }, "ops", true)).toBe(false);
  });
});
