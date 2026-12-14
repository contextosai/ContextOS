import { describe as group, expect, it } from "vitest";
import { activityQuery, byAttention, bySeverity, findingsQuery, mergeToml, type EndpointFindingRow, connection, describe, describeEvent, eventTone, filterDevices, type ActivityEvent, type EndpointRow, type HealthEvent } from "./endpoints";

const row = (over: Partial<EndpointRow>): EndpointRow => ({
  id: "dev_1",
  hostname: "laptop-1",
  os: "macos",
  version: "0.1.0",
  enrolled_at: "2026-12-01T10:00:00Z",
  enrolled_by: "oncall",
  last_seen: "2026-12-14T10:00:00Z",
  coverage: "protected",
  unsupported_agents: [],
  policy: { state: "active", mode: "enforce", applied_bundle: "sha256:aa", acknowledged: true },
  holds: 0,
  profile: "managed",
  guarantees: { degraded: [], unverified: [] },
  health: { failed: [] },
  stale: false,
  revoked: null,
  issues: [],
  ...over,
});

group("endpoints", () => {
  it("names how a device is reporting", () => {
    expect(connection(row({}))).toBe("online");
    expect(connection(row({ stale: true }))).toBe("stale");
    expect(connection(row({ last_seen: null }))).toBe("never");
    expect(connection(row({ revoked: { at: "x" } }))).toBe("revoked");
  });

  it("filters by text, connection and issue, and sorts attention first", () => {
    const rows = [
      row({ id: "dev_a", hostname: "build-01" }),
      row({ id: "dev_b", hostname: "laptop-2", issues: ["policy_not_acknowledged", "shadow_mode"] }),
      row({ id: "dev_c", hostname: "laptop-3", stale: true, issues: ["stale"] }),
    ];
    expect(filterDevices(rows, { text: "LAPTOP", connection: "all", issue: "all" }).map((r) => r.id)).toEqual(["dev_b", "dev_c"]);
    expect(filterDevices(rows, { text: "", connection: "stale", issue: "all" }).map((r) => r.id)).toEqual(["dev_c"]);
    expect(filterDevices(rows, { text: "", connection: "all", issue: "attention" }).map((r) => r.id)).toEqual(["dev_b", "dev_c"]);
    expect(filterDevices(rows, { text: "", connection: "all", issue: "shadow_mode" }).map((r) => r.id)).toEqual(["dev_b"]);
    expect(byAttention(rows).map((r) => r.id)).toEqual(["dev_b", "dev_c", "dev_a"]);
  });

  it("builds activity queries towerd filters", () => {
    expect(activityQuery({ status: "notable", q: "  push ", before: 40 })).toBe("/api/endpoints/activity?status=notable&q=push&before=40&limit=50");
    expect(activityQuery({ device: "dev_1", before: null })).toBe("/api/endpoints/activity?device=dev_1&limit=50");
  });

  it("describes events without inventing text the device did not send", () => {
    const base = { session_id: "s", agent: "codex", seq: 1, at: 0, device_id: "d", hostname: "h", log_sequence: 1 };
    const e = (over: Partial<ActivityEvent>): ActivityEvent => ({ ...base, kind: "tool_call", ...over });
    expect(describe(e({ tool: "Bash" }))).toBe("Bash");
    expect(describe(e({ tool: "Bash", preview: "git push" }))).toBe("Bash · git push");
    expect(describe(e({ kind: "prompt" }))).toBe("Prompt submitted");
    expect(describe(e({ kind: "outcome", tool: "Bash", failed: true }))).toBe("Bash failed or was interrupted");
  });

  it("describes health events in a sentence", () => {
    const base = { device_id: "d", hostname: "h", at: "2026-12-14T10:00:00Z", log_sequence: 1 };
    const ev = (over: Partial<HealthEvent>): HealthEvent => ({ ...base, event: "drift_detected", ...over });
    expect(describeEvent(ev({ agent: "cursor", from: "partially_protected", to: "not_installed", detected_by: "endpoint" }))).toBe(
      "cursor hooks went from partial to not installed, found by the endpoint",
    );
    expect(describeEvent(ev({ event: "health_degraded", checks: ["state_integrity"], guarantees: [] }))).toBe("Started failing: state_integrity");
    expect(eventTone("repair_failed")).toBe("bad");
    expect(eventTone("protection_restored")).toBe("ok");
  });

  it("orders findings worst first, then most recent, and builds their query", () => {
    const f = (id: string, severity: EndpointFindingRow["severity"], last_at: string): EndpointFindingRow => ({
      id, severity, last_at, category: "other", status: "open", title: id, device_id: "d", hostname: "h", session_id: "s", agent: "codex", first_at: last_at,
    });
    const rows = [f("a", "medium", "2026-12-14T10:00:00Z"), f("b", "critical", "2026-12-13T10:00:00Z"), f("c", "medium", "2026-12-14T11:00:00Z")];
    expect(bySeverity(rows).map((r) => r.id)).toEqual(["b", "c", "a"]);
    expect(findingsQuery({ status: "open", category: "" })).toBe("/api/endpoints/findings?status=open&limit=500");
  });

  it("merges suggested TOML by table", () => {
    expect(mergeToml(['mode = "enforce"', '[rules]\npublish = "ask"', '[git]\nskip_hooks = "deny"', '[rules]\ndynamic_code = "ask"'])).toBe(
      'mode = "enforce"\n\n[rules]\npublish = "ask"\ndynamic_code = "ask"\n\n[git]\nskip_hooks = "deny"',
    );
  });
});
