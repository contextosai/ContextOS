import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router";
import { describe, expect, it } from "vitest";
import { available, pilotPage, type Plan, type Stage } from "./endpointRollouts";
import { GatePanel, PlanPanel, RegistryUsage } from "../components/RolloutEvidence";
import { RolloutWork, RolloutLink } from "../components/RolloutWork";

const plan: Plan = { digest: "sha256:next", previous: "sha256:previous", kind: "staged", pilot: ["dev_12"],
  uploaded_by: "alex", observation_seconds: 1800, max_gap_seconds: 3600, require_protected: true };
function actions(state: Stage, principal_id = "dev", ready = false, blocked = false) {
  return available({ principal_id, roles: ["admin"], teams: [], intelligence: null },
    { plan, state, by: "dev" }, ready, blocked, true);
}

describe("rollout decisions", () => {
  it("warns before either storage limit is reached", () => {
    const render = (bytes: number, values: number) => renderToStaticMarkup(
      <RegistryUsage usage={{ item_bytes: bytes, max_bytes: 100, item_values: values, max_values: 100 }} />);
    expect(render(10, 50)).not.toContain("role=\"alert\"");
    expect(render(20, 80)).toContain("role=\"alert\"");
    expect(render(90, 10)).toContain("role=\"alert\"");
  });
  it("adds or removes a whole visible page and preserves selections on other pages", () => {
    const selected = ["off-page", "a"];
    expect(pilotPage(selected, ["a", "b"], 3)).toEqual({ remove: false, next: ["off-page", "a", "b"] });
    expect(pilotPage(selected, ["a", "b"], 2)).toEqual({ remove: false, next: null });
    expect(pilotPage(selected, ["a"], 2)).toEqual({ remove: true, next: ["off-page"] });
    expect(selected).toEqual(["off-page", "a"]);
  });
  it("links an outstanding deployment and its signed journal entry to the same record", () => {
    const html = renderToStaticMarkup(<MemoryRouter>
      <RolloutWork work={{id:"123", ticket:"CHG-42", action:"verify", by:"maya", since:"2026-12-15T01:00:00Z", completed:4, total:6}} />
      <RolloutLink id="123" ticket="CHG-42" />
    </MemoryRouter>);
    expect(html.split("/endpoints/rollouts?id=123")).toHaveLength(3);
    expect(html).toContain("4 of 6");
    expect(html).toContain("Verify delivery");
  });
  it("keeps reviewers independent even with all roles", () => {
    expect(actions("pending")).toEqual(["cancel"]);
    expect(actions("pending","alex")).toEqual(["cancel"]);
    expect(actions("pending","risk")).toEqual(["approve","reject","cancel"]);
    expect(available(undefined,{ plan, state: "pending", by: "dev" },true,false,false)).toEqual([]);
  });
  it("only enables promotion when all reports qualify and the release can still be used", () => {
    expect(actions("pilot")).toEqual(["rollback"]);
    expect(actions("pilot","dev",true,true)).toEqual(["rollback"]);
    expect(actions("pilot","dev",true)).toEqual(["promote","rollback"]);
    expect(actions("approved","dev",false,true)).toEqual(["cancel"]);
    expect(actions("rejected")).toEqual([]);
  });
  it("shows evidence and escapes device input", () => {
    const html = renderToStaticMarkup(<MemoryRouter><GatePanel gate={{ready:false, healthy:0,
      devices:[{id:"dev_12",hostname:"<test>",reason:"health_failed",received_at:null,healthy_since:null,sequence:4}]}} live /></MemoryRouter>);
    expect(html).toContain("Health check failed");
    expect(html).toContain("&lt;test&gt;");
    expect(html).toContain("/endpoints/dev_12");
  });
  it("shows the exact change and the number of excluded devices", () => {
    const html = renderToStaticMarkup(<MemoryRouter><PlanPanel plan={plan}
      changes={[{field:"policy.mode",before:"shadow",after:"enforce"}]}
      impact={{fleet:"sha256:previous",eligible:73,pinned:8,revoked:1,applied:30}} /></MemoryRouter>);
    for (const word of ["policy.mode","shadow","enforce","8 pinned","dev_12","Full protection required"]) expect(html).toContain(word);
  });
});
