import { describe as group, expect, it } from "vitest";
import { attention, runs, skillSource, type InventoryServer } from "./endpointInventory";

const base: InventoryServer = {
  agent: "claude-code", name: "github", devices: 2, configurations: 1, scopes: ["user"], transports: ["stdio"],
  launchers: ["npx"], packages: ["@scope/github"], pins: { pinned: 2 }, hosts: ["a", "b"],
};

group("AI inventory", () => {
  it("flags servers configured differently or drifted", () => {
    expect(attention(base)).toEqual([]);
    expect(attention({ ...base, configurations: 2, pins: { pinned: 1, drifted: 1 } })).toEqual(["2 configurations", "drifted on 1"]);
  });

  it("says what a server runs", () => {
    expect(runs(base)).toBe("npx @scope/github");
    expect(runs({ ...base, launchers: [], packages: [], transports: ["http"] })).toBe("http");
  });
  it("says where a skill comes from", () => {
    expect(skillSource("plugin:review")).toBe("plugin review");
    expect(skillSource("user")).toBe("the user's own");
  });
});
