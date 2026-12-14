import { describe as group, expect, it } from "vitest";
import { acknowledgement, deviceList, lineDiff, target } from "./endpointPolicies";

group("endpoint policy lifecycle", () => {
  it("diffs draft versions line by line", () => {
    const d = lineDiff('id = "dev"\nmode = "shadow"\n', 'id = "dev"\nmode = "enforce"\n');
    expect(d.map((l) => `${l.op}${l.text}`)).toEqual([' id = "dev"', '-mode = "shadow"', '+mode = "enforce"', " "]);
    expect(lineDiff("a", "a")).toEqual([{ op: " ", text: "a" }]);
  });

  it("says how many assigned devices applied a release", () => {
    expect(acknowledgement({ assigned: 4, acknowledged: 3 })).toBe("3 of 4 applied");
    expect(acknowledgement({ assigned: 0, acknowledged: 0 })).toBe("no device assigned");
  });

  it("reads device lists and names targets", () => {
    expect(deviceList("dev_a, dev_b\ndev_a  dev_c")).toEqual(["dev_a", "dev_b", "dev_c"]);
    expect(target({ at: "", by: "", note: "", target: "fleet" })).toBe("the fleet");
    expect(target({ at: "", by: "", note: "", target: ["dev_a", "dev_b"] })).toBe("2 devices");
  });
});
