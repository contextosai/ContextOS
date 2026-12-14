import { describe as group, expect, it } from "vitest";
import { filterPeople, signsIn, type Person } from "./users";

const ana: Person = { principal_id: "ana@example.com", roles: ["risk"], teams: ["payments"], via: ["sso"], last_seen: 1 };
const ops: Person = { principal_id: "ci-bot", roles: ["admin"], teams: [], via: ["key"], last_seen: null };

group("users", () => {
  it("filters by role, counting admins, and by name or team", () => {
    expect(filterPeople([ana, ops], "risk", "")).toEqual([ana, ops]);
    expect(filterPeople([ana, ops], "operator", "")).toEqual([ops]);
    expect(filterPeople([ana, ops], "all", "paym")).toEqual([ana]);
  });

  it("says how a person signs in", () => {
    expect(signsIn({ ...ana, via: ["key", "sso"] })).toBe("API key and single sign-on");
  });
});
