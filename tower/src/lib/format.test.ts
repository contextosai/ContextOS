import { describe, expect, it } from "vitest";
import { duration, time, unixTime } from "./format";

describe("a time in seconds", () => {
  it("reads as any other time", () => {
    expect(unixTime(1_800_000_000)).toBe(time("2027-01-15T08:00:00Z"));
    expect(unixTime(0)).toBe(time("1970-01-01T00:00:00Z"));
    expect([unixTime(undefined), unixTime(null)]).toEqual(["—", "—"]);
  });

  it("stays a number when no calendar has it", () => {
    for (const odd of [1e16, -1e16, 1.8446744073709552e19]) expect(unixTime(odd)).toBe(String(odd));
  });
});

describe("a duration", () => {
  const span = (ms: number) => duration("2026-01-01T00:00:00Z", new Date(Date.parse("2026-01-01T00:00:00Z") + ms).toISOString());

  it("has no minute of sixty seconds and no hour of sixty minutes", () => {
    expect([59_940, 59_960, 60_000, 119_600, 3_599_400, 3_599_600].map(span)).toEqual(["59.9 s", "1m 0s", "1m 0s", "2m 0s", "59m 59s", "1.0 h"]);
  });

  it("is short below a second and in hours above one", () => {
    expect([0, 999, 1_000, 5_400_000].map(span)).toEqual(["0 ms", "999 ms", "1.0 s", "1.5 h"]);
  });
});
