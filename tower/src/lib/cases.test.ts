import { describe, expect, it } from "vitest";
import { howMany, LISTED, worstFirst, type CaseRow } from "./cases";

const row = (id: string, severity: string, opened_at: string) => ({ id, severity, opened_at }) as CaseRow;

describe("cases", () => {
  it("lead with the most severe, then the newest", () => {
    const cases = [row("a", "low", "2026-12-28"), row("b", "critical", "2026-12-01"), row("c", "high", "2026-12-20"), row("d", "critical", "2026-12-02"), row("e", "odd", "2026-12-29")];
    expect(worstFirst(cases).map((c) => c.id)).toEqual(["d", "b", "c", "a", "e"]);
    expect(cases[0]!.id).toBe("a");
  });

  it("are counted once every list has arrived", () => {
    const some = (length: number) => Array.from({ length }, (_, i) => row(String(i), "low", ""));
    expect(howMany([some(2), undefined])).toBe("—");
    expect(howMany([some(2), some(3), []])).toBe("5");
    expect(howMany([some(LISTED), some(1)])).toBe("201+");
  });
});
