import { describe, expect, it } from "vitest";
import { collectPages, withCursor } from "./paging";

describe("collectPages", () => {
  it("follows next_cursor and merges each page's rows in order", async () => {
    const pages: Record<string, { agents: number[]; next_cursor: string | null }> = {
      "": { agents: [1, 2], next_cursor: "a" },
      a: { agents: [3], next_cursor: "b" },
      b: { agents: [4], next_cursor: null },
    };
    const seen: (string | null)[] = [];
    const all = await collectPages((c) => {
      seen.push(c);
      return Promise.resolve(pages[c ?? ""]!);
    }, "agents");
    expect(all.agents).toEqual([1, 2, 3, 4]);
    expect(all.next_cursor).toBeNull();
    expect(seen).toEqual([null, "a", "b"]);
  });

  it("stops after the page bound and keeps the cursor to resume from", async () => {
    const all = await collectPages((c) => Promise.resolve({ rows: [c], next_cursor: `${c ?? ""}x` }), "rows", 3);
    expect(all.rows).toEqual([null, "x", "xx"]);
    expect(all.next_cursor).toBe("xxx");
  });
});

describe("withCursor", () => {
  it("adds the cursor to a path with or without a query", () => {
    expect(withCursor("/api/agents", null)).toBe("/api/agents");
    expect(withCursor("/api/agents", "a+b")).toBe("/api/agents?cursor=a%2Bb");
    expect(withCursor("/api/inventory?kind=agent", "c")).toBe("/api/inventory?kind=agent&cursor=c");
  });
});
