import { describe, expect, it } from "vitest";
import { olderPage, pagePath, type JournalPage } from "./journal";

const page = (first: number, last: number, head = last, trimmed_through = 0) =>
  ({ entries: Array.from({ length: Math.max(0, last - first + 1) }, (_, i) => ({ sequence: first + i })), head, trimmed_through }) as JournalPage;

describe("the journal", () => {
  it("starts with the newest entries and pages back to the first one, without a gap or a repeat", () => {
    expect(pagePath(null)).toBe("/api/journal?limit=200");
    expect(olderPage(page(431, 630))).toEqual({ from: 231, limit: 200 });
    expect(olderPage(page(231, 430, 630))).toEqual({ from: 31, limit: 200 });
    expect(olderPage(page(31, 230, 630))).toEqual({ from: 1, limit: 30 });
    expect(olderPage(page(1, 30, 630))).toBeUndefined();
    expect(pagePath({ from: 1, limit: 30 })).toBe("/api/journal?from=1&limit=30");
  });

  it("never asks for an archived entry", () => {
    expect(olderPage(page(301, 500, 500, 250))).toEqual({ from: 251, limit: 50 });
    expect(olderPage(page(251, 300, 500, 250))).toBeUndefined();
  });

  it("has nothing older when it is empty", () => expect(olderPage(page(1, 0))).toBeUndefined());
});
