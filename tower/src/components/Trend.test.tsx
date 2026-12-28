import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { day } from "../lib/format";
import { Trend, type Point } from "./Trend";
import { Spark } from "./ui";

const html = (points: Point[]) => renderToStaticMarkup(<Trend what="Tool calls" points={points} format={(v) => `${v} calls`} />);
const path = (values: (number | null)[]) => /class="line" d="([^"]*)"/.exec(renderToStaticMarkup(<Spark values={values} />))?.[1];

describe("a chart", () => {
  const week = [{ when: "Dec 1", value: 4 }, { when: "Dec 2", value: 90 }, { when: "Dec 3", value: null }, { when: "Dec 4", value: 12 }];

  it("states its highest value and its first and last day", () => {
    const text = html(week).replace(/<[^>]+>/g, "|");
    expect(text).toContain("Highest 90 calls · Dec 2");
    expect(text).toMatch(/Dec 1\|+Dec 4/);
  });

  it("tells a screen reader the same, and the latest value", () => {
    expect(html(week)).toContain('aria-label="Tool calls, Dec 1 to Dec 4. Highest 90 calls, Dec 2. Latest 12 calls, Dec 4."');
  });

  it("has no highest day when nothing happened", () => {
    const quiet = html([{ when: "Dec 1", value: 0 }, { when: "Dec 2", value: 0 }]);
    expect(quiet).toContain(">0 calls throughout<");
    expect(quiet).not.toContain("Highest");
  });

  it("does not draw a day without a figure as zero", () => {
    expect(path([4, null, 4])).toBe(path([4, 4, 4])!.replace(/L120\.0,[\d.]+/, ""));
    expect(html([{ when: "Dec 1", value: null }])).toContain("No figures yet");
  });

  it("shows a single day as a level line", () => expect(path([7])).toBe("M0.0,3.0L240.0,3.0"));
});

describe("a calendar day", () => {
  it("is the same day in every time zone", () => {
    expect(day("2026-12-28")).toMatch(/28/);
    expect(day("someday")).toBe("someday");
  });
});
