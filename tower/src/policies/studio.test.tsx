import { describe, expect, it, vi, afterEach } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { assist, initialText, preview, starters, validName, type Preview } from "./studio";
import { Impact } from "./Review";
import { lineDiff } from "../lib/endpointPolicies";

describe("Endpoint policy authoring", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("starts managed in shadow mode and keeps templates away from deployment", () => {
    expect(initialText("platform")).toEqual('id = "platform"\nprofile = "managed"\nmode = "shadow"\n');
    for (const starter of starters) {
      expect(starter.edits.every((e) => !["mode", "profile"].includes(e.key))).toBe(true);
      expect(new Set(starter.edits.map((e) => e.key)).size).toBe(starter.edits.length);
    }
    expect(validName("dev-team_1.2")).toBe(true);
    for (const name of ["", "red/blue", "x".repeat(65), 'bad"name']) expect(validName(name)).toBe(false);
  });

  it("keeps model generation and deterministic review separate from saving", async () => {
    const fetch = vi.fn(async (_url: string, _opts: RequestInit) => new Response("{}"));
    vi.stubGlobal("fetch", fetch);
    const text = initialText("engineering");
    const intent = "Refuse direct pushes";
    await assist(text, intent);
    await preview(text, text, [{ key: "git.push_protected", value: "deny" }], true);
    const calls = fetch.mock.calls.map(([url, init]) => [url, JSON.parse(String(init.body))]);
    expect(calls).toEqual([
      ["/api/endpoints/policy-drafts/assist", { text, intent }],
      [
        "/api/endpoints/policy-drafts/preview",
        { text, baseline: text, edits: [{ key: "git.push_protected", value: "deny" }], history: true, scenarios: true },
      ],
    ]);
  });

  it("marks weaker controls, raw changes and incomplete evidence explicitly", () => {
    const data: Preview = {
      text: "",
      policy_id: "dev",
      policy_digest: "test",
      controls: [],
      mode: "shadow",
      profile: "managed",
      changes: [{ label: "Publish packages", key: "rules.publish", from: "deny", to: "allow", relaxed: true }],
      other_changes: ["roots.permitted"],
      warnings: ["Observe only"],
      history: { days: 30, scanned: 20_000, complete: false, by_key: { "rules.publish": 53 }, shadow_flags: 2 },
    };
    const html = renderToStaticMarkup(<Impact data={data} />);
    for (const phrase of ["Weaker", "roots.permitted", "Observe only", "Partial history", "53"]) expect(html).toContain(phrase);
    expect(renderToStaticMarkup(<Impact data={{ ...data, history: null }} />)).toContain("unavailable");
  });

  it("bounds memory for large version comparisons", () => {
    const a = "\n".repeat(60_000);
    expect(lineDiff(a, a + "# edited")).toEqual([
      { op: "-", text: a },
      { op: "+", text: a + "# edited" },
    ]);
  });
});
