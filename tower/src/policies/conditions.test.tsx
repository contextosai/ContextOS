import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { decode, encode, condition, type Fact } from "./conditions";
import { RuleBuilder } from "./RuleBuilder";
import { Scenarios, type Outcome } from "./Scenarios";

const facts: Fact[] = [
  { key: "reviewed", label: "Current approval", kind: "boolean", options: [] },
  { key: "declaration.lifecycle", label: "Lifecycle", kind: "choice", options: ["pilot", "production"] },
  { key: "activity.runs", label: "Runs", kind: "number", options: [] },
  { key: "agent.models.0", label: "Pinned model", kind: "present", options: [] },
  { key: "declaration.team", label: "Owning team", kind: "text", options: [] },
];
const variable = (key: string) => ({ var: key });

describe("Guardrail conditions", () => {
  it("retains the exact meaning of all supported clauses, data types and joins", () => {
    for (const rule of [
      variable("reviewed"),
      { "!": variable("agent.models.0") },
      { and: [{ "==": [variable("declaration.lifecycle"), "production"] }, { "!": variable("reviewed") }] },
      { or: [{ ">=": [variable("activity.runs"), 7] }, { "!=": [variable("declaration.team"), "Platform"] }] },
    ]) {
      const group = decode(JSON.stringify(rule), facts);
      expect(group).toBeDefined();
      expect(JSON.parse(encode(group!))).toEqual(rule);
    }
  });

  it("keeps advanced rules entirely in source mode", () => {
    for (const rule of [
      { and: [variable("reviewed"), { or: [variable("reviewed"), variable("agent.models.0")] }] },
      { "==": [variable("declaration.lifecycle"), "unknown"] },
      { var: ["declaration.team", "operations"] },
      { var: "reviewed", unexpected: true },
      { and: [variable("reviewed"), { unknown: [variable("activity.runs"), 123] }] },
      { ">": [variable("activity.runs"), "2"] },
      { ">": [variable("activity.runs"), 0, 1] },
      { "==": [variable("declaration.team"), variable("declaration.owner")] },
    ]) {
      expect(decode(JSON.stringify(rule), facts)).toBeUndefined();
    }
  });

  it("never turns missing, invalid or rounded counts into an active condition", () => {
    for (const value of ["", "-1", "1e3", "1.1", "9007199254740992"]) {
      expect(encode({ join: "and", rows: [{ ...condition(facts[2]!), value }] })).toBe("");
    }
    expect(encode({ join: "or", rows: [] })).toBe("");
    expect(encode({ join: "or", rows: [condition(facts[4]!)] })).toBe("");
  });

  it("opens generated simple rules in the builder and preserves unsupported source", () => {
    const render = (rule: string) => renderToStaticMarkup(<RuleBuilder facts={facts} rule={rule} change={() => {}} />);
    const simple = render('{"!":{"var":"reviewed"}}');
    expect(simple).toContain("Condition 1 field");
    expect(simple).toContain("Add condition");
    expect(simple).not.toContain("<textarea");
    const advanced = render('{"in":["test",{"var":"agent.models"}]}');
    expect(advanced).toContain("agent.models");
    expect(advanced).toContain("<textarea");
    expect(advanced).not.toContain("Add condition");
  });
});

describe("Decision examples", () => {
  const before: Outcome = { verdict: "allow", redact_input: false, redact_output: false, reasons: [] };
  const after: Outcome = { ...before, redact_output: true, reasons: ["Redacted credential"] };
  it("prioritises changed outcomes and explains redaction and enforcement mode", () => {
    const html = renderToStaticMarkup(
      <Scenarios
        comparison={{
          before_mode: "shadow",
          after_mode: "enforce",
          cases: [
            { label: "Unchanged case", before, after: before, changed: false },
            { label: "Read credentials", before, after, changed: true },
          ],
        }}
      />,
    );
    for (const label of [
      "1 of 2 outcomes changed",
      "Read credentials",
      "Redact output",
      "After · Enforce",
      "Redacted credential",
      "Shadow mode only records",
    ]) {
      expect(html).toContain(label);
    }
    expect(html).not.toContain("Unchanged case");
  });
  it("still offers examples for a change in mode alone", () => {
    const html = renderToStaticMarkup(
      <Scenarios
        comparison={{
          before_mode: "shadow",
          after_mode: "enforce",
          cases: [{ label: "Publish a package", before, after: before, changed: false }],
        }}
      />,
    );
    expect(html).toContain("Publish a package");
    expect(html).toContain("Changing mode affects enforcement");
  });
});
