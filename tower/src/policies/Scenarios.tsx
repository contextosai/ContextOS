import { useState } from "react";
import { Badge } from "../components/ui";
import { readable } from "./studio";

export type Outcome = {
  verdict: "ask" | "allow" | "deny";
  redact_input: boolean;
  redact_output: boolean;
  reasons: string[];
};
export type Comparison = {
  before_mode: string;
  after_mode: string;
  cases: { label: string; changed: boolean; before: Outcome; after: Outcome }[];
};

function Result({ outcome }: { outcome: Outcome }) {
  return (
    <div className="row wrap">
      <Badge tone={outcome.verdict === "allow" ? "ok" : outcome.verdict === "ask" ? "warn" : "bad"}>
        {outcome.verdict === "ask" ? "Ask" : readable(outcome.verdict)}
      </Badge>
      {outcome.redact_input && <Badge tone="info">Redact input</Badge>}
      {outcome.redact_output && <Badge tone="info">Redact output</Badge>}
    </div>
  );
}

function Reasons({ title, outcome }: { title: string; outcome: Outcome }) {
  const reasons = outcome.reasons.length
    ? outcome.reasons
    : outcome.redact_input
      ? ["Remove credentials from the arguments before rechecking the call."]
      : ["No matching rule restricts this example."];
  return (
    <div>
      <strong>{title}</strong>
      <ul>
        {reasons.map((reason, i) => (
          <li key={i}>{reason}</li>
        ))}
      </ul>
    </div>
  );
}

export function Scenarios({ comparison }: { comparison: Comparison }) {
  const { cases, before_mode: before, after_mode: after } = comparison;
  const changed = cases.filter((c) => c.changed);
  const [all, setAll] = useState(!changed.length);
  const visible = all ? cases : changed;
  return (
    <details className="scenario-panel">
      <summary>
        Decision examples · {changed.length} of {cases.length} outcomes changed
      </summary>
      <div className="stack">
        <p className="muted small">
          Tower evaluated synthetic actions with the endpoint engine. No tools ran. Examples assume no prior approvals and exclude
          device-specific checks and external evaluators. Open an example to compare reasons.
        </p>
        {(before === "shadow" || after === "shadow") && (
          <p className="small banner info">
            Shadow mode only records these decisions. Changing mode affects enforcement even when the verdict stays the same.
          </p>
        )}
        <div className="row wrap">
          <button className="small" aria-pressed={!all} disabled={!changed.length} onClick={() => setAll(false)}>
            Changed ({changed.length})
          </button>
          <button className="small" aria-pressed={all} onClick={() => setAll(true)}>
            All examples ({cases.length})
          </button>
        </div>
        <div>
          <div className="scenario-grid small muted">
            <span>Action</span>
            <span>Before · {readable(before)}</span>
            <span>After · {readable(after)}</span>
          </div>
          {visible.map((c) => (
            <details className="scenario-case" key={c.label}>
              <summary className="scenario-grid">
                <span>{c.label}</span>
                <Result outcome={c.before} />
                <Result outcome={c.after} />
              </summary>
              <div className="scenario-reasons small">
                <Reasons title="Before" outcome={c.before} />
                <Reasons title="After" outcome={c.after} />
              </div>
            </details>
          ))}
        </div>
      </div>
    </details>
  );
}
