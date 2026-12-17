import { useEffect, useState } from "react";
import { Link } from "react-router";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { api, ApiError, enc } from "../lib/api";
import type { GuardrailImpact, Severity } from "../lib/types";
import { RuleBuilder } from "./RuleBuilder";
import type { Fact } from "./conditions";
import { toast } from "../components/actions";
import { Icon } from "../components/Icon";
import { Badge, Card, ErrorNote } from "../components/ui";

const examples = [
  {
    title: "External agents need an owner",
    rule: { and: [{ var: "exposure.external_effects" }, { "!": { var: "declared" } }] },
    remediation: "Declare the agent’s owner and team.",
  },
  {
    title: "Irreversible actions require approval",
    rule: { and: [{ var: "exposure.irreversible_external" }, { "==": [{ var: "exposure.approval_gates" }, 0] }] },
    remediation: "Add an approval gate for irreversible external actions.",
  },
  {
    title: "Production agents must pass review",
    rule: { and: [{ "==": [{ var: "declaration.lifecycle" }, "production"] }, { "!": { var: "reviewed" } }] },
    remediation: "Request a risk review before moving into production.",
  },
];

type Fields = { title: string; rule: string; description: string; severity: Severity; remediation: string };
type AI = { draft: Omit<Fields, "rule"> & { rule: unknown; rationale: string }; model: string };

function template(index: number): Fields {
  const item = examples[index]!;
  return { ...item, rule: JSON.stringify(item.rule, null, 2), severity: "high", description: "" };
}

const labels: Record<string, string> = {
  single_operator: "One rule expression",
  reads_known_facts: "Recognised facts",
  evaluates_on_every_agent: "Evaluation",
  selective: "Scope",
};

export function GuardrailEditor({ model, facts, close }: { model?: string | null; facts: Fact[]; close: () => void }) {
  const client = useQueryClient();
  const [intent, setIntent] = useState("");
  const [fields, setFields] = useState<Fields | null>(null);
  const [ai, setAi] = useState<{ model: string; intent: string; rationale: string }>();
  const check = useMutation({
    mutationFn: (rule: string) => api<GuardrailImpact>("/api/guardrails/preview", { body: { rule: JSON.parse(rule) } }),
  });
  const rule = fields?.rule;
  const impact = check.variables === rule ? check.data : undefined;
  const recheck = check.mutate;
  useEffect(() => {
    if (!rule || check.variables === rule) return;
    const timer = window.setTimeout(() => recheck(rule), 450);
    return () => window.clearTimeout(timer);
  }, [rule, recheck, check.variables]);
  const save = useMutation({
    mutationFn: (f: Fields) => {
      if (!impact?.valid || !impact.digest || f.rule !== check.variables) throw new Error("Check the current rule before saving.");
      return api("/api/guardrails", {
        body: {
          ...f,
          rule: JSON.parse(f.rule),
          origin: ai ? "ai_draft" : "manual",
          intent: ai?.intent,
          expected_impact: impact.digest,
        },
      });
    },
    onError: (error) => {
      if (error instanceof ApiError && error.status === 409) check.reset();
    },
    onSuccess: async () => {
      toast("ok", "Draft saved", "A different risk reviewer must activate it.");
      await client.invalidateQueries({ queryKey: ["guardrails"] });
      close();
    },
  });
  const draft = useMutation({
    mutationFn: async () => {
      const answer = await api<AI>("/api/guardrails/draft", { body: { intent: intent.trim() } });
      const d = answer.draft;
      if (
        !d ||
        ![d.title, d.description, d.remediation, d.rationale].every((v) => typeof v === "string") ||
        !["critical", "high", "medium", "low"].includes(d.severity) ||
        d.rule == null
      ) {
        throw new Error("Incomplete suggestion. Refine the request or start with a template.");
      }
      return answer;
    },
    onSuccess: ({ draft, model }) => {
      const { title, description, severity, rule, remediation, rationale } = draft;
      const raw = typeof rule === "string" ? rule : JSON.stringify(rule, null, 2);
      setFields({ title, description, severity, rule: raw, remediation });
      setAi({ model, intent: intent.trim(), rationale });
      check.mutate(raw);
    },
  });
  const busy = draft.isPending || save.isPending;
  const edit = (patch: Partial<Fields>) => {
    if (!fields) return;
    setFields({ ...fields, ...patch });
    if (patch.rule !== undefined) check.reset();
    save.reset();
  };
  return (
    <div className="guardrail-edit">
      {!fields ? (
        <Card
          title="New guardrail"
          actions={
            <button className="ghost" disabled={busy} onClick={close}>
              Cancel
            </button>
          }
        >
          <div className="grid two">
            <div className="stack">
              <h3 className="row">
                <Icon name="ai" /> Draft from intent
              </h3>
              {model ? (
                <>
                  <label className="field">
                    What should be true of every agent?
                    <textarea
                      className="prose"
                      maxLength={2000}
                      disabled={busy}
                      value={intent}
                      placeholder="Flag production agents that handle restricted data without a review."
                      onChange={(e) => setIntent(e.target.value)}
                    />
                    <span className="help">{model} receives your intent. Saved intent is visible to reviewers and viewers.</span>
                  </label>
                  <button className="primary" disabled={busy || intent.trim().length < 10} onClick={() => draft.mutate()}>
                    {busy ? "Drafting…" : "Generate and check rule"}
                  </button>
                  <ErrorNote error={draft.error} />
                </>
              ) : (
                <p>AI is off. Use a template or write a custom rule. An administrator can enable intelligence in towerd.</p>
              )}
            </div>
            <div className="stack">
              <h3>Start with a rule</h3>
              <button
                disabled={busy}
                onClick={() =>
                  setFields({ ...template(0), title: "", rule: JSON.stringify({ "!": { var: "reviewed" } }), remediation: "" })
                }
              >
                <Icon name="plus" /> Build with conditions
              </button>
              {examples.map((item, i) => (
                <button
                  key={item.title}
                  disabled={busy}
                  onClick={() => {
                    const f = template(i);
                    setFields(f);
                    check.mutate(f.rule);
                  }}
                >
                  {item.title}
                </button>
              ))}
              <button disabled={busy} onClick={() => setFields({ ...template(0), title: "", rule: "", remediation: "" })}>
                Custom JsonLogic rule
              </button>
            </div>
          </div>
        </Card>
      ) : (
        <div className="studio-grid">
          <Card title="Edit guardrail" actions={ai && <Badge tone="info">AI draft · {ai.model}</Badge>}>
            <fieldset className="stack" disabled={busy}>
              {ai && <p className="muted">{ai.rationale}</p>}
              <RuleBuilder facts={facts} rule={fields.rule} change={(rule) => edit({ rule })} />
              <label className="field">
                Title
                <input value={fields.title} onChange={(e) => edit({ title: e.target.value })} />
              </label>
              <label className="field">
                Severity
                <select value={fields.severity} onChange={(e) => edit({ severity: e.target.value as Severity })}>
                  {["critical", "high", "medium", "low"].map((s) => (
                    <option key={s}>{s}</option>
                  ))}
                </select>
              </label>
              <label className="field">
                Description
                <textarea className="prose" value={fields.description} onChange={(e) => edit({ description: e.target.value })} />
              </label>
              <label className="field">
                How to resolve a violation
                <input value={fields.remediation} onChange={(e) => edit({ remediation: e.target.value })} />
              </label>
            </fieldset>
          </Card>
          <Card title="Inventory impact">
            <div className="stack">
              {!impact && !check.error && (
                <p role="status">{fields.rule ? "Checking current agents…" : "Complete the rule to see which agents it flags."}</p>
              )}
              {impact && (
                <div role="status" className="stack">
                  <strong>
                    {impact.violating.length} of {impact.evaluated} agents flagged
                  </strong>
                  {impact.checks.map((c) => (
                    <div key={c.check}>
                      <Badge tone={c.ok ? "ok" : c.check === "selective" ? "warn" : "bad"}>{c.ok ? "Pass" : "Review"}</Badge>{" "}
                      {labels[c.check]}
                      <p className="muted small">{c.note}</p>
                    </div>
                  ))}
                  <div className="row wrap">
                    {impact.violating.slice(0, 20).map((key) => (
                      <Link key={key} to={"/agents/" + enc(key)}>
                        {key}
                      </Link>
                    ))}
                  </div>
                </div>
              )}
              <ErrorNote error={save.error ?? check.error} />
              <button
                disabled={busy || check.isPending || !fields.rule}
                onClick={() => {
                  save.reset();
                  check.mutate(fields.rule);
                }}
              >
                Check impact
              </button>
              <button
                disabled={busy || !fields.title.trim() || !impact?.valid}
                className="primary"
                onClick={() => save.mutate(fields)}
              >
                Save draft
              </button>
              <p className="muted small">A different risk reviewer must activate this rule.</p>
              <button
                disabled={busy}
                onClick={() => {
                  setFields(null);
                  setAi(undefined);
                  check.reset();
                  save.reset();
                }}
              >
                Start over
              </button>
              <button disabled={busy} className="ghost" onClick={close}>
                Cancel
              </button>
            </div>
          </Card>
        </div>
      )}
    </div>
  );
}
