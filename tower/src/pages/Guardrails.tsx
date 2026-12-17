import { useState } from "react";
import { Link } from "react-router";
import { useQuery } from "@tanstack/react-query";
import { api, can, enc, useMe } from "../lib/api";
import { ago } from "../lib/format";
import type { Guardrail } from "../lib/types";
import { openAction } from "../components/actions";
import { Badge, Card, Empty, ErrorNote, JsonView, PageHead, SeverityBadge } from "../components/ui";
import { Icon } from "../components/Icon";
import { GuardrailEditor } from "../policies/GuardrailEditor";
import { decode, describe, type Fact } from "../policies/conditions";
import "../policies/studio.css";

function decide(g: Guardrail, to: "activate" | "retire") {
  const activate = to === "activate";
  openAction({
    title: `${activate ? "Activate" : "Retire"} “${g.title}”`,
    description: activate
      ? `This rule will flag ${g.impact?.violating.length} of ${g.impact?.evaluated} agents. ${g.created_by} drafted it.`
      : "This rule will stop producing findings. The journal keeps its history.",
    role: "risk",
    submit: activate ? "Activate" : "Retire",
    danger: !activate,
    run: () =>
      api(`/api/guardrails/${enc(g.id)}/${to}`, {
        method: "POST",
        body: activate ? { expected_impact: g.impact?.digest } : undefined,
      }),
    invalidate: [["guardrails"], ["posture"], ["findings"]],
  });
}

function RuleSummary({ rule, facts }: { rule: unknown; facts: Fact[] }) {
  const group = decode(JSON.stringify(rule), facts);
  if (!group) return <JsonView value={rule} />;
  return (
    <>
      <div className="rule-summary">
        <strong>{group.join === "and" ? "Flag when all match" : "Flag when any match"}</strong>
        <ul>
          {describe(group).map((text, i) => (
            <li key={i}>{text}</li>
          ))}
        </ul>
      </div>
      <details>
        <summary>Rule source</summary>
        <JsonView value={rule} />
      </details>
    </>
  );
}

export function Guardrails() {
  const me = useMe().data;
  const allowed = can(me, "risk");
  const [editing, setEditing] = useState(false);
  const [filter, setFilter] = useState("");
  const rules = useQuery({
    queryKey: ["guardrails"],
    queryFn: () => api<{ guardrails: Guardrail[]; fields: Fact[] }>("/api/guardrails"),
  });
  const facts = rules.data?.fields ?? [];
  const rows = rules.data?.guardrails.filter((g) => !filter || g.status === filter) ?? [];
  return (
    <div className="stack studio">
      <PageHead
        title="Guardrails"
        sub="Flag agents that violate organisation rules. A second risk reviewer activates each draft."
        actions={
          allowed &&
          !editing && (
            <button className="primary" disabled={!facts.length} onClick={() => setEditing(true)}>
              <Icon name="plus" />
              New guardrail
            </button>
          )
        }
      />
      {editing && allowed ? (
        <GuardrailEditor
          facts={facts}
          model={me?.intelligence}
          close={() => {
            setEditing(false);
            setFilter("");
          }}
        />
      ) : (
        <>
          <div className="row wrap">
            <select aria-label="Filter guardrails by status" value={filter} onChange={(e) => setFilter(e.target.value)}>
              <option value="">All statuses</option>
              <option value="draft">Draft</option>
              <option value="active">Active</option>
              <option value="retired">Retired</option>
            </select>
            <button className="small" disabled={rules.isFetching} onClick={() => void rules.refetch()}>
              {rules.isFetching ? "Checking…" : "Refresh impact"}
            </button>
            {!allowed && <p className="small muted">Only risk reviewers can author and activate rules.</p>}
          </div>
          <ErrorNote error={rules.error} />
          {rules.isPending && <p role="status">Checking inventory…</p>}
          {rules.data && !rows.length && (
            <Card>
              <Empty title={filter ? "No matching guardrails" : "No custom guardrails yet"}>
                Tower’s built-in checks continue to run.
              </Empty>
            </Card>
          )}
          {rows.map((g) => (
            <Card
              key={g.id}
              title={
                <div className="row wrap">
                  <SeverityBadge severity={g.severity} />
                  <h2>{g.title}</h2>
                  <Badge tone={g.status === "active" ? "ok" : g.status === "draft" ? "warn" : ""}>{g.status}</Badge>
                  {g.origin === "ai_draft" && <Badge tone="info">AI assisted</Badge>}
                </div>
              }
              actions={
                allowed && (
                  <>
                    {g.status === "draft" && g.created_by !== me?.principal_id && (
                      <button className="primary" disabled={!g.impact?.valid} onClick={() => decide(g, "activate")}>
                        Activate
                      </button>
                    )}
                    {g.status !== "retired" && <button onClick={() => decide(g, "retire")}>Retire</button>}
                  </>
                )
              }
            >
              <div className="stack tight">
                {g.status === "draft" && g.created_by === me?.principal_id && <p className="muted">Waiting for another reviewer</p>}
                {g.description && <p>{g.description}</p>}
                {g.intent && <p className="muted">“{g.intent}”</p>}
                <RuleSummary rule={g.rule} facts={facts} />
                {g.remediation && <p>{g.remediation}</p>}
                {g.impact && (
                  <div className="row wrap">
                    <strong>
                      {g.impact.violating.length} of {g.impact.evaluated} agents match
                    </strong>
                    {!g.impact.valid && <Badge tone="bad">Rule checks failed</Badge>}
                    {g.impact.violating.slice(0, 6).map((key) => (
                      <Link key={key} to={"/agents/" + enc(key)}>
                        {key}
                      </Link>
                    ))}
                  </div>
                )}
                <p className="muted small">
                  Drafted by {g.created_by} {ago(g.created_at)} {g.activated_by && `· Activated by ${g.activated_by}`}
                </p>
                {g.impact?.checks
                  .filter((c) => !c.ok)
                  .map((c) => (
                    <p key={c.check} className="small muted">
                      {c.note ?? "Check rule structure"}
                    </p>
                  ))}
              </div>
            </Card>
          ))}
        </>
      )}
    </div>
  );
}
