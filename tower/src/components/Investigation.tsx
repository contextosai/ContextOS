// An AI investigation of an incident case. It is a draft: Tower marks what it could not
// confirm, and a switch-off opens the same dialog as anywhere else, for a person to decide.

import { Link } from "react-router";
import { api } from "../lib/api";
import { stops, type Evidence, type Investigated, type Point } from "../lib/investigation";
import { openAction } from "./actions";
import { Badge } from "./ui";

function Cited({ list }: { list: Evidence[] }) {
  return (
    <span className="mono small">
      {list.map((e) => (
        <span key={e.kind + e.id}>
          {" "}
          {e.exists && e.kind === "agent" ? <Link to={`/agents/${encodeURIComponent(e.id)}`}>{e.id}</Link> : `${e.kind} ${e.id}`}
          {!e.exists && <Badge tone="warn">not confirmed</Badge>}
        </span>
      ))}
    </span>
  );
}

function Points({ label, list }: { label: string; list: Point[] }) {
  return list.map((p, i) => (
    <li key={label + i}>
      <strong>{label}</strong> {p.what}
      <Cited list={p.evidence} />
      {!p.supported && p.evidence.length === 0 && <Badge tone="warn">no evidence</Badge>}
    </li>
  ));
}

function Lines({ title, list }: { title: string; list: string[] }) {
  if (!list.length) return null;
  return (
    <>
      <strong className="small">{title}</strong>
      <ul className="small">
        {list.map((line, i) => (
          <li key={i}>{line}</li>
        ))}
      </ul>
    </>
  );
}

export function Report({ out, operator, reason }: { out: Investigated; operator: boolean; reason: string }) {
  const i = out.investigation;
  return (
    <div className="stack tight">
      <div className="row wrap">
        <Badge tone="primary">AI investigation</Badge>
        <span className="small faint">
          {out.model} · {out.steps.length} lookups · a draft: check it before you act on it
        </span>
      </div>
      {out.unverified_sources.length > 0 && <p className="small">The audit chain of {out.unverified_sources.join(", ")} could not be verified: evidence from there proves nothing yet.</p>}
      <p>{i.summary}</p>
      {i.timeline.length > 0 && <strong className="small">What happened</strong>}
      <ul className="small">
        {i.timeline.map((t, k) => (
          <li key={k}>
            <span className="muted">{t.at}</span> {t.what}
            <Cited list={t.evidence} />
          </li>
        ))}
      </ul>
      {i.causes.length > 0 && <strong className="small">Possible causes</strong>}
      {i.causes.map((c, k) => (
        <div key={k} className="small">
          <Badge tone={c.likelihood === "likely" ? "warn" : ""}>{c.likelihood}</Badge> {c.cause} {!c.supported && <Badge tone="warn">without evidence</Badge>}
          <ul>
            <Points label="For:" list={c.for} />
            <Points label="Against:" list={c.against} />
          </ul>
        </div>
      ))}
      <Lines title="Not known" list={i.unknown} />
      {i.containment.length > 0 && <strong className="small">What would stop it, the narrowest first</strong>}
      {i.containment.map((s) => (
        <div key={s.kind + s.target} className="row wrap">
          <Badge tone="bad">{s.kind}</Badge>
          <span className="mono small">{s.target}</span>
          <span className="small muted grow">
            {s.why} {stops(s)}
          </span>
          {s.exists && (
            <button
              className="small danger"
              disabled={!operator}
              onClick={() =>
                openAction({
                  title: `Revoke ${s.kind} ${s.target}`,
                  description: `Suggested by an AI investigation. You decide: the revocation applies on every runtime Tower controls and is restorable. ${stops(s)}`,
                  role: "operator",
                  danger: true,
                  confirm: s.target,
                  submit: "Revoke everywhere",
                  fields: [{ name: "reason", label: "Reason", kind: "textarea", required: true, initial: reason }],
                  run: (v) => api("/api/fleet/revoke", { body: { kind: s.kind, target: s.target, reason: v.reason } }),
                })
              }
            >
              Switch off…
            </button>
          )}
        </div>
      ))}
      <Lines title="To check next" list={i.next_checks} />
    </div>
  );
}
