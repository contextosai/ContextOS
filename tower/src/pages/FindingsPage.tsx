import { useState } from "react";
import { Link, useSearchParams } from "react-router";
import { useQuery } from "@tanstack/react-query";
import { api, can, enc, useMe } from "../lib/api";
import { ago, n, time } from "../lib/format";
import { findingsPath, type WorkItem, type WorkPage } from "../lib/readiness";
import { openAction } from "../components/actions";
import { Badge, Card, Empty, ErrorNote, PageHead, SeverityBadge } from "../components/ui";

function assign(f: WorkItem, role: string, principal: string) {
  openAction({
    title: f.owner ? "Reassign finding" : "Assign finding",
    description: f.title,
    role,
    submit: "Save owner",
    fields: [
      { name: "owner", label: "Responsible principal", initial: f.owner ?? principal, required: true, help: "Use a Tower principal ID. Assignment gives no additional access." },
      { name: "reason", label: "Reason or ticket reference", required: true },
    ],
    run: (v) => api("/api/findings/assign", { body: { id: f.id, owner: v.owner, reason: v.reason, expected_version: f.version } }),
    done: "Finding owner saved",
    invalidate: [["findings"], ["readiness"], ["journal"]],
  });
}

function incident(f: WorkItem, role: string) {
  openAction({
    title: "Open an incident case",
    description: "The case will link to this finding. The finding stays open until the evidence changes or a waiver applies.",
    role,
    submit: "Open case",
    fields: [
      { name: "title", label: "Title", initial: f.title.slice(0, 200), required: true },
      { name: "summary", label: "Response plan", kind: "textarea", required: true },
    ],
    run: (v) => api("/api/cases", { body: {
      title: v.title, severity: f.severity, summary: v.summary,
      links: [{ kind: "finding", ref: f.id, ...(f.source ? { source: f.source } : {}) }],
    } }),
    done: "Incident opened in Cases",
    invalidate: [["cases"], ["journal"]],
  });
}

export function FindingWork({ item: f, role, principal }: { item: WorkItem; role?: string; principal: string }) {
  return (
    <div className="finding-work">
      <div>
        <div className="row wrap">
          <SeverityBadge severity={f.severity} />
          <Link className="mono" to={f.agent ? "/agents/" + enc(f.agent) : "/fleet"}>{f.agent ?? f.source ?? "Fleet"}</Link>
          {f.team && <Link to={"/findings?team=" + enc(f.team)}>{f.team}</Link>}
        </div>
        <p>{f.detail || f.title}</p>
        <span className="muted small">{f.remediation}</span>
      </div>
      <div>
        <strong>{f.owner ?? "Unassigned"}</strong>
        {f.first_seen && <div className="muted small" title={time(f.first_seen)}>First seen {ago(f.first_seen)}</div>}
        <div className="row wrap small">
          {f.waiver ? <Badge tone="info">Waived</Badge> : f.deadline ? (
            <>
              {f.deadline.overdue ? <Badge tone="bad">Overdue</Badge> : "Due"}
              <time dateTime={f.deadline.due_at}>{time(f.deadline.due_at)}</time>
            </>
          ) : <Badge tone="warn">Awaiting tracking</Badge>}
        </div>
      </div>
      {role && !f.waiver && <div className="stack tight">
        <button className="small" onClick={() => assign(f, role, principal)}>{f.owner ? "Reassign" : "Assign"}</button>
        <button className="small ghost" onClick={() => incident(f, role)}>Open case</button>
      </div>}
    </div>
  );
}

const queues = [
  ["", "All findings"], ["mine", "Mine"], ["urgent", "Critical and high"],
  ["unassigned", "Unassigned"], ["overdue", "Overdue"], ["untracked", "Untracked"],
] as const;

export function FindingsPage() {
  const [params, setParams] = useSearchParams();
  const queue = params.get("queue") ?? "";
  const change = (name: string, value: string) => {
    const next = new URLSearchParams(params);
    if (value) next.set(name, value);
    else next.delete(name);
    if (name === "queue" && value) next.delete("waived");
    setParams(next);
  };
  return (
    <div className="stack">
      <PageHead title="Findings" sub="Assign an owner, check deadlines and escalate incidents. Tower clears findings when the evidence changes."
        actions={<><Link className="btn" to="/cases">Incident cases</Link><Link className="btn" to="/readiness">Rollout readiness</Link></>} />
      <div className="queue-filter">
        <label className="field">Queue
          <select value={queue} onChange={(e) => change("queue", e.target.value)}>
            {queues.map(([id, title]) => <option key={id} value={id}>{title}</option>)}
          </select>
        </label>
        <label className="field">Severity
          <select value={params.get("severity") ?? ""} onChange={(e) => change("severity", e.target.value)}>
            <option value="">All severities</option>
            {["critical", "high", "medium", "low"].map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
        </label>
        <form key={params.get("owner") ?? ""} className="queue-filter" onSubmit={(e) => {
          e.preventDefault();
          change("owner", String(new FormData(e.currentTarget).get("owner") ?? "").trim());
        }}>
          <label className="field">Owner
            <input name="owner" placeholder="Principal ID" defaultValue={params.get("owner") ?? ""} />
          </label>
          <button>Filter</button>
        </form>
        {!queue && <label className="row small">
          <input type="checkbox" checked={params.get("waived") === "1"} onChange={(e) => change("waived", e.target.checked ? "1" : "")} />
          Include waived
        </label>}
        {!!params.size && <button className="ghost" onClick={() => setParams({})}>Reset</button>}
      </div>
      {["rule", "team", "agent"].some((k) => params.has(k)) && <div className="row wrap">
        {["rule", "team", "agent"].map((k) => params.has(k) &&
          <button key={k} onClick={() => change(k, "")}>{k} · {params.get(k)} ×</button>)}
      </div>}
      <Queue key={params.toString()} params={params} />
    </div>
  );
}

function Queue({ params }: { params: URLSearchParams }) {
  const me = useMe().data;
  const role = can(me, "operator") ? "operator" : can(me, "risk") ? "risk" : undefined;
  const [pages, setPages] = useState<string[]>([]);
  const path = findingsPath(params, pages.at(-1) ?? null);
  const { data, error, refetch, isPending } = useQuery({
    queryKey: ["findings", path], queryFn: () => api<WorkPage>(path), refetchInterval: 15_000,
  });
  const groups = new Map<string, WorkItem[]>();
  for (const f of data?.findings ?? []) groups.set(f.rule, [...(groups.get(f.rule) ?? []), f]);
  const next = data?.next_cursor;
  return (
    <>
      <ErrorNote error={error} />
      {error && <div><button onClick={() => void refetch()}>Try again</button></div>}
      {isPending && <div className="loading" role="status">Loading findings…</div>}
      {data && <div className="row wrap">
        <span className="grow small muted" role="status">{n(data.total)} matching · Page {pages.length + 1} · Grouped by rule on this page</span>
        <button className="small" disabled={!pages.length} onClick={() => setPages(pages.slice(0, -1))}>Previous</button>
        <button className="small" disabled={!next} onClick={() => next && setPages([...pages, next])}>Next</button>
      </div>}
      {data && !groups.size && <Card><Empty title={pages.length ? "No more findings on this page" : "No matching findings"} /></Card>}
      {[...groups].map(([rule, list]) => (
        <Card key={rule} title={rule.startsWith("guardrail:") ? list[0]!.title : label(rule)}
          actions={<Link className="small" to={"/findings?rule=" + enc(rule)}>View rule findings</Link>} flush>
          {list.map((f) => <FindingWork key={f.id} item={f} role={error ? undefined : role} principal={me?.principal_id ?? ""} />)}
        </Card>
      ))}
    </>
  );
}

const LABELS: Record<string, string> = {
  undeclared_agent: "Agents running without an owner",
  unreviewed: "Agents without a risk review",
  authority_drift: "Authority changed since review",
  capability_risk_conflict: "Packs disagree on risk",
  controls_missing: "Required controls missing on a runtime",
  profile_understated: "Runs admitted under a weaker profile than needed",
  irreversible_without_approval: "Irreversible actions with no human approval",
  unresolved_effects: "Actions with unknown outcome",
  model_unpinned: "Decisions without a recorded model",
  unscored_decisions: "Decisions no evaluator scored",
  low_scores: "Decisions scored below the floor",
  oversight_possibly_vacuous: "Approvals that never say no",
  agent_looping: "Agents repeating themselves",
  ungoverned_or_dormant: "Production agents with no governed runs",
  retired_but_running: "Retired agents still running",
  chain_broken: "Audit chain failed verification",
};

export function label(rule: string) {
  return LABELS[rule] ?? (rule.startsWith("guardrail:") ? `Guardrail: ${rule.slice(10)}` : rule.replace(/_/g, " "));
}
