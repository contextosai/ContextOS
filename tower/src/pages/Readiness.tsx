import { useState } from "react";
import { Link } from "react-router";
import { useQuery } from "@tanstack/react-query";
import { api, download, enc } from "../lib/api";
import { ago, n, time } from "../lib/format";
import { guidance, type Assessment, type Check } from "../lib/readiness";
import { Badge, Card, Empty, ErrorNote, PageHead } from "../components/ui";
import { Icon } from "../components/Icon";
import "./readiness.css";

function CheckRow({ check }: { check: Check }) {
  const [title, action, path] = guidance[check.id] ?? [check.id, "Review the platform configuration."];
  const blocked = check.status === "block";
  const passed = check.status === "pass";
  return (
    <div className="readiness-check">
      <Badge tone={passed ? "ok" : blocked ? "bad" : "warn"}>{passed ? "Passed" : blocked ? "Blocked" : "Advisory"}</Badge>
      <div>
        <strong>{title}</strong>
        {!passed && <div className="muted">{action}</div>}
      </div>
      {!passed && (path ? <Link to={path}>Review ({n(check.affected)}) <Icon name="arrow" size={13} /></Link> : <span className="muted">Configuration</span>)}
    </div>
  );
}

export function AssessmentView({ report: r }: { report: Assessment }) {
  const issues = r.checks.filter((c) => c.status !== "pass").sort((a, b) => Number(b.status === "block") - Number(a.status === "block"));
  const passed = r.checks.filter((c) => c.status === "pass");
  const current = r.sources.filter((s) => s.current).length;
  const limited = r.scope === "limited";
  return (
    <>
      <Card className="rollout-status">
        <div className="row wrap">
          <Badge tone={r.blockers ? "bad" : r.advisories ? "warn" : "ok"}>
            {r.blockers ? "Blocked" : r.advisories ? "Needs attention" : "Ready"}
          </Badge>
          <h2>{limited ? "Your sources" : "Organisation"} · {n(passed.length)} of {n(r.checks.length)} checks passed</h2>
          <span className="right small muted" title={time(r.generated_at)}>Checked {ago(r.generated_at)}</span>
        </div>
        {limited && <p className="muted">This assessment covers your sources and agents visible only within them. An organisation reviewer must check shared agents and platform settings.</p>}
        <div className="readiness-stats">
          <Link to="/fleet"><strong>{current} / {n(r.sources.length)}</strong>Current runtimes</Link>
          <Link to="/agents?filter=unreviewed"><strong>{n(r.agents.reviewed)} / {n(r.agents.total)}</strong>Reviewed agents</Link>
          <Link to="/findings?queue=unassigned"><strong>{n(r.findings.unassigned)}</strong>Unassigned findings</Link>
          <Link to="/findings?queue=overdue"><strong>{n(r.findings.overdue)}</strong>Overdue findings</Link>
        </div>
      </Card>
      <div className="readiness-columns">
        <Card title="Rollout checks" actions={<span className="muted small">{n(r.blockers)} blocking · {n(r.advisories)} advisory</span>} flush>
          {issues.map((check) => <CheckRow key={check.id} check={check} />)}
          {!issues.length && <Empty title="All visible checks passed" />}
          {!!passed.length && <details className="passed-checks">
            <summary>Show {passed.length} passed checks</summary>
            {passed.map((check) => <CheckRow key={check.id} check={check} />)}
          </details>}
        </Card>
        <div className="stack">
          <Card title="Runtime evidence" actions={<Link to="/fleet">Runtimes</Link>} flush>
            {!r.sources.length && <Empty title="No runtimes in view" />}
            {r.sources.map((source) => (
              <div key={source.id} className="source-check">
                <div className="row wrap">
                  <strong className="grow">{source.id}</strong>
                  <Badge tone={source.current ? "ok" : "warn"}>
                    {source.current ? "Verified" : source.state !== "current" ? source.state : source.head ? "Catching up" : "Awaiting entries"}
                  </Badge>
                </div>
                {!source.production_gateway && <div className="small muted">Production setup incomplete</div>}
                {!source.tenant_reader && <div className="small muted">Tenant reader unconfirmed</div>}
                <div className="small muted">{n(source.verified_to)} of {n(source.head)} entries verified · {source.last_sync ? ago(source.last_sync) : "Never synced"}</div>
              </div>
            ))}
          </Card>
          <Card title="Remediation targets">
            <div className="stack tight">
              {(["critical", "high", "medium", "low"] as const).map((s) => (
                <div key={s} className="row target-hour"><span>{s}</span><strong className="right">{n(r.target_hours[s])} hours</strong></div>
              ))}
            </div>
            <p className="muted small">From first detection. Reassignment keeps the original start time.</p>
            <Link to="/findings?waived=1">{n(r.waived)} waived · Include in review</Link>
          </Card>
        </div>
      </div>
      <Card title="Team accountability" actions={<Link to="/findings">All findings</Link>} flush>
        {!r.teams.length ? <Empty title="No agents or findings in view" /> : (
          <div className="table-wrap">
            <table>
              <thead><tr><th>Team</th><th>Reviewed agents</th><th>Open findings</th><th>Unassigned</th><th>Overdue</th></tr></thead>
              <tbody>{r.teams.map((row) => (
                <tr key={JSON.stringify(row.team)}>
                  <td>{row.team ? <Link to={"/findings?team=" + enc(row.team)}>{row.team}</Link> : "No team or fleet-wide"}</td>
                  <td>{n(row.reviewed)} / {n(row.agents)}</td>
                  <td>{n(row.findings.open)}</td><td>{n(row.findings.unassigned)}</td>
                  <td>{row.findings.overdue ? <Badge tone="bad">{n(row.findings.overdue)}</Badge> : "0"}</td>
                </tr>
              ))}</tbody>
            </table>
          </div>
        )}
      </Card>
    </>
  );
}

export function Readiness() {
  const q = useQuery({ queryKey: ["readiness"], queryFn: () => api<Assessment>("/api/readiness"), refetchInterval: 30_000 });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  async function exportReport() {
    setBusy(true);
    setError(null);
    try {
      await download("/api/readiness/report", "contextos-readiness.json", {});
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="stack">
      <PageHead title="Rollout readiness" sub="Review the evidence before expanding access. Tower journals the digest of each fresh export."
        actions={<>
          <button onClick={() => void q.refetch()} disabled={q.isFetching}><Icon name="refresh" />Refresh</button>
          <button className="primary" onClick={() => void exportReport()} disabled={!q.data || !!q.error || busy}>
            <Icon name="download" />{busy ? "Exporting…" : "Export JSON"}
          </button>
        </>} />
      <ErrorNote error={q.error ?? error} />
      {q.isPending && <div className="loading" role="status">Checking runtime evidence and open findings…</div>}
      {q.data && !q.error && <AssessmentView report={q.data} />}
    </div>
  );
}
