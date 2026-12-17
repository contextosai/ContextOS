import { Link, useSearchParams } from "react-router";
import { can, enc, useMe } from "../lib/api";
import { ago, n } from "../lib/format";
import { PROFILE_LABEL, type Posture as Snapshot, type Severity } from "../lib/types";
import { usePosture } from "../components/Shell";
import { WorkloadAlerts } from "../components/WorkloadAlerts";
import { Governance } from "../components/Governance";
import { Icon } from "../components/Icon";
import { Badge, Card, Empty, ErrorNote, FindingCounts, HBars, Kpi, PageHead, ProfileBadge, SeverityBadge } from "../components/ui";
import "./overview.css";

const levels: Severity[] = ["critical", "high", "medium", "low"];

function FindingsChart({ findings }: { findings: Snapshot["findings"] }) {
  const rows = levels.map((level) => ({ level, count: findings.by_severity[level] ?? 0 }));
  const total = rows.reduce((sum, item) => sum + item.count, 0);
  return (
    <Card title="Open findings" actions={<Link to="/findings">View all</Link>}>
      <div className="distribution">
        <div className="ring">
          <svg aria-hidden="true" viewBox="0 0 120 120">
            <circle cx="60" cy="60" r="50" stroke="var(--sunken)" />
            {rows.map(({ level, count }, i) => {
              if (!count) return null;
              const size = (count / total) * 100;
              const offset = (rows.slice(0, i).reduce((sum, r) => sum + r.count, 0) / total) * 100;
              return (
                <circle
                  key={level}
                  className={level}
                  cx="60"
                  cy="60"
                  r="50"
                  pathLength="100"
                  strokeDasharray={`${size - (size === 100 ? 0 : Math.min(1, size / 5))} 100`}
                  strokeDashoffset={-offset}
                />
              );
            })}
          </svg>
          <div>
            <strong>{n(total)}</strong>Open
          </div>
        </div>
        <div className="legend">
          {rows.map(({ level, count }) => (
            <Link key={level} to={"/findings?severity=" + level}>
              <span className={level} />
              {level}
              <strong className="right">{n(count)}</strong>
            </Link>
          ))}
        </div>
      </div>
      <Link className="small muted" to="/findings?waived=1">
        {n(findings.waived)} waived · Include in review →
      </Link>
    </Card>
  );
}

function Evidence({ data: p }: { data: Snapshot }) {
  const profiles = Object.entries(p.agents.by_required_profile).map(
    ([k, v]) =>
      [
        k
          .split("+")
          .map((code) => PROFILE_LABEL[code] ?? code)
          .join(" + "),
        v,
      ] as [string, number],
  );
  return (
    <div className="grid three">
      <Card title="Required controls">
        <HBars rows={profiles} plane="trust" empty="No agents yet." />
        <p className="small muted">Based on each agent’s capabilities.</p>
      </Card>
      <Card title="Lifecycle">
        <HBars rows={Object.entries(p.agents.by_lifecycle)} plane="intelligence" />
      </Card>
      <Card title="Runtimes" actions={<Link to="/fleet">Details</Link>}>
        {!p.sources.length && <Link to="/fleet">Connect a runtime</Link>}
        {p.sources.map((s) => (
          <div key={s.id} className="row wrap">
            <span className="mono grow ellipsis">{s.id}</span>
            {s.broken ? (
              <Badge tone="bad">Chain broken</Badge>
            ) : s.last_error ? (
              <Badge tone="warn" title={s.last_error}>
                Unreachable
              </Badge>
            ) : s.verified_to ? (
              <Badge tone="ok">Verified #{n(s.verified_to)}</Badge>
            ) : (
              <Badge>Awaiting evidence</Badge>
            )}
            {s.revoked > 0 && <Badge tone="bad">{s.revoked} revoked</Badge>}
          </div>
        ))}
        {p.unattributed > 0 && <p className="small muted">{n(p.unattributed)} entries arrived outside the recent run window.</p>}
      </Card>
    </div>
  );
}

export function Posture() {
  const { data: p, error, refetch, isFetching } = usePosture();
  const me = useMe().data;
  const [params, setParams] = useSearchParams();
  const operations = params.get("view") === "operations";
  if (!p)
    return (
      <div className="stack">
        <PageHead title="Overview" />
        {error ? (
          <>
            <ErrorNote error={error} />
            <button onClick={() => void refetch()}>Try again</button>
          </>
        ) : (
          <div className="loading" role="status">
            Loading governance data…
          </div>
        )}
      </div>
    );
  const a = p.agents;
  const broken = p.sources.filter((s) => s.broken);
  return (
    <div className="stack overview">
      <PageHead
        title="Overview"
        sub="Agent governance across your organisation"
        actions={
          <>
            <button className="ghost small" onClick={() => void refetch()} disabled={isFetching} title="Refresh overview">
              <Icon name="refresh" size={14} />
              {isFetching ? "Refreshing…" : "Updated " + ago(p.now)}
            </button>
            {can(me, "operator") ? (
              <Link className="btn primary" to="/endpoints/policies/new">
                <Icon name="plus" />
                New policy
              </Link>
            ) : (
              <Link className="btn" to="/inbox">
                Review inbox <Icon name="arrow" />
              </Link>
            )}
          </>
        }
      />
      <ErrorNote error={error} />
      {broken.length > 0 && (
        <div className="banner bad">
          <strong>Audit chain verification failed</strong>
          Tower stopped reading {broken.map((s) => s.id).join(", ")}. <Link to="/fleet">Check runtimes</Link>
        </div>
      )}
      <div className="tabs">
        <button aria-pressed={!operations} className={!operations ? "on" : ""} onClick={() => setParams({})}>
          Risk posture
        </button>
        <button aria-pressed={operations} className={operations ? "on" : ""} onClick={() => setParams({ view: "operations" })}>
          Runtime operations
        </button>
      </div>
      <WorkloadAlerts />
      {operations ? (
        <Governance />
      ) : (
        <>
          <div className="grid kpis">
            <Kpi label="Agents" value={n(a.total)} hint={`${n(a.declared)} with an owner`} to="/agents" />
            <Kpi
              label="Review coverage"
              value={a.total ? Math.round((a.reviewed / a.total) * 100) + "%" : "—"}
              hint={`${n(a.total - a.reviewed)} awaiting review`}
              to="/agents?filter=unreviewed"
            />
            <Kpi
              label="Irreversible access"
              value={n(a.irreversible_external)}
              hint={`Of ${n(a.external_effects)} with external access`}
              to="/agents?filter=irreversible"
            />
            <Kpi label="Anomalies" value={n(p.anomalies)} hint="Outside normal activity" alert={p.anomalies > 0} to="/activity" />
            <Kpi label="Active guardrails" value={n(p.guardrails)} hint="Organisation rules" to="/guardrails" />
          </div>
          <div className="priorities">
            <Card title="Needs attention" actions={<Link to="/findings">All findings</Link>} flush>
              {!p.top_findings.length && (
                <Empty title={a.total ? "No open findings" : "No agents reporting yet"}>
                  <Link to={a.total ? "/guardrails" : "/fleet"}>{a.total ? "Review guardrails" : "Check runtime connections"}</Link>
                </Empty>
              )}
              {p.top_findings.slice(0, 4).map((f) => (
                <Link className="priority" key={f.id} to={f.agent ? "/agents/" + enc(f.agent) : "/fleet"}>
                  <SeverityBadge severity={f.severity} />
                  <span>
                    <strong>{f.title}</strong>
                    <span className="muted">{f.remediation}</span>
                  </span>
                  <Icon name="arrow" />
                </Link>
              ))}
            </Card>
            <FindingsChart findings={p.findings} />
          </div>
          {!!p.riskiest.length && (
            <Card title="Most exposed agents" actions={<Link to="/agents">All agents</Link>} flush>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Agent</th>
                      <th>Owner</th>
                      <th>Required controls</th>
                      <th>Capabilities</th>
                      <th>Findings</th>
                    </tr>
                  </thead>
                  <tbody>
                    {p.riskiest.map((r) => (
                      <tr key={r.key}>
                        <td>
                          <Link to={"/agents/" + enc(r.key)}>{r.key}</Link>
                        </td>
                        <td>{r.owner ?? <Badge tone="warn">Unassigned</Badge>}</td>
                        <td>
                          <ProfileBadge profile={r.required_profile} />
                        </td>
                        <td>{r.irreversible > 0 ? n(r.irreversible) + " irreversible" : n(r.external) + " external"}</td>
                        <td>
                          <FindingCounts counts={r.findings} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Card>
          )}
          <Evidence data={p} />
        </>
      )}
    </div>
  );
}
