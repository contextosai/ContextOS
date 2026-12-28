import { useState } from "react";
import { Link } from "react-router";
import { useQuery } from "@tanstack/react-query";
import { api } from "../lib/api";
import { apiAll } from "../lib/paging";
import { ago, n, short } from "../lib/format";
import {
  byAttention,
  connection,
  COVERAGE_LABEL,
  coverageTone,
  filterDevices,
  ISSUE_LABEL,
  type Connection,
  type EndpointsView,
  type Usage,
} from "../lib/endpoints";
import { Badge, Card, Empty, ErrorNote, Kpi, PageHead, Spark } from "../components/ui";
import { HealthEvents } from "../components/HealthEvents";

const CONNECTIONS: [Connection | "all", string][] = [
  ["all", "All devices"],
  ["online", "Reporting"],
  ["stale", "Stopped reporting"],
  ["never", "Never reported"],
  ["revoked", "Revoked"],
];

/** The coding-agent fleet: is every developer's agent covered, what did agents do in
 *  the last 30 days, and which devices need someone to act. */
export function Endpoints() {
  const fleet = useQuery({ queryKey: ["endpoints"], queryFn: () => apiAll<EndpointsView>("/api/endpoints", "devices"), refetchInterval: 30_000 });
  const usage = useQuery({ queryKey: ["endpoint-usage", 30], queryFn: () => api<Usage>("/api/endpoints/usage?days=30"), refetchInterval: 60_000 });
  const [text, setText] = useState("");
  const [conn, setConn] = useState<Connection | "all">("all");
  const [issue, setIssue] = useState("all");
  const data = fleet.data;
  const u = usage.data;
  const rows = byAttention(filterDevices(data?.devices ?? [], { text, connection: conn, issue }));
  const issues = Object.entries(data?.totals.issues ?? {}).sort((a, b) => b[1] - a[1]);
  const usageBy = new Map((u?.devices ?? []).map((d) => [d.device_id, d]));
  const protectedCount = (data?.totals.coverage.protected ?? 0) + (data?.totals.coverage.confined_execution_verified ?? 0);
  const attention = (data?.devices ?? []).filter((d) => !d.revoked && d.issues.length > 0).length;

  return (
    <div className="stack">
      <PageHead
        title="Coding agents"
        sub="Protection and activity across developer devices in the last 30 days."
        actions={<Link className="btn primary" to="/endpoints/enrollment">Manage enrollment</Link>}
      />
      <nav className="tabs endpoint-links" aria-label="Coding agents">
        <Link to="/endpoints/findings">Findings</Link>
        <Link to="/endpoints/inventory">Inventory</Link>
        <Link to="/endpoints/activity">Activity</Link>
        <Link to="/endpoints/resources">Resource use</Link>
        <Link to="/endpoints/policies">Policies</Link>
        <Link to="/endpoints/suggestions">Suggestions</Link>
        <Link to="/endpoints/rollouts">Rollouts</Link>
      </nav>
      <ErrorNote error={fleet.error ?? usage.error} />
      <div className="grid kpis">
        <Kpi label="Devices" value={n(data?.totals.devices)} hint={`${n(data && protectedCount)} fully protected`} plane="action" />
        <Kpi label="Need attention" value={n(data && attention)} plane="decision" alert={attention > 0} />
        <Kpi label="Tool calls (30 days)" value={n(u?.totals.tool_calls)} hint={`${n(u?.daily_average, 1)} a day`} plane="action" />
        <Kpi label="Prompts · sessions" value={`${n(u?.totals.prompts)} · ${n(u?.totals.sessions)}`} plane="intelligence" />
        <Kpi
          label="Blocked · asked · flagged"
          value={`${n(u?.totals.blocked)} · ${n(u?.totals.asked)} · ${n(u?.totals.flagged)}`}
          hint={`${n(u && (u.totals.workarounds ?? 0))} possible workarounds`}
          plane="decision"
          to="/endpoints/activity?status=notable"
        />
      </div>
      <Card title="Tool calls per day">
        {u && u.series.some((p) => p.tool_calls > 0) ? (
          <Spark values={u.series.map((p) => p.tool_calls)} plane="action" />
        ) : (
          <Empty of={usage} title="No activity yet">Enrolled devices send activity after each report.</Empty>
        )}
      </Card>
      {issues.length > 0 && (
        <Card title="What needs attention">
          <div className="seg row wrap">
            {issues.map(([code, count]) => (
              <button key={code} className={issue === code ? "on" : ""} onClick={() => setIssue(issue === code ? "all" : code)}>
                {ISSUE_LABEL[code] ?? code} · {n(count)}
              </button>
            ))}
          </div>
        </Card>
      )}
      <Card
        title={`Devices (${n(data && rows.length)})`}
        actions={
          <div className="row wrap">
            <input aria-label="Search devices" placeholder="Host, device id, version…" value={text} onChange={(e) => setText(e.target.value)} />
            <select aria-label="Connection" value={conn} onChange={(e) => setConn(e.target.value as Connection | "all")}>
              {CONNECTIONS.map(([v, l]) => (
                <option key={v} value={v}>
                  {l}
                </option>
              ))}
            </select>
            <select aria-label="Device issue" value={issue} onChange={(e) => setIssue(e.target.value)}>
              <option value="all">Any state</option>
              <option value="attention">Needs attention</option>
              {Object.keys(ISSUE_LABEL).map((code) => (
                <option key={code} value={code}>
                  {ISSUE_LABEL[code]}
                </option>
              ))}
            </select>
          </div>
        }
        flush
      >
        {rows.length === 0 ? (
          <Empty of={fleet} title={data?.devices.length ? "No device matches" : "No device enrolled"}>
            {data?.devices.length ? "Change the filters." : "Issue an enrollment token and run `ctx endpoint enroll` on a developer machine."}
          </Empty>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Device</th>
                  <th>Protection</th>
                  <th>Policy</th>
                  <th>Tool calls (30d)</th>
                  <th>Agents</th>
                  <th>Last report</th>
                  <th>Issues</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((d) => {
                  const used = usageBy.get(d.id);
                  const c = connection(d);
                  return (
                    <tr key={d.id}>
                      <td>
                        <Link to={`/endpoints/${encodeURIComponent(d.id)}`}>{d.hostname}</Link>
                        <div className="muted mono small">
                          {d.id} · {d.os ?? "—"} · {d.version ?? "—"}
                        </div>
                      </td>
                      <td>
                        <Badge tone={coverageTone(d.coverage)}>{COVERAGE_LABEL[d.coverage] ?? d.coverage}</Badge>
                      </td>
                      <td>
                        {d.policy.mode === "shadow" ? <Badge tone="warn">shadow</Badge> : null}{" "}
                        {d.policy.acknowledged === false ? <Badge tone="warn">not applied</Badge> : <span className="mono small">{short(d.policy.applied_bundle ?? undefined)}</span>}
                      </td>
                      <td>
                        {n(used?.tool_calls ?? 0)}
                        {(used?.blocked ?? 0) > 0 && <div><Badge tone="bad">{n(used?.blocked)} blocked</Badge></div>}
                      </td>
                      <td>{used?.agents.join(", ") || "—"}</td>
                      <td>
                        <Badge tone={c === "online" ? "ok" : c === "revoked" ? "" : "warn"}>{c}</Badge>
                        <div className="muted small">{ago(d.last_seen ?? undefined)}</div>
                      </td>
                      <td className="small">{d.issues.map((i) => ISSUE_LABEL[i] ?? i).join(", ") || "—"}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      <HealthEvents limit={10} />
    </div>
  );
}
