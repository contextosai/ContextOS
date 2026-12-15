import { Link } from "react-router";
import { enc } from "../lib/api";
import { ago, n, short, time } from "../lib/format";
import { REASON, type Change, type Gate, type Impact, type Plan, type RegistrySize } from "../lib/endpointRollouts";
import { Badge, Card, Copy } from "./ui";

function value(field: string, v: unknown) {
  if (v === null) return <span className="muted">—</span>;
  if ((field === "issued_at" || field === "valid_until") && typeof v === "number" && v < 8.64e12)
    return time(new Date(v * 1000).toISOString());
  return <pre>{JSON.stringify(v, null, 2)}</pre>;
}

const interval = (s: number) => s >= 60 && s % 60 === 0 ? `${n(s / 60)} min` : `${n(s)} s`;

export function RegistryUsage({ usage }: { usage: RegistrySize }) {
  const ratio = Math.max(usage.item_bytes / usage.max_bytes, usage.item_values / usage.max_values);
  return (
    <div className="small muted">
      <details>
        <summary>Registry usage · {n(100 * ratio, 1)}% of the nearer limit</summary>
        <div>{n(usage.item_bytes)} of {n(usage.max_bytes)} bytes · {n(usage.item_values)} of {n(usage.max_values)} JSON values</div>
        <div>Excludes space needed for pending journal entries and metadata.</div>
      </details>
      {ratio >= 0.8 && <div className="banner warn" role="alert">
        Registry nearing capacity. Check available space before expanding the fleet. Writes over either limit will fail.
      </div>}
    </div>
  );
}

export function PlanPanel({ plan, changes, impact }: { plan: Plan; changes: Change[]; impact: Impact }) {
  return (
    <Card title="Policy changes">
      <div className="stack">
        <div className="row wrap">
          <span>Fleet default</span>
          <code title={plan.previous ?? ""}>{plan.previous ? short(plan.previous) : "None"}</code> →
          <code title={plan.digest}>{short(plan.digest)}</code>
          <Copy text={plan.digest} label="Copy release digest" />
          <span className="muted small">Uploaded by {plan.uploaded_by}</span>
        </div>
        <div>
          <strong>{n(impact.eligible)} fleet devices</strong> · {n(impact.pinned)} pinned and {n(impact.revoked)} revoked devices excluded.
          <div className="muted small">Counts are live. Future devices that follow the fleet also receive the default.</div>
        </div>
        {plan.kind === "staged" ? (
          <details>
            <summary>
              {n(plan.pilot.length)} in pilot · {plan.observation_seconds ? `${interval(plan.observation_seconds)} of healthy reports` : "One healthy report required"}
              {" "}· maximum gap {interval(plan.max_gap_seconds)}
              {" "}· {plan.require_protected ? "Full protection required" : "Partial protection accepted"}
            </summary>
            <ul className="tight-list mono small">
              {plan.pilot.map((id) => <li key={id}><Link to={`/endpoints/${enc(id)}`}>{id}</Link></li>)}
            </ul>
          </details>
        ) : (
          <div><Badge tone="warn">{plan.kind === "bootstrap" ? "First fleet policy" : "Suspend actions"}</Badge>
            {" "}After approval, starting publishes directly to the fleet. Replacing it requires another review.</div>
        )}
        <div className="table-wrap">
          <table className="rollout-diff">
            <thead><tr><th>Signed field</th><th>Before</th><th>After</th></tr></thead>
            <tbody>{changes.map((c) => (
              <tr key={c.field}>
                <td className="mono">{c.field}</td>
                <td>{value(c.field, c.before)}</td>
                <td>{value(c.field, c.after)}</td>
              </tr>
            ))}</tbody>
          </table>
        </div>
      </div>
    </Card>
  );
}

export function GatePanel({ gate, live }: { gate: Gate; live: boolean }) {
  return (
    <Card title={live ? "Pilot health" : "Pilot at decision time"} flush
      actions={<Badge tone={gate.ready ? "ok" : "warn"}>{gate.healthy} of {gate.devices.length} ready</Badge>}>
      <div className="table-wrap">
        <table>
          <thead><tr><th>Device</th><th>Result</th><th>Healthy since</th><th>Last report</th></tr></thead>
          <tbody>{gate.devices.map((d) => (
            <tr key={d.id}>
              <td>
                <Link to={`/endpoints/${enc(d.id)}`}>{d.hostname}</Link>
                <div className="mono muted small">{short(d.id)}</div>
              </td>
              <td><Badge tone={d.reason === "ready" ? "ok" : "warn"}>{REASON[d.reason] ?? d.reason}</Badge></td>
              <td>{d.healthy_since ? time(new Date(d.healthy_since * 1000).toISOString()) : "—"}</td>
              <td>{d.received_at ? ago(d.received_at * 1000) : "—"} {d.sequence !== null && <span className="muted">#{d.sequence}</span>}</td>
            </tr>
          ))}</tbody>
        </table>
      </div>
    </Card>
  );
}
