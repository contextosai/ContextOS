import { ago, n, time } from "../lib/format";
import { Badge, Card } from "./ui";

export interface RenewalHistory {
  total: number;
  recent: {
    source: string;
    sequence: number;
    at: string;
    agent_id: string | null;
    run_id: string | null;
    revision: number | null;
    certificate_rotated: boolean | null;
    verified_kid: string | null;
    expires_at: string | null;
    authorization_sequence: number | null;
  }[];
}

export function WorkloadRenewals({ history }: { history?: RenewalHistory }) {
  if (!history?.total) return null;
  return (
    <Card title="Workload renewals" actions={<Badge>{n(history.total)} confirmed</Badge>}>
      <p className="muted small">Recent verifier approvals that took effect. Expiry reflects the policy at renewal.</p>
      {history.recent.map((entry) => (
        <details key={JSON.stringify([entry.source, entry.sequence])}>
          <summary>
            <span className="mono">{entry.agent_id ?? "Unknown agent"}</span> ·{" "}
            {entry.certificate_rotated ? "Certificate rotated" : "Proof refreshed"} ·{" "}
            <time dateTime={entry.at} title={time(entry.at)} className="small faint">{ago(entry.at)}</time>
          </summary>
          <div className="stack tight small">
            <div>Run <code>{entry.run_id}</code> · revision {entry.revision}</div>
            <div>Verifier key <code>{entry.verified_kid}</code>
              {entry.expires_at && <> · expiry {time(entry.expires_at)}</>}
            </div>
            <div className="muted">{entry.source} · authorization #{entry.authorization_sequence} · confirmation #{entry.sequence}</div>
          </div>
        </details>
      ))}
    </Card>
  );
}
