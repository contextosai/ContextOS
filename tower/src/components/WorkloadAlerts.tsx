import { Link } from "react-router";
import { useQuery } from "@tanstack/react-query";
import { api } from "../lib/api";
import { duration, n, time } from "../lib/format";
import { Badge, Card, ErrorNote } from "./ui";

const labels = {
  expiring: "Expiring soon",
  expired: "Expired",
  unconfirmed: "Renewal unconfirmed",
  unknown: "Check policy",
};
type State = keyof typeof labels;

export interface WorkloadReport {
  generated_at: string;
  monitored: number;
  enabled_sources: number;
  stale_sources: string[];
  window_limited: boolean;
  total: number;
  counts: Record<State, number>;
  alerts: {
    state: State;
    source: string;
    run_id: string;
    revision: number;
    agent: string;
    expires_at: string;
    stale: boolean;
  }[];
}

export function useWorkloadAlerts() {
  return useQuery({
    queryKey: ["workload-alerts"],
    queryFn: () => api<WorkloadReport>("/api/workload-alerts"),
    refetchInterval: 10_000,
    staleTime: 5_000,
  });
}

export function WorkloadAlerts() {
  const { data, error } = useWorkloadAlerts();
  if (error) return <ErrorNote error={error} />;
  return data ? <WorkloadPanel report={data} /> : null;
}

export function WorkloadPanel({ report: r }: { report: WorkloadReport }) {
  if (!r.enabled_sources && !r.monitored && !r.stale_sources.length) return null;
  return (
    <Card title="Workload expiry" actions={<span className="small muted">{n(r.monitored)} running in view</span>}>
      <div className="stack">
        <div className="row wrap" role="status">
          {(Object.keys(labels) as State[]).map((key) => r.counts[key] > 0 &&
            <Badge key={key} tone={key === "expired" ? "bad" : "warn"}>{labels[key]} · {n(r.counts[key])}</Badge>)}
          {!r.total && <span className="small">No alerts in the last verified records.</span>}
        </div>
        {r.stale_sources.length > 0 && (
          <div className="banner warn wrap">Updates delayed or unavailable for {r.stale_sources.join(", ")}.
            <Link to="/fleet">Check runtimes</Link>
          </div>
        )}
        {r.alerts.map((row) => (
          <div className="proof-alert" key={JSON.stringify([row.source, row.run_id])}>
            <div className="stack tight">
              <Link className="mono" to={`/agents/${encodeURIComponent(row.agent)}`}>{row.agent}</Link>
              <span className="muted small">{row.source} · {row.run_id} · rev {row.revision}</span>
            </div>
            <div className="stack tight">
              <strong className="small">{row.stale && "Last seen · "}{labels[row.state]}</strong>
              <time className="small muted" dateTime={row.expires_at} title={time(row.expires_at)}>
                {row.state === "expiring" ? `In ${duration(r.generated_at, row.expires_at)}` : time(row.expires_at)}
              </time>
            </div>
            <span className="small">
              {row.state === "unconfirmed" ? "Check the active revision before retrying." :
               row.state === "unknown" ? "Check verifier policy and clock synchronization." :
               "Check the renewal worker and request a fresh measurement."}
            </span>
          </div>
        ))}
        <div className="small muted">
          {r.total > r.alerts.length && `Showing the earliest ${r.alerts.length} of ${n(r.total)} alerts. `}
          Based on signed records in the recent run window. {r.window_limited && "Older runs are outside this view."}
        </div>
      </div>
    </Card>
  );
}
