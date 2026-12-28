import { Link, useParams } from "react-router";
import { useQuery } from "@tanstack/react-query";
import { api, enc } from "../lib/api";
import { ago, n, short, time } from "../lib/format";
import { connection, COVERAGE_LABEL, coverageTone, ISSUE_LABEL, type Coverage, type EndpointRow, type Usage } from "../lib/endpoints";
import { Badge, Card, Empty, ErrorNote, Kpi, Kv, PageHead } from "../components/ui";
import { ActivityStream } from "./EndpointActivity";
import { HealthEvents } from "../components/HealthEvents";

interface Integration {
  agent: string;
  status: Coverage | "unsupported";
}

interface DeviceView {
  device: EndpointRow;
  integrations: Integration[];
}

/** One developer machine: its protection per agent, policy, health, and what its
 *  agents did. */
export function EndpointDevice() {
  const { id = "" } = useParams();
  const view = useQuery({ queryKey: ["endpoint", id], queryFn: () => api<DeviceView>(`/api/endpoints/${enc(id)}`), refetchInterval: 30_000 });
  const usage = useQuery({ queryKey: ["endpoint-usage", 30], queryFn: () => api<Usage>("/api/endpoints/usage?days=30") });
  const d = view.data?.device;
  const used = usage.data?.devices.find((u) => u.device_id === id);

  return (
    <div className="stack">
      <PageHead title={d?.hostname ?? id} sub={<span className="mono">{id}</span>} crumbs={<Link to="/endpoints">Coding agents</Link>} />
      <ErrorNote error={view.error} />
      {d && (
        <>
          <div className="grid kpis">
            <Kpi label="Protection" value={<Badge tone={coverageTone(d.coverage)}>{COVERAGE_LABEL[d.coverage] ?? d.coverage}</Badge>} plane="trust" />
            <Kpi label="Tool calls (30 days)" value={n(usage.data && (used?.tool_calls ?? 0))} plane="action" />
            <Kpi label="Blocked · asked · flagged" value={usage.data ? `${n(used?.blocked ?? 0)} · ${n(used?.asked ?? 0)} · ${n(used?.flagged ?? 0)}` : "—"} plane="decision" />
            <Kpi label="Open holds" value={n(d.holds ?? 0)} plane="decision" alert={(d.holds ?? 0) > 0} />
          </div>
          <div className="grid two">
            <Card title="Device">
              <Kv
                rows={[
                  ["Reporting", <><Badge tone={connection(d) === "online" ? "ok" : "warn"}>{connection(d)}</Badge> {ago(d.last_seen ?? undefined)}</>],
                  ["Platform", `${d.os ?? "—"} · ctx ${d.version ?? "—"}`],
                  ["Profile", d.profile ?? "—"],
                  ["Enrolled", `${time(d.enrolled_at ?? undefined)}${d.enrolled_by ? ` by ${d.enrolled_by}` : ""}`],
                  ["Policy", <>{d.policy.state ?? "—"} · {d.policy.mode ?? "—"} · <span className="mono">{short(d.policy.applied_bundle ?? undefined)}</span> {d.policy.acknowledged === false && <Badge tone="warn">assigned bundle not applied</Badge>}</>],
                  [
                    "Paused",
                    d.paused ? (
                      <>
                        <Badge tone={d.paused.in_force ? "warn" : ""}>{d.paused.in_force ? "paused" : "ended"}</Badge> until {time(new Date(d.paused.until * 1000).toISOString())} by {d.paused.by}: {d.paused.reason}
                      </>
                    ) : (
                      "no"
                    ),
                  ],
                  ["Revoked", d.revoked ? `${time(d.revoked.at)} by ${d.revoked.by ?? "—"}: ${d.revoked.reason ?? ""}` : "no"],
                ]}
              />
            </Card>
            <Card title="Agents">
              {(view.data?.integrations ?? []).length === 0 ? (
                <Empty title="No report yet" />
              ) : (
                <Kv
                  rows={(view.data?.integrations ?? []).map((i) => [
                    i.agent,
                    i.status === "unsupported" ? <Badge tone="bad">no integration</Badge> : <Badge tone={coverageTone(i.status)}>{COVERAGE_LABEL[i.status] ?? i.status}</Badge>,
                  ])}
                />
              )}
            </Card>
          </div>
          {(d.issues.length > 0 || d.health.failed.length > 0 || d.guarantees.degraded.length > 0) && (
            <Card title="Needs attention">
              <Kv
                rows={[
                  ["Issues", d.issues.map((i) => ISSUE_LABEL[i] ?? i).join(", ") || "—"],
                  ["Failed health checks", d.health.failed.join(", ") || "—"],
                  ["Profile guarantees not kept", d.guarantees.degraded.join(", ") || "—"],
                  ["Not verified", d.guarantees.unverified.join(", ") || "—"],
                ]}
              />
            </Card>
          )}
          <HealthEvents device={id} />
          <ActivityStream device={id} />
        </>
      )}
    </div>
  );
}
