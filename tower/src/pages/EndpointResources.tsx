import { useState } from "react";
import { Link } from "react-router";
import { useQuery } from "@tanstack/react-query";
import { api } from "../lib/api";
import { ago, day, n } from "../lib/format";
import { cpu, mb, overall, type ResourceDay, type ResourcesView } from "../lib/endpointResources";
import { Badge, Card, Empty, ErrorNote, Kpi, PageHead, type Plane } from "../components/ui";
import { Trend } from "../components/Trend";

/** What ContextOS itself costs developers' machines: CPU, memory and hook latency,
 *  per device and averaged across the fleet day by day. */
export function EndpointResources() {
  const [days, setDays] = useState(30);
  const view = useQuery({
    queryKey: ["endpoint-resources", days],
    queryFn: () => api<ResourcesView>(`/api/endpoints/resources?days=${days}`),
    refetchInterval: 60_000,
  });
  const series = view.data?.series ?? [];
  const devices = view.data?.devices ?? [];
  const estimated = devices.some((d) => d.cpu_estimated);
  const trend = (what: string, pick: (d: ResourceDay) => number | null, format: (v: number) => string, plane: Plane = "action") =>
    series.length > 0 && <Trend what={what} points={series.map((d) => ({ when: day(d.date), value: pick(d) }))} plane={plane} format={format} />;

  return (
    <div className="stack">
      <PageHead
        title="ContextOS resource use"
        sub="CPU, memory and hook latency of ContextOS itself (its hooks and the endpoint service) on each device, from each report, and the fleet's daily average."
        actions={
          <select aria-label="Activity window" value={days} onChange={(e) => setDays(Number(e.target.value))}>
            {[7, 30, 90].map((d) => (
              <option key={d} value={d}>
                Last {d} days
              </option>
            ))}
          </select>
        }
      />
      <ErrorNote error={view.error} />
      <div className="grid kpis">
        <Kpi label="Average CPU" value={cpu(overall(series, (d) => d.cpu_millicores))} plane="action" hint={trend("Average CPU", (d) => d.cpu_millicores, cpu)} />
        <Kpi label="Average peak memory" value={mb(overall(series, (d) => d.rss_kb))} plane="action" hint={trend("Average peak memory", (d) => d.rss_kb, mb)} />
        <Kpi label="Hook p95" value={`${overall(series, (d) => d.p95_ms) ?? "—"} ms`} plane="decision" hint={trend("Hook p95", (d) => d.p95_ms, (v) => `${n(v)} ms`, "decision")} />
        <Kpi label="Hook calls" value={n(view.data && series.reduce((a, d) => a + d.hook_calls, 0))} plane="trust" />
      </div>
      <Card title={`Devices (${n(view.data && devices.length)})`} flush>
        {devices.length === 0 ? (
          <Empty of={view} title="No figures yet">Devices send what ContextOS used with each report.</Empty>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Device</th>
                  <th>CPU</th>
                  <th>Peak memory</th>
                  <th>Service memory</th>
                  <th>Hook p95</th>
                  <th>Hook calls</th>
                  <th>Reported</th>
                </tr>
              </thead>
              <tbody>
                {devices.map((d) => (
                  <tr key={d.device_id}>
                    <td>
                      <Link to={`/endpoints/${d.device_id}`}>{d.hostname}</Link>
                    </td>
                    <td>
                      {cpu(d.cpu_millicores)} {d.cpu_estimated && <Badge title="Hook CPU time is their wall time here, an upper bound">at most</Badge>}
                    </td>
                    <td>{mb(d.rss_kb)}</td>
                    <td>{mb(d.service_rss_kb)}</td>
                    <td>{d.hook_p95_ms === null ? "—" : `${d.hook_p95_ms} ms`}</td>
                    <td>
                      {n(d.hook_calls)} <span className="muted small">in {Math.round(d.window_secs / 60)} min</span>
                    </td>
                    <td className="small">{ago(d.at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      {estimated && (
        <p className="muted small">
          "At most": on macOS a hook's CPU time is taken as its wall time, an upper bound; Linux measures it. The endpoint service is measured on both.
        </p>
      )}
    </div>
  );
}
