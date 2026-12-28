import { Link } from "react-router";
import { useQuery } from "@tanstack/react-query";
import { api } from "../lib/api";
import { ago } from "../lib/format";
import { describeEvent, eventTone, type HealthEventPage } from "../lib/endpoints";
import { Badge, Card, Empty, ErrorNote } from "./ui";

/** Configuration, drift, repair and health changes Tower found between reports,
 *  newest first: for one device, or the whole fleet. */
export function HealthEvents({ device, limit = 20 }: { device?: string; limit?: number }) {
  const params = new URLSearchParams({ limit: String(limit) });
  if (device) params.set("device", device);
  const q = useQuery({
    queryKey: ["endpoint-events", device, limit],
    queryFn: () => api<HealthEventPage>(`/api/endpoints/events?${params}`),
    refetchInterval: 30_000,
  });
  const events = q.data?.events ?? [];
  return (
    <Card title={device ? "Changes and health" : "Recent changes across the fleet"} flush>
      <ErrorNote error={q.error} />
      {events.length === 0 ? (
        <Empty of={q} title="Nothing changed yet">Policy applications, hook drift, repairs and health changes appear here as devices report.</Empty>
      ) : (
        <div className="table-wrap">
          <table>
            <tbody>
              {events.map((e) => (
                <tr key={`${e.device_id}:${e.log_sequence}`}>
                  <td className="small nowrap">{ago(e.at)}</td>
                  <td>
                    <Badge tone={eventTone(e.event)}>{e.event.replaceAll("_", " ")}</Badge>
                  </td>
                  <td>{describeEvent(e)}</td>
                  {!device && (
                    <td>
                      <Link to={`/endpoints/${encodeURIComponent(e.device_id)}`}>{e.hostname}</Link>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}
