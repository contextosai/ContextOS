import { useState } from "react";
import { Link, useSearchParams } from "react-router";
import { useInfiniteQuery } from "@tanstack/react-query";
import { api } from "../lib/api";
import { ago, n } from "../lib/format";
import { activityQuery, describe, statusTone, type ActivityPage } from "../lib/endpoints";
import { Badge, Card, Empty, ErrorNote } from "../components/ui";

const STATUSES: [string, string][] = [
  ["", "All activity"],
  ["notable", "Not plainly allowed"],
  ["blocked", "Blocked"],
  ["asked", "Sent for approval"],
  ["flagged", "Flagged"],
];

const KINDS: [string, string][] = [
  ["", "Every kind"],
  ["tool_call", "Tool calls"],
  ["prompt", "Prompts"],
  ["session", "Sessions"],
  ["outcome", "Outcomes"],
  ["hold", "Holds"],
  ["workaround", "Workarounds"],
];

/** The activity stream, newest first, filtered in towerd. `device` fixes it to one
 *  device (the device page). */
export function ActivityStream({ device, initialStatus = "" }: { device?: string; initialStatus?: string }) {
  const [status, setStatus] = useState(initialStatus);
  const [kind, setKind] = useState("");
  const [draft, setDraft] = useState("");
  const [q, setQ] = useState("");
  const query = useInfiniteQuery({
    queryKey: ["endpoint-activity", device, status, kind, q],
    queryFn: ({ pageParam }) => api<ActivityPage>(activityQuery({ device, status, kind, q, before: pageParam })),
    initialPageParam: null as number | null,
    getNextPageParam: (last) => last.next_before,
    refetchInterval: 30_000,
  });
  const pages = query.data?.pages ?? [];
  const events = pages.flatMap((p) => p.events);
  const scanned = pages.reduce((s, p) => s + p.scanned, 0);
  const more = query.hasNextPage;

  return (
    <Card
      title="Activity"
      actions={
        <form
          className="row wrap"
          onSubmit={(e) => {
            e.preventDefault();
            setQ(draft);
          }}
        >
          <input aria-label="Search activity" placeholder="Search tools, previews, reasons, sessions…" value={draft} onChange={(e) => setDraft(e.target.value)} />
          <select aria-label="Activity status" value={status} onChange={(e) => setStatus(e.target.value)}>
            {STATUSES.map(([v, l]) => (
              <option key={v} value={v}>
                {l}
              </option>
            ))}
          </select>
          <select aria-label="Activity type" value={kind} onChange={(e) => setKind(e.target.value)}>
            {KINDS.map(([v, l]) => (
              <option key={v} value={v}>
                {l}
              </option>
            ))}
          </select>
        </form>
      }
      flush
    >
      <ErrorNote error={query.error} />
      {events.length === 0 && !(query.data && query.isFetching) ? (
        <Empty of={query} title="Nothing matches">
          {more ? `Searched the ${n(scanned)} most recent entries; load older to keep looking.` : "No activity matches these filters."}
        </Empty>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>When</th>
                <th>Status</th>
                <th>What</th>
                <th>Reasons</th>
                {!device && <th>Device</th>}
                <th>Agent · session</th>
              </tr>
            </thead>
            <tbody>
              {events.map((e) => (
                <tr key={`${e.device_id}:${e.log_sequence}`}>
                  <td className="small">{ago(e.at * 1000)}</td>
                  <td>
                    {e.status ? <Badge tone={statusTone(e.status)}>{e.status}</Badge> : <span className="muted small">{e.kind}</span>}
                    {e.enforced === false && <div className="muted small">shadow</div>}
                    {e.risk !== undefined && <div className="muted small">risk {e.risk}%</div>}
                  </td>
                  <td className="mono small">{describe(e)}</td>
                  <td className="small">{(e.reasons ?? []).join(", ") || "—"}</td>
                  {!device && (
                    <td>
                      <Link to={`/endpoints/${encodeURIComponent(e.device_id)}`}>{e.hostname}</Link>
                    </td>
                  )}
                  <td className="small">
                    {e.agent}
                    <div className="muted mono">{e.session_id}</div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <div className="row" style={{ padding: "10px 14px" }}>
        <span className="muted small">
          {n(query.data && events.length)} shown · {n(query.data && scanned)} entries read
        </span>
        {more && (
          <button disabled={query.isFetchingNextPage} onClick={() => query.fetchNextPage()}>
            Load older
          </button>
        )}
      </div>
    </Card>
  );
}

export function EndpointActivity() {
  const [params] = useSearchParams();
  return (
    <div className="stack">
      <div className="crumbs">
        <Link to="/endpoints">Coding agents</Link> / Activity
      </div>
      <h1>Coding-agent activity</h1>
      <p className="muted">
        Sessions, prompts and tool calls across every enrolled device, as each device's signed journal recorded them. Filters run in Tower over the narrowest journal; a search reads at most 5,000
        entries per page.
      </p>
      <ActivityStream initialStatus={params.get("status") ?? ""} />
    </div>
  );
}
