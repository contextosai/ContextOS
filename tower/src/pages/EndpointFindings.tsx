import { Link, useSearchParams } from "react-router";
import { useQuery } from "@tanstack/react-query";
import { api } from "../lib/api";
import { ago, n } from "../lib/format";
import { bySeverity, CATEGORY_LABEL, findingsQuery, STATUS_LABEL, type FindingList, type FindingStatus } from "../lib/endpoints";
import type { Severity } from "../lib/types";
import { Badge, Card, Empty, ErrorNote, PageHead, SeverityBadge } from "../components/ui";

const STATUSES: [string, string][] = [
  ["open", "Open"],
  ["acknowledged", "Acknowledged"],
  ["resolved", "Resolved"],
  ["false_positive", "False positive"],
  ["", "Any status"],
];

/** Risk findings from coding-agent activity: refused, flagged and workaround calls
 *  grouped per device, session and category. */
export function EndpointFindings() {
  const [params, setParams] = useSearchParams();
  const status = params.get("status") ?? "open";
  const category = params.get("category") ?? "";
  const severity = params.get("severity") ?? "";
  const set = (k: string, v: string) => {
    const next = new URLSearchParams(params);
    if (v) next.set(k, v);
    else next.delete(k);
    if (k === "status" && !v) next.set("status", "");
    setParams(next);
  };
  const q = useQuery({
    queryKey: ["endpoint-findings", status, category, severity],
    queryFn: () => api<FindingList>(findingsQuery({ status, category, severity })),
    refetchInterval: 30_000,
  });
  const rows = bySeverity(q.data?.findings ?? []);
  return (
    <div className="stack">
      <PageHead
        title="Coding-agent findings"
        sub="Refused, flagged and workaround activity, grouped per device, session and category, with the evidence, a suggested policy change and who decided what."
        crumbs={<Link to="/endpoints">Coding agents</Link>}
      />
      <ErrorNote error={q.error} />
      {(q.data?.by_category ?? []).length > 0 && (
        <Card title="Open by category" flush>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Category</th>
                  <th>Open</th>
                  <th>Worst</th>
                  <th>Affected devices</th>
                </tr>
              </thead>
              <tbody>
                {q.data!.by_category.map((c) => (
                  <tr key={c.category}>
                    <td>
                      <button className="small ghost" onClick={() => set("category", category === c.category ? "" : c.category)}>
                        {CATEGORY_LABEL[c.category] ?? c.category}
                      </button>
                    </td>
                    <td>{n(c.open)}</td>
                    <td>
                      <SeverityBadge severity={c.worst as Severity} />
                    </td>
                    <td className="small">
                      {c.devices.slice(0, 5).join(", ")}
                      {c.devices.length > 5 ? ` and ${c.devices.length - 5} more` : ""}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}
      <Card
        title={`Findings (${n(q.data?.total)})`}
        actions={
          <div className="row wrap">
            <select aria-label="Finding status" value={status} onChange={(e) => set("status", e.target.value)}>
              {STATUSES.map(([v, l]) => (
                <option key={v} value={v}>
                  {l}
                </option>
              ))}
            </select>
            <select aria-label="Finding category" value={category} onChange={(e) => set("category", e.target.value)}>
              <option value="">Every category</option>
              {Object.entries(CATEGORY_LABEL).map(([v, l]) => (
                <option key={v} value={v}>
                  {l}
                </option>
              ))}
            </select>
            <select aria-label="Severity" value={severity} onChange={(e) => set("severity", e.target.value)}>
              <option value="">Any severity</option>
              {["critical", "high", "medium", "low"].map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </select>
          </div>
        }
        flush
      >
        {rows.length === 0 ? (
          <Empty of={q} title="No findings">Refused, flagged or workaround activity opens one.</Empty>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Finding</th>
                  <th>Category</th>
                  <th>Events</th>
                  <th>Last seen</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((f) => (
                  <tr key={f.id}>
                    <td>
                      <SeverityBadge severity={f.severity as Severity} />
                    </td>
                    <td>
                      <Link to={`/endpoints/findings/${encodeURIComponent(f.id)}`}>{f.title}</Link>
                      <div className="muted mono small">
                        {f.id} · {f.session_id}
                      </div>
                    </td>
                    <td>{CATEGORY_LABEL[f.category] ?? f.category}</td>
                    <td>{n(f.count)}</td>
                    <td className="small">{ago(f.last_at ?? f.first_at)}</td>
                    <td>
                      <Badge tone={f.status === "open" ? "warn" : ""}>{STATUS_LABEL[f.status as FindingStatus] ?? f.status}</Badge>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}
