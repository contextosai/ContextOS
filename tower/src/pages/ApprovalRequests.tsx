import { type ReactNode, useEffect, useState } from "react";
import { useSearchParams } from "react-router";
import { useQuery } from "@tanstack/react-query";
import { api } from "../lib/api";
import { ago, time } from "../lib/format";
import { formatAmount, type Amount } from "../lib/money";
import { openAction, type ActionSpec } from "../components/actions";
import { Badge, Card, Empty, ErrorNote, JsonView, Kv, PageHead, Tabs } from "../components/ui";

interface Tier {
  after_minutes?: number;
  approvers: string[];
}

export interface ApprovalRequest {
  id: string;
  source: string;
  capability: string;
  role: string;
  requester: string;
  run_id: string;
  opened_at: string;
  expires_at: string;
  status: "open" | "approved" | "denied";
  expired: boolean;
  decision: { approver: string; on_behalf_of: string | null; decided_at: string } | null;
  reason: string | null;
  /** Where it was decided: tower or slack. */
  channel?: string | null;
  tiers: Tier[];
  tiers_reached: number;
  can_decide: boolean;
  on_behalf_of: string | null;
  arguments?: Record<string, unknown>;
  amount?: Amount | null;
}

export function useApprovalRequests(status: "open" | "decided" = "open") {
  return useQuery({
    queryKey: ["approval-requests", status],
    queryFn: () => api<{ enabled: boolean; requests: ApprovalRequest[] }>(`/api/approval-requests?status=${status}`),
    refetchInterval: 15_000,
  });
}

/** The exact call a decision covers, repeated where it is decided: several requests can
 *  wait in one list, and only this catches a click on the wrong row. */
function Facts({ request: r }: { request: ApprovalRequest }) {
  return (
    <div className="facts">
      {r.amount && <div className="amount">{formatAmount(r.amount)}</div>}
      <Kv
        rows={[
          ["Action", <code key="action">{r.capability}</code>],
          ...Object.entries(r.arguments ?? {}).map(([name, value]): [string, ReactNode] => [
            name.replace(/_/g, " "),
            typeof value === "object" ? <JsonView key={name} value={value} maxHeight={160} /> : String(value),
          ]),
          ["Asked by", `${r.requester}, ${ago(r.opened_at)}`],
          ["Run", <code key="run">{r.run_id}</code>],
          ["Runtime", r.source],
        ]}
      />
    </div>
  );
}

/** What deciding `r` asks and does. The title and the button name the amount. */
export function decision(r: ApprovalRequest, approve: boolean): ActionSpec {
  const verb = approve ? "Approve" : "Deny";
  const what = r.amount ? formatAmount(r.amount) : r.capability;
  return {
    title: `${verb} ${what}?`,
    description: (
      <>
        <Facts request={r} />
        {approve
          ? "The runtime may perform exactly this call, once. Different arguments need a new approval."
          : "The runtime refuses this call."}
        {r.on_behalf_of && ` You decide on behalf of ${r.on_behalf_of}.`}
      </>
    ),
    role: "viewer",
    submit: r.amount ? `${verb} ${what}` : verb,
    done: `${approve ? "Approved" : "Denied"} ${what}`,
    danger: !approve,
    fields: [{ name: "reason", label: "Reason", kind: "textarea", required: true }],
    run: (v) => api(`/api/approval-requests/${r.id}/decide`, { body: { decision: approve ? "approved" : "denied", reason: v.reason } }),
    invalidate: [["approval-requests"]],
  };
}

function who(r: ApprovalRequest) {
  return r.tiers
    .map((t, i) => `${i < r.tiers_reached ? "" : `after ${t.after_minutes ?? 0} min: `}${t.approvers.join(", ")}`)
    .join(" · then ");
}

export function ApprovalRequests() {
  const [tab, setTab] = useState<"open" | "decided">("open");
  const query = useApprovalRequests(tab);
  const { data, error } = query;
  const rows = data?.requests ?? [];
  // A message in Slack, Teams or e-mail links here with ?request=<id>.
  const [params] = useSearchParams();
  const linked = params.get("request");
  useEffect(() => {
    if (linked) document.getElementById(`request-${linked}`)?.scrollIntoView({ block: "center" });
  }, [linked, rows.length]);
  return (
    <div className="stack">
      <PageHead
        title="Approval requests"
        sub="Actions agents may take only once a person approves them. Each request is for one exact call; you see its arguments when you may decide it. Tier one decides at once, later tiers once a request has waited; the person who started the run never decides it."
      />
      <ErrorNote error={error} />
      <Tabs tabs={[["open", "Waiting"], ["decided", "Decided"]]} value={tab} onChange={setTab} />
      {data && !data.enabled ? (
        <Card>
          <Empty title="Tower is not an approval service here">
            Configure [approval_service] in towerd and point the runtimes' [providers.approvals] at Tower.
          </Empty>
        </Card>
      ) : rows.length === 0 ? (
        <Card>
          <Empty of={query} title={tab === "open" ? "Nothing waits for approval" : "No decisions yet"} />
        </Card>
      ) : (
        <Card flush>
          <table className="decide">
            <thead>
              <tr>
                <th>Action</th>
                <th>Who decides</th>
                <th>Status</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr
                  key={r.id}
                  id={`request-${r.id}`}
                  style={r.id === linked ? { background: "var(--primary-soft)" } : undefined}
                >
                  <td className="small">
                    <span className="mono">{r.capability}</span> <Badge>{r.source}</Badge>
                    <div className="faint">
                      run {r.run_id} by {r.requester}, {ago(r.opened_at)}
                    </div>
                    {r.amount && <div className="amount">{formatAmount(r.amount)}</div>}
                    {r.arguments && <JsonView value={r.arguments} maxHeight={160} />}
                  </td>
                  <td className="small" data-label="Who decides">
                    {r.role}
                    <div className="faint">{who(r)}</div>
                  </td>
                  <td className="small">
                    <Badge tone={r.status === "approved" ? "ok" : r.status === "denied" ? "bad" : r.expired ? "" : "warn"}>
                      {r.expired ? "expired" : r.status === "open" ? "waiting" : r.status}
                    </Badge>
                    {r.decision ? (
                      <div className="faint">
                        by {r.decision.approver}
                        {r.decision.on_behalf_of && ` for ${r.decision.on_behalf_of}`}
                        {r.channel && r.channel !== "tower" && ` in ${r.channel === "slack" ? "Slack" : r.channel}`}{" "}
                        {ago(r.decision.decided_at)}
                        {r.reason && `: ${r.reason}`}
                      </div>
                    ) : (
                      <div className="faint">until {time(r.expires_at)}</div>
                    )}
                  </td>
                  <td className="nowrap">
                    {r.can_decide && (
                      <>
                        <button className="small primary" onClick={() => openAction(decision(r, true))}>
                          Approve
                        </button>{" "}
                        <button className="small" onClick={() => openAction(decision(r, false))}>
                          Deny
                        </button>
                      </>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      )}
    </div>
  );
}
