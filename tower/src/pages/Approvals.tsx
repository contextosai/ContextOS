import { useQuery } from "@tanstack/react-query";
import { api } from "../lib/api";
import { n, pct } from "../lib/format";
import { type ApprovalRow, type ApprovalsReport, bucketLabels, medianBucket, rubberStampShare, rushed, timed } from "../lib/approvals";
import { Badge, Card, Empty, ErrorNote, Kpi, PageHead, type Read } from "../components/ui";

export function Approvals() {
  const report = useQuery({
    queryKey: ["approvals"],
    queryFn: () => api<ApprovalsReport>("/api/approvals"),
    refetchInterval: 30_000,
  });
  const { data, error } = report;
  const labels = bucketLabels(data?.buckets_seconds ?? []);
  const sum = (key: keyof ApprovalRow) =>
    (data?.capabilities ?? []).reduce((a, r) => a + (typeof r[key] === "number" ? (r[key] as number) : 0), 0);
  const total: ApprovalRow = {
    requested: sum("requested"), redeemed: sum("redeemed"), untimed: sum("untimed"),
    refused_too_fast: sum("refused_too_fast"), refused_step_up: sum("refused_step_up"),
    timed_out: sum("timed_out"),
    within_ten_seconds: sum("within_ten_seconds"),
    denied: sum("denied"),
    overridden: sum("overridden"),
    decision_seconds: labels.map((_, i) => (data?.capabilities ?? []).reduce((a, r) => a + (r.decision_seconds[i] ?? 0), 0)),
  };
  const stamped = rubberStampShare(total);
  const count = (v: number) => n(data && v);
  const quick = (data?.approvers ?? []).filter(rushed);

  return (
    <div className="stack">
      <PageHead
        title="Approvals"
        sub="How approvals are decided, from the runtimes' approval events: requests, redemptions and their decision times, denials, overrides (approvals of actions a runtime guard had flagged) (from the gateway's own request time), decisions refused as faster than the review floor or without a required step-up, and requests nobody decided before the approval timeout. Approvals decided within ten seconds are worth a look: oversight people click through looks the same as oversight that works."
      />
      {error ? <ErrorNote error={error} /> : null}
      <div className="grid kpis">
        <Kpi label="Requested" value={count(total.requested)} hint={`${count(total.timed_out)} timed out undecided`} plane="decision" alert={total.timed_out > 0} />
        <Kpi label="Redeemed" value={count(total.redeemed)} hint={`${pct(total.requested ? total.redeemed / total.requested : undefined)} of requested`} plane="decision" />
        <Kpi label="Within 10 seconds" value={pct(stamped)} hint="of timed redemptions" plane="decision" alert={(stamped ?? 0) > 0.5} />
        <Kpi label="Denied" value={count(total.denied)} hint={`${pct(total.redeemed + total.denied ? total.denied / (total.redeemed + total.denied) : undefined)} of decisions`} plane="decision" />
        <Kpi label="Overrides" value={count(total.overridden)} hint={`${pct(total.redeemed ? total.overridden / total.redeemed : undefined)} of redemptions approved what a guard flagged`} plane="decision" />
        <Kpi label="Refused" value={count(total.refused_too_fast + total.refused_step_up)} hint={`${count(total.refused_too_fast)} too fast · ${count(total.refused_step_up)} without step-up`} plane="decision" />
      </div>
      {quick.length > 0 && (
        <div className="banner warn">
          <strong>Worth a look</strong>
          <span>
            {quick.slice(0, 3).map((r, i) => (
              <span key={r.approver}>
                {i > 0 && "; "}
                <span className="mono">{r.approver}</span> approved {n(r.within_ten_seconds)} of {n(timed(r))} within ten seconds
              </span>
            ))}
            {quick.length > 3 && `; and ${n(quick.length - 3)} more`}.
          </span>
        </div>
      )}
      <Table of={report} title="By capability" rows={data?.capabilities ?? []} name={(r) => r.capability_id ?? ""} labels={labels} requests />
      <Table of={report} title="By approver" rows={data?.approvers ?? []} name={(r) => r.approver ?? ""} labels={labels} />
    </div>
  );
}

/** How long decisions took, fastest on the left: one bar per range, and its count in words. */
function Times({ counts, labels }: { counts: number[]; labels: string[] }) {
  const most = Math.max(...counts);
  if (!most) return <span className="faint">—</span>;
  const words = counts.flatMap((c, i) => (c ? [`${labels[i]}: ${n(c)}`] : [])).join(", ");
  return (
    <span className="times" role="img" aria-label={words} title={words}>
      {counts.map((c, i) => (
        <span key={i} style={{ height: c ? `${Math.max(12, (c / most) * 100)}%` : undefined }} />
      ))}
    </span>
  );
}

function Table({ of, title, rows, name, labels, requests }: {
  of: Read; title: string; rows: ApprovalRow[]; name: (r: ApprovalRow) => string; labels: string[]; requests?: boolean;
}) {
  return (
    <Card title={title} flush>
      {rows.length === 0 ? (
        <Empty of={of} title="No approvals yet">Approval events appear once a gateway asks for an approval.</Empty>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>{requests ? "Capability" : "Approver"}</th>
                {requests && <th className="num">Requested</th>}
                <th className="num">Redeemed</th>
                <th className="num">Within 10s</th>
                <th title="The median, and how many decisions fell in each range">Decision time</th>
                <th className="num">Denied</th>
                <th className="num" title="Redemptions of actions a runtime guard had flagged">Overrides</th>
                {requests && <th className="num" title="Faster than the review floor, or without a required step-up">Refused</th>}
                {requests && <th className="num">Timed out</th>}
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={name(r)}>
                  <td className="mono">{name(r)}</td>
                  {requests && <td className="num">{n(r.requested)}</td>}
                  <td className="num">{n(r.redeemed)}</td>
                  <td className="num">{rushed(r) ? <Badge tone="warn">{pct(rubberStampShare(r))}</Badge> : pct(rubberStampShare(r))}</td>
                  <td className="nowrap">
                    <Times counts={r.decision_seconds} labels={labels} /> {medianBucket(r, labels)}
                  </td>
                  <td className="num">{n(r.denied)}</td>
                  <td className="num">{n(r.overridden)}</td>
                  {requests && (
                    <td className="num" title={`${n(r.refused_too_fast)} too fast, ${n(r.refused_step_up)} without step-up`}>
                      {n(r.refused_too_fast + r.refused_step_up)}
                    </td>
                  )}
                  {requests && <td className="num">{n(r.timed_out)}</td>}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}
