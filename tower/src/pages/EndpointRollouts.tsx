import { useState } from "react";
import { Link, useSearchParams } from "react-router";
import { useQuery } from "@tanstack/react-query";
import { api, ApiError, can, download, enc, useMe } from "../lib/api";
import { ago, n, short, time } from "../lib/format";
import { available, invalidate, PAGE, ROOT, STAGE, type Decision, type Detail, type Index } from "../lib/endpointRollouts";
import { openAction, toast } from "../components/actions";
import { Badge, Card, Copy, Empty, ErrorNote, PageHead } from "../components/ui";
import { GatePanel, PlanPanel, RegistryUsage } from "../components/RolloutEvidence";
import { RolloutPlanner, Targets } from "../components/RolloutPlanner";
import "./endpointRollouts.css";

function RolloutDetail({ id }: { id: string }) {
  const me = useMe().data;
  const path = `${ROOT}/${enc(id)}`;
  const validId = /^[0-9a-f]{32}$/.test(id);
  const detail = useQuery({
    queryKey: ["endpoint-rollouts", "detail", id], queryFn: () => api<Detail>(path), refetchInterval: 15_000,
    enabled: validId,
  });
  if (!validId || (detail.error instanceof ApiError && detail.error.status === 404)) {
    return <Card><Empty title="Change record unavailable">
      Tower keeps 50 recent records. For an older decision, check the <Link to="/journal">journal</Link> or your exported history.
    </Empty></Card>;
  }
  if (detail.isError) return <ErrorNote error={detail.error} />;
  if (!detail.data) return <div role="status">Loading change record…</div>;
  const { rollout: r, gate, impact, changes, blocked, can_rollback } = detail.data;
  const direct = r.plan.kind !== "staged";
  const actions = available(me, r, !!gate?.ready, !!blocked, can_rollback);
  const labels: Record<Decision, string> = {
    approve: "Approve plan", reject: "Reject", cancel: "Cancel request",
    start: direct ? "Publish to fleet" : "Start pilot", promote: "Promote to fleet",
    rollback: r.state === "pilot" ? "Withdraw pilot" : "Roll back fleet",
  };
  const descriptions: Record<Decision, string> = {
    approve: "An operator can start the approved plan. Approval alone changes no device.",
    reject: "Close this request and record the changes needed before resubmission.",
    cancel: "Close this request. Existing assignments stay in place.",
    start: direct ? "Every device following the fleet gets this release at its next report."
      : `Assign this release to the ${n(r.plan.pilot.length)} reviewed devices. Other assignments stay in place.`,
    promote: `Change the default for ${n(impact.eligible)} devices and future enrollments. Pinned devices keep their own policy.`,
    rollback: r.state === "pilot" ? "Remove the temporary assignments. Pilot devices return to the existing fleet default on their next report."
      : `Restore ${short(r.plan.previous ?? "")} for all devices following the fleet at their next report.`,
  };
  function decide(action: Decision) {
    const broad = action === "promote" || action === "rollback" || (action === "start" && direct);
    openAction({
      title: labels[action], description: descriptions[action],
      role: action === "approve" || action === "reject" ? "risk" : "operator",
      danger: broad, confirm: broad ? r.ticket : undefined, submit: labels[action],
      fields: [{ name: "note", label: "Reason for this decision", kind: "textarea", required: true, placeholder: "At least 5 characters" }],
      run: (v) => api(`${path}/${action}`, { body: { state: r.state, note: v.note } }),
      invalidate, done: "Decision recorded",
    });
  }
  return (
    <div className="stack">
      <Card title={r.ticket} actions={<Badge tone={blocked ? "bad" : "info"}>{STAGE[r.state]}</Badge>}>
        <div className="stack">
          <div><strong>{r.by}</strong> requested this change · {r.history[0]?.note}</div>
          {r.state === "pending" && <p className="muted">A risk reviewer other than the requester and release uploader must decide.</p>}
          {blocked && <div className="banner bad" role="alert">{blocked}</div>}
          <div className="row wrap">
            {actions.map((a) => (
              <button key={a} className={["approve", "promote", "start"].includes(a) ? "primary" : ""} onClick={() => decide(a)}>
                {labels[a]}
              </button>
            ))}
            <button onClick={() => download(path, `rollout-${id}.json`).catch((e: Error) => toast("bad", "Export failed", e.message))}>
              Download record
            </button>
            <Copy text={r.plan_digest} label="Copy plan digest" />
          </div>
        </div>
      </Card>
      {gate && <GatePanel gate={gate} live={r.state === "pilot"} />}
      <PlanPanel plan={r.plan} changes={changes} impact={impact} />
      <Card title="Decision history" flush>
        <div className="table-wrap">
          <table>
            <thead><tr><th>When</th><th>Who</th><th>Result</th><th>Fleet devices</th><th>Reason</th></tr></thead>
            <tbody>{r.history.map((event) => (
              <tr key={event.action}><td>{time(event.at)}</td><td>{event.by}</td><td>{STAGE[event.state]}</td>
                <td>{n(event.impact.eligible)}</td><td>{event.note}</td></tr>
            ))}</tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}

export function EndpointRollouts() {
  const me = useMe().data;
  const [params] = useSearchParams();
  const [waiting, setWaiting] = useState(false);
  const list = useQuery({ queryKey: ["endpoint-rollouts", "list"], queryFn: () => api<Index>(ROOT), refetchInterval: 15_000 });
  const data = list.data;
  const plan = params.get("release");
  const canPlan = can(me, "operator") && data && !data.open_rollout;
  const planning = canPlan && plan !== null;
  const id = params.get("id") ?? data?.open_rollout ?? data?.rollouts[0]?.id;
  const fleet = data?.impact;
  const current = data?.releases.find((r) => r.digest === fleet?.fleet);
  return (
    <div className="stack rollouts">
      <PageHead title="Policy rollouts" crumbs={<Link to="/endpoints/policies">Endpoint policies</Link>}
        sub="Review a signed change, check the pilot and track delivery across the fleet."
        actions={<>
          {data && <Badge tone={data.require_rollout ? "ok" : "warn"}>{data.require_rollout ? "Review required" : "Direct publishing enabled"}</Badge>}
          {canPlan && !planning && <Link className="btn" to={`${PAGE}?release=`}>Plan rollout</Link>}
        </>} />
      <ErrorNote error={list.error} />
      {list.isPending && <div role="status">Loading rollouts…</div>}
      {data && fleet && <>
        {data.open_rollout && id !== data.open_rollout && <Link to={PAGE}>View the open rollout →</Link>}
        <Card title="Current fleet default">
          <div className="stack">
            <div className="row wrap">
              {fleet.fleet ? <>
                <strong>{current?.policy_id}</strong>
                <code title={fleet.fleet}>{short(fleet.fleet)}</code>
                {current?.suspended && <Badge tone="bad">Suspended</Badge>}
                {current?.expired && <Badge tone="bad">Expired</Badge>}
                <span>{n(fleet.applied)} of {n(fleet.eligible)} last reported this policy</span>
                {!data.open_rollout && <button className="small" aria-expanded={waiting} onClick={() => setWaiting(!waiting)}>
                  {waiting ? "Hide devices" : "Find pending devices"}
                </button>}
              </> : <span>There is no fleet default yet. Start with a reviewed baseline.</span>}
              <span className="muted small">{n(fleet.pinned)} pinned · {n(fleet.revoked)} revoked</span>
            </div>
            {waiting && fleet.fleet && !data.open_rollout && <Targets />}
            {data.registry && <RegistryUsage usage={data.registry} />}
          </div>
        </Card>
        {planning ? <RolloutPlanner key={plan} initial={plan} data={data} /> : <>
          {id && <RolloutDetail id={id} />}
          <Card title="Recent rollouts" flush>
            {data.rollouts.length ? <div className="table-wrap">
              <table>
                <thead><tr><th>Change</th><th>Stage</th><th>Release</th><th>Requester</th><th>Updated</th></tr></thead>
                <tbody>{data.rollouts.map((row) => (
                  <tr key={row.id}>
                    <td><Link to={`${PAGE}?id=${enc(row.id)}`}>{row.ticket}</Link></td>
                    <td><Badge tone={row.id === data.open_rollout ? "warn" : ""}>{STAGE[row.state]}</Badge></td>
                    <td className="mono">{short(row.digest)}</td><td>{row.by}</td><td>{ago(row.last.at)}</td>
                  </tr>
                ))}</tbody>
              </table>
            </div> : <Empty title="No changes requested">An operator can plan a rollout from a <Link to="/endpoints/policies?view=releases">signed release</Link>.</Empty>}
          </Card>
        </>}
      </>}
    </div>
  );
}
