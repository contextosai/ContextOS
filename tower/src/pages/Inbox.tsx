import { useState } from "react";
import { Link } from "react-router";
import { useMutation, useQuery } from "@tanstack/react-query";
import { api, can, enc, useMe } from "../lib/api";
import { n, time } from "../lib/format";
import { facets, recoverable, resolvable, urgency, waited } from "../lib/inbox";
import type { Inbox as InboxData, InboxItem } from "../lib/types";
import { openAction } from "../components/actions";
import { RecoveryHistory } from "../components/RecoveryHistory";
import { RolloutWork } from "../components/RolloutWork";
import { releaseReason } from "../components/ReleaseRefusals";
import { Badge, Card, Empty, ErrorNote, Id, JsonView, Kpi, PageHead } from "../components/ui";

export function useInbox() {
  return useQuery({ queryKey: ["inbox"], queryFn: () => api<InboxData>("/api/inbox"), refetchInterval: 15_000 });
}

const KIND: Record<InboxItem["kind"], string> = {
  policy: "Policy escalation",
  workload_quarantine: "Workload quarantine",
  outcome_missed: "Outcome never confirmed",
};

const reviewState = {
  not_running: "Run paused",
  awaiting_measurement: "Waiting for a fresh measurement",
  review_required: "Ready for independent review",
  unverified: "Check verifier trust",
  policy_mismatch: "Recovery policy mismatch",
};

function trigger(i: InboxItem) {
  const cause = i.reason_codes?.find((c) => c !== "workload_quarantined");
  return cause === "release_unevaluated" ? "Required release evaluation did not pass" : releaseReason(cause ?? null);
}

function recover(i: InboxItem) {
  const w = i.workload_review;
  if (!w) return;
  openAction({
    title: "Release workload quarantine",
    role: "operator",
    confirm: i.run_id,
    danger: true,
    submit: "Release quarantine",
    description: (
      <div className="stack">
        <div>Review the new proof for <b>{i.agent}</b> on <b>{i.source}</b>, run <code>{i.run_id}</code>.</div>
        <div>
          <strong>{trigger(i)}</strong>
          <div className="mono small">{i.escalation_id}</div>
          <div>Opened {time(i.opened_at)}</div>
        </div>
        <div>
          Verifier <code>{w.verified_kid}</code> · Revision {w.revision} · Executor generation {w.executor_generation}
          <div>Measured {time(w.measured_at ?? undefined)} · Expires {time(w.expires_at ?? undefined)}</div>
          <div className="mono small" style={{ overflowWrap: "anywhere" }}>{w.statement_sha256}</div>
        </div>
        {w.tower_policy && <div>
          <strong>Signed Tower approval required</strong>
          <div>The runtime will verify your signed review for <code>{w.tower_policy.audience}</code> through{" "}
            <code>{w.tower_policy.control_principal}</code>. Approval expires {w.tower_policy.max_age_seconds} seconds after signing.</div>
        </div>}
        <div>Confirm the cause has been addressed. The runtime rechecks the release and its ancestors.
          New work remains subject to policy, approvals and budgets.</div>
      </div>
    ),
    fields: [{ name: "reason", label: "Review findings and reason for release", kind: "textarea", required: true, help: "Up to 900 bytes." }],
    run: (v) => api(`/api/inbox/${enc(i.source)}/${enc(i.escalation_id)}/recover-workload`, {
      body: {
        expected_revision: w.revision, executor_generation: w.executor_generation, reason: v.reason,
        ...(w.tower_policy && { expected_tower_policy: w.tower_policy, expected_statement_sha256: w.statement_sha256 }),
      },
    }),
    done: "Workload quarantine lifted",
    invalidate: [["inbox"], ["workload-alerts"], ["dashboard"]],
  });
}

export function Inbox() {
  const me = useMe().data;
  const inbox = useInbox();
  const { data, error } = inbox;
  const [source, setSource] = useState("");
  const [team, setTeam] = useState("");
  const [shown, setShown] = useState<{ item: InboxItem; evidence: unknown } | null>(null);
  const evidence = useMutation({
    mutationFn: (i: InboxItem) => api<unknown>(`/api/runs/${enc(i.source)}/${enc(i.run_id)}/evidence`),
    onSuccess: (value, item) => setShown({ item, evidence: value }),
  });

  const items = data?.items ?? [];
  const f = facets(items);
  const list = items.filter((i) => (!source || i.source === source) && (!team || (i.team ?? "undeclared") === team));
  const overdue = items.filter((i) => urgency(i.age_seconds) === "bad").length;
  const failing = (data?.sources ?? []).filter((s) => !s.ok);
  const mayResolve = can(me, "risk") || can(me, "operator");

  const resolve = (i: InboxItem, resolution: "handled" | "dismissed") =>
    openAction({
      title: resolution === "handled" ? "Mark escalation handled" : "Dismiss escalation",
      description: (
        <>
          Recorded on <b>{i.source}</b> against run <span className="mono">{i.run_id}</span>, in its audit chain and in Tower's journal. It
          grants nothing: a retried call still goes through policy and approvals.
        </>
      ),
      role: can(me, "risk") ? "risk" : "operator",
      submit: resolution === "handled" ? "Mark handled" : "Dismiss",
      danger: resolution === "dismissed",
      fields: [{ name: "reason", label: "What was done, and why", kind: "textarea", required: true, help: "Up to 900 characters." }],
      run: (v) => api(`/api/inbox/${enc(i.source)}/${enc(i.escalation_id)}/resolve`, { body: { resolution, reason: v.reason } }),
      done: resolution === "handled" ? "Escalation marked handled" : "Escalation dismissed",
      invalidate: [["inbox"]],
    });

  return (
    <div className="stack">
      <PageHead
        title="Inbox"
        sub="Review escalations and missing outcomes, oldest first. Only an independent operator can release a quarantined workload after a fresh measurement."
      />
      <ErrorNote error={error} />
      {data?.rollout_unavailable && <div className="banner warn">Policy rollout status unavailable. Check the fleet registry.</div>}
      {data?.rollout && <RolloutWork work={data.rollout} />}
      {failing.map((s) => (
        <div key={s.source} className="banner bad">
          <strong>{s.source}</strong>
          <span>Could not be read, so its escalations are missing below: {s.error}</span>
        </div>
      ))}
      {(data?.sources ?? [])
        .filter((s) => s.truncated)
        .map((s) => (
          <div key={`t-${s.source}`} className="banner warn">
            <strong>{s.source}</strong>
            <span>Has more open escalations than one listing holds; the oldest are shown.</span>
          </div>
        ))}
      <div className="grid kpis">
        <Kpi label="Open escalations" value={data?.open ?? "—"} plane="decision" />
        <Kpi label="Waiting over a day" value={n(data && overdue)} plane="decision" alert={overdue > 0} />
        <Kpi label="Runtimes read" value={data ? `${data.sources.length - failing.length}/${data.sources.length}` : "—"} plane="trust" alert={failing.length > 0} />
      </div>
      {items.length > 0 && (
        <div className="row wrap">
          <select value={source} onChange={(e) => setSource(e.target.value)} aria-label="Runtime">
            <option value="">All runtimes</option>
            {f.sources.map(([s, c]) => (
              <option key={s} value={s}>
                {s} ({c})
              </option>
            ))}
          </select>
          <select value={team} onChange={(e) => setTeam(e.target.value)} aria-label="Team">
            <option value="">All teams</option>
            {f.teams.map(([t, c]) => (
              <option key={t} value={t}>
                {t} ({c})
              </option>
            ))}
          </select>
        </div>
      )}
      {list.length === 0 ? (
        <Card>
          <Empty of={inbox} title={items.length ? "Nothing matches" : "No open runtime escalations"}>
            {items.length ? "Clear the filters to see every open escalation." : "Escalations appear here when policy hands a call to a human."}
          </Empty>
        </Card>
      ) : (
        <Card flush>
          <table className="decide">
            <thead>
              <tr>
                <th>Waiting</th>
                <th>Agent</th>
                <th>Owner</th>
                <th>What</th>
                <th>Run</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {list.map((i) => {
                const allowed = mayResolve && resolvable(i, me?.principal_id);
                const why = !i.can_resolve
                  ? "Tower holds no control key for this runtime"
                  : !i.agent
                    ? "Tower has not attributed this escalation to an agent from the verified audit chain, so it cannot check who may resolve it; resolve it on the runtime"
                    : !mayResolve
                    ? "needs the risk or operator role"
                    : !allowed
                      ? "the agent's owner cannot resolve its escalations"
                      : "";
                return (
                  <tr key={`${i.source}/${i.escalation_id}`}>
                    <td className="nowrap">
                      <Badge tone={urgency(i.age_seconds)}>{waited(i.age_seconds)}</Badge>
                      <div className="faint small" title={i.opened_at}>
                        {time(i.opened_at)}
                      </div>
                    </td>
                    <td className="mono small">
                      {i.agent ? <Link to={`/agents/${enc(i.agent)}`}>{i.agent}</Link> : <span className="faint" title="Not yet attributed from the verified audit chain">unattributed</span>}
                    </td>
                    <td className="small" data-label="Owner">
                      {i.declared ? (
                        <>
                          {i.owner}
                          <div className="faint">{i.team}</div>
                        </>
                      ) : (
                        <Badge tone="warn">undeclared</Badge>
                      )}
                    </td>
                    <td className="small">
                      {KIND[i.kind] ?? i.kind}
                      {i.workload_review && (
                        <>
                          <div>{trigger(i)}</div>
                          <Badge tone="warn">{reviewState[i.workload_review.state] ?? "Check current proof"}</Badge>
                          {i.workload_review.state === "policy_mismatch" && (
                            <div>Check the original reviewers, Tower source and journal key before retrying.</div>
                          )}
                          {i.workload_review.state !== "policy_mismatch" && i.workload_review.tower_policy && (
                            <div>{i.workload_review.tower_policy.source === i.source
                              ? (i.workload_review.tower_required_at_open ? "Tower approval required since quarantine" : "Signed Tower approval required")
                              : "Check Tower source configuration"}</div>
                          )}
                        </>
                      )}
                      {i.reopened > 0 && <Badge tone="warn">recurred {i.reopened}×</Badge>}
                      <div className="mono">{i.capability_id ?? "—"}</div>
                      {!i.workload_review && <div className="faint">{(i.reason_codes ?? []).join(", ")}</div>}
                      {i.due_at && <div className="faint">outcome was due {time(i.due_at)}</div>}
                    </td>
                    <td className="small" data-label="Run">
                      <Id value={i.run_id} />
                      <div className="faint">{i.source}</div>
                    </td>
                    <td className="nowrap">
                      <button className="small" disabled={evidence.isPending} onClick={() => evidence.mutate(i)} title="Fetched from the runtime; the access is journalled">
                        Evidence
                      </button>{" "}
                      {i.workload_review ? (
                        <button className="small primary" onClick={() => recover(i)}
                          disabled={!recoverable(i, me?.principal_id, can(me, "operator"))}
                          title={!can(me, "operator") ? "Requires the operator role" : why || reviewState[i.workload_review.state]}>
                          Review recovery
                        </button>
                      ) : (
                        <>
                          <button className="small primary" disabled={!allowed} title={why} onClick={() => resolve(i, "handled")}>
                            Handled
                          </button>{" "}
                          <button className="small" disabled={!allowed} title={why} onClick={() => resolve(i, "dismissed")}>
                            Dismiss
                          </button>
                        </>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </Card>
      )}
      {mayResolve && <RecoveryHistory rows={(data?.recoveries ?? []).filter((r) =>
        (!source || r.source === source) && (!team || (r.team ?? "undeclared") === team))} />}
      <ErrorNote error={evidence.error} />
      {shown && (
        <Card
          title={`Evidence for ${shown.item.run_id}`}
          actions={
            <button className="small" onClick={() => setShown(null)}>
              Close
            </button>
          }
        >
          <JsonView value={shown.evidence} maxHeight={420} />
        </Card>
      )}
    </div>
  );
}
