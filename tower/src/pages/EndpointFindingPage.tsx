import { Link, useParams } from "react-router";
import { useQuery } from "@tanstack/react-query";
import { api, can, download, enc, useMe } from "../lib/api";
import { time } from "../lib/format";
import { CATEGORY_LABEL, STATUS_LABEL, statusTone, type EndpointFinding, type FindingStatus } from "../lib/endpoints";
import type { Severity } from "../lib/types";
import { openAction } from "../components/actions";
import { Badge, Card, Copy, Empty, ErrorNote, Kv, PageHead, SeverityBadge } from "../components/ui";

const NEXT: [FindingStatus, string][] = [
  ["acknowledged", "Acknowledge"],
  ["resolved", "Resolve"],
  ["false_positive", "False positive"],
  ["open", "Reopen"],
];

/** One finding: what happened in order, what to change, and who decided what. */
export function EndpointFindingPage() {
  const { id = "" } = useParams();
  const me = useMe().data;
  const q = useQuery({ queryKey: ["endpoint-finding", id], queryFn: () => api<EndpointFinding>(`/api/endpoints/findings/${enc(id)}`) });
  const f = q.data;
  const change = (to: FindingStatus, label: string) =>
    openAction({
      title: `${label}: ${f?.title ?? id}`,
      role: "operator",
      submit: label,
      fields: [{ name: "note", label: "Note", kind: "textarea", required: to === "resolved" || to === "false_positive", help: "Kept in the finding's history and the journal." }],
      run: (v) => api(`/api/endpoints/findings/${enc(id)}/status`, { body: { status: to, note: v.note || undefined } }),
      invalidate: [["endpoint-finding", id], ["endpoint-findings"]],
    });
  const analyze = () =>
    openAction({
      title: "Draft an analysis",
      description: "Claude reads this finding's evidence and drafts what happened and what to change. It is a draft for you: it changes nothing, and its use is journaled.",
      role: "viewer",
      submit: "Draft",
      run: () => api(`/api/endpoints/findings/${enc(id)}/analysis`, { method: "POST" }),
      invalidate: [["endpoint-finding", id]],
    });

  return (
    <div className="stack">
      <PageHead
        title={f?.title ?? id}
        sub={<span className="mono">{id}</span>}
        crumbs={<Link to="/endpoints/findings">Coding-agent findings</Link>}
        actions={
          f && (
            <div className="row">
              {NEXT.filter(([s]) => s !== f.status).map(([s, l]) => (
                <button key={s} className="small" disabled={!can(me, "operator")} onClick={() => change(s, l)}>
                  {l}
                </button>
              ))}
              <button className="small" onClick={() => download(`/api/endpoints/findings/${enc(id)}?format=markdown`, `${id}.md`)}>
                Report (.md)
              </button>
              <button className="small" onClick={() => window.print()}>
                Print
              </button>
            </div>
          )
        }
      />
      <ErrorNote error={q.error} />
      {f && (
        <>
          <div className="grid two">
            <Card title="Finding">
              <Kv
                rows={[
                  ["Severity", <SeverityBadge key="s" severity={f.severity as Severity} />],
                  ["Status", <Badge key="st" tone={f.status === "open" ? "warn" : ""}>{STATUS_LABEL[f.status]}</Badge>],
                  ["Category", CATEGORY_LABEL[f.category] ?? f.category],
                  ["Device", <Link key="d" to={`/endpoints/${enc(f.device_id)}`}>{f.hostname}</Link>],
                  ["Agent · session", <span key="a">{f.agent} · <span className="mono">{f.session_id}</span></span>],
                  ["First · last seen", `${time(f.first_at)} · ${time(f.last_at)}`],
                  ["Events", f.count ?? f.evidence.length],
                ]}
              />
            </Card>
            <Card title="Suggested policy change">
              {f.suggested_policy.toml ? (
                <>
                  <p>{f.suggested_policy.why}</p>
                  <pre className="json">{f.suggested_policy.toml}</pre>
                  <Copy text={f.suggested_policy.toml} label="Copy TOML" />
                  {can(me,"operator") && !!f.suggested_policy.edits?.length && <Link className="btn" to="/endpoints/policies/new"
                    state={{edits:f.suggested_policy.edits,label:"Suggested by a coding-agent finding"}}>Review in policy editor</Link>}
                </>
              ) : (
                <Empty title="No change suggested">{f.suggested_policy.why}</Empty>
              )}
            </Card>
          </div>
          <Card title="Analysis" actions={<button className="small" disabled={!me?.intelligence} onClick={analyze}>{f.analysis ? "Draft again" : "Draft with Claude"}</button>}>
            {f.analysis ? (
              <>
                <p className="muted small">
                  AI draft by {f.analysis.model}, requested by {f.analysis.by} {time(f.analysis.at)}. Check it against the evidence.
                </p>
                <div className="prose-out">{f.analysis.text}</div>
              </>
            ) : (
              <Empty title="No analysis yet">A draft needs Tower's intelligence switched on.</Empty>
            )}
          </Card>
          <Card title={`Evidence (${f.evidence.length})`} flush>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>When</th>
                    <th>Status</th>
                    <th>Tool</th>
                    <th>Reasons</th>
                    <th>Preview</th>
                  </tr>
                </thead>
                <tbody>
                  {f.evidence.map((e, i) => (
                    <tr key={i}>
                      <td className="small nowrap">{time(new Date(e.at * 1000).toISOString())}</td>
                      <td>
                        <Badge tone={statusTone(e.status)}>{e.kind === "workaround" ? "workaround" : e.status ?? e.kind}</Badge>
                        {e.enforced === false && <div className="muted small">shadow: it ran</div>}
                      </td>
                      <td>{e.tool ?? "—"}</td>
                      <td className="small">{(e.reasons ?? []).join(", ") || "—"}</td>
                      <td className="mono small">{e.preview ?? <span className="muted">not sent (metadata only)</span>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>
          <Card title="Status history">
            <ul className="tight-list">
              {f.history.map((h, i) => (
                <li key={i}>
                  {time(h.at)}: {h.from ? `${STATUS_LABEL[h.from] ?? h.from} → ` : ""}
                  {STATUS_LABEL[h.to] ?? h.to} by {h.by}
                  {h.note ? `: ${h.note}` : ""}
                </li>
              ))}
            </ul>
          </Card>
        </>
      )}
    </div>
  );
}
