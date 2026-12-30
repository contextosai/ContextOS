import { useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { api, can, download, enc, useMe } from "../lib/api";
import { ACTIVE, howMany, STATUSES, worstFirst, type CaseRow, type CaseStatus } from "../lib/cases";
import { ago } from "../lib/format";
import { asNote, type Investigated } from "../lib/investigation";
import { openAction } from "../components/actions";
import { Report } from "../components/Investigation";
import { Badge, Card, Choice, Empty, ErrorNote, PageHead, type Read } from "../components/ui";

type Tab = CaseStatus | "active";
const TABS: Tab[] = ["active", ...STATUSES];
const statuses = (tab: Tab) => (tab === "active" ? ACTIVE : [tab]);

function useCases(status: CaseStatus) {
  return useQuery({ queryKey: ["cases", status], queryFn: () => api<{ cases: CaseRow[] }>(`/api/cases?status=${status}`), refetchInterval: 30_000 });
}

function exportMarkdown(id: string) {
  return download(`/api/cases/${enc(id)}/report`, `incident-${id}.md`, { format: "markdown" });
}

export function Cases() {
  const { data: me } = useMe();
  const [tab, setTab] = useState<Tab>("active");
  const [selected, setSelected] = useState<string | null>(null);
  const [exportError, setExportError] = useState<unknown>(null);
  const lists = {
    open: useCases("open"),
    investigating: useCases("investigating"),
    contained: useCases("contained"),
    resolved: useCases("resolved"),
    closed: useCases("closed"),
  };
  const shown = statuses(tab).map((s) => lists[s]);
  const rows = worstFirst(shown.flatMap((l) => l.data?.cases ?? []));
  const failed = shown.find((l) => l.error);
  // Until every list in the tab has arrived, the tab is not known to be empty.
  const of: Read = shown.find((l) => l.data === undefined && l.error) ?? shown.find((l) => l.data === undefined) ?? failed ?? shown[0]!;
  const one = useQuery({ queryKey: ["case", selected], queryFn: () => api<CaseRow>(`/api/cases/${enc(selected ?? "")}`), enabled: Boolean(selected) });
  const acting = can(me, "operator") || can(me, "risk");
  const actorRole = can(me, "operator") ? "operator" : "risk";
  const invalidate = [["cases"], ["case", selected]];
  const c = one.data;
  const [reports, setReports] = useState<Record<string, Investigated>>({});
  const investigate = useMutation({
    mutationFn: (id: string) => api<Investigated>(`/api/cases/${enc(id)}/investigate`, { body: {} }),
    onSuccess: (out, id) => setReports((r) => ({ ...r, [id]: out })),
  });
  const report = c && reports[c.id];

  return (
    <div className="stack">
      <PageHead
        title="Incident cases"
        sub="From a finding, a refusal, a held effect or an anomaly to a case with an owner, a status, linked evidence and a timeline. Every change is in Tower's signed journal; an exported report's digest is too."
        actions={
          <button
            className="primary"
            disabled={!acting}
            onClick={() =>
              openAction({
                title: "Open a case",
                role: actorRole,
                submit: "Open",
                fields: [
                  { name: "title", label: "Title", required: true },
                  { name: "severity", label: "Severity", kind: "select", options: ["critical", "high", "medium", "low"].map((s): [string, string] => [s, s]), initial: "high" },
                  { name: "summary", label: "Summary", kind: "textarea" },
                  { name: "finding", label: "Finding id (optional)", placeholder: "unresolved_effects:tenant/agent" },
                ],
                run: (v) =>
                  api("/api/cases", {
                    body: { title: v.title, severity: v.severity, summary: v.summary ?? "", links: v.finding ? [{ kind: "finding", ref: v.finding }] : [] },
                  }),
                invalidate,
              })
            }
          >
            Open a case
          </button>
        }
      />
      <ErrorNote error={failed?.error ?? one.error ?? investigate.error ?? exportError} />
      <Choice label="Status" options={TABS.map((t) => [t, `${t} · ${howMany(statuses(t).map((s) => lists[s].data?.cases))}`])} value={tab} onChange={setTab} />
      <div className="grid two">
        <Card title="Cases" flush>
          {rows.length === 0 ? (
            <Empty of={of} title={`No ${tab} cases`} />
          ) : (
            <table>
              <tbody>
                {rows.map((r) => (
                  <tr key={r.id} className="link" onClick={() => setSelected(r.id)}>
                    <td>
                      <Badge tone={r.severity === "critical" || r.severity === "high" ? "bad" : "warn"}>{r.severity}</Badge>
                    </td>
                    <td>
                      <button className="text" aria-pressed={selected === r.id}>
                        {r.title}
                      </button>
                    </td>
                    <td className="small faint">
                      {tab === "active" && `${r.status} · `}
                      {r.owner} · {ago(r.opened_at)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>
        <Card
          title={c ? c.title : "Select a case"}
          actions={
            c && (
              <span className="row wrap">
                {me?.intelligence && acting && c.status !== "closed" && (
                  <button disabled={investigate.isPending} onClick={() => investigate.mutate(c.id)}>
                    {investigate.isPending && investigate.variables === c.id ? "Investigating…" : report ? "Investigate again" : "Investigate"}
                  </button>
                )}
                <button onClick={() => exportMarkdown(c.id).catch(setExportError)}>Export report</button>
                <button
                  disabled={!acting || c.status === "closed"}
                  onClick={() =>
                    openAction({
                      title: "Add a note",
                      role: actorRole,
                      submit: "Add",
                      fields: [{ name: "text", label: "Note", kind: "textarea", required: true }],
                      run: (v) => api(`/api/cases/${enc(c.id)}/notes`, { body: { text: v.text } }),
                      invalidate,
                    })
                  }
                >
                  Note
                </button>
                <button
                  disabled={!acting || c.status === "closed"}
                  onClick={() =>
                    openAction({
                      title: "Link evidence",
                      role: actorRole,
                      submit: "Link",
                      fields: [
                        { name: "kind", label: "Kind", kind: "select", options: ["finding", "run", "audit_entry", "agent", "anomaly"].map((k): [string, string] => [k, k]), initial: "run" },
                        { name: "ref", label: "Reference (run id, audit sequence, finding id…)", required: true },
                        { name: "source", label: "Source runtime" },
                      ],
                      run: (v) => api(`/api/cases/${enc(c.id)}/links`, { body: { kind: v.kind, ref: v.ref, ...(v.source ? { source: v.source } : {}) } }),
                      invalidate,
                    })
                  }
                >
                  Link
                </button>
                <button
                  disabled={!acting || c.status === "closed"}
                  onClick={() =>
                    openAction({
                      title: "Change status",
                      role: actorRole,
                      submit: "Change",
                      fields: [
                        { name: "status", label: "Status", kind: "select", options: STATUSES.map((s): [string, string] => [s, s]), initial: c.status },
                        { name: "owner", label: "Owner", initial: c.owner },
                        { name: "reason", label: "Why", kind: "textarea", required: true },
                      ],
                      run: (v) => api(`/api/cases/${enc(c.id)}/status`, { body: { status: v.status, owner: v.owner || undefined, reason: v.reason } }),
                      invalidate,
                    })
                  }
                >
                  Status
                </button>
              </span>
            )
          }
        >
          {!c ? (
            <Empty of={selected ? one : undefined} title="Pick a case on the left" />
          ) : (
            <div className="stack tight">
              <span className="small">
                <Badge>{c.status}</Badge> owner {c.owner}
              </span>
              {c.summary && <p className="small">{c.summary}</p>}
              {report && <Report out={report} operator={can(me, "operator")} reason={`Case ${c.title}`} />}
              {report && acting && c.status !== "closed" && (
                <button
                  className="small"
                  onClick={() =>
                    openAction({
                      title: "Add the investigation to the case",
                      description: "Read it first: the note carries your name.",
                      role: actorRole,
                      submit: "Add",
                      fields: [{ name: "text", label: "Note", kind: "textarea", required: true, initial: asNote(report) }],
                      run: (v) => api(`/api/cases/${enc(c.id)}/notes`, { body: { text: v.text } }),
                      invalidate,
                    })
                  }
                >
                  Add to the case…
                </button>
              )}
              <strong className="small">Evidence</strong>
              <ul className="small mono">
                {c.links.map((l, i) => (
                  <li key={i}>
                    {l.kind} {l.ref} {l.source ? `@ ${l.source}` : ""}
                  </li>
                ))}
              </ul>
              <strong className="small">Timeline</strong>
              <ul className="small">
                {(c.timeline ?? []).map((e, i) => (
                  <li key={i}>
                    {ago(e.at)} · {e.kind} · {e.by}: {e.text}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}
