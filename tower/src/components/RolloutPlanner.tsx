import { useEffect, useState } from "react";
import { Link, useNavigate } from "react-router";
import { useQuery } from "@tanstack/react-query";
import { api, enc } from "../lib/api";
import { invalidate, PAGE, pilotPage, ROOT, type Index, type Preview, type Request } from "../lib/endpointRollouts";
import { n, short } from "../lib/format";
import { openAction } from "./actions";
import { Card, Empty, ErrorNote } from "./ui";
import { PlanPanel } from "./RolloutEvidence";

interface Target { id: string; hostname: string; os: string; applied: boolean; coverage: string | null }
interface Selection { pilot: string[]; update: (next: string[]) => void; max: number }

/** Reuse the same paged view for initial selection and following up laggards. */
export function Targets({ selection }: { selection?: Selection }) {
  const [search, setSearch] = useState("");
  const [query, setQuery] = useState("");
  const [offset, setOffset] = useState(0);
  useEffect(() => {
    const timer = setTimeout(() => setQuery(search), 250);
    return () => clearTimeout(timer);
  }, [search]);
  const pending = !selection;
  const rows = useQuery({
    queryKey: ["endpoint-rollouts", "targets", search, offset, pending],
    enabled: query === search,
    queryFn: () => api<{ devices: Target[]; total: number }>(
      `${ROOT}/targets?q=${enc(search)}&offset=${offset}&pending=${pending}`),
    refetchInterval: 30_000,
  });
  const total = rows.data?.total ?? 0;
  const visible = rows.data?.devices ?? [];
  const page = selection && visible.length > 0 && pilotPage(selection.pilot, visible.map((d) => d.id), selection.max);
  return (
    <div className="stack">
      <div className="row wrap">
        <input className="grow" aria-label="Search fleet devices" value={search} maxLength={128}
          placeholder="Host, OS, device or enrollment ID" onChange={(e) => { setSearch(e.target.value); setOffset(0); }} />
        {selection && <strong>{n(selection.pilot.length)} of {n(selection.max)} selected</strong>}
        {selection && page && <button className="small" disabled={!page.next}
          onClick={() => page.next && selection.update(page.next)}>
          {page.remove ? "Deselect page" : "Select page"}
        </button>}
        {!!selection?.pilot.length && <button className="small" onClick={() => selection.update([])}>Clear all</button>}
      </div>
      {page && !page.next && <div className="muted small">This page exceeds the remaining pilot slots. Choose individual devices.</div>}
      <ErrorNote error={rows.error} />
      {rows.isPending && <div role="status">Loading fleet devices…</div>}
      {rows.data && (rows.data.devices.length ? (
        <div className="table-wrap rollout-targets">
          <table>
            <thead><tr>{selection && <th>Pilot</th>}<th>Host</th><th>OS</th><th>Last coverage</th><th>Fleet default</th></tr></thead>
            <tbody>{rows.data.devices.map((d) => {
              const checked = selection?.pilot.includes(d.id);
              return (
                <tr key={d.id}>
                  {selection && <td><input type="checkbox" aria-label={`Include ${d.hostname} ${d.id}`} checked={checked}
                    disabled={!checked && selection.pilot.length >= selection.max}
                    onChange={() => selection.update(checked ? selection.pilot.filter((id) => id !== d.id) : [...selection.pilot, d.id])} /></td>}
                  <td><Link to={`/endpoints/${enc(d.id)}`}>{d.hostname}</Link><div className="muted small mono">{short(d.id)}</div></td>
                  <td>{d.os}</td><td>{d.coverage?.replaceAll("_", " ") ?? "Unknown"}</td>
                  <td>{d.applied ? "Applied" : "Waiting"}</td>
                </tr>
              );
            })}</tbody>
          </table>
        </div>
      ) : <div className="muted">{selection || search || offset ? "No matching fleet devices." : "All fleet devices have reported the default."}</div>)}
      {rows.data && (total > 50 || offset > 0) && <div className="row wrap">
        <button disabled={offset === 0} onClick={() => setOffset(offset - 50)}>Previous</button>
        <span>{visible.length ? `${n(offset + 1)}–${n(offset + visible.length)} of ${n(total)}` : `${n(total)} remaining`}</span>
        <button disabled={offset + 50 >= total} onClick={() => setOffset(offset + 50)}>Next</button>
      </div>}
    </div>
  );
}

export function RolloutPlanner({ data, initial }: { data: Index; initial: string }) {
  const navigate = useNavigate();
  const [chosen, setChosen] = useState(initial);
  const [pilot, setPilot] = useState<string[]>([]);
  const options = data.releases.filter((r) => !r.expired && r.digest !== data.impact.fleet);
  const release = options.find((r) => r.digest === chosen);
  const staged = !!release && !!data.impact.fleet && !release.suspended;
  const devices = staged ? pilot : [];
  const preview = useQuery({
    queryKey: ["endpoint-rollouts", "preview", chosen, devices, data.impact.fleet],
    queryFn: () => api<Preview>(`${ROOT}/preview`, { body: { digest: chosen, pilot: devices } }),
    enabled: !!release && (!staged || devices.length > 0),
    retry: false,
  });

  function request(v: Preview) {
    openAction({
      title: "Request independent review",
      description: `${short(v.plan.digest)} · ${v.plan.pilot.length} pilot devices. A risk reviewer must approve before deployment.`,
      role: "operator", submit: "Request review", done: "Review requested", invalidate,
      fields: [
        { name: "ticket", label: "Change reference", required: true, placeholder: "CHG-489" },
        { name: "note", label: "Reason and expected impact", kind: "textarea", required: true, placeholder: "At least 5 characters" },
      ],
      run: async (values) => {
        const r = await api<Request>(ROOT, { body: {
          digest: v.plan.digest, pilot: v.plan.pilot, plan_digest: v.plan_digest, ticket: values.ticket, note: values.note,
        } });
        navigate(`${PAGE}?id=${enc(r.id)}`);
      },
    });
  }

  return (
    <div className="stack">
      <Card title="Plan a change" actions={<Link to={PAGE}>Close</Link>}>
        {options.length ? <div className="stack">
          <label className="field">Signed release
            <select value={release?.digest ?? ""} onChange={(e) => { setChosen(e.target.value); setPilot([]); }}>
              <option value="">Select a release</option>
              {options.map((r) => <option key={r.digest} value={r.digest}>
                {r.policy_id} · {r.suspended ? "suspend" : r.mode} · {short(r.digest)}
              </option>)}
            </select>
          </label>
          {staged && <>
            <h3>Choose pilot devices</h3>
            <p className="muted small">Only devices that follow the fleet are eligible. Every selected device must report healthy before promotion.
              {data.impact.eligible > 1 && " Leave at least one device outside the pilot."}</p>
            <Targets selection={{ pilot, update: setPilot, max: Math.min(data.max_pilot, Math.max(1, data.impact.eligible - 1)) }} />
          </>}
          <ErrorNote error={preview.error} />
          {preview.isFetching && <div role="status">Checking the release and scope…</div>}
        </div> : <Empty title="No available release"><Link to="/endpoints/policies">Upload a signed bundle</Link> to start.</Empty>}
      </Card>
      {release && preview.data && !preview.isError && <>
        <PlanPanel {...preview.data} />
        <div><button className="primary" disabled={preview.isFetching} onClick={() => request(preview.data)}>Request review</button></div>
      </>}
    </div>
  );
}
