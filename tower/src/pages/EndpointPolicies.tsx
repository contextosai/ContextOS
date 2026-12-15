import { useState } from "react";
import { Link } from "react-router";
import { useQuery } from "@tanstack/react-query";
import { api, can, enc, useMe } from "../lib/api";
import { ago, n, short, time } from "../lib/format";
import {
  type Draft,
  type Release,
  STATE_LABEL,
  acknowledgement,
  deviceList,
  lineDiff,
  target,
} from "../lib/endpointPolicies";
import { openAction } from "../components/actions";
import { Badge, Card, Empty, ErrorNote, PageHead } from "../components/ui";

const invalidate = [["endpoint-policies"], ["endpoint-drafts"], ["endpoints"], ["endpoint-rollouts"]];

function stateTone(r: Release): "ok" | "warn" | "bad" | "" {
  if (r.expired || r.suspended) return "bad";
  if (r.state === "published" || r.state === "published_to_devices") return r.acknowledged < r.assigned ? "warn" : "ok";
  return "";
}

/** Coding-agent policy from draft to the devices that applied it: drafts are
 *  versioned text, releases are bundles signed outside Tower, and publishing
 *  assigns one to the fleet or to chosen devices. */
export function EndpointPolicies() {
  const me = useMe().data;
  const operator = can(me, "operator");
  const drafts = useQuery({ queryKey: ["endpoint-drafts"], queryFn: () => api<{ drafts: Draft[] }>("/api/endpoints/policy-drafts") });
  const releases = useQuery({
    queryKey: ["endpoint-policies"],
    queryFn: () => api<{ releases: Release[]; fleet: string | null; require_rollout: boolean; open_rollout: string | null }>("/api/endpoints/policies"),
    refetchInterval: 30_000,
  });
  const [open, setOpen] = useState<string | null>(null);
  const list = drafts.data?.drafts ?? [];
  const draft = list.find((d) => d.name === open) ?? list[0];

  const saveDraft = (name?: string, text?: string) =>
    openAction({
      title: name ? `New version of ${name}` : "New policy draft",
      description: "Tower checks the text parses as an endpoint policy and keeps every version. It does not sign: someone holding a policy key signs the draft with `ctx endpoint policy sign` and uploads the bundle.",
      role: "operator",
      submit: "Save version",
      wide: true,
      fields: [
        { name: "name", label: "Draft name", required: true, initial: name ?? "", placeholder: "developers" },
        { name: "text", label: "Policy (TOML)", kind: "textarea", required: true, initial: text ?? 'id = "developers"\nmode = "shadow"\n' },
        { name: "note", label: "What changed", placeholder: "Signed into Tower's journal" },
      ],
      run: (v) => api("/api/endpoints/policy-drafts", { body: { name: v.name, text: v.text, note: v.note ?? "" } }),
      done: "Draft saved",
      invalidate,
    });

  const upload = () =>
    openAction({
      title: "Upload a signed bundle",
      description: "Paste the output of `ctx endpoint policy sign`. Tower verifies it under [endpoints] policy_keys and keeps it as a release; nothing is published yet.",
      role: "operator",
      submit: "Upload",
      wide: true,
      fields: [{ name: "bundle", label: "Signed bundle (JSON)", kind: "json", required: true }],
      run: (v) => api("/api/endpoints/policies", { body: v.bundle }),
      done: "Release uploaded",
      invalidate,
    });

  const publish = (r: Release, toDevices: boolean) =>
    openAction({
      title: toDevices ? `Assign ${r.policy_id ?? "release"} to devices` : `Publish ${r.policy_id ?? "release"} to the fleet`,
      description: toDevices
        ? "These devices get this release instead of the fleet's until they are returned to the fleet policy."
        : "Every device without a release of its own gets this one at its next report.",
      role: "operator",
      submit: "Publish",
      danger: !toDevices,
      confirm: toDevices ? undefined : r.policy_id ?? undefined,
      fields: [
        ...(toDevices ? [{ name: "devices", label: "Device ids", kind: "textarea" as const, required: true, placeholder: "dev_… one per line" }] : []),
        { name: "note", label: "Why", required: true, placeholder: "At least 5 characters; signed into Tower's journal" },
      ],
      run: (v) =>
        api(`/api/endpoints/policies/${enc(r.digest)}/publish`, {
          body: toDevices ? { devices: deviceList(String(v.devices)), note: v.note } : { note: v.note },
        }),
      done: "Published",
      invalidate,
    });

  const followFleet = () =>
    openAction({
      title: "Return devices to the fleet policy",
      role: "operator",
      submit: "Return",
      fields: [
        { name: "devices", label: "Device ids", kind: "textarea", required: true },
        { name: "note", label: "Why", required: true },
      ],
      run: (v) => api("/api/endpoints/policies/follow-fleet", { body: { devices: deviceList(String(v.devices)), note: v.note } }),
      invalidate,
    });

  const rows = releases.data?.releases ?? [];
  const direct = releases.data && !releases.data.require_rollout && !releases.data.open_rollout;
  return (
    <div className="stack">
      <PageHead
        title="Coding-agent policy"
        sub="Drafts, signed releases, and which devices have applied what. Tower never signs a policy."
        crumbs={<><Link to="/endpoints">Coding agents</Link> · <Link to="/endpoints/rollouts">Policy rollouts</Link></>}
        actions={
          operator && (
            <div className="row wrap">
              <button onClick={() => saveDraft()}>New draft</button>
              <button onClick={upload}>Upload signed bundle</button>
              {direct && <button onClick={followFleet}>Return devices to fleet</button>}
            </div>
          )
        }
      />
      <ErrorNote error={drafts.error ?? releases.error} />
      {(releases.data?.require_rollout || releases.data?.open_rollout) && (
        <div className="row wrap">
          <Badge tone="info">{releases.data.open_rollout ? "Change in progress" : "Review required"}</Badge>
          <Link to="/endpoints/rollouts">Open policy rollouts →</Link>
        </div>
      )}
      <Card title={`Releases (${n(rows.length)})`} flush>
        {rows.length === 0 ? (
          <Empty title="No signed release">Sign a draft with `ctx endpoint policy sign` and upload the bundle.</Empty>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Policy</th>
                  <th>State</th>
                  <th>Applied</th>
                  <th>Signed</th>
                  <th>History</th>
                  {operator && <th />}
                </tr>
              </thead>
              <tbody>
                {rows.map((r) => (
                  <tr key={r.digest}>
                    <td>
                      {r.policy_id ?? "—"} {r.mode === "shadow" && <Badge tone="warn">shadow</Badge>}
                      <div className="muted mono small">{short(r.digest)}</div>
                    </td>
                    <td>
                      <Badge tone={stateTone(r)}>{STATE_LABEL[r.state]}</Badge>
                      {r.expired && <Badge tone="bad">expired</Badge>}
                      {r.suspended && <Badge tone="bad">kill switch</Badge>}
                      {r.devices > 0 && <div className="muted small">{n(r.devices)} device(s) of its own</div>}
                    </td>
                    <td>{acknowledgement(r)}</td>
                    <td className="small">
                      {r.issuer} · {r.kid}
                      <div className="muted">valid until {time(new Date(r.valid_until * 1000).toISOString())}</div>
                    </td>
                    <td className="small">
                      {r.publications.length === 0
                        ? "—"
                        : r.publications.map((p) => (
                            <div key={p.at}>
                              {ago(p.at)}: to {target(p)} by {p.by}, “{p.note}”
                            </div>
                          ))}
                    </td>
                    {operator && (
                      <td>
                        <div className="row wrap">
                          {!r.fleet && !r.expired && !releases.data?.open_rollout &&
                            <Link to={`/endpoints/rollouts?release=${enc(r.digest)}`}>Plan rollout</Link>}
                          {direct && !r.fleet && !r.expired && <button onClick={() => publish(r, false)}>Publish to fleet</button>}
                          {direct && !r.expired && <button onClick={() => publish(r, true)}>Assign to devices</button>}
                        </div>
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      <Card
        title="Drafts"
        actions={
          list.length > 1 && (
            <select value={draft?.name} onChange={(e) => setOpen(e.target.value)}>
              {list.map((d) => (
                <option key={d.name}>{d.name}</option>
              ))}
            </select>
          )
        }
      >
        {!draft ? (
          <Empty title="No draft">Write a policy as a draft so others can review it before it is signed.</Empty>
        ) : (
          <div className="stack">
            {draft.versions.map((v, i) => {
              const before = draft.versions[i + 1];
              return (
                <div key={v.version}>
                  <div className="row">
                    <strong>
                      {draft.name} v{v.version}
                    </strong>
                    <span className="muted small">
                      {ago(v.at)} by {v.by}
                      {v.note ? `: ${v.note}` : ""}
                    </span>
                    {v.signed_as.length > 0 ? <Badge tone="ok">signed</Badge> : <Badge>not signed</Badge>}
                    {operator && i === 0 && <button onClick={() => saveDraft(draft.name, v.text)}>Edit</button>}
                  </div>
                  <div className="muted mono small">policy digest {short(v.policy_digest)}</div>
                  <div className="code">
                    {(before ? lineDiff(before.text, v.text) : v.text.split("\n").map((text) => ({ op: " " as const, text }))).map((l, k) => (
                      <div key={k} className={l.op === "+" ? "diff-add" : l.op === "-" ? "diff-del" : undefined}>
                        {l.op} {l.text}
                      </div>
                    ))}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </Card>
    </div>
  );
}
