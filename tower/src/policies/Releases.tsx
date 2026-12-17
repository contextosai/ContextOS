import { Link } from "react-router";
import { api, enc } from "../lib/api";
import { ago, n, short, time } from "../lib/format";
import { type Release, STATE_LABEL, acknowledgement, deviceList, target } from "../lib/endpointPolicies";
import { openAction } from "../components/actions";
import { Badge, Card, Empty } from "../components/ui";
import { invalidations as invalidate } from "./studio";

export interface ReleaseList {
  releases: Release[];
  fleet: string | null;
  require_rollout: boolean;
  open_rollout: string | null;
}

function stateTone(r: Release): "ok" | "warn" | "bad" | "" {
  if (r.expired || r.suspended) return "bad";
  if (r.state === "published" || r.state === "published_to_devices") return r.acknowledged < r.assigned ? "warn" : "ok";
  return "";
}

export function Releases({ releases, operator }: { releases: ReleaseList; operator: boolean }) {
  const publish = (r: Release, toDevices: boolean) =>
    openAction({
      title: toDevices ? `Assign ${r.policy_id ?? "release"} to devices` : `Publish ${r.policy_id ?? "release"} to the fleet`,
      description: toDevices
        ? "These devices get this release instead of the fleet's until they are returned to the fleet policy."
        : "Every device without a release of its own gets this one at its next report.",
      role: "operator",
      submit: "Publish",
      danger: !toDevices,
      confirm: toDevices ? undefined : r.policy_id || r.digest,
      fields: [
        ...(toDevices
          ? [{ name: "devices", label: "Device ids", kind: "textarea" as const, required: true, placeholder: "dev_… one per line" }]
          : []),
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

  const rows = releases.releases;
  const direct = !releases.require_rollout && !releases.open_rollout;
  return (
    <div className="stack">
      {operator && direct && rows.some((r) => r.devices > 0) && (
        <button className="right" onClick={followFleet}>
          Return devices to fleet
        </button>
      )}
      <Card title={`Releases (${n(rows.length)})`} flush>
        {rows.length === 0 ? (
          <Empty title="No signed release">Download a draft for signing, then upload the signed bundle.</Empty>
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
                  {operator && <th>Actions</th>}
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
                      {r.devices > 0 && <div className="muted small">{n(r.devices)} direct assignments</div>}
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
                          {!r.fleet && !r.expired && !releases.open_rollout && (
                            <Link to={`/endpoints/rollouts?release=${enc(r.digest)}`}>Plan rollout</Link>
                          )}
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
    </div>
  );
}
