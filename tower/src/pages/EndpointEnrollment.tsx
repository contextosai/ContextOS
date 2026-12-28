import { useState } from "react";
import { Link } from "react-router";
import { useQuery } from "@tanstack/react-query";
import { api, can, enc, useMe } from "../lib/api";
import { ago, n, short, time } from "../lib/format";
import { type Enrollment, type Issued, INSTALLABLE, type Release } from "../lib/endpointPolicies";
import { openAction } from "../components/actions";
import { Badge, Card, Copy, Empty, ErrorNote, PageHead } from "../components/ui";

const invalidate = [["endpoint-enrollments"], ["endpoints"]];

const TONE: Record<Enrollment["state"], "ok" | "warn" | "bad" | ""> = { open: "ok", used: "", expired: "warn", revoked: "bad" };

/** Enrollment tokens as rollout profiles: who each is for, how many devices it
 *  enrolled of how many it may, which release they get, and an installer. */
export function EndpointEnrollment() {
  const me = useMe().data;
  const operator = can(me, "operator");
  const tokens = useQuery({ queryKey: ["endpoint-enrollments"], queryFn: () => api<{ enrollments: Enrollment[] }>("/api/endpoints/enrollments") });
  const releases = useQuery({
    queryKey: ["endpoint-policies"],
    queryFn: () => api<{ releases: Release[]; require_rollout: boolean; open_rollout: string | null }>("/api/endpoints/policies"),
    refetchInterval: 15_000,
  });
  const [issued, setIssued] = useState<Issued | null>(null);
  const fleetOnly = releases.data?.require_rollout || releases.data?.open_rollout;
  const usable = fleetOnly ? [] : (releases.data?.releases ?? []).filter((r) => !r.expired);
  const rows = tokens.data?.enrollments ?? [];

  const issue = () =>
    openAction({
      title: "Issue an enrollment token",
      description: "The token and its installer are shown once; Tower keeps only a hash.",
      role: "operator",
      submit: "Issue",
      fields: [
        { name: "note", label: "Who it is for", required: true, placeholder: "Platform team laptops" },
        { name: "uses", label: "Devices it may enroll", kind: "number", initial: 1, min: 1, max: 1000 },
        { name: "hours", label: "Valid for (hours)", kind: "number", initial: 24, min: 1, max: 720 },
        ...INSTALLABLE.map((a) => ({ name: `agent:${a}`, label: `Hook ${a}`, kind: "checkbox" as const, initial: a === "claude-code" })),
        {
          name: "release",
          label: "Release its devices get",
          help: fleetOnly ? "Rollout review is in effect. All new devices follow the fleet." : undefined,
          kind: "select",
          initial: "",
          options: [["", "The fleet's policy"], ...usable.map((r): [string, string] => [r.digest, `${r.policy_id ?? "release"} · ${short(r.digest)}`])],
        },
      ],
      run: async (v) => {
        const agents = INSTALLABLE.filter((a) => v[`agent:${a}`] === true);
        const body = { note: v.note, uses: v.uses || 1, hours: v.hours || 24, agents, release: v.release || undefined, tower_url: window.location.origin };
        setIssued(await api<Issued>("/api/endpoints/enrollments", { body }));
      },
      done: "Token issued: copy the installer now",
      invalidate,
    });

  const revoke = (e: Enrollment) =>
    openAction({
      title: `Revoke the token for ${e.note}`,
      description: "It enrolls no further device. Devices it already enrolled stay enrolled.",
      role: "operator",
      submit: "Revoke",
      danger: true,
      fields: [{ name: "reason", label: "Why", required: true }],
      run: (v) => api(`/api/endpoints/enrollments/${enc(e.id)}/revoke`, { body: { reason: v.reason } }),
      invalidate,
    });

  return (
    <div className="stack">
      <PageHead
        title="Enrollment"
        sub="Tokens that enroll developer machines, what each enrolled, and the installer to run on them."
        crumbs={<Link to="/endpoints">Coding agents</Link>}
        actions={operator && <button onClick={issue}>Issue token</button>}
      />
      <ErrorNote error={tokens.error} />
      {issued && (
        <Card title="Installer (shown once)" actions={<Copy text={issued.installer} />}>
          <p className="muted small">
            Run it on each machine, or hand it to your device management. It holds the token: it enrolls up to {n(issued.uses)} device(s) until {time(issued.expires_at)}.
          </p>
          <div className="code">
            {issued.installer.split("\n").map((l, i) => (
              <div key={i}>{l}</div>
            ))}
          </div>
          <button className="ghost small" onClick={() => setIssued(null)}>
            Done
          </button>
        </Card>
      )}
      <Card title={`Tokens (${n(tokens.data && rows.length)})`} flush>
        {rows.length === 0 ? (
          <Empty of={tokens} title="No token issued">Issue one to enroll the first developer machines.</Empty>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>For</th>
                  <th>State</th>
                  <th>Enrolled</th>
                  <th>Release</th>
                  <th>Agents</th>
                  <th>Expires</th>
                  {operator && <th />}
                </tr>
              </thead>
              <tbody>
                {rows.map((e) => (
                  <tr key={e.id}>
                    <td>
                      {e.note}
                      <div className="muted small">
                        {e.issued_by} · {ago(e.issued_at)}
                      </div>
                    </td>
                    <td>
                      <Badge tone={TONE[e.state]}>{e.state}</Badge>
                      {e.revoked && <div className="muted small">{e.revoked.reason}</div>}
                    </td>
                    <td>
                      {n(e.enrolled)} of {n(e.uses)}
                      {e.revoked_devices > 0 && <div className="muted small">{n(e.revoked_devices)} since revoked</div>}
                    </td>
                    <td className="mono small">{e.release ? short(e.release) : "fleet"}</td>
                    <td className="small">{(e.agents ?? ["claude-code"]).join(", ")}</td>
                    <td className="small">{time(e.expires_at)}</td>
                    {operator && <td>{e.state === "open" && <button onClick={() => revoke(e)}>Revoke</button>}</td>}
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
