import { useState } from "react";
import { Link } from "react-router";
import { useQuery } from "@tanstack/react-query";
import { api } from "../lib/api";
import { ago, n } from "../lib/format";
import { filterPeople, signsIn, type Users as UsersView } from "../lib/users";
import { Badge, Card, Empty, ErrorNote, Kpi, PageHead } from "../components/ui";

/** Who can use Tower and with which roles, and whose coding-agent devices are whose.
 *  Roles are granted by API keys and identity-provider groups, so this page shows
 *  them rather than editing them. */
export function Users() {
  const view = useQuery({ queryKey: ["users"], queryFn: () => api<UsersView>("/api/users"), refetchInterval: 60_000 });
  const [role, setRole] = useState("all");
  const [text, setText] = useState("");
  const data = view.data;
  const people = filterPeople(data?.people ?? [], role, text);

  return (
    <div className="stack">
      <PageHead
        title="Users and roles"
        sub="Who can use Tower, with which roles, and whose coding-agent devices are whose. Roles come from API keys in Tower's configuration and from identity-provider groups: change them there."
      />
      <ErrorNote error={view.error} />
      <div className="grid kpis">
        <Kpi label="People" value={n(data?.people.length)} plane="trust" />
        <Kpi label="Admins" value={n(data?.people.filter((p) => p.roles.includes("admin")).length)} plane="decision" />
        <Kpi label="Device users" value={n(data?.device_users.filter((u) => u.user).length)} plane="action" />
      </div>
      <Card title="Roles" flush>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Role</th>
                <th>Grants</th>
                <th>People</th>
              </tr>
            </thead>
            <tbody>
              {(data?.roles ?? []).map((r) => (
                <tr key={r.role}>
                  <td>
                    <Badge>{r.role}</Badge>
                  </td>
                  <td className="small">{r.grants}</td>
                  <td>
                    <button className="small" onClick={() => setRole(r.role)}>
                      {n(r.people)}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
      <Card
        title={`People (${n(data && people.length)})`}
        actions={
          <div className="row wrap">
            <input aria-label="Search people" placeholder="Name or team…" value={text} onChange={(e) => setText(e.target.value)} />
            <select aria-label="Role" value={role} onChange={(e) => setRole(e.target.value)}>
              <option value="all">Every role</option>
              {(data?.roles ?? []).map((r) => (
                <option key={r.role}>{r.role}</option>
              ))}
            </select>
          </div>
        }
        flush
      >
        {people.length === 0 ? (
          <Empty of={view} title="No one matches">People appear here from API keys and once they sign in.</Empty>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Person</th>
                  <th>Roles</th>
                  <th>Teams</th>
                  <th>Signs in with</th>
                  <th>Last seen</th>
                </tr>
              </thead>
              <tbody>
                {people.map((p) => (
                  <tr key={p.principal_id}>
                    <td className="mono small">{p.principal_id}</td>
                    <td>
                      {p.roles.map((r) => (
                        <Badge key={r} tone={r === "admin" ? "warn" : ""}>
                          {r}
                        </Badge>
                      ))}
                    </td>
                    <td className="small">{p.teams.join(", ") || "—"}</td>
                    <td className="small">{signsIn(p)}</td>
                    <td className="small">{p.last_seen ? ago(p.last_seen * 1000) : "not since Tower started"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      {data?.sso && (
        <Card title="Identity-provider groups" flush>
          {data.sso_groups.length === 0 ? (
            <Empty title="No group mapped">Map groups to roles with [[sso.groups]].</Empty>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Group</th>
                    <th>Roles</th>
                    <th>Teams</th>
                  </tr>
                </thead>
                <tbody>
                  {data.sso_groups.map((g) => (
                    <tr key={g.group}>
                      <td className="mono small">{g.group}</td>
                      <td>{g.roles.join(", ")}</td>
                      <td className="small">{g.teams.join(", ") || "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      )}
      <Card title="Coding-agent devices by user" flush>
        {(data?.device_users ?? []).length === 0 ? (
          <Empty of={view} title="No device enrolled">Devices record the operating-system user who enrolled them.</Empty>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>User</th>
                  <th>Devices</th>
                </tr>
              </thead>
              <tbody>
                {(data?.device_users ?? []).map((u) => (
                  <tr key={u.user ?? ""}>
                    <td className="mono small">{u.user ?? <span className="muted">not recorded</span>}</td>
                    <td className="small">
                      {u.devices.map((d, i) => (
                        <span key={d.id}>
                          {i > 0 && ", "}
                          <Link to={`/endpoints/${d.id}`}>{d.hostname}</Link>
                          {d.revoked && " (revoked)"}
                        </span>
                      ))}
                    </td>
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
