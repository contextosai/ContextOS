import { useState } from "react";
import { Link } from "react-router";
import { useQuery } from "@tanstack/react-query";
import { api } from "../lib/api";
import { n } from "../lib/format";
import { attention, type Inventory, runs, skillSource } from "../lib/endpointInventory";
import { Badge, Card, Empty, ErrorNote, Kpi, PageHead } from "../components/ui";

/** Which MCP servers coding agents across the fleet are configured with, and which
 *  differ between machines or drifted from what a person pinned. */
export function EndpointInventory() {
  const view = useQuery({ queryKey: ["endpoint-inventory"], queryFn: () => api<Inventory>("/api/endpoints/inventory"), refetchInterval: 60_000 });
  const [text, setText] = useState("");
  const [agent, setAgent] = useState("all");
  const all = view.data?.servers ?? [];
  const agents = [...new Set(all.map((s) => s.agent))];
  const q = text.trim().toLowerCase();
  const rows = all.filter(
    (s) => (agent === "all" || s.agent === agent) && (!q || `${s.name} ${runs(s)} ${s.hosts.join(" ")}`.toLowerCase().includes(q)),
  );
  const flagged = all.filter((s) => attention(s).length > 0).length;

  return (
    <div className="stack">
      <PageHead
        title="AI inventory"
        sub="The coding agents on each device, the MCP servers they are configured with, and the plugins and skills that extend them, from each device's latest report. Arguments, environment, headers, paths and skill text are never sent."
        crumbs={<Link to="/endpoints">Coding agents</Link>}
      />
      <ErrorNote error={view.error} />
      <div className="grid kpis">
        <Kpi label="MCP servers" value={n(view.data && all.length)} plane="action" />
        <Kpi label="Devices with servers" value={`${n(view.data?.devices_with_servers)} of ${n(view.data?.devices_reporting)}`} plane="action" />
        <Kpi label="Differ or drifted" value={n(view.data && flagged)} plane="decision" alert={flagged > 0} />
        <Kpi label="Plugins" value={n(view.data?.plugins.length)} plane="action" />
        <Kpi label="Skills" value={n(view.data?.skills.length)} plane="action" />
      </div>
      <Card title="Agents" flush>
        {(view.data?.agents ?? []).length === 0 ? (
          <Empty of={view} title="No agent reported">Devices list their coding agents with each report.</Empty>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Agent</th>
                  <th>Devices</th>
                  <th>Coverage</th>
                </tr>
              </thead>
              <tbody>
                {(view.data?.agents ?? []).map((a) => (
                  <tr key={a.agent}>
                    <td>{a.agent}</td>
                    <td>{n(a.devices)}</td>
                    <td className="small">
                      {Object.entries(a.statuses)
                        .map(([s, c]) => `${c} ${s.replace(/_/g, " ")}`)
                        .join(" · ")}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      <Card
        title={`Servers (${n(view.data && rows.length)})`}
        actions={
          <div className="row wrap">
            <input aria-label="Search inventory" placeholder="Name, package, host…" value={text} onChange={(e) => setText(e.target.value)} />
            <select aria-label="Coding agent" value={agent} onChange={(e) => setAgent(e.target.value)}>
              <option value="all">Every agent</option>
              {agents.map((a) => (
                <option key={a}>{a}</option>
              ))}
            </select>
          </div>
        }
        flush
      >
        {rows.length === 0 ? (
          <Empty of={view} title={all.length ? "No server matches" : "No MCP server reported"}>
            {all.length ? "Change the filters." : "Devices list their agents' MCP servers with each report."}
          </Empty>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Server</th>
                  <th>Runs</th>
                  <th>Devices</th>
                  <th>Pins</th>
                  <th>Needs a look</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((s) => (
                  <tr key={`${s.agent}/${s.name}`}>
                    <td>
                      {s.name}
                      <div className="muted small">
                        {s.agent} · {s.scopes.join(", ")}
                      </div>
                    </td>
                    <td className="mono small">{runs(s)}</td>
                    <td>
                      {n(s.devices)}
                      <div className="muted small">{s.hosts.join(", ")}</div>
                    </td>
                    <td className="small">
                      {Object.entries(s.pins)
                        .map(([k, v]) => `${v} ${k}`)
                        .join(" · ")}
                    </td>
                    <td>
                      {attention(s).map((a) => (
                        <Badge key={a} tone="warn">
                          {a}
                        </Badge>
                      ))}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      <div className="grid two">
        <Card title={`Plugins (${n(view.data?.plugins.length)})`} flush>
          {(view.data?.plugins ?? []).length === 0 ? (
            <Empty of={view} title="No plugin installed">Claude Code plugins appear here once devices report them.</Empty>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Plugin</th>
                    <th>Devices</th>
                    <th>Versions</th>
                  </tr>
                </thead>
                <tbody>
                  {(view.data?.plugins ?? []).map((p) => (
                    <tr key={`${p.agent}/${p.name}`}>
                      <td>
                        {p.name}
                        <div className="muted small">
                          {p.agent}
                          {p.marketplaces.length > 0 && ` · ${p.marketplaces.join(", ")}`}
                        </div>
                      </td>
                      <td>
                        {n(p.devices)} <span className="muted small">({n(p.enabled)} enabled)</span>
                      </td>
                      <td className="mono small">{p.versions.join(", ") || "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
        <Card title={`Skills (${n(view.data?.skills.length)})`} flush>
          {(view.data?.skills ?? []).length === 0 ? (
            <Empty of={view} title="No skill found">Claude Code and Codex skills appear here once devices report them.</Empty>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Skill</th>
                    <th>From</th>
                    <th>Devices</th>
                  </tr>
                </thead>
                <tbody>
                  {(view.data?.skills ?? []).map((s) => (
                    <tr key={`${s.agent}/${s.name}/${s.source}`}>
                      <td>
                        {s.name}
                        <div className="muted small">{s.agent}</div>
                      </td>
                      <td className="small">{skillSource(s.source)}</td>
                      <td>{n(s.devices)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}
