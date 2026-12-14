import { useState } from "react";
import { Link } from "react-router";
import { useQuery } from "@tanstack/react-query";
import { api } from "../lib/api";
import { n } from "../lib/format";
import { attention, type Inventory, runs } from "../lib/endpointInventory";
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
        sub="MCP servers coding agents are configured with, from each device's latest report. Arguments, environment, headers and project paths are never sent."
        crumbs={<Link to="/endpoints">Coding agents</Link>}
      />
      <ErrorNote error={view.error} />
      <div className="grid kpis">
        <Kpi label="MCP servers" value={n(all.length)} plane="action" />
        <Kpi label="Devices with servers" value={`${n(view.data?.devices_with_servers)} of ${n(view.data?.devices_reporting)}`} plane="action" />
        <Kpi label="Differ or drifted" value={n(flagged)} plane="decision" alert={flagged > 0} />
      </div>
      <Card
        title={`Servers (${n(rows.length)})`}
        actions={
          <div className="row">
            <input placeholder="Name, package, host…" value={text} onChange={(e) => setText(e.target.value)} />
            <select value={agent} onChange={(e) => setAgent(e.target.value)}>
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
          <Empty title={all.length ? "No server matches" : "No MCP server reported"}>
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
    </div>
  );
}
