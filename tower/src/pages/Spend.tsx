import { Link, useNavigate, useSearchParams } from "react-router";
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { api, download, enc } from "../lib/api";
import { n, pct } from "../lib/format";
import { bucketLabel, measuredShare, money, tokens, WINDOWS } from "../lib/spend";
import type { SpendGroup, SpendReport, SpendRow, SpendUsage } from "../lib/types";
import { Badge, Card, Choice, Empty, ErrorNote, HBars, Kpi, PageHead } from "../components/ui";
import { Trend } from "../components/Trend";
import { MeteringBadge } from "../components/AgentSpend";

const GROUPS: [SpendGroup, string][] = [
  ["agent", "Agents"],
  ["team", "Teams"],
  ["business_unit", "Units"],
  ["owner", "Owners"],
  ["tenant", "Tenants"],
  ["model", "Models"],
];

export function Spend() {
  const navigate = useNavigate();
  const [params, setParams] = useSearchParams();
  const rawHours = Number(params.get("hours") ?? 168);
  const hours = Number.isFinite(rawHours) && rawHours > 0 ? Math.floor(rawHours) : 168;
  const rawGroup = params.get("group") ?? "agent";
  const group: SpendGroup = GROUPS.some(([g]) => g === rawGroup) ? (rawGroup as SpendGroup) : "agent";
  const set = (key: string, value: string) => setParams((p) => ({ ...Object.fromEntries(p), [key]: value }));
  const spend = useQuery({
    queryKey: ["spend", hours, group],
    queryFn: () => api<SpendReport>(`/api/spend?hours=${enc(String(hours))}&group=${enc(group)}`),
    refetchInterval: 30_000,
  });
  const { data, error } = spend;
  const t = data?.totals;
  const share = t ? measuredShare(t) : undefined;
  const refusals = Object.entries(data?.refusals ?? {}).sort((x, y) => y[1] - x[1]);
  const series = data?.series ?? [];
  const when = (hour: number) => bucketLabel(hour, data?.bucket_hours ?? 24);
  const [exportError, setExportError] = useState<unknown>(null);
  const exportCsv = () =>
    download(`/api/spend?hours=${enc(String(hours))}&group=${enc(group)}&format=csv`, `chargeback-${group}-${hours}h.csv`).catch(setExportError);

  return (
    <div className="stack">
      <PageHead
        title="Model spend"
        sub="What agents spend on model calls, from the runtimes' budget settlements. Measured spend was settled by a metering gateway from the provider's own usage; self-reported spend was settled by the agent and charged as reserved."
        actions={
          <>
            <Choice label="Period" options={WINDOWS} value={hours} onChange={(h) => set("hours", String(h))} />
            <button onClick={exportCsv} title="This window's rows, grouped as shown, as CSV for chargeback">
              Export CSV
            </button>
          </>
        }
      />
      <ErrorNote error={error ?? exportError} />
      <div className="grid kpis">
        <Kpi label="Spend" value={money(t?.cost_units)} hint={`${n(t?.calls)} model calls`} plane="action" />
        <Kpi label="Tokens" value={tokens(t?.tokens)} hint={`${tokens(t?.verified_tokens)} measured`} plane="intelligence" />
        <Kpi
          label="Measured"
          value={pct(share)}
          hint={`${tokens(t?.self_reported_tokens)} tokens self-reported`}
          plane="trust"
          alert={share !== undefined && share < 0.5}
          to="/findings"
        />
        <Kpi
          label="Uncovered"
          value={money(t?.uncovered_cost_units)}
          hint={`${tokens(t?.uncovered_tokens)} tokens past the budget`}
          plane="decision"
          alert={(t?.uncovered_tokens ?? 0) + (t?.uncovered_cost_units ?? 0) > 0}
          to="/findings"
        />
        <Kpi label="Refused" value={n(t?.refused)} hint="reservations the budget refused" plane="decision" alert={(t?.refused ?? 0) > 0} />
        <Kpi label="Awaiting settlement" value={n(t?.unsettled_claims)} hint="metered calls still reserved" plane="action" />
      </div>
      <div className="grid two">
        <Card title="Over time">
          {series.length === 0 ? (
            <Empty of={spend} title="No model spend in this window" />
          ) : (
            <div className="stack">
              <div>
                <h3>Spend</h3>
                <Trend what="Spend" points={series.map((p) => ({ when: when(p.hour), value: p.cost_units }))} plane="action" format={money} />
              </div>
              <div>
                <h3>Tokens</h3>
                <Trend what="Tokens" points={series.map((p) => ({ when: when(p.hour), value: p.tokens }))} plane="intelligence" format={tokens} />
              </div>
            </div>
          )}
        </Card>
        <Card title="Budget refusals by reason">
          {refusals.length ? <HBars rows={refusals} plane="decision" /> : <Empty of={spend} title="No reservation was refused" />}
        </Card>
      </div>
      <div className="row wrap">
        <Choice label="Group by" options={GROUPS} value={group} onChange={(g) => set("group", g)} />
        {data && data.total_rows > data.rows.length && (
          <span className="small faint">
            top {n(data.rows.length)} of {n(data.total_rows)}
          </span>
        )}
      </div>
      <Card flush>
        {!data || data.rows.length === 0 ? (
          <Empty of={spend} title="No model spend in this window">Spend appears once runs reserve and settle model calls.</Empty>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>{GROUPS.find(([g]) => g === group)?.[1].replace(/s$/, "")}</th>
                  {group !== "agent" && <th>Agents</th>}
                  <th className="num">Spend</th>
                  <th className="num">Tokens</th>
                  <th className="num">Calls</th>
                  <th>Metering</th>
                  {group !== "model" && <th className="num">Uncovered</th>}
                  {group !== "model" && <th className="num">Refused</th>}
                </tr>
              </thead>
              <tbody>
                {data.rows.map((r) => (
                  <Row key={r.key} row={r} group={group} onOpen={() => group === "agent" && navigate(`/agents/${encodeURIComponent(r.key)}`)} />
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}

function Row({ row, group, onOpen }: { row: SpendRow; group: SpendGroup; onOpen: () => void }) {
  const u = row.usage;
  const full = "uncovered_tokens" in u ? (u as SpendUsage) : undefined;
  return (
    <tr className={group === "agent" ? "link" : ""} onClick={onOpen}>
      <td>
        {group === "agent" ? (
          <Link className="mono" to={`/agents/${encodeURIComponent(row.key)}`} onClick={(e) => e.stopPropagation()}>
            {row.key}
          </Link>
        ) : (
          <div className="mono">{row.key}</div>
        )}
        {group === "agent" && (
          <div className="small muted">
            {row.owner ? `${row.owner} · ${row.team}` : row.team}
            {row.models?.length ? ` · ${row.models.join(", ")}` : ""}
          </div>
        )}
      </td>
      {group !== "agent" && <td className="num">{n(row.agents)}</td>}
      <td className="num">{money(u.cost_units)}</td>
      <td className="num">{tokens(u.tokens)}</td>
      <td className="num">{n(u.calls)}</td>
      <td>
        <MeteringBadge usage={u} />
      </td>
      {full && <td className="num">{full.uncovered_tokens ? <Badge tone="bad">{tokens(full.uncovered_tokens)}</Badge> : "—"}</td>}
      {full && <td className="num">{full.refused ? n(full.refused) : "—"}</td>}
    </tr>
  );
}
