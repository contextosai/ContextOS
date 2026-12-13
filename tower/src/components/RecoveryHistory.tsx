import { useMutation } from "@tanstack/react-query";
import { download, enc } from "../lib/api";
import { time } from "../lib/format";
import type { WorkloadRecovery } from "../lib/types";
import { Badge, Card, ErrorNote, Id } from "./ui";

export function RecoveryHistory({ rows }: { rows: WorkloadRecovery[] }) {
  const evidence = useMutation({
    mutationFn: ({ row: r, linked }: { row: WorkloadRecovery; linked: boolean }) => download(
      `/api/inbox/${enc(r.source)}/${enc(r.escalation_id)}/incident-export${linked ? "/with-review" : ""}`,
      `incident-${r.escalation_id}${linked ? "-with-review" : ""}.json`, {},
    ),
  });
  if (!rows.length) return null;
  return (
    <Card title="Recent workload recoveries">
      <div className="stack">
        <div className="small muted">
          Downloads contain review notes and are recorded in Tower’s journal.
          Verify the JSON offline with <code>ctx incident-verify</code> and trusted runtime keys.
          To verify the operator’s identity, choose <strong>With Tower review</strong> and supply
          separate Tower keys and the source ID. Add <code>--require-tower-approval</code> to check
          that the runtime enforced a signed approval before release. Use <code>--require-pinned-approval</code> to
          verify that the hold required Tower from the start and trusted the signing key.
        </div>
        <ErrorNote error={evidence.error} />
        <div style={{ overflowX: "auto" }}>
          <table>
            <thead><tr><th>Released</th><th>Runtime and tenant</th><th>Run</th><th>Incident</th><th>Evidence</th></tr></thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.source + "/" + r.escalation_id} className="small">
                  <td title={r.released_at}>{time(r.released_at)}</td>
                  <td>{r.source}<div className="faint">{r.tenant_id}</div></td>
                  <td><Id value={r.run_id} /><div className="faint">{r.agent}</div></td>
                  <td><Id value={r.escalation_id} /></td>
                  <td className="nowrap">
                    {r.chain_broken ? <Badge tone="bad">Check audit chain</Badge> :
                      !r.closed ? <Badge tone="warn">Awaiting closure</Badge> :
                      <div className="row wrap">
                        {r.tower_linked && (
                          <button className="small primary" disabled={evidence.isPending}
                            aria-label={`Export with Tower review for ${r.run_id} on ${r.source}`}
                            onClick={() => evidence.mutate({ row: r, linked: true })}>
                            {evidence.isPending && evidence.variables.row.escalation_id === r.escalation_id &&
                              evidence.variables.linked ? "Verifying…" : "With Tower review"}
                          </button>
                        )}
                        <button className="small" disabled={evidence.isPending}
                          aria-label={`Export runtime evidence only for ${r.run_id} on ${r.source}`}
                          onClick={() => evidence.mutate({ row: r, linked: false })}>
                          {evidence.isPending && evidence.variables.row.escalation_id === r.escalation_id &&
                            !evidence.variables.linked ? "Verifying…" : "Runtime only"}
                        </button>
                      </div>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </Card>
  );
}
