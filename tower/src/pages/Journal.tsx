import { useInfiniteQuery } from "@tanstack/react-query";
import { api } from "../lib/api";
import { ago, n } from "../lib/format";
import { olderPage, pagePath, type JournalPage, type Older } from "../lib/journal";
import { RolloutLink } from "../components/RolloutWork";
import { Card, Digest, Empty, ErrorNote, JsonView, PageHead } from "../components/ui";

type Entry = JournalPage["entries"][number];

function summary(e: Entry): string {
  const p = e.payload;
  const by = (p.by ?? (p.review as Record<string, unknown> | undefined)?.reviewed_by ?? (p.declaration as Record<string, unknown> | undefined)?.declared_by ?? (p.guardrail as Record<string, unknown> | undefined)?.created_by ?? (p.waiver as Record<string, unknown> | undefined)?.requested_by) as string | undefined;
  const subject = (p.agent ?? p.id ?? p.target ?? p.job ?? "") as string;
  return [by, e.kind.replace(/_/g, " "), subject].filter(Boolean).join(" · ");
}

export function Journal() {
  const journal = useInfiniteQuery({
    queryKey: ["journal"],
    queryFn: ({ pageParam }) => api<JournalPage>(pagePath(pageParam)),
    initialPageParam: null as Older | null,
    getNextPageParam: olderPage,
    refetchInterval: 15_000,
  });
  const { data, error } = journal;
  const pages = data?.pages ?? [];
  const entries = pages.flatMap((p) => [...p.entries].reverse());
  const archived = pages[0]?.trimmed_through ?? 0;
  return (
    <div className="stack">
      <PageHead
        title="Journal"
        sub="Every governance decision made in Tower (declarations, reviews, guardrails, waivers, fleet kill-switch use, evidence access and every use of AI) in a signed hash chain. Export it and verify it with ctx audit-verify against /api/journal/keys."
      />
      <ErrorNote error={error} />
      <Card flush>
        {entries.length === 0 ? (
          <Empty of={journal} title="No governance actions yet" />
        ) : (
          <table>
            <tbody>
              {entries.map((e) => (
                <tr key={e.sequence}>
                  <td className="mono small">#{e.sequence}</td>
                  <td className="small muted nowrap">{ago(e.emitted_at)}</td>
                  <td>
                    <div>{summary(e)}</div>
                    {e.kind.startsWith("endpoint_rollout_") && typeof e.payload.rollout_id === "string" &&
                      <RolloutLink id={e.payload.rollout_id} ticket={String(e.payload.ticket ?? e.payload.rollout_id)} />}
                    <details>
                      <summary className="small faint">payload</summary>
                      <JsonView value={e.payload} />
                    </details>
                  </td>
                  <td>
                    <Digest value={e.record_hash} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
      {entries.length > 0 && (
        <div className="row wrap" role="status">
          <span className="small muted">
            {journal.hasNextPage ? `The newest ${n(entries.length)} of ${n(pages[0]!.head - archived)} entries` : `All ${n(entries.length)} entries`}
            {archived > 0 && `. Entries up to #${n(archived)} are in the journal archive`}
          </span>
          {journal.hasNextPage && (
            <button disabled={journal.isFetchingNextPage} onClick={() => void journal.fetchNextPage()}>
              {journal.isFetchingNextPage ? "Loading…" : "Show older entries"}
            </button>
          )}
        </div>
      )}
    </div>
  );
}
