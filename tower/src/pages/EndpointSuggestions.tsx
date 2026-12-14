import { useState } from "react";
import { Link } from "react-router";
import { useQuery } from "@tanstack/react-query";
import { api } from "../lib/api";
import { n } from "../lib/format";
import { mergeToml, SUGGESTION_KIND, type Suggestion } from "../lib/endpoints";
import { Badge, Card, Copy, Empty, ErrorNote, PageHead } from "../components/ui";

/** Policy changes and agent instructions that the fleet's activity argues for. */
export function EndpointSuggestions() {
  const [days, setDays] = useState(30);
  const q = useQuery({
    queryKey: ["endpoint-suggestions", days],
    queryFn: () => api<{ suggestions: Suggestion[]; scanned: number; complete: boolean }>(`/api/endpoints/suggestions?days=${days}`),
  });
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const list = q.data?.suggestions ?? [];
  const merged = mergeToml(list.filter((s) => picked.has(s.id) && s.toml).map((s) => s.toml!));
  const guidance = list.filter((s) => s.kind === "agent_guidance" && s.text).map((s) => `- ${s.text}`).join("\n");
  const toggle = (id: string) => setPicked((p) => (p.has(id) ? new Set([...p].filter((x) => x !== id)) : new Set([...p, id])));

  return (
    <div className="stack">
      <PageHead
        title="Policy suggestions"
        sub="What the fleet's coding-agent activity argues for: enforcing a shadow policy, relaxing rules that only interrupt, and telling agents what keeps being refused. Proposals for you; Tower changes no policy."
        crumbs={<Link to="/endpoints">Coding agents</Link>}
        actions={
          <select value={days} onChange={(e) => setDays(Number(e.target.value))}>
            {[7, 30, 90].map((d) => (
              <option key={d} value={d}>
                Last {d} days
              </option>
            ))}
          </select>
        }
      />
      <ErrorNote error={q.error} />
      {q.data && !q.data.complete && <p className="muted small">Read the {n(q.data.scanned)} most recent notable events; older ones in the window were not read.</p>}
      {list.length === 0 ? (
        <Card>
          <Empty title="Nothing to suggest">No rule is interrupting often, no shadow-mode call would have been stopped, and nothing keeps being refused.</Empty>
        </Card>
      ) : (
        list.map((s) => (
          <Card
            key={s.id}
            title={
              <span>
                <Badge tone={s.kind === "friction" ? "warn" : s.kind === "enforce_readiness" ? "primary" : "info"}>{SUGGESTION_KIND[s.kind]}</Badge> {s.title}
              </span>
            }
            actions={
              s.toml && (
                <label className="row small">
                  <input type="checkbox" checked={picked.has(s.id)} onChange={() => toggle(s.id)} /> Include
                </label>
              )
            }
          >
            <p>{s.why}</p>
            <p className="muted small">
              {n(s.evidence.events)} events · {n(s.evidence.devices)} devices{s.evidence.sessions ? ` · ${n(s.evidence.sessions)} sessions` : ""}
              {s.evidence.agents?.length ? ` · ${s.evidence.agents.join(", ")}` : ""}
            </p>
            {s.codes && s.codes.length > 0 && (
              <p className="small">
                Would have interrupted: {s.codes.map((c) => `${c.code} (${c.would_interrupt})`).join(", ")}
              </p>
            )}
            {s.toml && <pre className="json">{s.toml}</pre>}
            {s.text && <pre className="json">{s.text}</pre>}
          </Card>
        ))
      )}
      {(merged || guidance) && (
        <div className="grid two">
          {merged && (
            <Card title="Selected policy changes" actions={<Copy text={merged} label="Copy TOML" />}>
              <pre className="json">{merged}</pre>
              <p className="muted small">Merge into the endpoint policy, sign it with `ctx endpoint policy sign` and assign it in Tower.</p>
            </Card>
          )}
          {guidance && (
            <Card title="For the repositories' agent instructions" actions={<Copy text={guidance} label="Copy" />}>
              <pre className="json">{guidance}</pre>
              <p className="muted small">Add to AGENTS.md, CLAUDE.md or .cursor/rules.</p>
            </Card>
          )}
        </div>
      )}
    </div>
  );
}
