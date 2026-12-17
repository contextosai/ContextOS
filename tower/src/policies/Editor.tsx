import { useEffect, useRef, useState } from "react";
import { useMutation } from "@tanstack/react-query";
import { Icon } from "../components/Icon";
import { Badge, Card, ErrorNote } from "../components/ui";
import { assist, preview, readable, type Control, type Edit, type Preview } from "./studio";
import { Impact, Source } from "./Review";

const sections = [
  ["Policy settings", ["mode", "profile", "privacy", "approvals"]],
  ["Source control", ["git"]],
  ["Data protection", ["network", "files", "secrets"]],
  ["Tool servers", ["mcp"]],
  ["Commands and infrastructure", ["rules"]],
] as const;

const exampleIntents = [
  "Block pushes to protected branches and require approval to publish packages.",
  "Block credential reads and prevent secrets from being written to files.",
  "Deny unpinned MCP servers and ask for approval before opening remote shells.",
];

function Controls({ controls, edit }: { controls: Control[]; edit: (e: Edit) => void }) {
  return (
    <div className="controls">
      {sections.map(([title, keys], i) => (
        <details key={title} open={i === 0}>
          <summary>{title}</summary>
          {controls
            .filter((c) => keys.some((key) => c.key === key || c.key.startsWith(key + ".")))
            .map((c) => (
              <label key={c.key} className="rule-choice">
                <span>{c.label}</span>
                <select value={c.value} onChange={(e) => edit({ key: c.key, value: e.target.value })}>
                  {c.options.map((value) => (
                    <option value={value} key={value}>
                      {value === "ask" ? "Ask for approval" : readable(value)}
                    </option>
                  ))}
                </select>
              </label>
            ))}
        </details>
      ))}
    </div>
  );
}

export function Editor({
  initial,
  model,
  baseline,
  onChange,
  onReview,
  firstIntent,
  firstProposal,
}: {
  initial: Preview;
  model?: string | null;
  baseline: string;
  onChange: (p: Preview) => void;
  onReview: (p: Preview) => void;
  firstIntent: string;
  firstProposal?: Preview;
}) {
  const [intent, setIntent] = useState(firstIntent);
  const [source, setSource] = useState<string | null>(null);
  const [proposal, setProposal] = useState<Preview | undefined>(firstProposal);
  const [previous, setPrevious] = useState<Preview>();
  const lastControl = useRef<HTMLSelectElement | null>(null);
  const data = initial;
  const action = useMutation({
    mutationFn: async ({ kind, edits }: { kind: "review" | "change" | "suggest" | "accept"; edits?: Edit[] }) => {
      if (kind === "suggest") return assist(data.text, intent.trim());
      const text = kind === "accept" ? proposal!.text : (source ?? data.text);
      return preview(text, baseline, edits, kind === "review");
    },
    onSuccess: (result, { kind }) => {
      if (kind === "suggest") {
        setProposal(result);
        return;
      }
      if (kind === "review") {
        onReview(result);
        return;
      }
      setPrevious(data);
      onChange(result);
      setSource(null);
      setProposal(undefined);
      if (kind === "accept") setIntent("");
    },
  });
  const busy = action.isPending;
  useEffect(() => {
    if (!busy && lastControl.current) {
      if (document.activeElement === document.body) lastControl.current.focus({ preventScroll: true });
      lastControl.current = null;
    }
  }, [busy]);
  const asking = busy && action.variables?.kind === "suggest";
  const assistant = proposal?.assistant;
  const locked = busy || !!proposal || source !== null;
  return (
    <div className="stack">
      {(model || proposal) && (
        <Card
          className="assistant"
          title={
            <h2 className="row">
              <Icon name="ai" size={20} /> Policy assistant
            </h2>
          }
          actions={<Badge tone="info">{model}</Badge>}
        >
          <div className="stack">
            {!proposal && (
              <>
                <label className="field">
                  Describe the changes you want
                  <textarea
                    className="prose"
                    value={intent}
                    disabled={locked}
                    maxLength={2000}
                    onChange={(e) => setIntent(e.target.value)}
                    placeholder={exampleIntents[0]}
                  />
                </label>
                <div className="row wrap">
                  {["Git and publishing", "Secret handling", "Tools and shells"].map((label, i) => (
                    <button className="small" disabled={locked} key={label} onClick={() => setIntent(exampleIntents[i]!)}>
                      {label}
                    </button>
                  ))}
                  <button
                    className="primary right"
                    disabled={locked || intent.trim().length < 10}
                    onClick={() => action.mutate({ kind: "suggest" })}
                  >
                    <Icon name="ai" />
                    {asking ? "Drafting…" : "Suggest changes"}
                  </button>
                </div>
                <p className="muted small">
                  Tower shares your request, current control choices and recent activity counts with the configured model. Leave out
                  confidential details.
                </p>
              </>
            )}
            {proposal && assistant && (
              <>
                <p className="muted" role="status">
                  “{intent}”
                </p>
                <p>
                  <strong>AI proposal</strong> · {assistant.summary}
                </p>
                {assistant.questions.map((q, i) => (
                  <p key={i} className="banner info">
                    {q}
                  </p>
                ))}
                <Impact data={proposal} />
                <div className="row wrap">
                  <button
                    disabled={busy}
                    onClick={() => {
                      setProposal(undefined);
                      action.reset();
                    }}
                  >
                    Revise request
                  </button>
                  <button
                    disabled={busy}
                    onClick={() => {
                      setProposal(undefined);
                      setIntent("");
                      action.reset();
                    }}
                  >
                    Discard
                  </button>
                  {!!proposal.changes.length && (
                    <button className="primary right" disabled={busy} onClick={() => action.mutate({ kind: "accept" })}>
                      Apply to draft
                    </button>
                  )}
                </div>
              </>
            )}
            {action.variables?.kind === "suggest" && <ErrorNote error={action.error} />}
          </div>
        </Card>
      )}
      <div className="studio-grid">
        <Card
          title="Controls"
          flush
          actions={
            <button className="small" disabled={locked} onClick={() => setSource(data.text)}>
              Edit TOML
            </button>
          }
        >
          {source === null ? (
            <fieldset disabled={locked}>
              <Controls
                controls={data.controls}
                edit={(e) => {
                  lastControl.current = document.activeElement instanceof HTMLSelectElement ? document.activeElement : null;
                  action.mutate({ kind: "change", edits: [e] });
                }}
              />
            </fieldset>
          ) : (
            <div className="stack source-editor">
              <label className="field">
                Policy source
                <textarea spellCheck={false} value={source} disabled={busy} onChange={(e) => setSource(e.target.value)} />
              </label>
              <div className="row">
                <button
                  disabled={busy}
                  onClick={() => {
                    setSource(null);
                    action.reset();
                  }}
                >
                  Cancel
                </button>
                <button disabled={busy} className="primary right" onClick={() => action.mutate({ kind: "change" })}>
                  Validate and apply
                </button>
              </div>
            </div>
          )}
          {action.variables?.kind !== "suggest" && <ErrorNote error={action.error} />}
        </Card>
        <div className="stack">
          <Card title="Working draft" actions={<Badge tone={data.mode === "enforce" ? "warn" : "info"}>{readable(data.mode)}</Badge>}>
            <div className="stack">
              <p className="muted">
                {data.mode === "shadow"
                  ? "Records decisions without interrupting developers."
                  : "Applies decisions once deployed to devices."}
              </p>
              <div role="status" className="stack tight">
                <strong>
                  {data.changes.length + data.other_changes.length}{" "}
                  {data.changes.length + data.other_changes.length === 1 ? "change" : "changes"} from baseline
                </strong>
                {data.changes.map((c) => (
                  <div className="row wrap small" key={c.key}>
                    {c.label}
                    <Badge tone={c.relaxed ? "warn" : ""}>{readable(c.to)}</Badge>
                  </div>
                ))}
                {data.other_changes.map((key) => (
                  <code key={key}>{key}</code>
                ))}
              </div>
              <button className="primary" disabled={locked} onClick={() => action.mutate({ kind: "review" })}>
                {busy && !asking ? "Checking…" : "Review draft"} <Icon name="arrow" />
              </button>
              {previous && (
                <button
                  disabled={locked}
                  className="ghost"
                  onClick={() => {
                    onChange(previous);
                    setPrevious(undefined);
                    action.reset();
                  }}
                >
                  Undo last change
                </button>
              )}
              <details>
                <summary>View source</summary>
                <Source text={data.text} before={baseline} />
              </details>
            </div>
          </Card>
        </div>
      </div>
    </div>
  );
}
