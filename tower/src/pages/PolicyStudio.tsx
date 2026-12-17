import { useEffect, useRef, useState } from "react";
import { Link, useBlocker, useLocation, useSearchParams } from "react-router";
import { useMutation } from "@tanstack/react-query";
import { can, useMe } from "../lib/api";
import type { Draft } from "../lib/endpointPolicies";
import { Badge, Card, ErrorNote, PageHead } from "../components/ui";
import { Icon } from "../components/Icon";
import { Editor } from "../policies/Editor";
import { Review } from "../policies/Review";
import { assist, initialText, policies, preview, starters, useDrafts, validName, type Edit, type Preview } from "../policies/studio";
import "../policies/studio.css";

type Work = { name: string; baseline: string; version: number; data: Preview; proposal?: Preview };
type Seed = { edits: Edit[]; label: string };

function Start({
  drafts,
  existing,
  seed,
  model,
  start,
}: {
  drafts: Draft[];
  existing: string;
  seed?: Seed;
  model?: string | null;
  start: (work: Work, intent: string) => void;
}) {
  const [base, setBase] = useState(existing);
  const [name, setName] = useState("");
  const [starter, setStarter] = useState(0);
  const [intent, setIntent] = useState("");
  const draft = drafts.find((d) => d.name === base);
  const taken = !!name && drafts.some((d) => d.name === name);
  const invalid = !base && (!validName(name) || taken);
  const selected = base ? [] : starters[starter]!.edits;
  const create = useMutation({
    mutationFn: async (withAI: boolean): Promise<Work> => {
      const baseline = draft?.latest?.text ?? initialText(name);
      const data = await preview(baseline, baseline, seed?.edits ?? selected);
      const proposal = withAI ? await assist(data.text, intent.trim()) : undefined;
      return { name: base || name, baseline, version: draft?.latest?.version ?? 0, data, proposal };
    },
    onSuccess: (work) => start(work, intent),
  });
  return (
    <fieldset disabled={create.isPending} className="studio-grid">
      <div className="stack">
        <Card title="Starting policy">
          <div className="stack">
            {!!drafts.length && (
              <label className="field">
                Start from
                <select value={base} onChange={(e) => setBase(e.target.value)}>
                  <option value="">New policy</option>
                  {drafts.map((d) => (
                    <option key={d.name} value={d.name}>
                      {d.name} · v{d.latest?.version}
                    </option>
                  ))}
                </select>
              </label>
            )}
            {!base && (
              <label className="field">
                Policy name
                <input
                  required
                  aria-invalid={!!name && invalid}
                  autoComplete="off"
                  value={name}
                  maxLength={64}
                  placeholder="engineering-devices"
                  onChange={(e) => setName(e.target.value)}
                />
                <span className="help">
                  {taken
                    ? "Name already used. Select the existing policy above to create a version."
                    : "Use letters, numbers, dots, underscores or hyphens."}
                </span>
              </label>
            )}
            {seed ? (
              <div className="banner info">
                {seed.label} · {seed.edits.length} changes selected. Review them before saving.
              </div>
            ) : (
              !base && (
                <div className="choices" role="group" aria-label="Policy template">
                  {starters.map((t, i) => (
                    <label key={t.label}>
                      <input type="radio" name="template" checked={starter === i} onChange={() => setStarter(i)} />
                      <span>
                        <strong>{t.label}</strong>
                        <span className="small muted">{t.description}</span>
                      </span>
                    </label>
                  ))}
                </div>
              )
            )}
            {base && <p>Starting with the latest saved version. You can compare every change before saving.</p>}
          </div>
        </Card>
      </div>
      <div className="stack">
        <Card
          title={
            <h2 className="row">
              <Icon name="ai" size={19} /> Policy assistant
            </h2>
          }
          actions={<Badge tone={model ? "ok" : ""}>{model ? "Available" : "Off"}</Badge>}
        >
          <div className="stack">
            {model ? (
              <>
                <label className="field">
                  What should coding agents be allowed to do?
                  <textarea
                    className="prose"
                    maxLength={2000}
                    value={intent}
                    onChange={(e) => setIntent(e.target.value)}
                    placeholder="Block protected pushes and ask before publishing a package."
                  />
                </label>
                {!!intent.trim() && intent.trim().length < 10 && (
                  <p role="status" className="small muted">
                    Describe your intent in at least 10 characters.
                  </p>
                )}
                <p className="small muted">
                  {model} receives your request, control choices and activity counts. Omit confidential details.
                </p>
                <button className="primary" disabled={invalid || intent.trim().length < 10} onClick={() => create.mutate(true)}>
                  <Icon name="ai" />
                  {create.isPending && create.variables ? "Generating…" : "Generate proposal"}
                </button>
              </>
            ) : (
              <>
                <p>Choose a starting policy and adjust controls without writing TOML.</p>
                <details>
                  <summary>Enable AI assistance</summary>
                  <p className="small muted">
                    An administrator can set the intelligence provider to anthropic in towerd, configure the model and supply
                    ANTHROPIC_API_KEY on the server.
                  </p>
                </details>
              </>
            )}
            <button className={model ? "" : "primary"} disabled={invalid} onClick={() => create.mutate(false)}>
              Open guided editor <Icon name="arrow" />
            </button>
            <ErrorNote error={create.error} />
          </div>
        </Card>
        <p className="muted small">
          {base ? "Existing settings are preserved until you edit them." : "New policies start in managed shadow mode."} Only signed
          releases can reach devices.
        </p>
      </div>
    </fieldset>
  );
}

export function PolicyStudio() {
  const me = useMe();
  const drafts = useDrafts();
  const [params] = useSearchParams();
  const existing = params.get("draft") ?? "";
  const origin = useLocation().state as Seed | undefined;
  const seed = Array.isArray(origin?.edits) && typeof origin.label === "string" ? origin : undefined;
  const [work, setWork] = useState<Work>();
  const [step, setStep] = useState(0);
  const [intent, setIntent] = useState("");
  const saved = useRef(false);
  const blocker = useBlocker(() => !!work && !saved.current);
  useEffect(() => {
    if (blocker.state !== "blocked") return;
    if (window.confirm("Discard the unsaved policy and leave the editor?")) blocker.proceed();
    else blocker.reset();
  }, [blocker]);
  useEffect(() => {
    if (!work) return;
    const prevent = (e: BeforeUnloadEvent) => {
      if (!saved.current) e.preventDefault();
    };
    window.addEventListener("beforeunload", prevent);
    return () => window.removeEventListener("beforeunload", prevent);
  }, [work]);
  useEffect(() => {
    document.getElementById("main")?.scrollTo(0, 0);
    document.querySelector<HTMLElement>(".steps [aria-current]")?.focus();
  }, [step]);
  if (me.isPending || drafts.isPending) return <p role="status">Opening editor…</p>;
  if (drafts.error && !drafts.data && !work) return <ErrorNote error={drafts.error} />;
  if (!can(me.data, "operator"))
    return (
      <p>
        Only operators can draft policies. <Link to={policies}>View policies</Link>
      </p>
    );
  const list = drafts.data?.drafts ?? [];
  if (existing && !work && !list.some((d) => d.name === existing))
    return (
      <p>
        Draft unavailable. <Link to={policies}>View policies</Link>
      </p>
    );
  return (
    <div className="stack studio">
      <PageHead
        title={work?.name ?? (existing ? "New version" : "New endpoint policy")}
        crumbs={<Link to={policies}>Endpoint policies</Link>}
      />
      <ol className="steps">
        {["Start", "Edit controls", "Review and save"].map((label, i) => (
          <li key={label} tabIndex={-1} aria-current={step === i ? "step" : undefined}>
            <span>{i + 1}</span>
            {label}
          </li>
        ))}
      </ol>
      {!work ? (
        <Start
          drafts={list}
          existing={existing}
          seed={seed}
          model={me.data?.intelligence}
          start={(w, q) => {
            setWork(w);
            setIntent(q);
            setStep(1);
          }}
        />
      ) : step === 1 ? (
        <Editor
          initial={work.data}
          baseline={work.baseline}
          firstProposal={work.proposal}
          model={me.data?.intelligence}
          firstIntent={intent}
          onChange={(data) => {
            setWork({ ...work, data, proposal: undefined });
            setIntent("");
          }}
          onReview={(data) => {
            setWork({ ...work, data, proposal: undefined });
            setStep(2);
          }}
        />
      ) : (
        <Review
          {...work}
          back={() => setStep(1)}
          onSaved={() => {
            saved.current = true;
          }}
        />
      )}
    </div>
  );
}
