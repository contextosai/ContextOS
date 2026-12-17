import { useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, can, enc, useMe } from "../lib/api";
import { ago, n, short, time } from "../lib/format";
import type { Draft, DraftVersion } from "../lib/endpointPolicies";
import { toast } from "../components/actions";
import { Icon } from "../components/Icon";
import { Badge, Card, Copy, Empty, ErrorNote, PageHead } from "../components/ui";
import { Releases, type ReleaseList } from "../policies/Releases";
import { Source } from "../policies/Review";
import { downloadText, invalidations, policies, useDrafts } from "../policies/studio";
import "../policies/studio.css";

function Upload({ close }: { close: () => void }) {
  const [bundle, setBundle] = useState("");
  const [error, setError] = useState("");
  const navigate = useNavigate();
  const client = useQueryClient();
  const upload = useMutation({
    mutationFn: () => api("/api/endpoints/policies", { body: JSON.parse(bundle) }),
    onSuccess: async () => {
      await Promise.all(invalidations.map((queryKey) => client.invalidateQueries({ queryKey })));
      toast("ok", "Signature verified", "Release uploaded. No devices reassigned.");
      close();
      navigate(policies + "?view=releases");
    },
  });
  return (
    <Card title="Upload a signed bundle">
      <div className="stack">
        <p>Tower verifies the signature and expiry. Plan a rollout separately after upload.</p>
        <label className="field">
          Bundle file
          <input
            type="file"
            accept=".json,application/json"
            disabled={upload.isPending}
            onChange={async (e) => {
              const file = e.target.files?.[0];
              if (!file) return;
              setBundle("");
              setError("");
              if (file.size > 512 * 1024) {
                setError("Choose a bundle up to 512 KiB.");
                return;
              }
              try {
                setBundle(await file.text());
              } catch {
                setError("Could not read the selected file.");
              }
            }}
          />
        </label>
        <label className="field">
          Signed JSON
          <textarea
            spellCheck={false}
            value={bundle}
            disabled={upload.isPending}
            placeholder="Or paste a signed bundle"
            onChange={(e) => {
              setBundle(e.target.value);
              setError("");
            }}
          />
        </label>
        <ErrorNote error={error ? new Error(error) : upload.error} />
        <div className="row wrap">
          <button onClick={close} disabled={upload.isPending}>
            Cancel
          </button>
          <button className="primary" disabled={!bundle.trim() || upload.isPending} onClick={() => upload.mutate()}>
            Verify and upload
          </button>
        </div>
      </div>
    </Card>
  );
}

function Version({ name, v, before }: { name: string; v: DraftVersion; before?: string }) {
  const file = `${name}-v${v.version}`;
  const command = `ctx endpoint policy sign ./${file}.toml --issuer "$ISSUER" --kid "$KID" > bundle.json`;
  return (
    <div className="stack">
      <div className="row wrap muted small">
        <Badge tone={v.signed_as.length ? "ok" : "warn"}>{v.signed_as.length ? "Signed" : "Awaiting signature"}</Badge>
        {v.by} · {time(v.at)}
        <button className="small right" onClick={() => downloadText(file, v.text)}>
          <Icon name="download" />
          Download TOML
        </button>
      </div>
      {v.note && <p>{v.note}</p>}
      <div className="row wrap">
        <span className="small muted">Policy digest</span>
        <code>{short(v.policy_digest)}</code>
        <Copy text={v.policy_digest} label="Copy digest" />
      </div>
      {!v.signed_as.length && (
        <details>
          <summary>How to sign this version</summary>
          <p className="muted small">
            Give the downloaded file to the key holder. They set ISSUER, KID and CONTEXTOS_POLICY_SEED outside Tower, sign, then check
            the bundle’s policy digest against this version.
          </p>
          <pre className="handoff">{command}</pre>
          <Copy text={command} label="Copy command" />
        </details>
      )}
      <Source text={v.text} before={before} />
    </div>
  );
}

function Library({ drafts, selected, operator }: { drafts: Draft[]; selected: string | null; operator: boolean }) {
  const [search, setSearch] = useState("");
  const rows = drafts.filter((d) => d.name.toLowerCase().includes(search.toLowerCase()));
  const current = rows.find((d) => d.name === selected) ?? rows[0];
  if (!drafts.length)
    return (
      <Card>
        <Empty title="No policy drafts">
          {operator ? (
            <>
              Start with a managed policy or <Link to="/endpoints/suggestions">review suggestions from device activity</Link>.
            </>
          ) : (
            "An operator can create a draft for review."
          )}
        </Empty>
      </Card>
    );
  return (
    <div className="studio-grid">
      <Card title="Drafts" flush>
        <div className="row source-editor">
          <input
            type="search"
            className="grow"
            aria-label="Search drafts"
            placeholder="Find a policy"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>
        {rows.map((d) => (
          <Link
            key={d.name}
            className="draft-link"
            to={policies + "?draft=" + enc(d.name)}
            aria-current={current === d ? "true" : undefined}
          >
            <strong>{d.name}</strong>
            <Badge>v{d.latest?.version}</Badge>
            <span className="muted small">
              {ago(d.latest?.at)} · {d.latest?.by}
            </span>
          </Link>
        ))}
        {!rows.length && <Empty title="No drafts match" />}
      </Card>
      {current?.latest && (
        <Card
          key={current.name}
          title={current.name}
          actions={
            operator && (
              <Link className="btn" to={policies + "/new?draft=" + enc(current.name)}>
                New version
              </Link>
            )
          }
        >
          <Version key={current.latest.version} name={current.name} v={current.latest} before={current.versions[1]?.text} />
          {current.versions.slice(1).map((v, i) => (
            <details className="versions" key={v.version}>
              <summary>
                Version {v.version} · {v.by} · {ago(v.at)}
              </summary>
              <Version name={current.name} v={v} before={current.versions[i + 2]?.text} />
            </details>
          ))}
        </Card>
      )}
    </div>
  );
}

export function EndpointPolicies() {
  const operator = can(useMe().data, "operator");
  const drafts = useDrafts();
  const releases = useQuery({
    queryKey: ["endpoint-policies"],
    queryFn: () => api<ReleaseList>("/api/endpoints/policies"),
    refetchInterval: 30_000,
  });
  const [upload, setUpload] = useState(false);
  const [params] = useSearchParams();
  const released = params.get("view") === "releases";
  const rows = releases.data;
  return (
    <div className="stack library">
      <PageHead
        title="Endpoint policies"
        sub="Set the rules for coding agents on developer devices."
        actions={
          operator && (
            <>
              <button onClick={() => setUpload(true)}>Upload signed bundle</button>
              <Link className="btn primary" to={policies + "/new"}>
                <Icon name="plus" />
                New policy
              </Link>
            </>
          )
        }
      />
      {upload && operator && <Upload close={() => setUpload(false)} />}
      <nav className="tabs" aria-label="Endpoint policies">
        <Link to={policies} aria-current={!released ? "page" : undefined}>
          Drafts <Badge>{n(drafts.data?.drafts.length)}</Badge>
        </Link>
        <Link to={policies + "?view=releases"} aria-current={released ? "page" : undefined}>
          Releases <Badge>{n(rows?.releases.length)}</Badge>
        </Link>
        <Link to="/endpoints/suggestions">Suggestions</Link>
        <Link to="/endpoints/rollouts">Rollouts</Link>
      </nav>
      <ErrorNote error={drafts.error ?? releases.error} />
      {!operator && <p className="muted small">Read only · Operators manage drafts and releases.</p>}
      {(rows?.require_rollout || rows?.open_rollout) && (
        <div className="banner info">
          {rows.open_rollout ? "A rollout is in progress." : "Releases require a reviewed rollout."}{" "}
          <Link to="/endpoints/rollouts">View rollouts</Link>
        </div>
      )}
      {(released ? releases : drafts).isPending && (
        <p className="loading" role="status">
          Loading policies…
        </p>
      )}
      {released
        ? rows && <Releases releases={rows} operator={operator} />
        : drafts.data && <Library drafts={drafts.data.drafts} selected={params.get("draft")} operator={operator} />}
    </div>
  );
}
