import { useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "react-router";
import { api, enc } from "../lib/api";
import { n } from "../lib/format";
import { lineDiff } from "../lib/endpointPolicies";
import { Badge, Card, Copy, ErrorNote } from "../components/ui";
import { toast } from "../components/actions";
import { Scenarios } from "./Scenarios";
import { draftsPath, invalidations, policies, readable, downloadText, type Preview } from "./studio";

export function Source({ text, before }: { text: string; before?: string }) {
  const [diff, setDiff] = useState(false);
  return (
    <div className="stack tight">
      <div className="row wrap">
        {before !== undefined && (
          <button className="small" aria-pressed={diff} onClick={() => setDiff(!diff)}>
            {diff ? "Full source" : "Compare versions"}
          </button>
        )}
        <Copy text={text} label="Copy TOML" />
      </div>
      <pre className="json policy-source">
        {diff && before !== undefined
          ? lineDiff(before, text).map((line, i) => (
              <span key={i} className={line.op === "+" ? "diff-add" : line.op === "-" ? "diff-del" : ""}>
                {line.op} {line.text}
                {"\n"}
              </span>
            ))
          : text}
      </pre>
    </div>
  );
}

export function Impact({ data }: { data: Preview }) {
  const h = data.history;
  return (
    <div className="stack">
      {!!data.changes.length && (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Control</th>
                <th>Before</th>
                <th>After</th>
                {h && <th>Recent calls</th>}
              </tr>
            </thead>
            <tbody>
              {data.changes.map((c) => (
                <tr key={c.key}>
                  <td>
                    {c.label} {c.relaxed && <Badge tone="warn">Weaker</Badge>}
                  </td>
                  <td>{readable(c.from)}</td>
                  <td>
                    <strong>{readable(c.to)}</strong>
                  </td>
                  {h && <td className="num">{n(h.by_key[c.key])}</td>}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {!!data.other_changes.length && (
        <div className="banner warn">Review additional source changes in {data.other_changes.join(", ")}.</div>
      )}
      {!data.changes.length && !data.other_changes.length && <p>No effective changes from the starting policy.</p>}
      {data.warnings.map((message) => (
        <p key={message} className="banner info">
          {message}
        </p>
      ))}
      {h ? (
        <div className="small muted">
          <strong>
            Last {h.days} days · {n(h.scanned)} records scanned · {n(h.shadow_flags)} shadow flags
          </strong>
          <p>
            Counts show notable calls that cited a control. A call can cite several controls. A dash means no matching record. Future
            decisions may differ.
          </p>
          {!h.complete && <strong>Partial history. Older events were outside the scan limit.</strong>}
        </div>
      ) : (
        h === null && <p className="banner warn">Activity history unavailable. Impact counts are unknown.</p>
      )}
      {data.scenarios && <Scenarios key={data.policy_digest} comparison={data.scenarios} />}
    </div>
  );
}

export function Review({
  data,
  baseline,
  name,
  version,
  back,
  onSaved,
}: {
  data: Preview;
  baseline: string;
  name: string;
  version: number;
  back: () => void;
  onSaved: () => void;
}) {
  const navigate = useNavigate();
  const client = useQueryClient();
  const [note, setNote] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const caution = data.changes.some((c) => c.relaxed) || !!data.other_changes.length || data.mode === "enforce";
  const save = useMutation({
    mutationFn: () => api<{ version: number }>(draftsPath, { body: { name, text: data.text, note, expected_version: version } }),
    onSuccess: async (saved) => {
      onSaved();
      await Promise.all(invalidations.map((queryKey) => client.invalidateQueries({ queryKey })));
      toast("ok", `${name} v${saved.version} saved`, "Ready for external signing");
      navigate(policies + "?draft=" + enc(name), { replace: true });
    },
  });
  return (
    <div className="studio-grid">
      <div className="stack">
        <Card title="Effective changes" actions={<Badge tone="ok">Endpoint checks passed</Badge>}>
          <Impact data={data} />
        </Card>
        <Card title="Policy source">
          <Source text={data.text} before={baseline} />
        </Card>
      </div>
      <Card title={`${name} · v${version + 1}`}>
        <div className="stack">
          <p>Saving creates a draft. A key holder must sign this version before it can be released.</p>
          <label className="field">
            Change note
            <textarea
              className="prose"
              maxLength={500}
              value={note}
              onChange={(e) => setNote(e.target.value)}
              placeholder="Reason for the change or ticket number"
            />
            <span className="help">Recorded in the signed journal</span>
          </label>
          {caution && (
            <label className="row">
              <input type="checkbox" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} />I reviewed the policy mode
              and all changes.
            </label>
          )}
          <ErrorNote error={save.error} />
          <button
            className="primary"
            disabled={save.isPending || (caution && !confirmed) || (!!version && data.text === baseline)}
            onClick={() => save.mutate()}
          >
            {save.isPending ? "Saving…" : "Save draft"}
          </button>
          {!!version && data.text === baseline && <p role="status">Make a change to save a new version.</p>}
          <button disabled={save.isPending} onClick={back}>
            Back to editor
          </button>
          <button className="ghost" onClick={() => downloadText(name, data.text)}>
            Download candidate
          </button>
        </div>
      </Card>
    </div>
  );
}
