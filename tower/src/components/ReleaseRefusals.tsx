// Verified historical decisions. Only the runtime can check a live executor.
import { ago, n, short, time } from "../lib/format";
import { Badge, Card } from "./ui";

interface Suite {
  suite_id: string;
  status: string;
  audit_sequence: number | null;
  expires_at: string | null;
  verified_kid?: string | null;
  completed_at?: string | null;
  statement_sha256?: string | null;
}

interface Refusal {
  source: string;
  sequence: number;
  at: string;
  agent_id: string | null;
  version: string | null;
  sha256: string | null;
  phase: string;
  reason: string | null;
  run_id: string | null;
  evaluated_run_id: string | null;
  missing: number;
  suites: Suite[];
  workload?: {
    verified_kid: string;
    measured_at: string | null;
    expires_at: string | null;
    statement_sha256: string | null;
  } | null;
}

export interface ReleaseHistory {
  total: number;
  recent: Refusal[];
}

export interface ReleasePolicy {
  rules: number;
  all_agents: boolean;
  expires: number;
  evaluator_restricted: number;
  signed_suites?: number;
  workload_max_age_seconds?: number | null;
}

export function releaseCoverage(policy?: ReleasePolicy | null) {
  if (policy === undefined) return "Not reported";
  if (policy === null) return "Off";
  const scope = policy.all_agents ? "All agents" : "Selected agents";
  const count = `${n(policy.rules)} ${policy.rules === 1 ? "rule" : "rules"}`;
  const signing = policy.signed_suites == null ? "" :
    ` · ${n(policy.signed_suites)} signed ${policy.signed_suites === 1 ? "suite" : "suites"}`;
  const workload = policy.workload_max_age_seconds == null ? "" :
    ` · Workload attestation required (max age ${n(policy.workload_max_age_seconds)}s)`;
  return `${scope} · ${count} · ${n(policy.expires)} with expiry · ${n(policy.evaluator_restricted)} with evaluator lists${signing}${workload}`;
}

const phases: Record<string, string> = {
  admission: "Admission",
  workload_renewal: "Workload renewal",
  before_send: "Before send",
  dispatch: "Tool call",
  delegation: "Delegation",
  usage_reserve: "Usage reservation",
  usage_claim: "Model claim",
};

const reasons: Record<string, string> = {
  expired: "Evidence expired",
  failed: "Suite failed",
  missing: "No result",
  insufficient_cases: "Too few passing cases",
  invalid_time: "Invalid recording time",
  version_mismatch: "Wrong suite version",
  evaluator_untrusted: "Untrusted evaluator",
  evaluator_not_independent: "Evaluator lacked independence",
  signature_required: "Signed evaluation required",
  signature_invalid: "Evaluation signature invalid",
  signer_untrusted: "Evaluator key not trusted",
  agent_release_mismatch: "Release belongs to a different agent",
  agent_release_invalid: "Invalid release reference",
  agent_release_missing: "Missing release reference",
  agent_release_ambiguous: "Multiple release references",
  release_unevaluated: "Evaluation required",
  workload_quarantined: "Workload quarantined pending independent review",
  workload_attestation_required: "Workload attestation required",
  workload_attestation_invalid: "Malformed workload attestation",
  workload_certificate_required: "Client certificate required",
  workload_identity_mismatch: "Workload identities disagree",
  workload_signature_invalid: "Workload signature or binding invalid",
  workload_verifier_untrusted: "Workload verifier key not trusted",
  workload_time_invalid: "Invalid measurement time",
  workload_attestation_expired: "Workload attestation expired",
  workload_binding_changed: "Executor proof changed during the request",
  workload_parent_certificate_changed: "Parent uses a different certificate",
};

export function releaseReason(reason: string | null) {
  if (!reason) return "Unknown reason";
  return Object.hasOwn(reasons, reason) ? reasons[reason] : reason;
}

export function ReleaseRefusals({ history }: { history?: ReleaseHistory }) {
  if (!history?.total) return null;
  return (
    <Card title="Release evaluation refusals" actions={<Badge tone="warn">{n(history.total)} recorded</Badge>}>
      <p className="muted small">
        Recent blocks in the verified audit history. A later evaluation or workload renewal may have restored access.
      </p>
      {history.recent.map((event) => (
        <details key={JSON.stringify([event.source, event.sequence])}>
          <summary>
            <span className="mono">{event.agent_id ?? "Unknown agent"}</span>{" "}
            {event.version && <span className="muted">v{event.version} · </span>}
            {Object.hasOwn(phases, event.phase) ? phases[event.phase] : event.phase} ·{" "}
            {event.reason === "release_unevaluated" && event.suites[0]
              ? releaseReason(event.suites[0].status)
              : releaseReason(event.reason)}{" "}
            <time className="small faint" dateTime={event.at} title={time(event.at)}>{ago(event.at)}</time>
          </summary>
          <div className="stack tight small">
            <div className="mono">
              {event.source} #{event.sequence} · {event.reason}
              {event.sha256 && <span title={event.sha256}> · {short(event.sha256)}</span>}
            </div>
            {event.run_id && <div>Run <code>{event.run_id}</code></div>}
            {event.evaluated_run_id && event.evaluated_run_id !== event.run_id && (
              <div>Blocked by parent run <code>{event.evaluated_run_id}</code></div>
            )}
            {event.workload && (
              <div>
                Verified workload key <code>{event.workload.verified_kid}</code>
                {event.workload.measured_at && <> · measured {time(event.workload.measured_at)}</>}
                {event.workload.expires_at && <> · expiry {time(event.workload.expires_at)}</>}
                {event.workload.statement_sha256 && (
                  <span title={event.workload.statement_sha256}> · {short(event.workload.statement_sha256)}</span>
                )}
              </div>
            )}
            {event.reason === "release_unevaluated" && event.suites.map((suite) => (
              <div key={suite.suite_id}>
                <strong>{suite.suite_id}</strong> · {releaseReason(suite.status)}
                {suite.audit_sequence != null && <> · evaluation #{suite.audit_sequence}</>}
                {suite.verified_kid && (
                  <div className="muted">
                    Verified key <code>{suite.verified_kid}</code>
                    {suite.completed_at && <> · completed {time(suite.completed_at)}</>}
                    {suite.statement_sha256 && <span title={suite.statement_sha256}> · {short(suite.statement_sha256)}</span>}
                  </div>
                )}
                {suite.status === "expired" && suite.expires_at && <> · expired {time(suite.expires_at)}</>}
              </div>
            ))}
            {event.missing > event.suites.length && <div>{n(event.missing - event.suites.length)} more suites in the audit entry</div>}
          </div>
        </details>
      ))}
    </Card>
  );
}
