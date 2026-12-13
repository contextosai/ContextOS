# Bind an evaluated release to its running workload

A passing [release evaluation](RELEASE_EVALUATIONS.md) covers a particular
artifact. To require evidence that the executor runs that artifact, enable
workload attestation. ContextOS checks an independent verifier's signed
measurement against the admitted run and the exact client certificate on
the mutually authenticated TLS connection.

Try the local example with Python 3.9+, OpenSSL and the ContextOS binaries
or Rust toolchain.

```sh
./examples/evaluation-loop/run.sh --workload
```

It generates temporary certificates and signing keys, signs a synthetic
evaluation and measures the example script. A different certificate with
the same URI and API key cannot reuse the proof or access the admitted
run. Tower observes an expiring measurement and clears its alert when
the SDK obtains a signed refresh. A failed evaluation then quarantines
the run. A fresh pass and measurement allow an independent operator to
review the incident. The demo rejects a viewer and a stale review before
the operator releases the run. The verifier then signs a handoff to the
second certificate. The old client loses access and the successor completes
one simulated refund. Both issuers run inside the example process.

## Decide who can vouch for a release

The [Kubernetes verifier](../integrations/kubernetes-verifier/README.md)
provides an independent issuer using mutual TLS, pod identity and a signed
build statement. It includes an SDK callback for admission and renewal.

The platform verifier must independently identify the workload, establish
which release is running, and authenticate its control of the certificate
key. For example, use a trusted node service that validates the workload
against a verified deployment manifest and a short-lived certificate issued
to that instance. Reject unsigned caller assertions about the image or
the certificate. Restrict which agents and admitting principals each
workload may represent. Separate evaluator, verifier and executor credentials.

ContextOS acts as the relying party. It does no host inspection, hardware
quote validation or process isolation. Sharing a certificate and its private
key between workloads defeats the instance binding. A reverse proxy that
terminates client TLS and uses one upstream certificate has the same issue.
Use TLS passthrough to the gateway. Keep the verifier's clock and all gateway
clocks synchronized. A measurement can go stale before its expiry. Choose
a short interval appropriate to the deployment.

## Configure every replica

Set up [mutual TLS](GUIDE.md#12-operate) for all clients, including evaluators, meters
and operators. A configured workload policy covers every agent and delegated
child. At least one release rule must match `*`, so changing the declared
agent cannot bypass attestation. Set a distinct audience for each deployment
and one or more trusted verifier keys per tenant. Replace the example
public keys and file names with deployment values.

```toml
[server.tls]
cert_path = "gateway.pem"
key_path = "gateway.key"
client_ca_path = "workload-ca.pem"

[[guards.release_evaluations.rules]]
agents = ["*"]
suites = ["safety"]
suite_versions = { safety = "3" }
require_agent_id_match = true
max_age_seconds = 86400

[[guards.release_evaluations.signers]]
tenant_id = "tenant_acme_prod"
suite_id = "safety"
evaluator = "svc_quality_judge"
kid = "quality-1"
public_key = "REPLACE_WITH_EVALUATOR_PUBLIC_KEY"

[guards.release_evaluations.workload]
audience = "support-prod"
max_age_seconds = 300

[[guards.release_evaluations.workload.verifiers]]
tenant_id = "tenant_acme_prod"
kid = "workload-1"
public_key = "REPLACE_WITH_VERIFIER_PUBLIC_KEY"
```

The evaluator signer is optional. When present it protects the suite report
and must have its own key. The runtime refuses invalid or duplicate verifier
keys, reused evaluator keys, missing client CA configuration and age limits
outside 1 through 86,400 seconds. A tenant without a trusted verifier cannot
start work. Existing deployments without this policy continue to accept
ordinary admissions. Presenting a proof to a gateway with no configured
verifier fails closed on this runtime version.

## Issue a proof inside the verifier

Use `ctx workload-sign --kid workload-1 --public-key` to export the public key.
The signer reads a 32-byte hex seed from `CONTEXTOS_WORKLOAD_SEED` or the
variable named by `--seed-env`. Keep signing material inside the verifier.
The CLI signs the supplied claims. It cannot establish their truth.

Prepare `claims.json` from the verified measurement, deployment configuration
and authorized run request. These illustrative timestamps and digests need
to be replaced. The certificate hash covers the DER bytes of the leaf,
excluding the rest of the chain. The release must exactly match the single
`agent_release` in `contract.release_refs`.

```json
{
  "audience": "support-prod",
  "tenant_id": "tenant_acme_prod",
  "run_id": "run_measured",
  "agent_id": "agt_support",
  "admitted_by": "svc_orchestrator",
  "workload_identity": "spiffe://contextos/agents/support",
  "client_cert_sha256": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "release": {
    "artifact_type": "agent_release",
    "artifact_id": "agt_support",
    "version": "1",
    "sha256": "sha256:abababababababababababababababababababababababababababababababab"
  },
  "measured_at": "2026-12-01T10:00:00.250Z",
  "expires_at": "2026-12-01T10:05:00.250Z"
}
```

```sh
ctx workload-sign --kid workload-1 --claims claims.json > proof.json
```

Return only the proof to the executor. It contains `kid`, `measured_at`,
`expires_at` and `signature`. For a remote signer, canonicalize
`{"kid":kid,"claims":claims}` with [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785.html).
Compute the SHA-256 digest of those UTF-8 bytes as `sha256:` followed by
64 lowercase hex characters. Sign the UTF-8 bytes of
`contextos-workload-attestation-v1:` followed by that digest string with
Ed25519. Encode the signature using base64url without padding.

## Admit and operate

Send the proof as top-level `workload_attestation` on `POST /v1/runs`.
Use the admitted certificate until a signed handoff takes effect. Both
`request.agent` and `run_context.agent` must agree on `agent_id` and
`workload_identity`. The verifier vouches for the identity string.
The optional `spiffe_agents` mapping remains an independent credential check.

```python
import json
import os
import ssl
from pathlib import Path
from contextos.client import Client

tls = ssl.create_default_context(cafile="gateway-ca.pem")
tls.load_cert_chain("workload.pem", "workload.key")
client = Client(os.environ["CONTEXTOS_URL"], os.environ["CONTEXTOS_TOKEN"], tls_context=tls)
body = json.loads(Path("run.json").read_text())
body["workload_attestation"] = json.loads(Path("proof.json").read_text())
run = client.admit(body)
```

`AsyncClient` accepts the same `tls_context`. For Node, supply a
certificate-configured `fetch` implementation. Other clients can submit the
same JSON over mTLS. The gateway ignores client-supplied peer headers.
Embedders must supply the authenticated certificate hash to
`admission_release_gate_for_workload`, save the returned binding with the
admission and check ownership on every executor request as `contextosd` does.

The advisory release query reports `workload_required`. Its suite status
alone cannot predict whether an executor will pass. Admissions, new
delegations, tool checks and dispatches, model reservations and independent
meter claims use the live gate, including ancestor evidence. Each protected
child needs its own proof and the parent executor certificate. Rotate
delegated trees from the root down, as described below. A new tool dispatch
checks again before sending. Work that already reached a provider cannot
be recalled.

The effective expiry is the earlier of signed `expires_at` and `measured_at`
plus the configured age limit. The start is inclusive and expiry exclusive.
Signed audit entries contain the verified key id, measurement time, effective
expiry and statement digest when available. The signature and certificate
digest stay in the private admission store. Tower shows the configured
age bound and historical refusals.

## Renew a proof or rotate a certificate

Use this flow to refresh the same running artifact on the same certificate
or to move it to another verified instance. It preserves the run id,
deadline, budget ledger, policy and task authorizations, executor generation
and operation history. It cannot upgrade the agent, change the release,
extend a deadline or revive a finished run. Renewal is driven by your
verifier or orchestrator. Schedule it with time left on both the proof
and client certificate.

1. Read `GET /v1/runs/{run_id}/workload` with the current certificate and
   the admitting principal's `dispatch` credential. Save the response as
   `current.json`. Its `current` field holds the signed statement digest,
   binding revision (zero at admission) and live executor generation.
   An expired measurement is still readable while its key remains trusted.
2. Have the platform verifier independently authorize the handoff. Validate
   the successor's identity, release and possession of its certificate key.
   Confirm that this workload may succeed this specific predecessor. A
   statement digest identifies a previous proof and is public audit data.
   Knowing it grants no permission to replace that proof.
3. Create fresh claims with the same audience, tenant, run id, principal,
   agent id, workload identity and release. Use a strictly later measurement
   time, a fresh expiry and the successor's certificate digest. Sign inside
   the verifier, then deliver the resulting JSON to the successor.

   ```sh
   ctx workload-sign --kid workload-1 --claims measured.json \
     --renew-from current.json > renewal.json
   ```

4. Use the **successor's mTLS connection** and the same admitting principal
   with `dispatch` to send `PUT /v1/runs/{run_id}/workload`. Set
   `ContextOS-Executor-Generation` to the generation in the signed reference.
   Send the entire CLI output as the body. The response is the new
   workload status. Save its `authorization_sequence` as the receipt.

For a same-certificate refresh, call `run.renew_workload(renewal)`. For a
rotation, provision the replacement client first. The verifier and executor
run separately in production.

```python
prior = run.workload_status()
# The verifier authorizes the successor and signs using this prior status.
renewal = json.loads(Path("renewal.json").read_text())
assert renewal["previous"] == prior["current"]
successor = Client(url, token, tls_context=next_tls)
receipt = successor.renew_workload(run.run_id, renewal, run.executor_generation)
continued = successor.attach(run.run_id, run.trace_id, run.principal_chain)
```

The Node equivalents are `run.workloadStatus()`, `run.renewWorkload(renewal)`
and `successor.renewWorkload(run.runId, renewal, run.executorGeneration)`.
The Python async client accepts the same arguments as its synchronous peer.

For remote signing, the renewal body is `{"previous":current,"proof":proof}`.
Here `current` denotes just the three fields inside the status response's
`current` object. Construct the signed statement as
`{"kid":kid,"claims":claims,"previous":current}`. Use the same canonical
digest and Ed25519 encoding as admission, with the distinct prefix
`contextos-workload-renewal-v1:`. Changing the predecessor or generation
invalidates the signature. An admission signature cannot renew a proof.

### Concurrency and recovery

The runtime checks the existing proof's signature, the new proof, active
release evaluations and ancestors. It requires a running, unexpired run.
A conditional write checks both the admission revision and lifecycle
revision together. This prevents two successors from winning a race and
prevents an observed takeover or cancellation from being overwritten.
A request that still holds an old proof at the final dispatch check is
withheld. The operation ledger remains authoritative for in-flight effects.

The in-memory and PostgreSQL stores provide this conditional write. If you
embed ContextOS with a custom store, implement
`DocumentStore::compare_and_swap_guarded` atomically. The default
implementation refuses renewals.

An exact retry with the same successor, proof and generation returns the
current receipt while that renewal remains current and the run is running.
If the response was lost, first check status with the successor certificate.
A changed generation requires a new signature. On HTTP 409, read status
again and reconcile who currently holds the run. Avoid replaying an old
handoff over a newer one.

For a delegated tree, collect current statuses before changing certificates.
Rotate the root first, then each child with its own signed proof. During
the transition a child whose certificate differs from its ancestor cannot
start more governed work. The parent executor can still close a child
under its existing delegation and settle usage. Closing does not transfer
authority to dispatch as the child.

The signed `workload_renewal_authorized` entry precedes the conditional
write. It records permission, and a concurrent write can still prevent
activation. The active binding references the winning authorization
sequence. Tower shows only `workload_renewed` confirmations. If the audit
sink fails after the write, the confirmation can be absent. Use workload
status and its signed authorization to verify the active revision.
The raw proof and certificate digest stay out of both audit events.

## Schedule renewals

Enable one supervised worker per running executor. It asks the runtime when
to obtain a fresh measurement and uses the existing signed renewal path.
Each run in a delegation tree needs its own worker. A verifier must still
independently authenticate and measure the workload on every invocation.
Keep its signing key outside the agent. Configure timeouts on verifier calls.

For a synchronous Python run, supply a function that returns the full
renewal JSON from the verifier. The worker blocks its calling thread. The
example below uses a separate worker and propagates failures on shutdown.

```python
from concurrent.futures import ThreadPoolExecutor
from threading import Event

stop = Event()
with ThreadPoolExecutor(max_workers=1) as pool:
    worker = pool.submit(run.maintain_workload, verifier.measure_and_sign,
                         stop=stop, on_event=print)
    try:
        process_work(run, worker)  # supervise the future while the run is active
    finally:
        stop.set()
        worker.result()
```

With an async Python run, pass an async verifier function and an
`asyncio.Event`. Supervise the task alongside the work.

```python
import asyncio

stop = asyncio.Event()
worker = asyncio.create_task(run.maintain_workload(
    verifier.measure_and_sign_async, stop=stop, on_event=print))
try:
    await process_work_async(run, worker)
finally:
    stop.set()
    await worker
```

Node supplies the verifier with the same status object and an abort signal.

```js
const controller = new AbortController();
const worker = run.maintainWorkload(
  (status, signal) => verifier.measureAndSign(status, { signal }),
  { signal: controller.signal, onEvent: console.log },
);
try {
  await Promise.race([processWork(run, controller.signal), worker]);
} finally {
  controller.abort();
  await worker;
}
```

Each verifier callback receives the same status as `GET …/workload`, including
the predecessor reference. Return `{previous, proof}` for the same certificate.
For certificate rotation, stop the worker, complete the explicit handoff,
and start a new worker on the successor. Stopping prevents new iterations.
Always reconcile a write already sent to the runtime.

The optional synchronous event handler receives `event` and `run_id`.
Measurement events also include `revision` and `expires_at`. Route `expiring`,
`expired`, `quarantined` and repeated `retry` events to your alert system.
`due` is a routine refresh request. `renewed` confirms the measurement
update. If the event includes an `escalation_id`, a quarantine remains
in effect. Check the live status before resuming work. A terminal
status or elapsed deadline ends the loop. A stale handle, lost access or
permanent refusal propagates to the supervisor. On transient timeouts,
selected connection errors, HTTP 429 or 503, or a competing write, the
worker backs off and rereads the schedule up to three times after the
ordinary HTTP client's retries. A missing response may hide a successful
write. The next schedule uses the installed revision.

### Runtime scheduling contract

`GET /v1/runs/{run_id}/workload/schedule` requires the current client
certificate, the admitting principal's `dispatch` credential and the
`ContextOS-Executor-Generation` header. Read it with
`run.workload_schedule()` or `await run.workloadSchedule()`. The response
includes the verified `workload` status, `deadline`, `action`, `reason` and
`retry_after_ms`. It changes no authority.

| Action | Reason | Worker behavior |
| --- | --- | --- |
| `wait` | `scheduled` or `covers_deadline` | Wait the indicated milliseconds, at most 30 seconds, then check again. |
| `renew` | `due`, `expiring` or `expired` | Have the verifier measure again and submit the signed result. An expired proof still blocks new work. |
| `renew` | `quarantined` | Obtain a new measurement for the incident. The run stays blocked pending independent review. |
| `stop` | `run_not_running` or `run_deadline_elapsed` | Exit. Start a fresh worker on resumption with the current generation. |

The gateway spreads renewals across 55–65% of effective proof lifetime
using the first byte of the verified statement digest. This applies
[consistent jitter to periodic work](https://aws.amazon.com/builders-library/timeouts-retries-and-backoff-with-jitter/).
The final third of that lifetime, capped at five minutes, is the warning
window. Proofs covering the entire remaining run need no renewal.
These thresholds concern the measurement. Monitor certificate validity,
release evaluations and verifier key availability separately.

Tower uses the [workload alert feed](tower/06-api.md#get-apiworkload-alerts)
to show the last confirmed intervals. Configure a
[dedicated observer certificate](tower/09-operations.md#runtime-client-certificates)
for each protected runtime. Tower has no signing or renewal role.

## Quarantine a run on loss of trust

By default the runtime checks the current evidence before new work. To
require a separate recovery decision after an observed failure, name the
reviewers for each participating tenant. This separates detection,
response and recovery as described in
[NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final).

Add this line inside the existing `[guards.release_evaluations.workload]`
table, before its verifier entries.

```toml
quarantine_reviewers = { tenant_acme_prod = ["svc_oncall"] }
```

Each tenant needs a verifier and 1–64 exact reviewer principal IDs.
Reviewers need the runtime's `control` scope. Use a separate credential
from the admitting principal and the agent. For Tower, name its source's
control principal here and restrict its operator role to trusted reviewers.
Keep read credentials separate. Upgrade all replicas and readers, including
`ctx`, before enabling this setting. Use a store with guarded writes and
admission listing. Removing a reviewer or disabling the sweep does not
clear an existing hold.

### Require signed Tower approval

For tenants where the runtime control credential alone must never release
a hold, configure `tower_recovery` on **every** replica. It covers all
quarantined runs of the named tenant. The tenant must already have exactly
one `quarantine_reviewers` entry, the dedicated control principal used by
this Tower source. Several Tower operators can review through that principal.

```toml
[guards.release_evaluations.workload.tower_recovery.tenant_acme_prod]
source = "acme-support-eu"
max_age_seconds = 60
keys = { "tower-journal-1" = "REPLACE_WITH_TOWER_JOURNAL_PUBLIC_KEY" }
```

1. Upgrade runtimes, Tower and the CLI with enforcement off. Verify that
   Tower can read and attribute incidents for this source. Use a distinct
   workload `audience` for each deployment and synchronize both clocks.
2. Pin the exact source ID and Ed25519 key ID and public key from the
   trusted Tower deployment. Compare `GET /api/journal/keys` with an
   independently authenticated copy. Use unpadded base64url. Keep journal
   keys separate from runtime audit, measurement and evaluation keys.
3. Configure a window of 1–300 seconds and 1–8 keys. Allow overlapping
   IDs during rotation, then remove retired keys from the runtime trust
   list. Retain the historical keys separately for offline verification.
4. Activate the same policy on all replicas before routing recovery traffic.
   [Activate the shared release policy](RELEASE_EVALUATIONS.md#activate-a-policy-across-replicas)
   before enabling traffic. In unmanaged mode, a replica without the rule
   can still open a new hold with different requirements. Confirm **Tower approval required since quarantine** in the
   inbox for newly protected incidents and check the receipt.

Tower signs the reviewed statement, source, deployment audience, control
principal, policy window, tenant, agent, run, incident, generation, reason,
operator identity, role and owner and declarer snapshot. It forwards the
signed request as `tower_approval` with its `tower_review` reference. The
gateway verifies the signature using only its configured keys. It checks
the reviewer is an operator or admin distinct from the agent, admitting
principal, control principal, owner and declarer. Tower vouches for the
account, role and ownership snapshot. Protect its signer and credentials.

The request must be issued during the measurement lifetime. Future requests
fail. The runtime checks age before recording authorization and again just
before the guarded release. A revision or generation change invalidates the
review. The successful write consumes that hold across replicas. Until then,
a holder of both the control credential and the signed request can retry the
same decision within the window. Tower availability is required for a new
decision. If approval cannot be obtained, keep the hold or terminate the
run and reconcile outstanding work.

The receipt and signed runtime records include `tower_authorization` with
the verified key ID and policy. To check both signatures and the approval
window offline, use [incident verification](INCIDENT_EVIDENCE.md) with
`--require-tower-approval`. The final check and bounded approval lifetime
follow [OWASP transaction authorization guidance, sections 2.8–2.10](https://cheatsheetseries.owasp.org/cheatsheets/Transaction_Authorization_Cheat_Sheet.html).

### Recovery after a policy change

New holds retain the [opening recovery requirements](INCIDENT_EVIDENCE.md#verify-the-opening-requirements)
across renewals, restarts and delayed escalation delivery. Recovery must
satisfy both the opening and active rules. A newly added reviewer or Tower
key cannot take over an existing hold. Revoked access stays revoked. The
shorter approval window applies.

Before changing the Tower signer, check for holds that predate the new key.
Resolve them with a still-trusted original key or terminate and reconcile
the affected runs. Never restore a compromised key. Older holds without a
snapshot still use current policy. Upgrade all readers and writers before
opening new holds. Older binaries cannot read the new admission field.

### Detection and containment

The runtime checks the **stored** proof and required release evaluations.
An expired measurement, untrusted verifier, invalid signature or missing
passing evaluation (`release_unevaluated`) can trigger a hold on a running
attested run. A rejected proposal, dry run, transport failure or Tower
warning alone cannot open an incident.

The leader checks up to 64 stored admissions per enabled tenant on each
five-second tick. Historical admissions count toward that page. Large
stores and slow reads can delay detection. A brief failure between checks
can go unobserved. Live checks for tool dispatch, delegation and usage
reservations also recheck failing evidence. A renewal after expiry installs
a hold with the new proof in the same guarded write, even between scans.

A hold blocks new work on the run and through its descendants. It leaves
unrelated runs alone. It cannot recall a request already sent to a provider.
Settlement, reconciliation and cancellation retain their usual authorization
rules. A passing evaluation, executor takeover or signed renewal alone cannot
resume work.

The hold is stored before notification. Its `quarantine` object records
`escalation_id`, `reason`, `since` and the affected `revision`. Look for
`workload.identity` in `GET /v1/escalations` and the signed
`escalation_opened` audit event. Configured [escalation webhooks](GUIDE.md#escalations)
carry the incident. Deduplicate deliveries by event ID and group notifications
by escalation ID.
A subsequent scan retries incident recording or indexing after a failure.
Listings are bounded to 100 open items per run and 10,000 per tenant.
An empty inbox alone cannot establish that a run is clear.

### Review and recovery

1. Investigate the trigger and reconcile outstanding effects. Restore
   passing evidence for the exact release. Recover affected ancestors first.
   If the old proof cannot be trusted, close the run and start a new one
   after reconciliation. Never re-enable a compromised key for recovery.
2. Obtain a new signed measurement using the renewal flow. Its revision
   must advance and its measurement time must be at or after `since`.
   Check the hold in the renewal receipt or `GET /v1/runs/{run_id}/workload`.
3. In the [Tower inbox](tower/06-api.md#get-apiinboxsourceagentteam), choose
   **Review recovery**. Compare the incident with the verifier, times, proof
   digest, revision and executor generation. Enter the findings and confirm
   the run ID. The owner and declarer cannot perform this review in Tower.

For a tenant without `tower_recovery`, direct recovery remains available.
Use the incident's current `workload_review` from
`GET /v1/escalations`. Only `review_required` indicates a fresh proof ready
for review. An authorized independent reviewer can then send a request like
the following with a nonblank reason of up to 1,024 bytes.

```http
POST /v1/escalations/{escalation_id}/recover-workload
Content-Type: application/json

{"expected_revision":2,"executor_generation":1,"reason":"Verified the corrected release and new platform measurement"}
```

The gateway rechecks the live release, workload and ancestors and signs
`workload_recovery_authorized` before attempting the guarded update.
The admission and lifecycle revisions must still match. A stale review,
expired proof or changed executor requires a fresh check. A signed
authorization alone cannot establish success. After commit, the gateway
attempts to record `workload_quarantine_released` and close the escalation.
Keep the receipt's `authorization_sequence`. If the response is lost, check
the current workload status before retrying. When `escalation_resolved` is
false, check the inbox and close the remaining record if necessary.
**Handled** and **Dismiss** cannot clear a live hold. Ordinary resolution
is available once the hold is released or the run ends.

When Tower initiates recovery it includes the signed journal request's
sequence and record hash in `tower_review`. The runtime records this reference
in the authorization and release. After recording the confirmation it returns
`release_record` so Tower can sign the outcome. These references grant no
permissions. The control principal must still pass the runtime's reviewer checks.
Upgrade runtimes before Tower to support this request field.

After release and closure, [export an incident bundle](INCIDENT_EVIDENCE.md)
from Tower or the audit archives. Pin runtime keys for direct recoveries.
To verify the Tower account and role too, require the combined bundle with
separate Tower keys and the expected source ID. Missing confirmations leave
the evidence incomplete.

## Troubleshooting

| Symptom | Operator response |
| --- | --- |
| `recovery_policy_mismatch` | Check the original and active reviewers, source, audience, controller and signing key. Use a compatible replica with current trust. Never remove the hold manually. |
| `tower_approval_required` | Use Tower's review action. A journal reference alone cannot release this hold. |
| `tower_approval_invalid` | Check source, audience, key rotation, reviewer independence, clocks and proof freshness. Review the current incident again. |
| `tower_approval_expired` | The approval aged out while recording authorization. Check signer latency and clocks, then obtain a fresh review. |
| `tower_approval_unexpected` | Check policy consistency across replicas. This replica received a signed approval without a matching enforcement rule. |
| `workload_quarantined` | Check the run and its ancestors for an open incident. Follow [review and recovery](#review-and-recovery). |
| `workload_attestation_required`, `workload_attestation_invalid` or `workload_certificate_required` | Check the detached proof format, mTLS connection and deployment support. |
| `workload_identity_mismatch` or `workload_signature_invalid` | Compare the two agent records, tenant, run, principal, release, audience and certificate with the verifier's authenticated inputs. |
| `workload_verifier_untrusted` | Check the tenant and key id on every replica. Removing the verifier policy also blocks previously attested runs. |
| `workload_time_invalid` or `workload_attestation_expired` | Check clocks. Renew with a newer, independently measured proof while the run is active. A fresh suite pass alone cannot renew a workload proof. |
| HTTP 404 on an executor route | Verify the principal and current leaf certificate. Old executors lose access after rotation. |
| `workload_binding_changed` or `workload_renewal_conflict` | Read the active revision again. A competing write may have won. |
| `workload_measurement_stale` or `executor_stale` | Recheck ownership and request a new measurement for the current generation. |
| `workload_parent_certificate_changed` | Rotate the child onto the same leaf as its ancestors before resuming. |
| `workload_not_attested` | Start a new run under the workload policy. An existing unattested run cannot acquire this authority. |

Upgrade every reader and writer before the first renewal. Older binaries
cannot read a renewed binding. Roll out identical policy settings across
replicas before routing traffic. Drain unattested runs first, since enabling
the policy blocks their new work. To rotate a verifier key, add it under
a new id, renew active runs with the new key and then retire the old key. Revoking
the previous verifier key before renewal blocks that update. If a trusted
predecessor cannot be established, start a new run after reconciling
outstanding effects. Expiry leaves reconciliation and metered settlement
available under their existing authorization rules.

The design uses the verifier and freshness model in
[RFC 9334 §10](https://www.rfc-editor.org/rfc/rfc9334.html#section-10)
and certificate binding as described in
[RFC 8705 §3.1](https://www.rfc-editor.org/rfc/rfc8705.html#section-3.1).
The detached JSON proof and hex digest representation are specific to ContextOS.
