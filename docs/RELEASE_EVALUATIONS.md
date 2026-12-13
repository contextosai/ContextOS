# Continuous release evaluations

A release that passed yesterday can fail while an agent still holds a budget.
With release evaluations enabled, ContextOS reads the current evidence again
before new work. A failed refund regression can stop the next payment while
the operator still has a way to reconcile a payment already sent.

Try `./examples/evaluation-loop/run.sh` from the repository root. The
[local example](../examples/evaluation-loop/README.md) runs a candidate
comparison, then signs reports for a separate build. It retries the current
pass, records a regression, tries replaying the old pass and demonstrates
recovery with a fresh signed result.

## Set the policy

The guard is opt-in. Put the same rules on every replica, use a shared
tenant store and audit chain, and keep the clocks synchronized. Bind admit
credentials to agent identities with `agent_binding = "required"` under
`[guards]` and configure the allowed identities on each credential. Otherwise
a caller able to choose its agent id can select an uncovered agent.

```toml
[[guards.release_evaluations.rules]]
agents = ["agt_support"]
suites = ["refund_regression"]
suite_versions = { refund_regression = "3" }
min_cases = 40
max_age_seconds = 86400
evaluators = ["svc_quality_judge"]
require_agent_id_match = true
```

The numbers illustrate a policy. Choose the test population, required cases
and retest interval for the impact of each agent. Use `agents = ["*"]` to
cover every agent. For a covered run, include exactly one `agent_release`
in `contract.release_refs` alongside the other required artifacts. Have the
deployment pipeline supply its actual digest. The identity check above
requires the artifact id to equal the agent id. Leave that option off if
your registry uses a different naming scheme.

Rules combine across every match. All listed suites are required. For a
shared suite the highest case floor, shortest lifetime and intersection
of evaluator lists apply. Any matching identity check applies to the release.
Configuration validation rejects conflicting version pins and empty evaluator
intersections. Any independent evaluator may report by default, any version
counts without a pin, and evidence has no expiry without a lifetime.

## Activate a policy across replicas

Upgrade every runtime first. Stop old binaries and use one protected store.
Before activation, version 0 is unmanaged. Each replica still decides from
local settings. Pause traffic until every replica has been checked.

1. Query `GET /v1/deployment` directly on each instance as the tenant. Review
   the actual configuration, including the evaluator, workload and Tower keys.
   Compare `release_policy.local_sha256` with the approved candidate. It covers
   the tenant, release rules in configured order, suites requiring signatures,
   relevant signers, workload verifier settings, reviewers and Tower trust.
   Other gateway settings, packs and transport credentials have separate controls.
2. On the candidate, use an independent credential with both `config` and
   `control` and without `admit`, `dispatch` or `evaluate`. Send the approved
   digest and active version to `POST /v1/agent-releases/policy`.

   ```json
   {"expected_version":0,"policy_sha256":"sha256:REPLACE_WITH_64_HEX_DIGITS","reason":"approved rollout"}
   ```

3. Confirm the new version and `active_sha256` on every replica. Only `matched`
   instances should serve the tenant. Tower raises a critical finding for an
   observed mismatch or unavailable policy. A load-balanced source only samples
   the instance it reaches. Configure separate sources to inspect each replica.
4. To rotate or roll back, stage the reviewed configuration and activate it
   using the latest version. Every activation advances the version. There
   is no reset to unmanaged mode. A conflict returns 409. On a lost response
   or missing audit confirmation, re-read the active policy before retrying.

Every upgraded runtime reads the shared pin even when its local release
section is missing. A mismatch blocks admission, new model use, delegation,
tool dispatch and evaluation submissions. Reconciliation and settlement
remain available. A policy change between the final decision and an external
send cannot recall that call. Holds, renewals and recovery commit against both
the lifecycle and policy revisions. Original recovery restrictions still apply.
Custom stores must implement the two-guard write. Protect the activation
credential and the store against deletion and rollback. An authorized operator
can explicitly activate a weaker configuration. Earlier binaries do not
enforce this protocol.

## Record results and check readiness

Give the reporting service `evaluate` without `admit` or `dispatch`. Use a
distinct principal from both the agent and the admitting service. Submit a
report after **each** suite execution, including failures, to
`POST /v1/agent-releases/evaluations`. The following example uses a synthetic
digest. Keep sensitive report contents and credentials out of `report_ref`.

```json
{
  "release": {
    "artifact_type": "agent_release",
    "artifact_id": "agt_support",
    "version": "2026.11.2",
    "sha256": "sha256:abababababababababababababababababababababababababababababababab"
  },
  "suite_id": "refund_regression",
  "suite_version": "3",
  "outcome": "passed",
  "cases_passed": 40,
  "cases_total": 40,
  "report_ref": "evals://refund_regression/3/run-881"
}
```

A pass requires at least one case and all cases passing. A failed suite may
have zero completed cases. With no signers configured, each accepted POST
creates a new record and resets its lifetime, including a repeated pass.
Check the history before retrying an unsigned submission. **Enable signed
reports to prevent an old pass from reopening a failed release.**

### Sign reports and prevent replay

Use a dedicated Ed25519 key for the evaluation service. The signing CLI
reads a 32-byte hex seed from `CONTEXTOS_EVALUATION_SEED` or the variable
named by `--seed-env`. Keep it with the evaluator. Export just the public key
for gateway configuration.

```sh
ctx evaluation-sign --kid quality-1 --public-key
```

Add the following entry alongside the rule above. Substitute the exported
public key. A suite with any signer requires signatures for **every tenant**
on that deployment. Configure a signer for each tenant that uses the suite,
and pin the suite version in every matching rule. The key is scoped to that
tenant, evaluator principal and suite. Multiple keys may overlap for rotation.

```toml
[[guards.release_evaluations.signers]]
tenant_id = "tenant_acme_prod"
suite_id = "refund_regression"
evaluator = "svc_quality_judge"
kid = "quality-1"
public_key = "REPLACE_WITH_BASE64URL_PUBLIC_KEY"
```

Save the JSON above in `result.json`. Supply the time the suite actually
finished in `COMPLETED_AT` as UTC with a trailing `Z`. Preserve the original
signed file for retries. Send its entire contents to the usual POST route
with the configured evaluator's credential.

```sh
ctx evaluation-sign --result result.json --tenant-id tenant_acme_prod \
  --evaluator svc_quality_judge --kid quality-1 --completed-at "$COMPLETED_AT" \
  > signed-result.json
```

| Response | Meaning and next step |
| --- | --- |
| 201 | The result was stored. Keep the receipt's `audit_sequence` and `statement_sha256`. |
| 200 | An identical retry of the current signed result returned the original receipt, with unchanged expiry. |
| 403 | Check the caller's scope, signature, tenant, key id and evaluator binding. |
| 409 `evaluation_stale` | A newer result exists, the same instant was used for a different statement, or the original receipt has aged out. Query the gate and run a fresh evaluation if needed. |
| 422 | Check result shape, pinned suite version and clock synchronization. Future completions are refused. |
| 503 | The store or audit log may be unavailable, or a write may still be pending. Retry the identical signed file after five seconds and verify the resulting history. |

The signed completion time must strictly advance for the same tenant,
release and suite. This ordering spans key and suite version changes.
Serialize reports from independent workers and use fractional seconds
for close completions. The gateway remembers the latest time and digest
even after the detailed result leaves the 256-row window. The release can
hold up to 256 distinct signed suite histories. A suite with retained signed
state refuses unsigned submissions for that release.

The gateway reserves a signed update in the shared store before appending
to the audit chain. While the update is pending, reads of this release fail
closed. An identical submission can recover a lost writer after its five-second
lease expires. A newer signed completion can supersede it immediately.
The store and audit log have separate commits. After an interruption there
may be multiple audit entries for a statement. Use the committed receipt's
sequence to identify the result used by the gate.

**Rollout and rotation.** Upgrade every writer before enabling signing.
Older binaries cannot preserve the signed state. Pause affected agents
during migration, apply the same configuration on all replicas, submit
fresh signed results and check readiness before resuming. An unsigned
pass cannot qualify a signed suite. To rotate, add the new public key
under a new id, submit new results for each active release and then remove
the old key. The gateway rechecks the current key at each decision.

### Archive the private report and verify it offline

Set `require_report = true` on an evaluation rule after configuring signers
and pinning suite versions. All passes submitted for its suites need signed
report commitments. A covered gate rejects earlier passes without them.
A signed failure still blocks work if the evaluator crashed without a report.

Give the evaluator a private JSON object with the same `release`, `suite_id`,
`suite_version` and `outcome` as the unsigned result, plus a `cases` array.
Each case needs a unique `case_id` and an `outcome` of `passed` or `failed`.
Include any private supporting observations in the report. The CLI checks
the counts and identities. For example, a single case could look like this.

```json
{"case_id":"refund-17","outcome":"passed","observations":{"provider_calls":1}}
```

```sh
ctx evaluation-sign --result result.json --tenant-id tenant_acme_prod \
  --evaluator svc_quality_judge --kid quality-1 --completed-at "$COMPLETED_AT" \
  --report private.json --archive review.json > signed-result.json
ctx evaluation-verify --bundle review.json --tenant-id tenant_acme_prod \
  --evaluator svc_quality_judge --kid quality-1 --public-key "$TRUSTED_KEY" \
  --statement-sha256 "$RECEIPT_DIGEST"
```

Only submit `signed-result.json`. The signature covers canonical SHA-256
digests of the full report and the ordered case manifest. Store the new
`review.json` file under the organization's evidence retention, encryption
and access policies. The signer refuses to overwrite an archive. Preserve
the original for retries. Keep the bundle under 64 MiB.

Take the public key from approved evaluator configuration and the optional
statement digest from an independently verified receipt. Require exit 0 and
`verified: true`, then check the outcome, release and suite. Authentic failures
also verify. The gateway validates signed commitments and never fetches a
report URL. Offline verification proves the supplied report matches those
commitments. Neither step proves the evaluator actually ran the tests.

### Query readiness

With `audit:read`, send the same release object to
`POST /v1/agent-releases/evaluations/query`. With the Python client and
the JSON above in `report`, check a proposed deployment as follows.

```python
snapshot = reader.request("POST", "/v1/agent-releases/evaluations/query", {
    "release": report["release"],
    "agent_id": "agt_support",
    "admitted_by": "svc_orchestrator",
})
gate = snapshot["gate"]
for suite in gate["suites"]:
    print(suite["suite_id"], suite["status"], suite["audit_sequence"], suite["expires_at"])
```

The release alone returns history in audit order. Adding `agent_id` returns
a gate with status `not_required`, `blocked` or `passed`. Include
`admitted_by` to test independence from that principal. The query assesses
only this artifact and agent. It grants no execution rights.
When `workload_required` is true the executor must also present a
[certificate-bound workload proof](WORKLOAD_ATTESTATION.md) at admission.
The query has no run to verify and returns `workload: null`.

The runtime keeps the most recent 256 results per tenant, artifact id,
version and digest. It selects the newest result in audit order matching
the suite, version pin and allowed evaluator list. Reports outside that list
remain in history. A failed, self-issued, undersized, future-dated or expired
selected result blocks work even if an older pass exists. For signed suites,
`max_age_seconds` runs from the signed `completed_at`. The gate includes
`signature_required`, `verified_kid`, `completed_at` and `statement_sha256`
on suite checks. Unverified results carry no verified key. The expiry
boundary is exclusive. A required result displaced from history must be supplied by
a new evaluation. Archive the full signed audit history separately.

## Diagnose and recover

Admission and model budget refusals return HTTP 403. A refused parent
delegation returns HTTP 422 with `delegation_rejected` and the release
reason in the details. Tool calls report `blocked` with reason codes in
the dispatch report. If the evidence store is unavailable, restore access
to it before retrying. A store failure cannot grant permission.

| Signal | Action |
| --- | --- |
| `agent_release_missing`, `agent_release_invalid`, `agent_release_ambiguous` or `agent_release_mismatch` | Correct the contract in the deployment pipeline and start a run with the correct artifact. |
| `release_unevaluated` | Inspect the missing suites and each suite's status. Check version, evaluator identity, timestamp and case count. Rerun the correct suite and submit the new result. |
| `signature_required`, `signature_invalid` or `signer_untrusted` | Inspect the signed file and current tenant key configuration. Check for key rotation or changed data. Preserve the original file for investigation. |
| A delegated run is blocked | Follow `evaluated_run_id` in the refusal to the affected ancestor. A child cannot replace its parent's evidence. |
| A call was already sent or the outcome is unknown | Use the operation's reconciliation path before any retry. Settle existing model reservations using the metered usage. A passing evaluation cannot establish what the provider did. |

Admission, delegation, new model or replan reservations, model claims and
tool dispatch all consult the gate. Tool dispatch checks before authority
lookup and again after claiming the attempt, including HTTP, MCP and
continuations. A dry run only records its ordinary `tool_call_check`.
If evidence changes during authorization, a withheld attempt is recorded
as unsent and reservations are released. An approval may already have been
redeemed. A compensating operation is itself new work. A fresh qualifying
result lets an otherwise eligible run proceed through the usual controls.

The signed audit chain contains `release_evaluation_recorded`, the admission
snapshot on `run_admitted`, and `release_evaluation_refusal` with the phase
and reason. Each `release_evaluation_passed` identifies one checked release
at the final dispatch gate and the attempt it applied to. Use the operation
observation to establish the actual effect. [Tower](tower/06-api.md) shows
recent refusals from verified entries. Query the runtime for current readiness.

## Signature format

For independent signers, construct an object with exactly five fields.
`tenant_id` and `evaluator` are the authenticated identities. `result` is
the seven-field report above. `kid` and `completed_at` are the exact strings
sent in the attestation. Compute SHA-256 over its UTF-8
[RFC 8785 canonical JSON](https://www.rfc-editor.org/rfc/rfc8785.html).
Encode the digest as `sha256:` followed by 64 lowercase hexadecimal digits.
Sign the UTF-8 bytes of `contextos-release-evaluation-v1:` concatenated
with that digest string using Ed25519. Add `attestation` to the original
report with `kid`, `completed_at` and the base64url signature without
padding. The gateway derives the identities from the request and verifies
the stored statement again at decision time.

## Scope and rationale

The gateway relies on a trusted evaluator, deployment identity and protected
store. Signed completion times follow the [IETF's explicit timekeeping
model](https://www.rfc-editor.org/rfc/rfc9334.html#section-10.1).
Signatures authenticate an evaluator's statement. The optional
[workload policy](WORKLOAD_ATTESTATION.md) requires a separate verifier
to identify the running artifact. The gateway cannot inspect the host,
independently establish when a test ran,
detect a rollback of the entire trusted store or fetch and verify the
contents behind a report reference.
The evaluator must rerun suites on schedule. A decision is a snapshot at the
evidence read. Updates racing the last read cannot recall a provider call.
Keep direct provider credentials away from agents and route model calls
through the metering gateway for the checks to cover those paths.

[NIST AI RMF MANAGE 4.1](https://airc.nist.gov/airmf-resources/playbook/manage/)
connects post-deployment monitoring to response and recovery. That informed
the separation between withholding new work and settling existing effects.
[IMDA's agentic AI framework, section 2.3.3](https://www.imda.gov.sg/-/media/imda/files/about/emerging-tech-and-research/artificial-intelligence/mgf-for-agentic-ai.pdf#page=22)
informed recurring evaluation and intervention during a run.
[OWASP ASI02](https://genai.owasp.org/agentic-applications-2026/asi02-tool-misuse-and-exploitation/)
informed the additional check at the point of tool use. These controls
address part of each framework. Organizations remain responsible for their
own evaluation design, deployment controls and incident response.
