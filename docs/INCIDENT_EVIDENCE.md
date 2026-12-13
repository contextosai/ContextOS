# Verify a workload recovery offline

Use an incident bundle to show **which run was held, which measurement
replaced the affected proof, who authorized recovery and whether the
runtime confirmed release**. The bundle covers one completed
[workload quarantine](WORKLOAD_ATTESTATION.md#quarantine-a-run-on-loss-of-trust).
An open incident or an authorization without a recorded commit cannot
produce a successful verification.

Choose the scope the case requires before accepting evidence. **With Tower
review** verifies the authenticated Tower account, role and decision alongside
the runtime release. **Runtime only** verifies the runtime control principal.
Use it for direct recoveries and older incidents without a Tower link.

Try the complete flow locally with `./examples/evaluation-loop/run.sh --workload`.
The demo compares Tower and CLI exports, checks the journal digest and
rejects a substituted reviewer and a downgrade to runtime-only evidence.

## Export from Tower

1. Open **Inbox → Recent workload recoveries** as a risk reviewer or operator.
2. Identify the source, tenant, run and escalation ID. Confirm these independently
   with the incident owner. **Awaiting closure** indicates that Tower has observed
   the release and still needs the resolution event.
3. Choose **With Tower review** for linked recoveries. The button indicates
   a recorded request reference. Tower still needs to verify both chains.
   If the case requires Tower attribution, a **Runtime only** download is
   insufficient.
4. Save the file with the case. Obtain expected identifiers and trusted keys
   independently of the download.

Tower uses the runtime's audit credential. It checks the signed segment
against the final incident record already collected, then journals
`workload_incident_exported` with the exporter, source, tenant, escalation ID,
bundle version and canonical digest. A broken chain prevents download. The
inbox retains up to ten recent incident references per active runtime. Tower
reads up to 4,096 entries per chain within one 20-second deadline. For older
or longer histories use the CLI.

**Handle the bundle as sensitive.** It includes reviewer notes, identities,
run and trace identifiers and proof references. Other events in the segment
retain their type, time, sequence, digests and signature with a null payload.
Metadata can still reveal activity. The export role check applies to the
bundle. Tower viewers can read the signed journal, which can include
review findings. Keep sensitive case details in a restricted case system
and use a reference in the review reason. Apply incident retention and
disposal rules to any downloads.

## Export from audit archives

Use the [ordered audit export](GUIDE.md#11-verify-the-audit-trail-independently)
and pinned audit keys. Concatenate the unmasked entries from
`GET /v1/audit/entries` into a single ordered array. Include the history
from genesis through closure and all associated confirmations. A single
`{"entries":[...]}` page also works if it covers this interval.

```sh
ctx incident-export --entries entries.json --keys runtime-keys.json \
  --tenant-id "$TENANT" --escalation-id "$INCIDENT" > incident.json
```

For a later segment add `--continues last-verified-entry.json`. This
assumes you already verified that exact predecessor, as in `ctx audit-verify`.
Keep all six required entries in the new segment.

For combined evidence also collect the unmasked Tower journal. Start with
`GET /api/journal?from=1&limit=500` and concatenate the ordered entries
through the successful result. For a later start supply the trusted predecessor
with `--journal-continues last-verified-tower-entry.json`.

```sh
ctx incident-export --entries entries.json --keys runtime-keys.json \
  --tenant-id "$TENANT" --escalation-id "$INCIDENT" \
  --journal journal.json --tower-keys tower-keys.json --source "$SOURCE" > reviewed.json
```

Each CLI input file is limited to 64 MiB. Check the exit code before
distributing the output.

## Verify without a network connection

Use trusted runtime keys in the format of `GET /v1/audit/keys`, including
retired keys with their cutoffs. Obtain the expected tenant and `wq_…`
escalation ID from the case record. Accepting keys or identifiers supplied
only by the sender would let them substitute a different chain or incident.

For combined evidence pin the expected Tower source ID and separate journal
keys in the format of `GET /api/journal/keys`. Retain trusted historical keys
and cutoffs across rotations. Reusing a public key across chains fails
verification even under different key IDs.

```sh
ctx incident-verify --bundle reviewed.json --keys runtime-keys.json \
  --tenant-id "$TENANT" --escalation-id "$INCIDENT" \
  --tower-keys tower-keys.json --source "$SOURCE"
```

Require `scope: runtime_and_tower`. Supplying both `--tower-keys` and `--source`
rejects a runtime-only substitute. The report identifies `tower_reviewer`,
`tower_role` and the Tower request and result sequences. The separate
`reviewer` field names the principal that called the runtime.

For cases requiring [preventive enforcement](WORKLOAD_ATTESTATION.md#require-signed-tower-approval),
require the stronger check explicitly.

```sh
ctx incident-verify --bundle reviewed.json --keys runtime-keys.json \
  --tenant-id "$TENANT" --escalation-id "$INCIDENT" \
  --tower-keys tower-keys.json --source "$SOURCE" --require-tower-approval
```

This rejects even a correctly linked Tower review if the signed runtime
records lack enforcement evidence. Check `tower_approval_enforced: true`
and compare `tower_authorization.policy` and `kid` with the policy and key
expected for this case. A combined bundle from an earlier deployment can
verify with `tower_approval_enforced: false` when the flag is omitted.

To also require Tower protection from the moment the hold was written,
use [the opening requirements check](#verify-the-opening-requirements).

For runtime-only cases expect `scope: runtime`.

```sh
ctx incident-verify --bundle incident.json --keys runtime-keys.json \
  --tenant-id "$TENANT" --escalation-id "$INCIDENT"
```

To match the exact Tower download, add `--expected-sha256 "$DIGEST"`
using `bundle_sha256` from the independently verified
[Tower journal](tower/06-api.md#get-apijournalfromlimit-get-apijournalkeys).
The digest covers the [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785.html)
canonical JSON. Whitespace and object field order have no effect.

Require exit code 0 and `verified: true`. The report includes the incident
trigger, proof revision and digest, verifier key ID, executor generation,
runtime reviewer, reason, audit sequence references, number of withheld
payloads and bundle digest. Exit 1 indicates rejected evidence. Exit 2
indicates an input, key file or usage error.

## Verify the opening requirements

```sh
ctx incident-verify --bundle reviewed.json --keys runtime-keys.json \
  --tenant-id "$TENANT" --escalation-id "$INCIDENT" \
  --tower-keys tower-keys.json --source "$SOURCE" --require-pinned-approval
```

Require `tower_approval_pinned: true`. This includes the signed approval
checks and also establishes that the original hold required Tower and
permitted the journal key that signed the request. A valid approval under
a policy added after opening can have `tower_approval_enforced: true` and
`tower_approval_pinned: false`. The stricter option rejects that case.

New holds store `recovery_requirements` in the same guarded write that
installs quarantine. A late renewal that discovers expiry uses the same
rule. Renewals, remeasurement and escalation repair preserve these values.
The signed `escalation_opened` includes the original requirements. The
winning authorization and release both sign `recovery_requirements_sha256`,
the SHA-256 digest of their canonical JSON.

| Requirement | Check at recovery |
| --- | --- |
| Runtime reviewer | Must appear in both the original and current reviewer lists. |
| Tower required at opening | The active policy must still require Tower with the same source, workload audience and runtime control principal. |
| Tower signing key | Both the key ID and the Ed25519 public key must match an original pair that remains trusted. A reused ID with new key material fails. |
| Approval age | The shorter of the original and active limits applies, even if the current policy allows a longer window. |
| Tower added after opening | Active Tower checks apply. The controller must still be an original reviewer. |
| Older incident without a snapshot | The runtime enforces active policy. The verifier cannot establish original requirements. |

The runtime-only scope verifies the digest, original reviewer membership
and any required Tower policy in the runtime receipt. Only the combined
scope verifies the actual journal signature and its key against the opening.
The rules constrain trust. Keys and identities must still be provisioned
independently. Keep policy consistent when opening incidents, because the
replica that first writes a hold determines its initial requirements.

### Fingerprint format

The fingerprint lists contain distinct SHA-256 digests sorted in ascending
order. Each input is a canonical JSON array, with `id` equal to the incident
ID. The reviewer input is `["reviewer", id, principal]`. Tower authority
uses `["tower", id, source, audience, control_principal]`. A journal key
uses `["journal", id, kid, public_key]` with unpadded base64url key material.
The window is a separate integer in seconds. The worker status and schedule
omit these lists. Fingerprints can still reveal membership to a reader who
knows candidate identifiers. Protect them with the rest of the evidence.

These checks follow [OWASP's guidance on enforcing the selected authorization method](https://cheatsheetseries.owasp.org/cheatsheets/Transaction_Authorization_Cheat_Sheet.html).

## What the signatures establish

A `contextos.workload_incident.v1` bundle contains `tenant_id`,
`escalation_id`, `incident_version` and the smallest contiguous `entries`
array covering six disclosed runtime records.

| Signed record | Evidence checked |
| --- | --- |
| `escalation_opened` | The workload hold, trigger and affected revision identify this tenant and run. |
| `workload_renewal_authorized` | The verifier measurement replaces the prior proof and advances the revision. |
| `workload_renewed` | The confirmation points to the matching renewal authorization. |
| `workload_recovery_authorized` | The reviewer differs from the agent and admitting principal. The reviewed revision and statement digest match the measurement. |
| `workload_quarantine_released` | The runtime confirmed the guarded update and identified the winning authorization. |
| `escalation_resolved` | The incident was closed for this run. Administrative closure alone cannot establish release. |

The verifier checks Ed25519 signatures, tenant, sequence, hash links,
timestamps and retirement cutoffs throughout the segment. It recomputes all
six disclosed payload digests. It follows signed references because a late
renewal can open a hold during the write and a competing authorization may
never commit. An executor takeover can advance the generation without
changing the reviewed proof.

A `contextos.workload_incident.v2` bundle keeps the runtime interval and
adds `source` and a contiguous `journal_entries` array. Only two Tower
payloads are disclosed. Signed references establish order across clocks.

1. Tower signs `escalation_resolution_requested` with the authenticated
   operator or admin, owner and declarer snapshot, reason, source, tenant,
   agent, run and incident. The proof must match the runtime's revision,
   executor generation, digest, verifier key and measurement and expiry times.
   The reviewer must differ from the recorded owner and declarer.
2. The runtime includes the request sequence and record hash in
   `tower_review` on the recovery authorization and confirmed release.
3. Tower signs `escalation_resolution_result` with the same request details,
   a successful outcome and the exact release sequence and hash in
   `release_record`. A competing review, failed result or missing confirmation
   cannot complete this chain.

For a policy-enforced release the verifier also matches the control
principal, audience, source, key ID and approval window across the signed
records. It checks the Tower request time against the reviewed measurement
and both runtime authorization and release times. This requires synchronized
clocks. A combined bundle without enforcement uses the signed references
for ordering and makes no cross-clock freshness claim.

## Trust boundaries

The result establishes a signed historical account within these boundaries.
It cannot establish the entire tenant history, the run's current state,
the contents of withheld payloads or an external evaluator's correctness.
It relies on the runtime's signed assertions about policy and measurement.
Tower attests to the authenticated account and its authority. An API key
can represent a service or a person. The bundle cannot independently verify
identity-provider records, historical role assignments or which individual
used the account. The exporter can differ from the reviewer. A Tower request
reference grants no runtime permissions. A reviewer's name in a runtime
reason alone cannot establish Tower attribution.

If a confirmation was lost after commit, preserve the original evidence,
check the current workload status and investigate the audit delivery failure.
Do not repeat a recovery solely to produce a bundle. The evidence design
draws on the incident record integrity and provenance recommendations in
[NIST SP 800-61 Rev. 3, RS.AN-06 and RS.AN-07](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-61r3.pdf#page=37).
