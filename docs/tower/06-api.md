# 6. API reference

All `towerd` routes are under `/api`, take and return JSON, and authenticate with
`Authorization: Bearer <key>`, or, with `[sso]`, `Authorization: Bearer <ID token>`
from the organization's identity provider (see [Single sign-on](#single-sign-on)). Bodies are parsed strictly (duplicate keys rejected,
unknown fields rejected, 512 KiB at most).

```sh
export TOWER=http://127.0.0.1:8090
export KEY=dev-ciso-0123456789abcdef0123456789abcde
t() { curl -s -H "authorization: Bearer $KEY" -H 'content-type: application/json' "$@"; }
```

## Roles

| Role | Can |
|---|---|
| `viewer` | Read everything; ask; explain runs |
| `owner` | Viewer, plus declare agents of their `teams`, request waivers, draft intake reviews |
| `risk` | Viewer, plus declare any agent, review agents, create, activate and retire guardrails, decide waivers, draft guardrails and reviews, brief anomalies, investigate cases |
| `operator` | Viewer, plus endpoint policy drafting and release operations, the fleet kill switch, restore requests and independent approvals, anomaly briefs and case investigations |
| `admin` | Everything |

Every authenticated caller is a viewer. Separation of duties is enforced regardless of
role: see [Security](07-security.md#73-roles-and-separation-of-duties).

## Errors

```json
{"error": {"code": "forbidden", "message": "A guardrail is activated by someone other than its author."}}
```

| Status | `code` | When |
|---|---|---|
| 401 | `unauthorized` | Missing or unknown key |
| 403 | `forbidden` | Role missing, or separation of duties |
| 404 | `not_found` | No such agent, record, source or anomaly |
| 409 | `conflict` | Already decided, or not in the required state |
| 413 | `too_large` | Body over 512 KiB |
| 422 | `invalid` | Body fails validation, or a rule fails to evaluate |
| 422 | `intelligence` | The model declined, was cut off, or returned unusable output |
| 501 | `intelligence` | Intelligence is off |
| 502 | `runtime`, `intelligence` | A runtime or the model service failed |
| 503 | `unavailable` | Store or journal unavailable |
| 503 | `journal_pending` | Record committed via CAS outbox, but journal publish failed; recovered automatically on the next write or 30 s sweep |

## Single sign-on

Both routes are unauthenticated and answer `404` without `[sso]`.

### `GET /api/sso`

What the UI needs to start the authorization-code flow with PKCE: `issuer`,
`client_id`, `scopes`, `redirect_uri` and `authorization_endpoint` (from the issuer's
metadata; `null` until it has loaded).

### `POST /api/sso/token`

`{"code", "code_verifier", "nonce"}`: Tower exchanges the code at the issuer's token
endpoint (the UI may connect only to Tower), adding the client secret for a
confidential client, and returns `{"id_token", "principal_id", "roles", "teams"}` only
if it accepts the ID token itself and the token carries `nonce`. `401
sign_in_refused` when the identity provider refuses the code, `403` when the token is
not accepted or the person's groups grant no role, `429` when too many exchanges are
already in flight, `503` before the issuer's metadata has loaded.

## Read

### `GET /api/me`

```json
{"principal_id": "maya", "roles": ["owner"], "teams": ["support-ai"], "intelligence": null, "two_person_restore": true, "lifecycle_approval": true}
```

`intelligence` is the model name when enabled. A caller limited to some sources also
gets `"scope": {"sources": [...], "business_units": [...]}` and `"visible_sources"`, the
source ids that scope resolves to; both are `null` for the whole organisation. Such a
caller can use only the routes listed under *Tenant boundary* in
[operations](09-operations.md): elsewhere it gets `403`, and a target outside its scope
answers `404`.

### `GET /api/users`

Viewer. Who can use Tower and with which roles, and whose coding-agent devices are
whose:

```json
{"roles": [{"role": "risk", "grants": "Viewer, plus …", "people": 2}],
 "people": [{"principal_id": "maya", "roles": ["owner"], "teams": ["support-ai"], "via": ["key"], "last_seen": 1797000000}],
 "sso": true, "sso_groups": [{"group": "ai-risk", "roles": ["risk"], "teams": []}],
 "device_users": [{"user": "ana", "devices": [{"id": "dev_…", "hostname": "dev-laptop-3", "os": "linux", "revoked": false}]}]}
```

`people` lists every `[[api_keys]]` principal and everyone who signed in since this
replica started; `via` says how (`key`, `sso`), and `last_seen` is kept in memory by
each replica (`null` when not seen). Roles are granted by `[[api_keys]]` and
`[[sso.groups]]` only; the page shows them. Key digests are never returned.
`device_users` groups enrolled devices by the operating-system user who enrolled
them (`null` for devices enrolled before this was recorded).

### `GET /api/posture`

```json
{
  "now": "2026-10-21T16:23:40.120000Z",
  "agents": {"total": 1, "declared": 0, "reviewed": 0, "external_effects": 1, "irreversible_external": 0,
             "by_required_profile": {"contextos.durable-delegated+contextos.enterprise": 1},
             "by_lifecycle": {"undeclared": 1}},
  "findings": {"by_severity": {"critical": 1, "high": 3, "medium": 2}, "by_rule": {"undeclared_agent": 1, "…": 1}, "waived": 0},
  "anomalies": 0,
  "revoked_targets": 1,
  "riskiest": [{"key": "tenant_acme_prod/agt_support", "…": "agent row"}],
  "top_findings": [{"id": "undeclared_agent:tenant_acme_prod/agt_support", "…": "finding"}],
  "sources": [{"id": "acme-support-eu", "verified_to": 69, "head": 69, "broken": null, "last_error": null, "last_sync": "…", "revoked": 1}],
  "unattributed": 0, "guardrails": 0, "intelligence": null
}
```

`revoked_targets` counts each target switched off on at least one runtime once; a
source's `revoked` counts its own. `top_findings` holds up to eight open findings, worst
first: within a severity, those about a whole runtime lead, then the agents most at risk,
and every runtime's and agent's first comes before any second.

### `GET /api/agents?query=&profile=&lifecycle=&limit=&cursor=`

A page of agent rows in key order (`agents`) and `next_cursor`, `null` on the last
page: `limit` defaults to 500 (at most 1000) and `cursor` is the previous page's
`next_cursor`. The rows are a read model persisted in the store and shared by
replicas; after filtering a page can hold fewer than `limit` rows while more remain.
Agent rows: `key`, `agent_id`, `agent_urn`, `owner`, `team`, `business_unit`,
`lifecycle` (`undeclared` when not declared), `purpose`, `reviewed`,
`required_profile`, `capabilities`, `external`, `irreversible`, `models`, `sources`,
`runs`, `last_seen`, `findings` (counts per severity).

### `GET /api/inventory?kind=&shadow=&format=&limit=&cursor=`

Every agent, capability, adapter, model and owning team, as
[§4.11](04-governance-model.md#411-inventory) derives them. `kind` filters by kind,
`shadow=true` keeps rows seen in traffic and not declared, `format=csv` returns the
rows as CSV (`text/csv`, sets joined with `;`, cells starting with `=`, `+`, `-` or `@`
prefixed with `'`). JSON: a page of `items` in `kind:id` order, `shadow` (count over every
page), `generated_at` and `next_cursor` (`limit` and `cursor` as for `GET /api/agents`;
CSV holds every row).

### Incident cases

`GET /api/cases?status=` (viewer) lists cases newest first, without timelines;
`POST /api/cases` (operator or risk): `title`, `severity` (critical, high, medium, low),
`summary`, `links`; `GET /api/cases/{id}`; `POST …/{id}/notes` (`text`), `…/{id}/links`
(`kind`: finding, run, audit_entry, agent or anomaly; `ref`; optional `source`, `note`;
nothing else, so no payload is copied in), `…/{id}/status` (`status`, optional `owner`,
`reason`); `POST …/{id}/report` (optional JSON body `{"format"?: "json" | "markdown"}`,
default `"json"`) journals `case_exported` with the report's digest. Up to 500 timeline entries and links per case; a closed case refuses changes
(409). Journal: `case_opened`, `case_noted`, `case_linked`, `case_status_changed`,
`case_exported`.

### `GET /api/dashboard`

The governance dashboard (viewer): `held_effects` (`total`, top `agents`), `denials`
(`total`, top `by_reason`), `approvals_backlog` (`waiting`, top `by_capability`: requested
minus redeemed, denied and timed out, an estimate from audit events; `null` for a caller
limited to some sources, since it is counted across every source), `waivers.active`,
`policy_drift` (open drift, pack-version conflict and lifecycle-enforcement findings),
`break_glass_unreviewed`, `evidence` (`sources`, `broken`, per-chain `behind`), and
`ceilings`: per source and shared guarantee, read live with the source's `audit:read` key
(`GET /v1/guarantees`, `…/holds`), the resources holding capacity and the fullest one's
share of its limit, fullest first (`unavailable` when a runtime does not answer within
five seconds).

`release_refusals.total` counts verified release evaluation refusals including
refused admissions. `recent` gives up to ten events with source, audit sequence,
phase, reason and up to three unmet suites per event. A delegated run's
`evaluated_run_id` identifies the ancestor whose evidence failed. This is
history. For verified signed reports each suite also shows the key id,
completion time and statement digest. Tower omits the raw signature and
report reference from these summaries. A workload expiry includes
`workload.verified_kid`, `measured_at`, `expires_at` and `statement_sha256`.
The certificate hash and proof signature stay private. Check [current readiness](../RELEASE_EVALUATIONS.md) before retrying.

`workload_renewals.total` counts confirmed `workload_renewed` events.
`recent` lists up to ten handoffs with the run, agent, revision, verifier
key, expiry at renewal, certificate rotation flag and audit references.
An authorization may lose a race. It only appears in this list after the
runtime confirms the write. Read
[workload status](../WORKLOAD_ATTESTATION.md#renew-a-proof-or-rotate-a-certificate)
for the active binding.

### `GET /api/workload-alerts`

A viewer can poll this read-only feed without querying the runtime on
every request. Tower checks the clock against the most recent signed
measurement in each retained running run. An idle run can enter the
warning window without any new audit entries. The console checks every
ten seconds while visible. Use the SDK event hook for shorter intervals.

- `generated_at`, `enabled_sources` and `monitored` give the observation
  time, sources reporting a measurement policy, and monitored runs.
- `total` and `counts` cover all alerts in the window. `expiring` means
  the last third of the proof lifetime, up to five minutes ahead.
  `expired` begins at the expiry instant. `unconfirmed` means a newer
  authorization has no matching or later confirmation. `unknown` flags
  unavailable policy or timing evidence.
- `alerts` lists up to ten rows ordered by earliest expiry, with source,
  agent key, run id, last confirmed revision, expiry, state and stale flag.
  On renewal, a late confirmation for an older revision cannot roll back
  the displayed interval. The last reported policy may shorten it.
- `stale_sources` lists paused, unavailable, lagging or stale collectors.
  `window_limited` means older admissions have left the recent run window.
  Raise `collector.recent_runs` if active runs can leave this window.

These are estimates based on verified history and Tower's clock. Runs
that have passed a known deadline or left the running state are excluded.
An unconfirmed write may have succeeded. Check live workload status before
acting. This feed cannot attest to certificate lifetime or release readiness.

### `GET /api/access-review?days=&format=`, `POST /api/access-review/attest`

`days` 7 to 365 (default 90). JSON: `grants` (agent, owner team, capability, adapter,
packs, `status` `used`/`unused`/`never_used`, `last_used`), `stale_delegations`,
`dormant_agents`, `expiring_waivers`, `expiring_reviews` (within 30 days), `summary`
and `digest` (over the findings, not the time). `format=csv` returns the grants.
`POST …/attest` (risk): `{"days", "digest", "notes"}`; 409 when the digest no longer
matches the findings. Journal: `access_review_attested`.

### `GET /api/agents/{key}`

`key` is URL-encoded (`tenant_acme_prod%2Fagt_support`). Returns `row`, `facts` (see
[§4.4](04-governance-model.md#44-facts-what-guardrails-and-the-ai-read)),
`requirement` (`profile`, `profiles`, `reasons`, `features`, `controls`), `graph`,
`digest`, `findings` (including waived ones, with `waiver`), `anomalies`, `series`
(168 hourly buckets: `runs`, `effects`, `applied`, `refused`, `unknown`, `approvals`),
`runs` (the 25 most recent summaries) and `can_revoke`.

### `GET /api/readiness` and `POST /api/readiness/report` (viewer)

GET returns a [rollout assessment](../PLATFORM.md#decide-whether-to-expand)
with `schema_version`, `generated_at`, `scope` (`organisation` or `limited`),
`status` (`blocked`, `attention` or `ready`), blocker and advisory counts,
checks with affected counts, source evidence, agent and team totals,
finding counts, waivers and target hours. Limited assessments omit global
checks and agents spanning hidden sources. GET makes no journal entry.

POST with an empty body or `{}` exports a fresh assessment as a JSON file.
The `readiness_report_exported` journal payload contains `by`, `generated_at`,
`scope`, `status` and `report_digest` (SHA-256 of the exact response bytes).

### `GET /api/findings?severity=&agent=&rule=&include_waived=&limit=&cursor=`

```json
{"findings": [{
  "id": "controls_missing:tenant_acme_prod/agt_support:acme-support-eu",
  "rule": "controls_missing", "severity": "high",
  "agent": "tenant_acme_prod/agt_support", "source": "acme-support-eu",
  "title": "tenant_acme_prod/agt_support runs where required controls are not supported",
  "detail": "Its authority requires contextos.durable-delegated+contextos.enterprise; runtime acme-support-eu does not declare: authority.revocation, …",
  "remediation": "Enable the controls on that runtime (and record conformance evidence), or narrow the agent's capabilities.",
  "evidence": {"source": "acme-support-eu", "missing": ["…"], "required_profile": "…"},
  "waiver": null,
  "status": "open", "first_seen": "2026-12-19T10:00:00Z", "owner": "maya",
  "team": "support", "version": "…",
  "deadline": {"due_at": "2026-12-22T10:00:00.000000Z", "overdue": false}
}], "total": 1, "next_cursor": null,
"summary": {"open": 1, "unassigned": 0, "overdue": 0, "untracked": 0, "critical": 0, "high": 1}}
```

Paged by finding id (`limit` default 500, at most 1000; `cursor` from `next_cursor`).
`priority=true` sorts by severity then id. Restart pagination when changing
the sort or filters. Filter by `team`, `owner` and `queue` (`all`, `mine`,
`unassigned`, `urgent`, `overdue`, `untracked`). Urgent includes critical and
high. `total` counts every match. `summary` counts open findings before
applying owner, queue and pagination. A null deadline on an open finding
means there is no active tracking clock yet.

Findings are computed when read; every minute Tower records how each one changes in
its journal: `agent_finding_opened`, `agent_finding_escalated` (more severe),
`agent_finding_reopened`, and `agent_finding_resolved` with `resolution` `cleared` or
`waived`. `status` is `open` or `resolved` (a waived finding is resolved), and
resolved findings are kept for 30 days. Risk alerts (`[[endpoints.alerts]]`) send the
openings, escalations and reopenings.

### `POST /api/findings/assign` (operator or risk)

`{"id":"<finding id>","owner":"maya","expected_version":"…","reason":"On call"}`
records the actor, previous and new owner, reason and new version in
`agent_finding_assigned`. Use a principal id of 1–128 bytes. An optional
reason takes 1–2048 bytes. Send the opaque `version` from GET as
`expected_version` to reject stale edits. Older clients can omit it.
Refresh after a 409 conflict. Hidden, cleared and waived findings return
404. Assigning a new finding starts tracking immediately.

### `GET /api/anomalies`

```json
{"anomalies": [{"agent": "…", "metric": "refused", "hour": 494896, "value": 30, "baseline": 1.0,
  "title": "…: 30 refused in the last hour (usual 1.0)"}]}
```

### `GET /api/approvals`

Approval quality (viewer), folded from the runtimes' `approval_requested`,
`approval_redeemed`, `approval_review_too_fast`, `approval_step_up_refused`,
`approval_timed_out` and `approval_denied` events:
`buckets_seconds` (upper bounds of the decision-time buckets), then `capabilities` and
`approvers`, each row with `requested`, `redeemed`, `decision_seconds` (one count per
bucket, then slower), `untimed`, `within_ten_seconds`, `refused_too_fast`,
`refused_step_up`, `timed_out`, `denied`, `overridden` (redemptions whose
`guard_reasons` is not empty), `denial_rate` (denied of decided) and `override_rate`
(overridden of redeemed; null without data). Decision time is from the gateway's own request time to the fastest
approver's `decided_at`, as the approval service reports it.

### `GET /api/approval-requests?status=open|decided`

Viewer, within their sources. `{"enabled", "requests": [...]}` with each request's
`id`, `source`, `capability`, `role`, `requester`, `run_id`, `opened_at`,
`expires_at`, `status` (`open`, `approved`, `denied`), `expired`, `decision`, `reason`,
`channel` (where it was decided: `tower` or `slack`),
`tiers`, `tiers_reached`, `can_decide` and `on_behalf_of` (whom the caller would decide
for, as a delegate). `arguments`, `amount` and `purpose_id` are included for callers who
may decide it and for risk reviewers. Waiting requests are oldest first; decided ones
newest first; 200 at most.

### `POST /api/approval-requests/{id}/decide`

An eligible approver (see `[approval_service]` in [operations](09-operations.md)):
`{"decision": "approved" | "denied", "reason"}`. `403` when the caller may not decide it
(yet), or started the run; `404` outside the caller's sources; `409` when it is already
decided or has expired.

### `POST /approval-service/v1`

The runtimes' approval service contract, authenticated with a runtime key from
`[[approval_service.gateways]]`: `{"op": "request", "run", "binding", "action_digest"}`
opens a request (the same action always gets the same id) and answers
`{"approval_request_id"}`, or `422 unrouted` when no route covers it.
`{"op": "lookup", "action_digest"}` answers `{"approval": null}` until a decision, then
the decision material. Each runtime sees only its own requests.

### `POST /authority-service/v1`

The runtimes' authority service contract, authenticated with a runtime key from
`[[authority_service.gateways]]`: `{"run", "binding"}` answers the authority facts for
that one action (`authenticated`, `leaf_grant_ref`, `grants`, `observations`,
`run_links`), or `403 not_granted` with the reason when no rule covers it. `422` for a
binding that does not match the run. See `[authority_service]` in
[operations](09-operations.md).

### `POST /constraints-service/v1`

The runtimes' constraints service contract, authenticated with a key from
`[[constraints_service.gateways]]`: `{"run", "required_controls", "action_digest"}`
answers `{"observations"}`, one attestation per required control, `allow` or `deny`.

### `GET /api/authority-grants?cursor=&limit=&status=active|revoked&run_id=`

Viewer, within their sources. `{"enabled", "grants": [...], "next_cursor"}`: each grant's
`id`, `status`, `source`, `tenant`, `rule`, `run_id`, `root_run_id`, `subject`,
`root_subject`, `delegated_levels`, `capability`, `purpose`, `scope`, `revision`,
`issued_at`, `expires_at` and `revoked` (`by`, `reason`, `at`). Grants are in id order,
up to `limit` (default 100, at most 500) per page; pass `next_cursor` back as `cursor`
for the next page. A filtered page may hold fewer rows than `limit`.

### `POST /api/authority-grants/{id}/revoke`

Operator, within their sources: `{"reason"}` (up to 500 bytes). Revocation is final and
journaled (`authority_grant_revoked`); `409` when already revoked, `404` outside the
caller's sources.

### `POST /approval-channels/slack/{channel}`

The Interactivity Request URL of the Slack app behind a `slack` channel with buttons.
Slack calls it with a signed, form-encoded `payload`. `401` when the signature does not
verify or is more than five minutes old, `403` for another workspace, `404` for a
channel without buttons; otherwise `200`. The outcome is posted to the click's
`response_url` on `hooks.slack.com`. See `[approval_service]` in
[operations](09-operations.md).

### `GET /api/spend?hours=&group=&format=`

Model spend over the last `hours` (24, 168 or 720; default 24), grouped by `agent`
(default), `team`, `business_unit` or `owner` (from the declaration, `(undeclared)`
otherwise), `tenant` (an agent seen in several tenants counts under
`(several tenants)`, never split by guess) or `model`. `format=csv` returns the rows as
CSV for chargeback (`chargeback.csv`: cost in dollars and hundredths of a cent, verified,
self-reported and uncovered usage in separate columns; fields quoted, formulas
neutralised); `ctx chargeback` builds the same rows offline from a verified export. Rows are
ranked by cost, then tokens; at most 500 are returned (`total_rows` counts all). The
series is hourly, or daily for 720 hours. Costs are in hundredths of a cent; see
[§4.10](04-governance-model.md#410-model-spend).

```json
{"from_hour": 494880, "to_hour": 494904, "bucket_hours": 1, "group": "agent",
 "totals": {"calls": 2, "verified_calls": 1, "tokens": 43000, "cost_units": 9000,
   "verified_tokens": 3000, "verified_cost_units": 9000, "self_reported_tokens": 40000,
   "self_reported_cost_units": 0, "uncovered_tokens": 500, "uncovered_cost_units": 0,
   "refused": 1, "claimed": 1, "unsettled_claims": 0},
 "rows": [{"key": "tenant_acme_prod/agt_support", "agent_id": "agt_support", "team": "support-ai",
   "owner": "maya", "usage": {"…": "as totals"}, "models": ["gpt-5"]}],
 "total_rows": 2,
 "series": [{"hour": 494880, "tokens": 0, "cost_units": 0, "verified_tokens": 0,
   "self_reported_tokens": 0, "uncovered_tokens": 0, "refused": 0}],
 "refusals": {"budget_tokens_exhausted": 1}}
```

Team and model rows carry `agents` (how many agents contributed); model rows' `usage`
has `calls`, `tokens`, `cost_units` and `verified_tokens`.

### `GET /api/agents/{key}/spend?hours=`

One agent's spend over the window: `usage`, `since_start` (since Tower started
reading), `models` (ranked), `refusals` by reason and `series`. `404` for an agent
Tower has not seen run.

### `GET /api/runs?agent=&status=&capability=&refused=&limit=`

Recent run summaries, newest first (`limit` up to 500): `source`, `run_id`, `agent`,
`trace_id`, `pack_ref`, `intent`, `parent_run_id`, `status`, `admitted_at`, `last_at`,
`effects`, `refused`, `unknown`, `decisions`, `capabilities`, `refusal_reasons`.

### `GET /api/runs/{source}/{run}/evidence`

The run's evidence bundle, fetched from its runtime with Tower's `audit:read` key.
Journalled as `evidence_accessed`.

### `GET /api/changes`, `GET /api/sources`

The fleet change feed (newest 200), and each source with its business unit, region,
environment, `can_revoke`, verification `state`, `mode`, `tenant`, `packs`, `guards`
and declared `controls`. Where available, `guards.release_evaluations` gives
the rule count, whether any rule covers all agents, and counts of rules with
expiry and evaluator lists. `signed_suites` counts distinct suites requiring
signatures across the deployment. `workload_max_age_seconds` gives the maximum
age of a workload measurement when attestation is enabled. A null policy means off. Older sources omit it.

### `GET /api/sources/health`

Each source's collector, most useful for on-call: `origin` (`config` for
`towerd.toml`, `console` when added here), `state` (`current`, `starting`, `stale`,
`error`, `stopped`, `broken`, `paused`, or `unavailable` when this replica cannot read
a console source's keys), `verified_to`, `head`, `lag`, `last_sync`,
`last_sync_age_seconds`, `last_error`, `broken`, `unattributed`, `can_revoke`, who
added it and the last change with its reason. Admins also see `keys`: the variable
names and file paths the keys are read from, never the keys. The response also gives
when this replica last converged (`reconciled_at`, `reconcile_error`) and
`stale_after_seconds`.

### `GET /api/journal?from=&limit=`, `GET /api/journal/keys`

Tower's signed journal (newest `limit` when `from` is omitted; at most 500 per page) and
its public key. `/api/journal/keys` needs no authentication, like a JWKS endpoint. Pages
carry `trimmed_through`: with `[journal_archive] trim_after_archive`, entries through it
are in the archive only, and a `from` at or below it answers `410 journal_trimmed`.

## Change

### `PUT /api/agents/{key}/declaration` (owner of the team, or risk)

```sh
t -X PUT "$TOWER/api/agents/tenant_acme_prod%2Fagt_support/declaration" -d '{
  "owner": "maya", "team": "support-ai", "business_unit": "Customer Operations",
  "purpose": "Refunds damaged deliveries up to the order amount; never without identity verification.",
  "users_served": "customers", "lifecycle": "proposed",
  "data_categories": ["orders", "payments"], "regulatory_contexts": [],
  "risk_tier": "high", "models": ["claude-opus-5-5"]
}'
```

`risk_tier` (optional): `low`, `limited`, `high`, `prohibited`. `models` (optional, up
to 64): the models the agent is declared to use, as `id` (any version) or
`id@version`; a model seen in its runs and not listed is a shadow row.
`users_served`: `internal`, `customers`, `public`. `lifecycle`: `proposed`, `approved`,
`pilot`, `production`, `deprecated`, `suspended`, `retired` (see lifecycle changes below). An owner can only declare for teams in their
`teams` and cannot move another team's agent. Journal: `agent_declared`.

### `POST /api/agents/{key}/review` (risk; not the owner or declarer)

```sh
t -X POST "$TOWER/api/agents/tenant_acme_prod%2Fagt_support/review" -d '{
  "decision": "approved", "notes": "Refunds are compensatable and behind the finance gate above 3000.",
  "conditions": ["pin model_profile before the next release"], "valid_days": 180
}'
```

`decision`: `approved`, `changes_requested`, `rejected`. Approval needs a declaration.
Records the current capability list, graph digest and required profile. Journal:
`agent_reviewed`.

### Lifecycle changes

```sh
t -X POST "$TOWER/api/agents/tenant_acme_prod%2Fagt_support/lifecycle" \
  -d '{"to": "suspended", "reason": "Refund disputes under investigation (INC-42)"}'
t -X POST "$TOWER/api/lifecycle-requests/$ID/approve"     # risk; not the requester, owner or declarer
```

`POST /api/agents/{key}/lifecycle` (owner of the team, or risk): `to` must follow the
current stage ([§4.7](04-governance-model.md#47-reviews-drift-and-waivers)); `reason`
10 to 2048 characters; one waiting request per agent (409 otherwise); requests lapse
after 7 days. `GET /api/lifecycle-requests?agent=` (viewer) lists them, newest first,
with `status` `requested`, `applied`, `rejected`, `cancelled`, `expired` or `failed`.
`…/{id}/approve` (risk; not the requester, owner or declarer; `to = approved` needs a
current approved review) applies the change and returns the request with `results`, one
per runtime: `ok`, or `error`, or `skipped` for a resume where the agent's revocation is
not the suspension's. A move to `suspended` or `retired` revokes on the controlled
sources the agent was seen on, else on those verified to govern the tenant its key
names; when there are none it answers `409 lifecycle_unenforceable` and changes
nothing (the request stays waiting). `…/{id}/reject` (risk, not the requester), `…/{id}/cancel` (the
requester).

With `[governance] lifecycle_approval` on (the default), `PUT …/declaration` creates an
agent only at `proposed` (422 otherwise) and refuses a changed `lifecycle` for an
existing one (409).

### Guardrails (risk)

```sh
# preview impact without saving
t -X POST $TOWER/api/guardrails/preview -d '{"rule": {"!": {"var": "reviewed"}}}'
# → {"valid": true, "checks": […], "evaluated": 1, "violating": ["tenant_acme_prod/agt_support"], "errors": []}

# save a draft (must evaluate on every agent without error)
t -X POST $TOWER/api/guardrails -d '{"title": "Agents are reviewed", "severity": "high",
  "rule": {"!": {"var": "reviewed"}}, "remediation": "Run an intake review."}'
# → 201 {"id": "01a15f3b1efe", "status": "draft", "created_by": "risk-a", …}

t -X POST $TOWER/api/guardrails/01a15f3b1efe/activate   # a different risk reviewer
t -X POST $TOWER/api/guardrails/01a15f3b1efe/retire
```

`GET /api/guardrails` lists them with their current `impact`. Journal:
`guardrail_drafted`, `guardrail_activated`, `guardrail_retired`.

### Waivers

```sh
# owner
t -X POST $TOWER/api/waivers -d '{"rule": "unresolved_effects", "agent": "tenant_acme_prod/agt_support",
  "reason": "Provider outage INC-42; reconciling with finance", "days": 7}'
# risk, not the requester
t -X POST $TOWER/api/waivers/<id>/decide -d '{"approve": true, "reason": "Tracked in INC-42"}'
```

Journal: `waiver_requested`, `waiver_decided`.

### `POST /api/sources/probe`, `POST /api/sources` (admin)

```sh
t -X POST $TOWER/api/sources/probe -d '{"id": "us-claims", "url": "https://contextos.us.internal",
  "token_file": "/run/secrets/us-claims-audit", "control_token_env": "TOWER_US_CLAIMS_CONTROL",
  "business_unit": "Claims"}'
# → {"tenant_id": "tenant_claims", "scopes": ["audit:read"], "can_revoke": true, "warnings": [], …}
t -X POST $TOWER/api/sources -d '{"source": {…the same…}, "reason": "CHG-311: claims agents go live"}'
```

A source names each key by reference: exactly one of `token_env` (a variable on every
Tower host) or `token_file` (an absolute path to a mounted secret), and at most one of
`control_token_env` / `control_token_file`. The probe changes nothing: it loads the keys
on this replica, reads `/v1/deployment` and the audit signing keys with the read key,
and refuses a read key without `audit:read` (`source_scope_missing`), a control key for
another tenant (`source_tenant_mismatch`) or without `control`, keys this replica cannot
read (`source_key_unavailable`), a taken id (`source_exists`) and a tenant another
source already governs (`tenant_governed`). It warns when the read key holds more than
`audit:read`. Adding probes again, then stores the definition and the tenant; every
replica starts collecting within `[collector] reconcile_ms`. Journal: `source_added`
(id, URL, tenant, key references, who, why).

Any variable name or file path works for a key reference, with these exceptions, each
refused with `422 invalid` naming the field:

- `token_env` / `control_token_env` may not name a variable Tower reads its own secrets
  from (`[journal] signing_seed_env`, the Postgres `url_env`, `[intelligence]
  api_key_env`, `[sso] client_secret_env`) or a platform credential variable
  (`AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, `GOOGLE_APPLICATION_CREDENTIALS`,
  `AZURE_CLIENT_SECRET`, `GITHUB_TOKEN`, `VAULT_TOKEN`, `DATABASE_URL` and similar).
- `token_file` / `control_token_file` is resolved, symlinks followed (a Kubernetes
  secret volume mounts each key as a link into `..data/`, which is accepted), and
  neither the path as written nor the resolved path may lie under `/etc`, `/proc`,
  `/sys`, `/dev`, `/root`, `/boot` (or their macOS `/private/…` spellings) or the
  pod's own service-account mount (`/var/run/secrets/kubernetes.io`,
  `/run/secrets/kubernetes.io`). Secret volumes at any other path, and Docker secrets
  under `/run/secrets/<name>`, are accepted.
- Outside development mode the `url` may not name a loopback, link-local (including
  IPv4-mapped IPv6 forms such as `[::ffff:127.0.0.1]`), unspecified or cloud metadata
  host.

### `POST /api/sources/{id}/{action}` (admin)

`{"reason": "…"}` is required. Actions:

| Action | Effect | Journal |
|---|---|---|
| `pause` / `resume` | Stop or restart reading the chain on every replica; verified history stays | `source_paused` / `source_resumed` |
| `retry` | Clear a broken mark and verify again from the last verified entry | `source_retried` |
| `reload` | Read the keys again from their references (a rotated secret file) | `source_keys_reloaded` |
| `remove` | Console sources only (`409 source_in_config` for `towerd.toml` ones) | `source_removed` |

Pausing an already paused source, or resuming a running one, is `409`.

### `POST /api/fleet/revoke`, `POST /api/fleet/restore` (operator)

```sh
t -X POST $TOWER/api/fleet/revoke -d '{"kind": "agent", "target": "agt_support",
  "reason": "INC-77: refunds misfiring", "sources": null}'
# → {"results": [{"source": "acme-support-eu", "ok": true}]}
```

`kind`: `agent`, `capability`, `pack`, `adapter`, `principal`, `user`, `delegation`.
Applies to every source with a control key (or the listed `sources`), all at once, each
through its own `POST /v1/revocations`. Journal: `fleet_revoked` / `fleet_restored`,
written before any runtime is called.

A source that does not confirm (unreachable, timing out or answering with an error)
gets `"ok": false, "queued": true`: the change waits in a durable outbox in Tower's
store, and every replica retries it every 5 seconds, backing off to 5 minutes, until
the runtime confirms. Revoking and restoring are idempotent at the runtime, so
retries are safe. A later change for the same kind, target and source replaces the
queued one, so a restore never overtakes the revocation it followed. Two-person
restores and lifecycle suspensions are queued the same way.

### `GET /api/revocations/pending` (viewer)

```sh
t $TOWER/api/revocations/pending
# → {"pending": [{"source": "acme-support-us", "revoke": true, "kind": "agent",
#     "target": "agt_support", "reason": "…", "queued_at": "…", "attempts": 3,
#     "retry_after": 1766140000, "last_error": "…"}]}
```

Kill-switch changes not yet confirmed by a runtime, oldest first, at most 400.

### `GET /api/compliance`, `POST /api/compliance/report` (viewer)

Live compliance coverage mapped to `soc2`, `iso42001`, `eu-ai-act`, `nist-ai-rmf`, and
`owasp-agentic` from verified audit events and open findings (`?framework=` and
`?source=` filters). `POST /api/compliance/report` accepts `{"framework"?: "...",
"source"?: "...", "format"?: "markdown" | "json"}` (default `"markdown"`), journals
`compliance_report_exported`, and always sets `certification: false`.

### `GET /api/break-glass` (viewer), `POST /api/break-glass/review` (risk)

Lists break-glass grants seen in verified runtime audit chains and records an
after-the-fact review (`{"source", "grant_id", "notes"}`, notes 20–4096 characters) by a
`risk` reviewer other than the principal who opened the grant.

With `[governance] two_person_restore` (the default), `POST /api/fleet/restore` answers
`409 two_person_required`: restores go through a request and a second operator's
approval (below). `GET /api/me` reports the setting as `two_person_restore`.

### `GET /api/revocations` (viewer)

What is switched off right now on every source, who did it, when, and what it stops.

```sh
t $TOWER/api/revocations
# → {"revocations": [{"source": "acme-support-eu", "kind": "capability",
#      "target": "adp_payments.issue_refund", "reason": "INC-7 (via Tower, oncall)",
#      "by": "svc_tower_control", "via_tower": "oncall", "at": "…", "sequence": 412,
#      "provenance": "verified", "mismatch": false,
#      "affected": ["tenant_acme_prod/agt_support"], "refusals": 3}],
#    "mismatches": 0, "pending_requests": 0, "two_person_restore": true,
#    "sources": [{"id": "acme-support-eu", "live": "read"}]}
```

A caller limited to some sources gets its sources only, and `pending_requests` is
`null`: restore requests act on every runtime.

Each source's live list (`GET /v1/revocations`, read with its control key, 5 s timeout)
is reconciled with the revocations Tower verified in its audit chain:

| `provenance` | Meaning |
|---|---|
| `verified` | In force on the runtime and recorded in its verified chain |
| `runtime_only` | In force, not yet in the chain Tower verified (collector lag, or a chain Tower stopped reading) |
| `chain_only` | In the verified chain, but the runtime does not list it (its store changed behind its audit) |
| `chain` | From the chain alone: Tower holds no control key, the source is paused, or the live read failed (`sources[].live` says which) |

`runtime_only` and `chain_only` are counted in `mismatches`. `by` is the runtime
principal; `via_tower` is the Tower user when the change came through Tower.
`affected` lists the agents on that source whose runs it stops (agent, principal, pack
and tenant targets from admissions; capability and adapter targets from the authority
graph); `refusals` counts `revoked_<kind>` refusals of those agents in the activity
window.

### Restore requests (operator)

```sh
R=$(as $ONCALL -X POST $TOWER/api/revocations/restore-requests -d '{"kind": "capability",
  "target": "adp_payments.issue_refund", "reason": "INC-7 resolved: fix deployed", "sources": null}' | jq -r .id)
as $ONCALL -X POST $TOWER/api/revocations/restore-requests/$R/approve   # 403: not the requester
as $RB -X POST $TOWER/api/revocations/restore-requests/$R/approve       # restores, per-source results
t $TOWER/api/revocations/restore-requests                                # newest first
```

| Route | Who | Effect |
|---|---|---|
| `POST /api/revocations/restore-requests` | operator | `{kind, target, reason (≥ 10 chars), sources?}`; one open request per target (`409`); expires after a day |
| `POST …/{id}/approve` | operator, not the requester | marks it approved (once: a second approval is `409`), then restores on each source; `status` becomes `restored`, `partially_restored` or `failed`, with `results` |
| `POST …/{id}/cancel` | the requester | withdraws a waiting request |
| `GET /api/revocations/restore-requests` | viewer | the last 200 requests, newest first |

Journal: `restore_requested`, `restore_approved` (before any runtime is called),
`restore_executed` (with per-source results), `restore_cancelled`.

### `GET /api/inbox?source=&agent=&team=` (viewer)

Every active runtime's open escalations, oldest first. Each runtime is read
concurrently (`GET /v1/escalations`, up to 1000, 10 s each); one that cannot be read
is reported in `sources` with its error, never silently left out.

```sh
t $TOWER/api/inbox
# → {"open": 1, "at": "…", "sources": [{"source": "acme-support-eu", "ok": true, "open": 1,
#     "truncated": false, "can_resolve": true}],
#    "items": [{"source": "acme-support-eu", "escalation_id": "esc_…", "kind": "policy",
#      "run_id": "r1", "operation_id": "refund:1", "capability_id": "adp_payments.issue_refund",
#      "reason_codes": ["fraud_signal_high"], "opened_at": "…", "age_seconds": 5400, "reopened": 0,
#      "agent": "tenant_acme_prod/agt_support", "owner": "Support AI lead", "team": "support-ai",
#      "declared": true, "can_resolve": true, …}]}
```

For unfiltered requests, `rollout` gives an independent risk reviewer or
operator their next [policy rollout](10-policy-rollouts.md) task. The object
contains `id`, `ticket`, `by` (requester), `since` (last decision time),
`action` (`review`, `start`, `observe`, `investigate`, `promote` or `verify`),
`completed` and `total`. Progress counts qualified pilot devices during
observation and the last reported fleet digest during delivery verification.
The field is null for scoped queries and callers with no task.
`rollout_unavailable: true` indicates that the task could not be determined.
The runtime escalation count `open` and list `items` remain independent.

A `policy` item records a policy decision to escalate. An `outcome_missed`
item records an effect whose outcome missed its deadline.
A `workload_quarantine` item identifies a loss of trust for an attested run. For active holds, `workload_review`
includes the proof revision, executor generation and one of `not_running`,
`unverified`, `awaiting_measurement`, `policy_mismatch` or `review_required`. Verified views also
include the verifier key ID, measurement time, expiry and statement digest.
The runtime withholds the signature and certificate fingerprint. For
protected tenants, `tower_policy` gives the expected source, audience,
control principal and effective approval window. It contains no trusted
public keys. `tower_required_at_open: true` marks a hold that required
Tower from the start. `policy_mismatch` blocks recovery when the current
rules or Tower signing key cannot satisfy the original hold. Check the
[opening requirements](../INCIDENT_EVIDENCE.md#verify-the-opening-requirements).

Tower attributes `agent` from the verified chain using
the run's admission while it is in Tower's recent-run window, then an index of
escalated runs (the newest 100 000, saved with the checkpoint) filled when the
`escalation_opened` entry is collected. It is null when neither holds the run (the
entry not yet collected, or evicted from the index); the item is still listed but
cannot be resolved from Tower. `can_resolve` is false for a runtime Tower holds no
control key for.

### `POST /api/inbox/{source}/{escalation_id}/resolve` (risk or operator)

```sh
t -X POST $TOWER/api/inbox/acme-support-eu/esc_…/resolve \
  -d '{"resolution": "handled", "reason": "Fraud team cleared the customer"}'
# → {"source": "acme-support-eu", "escalation": {…, "status": "resolved",
#     "resolution": {"outcome": "handled", "reason": "… (via Tower, risk-a)", "by": "svc_tower_control", …}}}
```

`resolution`: `handled` or `dismissed`; `reason` up to 900 bytes. The escalation is
read from the runtime, not from the request; whoever declared or owns its agent is
refused (`403`). `409 agent_unattributed` when Tower has not attributed the escalation
to an agent (see above), as separation of duties cannot be checked; resolve it on the
runtime instead. `409 no_control_key` without a control key for the runtime, `404`
when it is no longer open, `409 conflict` when it was resolved meanwhile. Resolving
records what a person did; it grants nothing, and a retried call still goes through
policy and approvals. Journal: `escalation_resolution_requested` before the runtime
is called, `escalation_resolution_result` (with `ok` and any `error`) after.

An active workload quarantine refuses ordinary resolution with `409`.
After release or termination, any remaining incident may be closed normally.

### `POST /api/inbox/{source}/{escalation_id}/recover-workload` (operator)

Use the values from a fresh `workload_review` in state `review_required`.
Record the findings in a nonblank reason of up to 900 bytes.

```sh
t -X POST $TOWER/api/inbox/acme-support-eu/wq_…/recover-workload \
  -d '{"expected_revision":2,"executor_generation":1,"reason":"Reviewed fresh platform proof and passing refund suite"}'
```

When `workload_review.tower_policy` is present, include the policy and
statement digest the operator actually reviewed. This example uses the
reviewed inbox item saved in `item.json`.

```sh
jq '.workload_review | {
  expected_revision: .revision, executor_generation,
  expected_tower_policy: .tower_policy, expected_statement_sha256: .statement_sha256,
  reason: "Reviewed fresh platform proof and passing refund suite"
}' item.json > review.json
t -X POST "$TOWER/api/inbox/$SOURCE/$INCIDENT/recover-workload" -d @review.json
```

A missing or changed policy, mismatched source or changed measurement
returns `409`. Refresh and review the new evidence. For protected tenants,
Tower supplies the full signed request to the runtime. The runtime checks
its own [approval policy](../WORKLOAD_ATTESTATION.md#require-signed-tower-approval)
and returns `tower_authorization` with the key ID and policy on success.

Tower rereads the open incident and enforces attribution, control key
availability and owner and declarer separation. A changed proof or
generation returns `409`. The runtime must name the source control principal
in [quarantine reviewers](../WORKLOAD_ATTESTATION.md#quarantine-a-run-on-loss-of-trust).
It independently checks the principal, release, proof, ancestors and run.
The request and result use the same journal events as ordinary resolution,
with `resolution` set to `recover_workload` and the observed proof details.
Tower signs the account, role and ownership snapshot in the request. It
sends the journal sequence and hash to the runtime in `tower_review`.
Upgrade runtimes before Tower so they accept the new field.

A successful response includes `source` and an `escalation` receipt with
`current`, `authorization_sequence` and `escalation_resolved`. When the
runtime records the release confirmation it returns `release_record`
with its sequence and hash. Tower journals both references in the result.
If `escalation_resolved` is false, check whether the incident still needs closing. If a response
is lost, consult current runtime status before trying again.

### `POST /api/inbox/{source}/{escalation_id}/incident-export` (risk or operator)

`GET /api/inbox` includes a separate `recoveries` list for these roles.
The list uses the same filters as the open queue. Rows contain `source`,
`tenant_id`, `run_id`, `escalation_id`, `agent`, `team`, `released_at`,
`closed`, `tower_linked` and `chain_broken`. A true `tower_linked` indicates
that the release contains a request reference. Verification happens at export.
The collector retains the ten most recent
workload incident references per active source. An authorization alone
never adds a recovery to the list.

```sh
t -X POST "$TOWER/api/inbox/$SOURCE/$INCIDENT/incident-export" -d '{}' > incident.json
ctx incident-verify --bundle incident.json --keys runtime-keys.json \
  --tenant-id "$TENANT" --escalation-id "$INCIDENT"
```

The response is a [workload incident bundle](../INCIDENT_EVIDENCE.md) for
a closed recovery. Review reasons also appear in the viewer-readable Tower
journal, so use case references for sensitive details. Tower checks the
signed segment against the last incident hash it collected, then writes
`workload_incident_exported` to its journal with the source, tenant, incident,
exporter, `incident_version` and `bundle_sha256`. The runtime only needs to grant
`audit:read` for export. Tower reads up to 4,096 entries per chain in pages
of 128 within a shared 20-second deadline.
An unavailable source returns `502`. An incomplete incident or a chain
mismatch returns `409`. Use the CLI with the audit archive for older
incidents or an interval outside the window.

### `POST /api/inbox/{source}/{escalation_id}/incident-export/with-review` (risk or operator)

This route also verifies the signed Tower request and successful result
against the exact runtime release. It returns a v2 bundle with the source ID
and journal interval. Missing or mismatched evidence returns `409` without
falling back to the runtime-only route. The same limits and journal logging apply.

```sh
t -X POST "$TOWER/api/inbox/$SOURCE/$INCIDENT/incident-export/with-review" -d '{}' > reviewed.json
ctx incident-verify --bundle reviewed.json --keys runtime-keys.json \
  --tenant-id "$TENANT" --escalation-id "$INCIDENT" \
  --tower-keys tower-keys.json --source "$SOURCE"
```

Add `--require-tower-approval` to require proof of runtime enforcement.
Use `--require-pinned-approval` to also verify the original requirement and
the signing key's membership at opening.

### Reviewed coding-agent policy rollouts

All routes below are relative to `/api/endpoints/rollouts`. See the
[rollout guide](10-policy-rollouts.md) for operator steps and health checks.

| Method and suffix | Role | Contract |
|---|---|---|
| `GET` | viewer | `rollouts` (up to 50 summaries), `open_rollout`, live `impact`, signed `releases`, `max_pilot`, `require_rollout` and `registry` capacity |
| `GET /targets?q=&pending=false&offset=0` | viewer | Up to 50 fleet followers sorted by ID and a matching `total`. Search by hostname, OS, device ID or enrollment ID. Pending means the current fleet digest was absent from the last recorded application. Pinned, temporary pilot and revoked devices are excluded. |
| `POST /preview` | viewer | `{"digest":"sha256:…","pilot":["dev_…"]}` returns `plan`, `plan_digest`, `changes` and live `impact`. No mutation. Use `[]` for initial deployment or a signed suspension. |
| `POST` | operator | Send the same `digest` and `pilot` plus `plan_digest`, `ticket` (1–128 bytes) and `note`. Returns a pending rollout with its `id`. |
| `GET /{id}` | viewer | JSON change record with `rollout` including plan and history, `changes`, live `impact`, pilot `gate`, `can_rollback` and any `blocked` reason. The gate includes device results and is frozen on promotion or withdrawal. |
| `POST /{id}/approve` or `/reject` | risk | Decide a pending request. The requester and release uploader cannot decide. |
| `POST /{id}/cancel` | operator | Close a pending or approved request before launch. |
| `POST /{id}/start` | operator | Start an approved pilot. For bootstrap or suspension, set the fleet default and enter `promoted`. |
| `POST /{id}/promote` | operator | Advance a healthy pilot to `promoted` and remove pilot assignments. |
| `POST /{id}/rollback` | operator | Withdraw a pilot or restore a valid, trusted baseline for the current staged deployment. |

For capacity monitoring, divide `registry.item_bytes` by `registry.max_bytes`
and `registry.item_values` by `registry.max_values`. The console warns if
either ratio reaches 0.8. Item counts exclude metadata and pending journal
entries. See [storage and capacity](10-policy-rollouts.md#storage-and-capacity).

Each action after creation requires the expected state and a reason, for
example `{"state":"pilot","note":"All pilot checks passed"}` for promotion.
Reasons must be 5–1024 bytes after trimming. Actions return the updated
rollout. A stale transition, changed settings, superseded baseline or
unready pilot returns `409`. Read the current record before retrying.
Role and independence violations return `403`. The signed journal links
`endpoint_rollout_*` decisions by `rollout_id` and `plan_digest`.

For example, a change automation can submit the previewed plan using
`curl` and `jq`. Supply the Tower origin, operator token, signed release
digest and device ID through the named environment variables.

```sh
root="$TOWER_URL/api/endpoints/rollouts"
scope=$(jq -n --arg digest "$RELEASE" --arg device "$DEVICE" \
  '{digest: $digest, pilot: [$device]}')
curl -fsS -H "Authorization: Bearer $OPERATOR_TOKEN" \
  -H 'Content-Type: application/json' -d "$scope" "$root/preview" > preview.json
jq '{changes, plan, impact}' preview.json
```

Inspect the plan and changes. Submit the same scope with the digest returned
by the preview and the change reference.

```sh
jq '{digest: .plan.digest, pilot: .plan.pilot, plan_digest,
     ticket: "CHG-489", note: "Restrict engineering agent access"}' preview.json |
  curl -fsS -H "Authorization: Bearer $OPERATOR_TOKEN" \
    -H 'Content-Type: application/json' --data-binary @- "$root"
```

Use the returned `id` to direct an independent reviewer to
`/tower/endpoints/rollouts?id={id}`. Keep the review credential separate
from the submission automation.

### Coding-agent endpoints

Developer machines running `ctx endpoint` ([coding agents](../design/coding-agents.md))
enroll with Tower, report coverage, policy and health, and receive the policy bundle
operators assign. The registry is the `endpoints` record collection, so enrollments,
assignments, revocations, pilot observations and the state changes reports
reveal are journaled. Other routine reports stay in device status.

`GET /api/endpoints/policies` also returns `require_rollout` and
`open_rollout`. Mandatory review rejects direct publication, assignment,
manual return to fleet and issuing a token pinned to a release with
`409 rollout_required`. Enrollment with an existing release token returns
`403`. In optional mode, an open rollout temporarily blocks direct assignment
changes and the issue of release-specific tokens with `409`. Redeeming an
existing release-specific token returns `403` and preserves its uses. Fleet
tokens continue to work in both modes.

| Route | Who | Purpose |
|---|---|---|
| `GET /api/endpoints?limit=&cursor=` | viewer | a page of devices in id order (`limit` 500 by default, at most 1000; `cursor` from the previous page's `next_cursor`, `null` on the last) with coverage, deployment `profile` and the `guarantees` it does not keep (`degraded`, `unverified`), the `health` checks that failed (`health.failed`), policy acknowledgement, last report and `issues`; fleet `totals` (including devices per profile) on the first page, `null` on later ones; the assigned bundle; open enrollment tokens |
| `GET /api/endpoints/{id}` | viewer | one device as `GET /api/endpoints` lists it, with each agent `integrations` status from its latest report; 404 for an unknown id |
| `POST /api/endpoints/enrollments` | operator | `{"note", "hours"?: 24, "uses"?: 1, "release"?, "agents"?: ["claude-code"], "tower_url"?}` → `201 {"id", "token", "expires_at", "uses", "installer"}`; the token and the installer (a shell script that enrolls, runs `ctx endpoint install` for each agent of `claude-code`, `codex`, `cursor`, and reports) are shown once, and the token is stored as a hash. With `release`, each device the token enrolls gets that release ahead of the fleet's policy |
| `GET /api/endpoints/enrollments` | viewer | every token, newest first: `note`, `state` (`open`, `used`, `expired`, `revoked`), `uses`, `uses_left`, `enrolled`, `revoked_devices`, `release`, `agents`, `expires_at`, `revoked` |
| `POST /api/endpoints/enrollments/{id}/revoke` | operator | `{"reason"}` (5+ characters): the token enrolls no further device; `409` when already revoked |
| `POST /api/endpoints/enroll` | enrollment token, in a body signed by the device key | `{"body": {"token", "public_key", "hostname", "os", "version", "sent_at", "user"?}, "signature"}` (`user`: the operating-system user, at most 128 bytes) → `201 {"device_id", "policy", "policy_keys"}` |
| `POST /api/endpoints/report` | a body signed by an enrolled device key | `{"body": {"device_id", "sequence", "sent_at", "version", "policy", "integrations", "holds", "authorizations", "profile"?, "degraded"?, "unverified"?, "health_failed"?, "repairs"?, "mcp_servers"?, "resources"?, "plugins"?, "skills"?}, "signature"}` (the optional fields absent when individual or empty; at most 200 `mcp_servers`, each with known `agent`, `scope`, `transport` and `pin` values) → `{"policy"}`: the assigned bundle while the device has not applied it |
| `PUT /api/endpoints/policy` | operator | a signed bundle (`ctx endpoint policy sign`) that must verify under `[endpoints] policy_keys` and not have expired; uploaded as a release and published to the fleet in one step |
| `GET /api/endpoints/policy-drafts` | viewer | `{"drafts": [{"name", "latest", "versions"}]}`, newest first; each version has `version`, `text`, `policy_digest`, `policy_id`, `by`, `at`, `note` and `signed_as` (the releases carrying exactly that policy) |
| `POST /api/endpoints/policy-drafts/preview` | operator | `{"text", "baseline"?, "edits"?: [{"key","value"}], "history"?: false}` validates a candidate and compares effective settings to the baseline. The baseline defaults to the input text |
| `POST /api/endpoints/policy-drafts/assist` | operator | `{"text", "intent"}` requests a proposal for the supplied policy. Intent must be 10–2000 characters. Requires intelligence |
| `POST /api/endpoints/policy-drafts` | operator | `{"name", "text", "note"?, "expected_version"?}` → `{"name", "version", "policy_digest"}`. Set `expected_version` to zero for creation or the last version read for edits. A stale version or identical latest text returns `409`. Invalid policies return `422` |
| `GET /api/endpoints/policies` | viewer | `{"releases", "fleet"}`: each signed release, newest first, with `state` (`published`, `published_to_devices`, `signed`, `superseded`), `mode`, `issuer`, `kid`, `valid_until`, `expired`, `suspended`, `publications` (`at`, `by`, `target`, `note`), `devices` (assigned to it alone), `assigned` and `acknowledged` (live devices assigned it, and how many applied it) |
| `POST /api/endpoints/policies` | operator | a signed bundle, verified as for `PUT /api/endpoints/policy`, kept as a release and not published; `409` when already uploaded |
| `POST /api/endpoints/policies/{digest}/publish` | operator | `{"note", "devices"?}` (note 5+ characters): without `devices`, the fleet's policy; with them, those devices' own, ahead of the fleet's. Unknown or revoked devices, or an expired release, are `422` |
| `POST /api/endpoints/policies/follow-fleet` | operator | `{"devices", "note"}`: drop the devices' own release so they get the fleet's; `409` when none had one |
| `POST /api/endpoints/{id}/revoke` | operator | `{"reason"}` (10+ characters); the device's reports are refused from then on |
| `POST /api/endpoints/activity` | a body signed by an enrolled device key | `{"body": {"device_id", "sequence", "sent_at", "events": [...]}, "signature"}` under `contextos.endpoint.activity.v1`, at most 400 events → `{"accepted", "skipped"}`; events already seen (per session journal sequence) are skipped |
| `GET /api/endpoints/resources` | viewer | `?days=30` (1–90): what ContextOS itself used. Daily `series` (`date`, `devices`, average `cpu_millicores` where 1000 is one core, average peak `rss_kb`, average hook `p95_ms`, `hook_calls`) and each live device's latest figures (`cpu_millicores`, `cpu_estimated`, `rss_kb`, `service_rss_kb`, `hook_p95_ms`, `hook_calls`, `window_secs`), busiest first |
| `GET /api/endpoints/inventory` | viewer | the MCP servers coding agents are configured with, from each live device's latest report, grouped by `agent` and `name`: `devices`, `configurations` (distinct fingerprints), `scopes`, `transports`, `launchers`, `packages`, `pins` (`pinned`, `unpinned`, `drifted` device counts) and up to 5 `hosts`; `devices_reporting`, `devices_with_servers`; `agents` (`agent`, `devices`, `statuses`: devices by coverage status); `plugins` (`agent`, `name`, `devices`, `enabled`, `versions`, `marketplaces`); `skills` (`agent`, `name`, `source`: `user` or `plugin:<name>`, `devices`) |
| `GET /api/endpoints/usage` | viewer | `?days=30` (1–90): daily `series` and `totals` of `tool_calls`, `prompts`, `sessions`, `blocked`, `asked`, `flagged`, `workarounds`; `active_devices`; `daily_average`; per-device rows (`hostname`, counts, `agents`) by tool calls, at most 500 |
| `GET /api/endpoints/events` | viewer | `?device=&event=&before=&limit=` (≤200): health events newest first (`configuration_applied`, `drift_detected` with `from`, `to` and `detected_by`, `repair_succeeded`, `repair_failed`, `protection_restored`, `health_degraded`, `health_recovered` with `checks` and `guarantees`, `protection_paused` with `until`, `reason` and `by`, `protection_resumed`), `next_before` |
| `GET /api/endpoints/findings` | viewer | `?status=&severity=&category=&device=&limit=` (≤500): coding-agent risk findings newest first (`id`, `category`, `severity`, `status`, `title`, device, agent, session, `count`, `first_at`, `last_at`), `total`, and `by_category` (open count, worst severity, affected devices) |
| `GET /api/endpoints/findings/{id}` | viewer | one finding with its `evidence` (at most 50 events), `codes`, `suggested_policy` (`toml`, `why`, `edits`), `history` and `analysis`; `?format=markdown` downloads its report |
| `POST /api/endpoints/findings/{id}/status` | operator | `{status: open\|acknowledged\|resolved\|false_positive, note}`; a note (≥5 characters) is required to resolve or dismiss; journaled as `endpoint_finding_status` |
| `POST /api/endpoints/findings/{id}/analysis` | viewer | intelligence on: an AI draft of what happened and what to change, kept on the finding as `analysis`; journaled as `intelligence_used` |
| `GET /api/endpoints/suggestions` | viewer | `?days=30` (1–90) returns suggestions from notable activity (`enforce_readiness`, `friction`, `agent_guidance`). Each has `title`, `why`, `toml` or `text`, and `evidence`. Policy suggestions include structured `edits` for the guided editor. The response reports `scanned` and `complete` for up to 20,000 events |
| `GET /api/endpoints/activity` | viewer | the activity stream, newest first: `?device=`, `status=` (`notable`, `blocked`, `asked`, `flagged`, `allowed`), `kind=` (`session`, `prompt`, `tool_call`, `outcome`, `hold`, `workaround`), `session=`, `q=` (text in tool, preview, reasons, session, host), `before=`, `limit=` (≤ 200) → `{"events", "next_before", "scanned", "complete"}`; a filtered page reads at most 5,000 entries, then answers with `next_before` to continue |

#### Endpoint draft preview and assistance

Both operations accept policy TOML up to 64 KiB per document and return the
validated candidate without saving or assigning it. To preview a denial of
package publication in shadow mode and inspect recent evidence, send this body
to `POST /api/endpoints/policy-drafts/preview`.

```json
{
  "text": "id = \"engineering\"\nprofile = \"managed\"\nmode = \"shadow\"\n",
  "edits": [{"key": "rules.publish", "value": "deny"}],
  "history": true
}
```

The result includes `text`, `policy_id`, `policy_digest`, `mode`, `profile`,
`controls` with their current values and options, `changes` with before and
after values and a `relaxed` flag, `other_changes` and `warnings`. Use the
returned `text` to submit a separate version save. The assistant also returns
`assistant` with `summary`, `questions`, `model` and `usage`. A proposal may
contain questions and no changes.

Assistance and previews with `history: true` include `history` with `days`,
`scanned`, `complete`, `by_key` and `shadow_flags`. Counts cover recent notable
calls in a 30-day window, scanning up to 20,000 log records. One call may
cite several controls. `complete: false` signals a partial scan and `null`
history means unavailable. These counts describe past activity only.

#### Endpoint signatures

Signatures are Ed25519 over the body's canonical JSON under the schema
`contextos.endpoint.enroll.v1`, `contextos.endpoint.report.v1` or
`contextos.endpoint.activity.v1` (activity batches are numbered separately from reports). Enrollment is refused
(`401`) unless the body is signed by the key it registers; a report is refused unless
signed by the device's key (`401`), with `sent_at` within 300 seconds of Tower's clock
(`401`) and `sequence` above the last accepted (`409 replayed`); a revoked device gets
`403 device_revoked`. `PUT /api/endpoints/policy` answers `409 no_policy_keys` when
`[endpoints] policy_keys` is empty: Tower never signs policy, and endpoints verify each
bundle again under their own trust file.

A device's `issues`: `revoked`, `never_reported`, `stale` (no report for
`[endpoints] stale_after_minutes`), `unprotected`, `partial_coverage`,
`unsupported_agents`, `policy_invalid`, `policy_expired`, `suspended`,
`policy_not_acknowledged`, `shadow_mode`, `open_holds`, `guarantees_degraded` (a
required guarantee of the device's profile failed), `health_failed` (a health check
failed on the device: recovery, an abandoned claim, leases, policy freshness,
integration evidence, state integrity). Each `endpoint_state_changed`
journal entry records a device's new coverage and applied bundle, and whether that
bundle is the assigned one.

## Intelligence

| Route | Body | Returns |
|---|---|---|
| `POST /api/ask` | `{"question": "…"}` (≤ 4000 chars) | `answer`, `citations` (`kind`, `id`, `exists`), `steps` (tool calls), `usage`, `model` |
| `POST /api/guardrails/draft` | `{"intent": "…"}` (10–2000 chars) | `draft`, `valid`, `checks`, `impact`, `usage`, `model` |
| `POST /api/endpoints/policy-drafts/assist` | `{"text": "…", "intent": "…"}` | [Validated candidate, historical counts and proposal](#endpoint-draft-preview-and-assistance) |
| `POST /api/agents/{key}/assess` | | `review` (see [§5.5](05-intelligence.md#55-structured-outputs-of-the-other-jobs)), `usage`, `model` |
| `POST /api/anomalies/brief` | `{"agent": "…", "metric": "refused"}` | `brief`, `usage`, `model` |
| `POST /api/cases/{id}/investigate` | | `investigation` (see [the case investigator](05-intelligence.md#the-case-investigator)), `steps`, `unverified_sources`, `usage`, `model` |
| `POST /api/runs/{source}/{run}/explain` | | `explanation`, `usage`, `model` |

Each journals `intelligence_used`.

## Runtime routes Tower uses

These are part of the `contextosd` OpenAPI document (`openapi/contextosd.v1.json`).

| Route | Scope | Used for |
|---|---|---|
| `GET /v1/audit/entries?from=&limit=` | `audit:read` | Ingest; response has `entries`, `next`, `head` |
| `GET /v1/audit/keys` | public | Verification key ring |
| `GET /v1/deployment` | authenticated | Mode, support declaration (`support.supported_controls`), guards, providers, adapters (names only), caller |
| `GET /v1/packs` | `audit:read` | `{"packs": [{"pack_ref", "pack"}]}` for the tenant |
| `GET /v1/runs/{id}/evidence` | `audit:read` | Explain and evidence on request |
| `POST /v1/revocations`, `POST /v1/revocations/restore` | `control` | Fleet kill switch |
| `GET /v1/revocations` | `control` | The live list the Revocations view reconciles with the chain |
| `GET /v1/escalations?limit=` | `audit:read` | Approvals inbox |
| `POST /v1/escalations/{id}/resolve` | `control` | Resolving from the inbox |
| `POST /v1/escalations/{id}/recover-workload` | `control`, named reviewer and signed Tower approval when configured | Releasing a workload quarantine |
| `GET /v1/config`, `POST /v1/config/validate` | `config` | Configuration review in CI (not used by `towerd`) |
