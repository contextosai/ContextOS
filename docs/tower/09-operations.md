# 9. Operations

## Configuration reference (`towerd.toml`)

Unknown keys are rejected. The file holds no secrets: keys are SHA-256 hashes, and every
credential is named by an environment variable.

### `[server]`

| Key | Default | Meaning |
|---|---|---|
| `listen` | required | Address to bind, e.g. `0.0.0.0:8090` |
| `development` | `false` | Allows `http://` sources and the published example keys. Never in production |
| `request_timeout_ms` | `120000` | A request running longer gets `504` (model calls included); at least 1000 |
| `max_concurrent_requests` | `256` | Past this many requests in progress, a request gets `503` with `Retry-After: 1` instead of queueing. Probes and `/metrics` are exempt |

### `[store]`

| Key | Default | Meaning |
|---|---|---|
| `kind` | `memory` | `memory` (records lost on restart; refused unless `[server] development = true`) or `postgres` |
| `url_env` | (postgres) | Environment variable holding the PostgreSQL URL |
| `max_connections` | `8` | Pool size |
| `acquire_timeout_ms` | `3000` | Longest wait for a pooled connection |
| `statement_timeout_ms` | `10000` | Server-side limit on one statement; migrations are exempt |

Reads are retried twice, with a short backoff, after a lost connection (a failover or
a restarted server). Writes are not retried, so a lost connection during a write is
reported as an error rather than risk applying a change twice.

PostgreSQL holds declarations, reviews, guardrails, waivers and the journal, using the
same tables and migrations as `contextosd` (`contextos_documents`, `contextos_audit_log`
under tenant `tower`). A dedicated database is recommended.

### `[journal]`

| Key | Meaning |
|---|---|
| `signing_seed_env` | Environment variable holding a 32-byte hex Ed25519 seed |
| `key_id` | Key id published at `/api/journal/keys`; change it when you rotate |

### `[journal_archive]` (long-term archive of the journal)

The journal sealed into signed segments in a directory or an S3 bucket (with Object
Lock), exactly as a runtime's `[audit_archive]` seals its audit chain (see "Archive the
audit chain" in the GUIDE): the same keys, the same segment format, the same checks.

```toml
[journal_archive]
destination = "s3"                   # or "directory", with directory = "/mnt/archive"
prefix = "contextos/tower-journal/"  # default; objects are <prefix>tower/<first>-<last>.*
trim_after_archive = true            # optional: trim archived entries from the store
keep_days = 183                      # default; less is refused unless [server] development
[journal_archive.s3]
bucket = "acme-governance-archive"
region = "eu-west-1"
object_lock_days = 2555
```

Every replica runs the archiver: a segment's range is claimed by compare-and-swap
before anything is written, and the store's anchor only moves forward, so replicas
never seal or trim the same segment twice. With `trim_after_archive`, a segment leaves
the store only once it reads back from the archive as the store holds it (under
compliance-mode retention on S3 with `object_lock_days`) and its newest entry is older
than `keep_days`; each trim is journaled as `audit_trimmed`. `GET /api/journal` then
answers `410 journal_trimmed` for a `from` at or below `trimmed_through`. Verify a copy
offline, archive and store as one chain:

```sh
aws s3 sync s3://acme-governance-archive/contextos/tower-journal/ ./archive/
curl -s "$TOWER/api/journal/keys" > keys.json
curl -s -H "authorization: Bearer $KEY" "$TOWER/api/journal?from=$((TRIMMED + 1))&limit=500" \
  | jq .entries > store.json
ctx audit-verify-archive --dir ./archive --keys keys.json --tenant tower --entries store.json
```

### `[[sources]]` (one per runtime tenant)

| Key | Default | Meaning |
|---|---|---|
| `id` | required | Unique name, shown everywhere (`eu-support`) |
| `url` | required | Runtime base URL; `https://` unless development |
| `token_env` or `token_file` | one required | Variable, or absolute path of a mounted secret file, holding that tenant's `audit:read` key. Startup fails if it cannot be read |
| `control_token_env` or `control_token_file` | none | Variable or secret file holding a `control` key; without it the kill switch skips this source and its escalations are read-only in the inbox |
| `business_unit`, `region`, `environment` | none | Labels for people and the analyst |

Sources can also be added from the console (Runtimes → Add runtime, `admin`), with the
same fields. Those are kept in Tower's store, not in this file; every replica converges
on them (see Scaling). Keys are always referenced, so a key file can be rotated in place
and picked up with *Reload keys*.

### `[[api_keys]]` (people and services)

| Key | Meaning |
|---|---|
| `key_sha256` | `sha256:<hex>` from `echo -n "$KEY" \| ctx hash-key` (lowercase) |
| `principal_id` | The name the journal records |
| `roles` | Any of `viewer`, `owner`, `risk`, `operator`, `admin` |
| `teams` | Teams whose agents an `owner` may declare |
| `sources` | Limit the key to these source ids (see *Tenant boundary* below) |
| `business_units` | Limit the key to the sources configured with these business units |

### Tenant boundary

By default a Tower caller sees the whole organisation. A key or a single sign-on group
with `sources` or `business_units` sees and acts on those sources only. This is how a
business unit's risk reviewers and on-call get Tower without reading another unit's
agents and evidence:

```toml
[[api_keys]]
key_sha256 = "sha256:…"
principal_id = "payments-risk"
roles = ["risk", "operator"]
business_units = ["payments"]     # every source with business_unit = "payments"

[[sso.groups]]
group = "eu-support-oncall"
roles = ["operator"]
sources = ["eu-support"]
```

A caller limited to some sources:

- **Sees** the agents that run **only** on its sources, their findings and
  anomalies, its sources' runs, changes, escalations and health, and a posture
  computed from those alone. An agent that also runs on a source outside the scope
  is hidden: its counts include the other source's activity. Give the people who
  govern such shared agents a scope covering every source they run on.
- **Acts** only inside the scope: opening evidence, declaring and reviewing agents,
  assigning findings and resolving escalations. A target outside the scope answers
  `404`, as if it did not exist.
- **Sees the operational views of its scope.** The dashboard (`approvals_backlog` is
  `null`: it is counted per capability across every source), workload alerts, spend
  and the chargeback CSV, compliance readiness and its report (`scope.limited_to`),
  the access review, the inventory, waivers, break-glass grants, lifecycle requests,
  the revocations in force on its sources (`pending_requests` is `null`) and *Ask
  Tower* and the other intelligence jobs are all computed from its sources and agents
  alone. It requests and decides waivers and lifecycle changes, reviews break-glass
  grants, exports incident bundles and attests the access review (recorded with
  `limited_to`) inside the scope only.
- **Cases.** A case names its evidence only by its links, so a limited caller sees a
  case when it has at least one link and every link is inside the scope: a run, audit
  entry or anomaly whose `source` it may see, an agent it may see, or a finding it may
  see. It opens cases and adds links inside its scope only (a case it opens must link
  something), so its cases stay visible to it.
- **Cannot use** organisation-wide views and controls. These answer `403` with the
  reason:

  | Route | Why it stays the organisation's |
  |---|---|
  | `/api/guardrails…` | guardrails are the organisation's policy and apply to every source |
  | `/api/fleet/revoke`, `/api/fleet/restore` | the kill switch acts on every runtime at once |
  | `/api/revocations/restore-requests…`, `/api/revocations/pending` | restores and the kill-switch retry queue act on every runtime |
  | `/api/journal` | Tower's journal records every tenant's decisions in one signed chain |
  | `/api/approvals` | approval quality is counted per capability and approver across every source |
  | `/api/users` | people, keys and sign-on groups are administered for the whole organisation |
  | `POST /api/sources`, `/api/sources/health`, `/api/sources/probe`, `/api/sources/{id}/{action}` | source administration |
  | `/api/endpoints…` | coding-agent devices are enrolled for the organisation, not for a source |

  A new route is refused to limited callers until it filters by scope
  (`tenant_scope::ROUTES`), so it cannot leak across tenants by default. The console
  shows a limited person only the pages they can use.
- `admin` covers the whole organisation and cannot be limited; such a configuration
  stops startup.
- With single sign-on, roles are not granted per scope. A person whose groups grant
  different scopes (two different source lists, or a limited and an unlimited group)
  is refused sign-in and a warning is logged. Map such people to one group whose scope
  covers what they need.
- `GET /api/me` returns the caller's `scope` and the `visible_sources` it resolves to
  (`null` for the whole organisation).

### `[sso]` (people sign in with the identity provider)

People sign in with the organization's OpenID Connect provider (Okta, Microsoft Entra
ID, Keycloak, Google) instead of holding keys; keys keep working for services. Tower
accepts the provider's ID token as a bearer token and maps the person's groups to
roles. Someone in no mapped group gets nothing.

```toml
[sso]
issuer = "https://login.example.com/realms/acme"   # exact `iss`; its metadata is read
client_id = "contextos-tower"                       # the ID token's `aud`
redirect_uri = "https://tower.example.com/tower/"   # registered with the client
# client_secret_env = "TOWER_SSO_SECRET"            # confidential clients only
[[sso.groups]]
group = "grc-ai-risk"
roles = ["risk"]
teams = ["grc"]
[[sso.groups]]
group = "ai-platform-oncall"
roles = ["operator"]
```

| Key | Default | Meaning |
|---|---|---|
| `issuer` | required | Exact `iss`; `<issuer>/.well-known/openid-configuration` gives the keys and endpoints, and must name the same issuer |
| `client_id` | required | The OAuth client the UI signs in as; tokens must name it in `aud`, and in `azp` when that is present or there are several audiences |
| `redirect_uri` | required | Tower's UI root, registered as the client's redirect URI |
| `client_secret_env` | none | Variable holding the client secret. Unset: a public client, protected by PKCE |
| `jwks_url` | from metadata | The issuer's keys |
| `principal_claim` | `email` | The person's name in the journal. A token without it is refused (no fallback to `sub`). With `email`, a token whose `email_verified` is present and not `true` (or `"true"`) is refused |
| `groups_claim` | `groups` | Dotted path to the person's groups (for example `realm_access.roles`) |
| `algorithms` | `["RS256", "ES256"]` | Asymmetric only |
| `leeway_seconds` | `60` | Clock skew on `exp` and `nbf` |
| `refresh_seconds` | `600` | How often keys are fetched again; an unknown `kid` refreshes sooner (at most every 30 s). Keys older than twice this are no longer trusted: during a longer provider outage, sign-on tokens are refused and API keys keep working |
| `scopes` | `["openid", "profile", "email"]` | What the UI asks for; must include `openid`. Add the scope that puts groups in the ID token if your provider needs one |
| `[[sso.groups]]` | at least one | `group`, its `roles` and `teams`, and optionally `sources` or `business_units` to limit members (see *Tenant boundary*) |

The provider must put the person's groups in the ID token. Okta: a `groups` claim on
the ID token. Entra ID: `groupMembershipClaims` in the app manifest (group object ids,
so map those). Keycloak: a group or realm-role mapper on the client.

### `[intelligence]`

| Key | Default | Meaning |
|---|---|---|
| `provider` | `off` | `anthropic` or `off` |
| `api_key_env` | `ANTHROPIC_API_KEY` | Variable holding the API key |
| `model` | `claude-opus-5-5` | Model id |
| `effort` | `high` | `low`, `medium`, `high`, `xhigh`, `max` |
| `base_url` | `https://api.anthropic.com` | Messages API base URL. Must be `https://`; plain `http://` is accepted only in development mode (`[server] development = true`) and only to `localhost`, `127.0.0.1` or `[::1]` (the parsed host, compared exactly). Startup fails otherwise |
| `max_turns` | `8` | Tool-use turns per question |

### `[governance]`

| Key | Default | Meaning |
|---|---|---|
| `lifecycle_approval` | `true` | An agent's lifecycle stage changes only through a request approved by a risk reviewer who is not the requester, owner or declarer; a new declaration starts at `proposed`. Suspending or retiring revokes the agent on the runtimes it belongs to that Tower holds a control key for (the sources it was seen on, else those verified to govern the tenant its key names); when there are none the approval is refused with `409 lifecycle_unenforceable` and nothing changes. Set `false` only while migrating scripts that declare agents straight into a stage (docs/tower §4.7) |
| `two_person_restore` | `true` | Restoring a revoked target needs a second operator: one requests it (`POST /api/revocations/restore-requests`), another approves it, and only the approval acts on the runtimes. `POST /api/fleet/restore` then answers `409 two_person_required`. Revoking always stays one operator's action |

### `[governance.finding_target_hours]`

Set `critical` (24), `high` (72), `medium` (336) and `low` (720) in elapsed
hours from first detection. Each value must be between 1 and 8760 and at
least as long as the more severe target. Changes apply to existing work.
See the [remediation guide](../PLATFORM.md#remediation-and-monitoring).

### `[endpoints]`

| Key | Default | Meaning |
|---|---|---|
| `policy_keys` | `[]` | `[{kid, public_key}]`: keys endpoint policy bundles are signed with (`ctx endpoint policy key`). Tower assigns only a bundle that verifies under one of them, and gives them to a device at enrollment, which adopts them only if its own trust file is empty. Empty: no bundle can be assigned |
| `stale_after_minutes` | `1440` | A device with no report for this long is listed with the `stale` issue |
| `require_rollout` | `false` | Require [independently reviewed rollouts](10-policy-rollouts.md) for endpoint assignment changes. Replace tokens tied to a release before enabling on every replica. |
| `rollout_observation_seconds` | `1800` | Healthy pilot reports must span this interval, up to 604800 seconds. Zero permits a single healthy report. The maximum reporting gap is the smaller of one hour and the stale interval. |
| `rollout_require_protected` | `false` | Require all reported integrations to be protected or verified for confined execution and all profile guarantees verified. Partial integrations and shadow hooks cannot qualify under this setting. |

### `[[endpoints.alerts]]`

Webhooks told when a coding-agent risk finding or an agent governance finding opens,
escalates or reopens at or above a severity. Each request is a CloudEvent
(`io.contextos.endpoint_finding.opened`, `.escalated`, `.reopened`, and the same for
`io.contextos.agent_finding`) signed `ContextOS-Signature: t=…,v1=<HMAC-SHA256 of
"<t>.<body>">`, the same as contextosd's escalation webhooks, so
`examples/notify/relay.py` posts them to Slack or PagerDuty. The journal is the
outbox: each webhook's cursor (`endpoint-alerts/<id>`) moves past an entry once it is
delivered, so nothing is lost while attempts last and receivers drop duplicates by
event `id`. A new webhook starts at the journal's head. At most 8.

With `format = "slack"` Tower posts to a Slack incoming webhook itself, no relay:
one message per alert ("*Critical* risk opened on `dev-3`: … Open in Tower"), or with
`digest_minutes` one message per window counting the alerts by severity and listing
up to 20. A Slack webhook URL is its own secret, so it is read from `url_env`; Slack
does not check signatures, so `secret_env` is refused there. `digest_minutes` also
works with CloudEvents: one `io.contextos.endpoint_finding.digest` event whose
`data.alerts` lists each alert.

```toml
[[endpoints.alerts]]
id = "security-slack"
format = "slack"
url_env = "SLACK_RISK_WEBHOOK_URL"
min_severity = "high"
digest_minutes = 60
link_template = "https://tower.example.com/tower/endpoints/findings/{finding_id}"
```

| Key | Default | Meaning |
|---|---|---|
| `id` | required | Names the cursor and log lines |
| `format` | `"cloudevents"` | `cloudevents` (signed) or `slack` (a Slack incoming webhook) |
| `url` | one of `url`, `url_env` | HTTPS (HTTP on loopback only with `development = true`) |
| `url_env` | one of `url`, `url_env` | Environment variable holding the HTTPS URL, for one that is itself a secret (Slack's) |
| `secret_env` | required for `cloudevents` | Environment variable holding the signing secret (32+ bytes); Tower refuses to start without it. Not with `slack` |
| `digest_minutes` | unset | Send the alerts of each window of this many minutes (1–1440) together |
| `min_severity` | `"high"` | `low`, `medium`, `high` or `critical` |
| `link_template` | unset | Link to the finding with `{finding_id}` replaced, e.g. `https://tower.example.com/tower/endpoints/findings/{finding_id}` |
| `max_attempts` | `12` | Attempts per alert or digest (one every 5 seconds) before it is given up and logged |

### `[collector]`

| Key | Default | Meaning |
|---|---|---|
| `poll_ms` | `2000` | How often each source is polled for new entries |
| `recent_runs` | `50000` | Run summaries kept for search and drill-down |
| `hours` | `720` | Hours of per-agent activity kept (30 days) |
| `reconcile_ms` | `10000` | How often each replica converges with the sources, pauses, retries and key reloads made from the console |

Deployment descriptions and packs refresh every 60 seconds; audit pages are read 1 000
entries at a time.

### `[approval_service]` (Tower decides the runtimes' approvals)

Tower can be the deployment's approval service: each runtime's `[providers.approvals]`
points at Tower, and the people Tower already knows decide on its *Approve* page.
Requests and decisions are stored in Tower's store and survive restarts and replica
changes. Every request and decision is recorded in Tower's signed journal.

```toml
[approval_service]
trust_domain = "acme.example"          # the approvers' trust domain
observer = "svc_tower_approvals"       # who vouches for each decision
# Exactly the observers the runtimes' authority service vouches with, Tower's included.
trusted_observers = [
  { principal_id = "svc_control_plane", principal_type = "workload", trust_domain = "acme.example" },
  { principal_id = "svc_tower_approvals", principal_type = "workload", trust_domain = "acme.example" },
]

[[approval_service.gateways]]          # one key per runtime
source = "eu-support"
key_sha256 = "sha256:…"                # of the key in the runtime's token_env

[[approval_service.routes]]
id = "refunds"
capabilities = ["adp_payments.*"]      # exact ids, or a prefix ending in `*`
sources = ["eu-support"]               # optional
role = "finance_lead"                  # the approver role the decision carries
tiers = [
  { approvers = ["ana@acme.example", "ben@acme.example"] },
  { after_minutes = 30, approvers = ["cfo@acme.example"] },
]

[[approval_service.delegations]]       # optional: an approver on leave
from = "ana@acme.example"
to = "dev@acme.example"
until = "2027-01-10T00:00:00Z"
```

On each runtime:

```toml
[providers.approvals]
url = "https://tower.example.com/approval-service/v1"
token_env = "TOWER_APPROVALS_KEY"      # the key whose hash is in key_sha256
```

| Key | Default | Meaning |
|---|---|---|
| `trust_domain` | required | Approvers appear to the kernel as people of this trust domain, named by their Tower principal id |
| `observer` | required | The principal that vouches for each decision; must be in `trusted_observers` |
| `trusted_observers` | required | The runtimes' trusted observers, as their authority service reports them. The kernel accepts an approval only when its observers are exactly that set, so add Tower's `observer` to the authority service's set and list the same set here |
| `request_ttl_hours` | `168` | How long a request may wait; an expired one can no longer be decided |
| `[[gateways]]` | at least one | `source` (the name the runtime is known by), `key_sha256`, and optionally its own `trusted_observers` |
| `[[routes]]` | at least one | `id`, `capabilities`, `sources`, `role`, `tiers` (each `after_minutes`, default 0, and `approvers`) |
| `[[delegations]]` | none | `from`, `to`, `until` |

- **Routing.** The first route that matches the runtime's source and the capability
  decides. When no route matches, the request is refused and the runtime blocks the
  call (`approval_unavailable`): nothing is approved by default.
- **Who decides.** Tier one at once; each later tier once the request has waited
  `after_minutes`, and every tier reached stays eligible. A delegate decides on behalf
  of a reached approver until the delegation ends. The person who started the run never
  decides it, in person or as a delegate. One decision settles a request; the first one
  wins.
- **What people see.** The *Approve* page lists waiting requests, with the call's
  arguments for those who may decide it and for risk reviewers. People limited to some
  sources see only those sources' requests.
- **What the runtime gets.** Once decided, the runtime's lookup returns decision
  material for exactly that call (approver, role, action digest, validity window), and
  the kernel verifies it again before anything runs. Tower checks the material with the
  same kernel function first and answers `500 material_invalid` rather than send
  material the runtime would refuse.
- **Clocks.** Decisions carry Tower's time and the runtime checks them against its own,
  so keep both on NTP.
- **Capacity.** Up to 600 requests are tracked; decided ones are dropped after 30 days.
  When 600 are open, new requests are refused (the runtime blocks the call) until some
  are decided.

#### Notifying approvers: Slack, Teams, e-mail and webhooks

A route names the channels it tells (`notify`). Each is told when a request opens,
again each time a later tier is reached (naming the people newly reached), and once it
is decided. E-mail goes only to the people reached and is not sent for decisions.

```toml
[approval_service]
public_url = "https://tower.acme.example"     # links in every message, no trailing '/'

[[approval_service.routes]]
id = "refunds"
notify = ["finance-slack", "approver-mail"]
# ... capabilities, role, tiers as above

[[approval_service.people]]                   # who a Slack user or a mailbox is
principal = "ana@acme.example"
email = "ana@acme.example"
slack_user = "U0123ABCD"

[[approval_service.channels]]
id = "finance-slack"
kind = "slack"
url_env = "FINANCE_SLACK_WEBHOOK"             # the Slack app's incoming webhook
signing_secret_env = "SLACK_SIGNING_SECRET"   # turns on Approve and Deny buttons
team_id = "T0123ABCD"                         # the workspace whose clicks count

[[approval_service.channels]]
id = "finance-teams"
kind = "teams"
url_env = "FINANCE_TEAMS_WEBHOOK"             # a Teams Workflows webhook

[[approval_service.channels]]
id = "approver-mail"
kind = "email"
smtp_host = "smtp.acme.example"
smtp_port = 587                               # optional
tls = "starttls"                              # starttls (default) or tls
from = "Tower <tower@acme.example>"
username_env = "SMTP_USER"                    # optional, with password_env
password_env = "SMTP_PASSWORD"

[[approval_service.channels]]
id = "itsm"
kind = "webhook"
url = "https://itsm.acme.example/hooks/contextos"   # or url_env
secret_env = "ITSM_HOOK_SECRET"               # at least 32 bytes
```

| Channel | What arrives | How people decide |
|---|---|---|
| `slack` | A message naming the capability, runtime and requester, mentioning the approvers reached, with *Open in Tower* | With `signing_secret_env` and `team_id`, the Approve and Deny buttons (each asks for confirmation); otherwise in Tower |
| `teams` | An [Adaptive Card](https://adaptivecards.microsoft.com) with the same facts and *Review in Tower* | In Tower |
| `email` | A plain-text message to each approver reached (and their delegates) who has an `email` | In Tower |
| `webhook` | CloudEvents `io.contextos.approval.requested`, `.escalated` and `.decided`, signed with `ContextOS-Signature` like [risk alerts](#endpointsalerts); the `id` repeats on redelivery | Your system's choice |

- **Slack buttons.** Set the Slack app's Interactivity Request URL to
  `https://<public_url>/approval-channels/slack/<channel id>`. Tower accepts a click only
  when Slack's signature verifies under that channel's signing secret, the click is at
  most five minutes old, it comes from `team_id`, and the request was sent to that
  channel. The Slack user must be listed in `people`; Tower then decides as that person
  under the same rules as the *Approve* page (tiers, delegation, never the requester).
  The person who clicked sees the outcome in place of the message, or a note only they
  see saying why nothing was decided. A Slack user who is not in `people` decides
  nothing.
- **No deciding links.** Teams and e-mail messages link to the request in Tower, where
  people sign in. No link approves on its own, because anyone a message was forwarded
  to could use it.
- **What messages carry.** The capability, runtime, requester, route, who may decide
  and until when, and the request id. Never the action's arguments: a channel reaches
  more people than may see them.
- **Delivery.** What each channel has been told is kept in Tower's store, so a restart
  loses nothing. Each notice is claimed before it is sent, so replicas do not send the
  same one twice. A failed delivery is retried with backoff (5 seconds doubling to 5
  minutes) up to 12 times, then given up and logged. Delivery is at least once: a
  replica that stops mid-send leaves its claim to lapse after a minute, and the notice
  is sent again. Every notice delivered or given up is journaled (`approval_notified`,
  `approval_notice_failed`), so who was told and when is part of the record.
- **Secrets.** Slack and Teams webhook URLs, the signing secrets and SMTP credentials
  are read from the environment at startup; a missing one stops `towerd` from
  starting. `tls = "none"` is accepted only in development, to a relay on loopback.
- Channels need `public_url`. A route can only name configured channels. A channel added
  later is told only of requests opened after a route names it.

### `[authority_service]` and `[constraints_service]` (Tower grants authority and attests controls)

Tower can be the runtimes' authority service and constraints service. The gateway then
never vouches for itself: Tower issues each grant as a principal of its own and
attests each required control from configuration, from a separate process with its own
store and signed journal.

```toml
[authority_service]
trust_domain = "acme.example"          # of Tower's issuer and observer
issuer = "svc_tower_authority"         # issues every grant: the runtimes' trusted issuer
observer = "svc_tower_authority"       # vouches for each grant
# audience = "contextosd"              # the audience every grant names
# The observers the runtimes trust. [approval_service] must list exactly the same set.
trusted_observers = [
  { principal_id = "svc_tower_authority", principal_type = "workload", trust_domain = "acme.example" },
  { principal_id = "svc_tower_controls", principal_type = "workload", trust_domain = "acme.example" },
  { principal_id = "contextosd", principal_type = "workload", trust_domain = "acme.example" },  # delegated runs
]

[[authority_service.gateways]]         # one key per runtime
source = "eu-support"
key_sha256 = "sha256:…"                # of the key in the runtime's token_env

[[authority_service.rules]]
id = "support-refunds"
principals = ["agt_support*"]          # the run's actor: exact ids, or a prefix ending in `*`
# trust_domain = "acme.example"        # the actors' (default: the service's)
# sources = ["eu-support"]  tenants = ["tenant_acme"]
purposes = ["support.refund"]
capabilities = ["adp_payments.*"]
resources = ["order:*"]                # `*` alone: any; none listed: no resources
destinations = []
classifications = ["INTERNAL", "CONFIDENTIAL"]
amount_ceilings = [{ minor_units = 50000, currency = "EUR" }]
delegation_depth = 1                   # levels of delegated runs (0 to 8)
# grant_seconds = 3600

[constraints_service]
trust_domain = "acme.example"
observer = "svc_tower_controls"        # must be in [authority_service] trusted_observers

[[constraints_service.gateways]]
source = "eu-support"
key_sha256 = "sha256:…"

[[constraints_service.controls]]
control_id = "network.mediated"
control_version = "1"
evidence = "https://wiki.acme.example/controls/egress-proxy"
# enforced = false                     # listed, but attested as not enforced
# sources = [...]  tenants = [...]  policies = ["refund_policy"]
```

On each runtime:

```toml
[providers.authority]
url = "https://tower.example.com/authority-service/v1"
token_env = "TOWER_AUTHORITY_KEY"
[providers.constraints]
url = "https://tower.example.com/constraints-service/v1"
token_env = "TOWER_CONSTRAINTS_KEY"
```

| Key | Default | Meaning |
|---|---|---|
| `authority_service.issuer`, `observer` | required | Tower's principals: the root of every grant chain, and the observer of each grant |
| `authority_service.trusted_observers` | required | The runtimes' trusted observers: Tower's `observer`, the constraints `observer`, and the gateway's principal when delegated runs are authorized. Exactly `[approval_service] trusted_observers` when both are configured |
| `authority_service.grant_seconds` | `3600` | How long a grant lasts; a grant in use gets a new revision before it lapses |
| `authority_service.observation_seconds` | `300` | How long one answer vouches for a grant (and an attestation for a control) |
| `authority_service.clock_skew_seconds` | `30` | How far before Tower's clock each window starts, for runtimes whose clocks lag |
| `[[authority_service.gateways]]` | at least one | `source`, `key_sha256`, optionally that runtime's own `trusted_observers` |
| `[[authority_service.rules]]` | at least one | `id`, `principals`, `trust_domain`, `sources`, `tenants`, `purposes`, `capabilities`, `resources`, `destinations`, `classifications`, `amount_ceilings`, `delegation_depth`, `grant_seconds` |
| `constraints_service.observer` | required | Tower's principal that attests controls |
| `[[constraints_service.gateways]]` | at least one | `source`, `key_sha256` |
| `[[constraints_service.controls]]` | at least one | `control_id`, `control_version`, `enforced` (default `true`), `sources`, `tenants`, `policies`, `evidence` |

- **What the runtime sends.** The run (tenant, run id, its authenticated actor, policy
  refs and, for a delegated run, its lineage) and the exact action binding. The
  gateway forwards no identity token, so rules name actors, the principals the runtime
  authenticated.
- **Granting.** The first rule that names the actor on that runtime and tenant and
  covers the action grants it. The grant is scoped to exactly that action's purpose,
  capability, resources and destinations, the rule's classifications and its ceiling in
  the action's currency, for this run. The same kind of action in the same run reuses
  the grant. Tower checks its answer with the kernel's own function first and answers
  `500 facts_invalid` rather than send facts the runtime would refuse.
- **Refusing.** Anything no rule covers is answered `403 not_granted` with the reason
  (which rule, and what it does not cover). The runtime blocks the call
  (`authority_unavailable`, `status 403: not_granted`). Person-directed mandates
  (`user_delegated` actions) are not issued; the kernel refuses them.
- **Delegated runs.** The chain starts at the root run's actor, which Tower learned the
  first time it granted the root run anything; a child of a root run Tower never
  granted is refused. The root actor's rule must allow at least as many levels as the
  child is deep. Each level is narrowed to the next run's actor, with one level less
  to delegate.
- **Revoking.** `POST /api/authority-grants/{id}/revoke` (operator) is final: Tower
  answers for the grant with `revocation_status: "revoked"` from then on, and the kernel
  refuses each action under it (`grant_revoked`). To stop an agent or a whole run
  everywhere, use the fleet kill switch.
- **Controls.** A control is attested `allow` only when an entry with its id and version
  is enforced on that runtime, for that tenant and, with `policies`, under one of the
  run's policy bundles. Every other required control is attested `deny`, so the kernel
  refuses (`required_constraint_failed`). Nothing is allowed by default.
- **Journal.** `authority_granted` (each grant and each new revision),
  `authority_grant_revoked`, `authority_refused` and `constraint_denied` are in
  Tower's signed journal. Grants are stored one document each
  (`GET /api/authority-grants` pages through them).
- **Startup checks.** `towerd` refuses to start when the constraints observer is not
  among the authority service's `trusted_observers`, or when `[approval_service]`
  lists a different set.

### `[tower]`

| Key | Meaning |
|---|---|
| `dir` | The UI build (`tower/dist`, or `/usr/share/contextos/tower` in the image). Unset: no UI |

## Deploying

```sh
# build
cargo build --release -p towerd
(cd tower && npm ci && npm run build)

# run
export TOWER_JOURNAL_SEED=…  TOWER_DATABASE_URL=…  TOWER_EU_SUPPORT_AUDIT_KEY=…
towerd --config /etc/contextos/towerd.toml
```

With the container image: `--entrypoint /usr/local/bin/towerd` and
`[tower] dir = "/usr/share/contextos/tower"`. Run it as its own Deployment, separate
from runtimes, with network access to each runtime's API and to PostgreSQL. Put TLS in
front of it (an ingress or a sidecar); `towerd` serves plain HTTP. When runtimes or the
model API sit behind your own CA, set `CONTEXTOS_CA_BUNDLE` to a PEM file of its
certificates, as for `contextosd` (GUIDE section 12, *Private CAs*).

## Runtime client certificates

For an mTLS runtime set `client_identity_file` in its `[[sources]]` entry in
Tower's configuration file. Use an HTTPS source URL and the absolute path
of a mounted PEM file containing Tower's certificate chain and unencrypted
private key (up to 256 KiB). Restrict read access to Tower. Use a dedicated
observer identity and an `audit:read` token. Never share the executor's
certificate or verifier seed. If you enable the control key, the same
source certificate is used for those requests too.

Reload the source credentials after rotating the mounted identity. An
unreadable identity prevents replacement of the current client. The
console cannot set this path. Set `CONTEXTOS_CA_BUNDLE` for private roots.

On upgrade the collector rebuilds its checkpoint from signed history once
to include workload intervals. During catch-up check source health before
interpreting [expiry alerts](06-api.md#get-apiworkload-alerts).

## Sizing

Memory is bounded by configuration, not by traffic:

| Structure | Bound by | Grows with |
|---|---|---|
| Per-agent counters | number of agents | capabilities and distinct refusal reasons per agent |
| Hourly buckets | agents × `hours` | eight counters per agent-hour |
| Run summaries | `recent_runs` | capability ids and refusal reasons per run |
| Open attempts | 200 000 entries | cleared beyond that |
| Change feed | 2 000 entries | |

None of these grows with total traffic. As an order of magnitude (an estimate, not a
benchmark), the defaults for a thousand agents stay in the low hundreds of megabytes;
measure with your own fleet and lower `hours` or `recent_runs` if needed.

Ingest costs one canonical digest and one Ed25519 signature check per entry, plus the
fold. Findings are computed per request from the in-memory model; their cost grows with
the number of agents and active guardrails, not with traffic.

## Scaling

- **Replicas.** Several `towerd` instances can share PostgreSQL for records and the
  journal. Each runs its own collectors and builds its own fleet model; counts can differ
  briefly between replicas while they catch up. Journal appends are serialised by the
  store (a replica that loses the race retries).
- **Restart.** Every 30 seconds after new entries arrive, Tower persists a checksummed
  fleet checkpoint (with each source's verified audit anchor) in its store. The snapshot
  is saved as text chunks in one of two slots, and a manifest that names the slot, the
  save and a SHA-256 digest is swapped in last, so a crash mid-save keeps the previous
  checkpoint. On restart, Tower checks that every chunk belongs to the manifest's save,
  verifies the digest and checks every restored anchor against its pinned anchor before
  resuming each collector from the next entry (catching any history truncation or
  rewrite). If no valid checkpoint exists, two replicas raced on the same slot, or the
  snapshot exceeds 256 MiB, Tower falls back to verifying every source's chain from
  genesis. Upgrading from v0.1.0-alpha.29 or earlier rebuilds the checkpoint once.
- **Console-managed sources.** Additions, pauses, retries, key reloads and removals
  are records in the store; each replica applies them when it next converges (at most
  `reconcile_ms`), and immediately on the replica that took the request. A replica that
  cannot read a console source's key file or variable lists it as *keys unavailable*
  and keeps governing the others; mount the secret on every replica.
- **Many sources.** One task per source; sources are independent, so a slow or broken
  runtime never delays the others.

## Monitoring

- Use [rollout readiness](../PLATFORM.md#decide-whether-to-expand) to assess
  a team or organisation. Keep the Kubernetes probes independent of findings.
- `towerd_governance_metrics_available` drops to zero on read failure. When
  available, `towerd_sources_configured` and `towerd_sources_without_current_evidence`
  describe the local collector. `towerd_findings_open`, `towerd_findings_unassigned`,
  `towerd_findings_overdue` and `towerd_findings_pending_journal` (changes saved
  but not yet journaled) describe the shared ledger. Use the maximum across
  replicas for shared counts. With `[sso]`, `towerd_sso_available` is 1 while the
  last discovery and key fetch succeeded and is recent.

- `GET /healthz` returns `ok` while the process serves (liveness). `GET /readyz`
  returns `200` once Tower's store answers and `503` otherwise (readiness).
- `GET /metrics` (Prometheus text, no credentials: keep it off the public ingress)
  exports `towerd_http_requests_total{route,status}`,
  `towerd_http_request_duration_seconds{route}`, `towerd_requests_shed_total` and
  `towerd_revocations_pending`, the kill-switch changes not yet delivered to a runtime,
  with `towerd_revocations_oldest_pending_seconds`, how long the oldest has waited.
  `deploy/alerts/tower-rules.yaml` pages (`TowerKillSwitchUndelivered`) when a change
  has waited over five minutes; alert also on 5xx rates and on any shed requests. With
  `[journal_archive]`, `towerd_journal_archive_waiting` counts journal entries not yet
  archived and `towerd_journal_trimmed_through` is the last entry trimmed from the
  store; alert when `waiting` keeps growing (log: `chain segment not archived` or
  `archived entries not trimmed`).
- Logs are JSON (`RUST_LOG` filters). Watch for `audit chain failed verification`
  (error), and `startup failed`.
- The Runtimes page and `GET /api/sources/health` show each source's `state`, `lag`
  (`head − verified_to`), `last_sync_age_seconds`, `last_error` and `broken`. Alert on
  `state` other than `current` or `paused`, a growing `lag`, or `reconcile_error`.
- `GET /api/posture` is a cheap summary for dashboards (critical findings, anomalies).

## Backup and audit

- Back up the PostgreSQL database. The journal is append-only; verify exports with
  `ctx audit-verify` (use `--continues` to verify only new entries against the last
  verified one). For long-term retention, archive it with `[journal_archive]`.
- A runtime that trims its archived audit entries answers `410 audit_trimmed` below
  its anchor. Tower meeting such a runtime for the first time checks the anchor's
  signature and reads on from it; the trimmed entries are in the runtime's archive.
- The fleet model needs no backup: it is derived from the runtimes' chains.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `towerd: source X: TOWER_… is not set` at start | A source's key variable is missing | Set it; Tower refuses to start rather than silently skip a business unit |
| Source shows *unreachable* with `401` | The key is wrong or lacks `audit:read` for that tenant | Check the runtime's `[[api_keys]]` entry and the hash |
| Source shows *unreachable* with `describe: …` | `/v1/deployment` or `/v1/packs` failed | Runtime too old (needs the governance reads), or network |
| *Chain broken at #n*, `history_rewritten` or `history_truncated` | After a restart, the runtime's chain no longer passes through the entry Tower pinned: its history was changed or cut while Tower was down | Treat as an incident. A runtime that legitimately started a new store (a new chain) is a new source: add it under a new id |
| *Chain broken at #n* | An entry failed verification | Treat as an incident; export and run `ctx audit-verify` against the runtime's keys to confirm; after investigation, *Retry verification* (admin, with the reason) continues from the last verified entry |
| Source shows *keys unavailable* | This replica cannot read a console source's key variable or file | Mount the secret (or set the variable) on every replica, then *Reload keys* |
| Source shows *stale* | No successful sync for `stale_after_seconds` | Check `last_error`, the runtime's health and network; *Pause* it during planned maintenance |
| An agent appears twice | Runs sometimes set `agent_urn` and sometimes not | Set `agent_urn` consistently in `run_context.agent` |
| Capabilities show *unknown risk* | Runs surfaced a capability no loaded pack pins | Load the pack in the runtime, or check the pack's `adapter_registry` |
| `profile_understated` on every agent | Orchestrators request `contextos.core` in contracts | Request the profiles Tower lists as required |
| AI buttons disabled | Intelligence off, or the person lacks the role | `[intelligence] provider = "anthropic"` with the key set |
| `422 intelligence: the model declined` | A safety classifier declined and the fallback declined too | Rephrase; nothing was changed |
| `published example key` at start | Development keys in a production config | Generate keys with `openssl rand -hex 24` and `ctx hash-key` |

## Limits and roadmap

What Tower does not do yet:

1. **Discovery of ungoverned agents.** Model-gateway traffic without a ContextOS run id
   (the metering proxy sees it) as a source of agents that bypass runtimes.
2. **Policy distribution.** Approved guardrails compiled into pack policy and rolled out
   through the runtime's staged rollouts, closing the loop from detection to prevention.
