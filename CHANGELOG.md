# Changelog

All notable changes are listed here. Versions follow Semantic Versioning; before 1.0,
minor versions may break APIs and every break is listed.

## Unreleased

### Added

- `contextos-judge`: a service that answers the gateway's action monitor and result
  screening and the coding-agent endpoint's evaluator with a model. A fast model judges
  first and a stronger one gives a second opinion on what is risky or unclear. It can only
  make a decision stricter, starts in shadow mode, and `contextos-judge eval` measures it
  on labelled cases. See [docs/JUDGE.md](docs/JUDGE.md). Built from source for now.
- `contextos-judge learn` turns approvals, denials and corrections (`contextos-judge label`)
  into labelled cases: they measure the judge on your own traffic and, once a person has read
  them, are shown to it as precedents (`[learning]`). Quick approvals are not learned from,
  audit chains and journals are verified first, and nothing is kept unless you turn it on.
- `contextos-judge rate` suggests the risk values of a tool's manifest inside the `REVIEW:`
  strings `ctx init-tool` leaves, so a person still decides each one. Fixed rules check what the
  model says and can only raise it. On manifests already reviewed it lists where it and the
  person differ.
- `contextos-judge policy` drafts a policy from text or Rego, as the decision table
  `ctx import-policy` compiles. Each rule quotes its source behind a `REVIEW:` marker, numbers and
  quotes are checked against the text, a second reading looks for differences, and what was not
  translated is listed. The importer refuses a table while a marker is left.
- `contextos-judge eval` also measures `rate` (`--tools`) and `policy` (`--policies`) against
  what people decided. It names each tool rated below the person's values and each request a
  drafted policy would let through, and says whether the draft warned about it.
- Tower investigates an incident case (`POST /api/cases/{id}/investigate`): the model follows
  the case's evidence with read-only tools and reports a timeline, possible causes with evidence
  for and against, what is not known, and the narrowest switch-off that would stop it. Tower
  checks every cited item and counts what each switch-off stops; a person decides.
- Coding-agent endpoint: `[evaluator] read_code = true` asks the evaluator about every command
  that runs code and gives it the text of the script and build files the command starts, so
  `bash lint.sh` is judged by what it does. Off by default: it sends source code to the
  evaluator. A script that changes while it is judged asks a person (`code_changed`).
- `GET /api/posture` has `revoked_targets`: the targets switched off on at least one
  runtime, each counted once.

### Changed

- Tower: Cases opens on every case someone still has to act on, the most severe first,
  and each status shows how many it holds. It opened on "open", which hid a critical case
  already under investigation.
- Tower: "Needs attention" on Overview leads with the agents most at risk instead of the
  alphabet. Within a severity, every agent's and every runtime's first finding comes
  before any second, runtimes first; `top_findings` in `GET /api/posture` has the same
  order.
- Tower: the Approvals page names approvers who gave most of their approvals within ten
  seconds, once five of them have a known decision time. Decision times are one small
  chart, and decisions refused as too fast or without a step-up are one column, so the
  table fits a laptop.
- Tower: charts state their highest value and where they begin and end, show the value of
  any point you point at, and say the same to a screen reader. A day without a figure is
  left out instead of drawn as zero.
- Tower: everyday buttons are dark blue. They were nearly the same colour as the red ones
  kept for risky actions. Control profiles such as `high-assurance` are no longer red or
  amber.
- Tower: the tabs of Coding agents stay in place from one of its pages to the next, and the
  menu keeps Coding agents marked there. Endpoint policies and Rollouts have their own
  menu entries, as before.
- `towerd` sends the Tower UI compressed to browsers that accept gzip: about 200 KB a
  visit instead of 660 KB.

### Fixed

- Tower: an anomaly brief could suggest revoking an agent by Tower's `tenant/id` key. Runtimes
  match the agent id alone, so confirming it reported success and stopped nothing. Tower now
  gives the exact id, and offers no button for what is not in the inventory.
- `ctx import-policy`: an imported allow rule no longer matches a request that lacks a fact it
  compares. "Allow up to 100" allowed a request without an amount, and `!R.attr.sanctioned` one
  that did not say. Text where a number belongs does not match either. **Import again and
  compare** if you use an imported pack with such a rule.
- `ctx import-policy --tests-out` wrote a suite that `ctx test` could not read. It now writes one
  that runs, with a case on each side of every limit and one without each fact.
- Coding-agent endpoint: approving an action that only the evaluator had flagged lets it run,
  once. The evaluator was asked again after the approval, so the action could never run. An
  approval still counts only for what the person reviewed, and the executor redeems it and
  honours its revocation.
- Tower no longer says that nothing is there before it knows. While a list is being read,
  or cannot be, it says "Checking…" or "Couldn't check", and counts show a dash instead of
  0. "Nothing is revoked" used to appear on a slow connection, and stayed, without a
  warning, while the browser was offline or `towerd` did not answer. A list that was empty
  and can no longer be read says how old that is.
- Tower: a change made while the browser is offline is refused at once, and never sent
  later on its own. Downloads that cannot reach Tower say so in the same words.
- Tower: the Journal says how many entries it shows, loads older ones, and names those
  that are only in the archive. It ended after the newest 200 without a word.
- Tower: a time that no calendar has, in one device's report, no longer replaces the page
  with an error.
- Tower: an agent in Inventory opens from the keyboard, the search boxes of Agents and
  Inventory and the question box of Ask Tower have labels, filters tell a screen reader
  which one is on, and hints are readable in the dark theme.
- Tower: the menu counts a revoked target once, not once per runtime; the window's name no
  longer runs into an agent's lifecycle and review state; an agent's page is not blank
  while it loads; the filter on Cases keeps its own width; the device states
  `observation_only` and `degraded` are shown in words; durations and token counts round
  to the next unit (59.96 s was `60.0 s`, 999,999 tokens were `1000k`).
- Tower: on Revocations, people limited to some sources read that restore requests are not
  shown to them, instead of that there are none.

## 0.1.0-alpha.32 - 2026-12-27

[Upgrade notes](docs/releases/v0.1.0-alpha.32.md). A replicated Tower for several teams,
and a coding-agent guard that follows credentials through the shell. **Stop every older
Tower replica before upgrading.**

### Added

- [Self-hosted platform](docs/PLATFORM.md) with an opt-in replicated Tower
  deployment, a configuration preflight and a two-team single sign-on example.
- Tower rollout checks for gateway evidence, oversight and remediation. A
  downloadable assessment records its file digest in the signed journal.
- Finding queues, configurable deadlines, versioned ownership changes, linked
  incident creation and alerts for missing evidence, delayed journal entries and
  overdue work.
- `towerd --check-sso`: fetches the identity provider's discovery document and
  signing keys and reports whether sign-in can work.
- [Load, sign-in and recovery drills](docs/PLATFORM.md#rehearse-load-and-recovery)
  on disposable PostgreSQL and Keycloak containers.

### Changed

- Assignments require a visible, active finding. A stale `expected_version`
  returns 409. A replica with incomplete evidence defers automatic clearance.
  Review [rollback compatibility](docs/PLATFORM.md#recovery-and-rollback) before
  upgrading a shared Tower store.
- Each finding is stored as its own record, without the limit of 2,000. The first
  start moves existing findings. **Stop every older Tower replica before
  upgrading** ([steps](docs/PLATFORM.md#upgrade-from-a-shared-findings-document)).
- Fleet views, findings and readiness no longer rebuild the control profile
  registry for every agent. In the local drill with 2,500 findings, 95th
  percentile latency fell from 3.8 s to 0.2 s.
- Single sign-on refuses tokens without `sub` or `iat`, tokens issued to another
  client (`azp`), and keys not refreshed within twice `refresh_seconds`.
  `scopes` must include `openid`.
- `GET /v1/audit/verify` answers `202` with `next` when the chain is too long for one
  request ([how to continue](docs/GUIDE.md#verifying-a-long-chain)), and `503` rather
  than `409` when the store cannot be read. A chain that ends before its last archived
  entry answers `409`.
- **Pausing endpoint protection needs an approver's signature** outside the
  `individual` profile, and wherever approvers are listed or the policy requires
  signatures: `ctx endpoint pause` signs as `approve` does, and an unsigned
  `pause.json` has no effect ([details](docs/integrations/claude-code.md#pause-protection)).

### Fixed

- The endpoint guard follows a credential file through compound commands (`{ …; }`,
  `( … )`, loops, `if`, a pipeline continued on the next line), `read`, `for`, `set --`,
  `xargs`, here-strings, open descriptors and `/dev/tcp`, and into name lookups, mail,
  SSH, storage buckets, `gh`, Git URLs and package registries.
- Commands are judged inside the arguments of programs the guard does not know
  (`uv run sh -c …`, `aws-vault exec p -- …`), in `trap`, `function` bodies, `coproc`,
  `tmux`, `expect` and AppleScript, and in the directory `env -C` and `sudo -D` choose.
- Stopping the endpoint's process or service, or opening its socket, is an endpoint
  administration command. Registering a login item, a `systemd` user unit or a cron job
  is judged as a write outside the workspace or to a protected file.
- Output options (`wget -qO`, `curl -c`, `-D`, `--output-dir`, `find -fprint`,
  `openssl -out` …) and any unknown program that names a protected file are judged as
  writes; `git config` is, when the value is a program Git will run.
- `find . -name '*.tmp' -delete` is no longer denied as deleting the repository: a name
  filter before the action narrows what is judged. Every path given to `find` is judged,
  not only the first.
- Disk tools (`mkfs`, `wipefs`, `diskutil erase…`) and `rsync --delete` are deletions.
- Programs that start one another thousands deep, `find -exec` included, are refused
  instead of followed.
- The endpoint's shell analysis follows a credential file into a request's headers,
  user and URL, through shell variables and pipelines inside `$(…)`, for `curl`,
  `wget` and HTTPie. It reads bundled `curl` options (`-sT key`, `-d@key`), and treats
  `openssl s_client` as a connection that sends its standard input. A token file may
  still authenticate to an allowed host; clear other hosts with
  `[network] secret_hosts`.
- A file that receives a credential (`cp`, `mv`, `tee`, `dd`, a redirection) is judged
  as one for the rest of the line and of the session, even before a call left in the
  background has written it. So is an archive or a compressed or encrypted file made of
  one (`tar`, `zip`, `7z`, `cpio`, `gzip`, `gpg`, `openssl enc` …).
- Only a header that names a credential (`Authorization`, `Cookie`, `X-Api-Key`,
  `PRIVATE-TOKEN` …) authenticates to an allowed host. A credential file in any other
  header, the user agent or the referer is denied there too.
- Removing or moving a credential store (`~/.ssh`, `~/.aws` …), or a directory that
  holds agent settings or the endpoint's state (`~/.claude`, `~/.config`), is denied
  inside the permitted roots too, as when an agent starts in the home directory.
  Replacing a file in one asks, as does unpacking an archive or copying a directory's
  contents into one or into a directory that holds one. So does changing permissions,
  except to shut others out (`chmod 600 ~/.ssh/id_rsa`).
- `ctx endpoint status` reports the verdict on code the hook cannot read
  (`policy.opaque_script`). Outside `high_assurance`, `confined_execution` no longer says
  that unconfined commands are refused when they run.
- Killing the endpoint by its service's name or its installed path
  (`pkill -f contextos`), or through `xargs` or a variable (`pgrep ctx | xargs kill`),
  is an endpoint administration command.
- Verifying a long audit chain no longer times out, and entries the archiver trims
  meanwhile no longer read as a broken chain.
- Tower: the page of an agent with a dot in its name survives a reload; agents, cases
  and spend rows open from the keyboard; the window is named after the agent; role
  names stay whole on a phone.
- Ask Tower finds an agent by its id as well as by its full key.
- Tower: approval amounts use each currency's own decimals. A request for 58,000 yen was
  shown as `580.00 JPY`. The approval dialog repeats the amount and every argument of
  the call, and the decision buttons stay in view on a phone.
- The Pydantic AI example pins `anthropic<2`: a newer one failed before the first
  model call.

## 0.1.0-alpha.31 - 2026-12-23

[Upgrade notes](docs/releases/v0.1.0-alpha.31.md). An agent skill for the coding-agent
guard, and fewer prompts for inline Python edits.

### Added

- `skills/contextos-guard`: an agent skill for guarding a coding agent on your own
  machine. It previews what ContextOS would have decided on the calls Claude Code
  already made, with nothing installed, then helps set up, explain refusals and tune
  the policy. The agent drafts and explains; commands that change the guard are for
  the person to run.
- `.claude-plugin/marketplace.json`: install both skills in Claude Code with
  `/plugin marketplace add contextosai/ContextOS`.

### Changed

- The coding-agent hook asks less often about inline Python edits. `p = "docs/a.md"`
  followed by `open(p, "w")` is judged by that path, as `open("docs/a.md", "w")`
  already was, when the code binds the name only to literals; so is the parameter of a
  function whose every call passes one. Any other value still asks
  (`write_unresolved`), and a named path outside the roots or on a protected file is
  asked about or denied by its own rule.

### Fixed

- Inline code that changes its working directory (`os.chdir`) no longer has its later
  relative paths judged against the directory the command started in; writes to them
  ask.

## 0.1.0-alpha.30 - 2026-12-22

[Upgrade notes](docs/releases/v0.1.0-alpha.30.md) cover the schema migration, the
configuration now refused, the Tower device migration and new response fields.

Closes the enterprise readiness review: Tower as the approval, authority and
constraints services; REST, credential and MCP reach; operations at scale; audit
archive and trimming; scoped Tower views, admin roles and versioned guard documents.

### Changed

- `contextosd` refuses, at startup and in `--check-config`, a capability whose
  `timeout_ms` is at or above `[server] request_timeout_ms` or `drain_timeout_ms`: its
  call could outlive the request that made it, or a shutdown's drain, and leave an
  effect in doubt.
- Plain HTTP now applies the same connection limits as TLS: `[server]
  max_connections` (default 10 000) and `header_timeout_secs` (default 30) bound open
  connections, idle connections and slow headers.
- Approval timeouts watch up to 72 000 requests per tenant, in eight pages by request
  id, instead of 9 000 in one document; `contextos_index_fill_ratio` reports the
  fullest page.
- `contextosd` refuses `mode = "production"` with the in-memory store, and `towerd`
  refuses the in-memory store unless `[server] development = true`. Both used to
  start with a warning and lose the audit chain or the journal on restart.
- Tenant ids starting with `_` are refused in `[[api_keys]]`; they are reserved
  for the deployment's own records.

### Added

- `GET /api/findings` in Tower answers a page at a time (`limit`, `cursor`,
  `next_cursor`) in finding-id order, with `total` counting every match; the console
  reads every page.
- Tower can now serve as a runtime's authority and constraints services
  (`[authority_service]`, `[constraints_service]`). It issues grants as its own
  principal from configured rules covering actors, purposes, capabilities, resources,
  destinations, classifications, amount ceilings and delegation depth. Each grant is
  scoped to the exact action and run, then stored, renewed and journaled. Anything a
  rule does not cover is refused with `403 not_granted` and the reason. Operators list
  and revoke grants with `GET /api/authority-grants` and `POST
  /api/authority-grants/{id}/revoke`, and later actions under a revoked grant are
  refused with `grant_revoked`. Required controls are attested from configuration, and
  unknown or unenforced controls are denied, so the gateway never vouches for its own
  authority or controls. `examples/tower/authority.sh` runs a real gateway with
  authority, constraints and approvals all served by Tower.
- Tower views limited to a caller's sources: a key or single sign-on group limited by
  source or business unit now gets the dashboard, workload alerts, spend and
  chargeback, compliance readiness and its report, access review and attestation,
  inventory, waivers, break-glass, lifecycle requests, revocations, incident exports,
  cases and *Ask Tower*, each computed from its own sources and agents alone.
  Guardrails, the kill switch and restores, the journal, approval quality, users,
  source administration and coding-agent devices stay organisation-wide and are
  refused with the reason.
- contextosd admin roles: keys and OIDC claim values bind built-in roles
  (`agent_runtime`, `operator`, `auditor`, `config_admin`, `approver`, `evaluator`) or
  roles defined in `[[roles]]`. A binding is either tenant-bound or deployment-wide;
  deployment-wide operators reach the global kill switch and quarantine release.
  Separation of duties is checked on effective scopes, and `/v1/deployment` and
  `/v1/api-keys` show roles and effective scopes.
- Tower keeps a persisted read model of its agents: one row per agent in the store,
  written by each replica from the chains it has verified and shared between replicas,
  so `GET /api/agents` no longer rebuilds the fleet's governance view on every
  request. Each enrolled endpoint device is now its own journaled document. Devices
  still held in the registry document by an earlier version are moved at startup and
  on every recovery sweep (`endpoint_devices_migrated`). `GET /api/agents`, `GET
  /api/inventory` and `GET /api/endpoints` return one page at a time, with `limit` and
  an opaque `cursor` (`next_cursor`), in key order and within the caller's source
  scope; the console reads every page. Enrolling a device now journals
  `endpoint_enrollment_used` and then `endpoint_enrolled`, and a pilot's health sample
  is journaled as `endpoint_pilot_reported`.
- Versioned guard documents: a tenant's loop, repeated-effect, secret-scan,
  environment, risk-tier and change-window guards now change without a redeploy,
  through `/v1/guards` (`config` scope). Each version is drafted over the
  configuration file's baseline and validated like the file. A second principal must
  approve it (`two_person_rule`). It can then be staged to a share of runs and named
  agents, or run in shadow (`guard_shadow_diff`), before it is activated or rolled
  back; every step is audited and each change is classified as tightening or
  loosening. Every replica applies changes within `guard_reload_secs` without a
  restart, and audit entries record the deciding `guard_version`. An invalid active
  version refuses the tenant's calls (`guard_document_invalid`). `POST
  /v1/guards/versions/{v}/simulate` re-decides recorded calls from the audit chain.
- Trimming archived audit entries (`[audit_archive] trim_after_archive`, `keep_days`,
  at least 183 outside development). The leader removes a segment from the store only
  once all of these hold: it reads back from the archive exactly as the store holds it
  (under compliance-mode Object Lock on S3), it is older than `keep_days`, every audit
  sink and webhook has delivered it, and the tenant has no active legal hold. The
  store keeps the last trimmed entry as a forward-only anchor; PostgreSQL migration
  0005 lets only a trim delete rows, at or below that anchor. `GET /v1/audit/verify`
  verifies from the anchor and reports `trimmed_through`, `GET /v1/audit/entries`
  answers `410 audit_trimmed` for a range that has been trimmed, each trim is audited
  as `audit_trimmed`, and `ctx audit-verify-archive --entries` verifies the archive
  and the store as one chain. Tower archives and trims its journal the same way
  (`[journal_archive]`), and its collector reads on from a trimmed runtime's verified
  anchor.
- Tower authority rules can require the run's user (`users`) or one of the user's
  roles (`user_roles`): the gateway now sends the user and roles it verified from a
  delegated credential with each provider request.
- `[adapters.oauth] grant = "token_exchange"` trades the gateway's own workload token
  (a projected service account token or a JWT-SVID, read from `subject_token_file` on
  every exchange) for the provider's token (RFC 8693), so no provider secret is
  configured. `client_id` and `client_secret_env` became optional for it.
- `[audit.kms.kubernetes]` logs in to Vault with the pod's service account, logs in
  again before each lease ends and when Vault refuses the token.
- Tower exports `towerd_revocations_oldest_pending_seconds`, and
  `deploy/alerts/tower-rules.yaml` pages (`TowerKillSwitchUndelivered`) when a
  kill-switch change has not reached a runtime for five minutes.
- The Kubernetes end-to-end test kills a replica without notice and drops every
  database connection, then checks the service answers, the audit chain verifies and
  no effect is sent twice.
- MCP resources and prompts are governed as capabilities (`mcp_primitive = "resource"`
  or `"prompt"` in the manifest). Upstream, the adapter reads a URI template filled
  from the arguments, or gets a prompt. A run's MCP endpoint serves
  `resources/list`, `resources/templates/list`, `resources/read`, `prompts/list` and
  `prompts/get`, each read governed and audited like a tool call. Checked against a
  server built on the official TypeScript SDK.
- Stable MCP endpoints for agent hosts (`[[mcp_profiles]]`, `/v1/mcp/{profile}`). Each
  MCP session admits a run from an operator-written template and is governed as that
  run; `DELETE` completes it. Hosts are configured once instead of once per run.
  Checked with a host built on the official TypeScript SDK.
- MCP adapters can run a stdio server as a local process (`mcp_protocol = "stdio"`,
  `[adapters.stdio]`). The process gets only the environment you configure, and calls
  share one long-running process. A read-only call is resent if the process exits
  during it; an effectful call is not. Checked against a stdio server built on the
  official TypeScript SDK.
- MCP adapters can call session-based servers (`mcp_protocol = "session"`), the
  `2025-03-26` to `2025-11-25` versions of Streamable HTTP most deployed servers speak.
  The adapter opens a session per credential and replaces one that ended. A read-only
  call is retried on the new session; an effectful call is never sent twice, and an
  idle session is checked with `ping` before one. Checked against a server built on the
  official TypeScript SDK.
- Long-term audit archive (`[audit_archive]`). The leader seals each tenant's audit
  chain into segments in S3 (or an S3-compatible store) or a directory. Each segment's
  manifest is signed with the audit key and links the previous one, and S3 objects can
  be written with compliance-mode Object Lock. `ctx audit-verify-archive` checks a copy
  offline from genesis. `GET /v1/audit/archive` reports progress, and
  `contextos_audit_archive_segments_total` counts segments.
- Tower can be the runtimes' approval service (`[approval_service]`). Requests are
  durable and routed by capability and runtime, with escalation tiers and delegation.
  The requester never decides. People decide on the new *Approve* page, and every
  request and decision is in Tower's signed journal. Runtimes point
  `[providers.approvals]` at `/approval-service/v1`.
- Tower tells approvers of requests in Slack, Microsoft Teams, e-mail and signed
  CloudEvents webhooks (`[[approval_service.channels]]`, named by a route's `notify`).
  Approvers hear when a request opens, when it reaches a later tier, and when it is
  decided. In Slack, people decide with Approve and Deny buttons; Tower checks Slack's
  signature and maps the Slack user to a person in `[[approval_service.people]]`.
  Delivery survives restarts, is retried with backoff, and every notice is journaled.
- Tower tenant boundary: an API key or single sign-on group with `sources` or
  `business_units` sees and acts on those runtimes only. Organisation-wide views are
  refused to it, and so is any route not yet written to filter by source.
- HTTP adapter routes can send arguments as request headers
  (`headers = { "X-Region" = "region" }`). Credential and gateway headers cannot be
  mapped.
- Built-in secret scanning (`[guards.secret_scan]`) catches private keys, cloud and
  SaaS tokens, JWTs and card numbers. In tool-call arguments it is audited by default,
  or refused before sending with `arguments = "block"`. In tool output it is redacted
  with `results = "redact"`.
- Tower tracks agent governance findings. Each finding has a status, a first-seen
  time and an owner (`POST /api/findings/assign`), and each change is journaled
  (opened, escalated, reopened, resolved as cleared or waived). Risk alerts now send
  agent findings as well as coding-agent ones.
- Adapter credentials. `[adapters.credential]` reads a secret from an environment
  variable or from a file that rotates, and sends it in any header as `bearer`,
  `basic` or `raw`, for API-key headers. `capability_credentials` gives single
  capabilities their own credential.
- Tower serves `GET /readyz` and `GET /metrics`. It also bounds each request by
  `[server] request_timeout_ms` (504) and refuses requests past
  `max_concurrent_requests` with 503 and `Retry-After`.
- Metrics for the dependencies governed calls wait on:
  `contextos_store_operation_duration_seconds{operation,outcome}` for the store and
  audit log, `contextos_kms_sign_total{outcome}`, `contextos_store_pool_connections{state}`
  and `contextos_leader`. New alerts `ContextOSAuditSigningFailing`,
  `ContextOSStoreErrors` and `ContextOSNoLeader` come with runbook entries.
- API keys have a lifecycle. `key_id` names a key and `expires_at` ends it.
  `GET /v1/api-keys` lists keys with their status, and `POST /v1/api-keys/revoke`
  revokes a leaked key on every replica within seconds, without a restart, recorded
  as `api_key_revoked` and sent to revocation webhooks.
- Usage ceilings warn before they refuse. The first reservation in a window that
  reaches a ceiling's `warn_at_percent` (80 by default) records `usage_ceiling_near`
  in the audit chain, and webhooks can subscribe to it with the `usage_ceiling` event.
- Adapter credentials. `[adapters.credential]` reads a secret from an environment
  variable or from a file that rotates, and sends it in any header as `bearer`,
  `basic` or `raw`, for API-key headers. `capability_credentials` gives single
  capabilities their own credential.
- The Helm chart shuts pods down without stranding tool calls: a preStop sleep
  while the pod leaves endpoints, then a grace period that covers the server's
  drain (`shutdown.*`; the chart refuses a shorter one). It also creates a
  ServiceAccount (token unmounted unless asked, annotations for cloud identity),
  offers an Ingress, and spreads replicas across zones and nodes by default. The
  chart now requires Kubernetes 1.30 or later.
- Audit sinks can send OpenTelemetry logs (`format = "otlp_logs"`, OTLP/HTTP JSON for a
  collector's `/v1/logs`) and ArcSight CEF lines (`format = "cef"`), with a severity
  derived from each entry's kind. Both take an optional bearer token.
- HTTP adapters can call an existing REST API as it is. `[[adapters.routes]]` gives
  a tool its method (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`), a path under the
  endpoint with `{argument}` placeholders, each encoded as one segment, and the
  arguments to send as query parameters. Tools without a route keep
  `POST {endpoint}/{tool}`. Unsafe templates stop startup; arguments a route cannot
  place stop the call before it is sent.
- `ctx init-tool --openapi <document> --tool <operationId>` drafts a capability
  manifest and the matching `[[adapters.routes]]` entry from one OpenAPI 3
  operation, leaving every authority decision to review. Operations a route cannot
  call (header parameters, bodies on `GET`, remote `$ref`s) are refused.
- Notification webhooks can subscribe to operational events with `events`:
  `circuit_breaker`, `revocation`, `break_glass`, `quarantine` and
  `approval_timeout`, alongside `escalation` (the default, so existing webhooks
  are unchanged). Each is a signed CloudEvent delivered from the audit chain at
  least once, with identifiers and the acting operator but no free text.
- Each new runtime configuration is recorded as `config_loaded` in every tenant's
  audit chain at startup: new and previous digests, posture warnings and per-section
  counts of settings that tightened, loosened or changed. `ctx evidence-pack` counts
  it toward SOC 2 CC8.1 (change management).

### Fixed

- Session-based MCP adapters sent the provider credential header twice on tool calls;
  they now send it once.

- Audit signing through Vault Transit survives an expiring token.
  `[audit.kms] token_file` reads a token a Vault Agent keeps current, and
  `renew_token = true` renews the token at half its TTL. Brief Vault outages and 5xx
  answers are retried instead of failing the append.
- Tower's fleet kill switch reaches runtimes that are down when it is used. Changes
  went to sources one at a time with no retry, so an unreachable runtime stayed
  unrevoked until someone noticed. Revocations and restores (including two-person
  restores and lifecycle suspensions) now go to every source at once; a source
  that does not confirm is queued in a durable outbox and retried with backoff
  until it does. `GET /api/revocations/pending` lists what has not arrived.
- Capped per-tenant indexes no longer fail or drop entries silently. The caps on open
  escalations, approval requests watched for a timeout, open outcomes and open
  feedback were 10 000, which their index document could never hold, so writes
  failed with a resource-limit error as an index neared its cap. They are 9 000 now.
  An escalation or approval timeout that a full index cannot track is recorded as
  `index_full` in the tenant's audit chain. `contextos_index_fill_ratio{index}` and
  the `ContextOSIndexNearCap` alert warn at 80%.
- The PostgreSQL store survives a failover and bounds its waits. Reads retry twice
  after a lost connection; writes are never retried, so a change cannot apply
  twice. Pooled connections now wait at most `acquire_timeout_ms` (default 3 s,
  below the request timeout, so an exhausted pool answers 503 instead of holding
  requests), and each session sets `statement_timeout` from `statement_timeout_ms`
  (default 10 s) and ends abandoned transactions after 60 s. Migrations are exempt.
  Both settings are new `[store]` keys for `contextosd` and `towerd`.
- A tool call is no longer cancelled with its request. When the request timeout
  fired, the client disconnected or the server shut down mid-call, the dispatch
  stopped between sending the call and recording the provider's answer, which left
  an effect of unknown outcome for manual reconciliation. Dispatches (REST and MCP)
  now run on their own task and record their outcome. On shutdown `contextosd`
  waits for them up to the new `[server] drain_timeout_ms` (default 25 s, inside
  the chart's 30 s termination grace).
- Tower saves its fleet checkpoint for fleets of any realistic size. A checkpoint
  used to be one document, refused by the store once the fleet passed its 10 000
  value limit (a few busy agents), so every restart re-verified every chain from
  genesis. Snapshots are now saved as checksummed chunks in two alternating slots,
  up to 256 MiB. The first start after upgrading rebuilds the checkpoint once.

## 0.1.0-alpha.29 - 2026-12-17

[Upgrade notes](docs/releases/v0.1.0-alpha.29.md) cover the Tower-only upgrade,
the registry rollback boundary, stricter guardrail checks and making reviewed
rollouts mandatory.

Reviewed endpoint policy authoring and rollout in Tower, and a visual guardrail
builder.

- Tower has a guided [endpoint policy editor](tower/README.md#author-an-endpoint-policy).
  Templates, guided controls and suggestions from findings and activity share one
  validated catalogue. Review shows effective values, weaker controls, 30-day
  activity counts and decision examples run against both versions without
  executing tools. New routes: `POST /api/endpoints/policy-drafts/preview` and,
  with intelligence on, `POST /api/endpoints/policy-drafts/assist`, which sends
  only the intent, control choices and aggregate counts to the model.
- `POST /api/endpoints/policy-drafts` accepts `expected_version` and returns `409`
  when the draft changed since it was read.
- Guardrails: a visual rule builder over one fact catalogue; advanced rules stay
  in source. Preview and save require a single root operator that reads a known
  fact, and saving rechecks impact. Drafts no longer send a sample agent's facts
  to the model.
- The console has grouped navigation, search, a mobile navigation dialog and an
  overview of open decisions.
- Dependencies: tokio 1.54.2, rustls 0.23.49, jsonschema 0.66.0.
- Tower now supports [reviewed endpoint policy rollouts](docs/tower/10-policy-rollouts.md).
  Preview the signed changes, link a ticket, get an independent risk decision,
  observe a pilot, promote to the fleet or roll back, and download the change
  record. The Inbox routes reviews and delivery checks by role. During a
  rollout, enrollment tokens can only enroll devices into the fleet default.
  Set `[endpoints] require_rollout = true` on every replica to require
  this workflow. Migrate device pins and release-specific enrollment tokens
  before enabling it. Direct publishing remains available by default.
- Tower shows endpoint registry usage and warns at 80% of either limit.
  Its storage budget is now 16 MiB and 500,000 JSON values. Upgrade all
  replicas together. Older versions cannot write registries above 1 MiB
  or 10,000 values. Individual signed records keep their existing limits.

## 0.1.0-alpha.28 - 2026-12-15

[Upgrade notes](docs/releases/v0.1.0-alpha.28.md) cover the upgrade order (Tower,
then endpoints, then policies using the new sections), activity telemetry and
Slack alerts.

Coding-agent governance across a fleet: activity, findings, suggestions and the
policy lifecycle in Tower; Codex and Cursor; agent allow lists, execution limits,
pausing and an AI inventory on the endpoint.

- Fixed: the endpoint service answers requests in flight, a shutdown's own reply
  among them, before it stops; a caller could read a closed connection.
- Per-platform agent lists: `[agents.platforms.<os>]` (`macos`, `linux`,
  `windows`) gives a platform its own `allowed` or `blocked` coding agents in place of
  the general `[agents]` lists.
- Execution limits: `[executor.limits]` caps what a command the executor runs may
  use: `max_processes` and `max_memory_mb` for the command and all it starts
  (measured every 250 ms; the tree is killed when over, and the outcome is unknown
  like a timeout), `max_cpu_seconds` (the kernel's limit) and `cpu_priority` (nice),
  with `[[executor.limits.tools]]` overrides per program. A policy without them
  keeps its digest.
- Slack risk alerts: `[[endpoints.alerts]]` with `format = "slack"` posts to a Slack
  incoming webhook directly (URL from `url_env`), one message per alert or, with
  `digest_minutes`, one digest per window; digests also work for CloudEvents
  (`io.contextos.endpoint_finding.digest`).
- ContextOS resource use: reports carry what ContextOS itself used since the last
  one (hook calls and p95 latency, CPU of hooks and the endpoint service in
  millicores, peak memory), Tower keeps a daily rollup per device, and
  `GET /api/endpoints/resources` with **Coding agents → Resource use** shows each
  device and the fleet's daily average.
- Pausing protection: with `[pause] allowed = true` (and `max_minutes`, default 60)
  in the organization's policy, `ctx endpoint pause --minutes N --reason "…"` runs
  the policy in shadow mode until the pause ends or `ctx endpoint resume`; decisions
  are still journaled. Reports carry the pause, Tower journals `protection_paused`
  and `protection_resumed`, and the console shows the device as paused.
- AI inventory: plugins and skills. Reports list Claude Code's installed plugins
  (name, marketplace, version, enabled) and the skills Claude Code, its plugins and
  Codex can load, by name only; `GET /api/endpoints/inventory` adds `agents`,
  `plugins` and `skills`, shown under **Coding agents → Inventory**.
- Risk alerts: `[[endpoints.alerts]]` webhooks receive a signed CloudEvent when a
  coding-agent risk finding at or above `min_severity` (default `high`) opens,
  escalates or reopens, delivered at least once from Tower's journal with a cursor
  per webhook. `examples/notify/relay.py` posts them to Slack and PagerDuty.
- AI inventory: endpoint reports list the MCP servers Claude Code, Cursor and Codex
  are configured with (name, scope, transport, program or host, package, fingerprint,
  pin status; never arguments, environment, headers or project paths), and
  `GET /api/endpoints/inventory` groups them across the fleet, counting devices,
  distinct configurations and pin states. Console: **Coding agents → Inventory**.
- Users and roles: `GET /api/users` and the console's **Users** page list each role
  and what it grants, every principal with an API key or seen signing in (roles,
  teams, how they sign in, when last seen), the identity-provider group mappings,
  and enrolled coding-agent devices by the operating-system user who enrolled them
  (`ctx endpoint enroll` now sends it; Tower must be upgraded first).
- Agent allow and block lists: the endpoint policy's `[agents]` names the coding
  agents allowed on the machine (`allowed`) or not (`blocked`); every call from
  another agent is denied as `agent_not_allowed`, reads included. A policy without
  `[agents]` keeps its digest.

- Policy suggestions from activity: `GET /api/endpoints/suggestions` reads the
  fleet's notable coding-agent activity of the last 1–90 days and proposes enforcing
  a shadow-mode policy (with what it would have interrupted per device and day, and
  `"ask"` first for a rule behind most of it), relaxing a rule that sent many calls to
  a person (for review, only when those approvals are routine), and a line for the
  repositories' agent instructions where a rule refused calls in many sessions. Each
  comes with its evidence; every suggested key is checked to parse. Tower changes no
  policy. Console: Coding agents → Suggestions, which merges the selected changes into
  one TOML block.

- Coding-agent risk findings: Tower groups refused, flagged and workaround activity
  per device, session and category (secret exposure, data exfiltration, destructive
  action, privilege escalation, prompt injection, policy evasion, repository
  integrity, production change, supply chain) with a severity (raised when shadow
  mode let the call run, lowered when a person was asked), an evidence timeline, a
  suggested endpoint policy change (checked to parse), a status history (open,
  acknowledged, resolved with a reason, false positive; reopened by new activity) and,
  with intelligence on, an AI-drafted analysis that changes nothing. Every opening,
  escalation and status change is journaled. `GET /api/endpoints/findings` also
  reports per category the open count, worst severity and affected devices;
  `?format=markdown` exports one finding as a report. Console: Coding agents →
  Findings.
- Enrollment profiles: an enrollment token can name the agents to hook and a release
  its devices get ahead of the fleet's policy, and is answered with an installer
  script (shown once). `GET /api/endpoints/enrollments` lists every token with its
  state and the devices it enrolled; `POST /api/endpoints/enrollments/{id}/revoke`
  stops it. Console: **Coding agents → Enrollment**.

- Coding-agent policy lifecycle in Tower: drafts are TOML that Tower validates and
  versions (with a line diff in the console); a bundle signed outside Tower is
  uploaded as a release and linked to the draft version it carries; publishing, with a
  note, makes a release the fleet's policy or assigns it to listed devices ahead of the
  fleet's (`/api/endpoints/policy-drafts`, `/api/endpoints/policies`). Each release
  lists its publications and how many assigned devices applied it. Console: **Coding
  agents → Policy**. Tower still never signs.
- Plain-English guidelines: the endpoint's `[evaluator]` takes `guidelines`, up to 32
  rules written as sentences. The request lists them numbered and asks the evaluator
  to cite each one an action breaks as `guideline:<id>`; the decision quotes the rule.
  `examples/coding-agent/guidelines_evaluator.py` judges them with Claude (threat
  T126). The evaluator can only make a decision stricter.

- Workarounds after a refusal: a session remembers the calls it refused (denied or
  sent for approval) for fifteen minutes, and journals a `workaround` event with its
  signals when a later call skips git hooks, runs code built at run time, acts on the
  refused call's target, or does a distinctive refused operation (a force push, a
  recursive delete, a secret read) through another tool or in other words. Ordinary
  operations such as pushing another branch or running the tests are not compared.
  Tower counts and lists workarounds with the session's activity (threat T125). The
  event does not change the decision. `HUSKY=0`, `HUSKY_SKIP_HOOKS=1`,
  `SKIP_SIMPLE_GIT_HOOKS=1` and `LEFTHOOK=0`, set before a command, exported, or in
  the agent's environment, now count as skipping git hooks, like `--no-verify`.

- Drift and health events: Tower compares each endpoint report with the one before
  and journals `configuration_applied`, `drift_detected` (an agent's hooks went to
  `degraded` or `not_installed`), `protection_restored`, `repair_succeeded` /
  `repair_failed`, and `health_degraded` / `health_recovered`; `GET
  /api/endpoints/events` serves them and the console shows them per device and for
  the fleet. With `[fleet] repair_hooks = true` in the endpoint policy, `ctx endpoint
  report` reinstalls user-scope hooks that disappeared since the last report and
  names each repair in the signed report (threat T124). Codex and Cursor are now
  detected by their home folders too, since their desktop apps are rarely on `PATH`.

- Tower console: a **Coding agents** page under Fleet lists enrolled developer machines
  with their protection, policy acknowledgement, tool calls and agents over 30 days
  and what needs attention, filterable by state and issue; a device page shows each
  agent integration, policy, health and the device's activity; and an activity page
  searches sessions, prompts and tool calls across the fleet (blocked, asked, flagged).
  `GET /api/endpoints/{id}` serves one device.

- Codex and Cursor integrations: `ctx endpoint install codex|cursor` writes their
  hooks (user, project, or printed for managed deployment), and `ctx endpoint hook
  codex|cursor` decides their tool calls with the same engine, policy and journal as
  Claude Code, answering in each agent's format. Neither agent can ask a person from
  a hook, so actions that need approval are denied with the approval command; both
  run a tool when their hook fails, so `status` never reports them better than
  `partially_protected` (threat T123). `codex` and `cursor-agent` are no longer listed
  as unsupported. Guide: `docs/integrations/codex-and-cursor.md`.

- Coding-agent activity across the fleet: after each report an enrolled endpoint sends
  Tower signed batches of what its session journals recorded (sessions, prompts, tool
  calls with verdict and status, outcomes, holds), under a new `[telemetry] activity`
  policy setting (`metadata` by default, `redacted`, `off`). Tower keeps them in
  signed fleet, device and notable journals with daily rollups, and serves
  `GET /api/endpoints/usage` and `GET /api/endpoints/activity` (threat T122).

## 0.1.0-alpha.27 - 2026-12-14

[Upgrade notes](docs/releases/v0.1.0-alpha.27.md) cover the release gate,
workload and endpoint changes, mixed-version deployments and recovery.

Fixes for four failed probes in an independent review of v0.1.0-alpha.26 in the
coding-agent endpoint ([ADR 0007](docs/adr/0007-endpoint-authority-at-dispatch.md)).

### Breaking

- Custom document stores need `compare_and_swap_fenced` to commit a workload
  renewal, quarantine or recovery. Exhaustive Rust matches must handle
  `DocKind::ReleasePolicy`. Rust constructors for `EvaluationResult` add
  `report_evidence: None` for legacy results. `EvaluationRule` and
  `SuiteRequirement` gain `require_report`, which defaults to false.

- Under the `high_assurance` profile, a script, build tool or program file whose code
  the hook does not read (`./build.sh`, `make`, `python app.py`, `awk -f prog.awk`)
  is denied unless the executor confines such code (`[executor] route = "shell"`
  with a confinement or wrapper). New `[rules] opaque_script` sets the verdict
  explicitly (`"deny"` or `"ask"` for a `managed` fleet that wants it); `individual`
  and `managed` keep allowing it by default. Code given inline on standard input or a
  descriptor (`awk -f /dev/stdin <<< …`, `make -f /dev/stdin`) is now analysed in
  every profile.
- A managed endpoint is installed with `ctx endpoint system install`, which writes a
  root-owned pin (`/etc/contextos/endpoint.json`, or
  `/Library/Application Support/ContextOS/endpoint.json` on macOS). On a pinned machine
  every `ctx endpoint` process takes the state directory, socket and service user from
  the pin and ignores `CONTEXTOS_ENDPOINT_HOME`, `CONTEXTOS_ENDPOINT_SOCKET`,
  `CONTEXTOS_ENDPOINT_SERVICE_UID` and `HOME`. It trusts only a socket owned by root
  or the service's user, and never decides without the service. Before this, an agent
  could set those variables and point its own hook at a policy or socket of its own.
  `ctx endpoint install --scope managed` now prints pinned hooks, and only on a pinned
  machine ([ADR 0012](docs/adr/0012-managed-installation.md)).
- `ctx endpoint verify` evidence is recorded by the decider (the endpoint service, or
  the hook process) and bound to the agent version, hook settings, policy and decider
  version; it goes stale when any of them changes. `posture/probe.json` from earlier
  versions is no longer read: run `ctx endpoint verify` again. The managed profile's
  `verified_integration` now needs a live agent verification (`ctx endpoint verify
  --live`) and reads `unverified` with only the synthetic probe
  ([ADR 0011](docs/adr/0011-continuous-health-and-verification-evidence.md)).
- Configured release gates now apply to active runs and descendants at tool
  dispatch, delegation, usage reservation and model claim. Each covered run
  needs one unambiguous release. A result from the agent or its admitting
  principal cannot qualify it. The evaluation endpoint rejects zero-case
  passes. Existing rules enforce these checks on upgrade. Rust callers
  constructing `EvaluationRule` or `SuiteRequirement` can use
  `..Default::default()` for new fields. Exhaustive matches on
  `UsageRefusal` need to handle the new `Release` variant.
  `ReleaseEvaluationPolicy` now includes `signers` and optional `workload`.
  `WorkloadPolicy` adds `quarantine_reviewers` and `tower_recovery`
  (both empty by default). Rust literals for `quarantine::Recovery` need
  `tower_review` and `tower_approval` (both `None` for direct recovery).
  Tower's `Source::recover_workload` takes a signed journal `AuditEntry`.
  Upgrade runtimes before Tower, then enable enforcement on every replica.
  `WorkloadBinding` and `WorkloadStatus` add optional `quarantine`.
  `workload::Quarantine` adds `recovery_requirements` (absent for older
  holds). Upgrade all replicas before opening new holds. Older readers
  reject the additional field on the persisted admission.
  Exhaustive matches on `EscalationError` need to handle `Quarantined`.
  Rust literals for `RunAdmission` and `contextosd::auth::Caller` need
  `workload` and `peer_certificate_sha256` respectively. Both default to
  `None` for unattested runs and callers without client certificates.
  Node clients copied directly from source also need `errors.mjs`,
  `envelope.mjs` and `renewal.mjs` beside `client.mjs`. The package includes them.
  Rust literals for Tower's `SourceConfig` need `client_identity_file` (default
  `None`). Tower rebuilds its collector checkpoint on upgrade.
  `ReleaseEvaluationError` gains `Signature` and `Stale` variants.

- A `high_assurance` policy whose shell commands cannot run confined (no
  `[executor] route = "shell"`, or no working confinement or wrapper) denies every
  action but reads. Before, the profile changed only how unanswered prompts were
  recovered, and commands ran unconfined.

- Approvals cover only what was reviewed. A decision's `ask` reasons are typed
  obligations; `ctx endpoint approve` binds the approval to the obligations listed when
  ContextOS asked and to the asking session (`--any-session` lifts the binding). An
  obligation that arises later (a session label, an evaluator flag) asks again.
  Before, an approval cleared every `ask` of its action. When several sessions were
  asked about one action, `approve` needs `--session`.
- `prior_outcome_unknown` and `operation_in_progress` are denied by the hook instead
  of asked: no approval and no answer at the agent's permission prompt settles an
  unknown outcome. Reconcile the hold (or set `[rules] unknown_outcome = "allow"` to
  opt out of holds).
- A consequential command that fails is held like one that was interrupted: an exit
  code does not establish what a shell command changed before it ended. A repeat is
  denied with `prior_outcome_unknown` until reconciled. So is a consequential command
  run in the background, once its claim's deadline passes.
- Once approvers are listed, `ctx endpoint reconcile` must be signed by one (it asks
  for the passphrase like `approve`); evidence is required.
- `ctx endpoint status` and fleet reports use new posture names:
  `confined_execution_verified`, `protected`, `partially_protected`,
  `observation_only`, `degraded`, `not_installed`, `unsupported`. `protected` now also
  requires a supported Claude Code version, a valid enforcing policy, a writable state
  directory and a passing `ctx endpoint verify` probe from the last 7 days. Tower
  reads reports from older endpoints (`partial`, `unprotected`); upgrade Tower before
  or with endpoints, since an older Tower rejects the new names.
- Operation claims and holds name resources by canonical identity
  (`git:<host>/<path>#refs/heads/<branch>`, `k8s:<server>`,
  `aws:<account>:<region>:<service>`) instead of the label a command used, and the
  identity is part of the resolution digest: tickets issued before upgrading for a Git
  push or a cloud change are refused at dispatch and need proposing again. Holds
  recorded by label still match.

### Fixed

- Shell analysis gaps from an independent review: commands a program starts were
  allowed with no operation recorded. Each is now decided as the command it runs:
  - a wrapper given a whole command as one word (`nohup 'rm -rf ~/'`, `timeout 5
    '…'`, `nice`, `env`, `setsid`, `busybox` …), and `watch`, which runs its words
    with `sh -c`;
  - `awk -f`/`--file` and `sed -f`/`--file` reading standard input (a here-string or
    here-document is read as the program; another file is opaque), and `make -f
    /dev/stdin` recipes;
  - a short option clustered behind other flags (`script -qec`, `script -qc'…'`,
    `su -lc`, `rsync -avze`), and `tar --checkpoint-action exec=…` as two words;
  - `at` and `batch`, GNU `parallel`, `strace`, `ltrace`, `valgrind`, `torsocks`,
    `proxychains`, `gdb --args` and `gdb -ex '!…'`/`shell`, and `git clone`/`fetch`/
    `ls-remote` `--upload-pack` and `-u` (`git push --receive-pack` is now read too);
  - `xargs -I{}`, `-i` and `--replace`: words holding the replacement string are
    known only at run time (`xargs -I{} sh -c '{}'` asks);
  - commands named in the environment (`GIT_PAGER`, `PAGER`, `EDITOR`, `VISUAL`,
    `GIT_SSH_COMMAND`, `GIT_ASKPASS`, `LESSOPEN` …, on the command, through `env` or
    `export`), loader and interpreter injection (`LD_PRELOAD`,
    `DYLD_INSERT_LIBRARIES`, `NODE_OPTIONS=--require`, `PERL5OPT`, `RUBYOPT`), files
    a shell sources (`BASH_ENV`, `ENV`), and Git configuration that names commands
    (`git -c core.pager`, `core.editor`, `core.sshCommand`, `core.fsmonitor`,
    `alias.*='!…'`, `credential.helper='!…'`, `diff.external`, filters and drivers,
    also through `GIT_CONFIG_KEY_n`);
  - database clients' shell escapes: `psql` `\!`, `\o |`, `\g |` and `COPY …
    PROGRAM`, `mysql`/`mariadb` `system`, `\!` and `pager`, `sqlite3` `.shell`,
    `.system` and `.once |`, on the command line or standard input; `redis-cli --eval`
    is recorded as an opaque script.
- Writing a trust file that lists approvers (`ctx endpoint approver trust`,
  `policy trust`) now makes the `approvers.required` marker durable first. Before,
  deleting `trust.json` before anything had read it let approvals be recorded
  unsigned.
- An executor ticket no longer runs after the approval it carried expired. Tickets
  carry an execution grant (`contextos.endpoint.execution_grant.v1`) instead of
  `approved: true`: the approval with its signature, bound to session, action,
  resolution, policy and task authorization, verified again at dispatch against the
  current trust file and revocations, and redeemed once. Tickets issued by earlier
  versions with `approved: true` need a fresh approval.
- An approval no longer authorizes a ticket after a hold on its target appeared.
- An operation claimed before an executor crash is visible to every session. Allowed
  consequential operations are claimed in an endpoint-wide ledger (`operations/` in
  the state directory) before they run; abandoned claims become holds from any
  session's next decision or `ctx endpoint recover`; the same exclusive change (a
  push to one branch, a change to one environment) from another session is denied
  with `operation_in_progress` while one is in flight. A hold that cannot be written
  keeps its claim instead of being dropped, and an unreadable hold or ledger refuses
  the decision. Pending actions recorded by earlier versions, in every session, move
  to the ledger.
- An executor ticket runs only from the session it was issued to, and revoking an
  action digest stops a grant already issued for it.
- Managed hooks without `"onFailure": "block"` are no longer reported as `protected`.
- A shell command longer than 64 KiB (or with text the reader cannot read) was
  allowed when nothing in its readable part was restricted, so a destructive command
  could be appended to a long one. Unread text is now decided as code that cannot be
  seen (`[rules] dynamic_code`, `ask` by default).
- The analysis no longer reads a FIFO, device or file over 4 MiB named as a Git,
  kubeconfig or cloud CLI configuration, which could stall a decision indefinitely.
- A tool result whose outcome could not be recorded is still redacted.
- `{tmp}` in `[roots] permitted` names the agent's `$TMPDIR`.
- A tool event delivered again can no longer dispatch an operation twice. Each claim
  is an attempt with its own id and generation; a second ticket for one tool call, or
  its event while the executor runs it, is refused (`duplicate_delivery`), its event
  after it ended is refused (`replayed_tool_call`), and only an attempt's own outcome
  settles or holds it.
- Two remotes of one repository (including `pushurl`, `insteadOf` and
  `pushInsteadOf`), two kubeconfig contexts of one cluster (or `--server`/`--cluster`)
  or two AWS profiles of one account no longer claim the same resource independently;
  two repositories whose remotes are both called `origin` no longer block each other.
  AWS access keys in the environment now take precedence over `AWS_PROFILE`, as in the
  AWS CLI: with both set, the target is `environment-credentials:<service>` and rules
  naming the profile no longer match.
- Revoking an action digest voids every approval of it granted until then on every
  route, the hook included, not only when revoked through `ctx endpoint revoke`; the
  executor checks revocation once more after redeeming a grant.
- Under `profile = "managed"` or `"high_assurance"`, a permission prompt whose answer
  and outcome are never reported is held instead of dropped (Claude Code reports no
  event for a declined prompt).
- Canonical JSON refuses objects with the keys `$serde_json::private::RawValue` and
  `$serde_json::private::Number`. In builds where `serde_json` reserves them, the
  canonical text of such an object did not parse back, so a digest could be computed
  over a record that could not be read again. Found by the `canonical_json` fuzz
  target.
- An endpoint policy that cannot be read (no permission, an I/O error) is invalid,
  so everything but reads is denied; it was taken as "no policy" and the defaults
  applied. A grant redemption, approval use or revocation that cannot be checked
  counts as present.
- Endpoint state is written durably: records, markers and journal lines are flushed
  to disk with their directory before they count, and a write that cannot be made
  durable is an error rather than ignored. Records are created readable by their owner
  only; the device key file was briefly readable by others when first written.
- `approve` and `authorize` refuse an unsigned record once approvers are listed,
  instead of writing one that would never count.

### Added

- Shared [release policy activation](docs/RELEASE_EVALUATIONS.md#activate-a-policy-across-replicas)
  binds upgraded replicas to the administrator-approved tenant digest. Tower
  reports observed mismatches and unavailable policy state.
- `ctx evaluation-sign --report --archive` preserves private case evidence.
  `ctx evaluation-verify` checks the bundle offline. `require_report` can
  require signed report commitments on passing evaluations.
- [Kubernetes verifier](integrations/kubernetes-verifier/README.md) with pod-bound
  SPIFFE identities, signed build provenance and an SDK renewal callback.
- [Provider coverage](docs/COVERAGE.md) reports unmatched calls and reused
  claims. The [recovery drill](examples/evaluation-loop/README.md) tests the
  report and coverage flow. The [OPA and Envoy example](integrations/opa-envoy/README.md)
  exercises two policy checks and actual governed dispatch.

- `ctx endpoint system install | upgrade | rollback | check | uninstall | sign-package`
  is a managed installation from a package signed with the organization's Ed25519
  key, with:
  - a systemd unit or launchd daemon running the service as its own user;
  - a protected state directory and a socket the agents' group can reach;
  - pinned Claude Code managed hooks;
  - upgrades verified against the keys pinned at install;
  - automatic rollback when the upgraded service does not come up healthy;
  - an uninstall that keeps the state (and other managed settings) unless `--purge`;
  - `scripts/endpoint-managed-install.sh`, which tests the lifecycle on Linux across
    real users, and `scripts/endpoint-managed-systemd.sh`, which tests it under
    systemd.

  See [managed installation](docs/integrations/endpoint-managed-install.md), which
  also covers MDM distribution.
- Continuous endpoint health: the endpoint service runs `recovery`,
  `abandoned_claims`, `leases_and_fencing`, `pending_holds`, `policy_freshness`,
  `integration`, `state_integrity` and `connectivity` checks on its timer; `ctx
  endpoint status` shows them (`health`), fleet reports carry the failed ones
  (`health_failed`), and Tower raises `health_failed`. A dispatch whose executor is
  gone, or that a restarted service can no longer settle, is held at once instead of
  at its deadline.
- `ctx endpoint verify --live`: the agent itself is asked to run a one-time canary
  command, which must reach the hook, be denied and not run. Recorded apart from the
  synthetic hook probe; `status` shows both (`enforcement_probe`,
  `live_agent_verification`) and why either is stale.
- [Recovery requirements at quarantine](docs/INCIDENT_EVIDENCE.md#verify-the-opening-requirements)
  bind new holds to their original reviewers and, when required, Tower
  identity, keys and maximum approval age. Current policy can further
  restrict recovery. The inbox flags incompatible replicas or signing keys.
  `ctx incident-verify --require-pinned-approval` checks both chains against
  the original requirements.
- [Signed recovery approvals](docs/WORKLOAD_ATTESTATION.md#require-signed-tower-approval)
  let tenants require a fresh Tower signature before the runtime lifts
  quarantine. Tower binds the policy and exact measurement to the review.
  `ctx incident-verify --require-tower-approval` checks the enforcement
  record and timing offline with both trusted key sets.
- [Combined incident verification](docs/INCIDENT_EVIDENCE.md) connects
  Tower's signed reviewer account, role and reviewed measurement to the
  committed runtime release. Choose **With Tower review** in the inbox or
  supply the journal to `ctx incident-export`. Require the combined proof
  with `ctx incident-verify --tower-keys … --source …`.
- [Verifiable incident bundles](docs/INCIDENT_EVIDENCE.md) for confirmed
  workload recoveries. Tower and `ctx incident-export` disclose the six
  signed incident records and preserve the intervening chain. Verify offline
  with `ctx incident-verify` and independently trusted audit keys. Tower
  records the canonical bundle digest in its journal.
- [Workload quarantine](docs/WORKLOAD_ATTESTATION.md#quarantine-a-run-on-loss-of-trust)
  can hold a run on loss of trust, open an incident and require a fresh
  measurement and independent operator review. Recovery is available through
  Tower's inbox or `POST /v1/escalations/{escalation_id}/recover-workload`.
  Tenants opt in through `quarantine_reviewers`.
- [Scheduled workload renewal](docs/WORKLOAD_ATTESTATION.md#schedule-renewals)
  gives Python and Node workers a runtime-clock schedule and a callback for
  independent measurement. Tower can use its own mTLS certificate and shows
  upcoming expiry, expired proofs and unconfirmed renewals in the recent run
  window. Viewers can poll `GET /api/workload-alerts`.

- [Workload renewal](docs/WORKLOAD_ATTESTATION.md#renew-a-proof-or-rotate-a-certificate)
  supports certificate rotation on an active run. The new GET and PUT
  workload routes, `ctx workload-sign --renew-from`, Python and Node clients,
  and Tower confirmation history share the same binding revision. Update
  all replicas before issuing renewals. Custom Rust document stores must
  implement guarded writes to support renewal.

- [Workload attestation](docs/WORKLOAD_ATTESTATION.md) can require a
  verifier's signature over the running release and mTLS client certificate.
  `ctx workload-sign` issues detached proofs. Both Python clients accept
  `tls_context`. Tower reports verification policy and expired proofs.

- `ctx evaluation-sign` signs release reports. Configuring
  `[[guards.release_evaluations.signers]]` for a suite requires signatures
  across tenants. The gateway checks signed completion times, retains replay
  protection across history eviction and returns unchanged receipts for
  current retries. Tower shows signing coverage and verified key ids.

- [Continuous release evaluations](docs/RELEASE_EVALUATIONS.md) support
  `max_age_seconds`, `evaluators` and `require_agent_id_match`. Query a
  release with `agent_id` and `admitted_by` for a per-suite explanation.
  Tower surfaces recent blocks and each runtime's rule coverage.

- Deployment profiles as guarantees: `ctx endpoint status`, the endpoint service's
  health and fleet reports list each guarantee of the profile (signed policy,
  protected state, service, enrollment, verified integration, controlled upgrades,
  durable claims, confined execution, restricted filesystem and network, brokered
  credentials, verified boundary) as passed, failed or unverified, and name the
  required ones not kept. Tower lists each device's profile and its degraded and
  unverified guarantees, counts devices per profile, and raises
  `guarantees_degraded`.

- The endpoint service: `ctx endpoint serve` keeps the policy loaded, reloads it when
  it changes and sweeps abandoned operations on a timer; hooks become its clients over
  a Unix socket and decide exactly as before. Callers are named by the operating
  system and each verb needs a role (`[service]` in the policy); a session answers
  only to the user it started with; requests are versioned, bounded and accepted once.
  Without the service, `individual` endpoints decide in the hook as before and
  `managed`, `high_assurance` or `[service] required` refuse tool calls.
  `ctx endpoint service health|sweep|reload|stop`; `status` shows it.
  ([ADR-0009](docs/adr/0009-endpoint-service.md))
- Protected endpoint state: under `managed` and `high_assurance` the service runs as
  its own user and owns the state directory, and refuses to start (or, while running,
  denies everything but reads) unless no agent's user can reach or replace it. The
  executor (`ctx endpoint exec`) claims and reports through the service, which
  releases scoped credentials only for a ticket it has just claimed; `approve`,
  `authorize`, `revoke`, `holds`, `reconcile` and `recover` go through the service
  when it runs, and a user who also runs agents must sign them with a listed approver
  key. ([ADR-0010](docs/adr/0010-protected-endpoint-state.md))
- `profile` in the endpoint policy (`individual`, `managed`, `high_assurance`),
  shown by `ctx endpoint status` with what it does to unanswered prompts.
- `ctx endpoint verify`: sends the installed hook a synthetic destructive call and
  records whether it was denied; `status` shows each posture prerequisite as
  `passed`, `failed`, `unverified` or `not_applicable`.
- `ctx endpoint recover`; `holds` also lists operations in flight.
- `ctx endpoint revoke` takes an approval or grant id (`apr-…`) or an action digest as
  well as a task authorization; revoked ids never authorize a dispatch.

### Documentation

- 2026-12-13 · The [README quickstart](README.md#quickstart) now follows one
  employee onboarding request across HR, IT, Finance, and Procurement to show
  how task permissions, exact approvals, and duplicate detection work together.
  The [example](examples/onboarding/README.md) is included in the archive build.

## 0.1.0-alpha.26 - 2026-12-05

Twenty-sixth alpha: Linux confinement for the coding-agent executor (bubblewrap, on
by default where it works) and fixes from two reviews of the endpoint. Executor
tickets are decided again at dispatch, shell analysis reads more ways a command can
start another or write a file, confined commands no longer read credential stores,
and the Claude Code hooks block a call when the hook times out and record failed
calls. Some changes break configurations; see the
[release notes](docs/releases/v0.1.0-alpha.26.md) before upgrading.

### Breaking

- `[[executor.credentials]] targets` no longer match by substring. Network targets
  match as hosts, exactly or as `*.domain` for hosts under it (`trusted.example` no
  longer matches `trusted.example.attacker.invalid`); other targets match the whole
  glob. A credential is injected only into a single simple command whose operations
  of its kinds all match. From the 5 December review.
- A ticket for an action ContextOS asked about runs only with a ContextOS approval of
  that action; confirming Claude Code's prompt for the rewritten command is not one.
- `[executor] confinement` defaults to `"auto"`: bubblewrap on Linux where `bwrap` is
  installed in a system location and can create namespaces (a trial run, once per
  process), none elsewhere. With `route` set, commands on such machines now run
  confined; set `confinement = "none"` to keep the previous behaviour. `ctx endpoint
  status` reports the confinement in effect and the setting. A confined command may
  also write each file outside the roots that its decided, allowed action writes (an
  approved `echo x > /tmp/out`), that file only; before, confinement refused such
  approved writes.
- The Claude Code hooks add `PostToolUseFailure` and install the `PreToolUse` handler
  with `"onFailure": "block"`. Reinstall (`ctx endpoint install claude-code`, or the
  managed block) to pick them up; `status` notes an install without them.

### Added

- Linux confinement for the coding-agent executor: `[executor] confinement =
  "linux-bubblewrap"` runs each command under bubblewrap with the filesystem read-only
  except the permitted roots, a fresh `/dev` and `/proc`, its own PID namespace, and
  no network unless the command was decided to use it. `bwrap` is taken only from
  `/usr/bin` or `/usr/local/bin`; when it is missing the command is refused, and when
  namespaces are refused it fails, rather than running unconfined. `ctx endpoint
  status` reports such policies as `opaque_code: confined`. From the 4 December
  review.
- Confined commands no longer read credential stores: the macOS sandbox and bubblewrap
  hide `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.docker`, `~/.azure`,
  `~/.config/gcloud`, `~/.config/gh`, `~/.password-store`, `~/.netrc`, `~/.npmrc`,
  `~/.pypirc`, `~/.git-credentials`, `~/.pgpass`, `~/.my.cnf`, `~/.vault-token` and
  `~/.contextos`. A command decided to use the network could otherwise read a key and
  send it. `[executor] readable = ["~/.ssh"]` leaves a store readable (Git over SSH).
  From the 5 December review.
- `examples/coding-agent/live_claude.py`: an opt-in check against the real Claude
  Code CLI (`CONTEXTOS_LIVE_CLAUDE=1`; it calls the model) of deny, allow, an
  unanswered ask, output redaction, failed calls, executor routing, subagent calls and
  hook timeouts. Each check is passed, failed or unverified; validated with Claude
  Code 2.1.337.

### Fixed

- A PreToolUse hook that timed out or crashed let Claude Code run the tool. The
  handler is now installed with `"onFailure": "block"` (Claude Code 2.1.295 and later),
  and the live check confirms a timed-out decision blocks the call.
- A tool call that failed was never recorded: Claude Code reports failures to
  `PostToolUseFailure`, which the hooks did not register, so a failed consequential
  command was held as unknown fifteen minutes later. Failures are now its outcome
  (`failed` in the journal).
- A pending executor run is held as unknown only after the executor's `timeout_secs`
  could have passed, not at a fixed fifteen minutes.
- A dispatch that cannot be journalled does not run (tested with an unwritable
  session directory), and the executor that dies after claiming a ticket leaves a
  hold on the next decision.
- The executor decides a ticket again at dispatch with the hook's own session view
  and policy-source checks: an invalid policy, a suspended fleet, a hold recorded
  since, a session label or any change to the policy in force (tickets carry the
  policy digest) refuses it. The dispatch is journalled, with the reason for a
  refusal, before anything runs; an allowed consequential command is left pending
  so an executor that dies mid-run leaves a hold. A hold or journal entry that cannot
  be written after a run is reported on standard error. A call of the executor is not
  wrapped in another ticket. From the 5 December review.
- Shell analysis, from the 5 December review: `exec > file`, `exec 3>> file` and
  `exec 3<> file` with no command are judged as writes to their target (they stay
  open for the rest of the shell), as are `<>` and `>&file` on any command;
  `. /dev/stdin`, `source /dev/fd/0` and `bash /dev/stdin` read their here-string or
  here-document as the script, and other descriptors are dynamic code; `bash <
  script.sh` is an opaque script. Programs that start commands from their own
  arguments are read: `awk` `system()` and pipes, the `sed` `e` command and `s///e`,
  `vim -c '!…'`, `tar --to-command` and `--checkpoint-action=exec`, `rsync -e`,
  `ssh -o ProxyCommand`, `zip -TT`, `env -S`, `script -c` and `flock`; a command built
  at run time is dynamic code. Files written by `awk` `print >`, `sed w`, `vim -c 'w
  …'` and `ssh-keygen -f` are judged as writes.

## 0.1.0-alpha.25 - 2026-12-04

Twenty-fifth alpha: ContextOS for coding agents on the developer's machine
(`ctx endpoint`) and security scanner findings as release evidence
(`ctx scan-findings`), an Envoy and agentgateway `ext_authz` backend, GenAI
token-usage metrics, OPA and Cerbos policy import, `ctx adapter-check` and Tower's
compliance readiness console, with fixes from a repository-wide review and two
reviews of the endpoint. Several configuration and API changes break callers; see the
[release notes](docs/releases/v0.1.0-alpha.25.md) before upgrading.

### Breaking

- `[kill_switch] global_principals` and `[guards] quarantine_releasers` list
  `{ tenant_id, principal_id }` tables instead of bare principal ids: a principal id is
  only unique within the tenant that issued it, so another tenant's principal with the
  same id no longer qualifies.
- Context Packs are keyed by tenant and reference: two tenants may load the same
  `pack_ref` with different content. `POST /v1/packs/reload` reports each file as
  `source` (relative to its pack directory, or the file name) instead of the server's
  `path`, and `pack_loaded` records the same.
- `PUT /v1/runs/{run_id}/task-authorization` by a caller without `authorize` needs the
  run's current `ContextOS-Executor-Generation` (`428` without it); the Python and Node
  clients take it as `generation`. The run's admitter can no longer widen.
- Release evaluations recorded by a principal that also admits or dispatches are
  refused as `evaluator_not_independent`, like the other evaluation routes.
- A usage ceiling's binding no longer covers its `agents` list, so editing that list
  keeps the ceiling's window. Exposure written by an earlier release for the current
  window no longer matches: reserve and settle under that ceiling are refused until
  the window rolls over, so upgrade at a window boundary or start a new ceiling name.
- Delegated child runs are checked against the parent's verified user and roles
  instead of inheriting the parent's binding unchecked.
- Tower exports a case report with `POST /api/cases/{id}/report` (JSON body
  `{"format"?: "json" | "markdown"}`) instead of `GET …/report?format=json|md`, since
  exporting journals `case_exported`.
- Tower SSO with `principal_claim = "email"` (the default) requires the ID token to
  carry `email_verified: true`; a token without the claim is refused.
- Separation-of-duties checks in the runtime configuration compare tenant and principal
  together, and empty ids in `global_principals` or `quarantine_releasers` are refused.

### Changed

- Coding-agent endpoint analysis, from the 4 December review: a shell or interpreter
  fed a here-document or here-string runs that text, and it is now read; `$'…'`
  escapes are decoded; substitutions in unquoted here-documents are read; `~user`,
  `~-` and a `..` after a directory that does not exist yet are unresolved; a value a
  line assigns to a variable is used later on the line; a write to a target known
  only at run time asks (`write_unresolved`), as does running a script the same line
  writes. `busybox`, `su -c` and `runuser -c` are looked through; a container's
  bind-mounted host paths are judged as writes (or reads, when read-only). Inline
  interpreter code: literal paths given to delete and write calls are judged, literal
  commands given to process calls are read as shell lines, and the same calls on run-
  time values ask. `--opt=$VAR` and `-oVALUE` keep their variables; `patch FILE`,
  `git apply`, `awk -i inplace` and `ed` are writes. `ctx $X …` and `ctx endpoint
  $SUB` are judged as administrative; `alias` definitions are read. `.envrc`,
  `.npmrc` and `.yarnrc` anywhere, a `.git` file, and `~/.aws`, `~/.netrc`,
  `~/.pypirc`, `~/.docker/config.json`, `~/.kube/config`, `~/.config/gh/hosts.yml`
  and `~/.gnupg` are protected. `Glob` and `LS` in credential directories, and search
  patterns that reach one, are sensitive reads. Re-granting an approval within the
  same second makes a new grant instead of one already used. Once approvers were
  listed, a trust file that lists none or is gone accepts no unsigned approval or
  authorization (`approver_state: missing` in `ctx endpoint status`), and
  `[approvals] require_signed = true` requires signatures from the policy itself.

### Added

- Envoy and `agentgateway` HTTP `ext_authz` backend (`POST /v1/ext-authz`): adapts
  Envoy-compatible HTTP `ext_authz` checks (ContextOS tool-call envelopes, MCP JSON-RPC
  `tools/call` bodies, or raw JSON arguments with `ContextOS-Capability`) to
  `check_tool_call`, returning `200 OK` on `allow` and `403 Forbidden` otherwise with
  `X-ContextOS-Check-Only: true`, `X-ContextOS-Verdict`, `X-ContextOS-Action-Digest`, and
  `X-ContextOS-Not-Evaluated` (threat T73). `POST /v1/ext-authz/{path}` serves an Envoy
  `path_prefix` of `/v1/ext-authz`, which appends the original request path (ignored).
- OpenTelemetry GenAI token-usage metrics and metered token split: `POST
  /v1/runs/{id}/usage/settle` accepts optional `input_tokens` and `output_tokens`
  (validated against `tokens` and recorded in `usage_settled`), exported as
  `gen_ai_client_token_usage` (`gen_ai.client.token.usage`) with bounded labels
  `gen_ai_operation_name`, `gen_ai_token_type` (`input`/`output`), and configured
  `gen_ai_request_model` (or `unpinned`). Updated `examples/metering-proxy` and the
  Python and TypeScript clients.
- OPA and Cerbos policy importer (`ctx import-policy`): translates a documented,
  deterministic subset of OPA JSON decision tables and Cerbos `api.cerbos.dev/v1`
  `resourcePolicy` documents into schema-validated, fail-closed `context-pack.v2` packs
  with deny-precedence bundles, default-deny fallback, and an optional starter `ctx test`
  suite (`--tests-out`), failing closed on unsupported Rego/CEL constructs and on OPA rule
  `priority`, which deny precedence would not honour (threat T74).
- Automated adapter conformance verifier (`ctx adapter-check`): verifies a signed audit
  export offline against the four mandatory framework integration scenarios (`refusal`,
  `approval_pause`, `duplicate_delivery`, `lost_response`) with optional Markdown report
  export for CI (threat T75).
- Tower live compliance readiness console and persisted collector checkpoints:
  `GET /api/compliance`, `POST /api/compliance/report` (Markdown/JSON export journalled as
  `compliance_report_exported`), and the Tower UI Compliance page map live verified audit
  events across SOC 2, EU AI Act, ISO/IEC 42001, NIST AI RMF, and OWASP Agentic without
  claiming certification; `towerd` also persists checksummed fleet checkpoints checked
  against pinned anchors so restarts resume from the last verified entry; a checkpoint
  whose anchor is past its pin is refused, and sources removed in the console are dropped
  from the fleet model (threat T76).
- `ctx scan-findings` (import, resolve, status, gate): security scanners' SARIF 2.1.0
  reports folded into a findings ledger kept with the repository, with stable ids
  across scans; fixes recorded with the commit, change, test evidence, a reviewer
  other than the author and, when a coding agent made the fix, the verified journal
  of its `ctx endpoint` session; accepted risks approved by someone else until a date;
  false positives with a reviewer. The gate fails a release on open blocking
  findings, unreviewed inline suppressions, fixes the latest scan still reports,
  untested or self-reviewed fixes, expired, over-long or self-approved acceptances,
  and scans of another commit, and writes its evidence
  (`contextos.release_evidence.scan_findings.v1`). Scans can be signed by the CI run
  that made them (`--signing-key-env`) and decisions by the approver key of the person
  they name (`--approver`); the gate policy's `scan_keys` and `decision_keys` require
  them (`scan_unsigned`, `ledger_mismatch`, `decision_unsigned`), `require_links`
  wants links for a fix's change and tests, and the evidence can be signed and checked
  (`verify-evidence`). The gate defaults to the checked-out commit and fails one that
  is not (`not_head`); names are compared without case or spacing.
- ContextOS for coding agents on the developer's machine (`contextos-endpoint`,
  `ctx endpoint`; [design](docs/design/coding-agents.md),
  [guide](docs/integrations/claude-code.md)). `ctx endpoint install claude-code`
  installs Claude Code hooks that decide every proposed tool call locally from a
  normalized action model: a shell reader that expands only what needs no run-time
  value (brace expansion, the variables naming the user's directories) and reads
  substitutions at any depth, file, Git, network and cloud analyzers that resolve
  targets as the tools would (symlinks included, `cd -` and `pushd` followed), `Grep`,
  `Glob`, `LS` and `apply_patch` judged by the paths they name, secret detectors
  (built-in, organization patterns, named environment variables) and pipeline taint.
  Sensitive reads are allowed and redacted from results by default; secrets in MCP or
  fetch arguments are redacted and the rewritten call decided again under its own
  digest.
- Task authorizations (`ctx endpoint authorize`) are the only input that expands what
  an agent may change; repository content, tool output and the agent's words never do.
  Approvals (`ctx endpoint approve`) bind one action digest once, also when hooks
  decide it concurrently. `ctx endpoint` under another program name, and inline code
  or script files that name its administrative subcommands or state directory, are
  denied as `endpoint_admin`. Approver keys (`ctx endpoint approver init|trust`):
  once `trust.json` lists approvers, approvals and task authorizations count only when
  signed by one, with a key kept encrypted under a passphrase (Argon2id,
  XChaCha20-Poly1305), so code running as the developer cannot grant itself anything
  by writing the state directory. Consequential actions
  with an unknown outcome are held until `ctx endpoint reconcile`.
- A contextual evaluator (`[evaluator]`, command or HTTPS) answering the action
  monitor's `{"suspicion", "reason_codes"}` contract; it can only tighten a decision.
- The controlled executor (`[executor] route`, `ctx endpoint exec`): single-use tickets
  bound to the command and its resolved resources, re-resolved before running; a
  scrubbed environment with scoped credentials; macOS sandbox confinement; timeouts
  that become holds.
- Signed endpoint policy bundles (`ctx endpoint policy sign|trust|install`) with an
  offline verdict past `valid_until` and a suspension switch; MCP configuration pins
  (`ctx endpoint mcp pin`); shadow mode; hash-chained session journals
  (`ctx endpoint journal`); coverage reporting (`ctx endpoint status`), which also says
  whether opaque code runs confined (`policy.opaque_code`; Linux has no built-in
  confinement, only a container `wrapper`).
- Coding-agent endpoints in Tower: `ctx endpoint enroll` registers the device's own
  Ed25519 key with an operator's enrollment token, and `ctx endpoint report` sends
  signed, numbered reports of coverage, the applied policy bundle, mode and open holds.
  Tower (`/api/endpoints`, `[endpoints]`) lists each device's coverage, acknowledgement
  of the assigned bundle and issues, assigns only bundles signed under its configured
  `policy_keys`, revokes lost devices and journals every state change. Devices install a
  handed-out bundle only if it verifies under their own trust file.
- `ctx endpoint check` applies the policy's source (invalid, expired or suspended) as
  the hook does.
- `examples/coding-agent`: ten scenarios, each harmful case beside its benign
  counterpart, through the real hook, in the gate and the release archive.

### Fixed

- Fixes from a repository-wide review across the runtime, Tower, the clients, the
  deployment files and the documentation: authorization and ownership checks on usage
  settlement, absence attestation and task amendment; result screening on every tool
  output; task limits scoped per run in delegation trees; approval timeouts enforced
  at redemption; bounded policy evaluation, response reads and retention arithmetic;
  `SIGTERM` draining; Prometheus rules that fire from a clean baseline; and a
  regenerated configuration reference covering every optional table.
- Tower raises `irreversible_without_approval` unless every pack granting the
  capability has an approval gate (a gate in an unrelated pack no longer hides it);
  undeclared interaction risk defaults to `computer`; console sources are re-checked
  against the reference guard on every reconcile, and two concurrent adds cannot
  both govern one tenant.

### Documentation

- [Use cases](docs/USE_CASES.md) maps the runtime's controls onto cloud and SRE,
  finance and ERP, regulated data, and coding fleets, each linked to the guide section
  that configures it. The README, `llms.txt` and the Agent Failure Lab say where the
  refund examples generalise; the lab adds a table mapping its five failures onto
  those four workloads.

## 0.1.0-alpha.24 - 2026-11-26

Twenty-fourth alpha: fixes from an independent review of alpha.20 to alpha.23. Usage
ceilings now count metered usage above a reservation; legal holds and erasure by data
subject cover every indexed run, and a frequent subject no longer fails admission;
quarantine release can be limited to named principals; subjects can be digested with
a deployment key; release evaluations can require a case count and a suite version.
See the [release notes](docs/releases/v0.1.0-alpha.24.md) before upgrading.

### Added

- `[privacy] subject_key_env`: digest data subjects with HMAC-SHA256 under a deployment
  key (`hmac-sha256:…`) instead of plain SHA-256, so a guessed account number or e-mail
  address cannot be confirmed against the audit chain. `match_unkeyed_subjects` keeps
  runs indexed before the key findable while migrating, without writing their unkeyed
  digests to the audit chain. The guide now calls the unkeyed digest a pseudonym. From
  the 26 November independent review.
- Release evaluations: a rule can set `min_cases` (a pass over fewer cases does not
  count) and `suite_versions` (only results of that suite version count), so a one-case
  pass or an older suite cannot satisfy a gate. The guide states what the gate trusts:
  the evaluator's results, and the admitter's `agent_release` ref. From the 26 November
  independent review.
- `[guards] quarantine_releasers`: the principals that may release a quarantined
  upstream tool. A quarantine protects every tenant the runtime serves, so with this set
  another tenant's `control` principal gets `403 quarantine_release_forbidden`;
  `--check-config` warns when several tenants are configured without it. From the
  26 November independent review.

### Fixed

- A replica that could not write a new quarantine after repeated store conflicts kept
  serving the drifted tool until its next check; it now refuses it locally meanwhile.
- Break-glass grants compared their expiry with the clock as strings; they are now
  compared as times, and an expiry that is not a contract time counts as expired.
- Usage ceilings: usage a metering gateway measured above a reservation now counts
  against every covering ceiling (even past its limit, which then refuses for the rest
  of the window), so a caller reserving too little cannot pass a ceiling. Ceiling
  ledgers are compacted as calls settle: a window with more than 1,024 model calls was
  refused as `usage_ceiling_reached` once its receipts filled. A store failure part-way
  through holding releases the holds already taken. The guide states that fixed windows
  let a burst across a boundary reach twice the limit. From the 26 November independent
  review.
- Subject index: a subject named by about 10,000 runs made every further run naming it
  fail admission (`503 store_unavailable`), because the index outgrew the store's
  document bound. The index now grows in pages of 5,000 runs (up to 1,000,000), and each
  run records its own subjects' digests, so a hold by subject covers every run about the
  subject, even one past a truncated index. A run indexed before this release that a
  truncated index does not list counts as held. From the 26 November independent review.

### Documentation

- The guide states what four controls trust and do not enforce, from the 26 November
  independent review: model allow-lists are advisory for agents whose calls do not go
  through a metering gateway; break-glass and legal holds need no second person (the
  check is the audit and Tower's review, so keep those credentials apart); change
  windows shift with daylight saving; and an audit entry can exist for a hold or grant
  whose store write lost a race, so read state from the store.

## 0.1.0-alpha.23 - 2026-11-26

Twenty-third alpha: the rest of the governance platform. A governance dashboard,
incident cases, behaviour flags and evaluation-gated releases; model allow-lists, usage
ceilings across runs and chargeback; quarantine for drifted tools, signed packs and
Sigstore-signed release assets; compliance coverage per control and `ctx audit-pack`;
SIEM formats for audit sinks and GenAI metrics. Quarantine is on by default; see the
[release notes](docs/releases/v0.1.0-alpha.23.md) before upgrading.

### Added

- Governance dashboard in Tower: the Posture page and `GET /api/dashboard` show held
  effects, refusals by reason, approvals waiting, shared ceilings near their limit (read
  live from each runtime), policy drift, active waivers, unreviewed break-glass grants
  and evidence-chain health.
- Incident cases in Tower: open a case from a finding, refusal, held effect or anomaly,
  link evidence by reference, keep a timeline, move it through open, investigating,
  contained, resolved and closed with an owner, and export a Markdown or JSON report
  whose digest is journalled (`GET /api/cases/{id}/report`).
- Behaviour flags in Tower: `new_tool_used`, `new_model_used` and `unusual_hour`
  findings for an agent with a week of history doing something it has not done before.
  They ask for a review and never block.
- Evaluation-gated releases: `POST /v1/agent-releases/evaluations` (evaluator) records a
  suite's result on an `agent_release`, signed; with `[guards.release_evaluations]`, runs
  of a covered agent are admitted only when the latest result of every required suite on
  that exact release passed (`release_unevaluated`, `agent_release_missing`).
- Model allow-lists: `[guards.models]` lists the models every agent, and each agent,
  may use; a pinned `model_profile` outside it is refused at admission and a metering
  gateway's claim for an unlisted or unnamed model is refused before the call
  (`model_not_allowed`, audited as `usage_refused`).
- Usage ceilings across runs: `[[guards.usage_ceilings]]` caps model tokens or spend per
  agent or tenant per window, held on the shared-guarantee ledger before each call so
  concurrent runs cannot pass a ceiling together (`usage_ceiling_reached:<id>`).
- Chargeback: Tower's spend groups by `business_unit`, `owner` and `tenant` too, and
  exports CSV (`GET /api/spend?format=csv`, Export CSV on Model spend); `ctx chargeback`
  builds the same rows offline from a verified export.
- Quarantine for drifted upstream tools: a capability whose pinned MCP tool drifted stays
  refused (`upstream_tool_quarantined`) even if the tool changes back, on every replica
  and across restarts, until it is re-pinned or released with a reason
  (`POST /v1/upstream/quarantine/release`, `control`, audited). Listed in
  `/v1/deployment`; Tower raises `tool_quarantined`.
- **Breaking:** quarantine is on by default (`[guards] quarantine_drifted_tools`).
  Migration: a deployment that relied on a drifted tool being served again when its
  server rolled back now releases it explicitly, or sets
  `quarantine_drifted_tools = false`.
- Signed packs: `ctx pack-sign` writes a detached Ed25519 signature (`<pack>.sig`) over
  a pack's canonical digest; with `[pack_signing]` trusted keys, unsigned, forged or
  untrusted packs are not loaded (startup stops; reload refuses `signature_refused`),
  and `pack_loaded` records `signed_by`.
- Release assets (archives, SBOMs, wheels, the npm tarball) carry a keyless Sigstore
  bundle (`<asset>.sigstore.json`), each verified against the release workflow before
  the draft is created; [Verify a release](docs/VERIFY_RELEASE.md) shows all three
  checks. New `reproducibility` workflow (weekly, on tags) builds the binaries twice
  from two paths and compares digests; new `advisories` workflow repeats the RustSec
  and npm advisory checks daily on `main`.
- Compliance coverage: every control in `docs/COMPLIANCE.md` and `ctx evidence-pack` is
  marked `covered`, `partial` (naming what is missing) or `organizational`; SOC 2 is in
  the docs and NIST AI RMF in the pack (`--framework nist-ai-rmf`); the map cites this
  release's events (quarantine releases, release evaluations, legal holds, break-glass).
- `ctx audit-pack`: one signed folder for an auditor (evidence pack, inventory,
  approvals, packs in force, the configuration's digest), with a manifest signed with
  Ed25519 and a standalone `verify.py` that checks it with Python's standard library.
- SIEM formats for audit sinks: `format = "splunk_hec" | "datadog" | "elastic_bulk"`
  with the SIEM's credential in `token_env`; masking, ordering and retries unchanged;
  Elasticsearch deduplicates by `<tenant>:<sequence>` and a bulk reply with a failed
  item is retried.
- GenAI metrics: `gen_ai_client_operation_duration_seconds` (the OpenTelemetry GenAI
  conventions' `gen_ai.client.operation.duration` for `execute_tool`) by tool and error
  type. Token usage in that shape is planned (meters report totals, not input/output).
- `docs/integrations/BUILD_AN_ADAPTER.md`: integrating a framework that has no guide,
  with a checklist and four scenarios to run (refusal, approval pause, duplicate
  delivery, lost response).

### Fixed

- `ctx inventory` attributed only the export's last run to its agent: activity of
  earlier runs was dropped. Every run in an export is now kept while folding.

## 0.1.0-alpha.22 - 2026-11-26

Twenty-second alpha: ContextOS governs an agent's lifecycle, not only its tool calls.
An inventory with shadow findings and an approved lifecycle, risk tiers, change windows
and policy simulation, data categories and legal holds, delegation paths, SPIFFE
identities, access reviews and break-glass, the kill switch at four scopes, approval
analytics and a reference approval relay, and release gates on upgrade and Quickstart.
Tower's lifecycle approval is on by default; see the
[release notes](docs/releases/v0.1.0-alpha.22.md) before upgrading.

### Added

- Approval relay (`examples/approval-relay`): a reference approval service that delivers
  requests to Slack, Microsoft Teams and e-mail, takes decisions back through signed
  callbacks, maps channel identities to approvers, escalates through tiers while a
  request is undecided, and lets an approver on leave delegate until a date. Tested end
  to end against contextosd (approve, deny, forged callback refused).
- Approval analytics: the gateway audits `approval_denied` (with the deniers) and adds
  `guard_reasons` to `approval_redeemed`; Tower's Approvals page and `GET /api/approvals`
  show denials, overrides (approvals of actions a runtime guard had flagged), a denial
  rate and an override rate per capability and approver.
- Global kill switch: a `global` revocation (target `*`) stops every tenant of the runtime
  at once, set and restored only by principals in `[kill_switch] global_principals`
  (with `control`). It is read alongside each tenant's revocations at admission,
  dispatch and usage, and listed first for every tenant. GUIDE §8 documents the kill
  switch at all four scopes: agent, tool, tenant, global.
- X.509 SVID agent binding: with mutual TLS, `[server.tls] spiffe_agents` maps client
  certificates' SPIFFE IDs to agent ids and narrows each caller's agents to its
  certificate's, so `agent_binding = "required"` admits runs only as the workload the
  certificate names. The identity reaches handlers only from the TLS connection.
- Break-glass: `[guards.break_glass]` and `POST /v1/break-glass` (new `break_glass`
  scope, never held with `admit` or `dispatch`) lift change windows and open circuit
  breakers, and nothing else, for named capabilities for at most an hour, with a
  justification. Opening, closing and every call let through are audited
  (`break_glass_opened`, `break_glass_closed`, `break_glass_used`); Tower reports each
  grant as `break_glass_unreviewed` until a risk reviewer other than its opener records
  a review (GUIDE §8).
- Access reviews in Tower: `GET /api/access-review` and an Access review page list each
  agent's grants as used, unused or never used in a window, stale delegations, dormant
  agents in production, and waivers and reviews expiring within 30 days (CSV export);
  `POST /api/access-review/attest` records a risk reviewer's attestation citing the
  report's digest, refused if the findings changed since it was read.
- Every `authorization_decision` audit entry of a delegated run carries `delegation`:
  the actor chain's depth and digest (`user_chain`, no identities) and, for a child
  run, its lineage to the root (`run_lineage`).
- Reference result screener (`examples/result-screening`): a stdlib service for
  `[providers.result_screening]` that redacts e-mail addresses, phone numbers,
  Luhn-valid card numbers and tokens by JSON pointer and withholds outputs carrying a
  private key. Pattern based and off by default; tested in CI.
- Legal holds and deletion requests: `POST /v1/legal-holds` (runs, subjects or the whole
  tenant) keeps runs' content from erasure and retention until released
  (`POST /v1/legal-holds/{id}/release`); `[privacy] subject_pointers` indexes runs under
  a digest of the people their requests name, and `POST /v1/subjects/runs` and
  `POST /v1/subjects/erase` find and erase a person's finished, unheld runs. Subjects
  travel in request bodies and are stored and audited only as digests
  (`legal_hold_placed`, `legal_hold_released`, `subject_erasure`); the chain still
  verifies (GUIDE §9).
- Data categories and boundaries: manifests declare the regulated categories a tool's
  output may carry (`flow.output_categories`: `pii`, `phi`, `pci`, `secrets`) and an
  egress tool's `egress_vendor` and `egress_region`; runs track the categories they read.
  `[[guards.information_flow.boundaries]]` names the capabilities, vendors and regions a
  category may leave through; egress through anything else is denied or needs an
  approval of the exact call (`flow_category_boundary`). Metadata based: the runtime
  never reads the data (GUIDE §3, "Regulated data categories and where they may go").
- Control packs (`deploy/profiles/controls`): ready-made configuration snippets for spend
  and rate limits, data egress, personal data, destructive actions, environment
  separation, change freezes and human-in-the-loop approvals, each checked in CI to
  start the quickstart configuration alone and together (GUIDE §6, "Ready-made control
  packs").
- Policy simulation: `ctx simulate --baseline --candidate --cases <files or dirs>`
  reads recorded cases (`GET /v1/runs/{id}/replay-case`) under both packs and reports
  each case's effect (unchanged, widens, narrows, mixed, regression) with counts of
  verdict transitions, capabilities surfaced or withdrawn and rules that start or stop
  applying; `--report` writes Markdown, `--fail-on-widening` fails CI (GUIDE §5).
- Change windows: `[[guards.change_windows]]` refuses, or asks an approval of the exact
  action for, some capabilities' calls during a freeze (`from`/`until`) or a recurring
  window (`days`, `start`, `end`, fixed `utc_offset`), decided on the server clock and
  audited as `change_window_decision` with the time decided at; `observe` audits only
  (GUIDE §6, "Change freezes and out-of-hours windows").
- Risk tiers: `[guards.risk_tiers]` maps a capability's tier (`low`, `limited`, `high`,
  `prohibited`) to allow, an approval of the exact action, or refusal. The tier is the
  riskier of the manifest's new `"risk_tier"` and the configuration's `capabilities`
  map; unclassified capabilities count as `high` (configurable), `prohibited` is always
  refused, and `observe` mode audits without refusing. Calls a tier does not simply
  allow are audited as `risk_tier_decision` (GUIDE §6, "Risk tiers"). Off unless set.
- Inventory: `GET /api/inventory` in Tower and a new Inventory page list every agent,
  capability, adapter, model and owning team with first and last seen, environments,
  risk tier and whether it is declared, as JSON or CSV. Rows that ran undeclared (an
  unpinned tool an agent tried, a model its declaration does not list) are shadow rows.
  It is derived from verified audit entries and declarations, not stored. `ctx
  inventory` lists the same rows offline from an audit export, and refuses an export
  that does not verify (GUIDE §11, docs/tower §4.11).
- Agent lifecycle with approval in Tower: stages `proposed`, `approved`, `pilot`,
  `production`, `deprecated`, `suspended`, `retired`. `POST /api/agents/{key}/lifecycle`
  requests a move; a risk reviewer who is not the requester, owner or declarer approves
  it (`approved` also needs a current approved review). Approving `suspended` or
  `retired` revokes the agent on every runtime Tower holds a control key for; resuming
  restores only the suspension's own revocation. Every step is in Tower's signed
  journal, and the new finding `lifecycle_not_enforced` (critical) names a runtime whose
  verified chain shows a suspended or retired agent not revoked. The agent page shows
  the stage, the waiting request and past changes (docs/tower §4.7).
- Shadow findings in Tower: `shadow_tool` (an agent called tools pinned in no pack it
  runs under) and `undeclared_model` (a run admitted on a model its declaration's
  `models` do not list). `ctx inventory --fail-on-shadow` exits 1 when an export shows
  any undeclared row.
- Agent declarations take an optional `risk_tier` (`low`, `limited`, `high`,
  `prohibited`) and `models` (the models the agent is declared to use).
- Agent Failure Lab (`lab/`): a static page where a visitor picks one of five failures of
  a refund agent (a lost response and a redelivered ticket, a refund beyond the task, a
  split under the approval line, refunds past a daily limit, a loop) and compares what
  was paid without a gateway, with the strongest baseline for each, and behind
  ContextOS. It plays back `lab/story.js`, recorded from contextosd by
  `examples/failure-lab`; `examples/failure-lab/check.sh` (in `scripts/check.sh` and CI)
  fails when the runtime's behaviour no longer matches the recording, and verifies each
  scenario's audit log with `ctx audit-verify`.
- Refund replay (`examples/replay-refunds`): replays an agent's own refund tool calls,
  in common log shapes, through a local gateway and reports in money what would have been
  sent, held, refused as a repeat, stopped at an order ceiling or sent for approval, with
  possible false blocks and repeats to review. Shipped in release archives.
- `local_gateway` in the replay example takes a replacement pack and reports the
  development fact services' URLs.
- Evidence required per capability: a manifest's `"evidence_required": true` rejects a
  call that cites no evidence admitted for its run (`evidence_required`, obligation
  `cite_admitted_evidence`). Off by default; compensations are exempt.
- A refused run of a revoked agent, pack, principal, user or delegation is audited as
  `revocation_refusal` with `stage: "admission"`, the agent and who revoked it
  (`revoked_by`); blocked calls' `revocation_refusal` entries name the revoker too.
- A retry of an operation that was already applied names the recorded result in
  `metadata.applied_operation` (operation id, outcome, attempt, observation time and
  evidence ref) and says it was applied. The Python client's `ToolPaused` has
  `applied_operation`, the Node client's `appliedOperation`.
- The development approval service (`examples/support-refund/dev_services.py`) can deny
  a request (`{"op": "deny", ...}`), so a demo can show a call refused with
  `approval_denied`.

### Changed

- **Breaking (Tower):** with `[governance] lifecycle_approval` (on by default), a new
  agent declaration must be `proposed`, and `PUT /api/agents/{key}/declaration` refuses
  a changed `lifecycle` (409); stages change through lifecycle requests. Existing
  declarations keep their stage. Scripts that declare agents straight into `pilot` or
  `production` set `lifecycle_approval = false` while they move to requests.
- `retired_but_running` also covers `suspended` agents.
- The OpenAPI document lists every revocation kind (`user` and `delegation` were
  missing; `global` is new).
- `POST /v1/runs/{id}/erase` answers `409 legal_hold` for a run under a legal hold; the
  Rust `ErasureError` gains `Held`, and the retention sweep's `Swept` a `held` count.
- Rust API: `information_flow::RunLabels` has a `categories` field, and `FlowLabels`
  and `FlowPolicy` gain optional fields; code that builds them with struct literals
  adds them (`Categories::default()`, or `..Default::default()`).
- Update dependencies: url 2.5.9 (fixes RUSTSEC-2026-0592, a stack overflow in
  `Url::origin()` on nested `blob:` URLs), bytes, clap, zeroize, jsonschema 0.62, toml,
  the Tower UI's react-router, react-query and vitest, the framework examples' AI SDK
  and Mastra, and the setup-uv and cargo-deny actions.
- Align local, CI and container builds on Rust 1.100.0; update jsonwebtoken to 12 and
  jsonschema to 0.61.
- Revocation refusals name who revoked the target: "The agent has been revoked by
  circuit breaker refund_rate." instead of always "revoked by an operator". The Rust
  `Gateway::admission_revoked` returns the matching `Revoked` (reason code, kind, target,
  revoker), and `UsageRefusal::Revoked` carries it.

### Fixed

- Tower recovers unjournaled lifecycle-request changes at startup and in its periodic
  sweep (the collection was missing from the recovery list).
- Retrying an applied operation under a shared guarantee no longer appends another
  `shared_guarantee_settlement_requested` and `shared_guarantee_settled` pair each time;
  a settlement is audited once.

## 0.1.0-alpha.21 - 2026-11-13

Twenty-first alpha: evaluation gates, conformance acceptance under a pinned suite
policy, evidence packs that no longer claim a control was evidenced by event counts,
and release-archive pack checks that run without overrides. See the
[release notes](docs/releases/v0.1.0-alpha.21.md) before upgrading.

### Added

- Suite acceptance for conformance assessments: `[[conformance.accepted_suites]]` pins,
  per tenant and workflow, the one accepted suite (type, id, version and digest), the
  cases it must show passed, and whether a failed optional control blocks
  (`optional_failures = "block" | "disclose"`, required). `POST /v1/conformance/assess`
  returns `acceptance` (`accepted`, `not_accepted` with reasons, or `no_policy`) beside
  the unchanged assessment, and audits it. A wrong suite, a missing or failed listed
  case, or a blocked optional failure cannot yield `accepted` (GUIDE §10).
- `ctx trials` and `ctx reliability-gate`: per-trial pass/fail from run evidence (the
  run completed, every owed outcome witnessed, scores meet the criteria), and a release
  gate on pass^k per case with a paired non-inferiority interval that can answer
  `inconclusive`, the drop the suite could detect, path convergence, `must_pass` cases
  and floors (GUIDE §5, "Gate on reliability").
- Tool-call evaluations: `POST /v1/runs/{run_id}/operations/{operation_id}/evaluations`
  records an independent evaluator's verdict on one governed call in the fields of the
  OpenTelemetry `gen_ai.evaluation.result` event (name, score, label, explanation by
  reference) with the evaluator and its pinned release; signed, listed in the evidence
  bundle under `operation_evaluations`, emitted as a trace event, and counted by
  `ctx trials` (`failing_labels`, `evaluation_floor`) (GUIDE §7).
- Evaluator calibration: `ctx calibrate` checks a judge against human labels (TPR,
  TNR, Youden's J, Cohen's kappa, label digest) and writes its record;
  `[guards.evaluator_calibration]` loads records at startup against the deployment's
  floors and refuses scores and evaluations from evaluator releases without one
  (`evaluator_uncalibrated`) (GUIDE §7, "Require calibrated evaluators").
- `Client.evaluate_operation` (Python) and `client.evaluateOperation` (Node), and
  `examples/evaluation-loop`: a calibrated evaluation platform judges a candidate
  agent's tool calls and the reliability gate turns its verdicts into a release
  decision.

### Changed (breaking)

- `ctx evidence-pack` reports a control whose event kinds occurred in the period as
  `events_recorded` instead of `evidenced`, and the pack version is now
  `contextos.evidence_pack.v2`. A count of audit events shows a control acted; it does
  not show that its required behaviors were tested or that it is effective, and
  `coverage.md` now says so.

### Fixed

- `examples/support-refund/check_packs.sh` and the pack-authoring skill's
  `check_pack.sh` find `ctx` in a release archive's `bin/` (then `CONTEXTOS_BIN`, a
  release or debug build, `PATH`) instead of defaulting to an absent
  `target/release/ctx`, so the archive's pack checks run without overrides. The README
  lists the archive's pack-check, workflow and receipt-verification commands, and the
  release-archive gate runs each of them with no overrides.

## 0.1.0-alpha.20 - 2026-11-10

Twentieth alpha: fixes from the fourteenth review. Intent keys hold across retries
and are released by recovery, erasure removes the delegation chain, effects breakers
count only calls sent, and Tower sign-in is hardened. See the
[release notes](docs/releases/v0.1.0-alpha.20.md) before upgrading.

### Fixed

- Intent keys: a retried operation claims its intent again before it is sent. Before,
  only an operation's first attempt claimed it, so a retry after a definitive
  not-applied could send while another run held the same request.
- Intent keys: reconciliation and attestations that record an effect not applied now
  release the operation's intent claim, so the request can be redelivered into a new
  run instead of being refused until `window_seconds` lapse.
- Erasure (on request and by retention) now removes a run's delegation chain (the
  user's id, the actors and the user's roles) from its admission record, audited in
  `run_data_erased` as `delegation_chain`. Before, it outlived the erasure.
- Circuit breakers counting `effects` count only calls handed to the provider. Calls
  refused after their attempt was reserved (intent claim, effect claim, task limits,
  shared guarantee, dispatch gate) spent nothing and no longer count, so they cannot
  trip a breaker (or, with `trip = "revoke"`, revoke the agent).
- Approval timeouts: a write racing the timeout mark is re-read and the mark retried
  instead of auditing `approval_timed_out` again on the next sweep.
- Tower SSO: the token-endpoint response is capped at 1 MiB like the metadata and key
  set, and endpoints found in the issuer's metadata (`authorization_endpoint`,
  `token_endpoint`, `jwks_uri`) must be HTTPS unless the issuer itself is plain HTTP
  (development).

## 0.1.0-alpha.19 - 2026-11-09

Nineteenth alpha: who an agent acts for, and evidence a reviewer can use. Delegation
chains with user and delegation kill switches; capabilities that can require a role
the delegating user holds; Entra ID and Okta guides; Tower sign-in through the
organization's identity provider and pinned audit history; information-flow presets;
evidence packs for SOC 2, ISO/IEC 42001, the EU AI Act and the OWASP agentic list. See
the [release notes](docs/releases/v0.1.0-alpha.19.md) before upgrading.

### Added
- Identity provider guides for Microsoft Entra ID (`docs/integrations/entra-id.md`)
  and Okta (`docs/integrations/okta.md`), with conformance tests that admit runs from
  tokens shaped like each provider's: Entra v2 app-only tokens (`tid`, `azp`, `roles`),
  Okta custom authorization server tokens (`cid`, `scp` arrays) and Okta's token
  exchange for AI agents (`act.sub`, user binding). The Entra guide states that its
  on-behalf-of tokens carry no RFC 8693 actor claim, so they do not bind users.
- Tower pins the last audit entry it verified from each source (sequence and record
  hash) in its store. After a restart, when it reads the chain again from genesis,
  the chain must pass through that entry: a different hash marks the source broken as
  `history_rewritten`, a chain that ends before it as `history_truncated`, and the pin
  does not move. Otherwise the pin advances with every verified page.
- `ctx init-tool --preset github|database|crm` labels a drafted manifest's information
  flow from a preset for its tool set: untrusted output, private reads (repository
  contents, rows, CRM records) as `CONFIDENTIAL`, and writes and sends as egress with a
  ceiling. With the default policy, reading an issue and then private code and then
  opening a pull request is denied, and personal data read from a CRM cannot be
  emailed out. The description's review text names the matching rule.
- Privilege intersection: a capability's `required_user_roles` lets its effects run
  only for a run acting for a user who holds one of the roles, as their delegated
  token says (`[oidc.delegation] user_roles_claim`, kept on the run with its
  delegation chain). Otherwise the call is refused before anything is sent and audited
  as `privilege_refusal` (`user_not_delegated`, `user_roles_unknown`,
  `user_role_missing`).
- Multi-hop delegation: a delegated token's nested actor claims (RFC 8693 `act` within
  `act`) are read as a chain, current actor first, and kept on the run; a delegated
  child run inherits its parent's. `[oidc.delegation] max_chain` (default 4, at most
  16) bounds it, and a chain naming an actor twice or the user as an actor rejects the
  token. `run_admitted` records `delegation` with the chain's `depth` and
  `chain_digest`, never identities.
- Kill switch: `user` (every run acting for a user, and new runs declaring them) and
  `delegation` (one exact chain, by its digest) revocation kinds; `principal` now also
  stops runs whose delegation chain names the principal. Tower's kill switch offers
  both.
- Tower single sign-on (`[sso]`): people sign in with the organization's OpenID Connect
  provider. Tower accepts the provider's ID tokens as bearer tokens (issuer, client
  audience, expiry and a published asymmetric key checked; keys refreshed in the
  background) and maps groups to roles and teams through `[[sso.groups]]`; a person
  in no mapped group is refused. The UI signs in with the authorization-code flow
  and PKCE; Tower exchanges the code itself (`POST /api/sso/token`, client secret for
  confidential clients) and returns the token only if it accepts it, with the
  browser's nonce. API keys keep working.
- `ctx evidence-pack --framework soc2|iso42001|eu-ai-act|owasp-agentic`: a review
  folder built only from an audit export that verifies. It holds the export and keys
  as supplied, `controls.json` (each control's audit event kinds counted over the
  period, with status `evidenced`, `no_events_in_period` or `outside_audit`),
  `coverage.md` (what the evidence covers and what it does not), an optional
  configuration report, and `manifest.json` with every file's digest. Deterministic.
  Privilege refusals (`required_user_roles`) count toward SOC 2 CC6.3, ISO/IEC 42001
  A.9 and OWASP ASI03.
- `examples/consequential-tools`: a staging support agent's recorded refunds replayed
  through a gateway with the starter profile's guards. A refund on a live order is
  refused (`environment_mismatch`), the same refund from a second run is refused
  (`effect_repeated_across_runs`), and the agent's daily cap holds
  (`shared_guarantee_exceeded`). `examples/replay/local_gateway.py` runs the local
  gateway for both replay examples.
- `examples/postgres-drill` phase 6: intent keys across processes on PostgreSQL. Runs
  on three processes race the same refund under fresh runs and keys and exactly one is
  paid; a sender killed after the provider applied its refund leaves a claim that still
  refuses the same request from a new run.
- `ctx manifest` returns `notes` on a manifest that loads: effectful without `amount`
  or `resource_pointers`, named like a destructive call but declared reversible or
  approved below `destructive`, and effectful and not repeatable without an `intent`
  key. The startup notes share the same checks
  (`contextos_gateway::manifest_review`).

### Changed
- `Gateway::admission_revoked` takes `AdmissionTargets`, and `run_targets` returns a
  `Vec`. Delegated-token parsing moved from `oidc.rs` to `oidc_delegation.rs`;
  `VerifiedUser` gains `actors`.

## 0.1.0-alpha.18 - 2026-11-08

Eighteenth alpha: the gate in front of consequential tools. Replay recorded traffic
before deploying; intent keys across runs; resume-safe client keys and framework
adapters; an environment guard and starter profiles; spend caps per agent and window;
approval events and Tower's approval quality. See the
[release notes](docs/releases/v0.1.0-alpha.18.md) before upgrading.

### Changed
- Python and Node clients: a call that is not `read_only` and names no
  `idempotency_key` gets one from its capability and canonical arguments
  (`operation_key` / `operationKey`) instead of a fresh random operation. The same
  call re-sent (a retried step, a LangGraph node re-run on resume, a call re-sent
  once approved) is the same operation, so it redeems its approval and cannot apply
  twice; before, it opened a new approval or was refused as `effect_repeated`.
  Identical calls that are distinct effects need keys of their own.

### Added
- `[guards.approval_timeout]`: the governance sweep finds approval requests with no
  redemption `timeout_seconds` (60 to 604800) after the gateway asked, audits
  `approval_timed_out` with the wait, and opens an escalation (`on_timeout =
  "escalate"`, the default; a later decision still counts) or refuses any later
  decision on the request (`"deny"`, reason `approval_timed_out`). Optional
  `capabilities` scope it.
- Approval metrics: `contextos_approvals_requested_total` and
  `contextos_approvals_redeemed_total` by capability,
  `contextos_approval_decision_seconds` (histogram) and
  `contextos_approvals_timed_out_total` (leader). Tower's Approvals page counts
  timeouts.
- Approval events: the gateway audits `approval_requested` the first time it asks for
  an approval and `approval_redeemed` when one is redeemed, with the approvers,
  `decided_at` and the decision time from its own request time. Tower folds them,
  with review-floor and step-up refusals, into an Approvals page and
  `GET /api/approvals`: decision-time buckets, the share decided within ten seconds,
  per capability and per approver.
- Spend caps from shared guarantees: `resource_from = "actor"` or `"tenant"` limits
  what each agent or the whole tenant commits, with no argument naming the cap;
  `amount_table` reserves an estimate looked up by an argument (recorded as
  `estimated`); `window_seconds` applies the limit per window, each window its own
  ledger. Existing guarantee definitions are unchanged.
- `[guards.environments]`: a gateway names the environment it serves and, per
  capability, how to tell a call's target (a fixed `environment`, or an argument
  `pointer` matched against `prefixes`). Calls aimed at another environment are
  refused (`environment_mismatch`, or `environment_unresolved` when the target cannot
  be placed) and audited as `environment_refusal`; `mode = "observe"` audits only.
- Startup notes capabilities named like destructive calls (`delete`, `drop`,
  `replace`, ...) that are declared reversible or approved below `destructive`;
  `ctx init-tool` puts the same hint in the drafted review text.
- `deploy/profiles/consequential-tools.toml` and `observe-first.toml`: starter
  configurations for the consequential-tool gate, enforced and observing.
- `contextos.integrations` (Python client): `langgraph.ContextOSMiddleware` (budgeted
  model calls, refusals as tool errors, approval pauses as resumable LangGraph
  interrupts) and `openai_agents` (`GatewayApprovals`, which raises the gateway's own
  approval as an SDK interruption so the run can be checkpointed while it waits;
  `failure`; `BudgetedProvider`). The LangGraph and OpenAI Agents examples use them.
- Intent keys: a capability's manifest may declare `intent.key_pointers`, the
  arguments that identify a business request. The first run to send a request claims
  it tenant-wide before dispatch; the same request from another run is refused with
  `effect_repeated_across_runs` and pointed at the holding operation until the claim
  is released (the effect definitively not applied) or its `window_seconds` lapse.
  `provider_key = true` derives the provider idempotency key from the intent. The
  readiness profile reports consequential capabilities without one (`intent`).
- `python -m contextos.replay` (Python client): replays recorded tool-call traffic
  through a gateway against a tool server that answers with the recorded outcomes,
  and reports calls allowed, duplicates refused, limits held, approvals required,
  outcomes left in doubt and possible false blocks. `examples/replay` runs it
  locally; `docs/research/design-partner-kit.md` is the interview, data request and
  scorecard it feeds.
- `[readiness]`: an opt-in, fail-closed profile for consequential workflows. Every
  capability that changes external state must declare provider finality
  (`recovery.completion` and `reference_pointer`), an outcome witness, a guarantee
  with an `owner_route`, and `resource_pointers`. The deployment must use strict
  evidence with every gated requirement bound to a subject (or declared global) and
  `agent_binding = "required"`. `mode = "required"` (the default) refuses
  `--check-config` and startup, listing every gap; `"report"` warns.

## 0.1.0-alpha.17 - 2026-11-07

Seventeenth alpha: runtime controls for autonomous agents. Information-flow labels,
circuit breakers that trip the kill switch, a trusted action monitor and a review-time
floor for approvals, each off until configured. Model calls metered through LiteLLM,
and an approvals inbox, revocations view and model spend in Tower. See the
[release notes](docs/releases/v0.1.0-alpha.17.md) before upgrading.

### Added
- `docs/COMPLIANCE.md`: a control map from what ContextOS enforces to the OWASP Top 10
  for Agentic Applications (2026), EU AI Act Articles 9, 12, 14, 15 and 26, the
  Singapore agentic AI framework, the NIST AI RMF and ISO/IEC 42001, citing the
  threat-model entries whose tests are the evidence.
- `[guards.approval_review]`: a floor on review time. An approval decided less than
  `min_review_seconds` after the gateway requested it is not used
  (`approval_review_too_fast`, obligation `review_again`), and the refusal is audited
  with the measured seconds. It is scoped by capability or amount like step-up, or
  covers every approval when unscoped.
- `[providers.action_monitor]` with `[guards.action_monitor]`: a trusted monitor
  scores every effectful or data-sending call before it is sent. It sees the action
  binding and the run's recent calls with their scores. Scores at `ask_at` need an
  approval of the exact action, and scores at `deny_at` are denied. A run whose summed
  suspicion reaches `run_budget` needs approvals from then on. An unavailable monitor
  gets `on_unavailable` (default `ask`). Non-allowed calls are audited
  (`action_monitored`).
- `[[guards.circuit_breakers]]`: automatic stops across runs. A breaker counts
  effects (attempts sent to providers) or refusals per agent, admitting principal or
  tenant in a sliding window. At its threshold it refuses the calls it governs
  (`circuit_open`). It audits the trip once per window (`circuit_breaker_tripped`), and
  with `trip = "revoke"` it revokes the target in the kill switch
  (`by: circuit_breaker:<id>`). New alert `ContextOSCircuitBreakerOpen` with a runbook
  entry.
- `[guards.information_flow]`: each run carries integrity and classification labels
  that rise with the tool output its agent receives (capability manifests declare
  `flow.output_integrity`, `flow.output_classification` and `flow.egress_ceiling`;
  undeclared output is untrusted `INTERNAL`). Effects after untrusted input
  (`untrusted_effects`, default `ask`), egress above a capability's ceiling
  (`classified_egress`, default `deny`), and untrusted input with `CONFIDENTIAL` data
  and egress or an external effect (`rule_of_two`) compose a guardrail outcome, so they
  need an approval of the exact action or are denied. Labels pass to delegated
  children and back. Each run pins the runtime guards' policy it was admitted under
  (`guard_policy_ref`). Matches are audited (`information_flow_decision`); `mode =
  "observe"` only audits. Off unless configured.
- `contextos-litellm` (`integrations/litellm`): a LiteLLM proxy callback that meters
  every model call against its run's budget. It claims the call's reservation before
  forwarding it (refusing forged, reused and revoked ones, and failing closed when
  contextosd is unreachable), caps the call's output tokens to the reservation, and
  settles the usage the provider reported and LiteLLM's computed cost, with retries,
  off the response path. Tested against LiteLLM 1.108.2 end to end.
- `POST /v1/runs/{run_id}/usage/claim` (`meter`): a metering gateway claims a
  model-call reservation for the one call it is about to forward and learns what the
  reservation covers. The claim is a store document, so a reservation covers one call
  across gateway and contextosd replicas; a claimed reservation settles as measured
  only by the meter that claimed it.
- `usage/settle` accepts an optional `model`.
- Audit entries `usage_refused` (a reservation the budget or a revocation refused),
  `usage_claimed` and `usage_settled` (every settlement: reporter, verified, model,
  charged and measured usage), for reporting model spend.
- Tower: an approvals inbox (`GET /api/inbox`, **Inbox** page with an open-count
  badge) lists every runtime's open escalations in one queue, oldest first, with the
  agent, its declared owner and team, the capability and how long it has waited. Each
  runtime is read concurrently with its own deadline, and one that cannot be read is
  named rather than left out. Risk reviewers and operators resolve an escalation from
  Tower (`POST /api/inbox/{source}/{escalation_id}/resolve`, `handled` or `dismissed`
  with a reason) on the runtime through its `control` key; the agent's declarer and
  owner are refused, and the request and the runtime's answer are both journalled.
- Tower: runtime sources managed from the console (Runtimes page, `admin`). Probe a
  runtime before adding it (keys, scopes, tenant, conflicts), then add, pause, resume,
  retry verification of a broken chain from its last verified entry, reload keys, or
  remove console sources, each with a reason in Tower's journal. Every replica converges
  on these changes within `[collector] reconcile_ms` (default 10 s).
  `GET /api/sources/health` reports each collector's state, lag and sync age.
- Tower: source keys may be read from mounted secret files (`token_file`,
  `control_token_file`) as well as environment variables, and re-read on *Reload keys*.
- Tower **Revocations** view (`GET /api/revocations`): every revocation in force across
  the fleet, reconciled between each runtime's live list and its verified audit chain
  (`verified`, `runtime_only`, `chain_only`, `chain`), with who revoked it (the runtime
  principal and the Tower user), when, at which chain entry, the agents it stops and
  the refusals it has caused them.
- Two-person restore in Tower: `POST /api/revocations/restore-requests`, then
  `…/{id}/approve` by another operator (or `…/{id}/cancel` by the requester), each step
  in Tower's journal (`restore_requested`, `restore_approved`, `restore_executed`,
  `restore_cancelled`).
- Tower: model spend. `towerd` folds the runtimes' `usage_settled`, `usage_overage`,
  `usage_refused` and `usage_claimed` audit events into per-agent spend, keeping
  measured (metering gateway) and self-reported (executor) usage apart. New
  `GET /api/spend?hours=&group=agent|team|model` and `GET /api/agents/{key}/spend`, a
  Spend page and a spend panel on each agent. New findings `uncovered_model_usage`
  (high) and `unmetered_model_spend` (medium), and anomalies `model_tokens`,
  `model_cost` and `model_budget_refused`
  ([docs/tower §4.10](docs/tower/04-governance-model.md#410-model-spend)).

### Changed
- Tower `[governance] two_person_restore` defaults to `true`: `POST /api/fleet/restore`
  answers `409 two_person_required` and restores go through a request and a second
  operator's approval. Set it to `false` to keep one-operator restores. Revoking is
  unchanged. `GET /api/me` reports the setting. In `examples/tower`, `risk-b` is also an
  operator, so the example can approve a restore.

## 0.1.0-alpha.16 - 2026-11-06

Sixteenth alpha: hardening for production. Provider failover survives an endpoint that
hangs, the built-in TLS server bounds slow and abusive clients, and calls that fail on
infrastructure leave an access-log line. See the
[release notes](docs/releases/v0.1.0-alpha.16.md) before upgrading.

### Added
- `[server.tls] max_connections` (default 10000) caps open connections; further
  clients wait in the accept queue. `header_timeout_secs` (default 30) closes a
  connection with no request in progress for that long and an HTTP/1.1 request whose
  headers take longer.

### Fixed

- Provider failover: a capability's `timeout_ms` now covers every endpoint attempt. A
  read-only call gives each attempt an equal share of what remains, so a hung
  endpoint is given up in time for a fallback to answer (before, the whole call timed
  out as `unknown`). Effectful calls are unchanged: a hang stays unknown and is never
  resent.
- Any `5xx` answer counts toward outlier ejection, so a replica that keeps answering
  `500` is ejected; a `500` still moves no call on.
- A fallback endpoint on another origin than `endpoint` is logged as a warning at
  startup: every listed endpoint is sent the provider credential.
- The built-in TLS server no longer spins at full CPU when accepting fails (for
  example, out of file descriptors): it backs off from 5 ms to one second. A client
  that trickles HTTP/1.1 headers, or connects and sends nothing, is disconnected
  instead of holding a connection forever. HTTP/2 connections are pinged and closed
  when they stop answering.
- A governed call that fails on infrastructure (store or audit chain) now leaves a
  `contextos::access` line with `status="error"` and the failing dependency as its
  reason (`store_unavailable`, `audit_unavailable`, …), so dashboards counting access
  lines count failed calls.
- `contextosd --mcp-stdio` forwards `initialize` and every notification in order
  (`notifications/initialized` can no longer trail the first `tools/call`), and bounds
  each stdin line at 16 MiB while reading it instead of after buffering it whole.

### Documentation
- Pack-binding claim leases assume synchronized replica clocks (NTP); the GUIDE says so.
- The concurrent same-operation dispatch race that can reject the claim winner with
  `outcome_not_armed` (never a double send; a retry succeeds) is documented in the
  outcome fence.

## 0.1.0-alpha.15 - 2026-11-06

Fifteenth alpha: running the gateway in production. Inbound TLS and mutual TLS,
provider failover that never repeats an effect, a span and access-log line for every
governed call, MCP transport hardening and a stdio bridge, generated configuration and
metrics references, and a multi-architecture image. See the
[release notes](docs/releases/v0.1.0-alpha.15.md) before upgrading.

### Added
- `[[adapters]] fallback_endpoints` lists replicas of a provider. A call moves to the
  next endpoint only when its request never left, or, for read-only capabilities,
  after a lost response or a 502/503/504; an effect that may have been delivered is
  never sent again. Three consecutive failures eject an endpoint for 30 seconds,
  backing off to five minutes, and ejected endpoints are tried last.
- `[server.tls]` serves HTTPS without a terminating proxy, with HTTP/2 by ALPN.
  `client_ca_path` requires client certificates (mutual TLS), so only workloads
  holding one, such as SPIFFE X.509 SVIDs, can connect. Rotated certificate files
  are picked up without a restart, and a rotation that fails to load keeps the
  previous certificate. `--check-config` loads the files.
- `docs/CONFIG.md` lists every configuration key with its type, default and meaning,
  and `docs/METRICS.md` every metric with its type and labels. Both are generated from
  the code (`CONTEXTOS_BLESS=1 cargo test -p contextosd --test generated`), and the
  test fails when either is stale.
- `contextosd --config-schema` prints the configuration's JSON Schema, also committed
  as `deploy/contextosd-config.schema.json`. The example configuration names it in a
  `#:schema` comment, so TOML editors complete and check keys. A test validates the
  example configurations against it.
- `contextosd --mcp-stdio <url>` connects MCP hosts that only launch local (stdio)
  servers to a run's MCP endpoint. Token and executor generation come from
  `CONTEXTOS_TOKEN` and `CONTEXTOS_EXECUTOR_GENERATION`; requests run concurrently.
- The MCP endpoint refuses requests from browser origins other than `public_url`'s
  and `[server] allowed_origins` (`403 origin_not_allowed`), so a web page cannot
  reach the server through DNS rebinding. Callers that send no `Origin` are
  unaffected.
- The release image is published for `linux/amd64` and `linux/arm64` under one tag.
  Each architecture builds natively and is smoke-tested on its own runner before
  the index is tagged, signed (cosign, recursively) and attested.
- Coverage-guided fuzz targets (`fuzz/`, cargo-fuzz) for the kernel's entry points,
  JsonLogic evaluation, canonical JSON and upstream MCP response parsing, run
  weekly and on changes to the code they cover.
- An access log: one JSON line per governed call on target `contextos::access`, with
  tenant, run, capability, tool call, operation, status, reason codes, the stage the
  pipeline stopped in and each stage's duration. `RUST_LOG` selects it.
- Governed calls are exported as `execute_tool <capability>` spans with the
  OpenTelemetry GenAI attributes (`gen_ai.operation.name`, `gen_ai.tool.name`,
  `gen_ai.tool.call.id`), the outcome, `contextos.stage` and `contextos.stages`
  timings, and `error.type` set to the first reason code of a refusal.

### Changed
- The MCP endpoint refuses an unsupported `MCP-Protocol-Version` header with `400`
  and echoes the version the request used; it previously always answered
  `2026-07-28`. `initialize` answers with the negotiated version.
- A JSON-RPC request without an `id` is refused with `400` instead of accepted and
  dropped; only `notifications/*` may omit it.
- Every GitHub Action is pinned to a commit SHA with its tag in a comment, and a
  script test refuses unpinned ones.

### Documentation
- GUIDE.md lists what happens when each dependency fails: decision services fail
  closed with a named reason code, providers distinguish not-sent from unknown, and
  record-shipping services (audit sinks, webhooks) retry without blocking work.

### Fixed
- Tool calls through the server (REST `tool-calls` and MCP `tools/call`) recorded no
  `contextos.dispatch` span or log line: only the embedded `Gateway::dispatch` entry
  point was instrumented. Every entry point (including continuations, checks and
  compensations) now runs in the same span. The separate `contextos.continue` span
  is gone; a continuation is a `contextos.dispatch` span with
  `contextos.continuation = true`.
- Servers loading the same new pack version at once wrote one `pack_loaded` entry
  each. Binding a reference now takes a leased claim; others wait for the holder, and
  a server that finds an expired claim looks for its entry before writing one, so a
  crash between the entry and the binding no longer records the version twice.

## 0.1.0-alpha.14 - 2026-11-05

Fourteenth alpha: pack authoring and operations. Pack tests, decision plans, tool-call
checks, pack builds from shared rule libraries, packs published while the server runs
and bound to their digest, audit delivery to a SIEM, and deployment recipes. See the
[release notes](docs/releases/v0.1.0-alpha.14.md) before upgrading.

### Changed
- A pack reference is bound to its digest in the store when first loaded, and a
  startup whose pack file has other content under a bound reference stops the server
  (see "Pack versions published while the server runs" below). Packs edited in place
  must take a new `pack_version`.
- Escalation webhook cursors moved from the `escalation` documents to a new
  `delivery_cursor` kind, beside the audit sinks' cursors; a cursor kept by an earlier
  release is carried over on first use, so no event is skipped or replayed.
- Dependencies: napi 3.16.1, napi-derive 3.7.0, jsonschema 0.60.2, react-router
  8.5.1 (Tower), the node 26.13.0 image, and example and CI updates.

### Added
- `POST /v1/plan` (`compile` scope): a decision plan for one of the caller's loaded
  packs and a principal of its tenant. Clients: `Client.plan` (Python, sync and async;
  Node) and `Client.reload_packs` / `reloadPacks` for `POST /v1/packs/reload`.
- `ctx inspect`: a review summary of a pack (intents and their rules, tools, approval
  gates, decisions and the rules that bind them), with `problems` for names that do not
  resolve, duplicate rule ids and rules without a rationale. The pack-authoring skill
  now uses it.
- `ctx repl`: try a pack on one case interactively (`set`, `unset`, `decide`, `plan`,
  `show`, `reset`), one JSON line per answer. `contextos_kernel::pack_test::decide`
  reports what a pack decides for a case.
- `llms.txt`: an index of the docs, API, schemas, clients, skills and examples for LLMs
  and agents; a script test keeps its links resolving.
- Deployment recipes (`deploy/README.md`): publishing packs from git (repository
  layout, pack CI, `packSync`, rollout timing) and delivering audit to a SIEM (a
  receiver that checks signatures and drops duplicates). The Helm chart's new
  `packSync` runs git-sync as an init container and a sidecar, writing to a volume
  contextosd reads as a pack directory.
- `skills/contextos-pack-authoring`: an agent skill for writing and changing Context
  Packs. It covers a case-first workflow, the runtime's rule composition and its
  pitfalls, and `scripts/check_pack.sh`, which checks schema, unresolved names
  (approval gates, decision bindings, prohibitions, permissions), pack tests, a
  decision plan per role and the release gate. The gate runs the script on the
  example packs, and release archives include `skills/`.
- Audit sinks (`[[audit_sinks]]`): the leader delivers every tenant's audit chain, in
  order and in signed batches, to a SIEM or archive, at least once and never skipping
  an entry (a failed batch is retried before anything later). Payload fields named by
  `mask` (member names or JSON Pointers with `*`) become keyed HMAC tokens, so equal
  values still correlate; masked entries say what was masked, and `ctx audit-verify`
  checks their spine and signature and reports their payloads as unverified
  (`payload_unverified_sequences`). `contextos_audit::verify_spine` and
  `verify_chain_withheld` do the same for embedders. See GUIDE, "Deliver the audit
  chain to a SIEM, masked".
- `ctx build`: assemble a Context Pack from a pack source
  (`contextos.pack_source.v1`): a base pack or source, a JSON merge patch, and imports
  of rule libraries (`contextos.rule_library.v1`), each optionally limited to some
  bundles, given a priority or scoped to one intent (narrowing only). The output is a
  plain context-pack.v2 document, validated and compiled; `--check` fails when a
  committed pack no longer matches its sources. See GUIDE §5, "Share rules across
  packs", and `examples/support-refund/authoring`.
- Pack versions published while the server runs: `pack_dirs` names directories of pack
  files (searched recursively, dot entries skipped), re-read every `pack_reload_secs`
  and on `POST /v1/packs/reload` (`control` scope). A reload only adds: a loaded
  reference with other content (`pack_ref_immutable`), a pack for a tenant no startup
  pack names (`tenant_not_configured`) and an invalid file (`invalid`) are refused, and
  a removed file does not unload its version. The first load of each reference, at
  startup or on reload, is audited as `pack_loaded` and binds the reference to its
  digest in the store before the pack serves traffic; a later load with other content
  is refused, and at startup stops the server, so an edited file cannot change a
  reference across a restart (with a durable store). A version whose audit entry or
  binding cannot be written is not added (`unrecorded`). `GET /v1/packs` now reports
  each pack's `sha256`. See GUIDE §5,
  "Publish pack versions without a restart".
- `ctx plan`: a decision plan of what a pack lets one principal do for an intent before
  any request exists. Each rule is reported as applying always, or when / unless a
  residual JsonLogic condition over `request.*` holds; the principal's own facts are
  decided. The plan states the verdict when nothing depends on the request, and
  otherwise the verdicts the conditions can reach. Residuals come from a new exact
  partial evaluator in `contextos-policy` (`partial_apply`). See GUIDE §5, "Plan what a
  principal may do".
- `ctx test`: pack tests. A suite names a base case (an admission body or replay case
  may be the base) and, per test, a JSON merge patch over it and the expected verdict,
  applied rules, obligations, surfaced or withheld capabilities and evidence gates.
  The tests run offline through admission's own compiler and policy composition; the
  command exits 1 on any failure and can write JUnit XML (`--junit`). See GUIDE §5,
  "Test a pack before release", and `examples/support-refund/pack_test.json`.
- `POST /v1/runs/{run_id}/tool-calls/check` (`dispatch` scope): governs a tool call as
  dispatch would and stops before approval redemption, budget reservation and the
  operation claim, answering `allowed`, `approval_required`, `escalation_required`,
  `blocked` or `rejected` with dispatch's reason codes and obligations. Nothing is
  requested, redeemed, reserved or sent; one `tool_call_check` audit entry records each
  check. Clients: `Run.check_tool_call` (Python, sync and async) and
  `Run.checkToolCall` (Node). See GUIDE §3, "Check a call before making it".

## 0.1.0-alpha.13 - 2026-11-04

Thirteenth alpha: the Python client on PyPI, as `contextos-client`. See the
[release notes](docs/releases/v0.1.0-alpha.13.md).

### Changed
- The Python package is published on PyPI as `contextos-client`, the npm package's
  name: PyPI refuses `contextos` as too similar to an existing project, so 0.1.0-alpha.12
  was not published there. Install with `pip install --pre contextos-client`; the
  module is still `import contextos`. Wheels are named `contextos_client-*.whl`.

## 0.1.0-alpha.12 - 2026-11-03

Twelfth alpha: installable clients (npm; PyPI from alpha.13), strict signed evidence bound to
its subject, canonical resource identity, imported prior exposure, owner routing for
aged holds, witnessed outcome contracts and Keycloak delegation. See the
[release notes](docs/releases/v0.1.0-alpha.12.md) before upgrading.

### Changed (breaking)
- `[guards] evidence = "strict"` refuses a run whose `request.input.context` names a
  `required_evidence` item of its pack (`422 evidence_in_request_context`): gated facts
  must arrive as evidence entries. It is the default with the `contextos.enterprise`
  profile, which now refuses to start with `evidence = "caller"`. Deployments on that
  profile that put gated facts in the request context must move them to
  `deps.evidence` before upgrading. `GET /v1/deployment`, `--check-config` and the
  effective configuration report the mode.
- Under strict evidence the caller's `integrity` and `freshness` labels are replaced.
  `[[evidence_issuers]]` names the services trusted to vouch for gated facts (tenants,
  the names each may satisfy, maximum validity, algorithm and JWK Set). Each evidence
  entry carries an `attestation` JWS; contextosd verifies it and sets the labels from
  the signature, content hash and server clock, keeping the signed times and a
  `verification` record on the entry and in the replay case. An entry without a valid
  attestation is `untrusted` and cannot satisfy a gate. `--check-config` warns about
  strict evidence without issuers and about rules that read a gated name from
  `request.context`.

### Added
- Keycloak as identity provider ([docs/integrations/keycloak.md](docs/integrations/keycloak.md),
  `examples/keycloak`, run in CI against Keycloak 26.8). `[[oidc]]` claims are paths
  (`realm_access.roles`, `act.client_id`, JSON Pointers); `jwks_url` may be omitted to
  discover keys from the issuer's OpenID metadata; `tenant_claim` may be a list or map
  (Keycloak `organization`) and must name exactly one configured tenant, optionally
  through `[oidc.tenant_map]`. `[oidc.delegation]` accepts RFC 8693 delegated tokens:
  the caller is the actor (`act.sub`), the agent may come from `act.client_id`, and the
  token's `sub` is the user it acts for. `[guards] user_binding` (`observe` by default,
  `required`, `off`) checks a run's `user.user_id`, and `user.role` against
  `user_roles_claim`, refusing with `403 user_not_bound`; `run_admitted` records
  `user_binding` and `contextos_user_binding_mismatches_total{reason}` counts misses.
- `ctx init-tool --mcp tools.json --tool <name> --adapter <id>` drafts a capability
  manifest from an MCP server's saved `tools/list`: schemas and upstream pins copied,
  every authority decision left as a `"REVIEW: …"` string with the allowed values, tool
  annotations quoted only as untrusted hints. `ctx manifest` and contextosd refuse a
  manifest while any `REVIEW:` string remains (`ctx manifest` reports their pointers
  under `unreviewed`).
- Installable clients. Each release attaches a `contextos` wheel per platform (Linux
  x86_64 and aarch64 on glibc 2.28+, macOS arm64, with the in-process kernel), a
  pure-Python `contextos` wheel with the HTTP client for every other platform, and the
  `contextos-client` npm package. Publishing a release sends them to PyPI and npm
  through trusted publishing (`.github/workflows/publish-packages.yml`), with build
  provenance verified before upload. `scripts/package_clients.py` builds the client
  packages from the source tree.
- `GET /v1/deployment` reports `runtime_version` and `api_version`. Before its first
  admission each HTTP client reads them once: a server with another API generation
  raises `IncompatibleServer`, and another or an unreported release warns with
  `VersionMismatchWarning`, since releases before 1.0 may change the API. Pass
  `check_server=False` (Python) or `checkServer: false` (Node) to skip it.

- Shared guarantees take `resource_canonicalizer`: `exact` (the default),
  `ascii_casefold`, or `provider`, which asks a new `[providers.resource_identity]`
  service for the canonical id at reservation time, so aliases of one order share one
  ledger and one limit. An unavailable service withholds the call
  (`shared_guarantee_identity_unavailable`). The reservation's audit entry records the
  canonicalizer, the digest of the identifier the call named and the provider's
  evidence. Existing (`exact`) definitions keep their digest.
- `POST /v1/guarantees/{id}/imports` (new scope `exposure:import`) imports exposure
  created outside ContextOS, before onboarding or later, into a shared guarantee's
  ledgers: up to 1,000 rows per request, each committed, never releasable, idempotent
  per `import_id` and audited (`shared_guarantee_imported`). An import may take a
  resource past its limit; it then reports `over_limit`, refuses new effects and raises
  the new `ContextOSResourceOverLimit` alert
  (`contextos_shared_guarantee_over_limit_imports_total`). Resource views add
  `imported`, `import_count` and `over_limit`. `examples/ops/import_exposure.py` uploads
  a CSV.
- Shared guarantees take `owner_route` (a `[[notifications]]` webhook id) and
  `owner_after_seconds` (default 1,800). The governance sweep reports each hold older
  than that once, as a `shared_hold_aged` audit entry with the resource, amount,
  diagnosed state, last observation and next safe step, and the dispatcher delivers it
  to that webhook only, as `io.contextos.hold.aged`. Owner routing is left out of the
  pinned definition.
- The Helm chart's `agentEgress` confines agent workloads: their pods may reach
  contextosd, DNS and `allowTo` (a model gateway), nothing else, and contextosd's
  NetworkPolicy admits them. With provider credentials only in contextosd's Secret,
  contextosd is then the only path to the systems agents act on
  (`docs/integrations/egress.md`). The kind e2e checks an agent pod cannot reach a
  provider.
- Outcome contracts. A capability manifest may declare `outcome: {witness,
  postcondition, within_seconds, on_missed}`. Once its effect is applied, the run
  cannot complete (`outcome_pending`) until the witness, an `[[evidence_issuers]]`
  issuer, attests the postcondition through `POST
  /v1/runs/{run_id}/operations/{operation_id}/outcome` (new scope `outcome:report`)
  for the action's resource and amount, observed after the effect. Past the deadline
  the governance sweep opens one escalation (`outcome_missed`). Audited as
  `outcome_pending` and `outcome_witnessed`.
- Each outcome contract states `binds`: `"effect"` (the witness's reading names the
  provider's reference for the effect as `receipt`, taken from the finished result at
  `recovery.reference_pointer`, which `"effect"` requires; one reading closes one
  effect, `outcome_attestation_reused`; `outcome_receipt_mismatch`,
  `outcome_receipt_missing`) or `"state"` (a reading of the resource's state).
- A decision citing an effect whose outcome is not yet witnessed cannot be recorded as
  `DECIDED` or `CLOSED` (409 `outcome_pending`); once witnessed, its tool lineage cites
  the reading (`artifact_refs`) and the run's evidence bundle lists its `outcomes`.
  `ctx attest` signs claims as a development issuer or witness; the clients gain
  `report_outcome` / `reportOutcome`. `examples/outcome-witness` is the refund pilot.

### Added (evidence)
- `[[evidence_subjects]]`: under strict evidence, each gated requirement can be bound
  to the subject it concerns (a JSON Pointer into the request or run context, with a
  `prefix` and an `exact` or `ascii_casefold` canonicalizer). An attestation whose `sub`
  is missing or is another subject no longer satisfies it (`verification.subjects`:
  `evidence_subject_mismatch`, `evidence_subject_missing`). `--check-config` warns for
  gated requirements without a binding.

### Changed
- The unpublished Node kernel package in `bindings/node` is named `contextos-kernel`;
  `@contextos/kernel` was never published and its scope belongs to someone else.
  Import the HTTP client as `contextos-client`.

### Fixed
- Outcome state is derived from the operation ledger, so a crash between recording an
  effect and its outcome loses neither the obligation nor its deadline, which runs from
  the ledger's first observation of the effect (previously from whenever recovery
  activated it). `complete` refuses while an outcome's effect is unresolved.
- An effect definitively not applied, or never dispatched, retires its outcome
  (`not_applicable`) and frees its run and tenant index entries.
- The governance sweep resumes its pass over open outcomes where the last pass stopped,
  so outcomes not yet due can no longer starve an overdue one past the first 1,000.
- Outcome records are fenced to the attempt that may apply their effect. A record is
  registered for the attempt about to be claimed and armed by a compare-and-swap after
  the claim and before the send; only the armed attempt's own definitive negative
  result retires it. Previously a retry's outcome could be retired by the earlier
  attempt's `not_applied` (read by the sweep while the retry was being claimed), leaving
  the retry's applied effect untracked.
- An outcome whose dispatcher stopped before arming it is abandoned after 300 seconds
  (`outcome_abandoned`, audited) and frees its index entries. A dispatcher that resumes
  afterwards refuses the call (`outcome_not_armed`), records its attempt as not
  dispatched and sends nothing. Records are written before their index entries, and
  enter the tenant's index before the run's, so no entry is left that the sweep cannot
  reclaim.
- The governance sweep logged an aging hold with its ledger's store key as
  `resource_digest`; it now logs the resource digest the inspection routes take.

## 0.1.0-alpha.11 - 2026-10-31

Eleventh alpha: services behind a private CA, a chart that migrates its own schema,
and Kubernetes in CI. The first published release since 0.1.0-alpha.5 (alpha.6 to
alpha.10 were tagged only); see the [release notes](docs/releases/v0.1.0-alpha.11.md)
before upgrading.

### Fixed
- Tower caps the whole fleet at 500,000 agents behind the per-tenant bound, so many
  tenants cannot grow its agent map without limit.
- The 0.1.0-alpha.10 notes say it is the first published release since alpha.5
  (alpha.6 was tagged only) and point alpha.5 users to the alpha.6 upgrade notes.

### Added
- `CONTEXTOS_CA_BUNDLE`: a PEM file of private CA certificates that every outgoing TLS
  connection trusts besides the bundled public roots (providers, adapters, the KMS,
  OIDC issuers, notification webhooks, the OTLP exporter, Tower's sources and model
  API). Production requires HTTPS for providers and adapters, so services behind an
  organisation's own CA could not be reached before. Read once at startup, which fails
  on a file without certificates; `--check-config` reports it. The Helm chart gains
  `extraEnv` and `extraVolumeMounts` to mount it.
- The Helm chart can migrate the schema as its owner before every install and
  upgrade (`migration.enabled`, `migration.secretName`): a hook Job runs
  `contextosd --migrate`, so the server's own role needs no DDL rights.
- The Helm chart takes `extraContainers` and `extraVolumes` for sidecars (a database
  proxy, a secrets agent), which contextosd reaches on loopback.
- The kind e2e runs `contextosd` in production mode, with generated keys and its
  providers over HTTPS behind a CA generated per run and trusted through
  `CONTEXTOS_CA_BUNDLE`. The quickstart's development services serve HTTPS when
  `CONTEXTOS_DEV_TLS_CERT` and `CONTEXTOS_DEV_TLS_KEY` are set.
- CI installs the chart on a kind cluster (`deploy/kind/e2e.sh`): PostgreSQL with
  owner and least-privilege runtime roles, the migration hook, a run admitted and a
  refund dispatched against the quickstart's providers (as a sidecar), the kill switch,
  audit verification, a rolling restart (the same operation is not sent twice) and an
  upgrade.

## 0.1.0-alpha.10 - 2026-10-31

Tenth alpha: the fixes below from reviewing alpha.9, which was tagged but not
published. The first published release since 0.1.0-alpha.5 (alpha.6 to alpha.9 were tagged
only); see the
[release notes](docs/releases/v0.1.0-alpha.10.md) before upgrading.

### Fixed
- A capability pinned to an upstream tool (`upstream_tool_digest`) on an adapter that
  cannot list its tools was refused forever as unverified; startup now refuses such a
  pin outside MCP adapters. While a pinned tool is unverified, the check retries every
  15 seconds instead of 5 minutes, and a poisoned verdict lock refuses rather than
  serves.
- `--check-config` warns about every pack that governs several intents and scopes a
  restrictive rule to any of them; it missed packs whose other intents only allow.
- Tower bounds agents per source tenant, so one tenant declaring many agent ids no
  longer sends every other tenant's new agents to `(other agents)`.
- `examples/ops/unresolved.py` gives partly applied effects escalation guidance instead
  of a reconcile call that cannot decide them, treats provisional outcomes as
  unresolved, and prints calls using its own `CONTEXTOS_URL`.
- Filing feedback audits before it claims its index slot again (a concurrent listing
  could drop a slot claimed long before its record existed); a full index still
  refuses before anything is audited.
- Migrations run in one transaction under an advisory lock, so replicas starting
  together on an old schema migrate one at a time.
- `scripts/check-archive.sh` reports a dev server that failed to start instead of
  aborting, and waits longer on slow hosts; `scripts/dev-postgres.sh` keeps its socket
  in a per-user directory.

### Added
- Informational alerts `ContextOSAgentBindingMismatches` and
  `ContextOSPackIntentMismatches`, with runbooks, for rolling either guard out in
  `observe` before switching to `required`.

## 0.1.0-alpha.9 - 2026-10-31

Ninth alpha: deployable as documented (container under the Helm chart,
least-privilege database role) and the operator documentation and tools below. The
first release to use after 0.1.0-alpha.6; see the
[release notes](docs/releases/v0.1.0-alpha.9.md) before upgrading.

### Fixed
- The container image ran `contextosd --config … --config …` under the Helm chart and
  exited, because the chart's `args` were appended to an entrypoint that already
  named the configuration. The image's entrypoint is now the bare binary and its
  default arguments are `CMD`; a test keeps the image and chart in step.
- A least-privilege PostgreSQL role, as the guide recommends, can run the server: it
  no longer runs DDL when the schema is already current (a new
  `contextos_schema_version` table records it). `contextosd --migrate <config>` creates
  or upgrades the schema as an owner role; a server that cannot migrate says so.
- `scripts/dev-postgres.sh` keeps its socket in `/tmp` (a deep checkout exceeded the
  socket path limit) and exports `CONTEXTOS_DATABASE_URL`.

### Added
- `examples/ops/unresolved.py` lists a tenant's unknown, partial and unobserved
  effects from its audit chain (or an export), with the reconcile call for each.
- GUIDE: backup and restore (what to back up, and what to do before serving after a
  restore), the production refusals the quickstart's files meet with their settings,
  and the PostgreSQL grants including the schema version table.
- The Helm chart README has a worked values file, the migration step and the
  NetworkPolicy note for Prometheus in another namespace; the example configuration
  shows an on-call operator key.

### Changed
- `--check-config` warns when no caller can authenticate, when a capability names an
  adapter no `[[adapters]]` entry configures, and when production signs the audit
  chain with a seed instead of a KMS; startup logs the last as a warning too.
- `memory_unverified` and `release_ref_missing` refusals name the setting that
  resolves them.

## 0.1.0-alpha.8 - 2026-10-31

Release archives include `examples/dev-server.sh` and `bindings/python/README.md`,
which the README's "Govern your own agent" section names; the archive check now fails
when any of those paths is missing and starts the dev server from the archive.
0.1.0-alpha.7 was tagged but not published for this reason.

## 0.1.0-alpha.7 - 2026-10-31

Seventh alpha: a newcomer path from clone to your own governed agent, and the fixes
from review round 7. Two changes can need configuration; see the
[release notes](docs/releases/v0.1.0-alpha.7.md) before upgrading.

### Changed (breaking)
- Pack intents: a run's intent must be one its Context Pack's rules name
  (`applies_to.intent`), when they name any, so a caller cannot step around
  intent-scoped restrictions by declaring another intent. With the
  `contextos.enterprise` profile, other intents are refused (`422 intent_not_governed`);
  otherwise they are admitted and counted (`contextos_pack_intent_mismatches_total`).
  `run_admitted` records `pack_intent`. Set `[guards] pack_intents` to choose.
  `--check-config` warns about packs whose restrictive rules span intents.
- `[guards.approval_step_up] amount_at_least` is now a list of
  `{currency, minor_units}` thresholds instead of a bare number, so a threshold meant
  in one currency is not applied to another's minor units. An amount in a currency
  without a threshold, or without a currency, always needs step-up.

### Added
- `examples/dev-server.sh` runs `contextosd` locally with the quickstart's pack and
  synthetic providers and prints `CONTEXTOS_URL` and `CONTEXTOS_TOKEN`, so you can point
  your own agent at it. The README has a "Govern your own agent" section.
- `docs/GLOSSARY.md`, and `bindings/python/README.md` on installing the Python client
  (standard library only) and the embedded kernel (built with maturin). Neither package
  is on PyPI or npm yet.
- `contextosd --help`.

### Changed
- `contextosd --check-config` reports every missing environment variable at once, with
  what each holds, and warns about the example configuration's placeholder API key.
- The examples honour `CARGO_TARGET_DIR`, say when they are building, and reuse a
  profile another example already built instead of compiling a second one.
- `examples/frameworks/run.sh` names uv or Node.js when they are missing.

### Fixed
- The OAuth client-credentials broker no longer panics when a token endpoint answers
  an unrepresentably large `expires_in`; tokens are cached for at most 24 hours.
- Upstream drift no longer fails open across restarts: a capability pinned with
  `upstream_tool_digest` refuses calls with `upstream_tool_unverified` (retryable)
  until the replica has checked it once, so neither the moments after startup nor a
  restart while the provider is unreachable serve an unchecked tool. A pin on an
  adapter that cannot list its tools stays unverified and is reported `unavailable`.
- Closing feedback accepts only identifier-shaped `evidence_ref.artifact_type` and
  `artifact_id` (letters, digits and `._:/@#+-`), so prose cannot reach the unerasable
  audit chain; a filing is indexed before it is audited, so a full index refuses it
  before the chain records it.
- `GET /v1/runs/{run_id}/evidence` refuses a budget archive chain that loops or
  exceeds 16,384 archives (`store_unavailable`, logged as an integrity failure)
  instead of walking it forever.
- Tower's fleet model is bounded as documented: open attempts evict oldest first
  instead of all at once at 200,000; each agent tracks at most 1,000 unresolved effects
  by id and counts the rest; past 50,000 agents a tenant's new agents are counted
  together under `(other agents)`.
- `run_admitted` for a delegated run records `named_by_credential`: whether the
  admitting credential names the child's agent, which the parent's delegation chose.

### Documentation
- SCOPE.md: request-context values satisfy evidence gates without integrity checks,
  and evidence freshness is the caller's label (`valid_until` is not evaluated).
- Spec proposal 0007: what resume compares in the budget snapshot, so a parent can
  resume after its delegated children close.

## 0.1.0-alpha.6 - 2026-10-30

Sixth alpha: governance you can operate. Alerts and gauges for held effects,
agents bound to their credentials, MCP authorization discovery and upstream drift
detection, signed escalation notifications, OAuth for providers, result screening and
approval step-up. Two changes are breaking for deployments with the enterprise
profile; see the [release notes](docs/releases/v0.1.0-alpha.6.md) before upgrading.

### Changed (breaking)
- Agent binding: with the `contextos.enterprise` profile, a run's declared agent must
  be one its caller's credential is issued for, or admission is refused
  (`403 agent_not_bound`), and startup refuses an OIDC issuer without `agent_claim` or
  an `admit`-scoped API key without `agent_ids`. Set them before upgrading, or set
  `[guards] agent_binding = "observe"` to roll out first. `ApiKey` and `Caller` gain
  fields, so Rust code building them literally needs `agent_ids` / `agents`.
- Upstream pinning: with the `contextos.enterprise` profile, startup refuses an
  effectful capability on an MCP adapter without `upstream_tool_digest`. Print the
  digests with `contextosd --pin-mcp-tools <config>` and add them before upgrading.
  `CapabilityManifest` gains two optional fields, and the `Adapter` and
  `CredentialBroker` traits gain default methods (`upstream_tools`,
  `discovery_credential`).

### Added
- Approval step-up: `[guards.approval_step_up]` makes approvals above an amount, or of
  named capabilities, count only when the approval service reports a strong, recent
  sign-in for every approver (`assurance` beside the decisions: `acr`, `amr`,
  `auth_time`). Otherwise the call waits for approval again
  (`approval_step_up_required`) and the refusal is audited. Proposed to the spec as
  [spec-0005](docs/proposals/spec-0005-approval-assurance.md).
- Result screening: `[providers.result_screening]` judges every confirmed effect's
  output before the agent sees it (`pass`, `withhold`, or `redact` by JSON pointer).
  The effect stands either way. A failing or malformed answer withholds, and non-pass
  verdicts are audited as `result_screened` with pointers and reasons, never content.
  `Gateway::set_result_screening` for embedders.
- Upstream drift detection: a capability can pin `upstream_tool_digest` (name,
  schemas and annotations of the upstream MCP tool) and `upstream_description_digest`.
  Each replica checks them at startup and every 5 minutes. While the tool differs from
  its pin, or is gone, calls are refused with `upstream_tool_drifted`; a changed
  description is reported only. `contextosd --pin-mcp-tools <config>` prints the
  digests to pin. `contextos_upstream_tool{capability,status}` and three alerts report
  it.
- OAuth for providers: an adapter's `[adapters.oauth]` obtains tokens with the client
  credentials grant (HTTP Basic client auth, RFC 8707 `resource` defaulting to the
  endpoint), caches them and refreshes them before expiry, one fetch at a time. A token
  that cannot be obtained fails the call before anything is sent.
- Escalation notifications: `[[notifications]]` webhooks receive a signed CloudEvent
  for every `escalation_opened` and `escalation_resolved`. The leader delivers them
  from the audit chain with a per-webhook cursor, so none is lost or invented; delivery
  is at least once. Payloads carry identifiers, reason codes and an optional link,
  never tool arguments. Failures back off and are counted in
  `contextos_notifications_total{webhook,outcome}`; `ContextOSNotificationsFailing`
  alerts on given-up events. `examples/notify/` relays to Slack and PagerDuty.
- MCP authorization discovery: with `[server] public_url`, the server publishes OAuth
  protected resource metadata (RFC 9728) at `/.well-known/oauth-protected-resource`
  and, per run, `…/v1/runs/{run_id}/mcp`, naming the OIDC issuers as authorization
  servers. A `401` names that document in `WWW-Authenticate` (`resource_metadata`),
  and a `403` for a missing scope carries `error="insufficient_scope"` and the scope.
- Agent binding (`[guards] agent_binding = "required" | "observe" | "off"`): OIDC
  issuers name a token's agents with `agent_claim` (SPIFFE JWT-SVIDs work with
  `agent_claim = "sub"`) and an optional `agents` map; API keys with `agent_ids`.
  Without the enterprise profile the default is `observe`: unbound agents are admitted,
  counted in `contextos_agent_binding_mismatches_total{mode}` and recorded as
  `bound: false`. Every `run_admitted` entry records the verdict (`agent_binding`).
- Alerting: the Helm chart installs Prometheus alerting rules with
  `prometheusRule.enabled` (`files/contextos-rules.yaml`, also a plain rules file) for
  shared-guarantee saturation, unknown outcomes, blocked-dispatch spikes, saturated
  guards, enforced revocations and server errors. Each alert links a new runbook section
  in `docs/INCIDENT.md` ("Alerts"); the rules have promtool unit tests in
  `deploy/alerts/`, and a test keeps their metric names in step with `/metrics`.
- Governance gauges from the leader replica's sweep of exposure ledgers: held receipts
  by diagnosed state, the oldest hold's age, the fullest ledger's receipt fill,
  unreadable ledgers, open escalations and sweep completion. New alerts use them:
  `ContextOSHeldEffectsAging`, `ContextOSConflictingFacts`, `ContextOSReceiptsNearCap`,
  `ContextOSUnreadableLedgers`, `ContextOSGovernanceSweepStale` and
  `ContextOSEscalationsWaiting`. A hold older than 15 minutes is logged once with its
  tenant for the SIEM; tenants stay off metric labels. A Grafana dashboard
  (`deploy/grafana/contextos-governance.json`) shows the same three questions: is
  governance blocking traffic, is capacity held, is anyone waiting on a human.
- Docs: [what ContextOS does not govern](docs/SCOPE.md), and the plan for the remaining
  governance gaps (`docs/design/governance-gaps.md`).

## 0.1.0-alpha.5 - 2026-10-30

Fifth alpha: capability upgrades with operations open, resources that outlive their
receipt cap, and independent reconciliation. Two changes are breaking; see the
[release notes](docs/releases/v0.1.0-alpha.5.md) before upgrading.

### Changed (breaking)
- Reconciliation: the principal that admitted a run can no longer assert its effect
  `not_applied` or `partial` (`403 reconcile_not_independent`), which released holds on
  its own word without the checks attest-absence makes. It may still query the provider
  or assert `confirmed`. Give on-call or reconciliation automation its own `reconcile`
  key; a principal that did not admit the run sends no executor generation. The Python
  client adds `Client.reconcile(run_id, operation_id, …)` for it, and the examples'
  on-call key (`svc_oncall`) now holds `reconcile`.
- Python client: redirects are no longer followed (they resent the bearer token), and
  a plain `http` URL to a non-loopback host is refused unless `allow_http=True`.

### Fixed
- Shared guarantees: a resource is no longer limited to 1,024 operations over its
  lifetime. A settled receipt is archived an hour after it is first seen settled
  (`EXPOSURE_RECEIPT_RETENTION_SECONDS`), in the same commit as a later reservation on
  the resource, and its committed amount stays in the total; held receipts are never
  archived. The cap now bounds receipts live at once. Resource views add
  `archived_receipts`. Existing ledgers need no migration.
- Release builds unwind on panic again (`panic = "abort"` is gone), so the servers'
  panic layers and the bindings' `catch_unwind` contain a panic to one request instead
  of ending the process.
- Tower's AI assistant client no longer follows redirects, which carried its
  `x-api-key` to the redirect target.
- `--check-config` and startup warn about each effectful capability that declares no
  `amount` or no `resource_pointers`, which task amount and resource limits cannot
  bound.
- Docs: evidence gates trust the caller's labels; rollouts are steerable by run id;
  overage is lost, not doubled, by a crash between its two commits.

### Added
- `retired_capabilities`: manifests of versions an upgrade replaced. Operations
  claimed under a retired version are reconciled, attested and recorded with it; it is
  never dispatched. Before, upgrading a capability left those operations refused as
  `capability_not_pinned`, holding their budget and shared capacity. See "Upgrading a
  capability with operations open" in [docs/GUIDE.md](docs/GUIDE.md).

## 0.1.0-alpha.4 - 2026-10-30

Fourth alpha: an audited release for holds whose dispatch started and recorded no
fact, runs bound to the principal that admitted them, and MCP completion contracts.
Two changes are breaking; see the [release notes](docs/releases/v0.1.0-alpha.4.md)
before upgrading.

### Added
- Attesting absence: `POST /v1/runs/{run_id}/operations/{operation_id}/attest-absence`
  releases what an attempt holds when its dispatch started and it recorded no fact
  (its executor died mid-call), which reconciliation refuses (`dispatch_active`,
  `shared_guarantee_dispatch_active`) and nothing released before. It needs the new
  `attest` scope held without `admit` or `dispatch` (configuration refuses the
  combination), cites the provider's records, and is accepted only once they were
  checked through the attempt's start plus the capability's timeout plus 300
  seconds. `effect_absence_attested` is signed first; the attestation then seals the
  attempt as `not_applied` and releases shared capacity, the budget reservation and
  task-limit charges. See "Attesting absence" in
  [docs/SHARED_GUARANTEES.md](docs/SHARED_GUARANTEES.md).

### Changed (breaking)
- Runs are bound to the principal that admitted them. Tool calls, status, takeover,
  complete/fail/cancel, decisions, usage reservation, checkpoints, memory, peer work,
  findings, compensation and delegation from a parent now answer `404 run_not_found`
  to any other principal in the tenant, instead of letting any `dispatch` key that
  learned a run id drive it. Reconcile, attest, evaluate, meter, authorize and audit
  keep their own roles. Give each agent service its own principal.
- `[guards] require_completion_contracts` (on in production) refuses to start with an
  effectful MCP capability that declares no `recovery.completion`. With one, a finished
  MCP result is decided by the state at its `state_pointer` in `structuredContent`,
  as for HTTP: a result reporting `pending` or `failed` without `isError` is no longer
  a confirmed effect. `status_tool` is optional (MCP looks tasks up with `tasks/get`)
  and still required for HTTP.
- Hold inspection: `next_safe_step.action` `confirm_with_evidence_only` is now
  `confirm_or_attest_absence`, and `next_safe_step` carries `attest_absence` (the
  route, or `null`).

### Fixed
- An attestation of absence advances the run's executor generation before it is
  recorded, and a dispatch that stalls more than 120 seconds between its claim and the
  provider call sends nothing (`dispatch_stalled`), so an attestation cannot race a
  paused dispatcher.
- A guarded dispatch whose shared-guarantee link is missing when it marks its receipt
  started is withheld (`shared_guarantee_link_missing`) instead of being sent unmarked.
- The Tower console sets `X-Content-Type-Options: nosniff` and `Cache-Control:
  no-store` itself, however it is mounted.
- Guide: identical calls in one run share a derived operation key; how to make equal
  calls separate effects.

## 0.1.0-alpha.3 - 2026-10-29

Third alpha: the ten-minute path (preflight, configuration check, lost-response demo
and receipt), hold inspection, the PostgreSQL failure drill and review fixes; see the
[release notes](docs/releases/v0.1.0-alpha.3.md) before upgrading.

### Added
- `examples/postgres-drill`: a failure drill for one shared limit on PostgreSQL.
  Three `contextosd` processes share one store; agents race refunds on hot orders, a
  process is SIGKILLed after the provider applied its refund and restarted, a reply is
  lost, and (with `CONTEXTOS_DRILL_PG_RESTART`) the database restarts under load.
  Every hold is then found through the inspection API and resolved from the
  synthetic provider's ledger, and the protected balances are checked against that
  ledger. It runs in CI with a database restart and ships in release archives. Results
  and one stranded-hold finding are in
  [docs/research/2026-10-29-postgres-shared-limit-drill.md](docs/research/2026-10-29-postgres-shared-limit-drill.md).
- Shared-guarantee hold inspection (`audit:read`, read-only).
  `GET /v1/guarantees/{id}/holds` pages through the tenant's resources with capacity
  held. `GET /v1/guarantees/{id}/resources/{resource_digest}/holds` explains each open
  hold: its run, operation, attempt, action digest, amount, dispatch state, attempt
  start, last observation and observer, and the next safe step with the reconcile
  route to use. No tool arguments are returned, and nothing is released by viewing
  or by elapsed time. See "Find and explain holds" in
  [docs/SHARED_GUARANTEES.md](docs/SHARED_GUARANTEES.md).
- `DocumentStore::list`: one tenant's documents of one kind by id, in pages, served
  by the existing primary key on PostgreSQL. Stores that cannot list refuse.
- `contextosd --check-config <path>` runs startup's validation without serving: the
  configuration, packs and pinned manifests, the dispatch gateway, that the signing
  seed or KMS token and PostgreSQL URL variables are set, and that the listen address
  is free. It does not contact the key service or connect to the store.
- `examples/doctor.sh`, a preflight that checks the platform and glibc, that every
  binary starts and reports one version, Python 3.9+ for the examples and, with
  `--config`, the configuration. It names one fix per failure (for example building
  from source when the system's glibc is older than 2.28) and starts nothing. The
  shared-guarantees demo runs it first, and release archives include it.
- The shared-guarantees demo loses a provider response: the refund applies, the
  reservation stays held as unknown, and an operator confirms it from the provider's
  ledger export. Each step prints `limit / committed / held / available` and the next
  safe step. The audit log, keys, balances and the cited ledger export stay in
  `receipts/shared-guarantees/` (`CONTEXTOS_RECEIPT_DIR`), with the command to verify
  them again.

### Fixed
- Task-authorization amendments are audited before they take effect, so a widening
  never goes live without its signed record; a failed commit afterwards appends
  `task_authorization_amendment_aborted`.
- An amendment that changes `issued_by` or `confirmation_ref` is classified as
  widening, however narrow its scopes: whoever runs the task can no longer rewrite who
  authorized it.
- Tower: a review by the agent's current owner or declarer never counts as approval,
  checked when approval is evaluated, so a re-declaration racing the review cannot
  slip past separation of duties.
- `GET /v1/guarantees/{id}/holds` lists an unreadable ledger as
  `{"resource_digest", "unreadable": true}` instead of failing the whole page.
- `examples/doctor.sh` fails on platforms without a release archive (Intel Macs
  outside Rosetta, Linux other than x86_64/aarch64) instead of passing them.
- Docs: the 1,024-receipt lifetime cap per shared resource and how to size resources
  for it; Tower journal verifiers must treat two entries with one `collection_seq` and
  `change_id` as one change.
- A store failure while a shared-guarantee dispatch wrote its dispatch gate no longer
  strands the attempt's held capacity. The gateway now writes the gate before it marks
  the shared receipt started, so marking the receipt is the last write before the
  provider call. An attempt the failure stopped is recorded as not started, and
  asserting `not_applied` releases its hold; before, that assertion was refused with
  `shared_guarantee_dispatch_active` although nothing had been sent. Found by the
  PostgreSQL drill.

## 0.1.0-alpha.2 - 2026-10-29

Second alpha. Linux archives now run on glibc 2.28 and later, and this release
contains breaking changes to Tower reviews and HTTP capability manifests; see the
[release notes](docs/releases/v0.1.0-alpha.2.md) before upgrading.

### Added
- Linux release executables are built on AlmaLinux 8 against glibc 2.28, so the
  archives run on RHEL, AlmaLinux and Rocky 8+, Debian 10+ and Ubuntu 20.04+.
  `v0.1.0-alpha.1` was built on Ubuntu 24.04, and its `contextosd` fails to start on
  older systems (for example `GLIBC_2.38 not found` on Ubuntu 22.04).
  `scripts/check-glibc.sh` fails the build if an executable needs a newer glibc. The
  release workflow smoke-tests every archive on its runner and on AlmaLinux 8
  (`scripts/smoke-archive.sh`), and CI runs the baseline build and the
  shared-guarantees demo on every pull request.
- `contextosd --version` and `towerd --version`, like `ctx --version`.
- "Why not a database transaction?": a README section, a guide
  ([docs/WHY_NOT_A_TRANSACTION.md](docs/WHY_NOT_A_TRANSACTION.md)) and a runnable
  example (`examples/why-not-a-row-lock`). The example runs a row-lock refund service
  and ContextOS against the same lost-response, stalled-call and cross-system faults.
  It covers one guarantee spanning two adapters and operator reconciliation in both
  directions.
- Governed compensation (sagas). A capability manifest may declare `compensation`: the
  capability that undoes its effect and where that capability's arguments come from
  (the original call's arguments, or `/external_ref`, the provider reference recorded
  with the effect, which never reaches the agent). Before such an effect is sent, the
  gateway records what compensating it needs; an effect that could not be compensated
  is refused (`compensation_binding_incomplete`, `compensation_index_full`).
  `POST /v1/runs/{run_id}/operations/{operation_id}/compensate` runs the compensation
  as a new governed operation (authority, policy, approval, budget, claim, audit) whose
  claim the kernel checks against the original's outcome (`compensates_operation_id`);
  each effect is compensated at most once. `POST /v1/runs/{run_id}/compensate`
  compensates the run's effects newest first and stops at any effect in doubt;
  `GET /v1/runs/{run_id}/compensations` lists where each stands. Clients:
  `compensations`, `compensate`, `compensate_all` (Python) and `compensateAll` (Node).
  Erasure removes compensation records. Demo: `examples/compensation`.
- Shared findings and peer notices for a root run's team (alpha). A `claim` is a peer's
  assertion; an `observed` finding cites a recorded tool call of the team, and the
  runtime takes its basis (action digest, outcome, observation evidence) from the
  operation ledger, so peers cannot fabricate tool evidence. Only the author may
  withdraw a finding; others must cite an active observed finding that refutes it.
  Invalidation marks dependents `suspect` and notifies the team; urgent findings notify
  on publication. Notices ride on each member's tool results
  (`result.metadata.notices`; an MCP text block and `_meta`) until its orchestrator
  acknowledges them. Routes `GET/POST /v1/runs/{run_id}/findings`,
  `POST /v1/runs/{run_id}/findings/{finding_id}/invalidate`,
  `GET /v1/runs/{run_id}/notices`, `POST /v1/runs/{run_id}/notices/ack`; client
  methods `publish_finding`, `findings`, `invalidate_finding`, `notices`, `ack_notices`
  and `last_notices`. Erasing the root tombstones its findings. Guide:
  `docs/FINDINGS.md`.
- Operation ids beginning with `compensation:` are reserved; a tool call using one is
  rejected with `operation_id_reserved`.

### Changed (breaking)
- Tower reviews record each capability's risk (`capability_risks`), and an approval
  covers a capability only at that risk. A change in any dimension under the same id,
  approval mode included, voids the approval and raises `authority_drift` with the
  reviewed and current risk. Reviews made before this change recorded no risk and no
  longer count; re-review approved agents after upgrading. `graph_digest` now covers
  approval mode, so its values change.
- Every effectful HTTP capability must declare `recovery.completion`, the provider's
  reported-state contract, and its `2xx` responses are read under it: the body's state
  at `state_pointer` settles the effect only when listed, and a `200` reporting
  `pending`, `failed` or no state is unknown, keeping the body's `id` for the status
  lookup. A success status alone no longer confirms an effect. `contextosd` refuses to
  start with an effectful capability on an HTTP adapter whose manifest lacks the
  contract, and the HTTP adapter does not send such a call (`not_dispatched`).
  Read-only HTTP capabilities need no contract. See "Migrating an HTTP integration" in
  [docs/GUIDE.md](docs/GUIDE.md).
- The HTTP adapter no longer treats a client error from an effectful capability as
  definitively not applied. HTTP does not promise a handler changed nothing before it
  answered `400` or `422`, and "not applied" releases shared exposure and permits a
  retry. Such responses are now unknown until reconciled, unless the capability
  manifest lists the status in the new `recovery.not_applied_statuses` (at most 16
  distinct 4xx statuses the provider documents as returned before any effect).
  Read-only capabilities keep the previous mapping. The MCP adapter applies the same
  rule to HTTP 400, 401, 403, 404, 405 and 415 from the MCP endpoint, which it
  previously treated as not applied for every tool; JSON-RPC protocol errors
  (-32700, -32600, -32601, -32602) are unchanged.
- Tower journal entries for governance changes carry a `change_id` in their payload.
  Guardrail and waiver ids are full 32-character UUIDv7s; the 12-character ids were
  only the creation millisecond and could collide.

### Fixed
- Tower: an approved review stops counting when it expires. Expired reviews raise
  `unreviewed` ("review expired"), produce no drift baseline, and set `reviewed`
  false and `review_expired` true in guardrail facts and the console.
- Tower signs a governance change's journal entry only after the change commits.
  Previously an entry was signed first, so a crash, a store error or a concurrent
  refusal (two reviewers activating one draft) left a signed event for a change that
  never happened. Records now commit the change and its pending entry together;
  entries a crash leaves pending are journaled at startup or before the collection
  next changes, without repeating an entry already journaled.
- Tower checks an owner's team against the stored declaration at commit, so a
  concurrent transfer to another team is not overwritten.
- Tower resolves a pack version within the source that admitted the agent's runs.
  Previously sources publishing different content under one `id@version` overwrote
  each other, and an agent's authority graph and approval gates could come from
  another source's pack. Such conflicts raise `pack_version_conflict`.
- Creating a guardrail or waiver refuses an id that already exists.
- Tower: when an agent's packs declare one capability with different risk, each risk
  dimension keeps its most consequential value (previously the first pack's entry won,
  even if it declared less risk), and `capability_risk_conflict` is raised.
- Tower journals entries a crashed writer left pending once per lease period, so they
  no longer wait for the collection's next change.
- Tower journals each collection's changes in that collection's commit order (there
  is no order across collections). A change commits only after
  the previous change to that collection is journaled, waiting while another writer is
  still journaling; previously a stalled writer's entry could be journaled after a
  later change. Journal payloads carry `collection` and `collection_seq` (the
  collection's commit number). Numbering starts at 1 with each collection's first
  change after upgrading and has no gaps from there; earlier entries carry none.
- Tower keeps every interaction kind a capability's packs declare (`interactions`) and
  derives required controls from all of them. Previously a merge kept one kind, so a
  `browser` and a `computer` variant together required `isolation.required` but not
  `network.mediated`.

## 0.1.0-alpha.1 - 2026-10-26

First public alpha of the ContextOS runtime. APIs and storage formats are evolving;
this release is for evaluation and early integration. See the
[release notes](docs/releases/v0.1.0-alpha.1.md) for downloads and limitations.

### Security
- Upgrade Tokio to 1.54.1 to fix RUSTSEC-2026-0384, a timer race affecting
  interval-driven replica membership and retention on the multithreaded runtime.

### Peer task coordination
- Add a root-owned work board for admitted peers to publish immutable tasks, discover
  dependencies, and atomically claim, renew, release or report completion with leased
  ownership. Conditional revisions/epochs fence competing claims; expiry retains
  predecessor provenance and never establishes that earlier effects are safe to repeat.
- Bind board access to authenticated admission principals and protected lineage;
  audit mutation attempts by digest and fence board writes before root-content erasure.
- Add HTTP/OpenAPI, Python sync/async and typed Node client support, a local no-model
  peer demo, and concurrency, recovery, erasure and failure-injection checks. The alpha
  limit is 256 tasks/1 MiB per board; completion evidence is worker-reported.

### Shared business guarantees
- Reposition ContextOS around numeric business-resource limits shared by independent
  agent runs. Research records current alternatives and the differentiation hypothesis.
- Add opt-in `[[guarantees]]`, protected resource exposure and stable definition pins;
  reserve and activate exact attempts before dispatch, retain unknown/partial
  exposure, seal definitive observations and audit contradictory/stale refusals.
- Add conservative settlement recovery, current-generation reconciliation after
  terminal runs, and `audit:read` guarantee/exposure inspection endpoints with OpenAPI.
- Add a synthetic multi-agent example and regression coverage for cross-replica
  contention, dispatch/recovery races and store/audit interruptions. Static ceilings,
  1,024 receipts per resource and orphaned active-dispatch recovery limits are explicit.

### Public release preparation
- Align local, CI and container builds on Rust 1.99.1; refresh JSON Schema and Node
  native binding dependencies with offline-validation and marshalling regressions.
- Pin the legacy compiler's ICU comparator to 2.3.1 and test its persisted Unicode
  hashes. ICU 2.4 changes key ordering and requires a versioned encoding migration.
- Refresh the Tower UI, conformance tooling and JavaScript framework integrations;
  build the container's static UI with Node 26.12.1.
- Update the workflow actions, validate artifact upload/download on pull requests,
  and select binary archives and SBOMs explicitly for release publication.
- Include the pinned, attributed TypeScript reference and synthetic fixtures so
  contributors can regenerate conformance vectors without a private repository.
- The commit gate checks each example's exit status before accepting its success
  message; regression tests cover failing examples and output after the message.
- Release archives and the container carry the project's licenses, attribution and
  trademark notices, plus reproducible Rust and Tower dependency license texts.
- Alpha setup, support, contribution and private reporting guidance is explicit.
- Release archives are self-contained: `ctx`, `contextosd` and `towerd` in `bin/`, the
  Tower UI in `tower/dist`, the Python HTTP client, the runnable examples and the docs
  (`scripts/package-release.sh`). Examples use `bin/` (or `CONTEXTOS_BIN`) before
  building with cargo, so they run with Python, Bash and curl alone; the release
  workflow runs the shared-guarantees demo from each unpacked archive.

### Tower: the governance plane
- `towerd` governs an organisation's agents across ContextOS runtimes: it reads each
  runtime tenant with a read-only key, verifies every audit entry before using it, and
  maintains the agent inventory (with owner declarations), each agent's authority graph
  and the control profiles it requires, findings with fixes, organisation guardrails
  (JsonLogic over agent facts), time-boxed waivers, risk reviews with drift detection,
  anomalies against each agent's own baseline, and a fleet-wide kill switch. Roles
  (viewer, owner, risk, operator, admin) with separation of duties; every decision in a
  signed journal verifiable with `ctx audit-verify`.
- Optional intelligence with Claude: Ask Tower (read-only tools, checked citations),
  guardrail drafting checked against the inventory, intake review drafts, anomaly
  briefs and run explanations. Advisory only; every use is journalled.
- The Tower UI (`tower/`), served by `towerd`; `examples/tower`.
- Developer documentation in `docs/tower/`: concepts, architecture and flow diagrams, the
  governance model, intelligence, API, security, a step-by-step build guide and operations.
- Runtime: a `run_admitted` audit entry attributes each run to its agent, pack,
  contract, required controls, surfaced capabilities and release references;
  `GET /v1/deployment`, `GET /v1/packs`, and `head` on audit pages.
- Configuration review: a `config` scope (never with `admit` or `dispatch`),
  `GET /v1/config` and `POST /v1/config/validate`, which classifies every effective
  change as tightening, loosening or neutral for CI. Production refuses the published
  development keys.

### Licensing
- Code is licensed under Apache-2.0 and documentation prose under CC BY 4.0; the
  name and logo are covered by a separate trademark policy (`TRADEMARKS.md`).

### Decision kernel
- Context Pack compiler, ActionRisk evaluation, profile negotiation, authority and
  delegation validation, policy composition, approvals and authorization, execution
  boundary, data flow, memory lifecycle, run lifecycle and resume, operation and budget
  ledgers, and conformance assessment, matching the spec's reference on generated
  parity vectors.
- RFC 8785 canonical JSON and domain-separated digests; bounded JsonLogic with
  `json-logic-js` semantics and fail-visible errors.
- Verified properties: a catalog of the rules the runtime's safety rests on
  (`docs/verification/PROPERTIES.md`), each with its source, level of rigor and check.
  New property suites check scope narrowing, policy composition, budget conservation
  and task-authorization amendments on generated inputs, and the run lifecycle
  exhaustively; the gate fails when the catalog and the checks drift apart.
- Security: a task-authorization amendment that added an `amount_ceiling` to a scope
  without one was classified as narrowing, so a run's own executor could permit
  amounts the principal had not authorized. It is now a widening. Found by property
  AUTH-1, which also showed the specification's delegation rule and grant-scope check
  disagree on a missing ceiling (proposal spec-0004; grant chains are unaffected).
- Properties of the operation ledger (no new attempt after an applied effect or under
  conflicting evidence, at most one attempt in flight, applied stays applied) over
  random histories with late facts, and of canonical JSON (an independent RFC 8785
  encoder, fixed point, shortest round-trip numbers). Each guard they rest on was
  mutation-tested.
- The kernel follows specification revision `7e2462f`: a child grant scope that adds
  an `amount_ceiling` its parent lacks is `delegation_scope_expanded` (spec-0004).
  New reference vectors cover adding, dropping and omitting a ceiling.

### Runtime
- Crash recovery: a crash between an operation's claim and its provider call no longer
  strands the operation. Outside shared guarantees, a claimed attempt without facts
  could not be reconciled, and retries were refused as `operation_in_flight` for good.
  Reconciliation now treats it as unresolved. Each attempt has a dispatch gate, opened
  immediately before the provider call; recording the attempt as not applied closes
  it first, so a stranded dispatch that resumes sends nothing (`dispatch_aborted`) and
  releases its holds. Once the gate opened, the assertion is refused (`dispatch_active`).
  One more store write per dispatch. Found by exploring every single-crash point of a
  dispatch (properties DISPATCH-1..7).
- Crash recovery: a reconciliation that crashed after recording its fact is completed
  by the next reconciliation of the operation, which settles the held budget
  reservation, returns task-limit charges and clears the run's outstanding-effect entry
  (`reconciliation_completed`), auditing the completion with `source: "recovery"`.
  Before, the retry saw a settled operation and changed nothing, so the reservation
  stayed held and the run could not complete. An effect reconciled as not applied now
  also returns its task-limit charge, as a dispatch reported not applied already did.
  Found by exploring every single-crash point of a reconciliation (RECONCILE-1..4).
- Crash recovery: a crashed dispatch no longer leaves budget held. A crash between the
  budget reservation and the operation claim left the reservation open for good; a
  retry now reclaims it once its own claim succeeds, after closing the stranded
  attempt's dispatch gate so that attempt can never send. A crash after the provider's
  answer was recorded left the reservation, the shared exposure and the task-limit
  charge unsettled; the next dispatch of the operation now settles them. Reservation
  ids name their operation (`reservation:<operation tag>:<attempt_id>`); the earlier
  `reservation:<attempt_id>` form is still recognized. Shared-guarantee dispatches now
  open a dispatch gate too (one more store write for them). Found by checking release,
  not only conservation, at every crash point of a dispatch (DISPATCH-8, DISPATCH-9).
- Crash recovery: an attempt that reaches a closed dispatch gate (its reservation was
  reclaimed, or an operator recorded it never sent) now records itself
  `not_dispatched`. Before, it sent nothing but stayed claimed, so the operation was
  refused as `operation_in_flight` until an operator resolved it (DISPATCH-10).
- Crash recovery: a retry whose claim is refused (for example `retry_not_due`) now also
  returns reservations a crashed attempt of the operation left before its claim,
  skipping any attempt the operation ledger records. Before, only a successful claim
  reclaimed them, so an operation that was never claimed again kept the reservation
  and its run was refused completion as `effects_in_flight`. Found by exploring every
  pair of crash points of a dispatch and its retry (DISPATCH-12, 1,074 pairs).
- Tests: concurrent dispatches of one run, racing for one budget, one task's limits
  and one shared guarantee, across 48 seeded interleavings (DISPATCH-11).
- Contract hardening (spec H01–H03): HTTP 202/206/207 leave the effect unknown;
  provider idempotency keys are `ctxos:v1:<sha256>` over tenant, run and operation,
  persisted and reused on retry; MCP adapters may select the lossless
  `result_projection = "mcp_result_v1"` (`flat` stays the default).
- Compare-and-swap document stores and an append-only log (in-memory and PostgreSQL).
- Ed25519-signed, hash-chained audit with DecisionRecords and replay packets; group
  commit for parallel appends.
- Governed Tool Gateway: surface, bind, authorize, redeem approvals, reserve budget,
  claim the operation, dispatch, observe, settle and audit, failing closed throughout.
- Reconciliation of unknown effects by provider query (MCP `tasks/get`) or evidenced
  operator assertion.
- DecisionRecords over HTTP with lineage verified against the run's ledgers, the
  evidence gate enforced, signing into the audit chain and replay packets; per-run
  evidence bundles and paged audit export.
- Run completion, failure and cancellation through the kernel lifecycle: completion
  requires resolved effects and settled children; cancellation fences the executor,
  cancels and settles children and acknowledges once dispatch has stopped.
- Executor ownership and failover: runs start through the kernel lifecycle, effectful
  requests present the executor generation, and takeover fences the previous executor.
- Delegated child runs: narrowed tool surface, sub-budgets reserved from the parent,
  gateway-attested run links for kernel authority checks, and close that locks the
  child's remaining capacity before settling into the parent.
- Continuation of MCP tools that answer `input_required`, bound to the same action.
- MCP `2026-07-28` (stateless) and HTTP adapters with pinned HTTPS endpoints, no
  redirects and brokered credentials; remote authority, constraint and approval
  providers.
- Accepted HTTP jobs can be reconciled by provider query when the manifest declares
  `recovery.completion` (status endpoint, state pointer, confirmed/partial/not-applied
  states); unlisted states, missing jobs and failed lookups stay unknown. HTTP tool
  names `.` and `..` are no longer dispatched.
- Task authorization: a run may be admitted with what its principal asked for
  (`task_authorization`, `AuthorityGrant` scopes bound to the root run). Every effect
  must fall inside it, checked on the actual binding; outside, the action is denied
  or (`out_of_scope = "ask"`) waits for an exact approval first. Decisions,
  approvals and attestations bind its pinned reference, delegations inherit it, and
  `[guards] require_task_authorization` refuses effectful runs without one. The
  kernel exposes `scope_mismatch` and `valid_authority_scope`; the Python and Node
  clients add builders.
- Task corrections mid-run: `PUT /v1/runs/{run_id}/task-authorization` replaces the
  run's own task authorization under a revision fence. The executor may narrow it;
  widening needs the new `authorize` scope (refused alongside `admit`/`dispatch`),
  the principal's `confirmation_ref` and the same issuer. Every later action digest
  changes, so earlier approvals and claims cannot be redeemed; amendments are audited
  (`task_authorization_amended`) and counted
  (`contextos_task_authorization_amendments_total`). Clients add
  `amend_task_authorization`/`amendTaskAuthorization`.
- Task limits: a task authorization may bound the task as a whole (`limits`:
  `max_effects`, `amount_total`), counted across the issuing run and its delegated
  runs. Each effect is charged with compare-and-swap after its operation is claimed
  and before dispatch, so parallel effects cannot together exceed a limit; a charge
  is returned only when the provider definitively did not apply the effect. An
  effect past a limit is outside the task (`task_scope_extent`). Raising or dropping
  a limit widens the authorization. Clients take `max_effects`/`amount_total`
  (`maxEffects`/`amountTotal`).

### Server and tools
- `contextosd`: compile, contract negotiation, schema validation, run admission,
  governed tool calls, input continuation, reconciliation, audit verification, health,
  readiness and Prometheus metrics; API keys and OIDC JWT callers bound to one tenant;
  strict JSON ingress; overload protection (global load shedding, per-tenant rate and
  concurrent-dispatch limits); OTLP trace export with W3C trace-context propagation.
- A run cannot recall two promoted memories holding different values for one key
  (`memory_conflict`).
- Production mode refuses delegations whose `output_schema_ref` is not a registered
  `[[result_schemas]]` entry.
- Recalled memory superseded by a newer promotion or correction of its key is refused
  (`memory_superseded`).
- Tenth security review fixes: memory keys scoped by owner and namespace, taken only by
  newer claims, tombstoned on deletion; rejected children's effects hold the parent;
  decisions must name their model when a fallback is pinned.
- Model fallback is traceable: a decision names which pinned `model_profile` produced it
  (a pinned fallback), and an unpinned model is refused.
- Decisions record the model router's `routing_decision_id` in their lineage.
- Production turns on `completion_requires_scores` by default (policy 1.0, safety 0.9);
  the gate covers every applied effect and accepted children. Ninth security review fixes.
- `[guards] completion_requires_scores`: a run completes only when every effectful decision
  holds independent scores at or above the policy and safety floors.
- Production mode requires pinned `model_profile`/`evaluator_suite` release refs and a
  stated `user.role` by default (`[guards] required_release_refs`, `require_user_role`).
- Python and Node clients: `open_escalations`/`openEscalations`,
  `resolve_escalation`/`resolveEscalation`.
- Eighth security review fixes: output schemas govern every outcome's output; erasure
  cannot miss concurrent feedback; rollout waivers audited and never on feedback cases;
  delegated result checks fail closed; `ctx trajectory-gate --audit`; escalations
  reopen and are opened once.
- `ctx trajectory-gate`: compare baseline and candidate runs of the same cases by the
  capabilities used, decision outcomes, effects and tool calls; acknowledgements per case.
- `[guards] require_tool_schemas`: refuse to start with an effectful capability that lacks
  an input or output schema; a production checklist in the guide.
- Delegations: an accepted child's recorded decision outputs must conform to the schema
  its envelope names (`[[result_schemas]]`, `child_output_invalid`).
- Escalation records: an escalated call opens one per operation (audited), listed at
  `GET /v1/escalations` and resolved once by an operator; resolving grants nothing.
- Tool calls whose principal chain does not end with the run's agent, or which misstate
  the capability's approval mode, are refused (`principal_chain_mismatch`,
  `approval_mode_mismatch`); an adversarial corpus of nine attacks runs in CI.
- Metrics by capability, refusal reason, pack and decision status (bounded labels); spans
  for compile, admission, delegation, decisions, scores, memory and erasure.
  `contextos_dispatch_outcomes_total` gains a `capability` label.
- `docs/INCIDENT.md`: roles, severity matrix, containment with the kill switch, evidence
  collection, specific incidents (key compromise, failed verification, injection, data
  exposure, outages), recovery gated on feedback, and a postmortem template.
- Dispatch returns the policy's obligations with every verdict; an `escalate` verdict is a
  structured hand-off (`policy_escalation`, obligation `escalate`), not a bare block.
- Recalled memory is verified at admission against promoted, current memory state the
  run's user or agent may read
  (`memory_unverified`); production without memory governance refuses it unless
  `[guards] trust_supplied_memory`.
- Capability manifests take an `output_schema`: non-conforming tool output is withheld
  from the agent and audited, while the effect is still recorded.
- Tool results carry `risk_tags` (the action's effect and reversibility, `human_approved`
  when an approval was redeemed), `policy_decision_id`, and `metadata.instruction_treatment:
  data_only`; an injection regression test covers forged approvals in output.
- Decision lineage records the pinned model profile and evaluator suite (`release_refs`);
  `[guards] required_release_refs` makes them mandatory at admission.
- Rollouts: a candidate takes live traffic only after the server's release gate passes on
  named runs' replay cases and every open feedback case (`gate_runs`, `acknowledge`).
- Erasing a run redacts the free text of its operator feedback.
- `ctx gate --feedback`: the release gate fails while an open correction's replay case is
  missing from the corpus.
- Python and Node clients: `file_feedback`/`fileFeedback`, `open_feedback`/`openFeedback`,
  `close_feedback`/`closeFeedback`.
- Operator feedback for the improvement loop (`/v1/runs/{id}/feedback`, `/v1/feedback`):
  corrections bound to runs and decisions, replay obligations, closed only with evidence.
- KMS-held audit signing keys (`[audit.kms]`, Vault Transit protocol): one batched
  signing call per group commit, every signature verified before writing.
- Audit key rotation: `[audit] retired_keys` keeps entries signed with a previous key
  verifiable and published. `ctx audit-verify --continues` verifies only new entries
  from a trusted head.
- Independent audit verification: `GET /v1/audit/keys` publishes the signing keys and
  `ctx audit-verify` checks an exported chain offline.
- Orchestrator checkpoints (`/v1/runs/{id}/checkpoint`): fenced, optimistic on
  revision, audited by digest, read after takeover, erased with the run.
- Loop guard (`[guards] identical_tool_calls`, default 5): repeated identical tool
  calls in a run are refused with `loop_detected` and `change_approach`.
- Budgeted model calls and replans (`/v1/runs/{id}/usage/reserve|settle`): the same
  ledger as tool calls; metered usage (new `meter` scope) settles to what was
  measured, self-reported usage is charged in full.
- Staged rollout of pack versions (`/v1/rollouts`, `control` scope): sticky
  percentage routing from baseline to candidate, shadow governance diffs audited on
  live traffic, clear to roll back.
- Conformance assessment over HTTP (`POST /v1/conformance/assess`): the deployment
  supplies identity, support, registry, clock and configured trust anchors; audited.
- Time-based retention (`[retention] run_content_days`, off by default): the leader
  replica erases finished runs' personal content after the configured period.
- Erasure of a finished run's personal content (`POST /v1/runs/{id}/erase`, `control`
  scope): audited tombstones replace the replay case and compiled context.
- Cluster-wide tenant limits: replicas heartbeat into the store and each enforces its
  share of every tenant's rate, burst and dispatch cap (`contextos_replicas` gauge).
- `ctx scorecards` collects evaluator scorecards from evidence bundles into
  `ctx scorecard-gate` input. Python and TypeScript clients gain `revoke`, `restore`
  and `revocations` for operators.
- Kill switch: operators (`control` scope) revoke a tenant, pack, agent, adapter or
  capability; dispatch and admission refuse it from the next call; audited, restorable.
- Scorecard release gate (`ctx scorecard-gate`): per-scorecard policy/safety floors,
  no per-case policy/safety regression, bounded utility/latency/cost deltas; missing
  cases and measurements fail, as do underpowered comparisons.
- Measured wall clock: admissions record `admitted_at`; decisions report
  `budget_usage.wall_clock_ms` and scores report latency from it.
- Independent run scoring: evaluators with the `evaluate` scope (and neither `admit`
  nor `dispatch`) score recorded decisions; cost is measured by the runtime; scores
  are signed and kept in the evidence bundle. Unknown API-key scopes are refused.
- OpenAPI 3.1 description of the HTTP API (`openapi/contextosd.v1.json`, served at
  `GET /v1/openapi.json`), kept in step with the router by a test.
- Release gate for Context Pack changes (`ctx gate`; acknowledgements name the exact
  capabilities, gates and cases they accept): replayed cases compiled under
  baseline and candidate; unacknowledged widenings and compile regressions fail. Runs
  export their admission inputs as replay cases.
- Governed memory lifecycle: propose, promote, correct and delete decided by the
  kernel against trusted memory policy, audited, with current state per memory.
- Active execution boundary: an optional boundary controller's facts are evaluated by
  the kernel at run start, resume and every dispatch.
- Data permissions in dispatch: an optional data-governance provider supplies flow
  facts and the kernel's data-flow policy decides, bound to the exact action.
- MCP gateway mode: every run is an MCP server whose tools are its governed
  capabilities; reviewed input schemas on manifests, enforced on every call.
- TypeScript/Node HTTP client (`@contextos/kernel/client`, no dependencies, typed).
- Python HTTP client (`contextos.client`, standard library only) with typed outcomes,
  fencing handled, and a `governed_tool` decorator for agent frameworks.
- `ctx` command line; Python, Node and WebAssembly bindings over one JSON facade.

### Metered model usage
- A model request carries its run and reservation in `ContextOS-Run-Id` and
  `ContextOS-Usage-Reservation`; `metering_headers` / `meteringHeaders` produce them and
  `budgeted_model_call(..., metered=True)` leaves settlement to the metering gateway
  (settling in full only if the call fails before the gateway did).
- `examples/metering-proxy`: a reference metering gateway for OpenAI Chat Completions
  and Responses and Anthropic Messages, streamed or not, that settles each reservation
  with the reported tokens (and cost, given prices) under the `meter` scope and fails
  closed on missing or reused reservations and missing usage.

### Repeated effects
- A new operation whose effect is identical to one the run already applied, or may
  have applied, is refused with `effect_repeated` (obligation
  `reconcile_existing_operation`), whatever its idempotency key or route, so a host
  retrying under a fresh key or mixing keyed calls with derived-key MCP calls cannot
  apply an effect twice. Capabilities marked `repeatable` and `[guards]
  refuse_repeated_effects = false` opt out. The effect is claimed atomically before
  dispatch, so identical effects racing in parallel are sent once. **Behavior change:**
  identical effects under different keys in one run were previously each applied.

### Framework integrations
- Implementation guides (`docs/integrations/`) and runnable examples
  (`examples/frameworks/`) for LangGraph, the OpenAI Agents SDK (Python and
  TypeScript), Google ADK, the Claude Agent SDK, CrewAI, Pydantic AI, LlamaIndex,
  Microsoft Agent Framework, the Vercel AI SDK and Mastra. Each runs the framework's
  own agent loop with governed tools, a budget reservation around every model call and
  refusals the model can read; without a provider key it uses a scripted model.
- `ToolPaused.kind` in both clients says what a pause waits on (`approval`, `input`,
  `unknown_outcome`, `duplicate`), and `governed_tool` / `governedTool` take a
  `tool_call_id` derivation so a decision can cite the call.
- The development approval service records approval requests and grants an exact
  approval when a reviewer approves one; `examples/frameworks/run.sh <framework>
  --approval` pauses each framework example for approval, approves it through the
  framework's human-in-the-loop mechanism and redeems it with the identical call. CI
  runs every framework example in both modes.
- `contextos.aio`: the Python client for asyncio agents (`AsyncClient`, `AsyncRun`,
  async governed tools), still standard-library only. Both clients raise
  `BudgetExhausted` for a reservation the run cannot afford and have
  `budgeted_model_call` / `budgetedModelCall` to reserve and settle around one model
  call.
- MCP `tools/list` names tools as model APIs require (`[A-Za-z0-9_-]{1,64}`):
  `adp_payments.issue_refund` is listed as `adp_payments_issue_refund`, with the
  capability id in `title` and `_meta["io.contextos/capabilityId"]`; `tools/call` takes
  either name. **Behavior change:** hosts that matched listed names against capability
  ids see the new names.
- MCP `tools/call` accepts the host's call id in `_meta["io.contextos/toolCallId"]`,
  returns the call and operation ids in `_meta` on every result, and tells the model in
  the error text whether the refused call had any effect.

### Operations
- Distroless non-root image, hardened Helm chart, signed releases with provenance and
  SBOMs, cargo-deny policy, property fuzzing, threat model, benchmarks.

- Budget-ledger compaction (ADR-0003): settled reservations move to chained archives
  with unchanged counters, so runs are no longer limited to about 64 effects and
  per-effect cost stays flat.

### Known limits
- At most 64 reservations can be open at once in one run.
