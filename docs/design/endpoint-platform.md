# Endpoint platform plan

Where the coding-agent endpoint stands after the review of v0.1.0-alpha.26, and the
order in which it grows into endpoint security, the execution gateway and Tower
working as one platform. Each milestone has a completion gate made of working code,
tests and a documented guarantee; a milestone without its gate is not done.

The design rules for every phase:

- One security model. The endpoint reuses the execution contract's semantics
  (identity, delegation, authority, approval, obligation, claim, outcome, recovery,
  audit) rather than inventing a parallel one.
- The deterministic decision never depends on a model. An evaluator may only make a
  decision stricter; it cannot create authority, lift a prohibition or resolve an
  unknown outcome.
- No claim of enforcement on a route ContextOS does not intercept. Posture reports
  what was verified, and unverified is never counted as passed.
- Observed facts, authenticated assertions, inferred facts and unresolved facts stay
  distinct in every record.

## Status vocabulary

`IMPLEMENTED_AND_VERIFIED` (code and executable tests), `IMPLEMENTED_BUT_PARTIALLY_VERIFIED`,
`EXPERIMENTAL`, `DESIGNED_BUT_NOT_IMPLEMENTED`, `MISSING`, `UNSUPPORTED_BY_UPSTREAM`.
Test results are reported as `PASSED`, `FAILED`, `SKIPPED` or `UNVERIFIED`; a skipped
or unavailable test is never reported as a pass.

## Capability inventory (endpoint)

| Capability | Where | Contract | Entry point | Evidence | Status | Known limitation |
|---|---|---|---|---|---|---|
| Action observation and shell analysis | `contextos-endpoint` `observe`, `analyze/`, `shell/` | `ActionObservation` (action and resolution digests) | `ctx endpoint hook claude-code`, `check` | `analyze/tests.rs`, `shell/tests.rs`, `route_tests.rs`, fuzz target `shell_analysis` | IMPLEMENTED_AND_VERIFIED | Opaque code (scripts, build tools) is unresolved unless confined |
| Deterministic decision | `decide`, `policy` | Policy TOML; `Decision` with reasons | hook, executor dispatch | `engine_tests.rs` (harmful and benign pairs) | IMPLEMENTED_AND_VERIFIED | Rules are per operation kind; no organization hierarchy yet |
| Typed obligations | `obligation` | `contextos.endpoint.obligation.v1` | every decision with `ask` | `obligation::tests`, `grant_tests.rs` | IMPLEMENTED_AND_VERIFIED | Break-glass and evidence verification have no issuing workflow yet |
| Approvals bound to reviews and sessions | `approval`, `approver` | `contextos.endpoint.approval.v1` (Ed25519 signed when approvers are listed) | `ctx endpoint approve`, `revoke` | `approval::tests`, `grant_tests.rs` | IMPLEMENTED_AND_VERIFIED | Approver keys are local passphrase-encrypted files |
| Execution grants | `grant`, `issue`, `dispatch` | `contextos.endpoint.execution_grant.v1` | `ctx endpoint exec --ticket` | `grant_tests.rs`, `dispatch_tests.rs` | IMPLEMENTED_AND_VERIFIED | Grant verification trusts the state directory's revocation and redemption markers |
| Operation ledger and recovery | `ledger`, `engine`, `dispatch` | `contextos.endpoint.operation.v1`; holds; `contextos.endpoint.reconciliation.v1` | hook, executor, `ctx endpoint holds`, `recover`, `reconcile` | `ledger::tests`, `recovery_tests.rs` | IMPLEMENTED_AND_VERIFIED | Sweeps run on activity, and on a timer when the service runs; a dispatch whose executor is gone is held before its deadline; not exactly-once for arbitrary shell |
| Controlled execution and confinement | `executor`, `confine` | Ticket | `ctx endpoint exec` | `executor` tests, Linux bubblewrap tests (Docker) | IMPLEMENTED_AND_VERIFIED on macOS sandbox and Linux bubblewrap | Confines what the executor starts, not the agent process |
| Secret detection and redaction | `secrets` | Detector catalog | hook pre and post | `secrets` tests, scenarios | IMPLEMENTED_BUT_PARTIALLY_VERIFIED | Pattern detectors; no classification beyond credentials and sensitive files |
| Contextual evaluator | `evaluator` | Trusted action-monitor answer | `[evaluator]` command or HTTPS | `evaluator` tests | IMPLEMENTED_BUT_PARTIALLY_VERIFIED | No recorded-response provider, circuit breaker or model pinning |
| MCP configuration pinning | `mcp` | Pins file | `ctx endpoint mcp pin` | `mcp_configuration_drift_quarantines_the_server` | IMPLEMENTED_AND_VERIFIED | Launch configuration only; tool definitions need the gateway's MCP proxy |
| Signed policy bundles | `bundle` | Ed25519 bundle | `ctx endpoint policy` | `bundles_verify_only_unchanged_under_a_trusted_key` | IMPLEMENTED_AND_VERIFIED | Single scope; no rollout rings |
| Protection posture | `posture`, `coverage`, ctx `endpoint_posture` | `contextos.endpoint.posture.v1` | `ctx endpoint status`, `verify` | `posture::tests`, `coverage::tests` | IMPLEMENTED_AND_VERIFIED | Agent discovery is a `PATH` scan |
| Verification evidence (synthetic and live) | `verification`, ctx `endpoint_verify` | `contextos.endpoint.verification.v1` ([ADR-0011](../adr/0011-continuous-health-and-verification-evidence.md)) | `ctx endpoint verify [--live]` | `verification_tests.rs`, `scripts/endpoint-live-verify.sh` (scripted agent) | IMPLEMENTED_BUT_PARTIALLY_VERIFIED | Live verification against Claude Code itself not run in CI (needs an account); agent version and settings are read by the developer's account |
| Continuous health | `health`, `service::monitor` | `contextos.endpoint.health.v1` | service timer, `health` verb, `ctx endpoint status`, fleet report `health_failed` | `health_tests.rs`, `protected_tests.rs`, `towerd/tests/endpoints.rs` | IMPLEMENTED_AND_VERIFIED | Lease liveness is a process id (a reused id delays the hold to the deadline); journals checked are the 200 most recent |
| Fleet enrollment and reports | `fleet`, towerd `ops/endpoints_view` | Signed, numbered reports | `ctx endpoint enroll`, `report`; Tower `/api/endpoints` | `towerd/tests/endpoints.rs`, `examples/coding-agent/fleet.py` | IMPLEMENTED_AND_VERIFIED | Reports carry status, not each check |
| Fleet activity | `activity`, ctx `endpoint_activity`, towerd `ops/activity`, `ops/activity_query` | `contextos.endpoint.activity.v1` signed batches; `[telemetry] activity` | `ctx endpoint report`; Tower `/api/endpoints/activity`, `/api/endpoints/usage` | `activity::tests`, `towerd/tests/activity.rs`, `examples/coding-agent/fleet.py` | IMPLEMENTED_AND_VERIFIED | At least once; the device's own account of its agent; no SIEM export of activity yet |
| Drift, repair and health events | `drift`, ctx `endpoint_fleet`, towerd `ops/endpoint_events` | Report `repairs`; `[fleet] repair_hooks`; journal `tower:endpoint-events` | `ctx endpoint report`; Tower `/api/endpoints/events`; console device and fleet pages | `drift::tests`, `endpoint_events::tests`, `examples/coding-agent/fleet.py` | IMPLEMENTED_AND_VERIFIED | Drift is seen at report time; repair covers user-scope hooks only; managed hooks are reported, not rewritten |
| Workaround detection | `workaround`, `analyze/inject` (hook-manager switches) | Journal `workaround` events with signals | `ctx endpoint hook *`; Tower activity and usage (`workarounds`) | `workaround::tests`, `analyze::tests::git_commands_that_discard_work_or_skip_hooks` | IMPLEMENTED_AND_VERIFIED | Heuristic signals over fifteen minutes; evidence only, decisions unchanged |
| Coding-agent risk findings | towerd `ops/endpoint_findings`, `ops/endpoint_findings_rules`, `intel::jobs::explain_endpoint_finding` | Findings per device, session and category; journal `endpoint_finding_*` | Tower `/api/endpoints/findings`; console Findings pages | `endpoint_findings_rules::tests`, `towerd/tests/activity.rs`, `a_finding_explanation_is_a_draft_over_the_finding_as_data` | IMPLEMENTED_AND_VERIFIED | Categories from reason codes; evidence capped at 50 events; previews only with `[telemetry] activity = "redacted"`; the analysis is a draft |
| Policy suggestions | towerd `ops/endpoint_suggestions` | Suggestions with evidence from notable activity | Tower `/api/endpoints/suggestions`; console Suggestions page | `endpoint_suggestions::tests`, `towerd/tests/activity.rs` | IMPLEMENTED_AND_VERIFIED | Counts reason codes, not outcomes: whether asks were approved is not yet known to Tower; reads at most 20,000 events |
| Scanner findings | ctx `scan_*` | SARIF 2.1.0, findings ledger | `ctx scan-findings` | ctx scan tests | IMPLEMENTED_AND_VERIFIED | Import only; no scanner orchestration |
| Persistent endpoint service, local IPC | `contextos-endpoint` `service/` | Protocol v1 ([ADR-0009](../adr/0009-endpoint-service.md)) | `ctx endpoint serve`, `service`; hooks as clients | `service::tests` (parity, roles, replay, limits, restart, concurrency), `service_wire` fuzz target, `scripts/endpoint-crossuser.sh` (Linux) | IMPLEMENTED_BUT_PARTIALLY_VERIFIED | The hook is still the `ctx` process; administering the trusted files is done as the service's user directly; no Windows transport |
| Protected endpoint state | `service::state`, `operator`, `service::verbs`, `store` | [ADR-0010](../adr/0010-protected-endpoint-state.md) | `ctx endpoint serve` under `managed`; executor and operator commands through the service | `protected_tests.rs`, `migration_tests.rs`, `scripts/endpoint-crossuser.sh` (Linux, across real users) | IMPLEMENTED_BUT_PARTIALLY_VERIFIED | Cross-user checks on Linux only (macOS single-user); not protected from root or the service's user; `individual` state stays the developer's |
| Managed installation (services, pin, signed upgrades, MDM) | `system`, `system_files`, ctx `endpoint_system` | `contextos.endpoint.system.v1`, `contextos.endpoint.package-signature.v1`, `contextos.endpoint.install.v1` ([ADR-0012](../adr/0012-managed-installation.md)) | `ctx endpoint system install`, `upgrade`, `rollback`, `check`, `uninstall`, `sign-package` | `system_tests.rs`, `system_files_tests.rs`, `scripts/endpoint-managed-install.sh` (Linux, real users), `scripts/endpoint-managed-systemd.sh` (systemd in a container) | IMPLEMENTED_BUT_PARTIALLY_VERIFIED | launchd operation not exercised (a macOS LaunchDaemon needs an administrator); no MDM product tested; packages are the `ctx` executable signed by the organization, not the project's Sigstore bundles |
| Codex and Cursor integrations | `agents`, `agent_coverage`, ctx `endpoint_agents` | Each agent's hook format ([guide](../integrations/codex-and-cursor.md)) | `ctx endpoint install codex\|cursor`, `hook codex\|cursor` | `agents_tests.rs`, `agent_coverage::tests`, service `the_service_answers_codex_and_cursor_in_their_own_format`, `examples/coding-agent/fleet.py` | IMPLEMENTED_BUT_PARTIALLY_VERIFIED | Fixtures from published formats; no live run in CI; both agents fail open on hook errors; Cursor edits seen only afterwards |
| Other agents (Gemini CLI, aider, …) | `coverage` | — | — | — | MISSING (reported as `unsupported`) | Integration contracts not yet assessed |

## Capability inventory (platform)

| Capability | Where | Status | What the endpoint plan reuses or lacks |
|---|---|---|---|
| Deterministic kernel, approvals with binding and redemption, operation ledger | `contextos-kernel` (`authorization`, `operation_ledger`) | IMPLEMENTED_AND_VERIFIED (reference vectors, properties) | The endpoint's obligations, grants and ledger follow the same lifecycle on local files; P1.1 moves them onto the kernel's records |
| Outcome recovery, reconciliation, compensation, fencing | `contextos-gateway` (`reconcile`, `outcomes`, `outcome_sweep`, `outcome_fence`, `compensation`) | IMPLEMENTED_AND_VERIFIED | The model for endpoint holds; compensation is not offered for shell commands |
| Policy (JsonLogic, partial evaluation) and signed packs | `contextos-policy`, `contextos-audit::pack_signature` | IMPLEMENTED_AND_VERIFIED | Endpoint policy is a separate TOML document; hierarchy and rollout rings missing in both |
| MCP proxy with tool-definition pinning and quarantine | `contextosd` MCP, `gateway::upstream_drift` | IMPLEMENTED_AND_VERIFIED | The endpoint pins launch configuration only; tool definitions need this proxy |
| Trusted action monitor port | `gateway::action_monitor` | IMPLEMENTED_AND_VERIFIED (port only, no model) | Same answer shape as the endpoint evaluator |
| Credentials | `contextosd` runtime (environment variables), `adapters::oauth` | IMPLEMENTED_BUT_PARTIALLY_VERIFIED | No secret-manager integration: a `CredentialBroker` is MISSING |
| Store | `contextos-store` (memory, PostgreSQL, CAS) | IMPLEMENTED_AND_VERIFIED (memory) / PARTIALLY (PostgreSQL suite needs a database) | No embedded store suited to a laptop service |
| Audit chain and SIEM sinks (Splunk HEC, Datadog, Elasticsearch bulk) | `contextos-audit`, `contextosd::audit_sinks` | IMPLEMENTED_AND_VERIFIED | Endpoint journals are separate hash chains; telemetry export (P1.5) should reuse these sinks |
| Identity: API keys, OIDC, Keycloak organizations, actor chains, SPIFFE | `contextosd` auth modules | IMPLEMENTED_AND_VERIFIED | One tenant per caller; no organization hierarchy |
| Delegation with authority narrowing; peer coordination | `gateway::delegation`, `coordination` | IMPLEMENTED_AND_VERIFIED | Coding-agent subagents are observed through the hook only |
| Tower: guardrails, fleet and endpoints, cases, compliance, approvals, kill switches | `towerd`, `tower/` | IMPLEMENTED_AND_VERIFIED (backend) / PARTIALLY (frontend: logic tests only) | Roles are coarse (`viewer`, `owner`, `risk`, `operator`, `admin`); no separation of duties for policy publication |
| SDKs and framework integrations | `bindings/`, `contextos-py`, `contextos-node`, `contextos-wasm`, `integrations/` | IMPLEMENTED_AND_VERIFIED (clients) / EXPERIMENTAL (most framework examples) | — |
| Release: signed images, provenance attestations, SBOM, Helm, upgrade check | `.github/workflows`, `deploy/` | IMPLEMENTED_AND_VERIFIED | Endpoint installation is `ctx endpoint system` (ADR-0012); no OS packages or MDM profiles are published |
| Benchmarks | kernel and gateway criterion benches, `docs/PERFORMANCE.md` | IMPLEMENTED_BUT_PARTIALLY_VERIFIED | No CI performance gate; no endpoint benchmark until this plan |

## Agent integration matrix

What each integration can do, as verified, not as hoped. `—` means not supported.

| Agent | Observe | Block | Rewrite | Redact output | Controlled execution | Verify after | Reconcile | Central audit | Evidence |
|---|---|---|---|---|---|---|---|---|---|
| Claude Code (2.1.295+, tested 2.1.337) | all tools, prompts, session start, failures | yes, fail-closed with `onFailure: block` | yes (`updatedInput`) | yes (PostToolUse) | shell via executor | outcome events | holds | fleet reports | hook tests, `live_claude.py` (opt-in) |
| Claude Code before 2.1.295 | same | fails open on hook timeout | yes | yes | yes | yes | yes | yes | `posture` reports `partially_protected` |
| Codex (hooks) | tool calls (`Bash`, `apply_patch`, MCP, local tools), prompts, session start | deny only; fails open on hook error or timeout | `updatedInput` with allow | result withheld | shell via executor | outcome events | holds | fleet reports and activity | `agents_tests.rs`, `fleet.py` |
| Cursor (hooks) | shell, MCP, file reads before; file edits after; prompts | deny with exit status 2; fails open otherwise | — | — | — | shell and MCP outcomes | holds | fleet reports and activity | `agents_tests.rs`, `fleet.py` |
| Gemini CLI, others | — | — | — | — | — | — | — | — | found on `PATH`, reported `unsupported` |

Each new integration enters this table only with captured-event fixtures, synthetic
compatibility tests, an opt-in live test against a pinned version, and its failure and
timeout behaviour verified. Agents differ in what their hooks allow; the table says so
per column rather than claiming equivalence.

## Roadmap

### P0: authority and recovery at dispatch (done)

[ADR 0007](../adr/0007-endpoint-authority-at-dispatch.md). Gate: the four review
probes reproduced as failing tests on alpha.26 and passing after the fix; threat
model rows T82, T86, T87, T88; full repository checks green.

### P1.1: persistent endpoint service

`contextos-endpointd`: one process per user (and, for managed deployments, a system
service under its own identity) that holds the policy, session context, the operation
ledger, the evaluator's lifecycle and telemetry. Hooks become thin clients over a
Unix domain socket: the socket is owned by the service identity with mode 0600 (or a
group the user belongs to), callers are authenticated by peer credentials
(`SO_PEERCRED` on Linux, `getpeereid` on macOS), messages are length-prefixed and
size-bounded, and administrative operations (approve, reconcile, revoke, policy) are
separate verbs available only to callers the service authorizes. When the service is
unreachable the hook falls back to the in-process decision of today (individual
profile) or denies (managed and high-assurance profiles). The ledger sweep runs on a
timer. Gate: decision parity between in-process and service paths on the existing
test corpus; IPC fuzzing; latency report; service-down behaviour tests per profile.

Progress: the service, its protocol, per-verb roles, profile-dependent fallback, the
timed sweep and policy reload are implemented ([ADR-0009](../adr/0009-endpoint-service.md)),
and the executor and the operator commands are its clients (P1.2). Remaining: a
smaller hook binary, service units (P1.3).

### P1.2: protected state and deployment profiles

Separate the agent-writable workspace from trusted state (policy and trust anchors,
grants and redemption markers, the ledger, device keys, telemetry spool), owned by the
service identity so that an unconfined agent running as the developer cannot write
it. The policy's `profile` already exists
([ADR-0008](../adr/0008-operation-attempts-and-resource-identity.md)): today it only
decides whether an unanswered permission prompt is held. Profiles: **individual** (today's layout), **managed** (service-owned state, signed
policy required, verified fail-closed integration, fleet reporting), **high-assurance**
(confined agent execution, brokered credentials, mandatory ledger, no silent fallback
to unconfined execution). The threat model gains rows for an ordinary user, an
administrator and a compromised agent process; protection against a hostile local
administrator is not claimed. Gate: tests that a process running as the developer
cannot alter trusted state under the managed profile on macOS and Linux.

Progress (protected state): under `managed` and `high_assurance` the service owns the
state and refuses unprotected state; writes are durable; unreadable state fails
closed; the executor and operator commands go through role-checked verbs; a user
who also runs agents must sign what grants authority; the storage evaluation keeps
the file store ([ADR-0010](../adr/0010-protected-endpoint-state.md)). Threat model
T99–T103. Gate status: PASSED on Linux across real users
(`scripts/endpoint-crossuser.sh`); macOS UNVERIFIED across users (single-user tests
only).

Progress (profiles): each profile is a list of guarantees, evaluated in
`ctx endpoint status`, the service's health and fleet reports as passed, failed or
unverified; the required ones not kept are named there and in Tower
(`guarantees_degraded`). Enforced: an invalid policy, unprotected state and a missing
service fail closed under the profiles that require them, and a `high_assurance`
policy that cannot confine commands denies all but reads instead of running them
unconfined. Reported: signed policy, enrollment, verified integration, durable claims,
restricted filesystem and network, brokered credentials, verified boundary.
`controlled_upgrades` stays unverified until P1.3. T104. Remaining: confining the agent
process itself (today the executor confines what it starts).

Progress (continuous recovery and health,
[ADR-0011](../adr/0011-continuous-health-and-verification-evidence.md)): the service's
timer sweeps, holds a dispatch whose executor no longer holds its lease (gone, or the
service restarted) without waiting for the deadline, and runs the health checks:
recovery, abandoned claims, leases and fencing, pending holds, policy freshness,
integration evidence, state integrity (trusted files, ledger, journals against their
session's head) and connectivity to Tower. `ctx endpoint status` shows them (running
them itself when no service does); fleet reports carry the failed ones and Tower
raises `health_failed`. Verification evidence is recorded by the decider and bound to
the agent version, hook settings, policy and decider version; a change makes it stale
(unverified). A synthetic hook probe and a live agent verification are separate
records, and `verified_integration` needs the live one. T105, T106.

### P1.3: packaging

macOS (Apple Silicon) package with a launchd service and a configuration profile for
MDM; Linux x86_64 and ARM64 packages with a systemd unit; non-interactive enrollment;
uninstall; signed updates with rollback and configuration preservation; version
compatibility checks between endpoint and Tower (the posture names changed in this
release are the first such break). Windows: architecture and compatibility plan only
until it can be tested. Gate: install, upgrade, rollback and uninstall tests in CI on
each platform.

### P1.4: integration framework and second agent

Progress: Codex and Cursor integrations are implemented against their published hook
formats, decided by the shared engine and reported per agent
([guide](../integrations/codex-and-cursor.md)). Remaining: an opt-in live test
against a pinned version of each, and the generated capability matrix.

Extract a normalized integration contract from the Claude Code integration (session
start and end, intent, pre and post tool events, failures and interrupts, subagents,
MCP calls, decisions, rewrite and redaction capabilities, outcome correlation), with
the capability matrix generated from it. Add Codex next, against its current official
hook contract, then Cursor. Gate per agent as in the matrix above.

### P1.5: Tower posture and endpoint telemetry

Progress: activity export is implemented. Journal entries (sessions, prompts, tool
calls with verdict and status, outcomes, holds) go to Tower in signed, numbered
batches after each report, filtered by `[telemetry] activity`; Tower keeps signed
fleet, device and notable journals and daily rollups. Remaining: every posture check
in reports, the full event vocabulary (dispatched, reconciled), SIEM sinks.

Reports carry every posture check, not just the status, so Tower can answer which
controls were verified on which devices; coverage is never inferred for devices that
never enrolled. A versioned `EndpointSecurityEvent` (proposed, evaluated, permitted,
rewritten, blocked, dispatched, completed, failed, outcome unknown, reconciled; shadow
decisions marked as hypothetical) with a local durable queue, signed batches,
sequence and replay checks, acknowledged delivery with backoff, privacy filtering and
the existing SIEM sinks. Gate: delivery and replay tests; no secret in any exported
field (corpus test).

### P2 and P3

Deeper data classification and flow tracking; the evaluator contract with pluggable
providers (deterministic, local, enterprise-hosted, recorded responses), a benchmark
corpus reporting harmful-action recall, first-harm prevention, false-positive and
false-hard-block rates, safe-task completion and latency separately; operator-approved
agent discovery into an `AgentInventory`; MCP, skill and plugin inventory with a
review lifecycle; a `CredentialBroker` interface over enterprise secret managers;
shared semantics with the gateway for custom and multi-agent workloads (authority
narrowing on delegation); reference architectures for browser agents and remote
environments before any enforcement claim there; and a governed remediation lifecycle
on top of `ctx scan-findings`. Each starts with a design note and a gate in this
document before code.

## Measurements

Hook latency is measured end to end (process start, observation, decision, ledger,
journal) with `ctx endpoint hook claude-code` over a synthetic repository; results
are reported in the release notes with the hardware and workload used. Targets to
validate: deterministic local decisions under 50 ms at p95, no network call on an
ordinary decision.

2026-12-06, Apple M4 Pro (14 CPUs), macOS, release build, 200 calls per scenario on a
synthetic repository, decided by the hook in its own process and through the service:

| Scenario | In process p50 / p95 / p99 | Through the service p50 / p95 / p99 |
| --- | --- | --- |
| read-only shell (`ls`) | 17.1 / 19.4 / 21.7 ms | 15.2 / 17.2 / 18.7 ms |
| destructive, denied (`rm -rf ~/`) | 17.2 / 20.1 / 20.8 ms | 15.5 / 17.6 / 18.3 ms |
| consequential, claim and settle (`kubectl apply`) | 17.5 / 19.8 / 21.5 ms | 15.8 / 18.5 / 21.4 ms |

The hook's own CPU fell from 8.1 to 5.0 ms per call; the service used about 1.8 ms of
CPU per call and grew from 8.9 to 13 MiB resident over 800 calls. A request over the
socket alone takes 0.1 ms (p99 0.2 ms); starting the `ctx` process takes 11.3 ms, most
of what remains.
