# ContextOS runtime — delivery plan

Goal: a production-grade, open-source implementation of the ContextOS spec (contextosai.com) that teams can embed in-process or run as a gateway, with deterministic, replayable governance on every agent effect.

Source of truth: the published schemas (`schemas/`) and normative docs in the spec repo. The TS module `src/lib/contextos/` in the spec repo is the conformance oracle; it is not copied, it is reproduced and checked with golden vectors.

Stack and rationale: [ADR-0001](adr/0001-language-and-stack.md).

## Architecture

```
            ┌──────────────── agent frameworks (LangGraph, OpenAI Agents, ADK, Claude Agent SDK, …)
            │  in-process: contextos-py / contextos-node / contextos-wasm
            │  remote:     HTTP/JSON (contextosd; gRPC deferred)
            ▼
┌──────────────────────────── contextosd (control plane + Tool Gateway) ────────────────────────────┐
│ admission: negotiate profiles ─ authenticate principal ─ compile Context Pack                     │
│ per effect: bind action (RFC 8785) ─ authorize (authority ∧ policy ∧ constraints ∧ approval)      │
│             ─ boundary readiness ─ data-flow check ─ reserve budget ─ claim operation (fenced)    │
│             ─ dispatch via adapter (MCP / OpenAPI / A2A / internal) ─ reconcile ─ settle          │
│ outcome:    DecisionRecord (hash-chained, signed) ─ OTEL trace ─ replay packet                    │
└───────────────┬─────────────────────────────┬──────────────────────────────┬──────────────────────┘
                │ contextos-kernel (pure)     │ contextos-store (ports)      │ adapters
                │ no I/O, no clock, no RNG    │ memory | postgres            │ mcp | http | a2a
```

## Crates

| Crate | Responsibility |
|---|---|
| `contextos-contract` | Serde types for every published schema + execution-contract types; RFC 8785 canonical JSON; legacy stable hash; identifier/timestamp validation; error taxonomy. |
| `contextos-policy` | Bounded deterministic JsonLogic; policy outcome composition. |
| `contextos-kernel` | Context Pack compiler (8 stages), ActionRisk evaluation/projection, profile negotiation, authority/approval/authorization, execution boundary + data flow + memory lifecycle, durable run/checkpoint transitions, operation ledger, budget ledger, conformance assessment. Pure functions. |
| `contextos-store` | Ports with CAS + fencing: operation ledger, budget ledger, approval redemption, checkpoints, audit chain, pack registry. In-memory and Postgres adapters; shared store conformance tests. |
| `contextos-audit` | DecisionRecord builder, hash chain, ed25519 signing, replay packets. |
| `contextos-gateway` | Async Tool Gateway pipeline (tower), adapter trait, MCP client adapter, HTTP/OpenAPI adapter, credential broker port, egress policy. |
| `contextosd` | Server binary: HTTP/JSON (axum), config, OTEL, metrics, health. gRPC is deferred (see milestone 12). |
| `ctx` | CLI: validate packs/envelopes, compile, negotiate, digest, replay, conformance report. |
| `contextos-py`, `contextos-node`, `contextos-wasm` | Bindings over the kernel and a thin client for the server. |

## Slices

Each slice lands with tests, docs and passing `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test`.

| # | Slice | Done when |
|---|---|---|
| 0 | ADR, plan, workspace, CI, toolchain pin | `cargo test` green on empty workspace; CI workflow committed |
| 1 | `contextos-contract`: canonical JSON (RFC 8785), legacy stable hash, timestamps, identifiers, base types for the 9 published schemas | Golden vectors from the TS reference match byte-for-byte |
| 2 | `contextos-policy`: JsonLogic evaluator (json-logic-js semantics, bounded) | Operator conformance suite + TS parity vectors |
| 3 | Kernel: ActionRisk evaluation/projection + Context Pack compiler | `compiled_context_hash` parity with the TS compiler on fixtures |
| 4 | Kernel: profile registry + execution-contract negotiation | Registry digests and negotiation results match TS |
| 5 | Kernel: action binding digest, authority chain, policy composition, approvals, redemption, authorization | Parity + negative-case suite from the spec |
| 6 | Kernel: execution boundary, data flow (9 stages), memory lifecycle | Parity |
| 7 | Kernel: durable run/checkpoint transitions, operation ledger, budget ledger | Parity + property tests (budget conservation, no double effect) |
| 8 | Kernel: conformance assessment | Parity |
| 9 | `contextos-store`: ports + in-memory + Postgres with fencing | Shared store suite passes on both; concurrency tests |
| 10 | `contextos-audit`: DecisionRecord, hash chain, signatures, replay packets | Tamper-detection tests |
| 11 | `contextos-gateway`: governed tool-call pipeline + adapters (MCP, HTTP) | End-to-end refund workflow: deny, approval, allow, unknown-outcome reconciliation |
| 12 | `contextosd`: HTTP API, config, OTEL, metrics, health; gRPC **deferred** (2026-11-05) until a user needs it: the HTTP API and OpenAPI description cover every route, and a gRPC surface would add tonic and protobuf codegen and a second contract to keep equal. When built, start with a typed executor service (admit, check tool call, dispatch, plan) delegating to the HTTP handlers so auth, scopes and limits stay identical | Integration tests; load test p99 budget |
| 13 | `ctx` CLI | Commands documented and tested |
| 14 | Python / Node / WASM bindings | Binding tests reproduce kernel vectors |
| 15 | Security hardening: threat model, fuzzing (cargo-fuzz), supply chain (cargo-deny, SBOM), signed releases | Fuzz targets in CI; deny.toml clean |
| 16 | Performance: criterion benches, load tests, tuning | Published numbers with method |
| 17 | Docs site + examples + adoption guide | Quickstart runs end-to-end |

## Progress

| Slice | Status |
|---|---|
| 0 Workspace, ADRs, CI | done |
| 1 Contract: canonical JSON, schemas, types | done — vector parity |
| 2 JsonLogic | done — 5 935/6 000 exact, 65 fail visibly by design (ADR-0002) |
| 3 Action risk + compiler | done — 43/43 compilations byte-identical incl. `compiled_context_hash` |
| 4 Profiles + negotiation | done — 3 000+ vectors |
| 5 Authority, policy composition, approvals, authorization | done — 2 659 vectors |
| 6 Execution boundary, data flow, memory lifecycle | done — 1 700 vectors + Node path / WHATWG origin corpora |
| 7 Run lifecycle, resume, operation ledger, budget ledger | done — 1 900 vectors |
| 8 Conformance assessment | done — 320 vectors |
| 9 Stores with CAS + fencing | done — memory + PostgreSQL; contention tests (budget conservation, single in-flight claim) |
| 10 Audit chain, signed DecisionRecords, replay packets | done — ed25519 hash chain, tamper/fork/rotation tests, open-gate commit refusal |
| 11a Tool Gateway governed pipeline | done — surface/bind/authorize/redeem/reserve/claim/dispatch/observe/settle/audit; 7 end-to-end tests incl. approval redemption, timeout reconciliation, 16-way duplicate race |
| 11b MCP (2026-07-28 stateless) and HTTP adapters | done — effect-knowledge classification, pinned HTTPS endpoints, no redirects, brokered credentials; 9 tests against live local servers |
| 12a contextosd: config, API-key auth + tenant binding, strict ingress, compile/negotiate/validate/audit, metrics, health, container | done |
| 12b Run admission + governed dispatch API, remote fact providers, pinned pack policy | done — derived workflow features, end-to-end HTTP tests with remote providers and MCP |
| 13 `ctx` CLI | done — validate, compile, digest, negotiate, manifest, profiles, hash-key; exit codes tested |
| 14 Python / Node / WASM bindings | done — one JSON facade; PyO3 abi3 (GIL released), N-API (async on thread pool), import-free WASM; all reproduce reference hashes; CI job |
| 15 Security hardening | done — threat model (17 threats → controls → tests), property fuzzing of every kernel entry point (80k cases clean), cargo-deny policy, security headers, SECURITY.md |
| 16 Performance | done — kernel and gateway benchmarks; authorization 161→63 µs; dispatch 1.2→0.74 ms via per-operation ledgers; budget rollover is an open spec decision |
| 17 Observability, docs, quickstart | done — dispatch tracing spans, HTTP trace layer, runnable quickstart (verified end to end), usage/integration/operations guide |
| 18a OIDC/JWT caller authentication | done — background JWKS refresh, rate-limited rotation, issuer-scoped tenants, asymmetric algorithms only, readiness gating |
| 18b Helm chart, release automation | done — hardened chart (non-root, read-only FS, no SA token, PDB, NetworkPolicy, HPA, ServiceMonitor) validated in CI; tag releases build attested binaries, per-crate CycloneDX SBOMs and a keyless-signed image with provenance |
| 18c OTLP trace export | done — OTLP/HTTP via the server's rustls client (no second TLS stack), W3C trace-context propagation, default `info` logging |
| 19a Effect reconciliation | done — MCP task handles kept as attempt references, `tasks/get` provider queries, evidenced operator assertions under a `reconcile` scope, kernel-recorded facts, budget settlement, audit |
| 19b MCP `input_required` continuation | done — definitive not-applied attempt, persisted single-use requests, re-authorized continuation bound to the same action digest, schema-checked answers, secret-field refusal, audited by digest |
| 20a Throughput | done — parallel benchmark found per-tenant audit appends serialized on lock handoffs (~1.9k effects/s flat); group commit with atomic batched log appends → ~7.2k effects/s single-tenant, CPU-bound; PostgreSQL benchmarks in CI; mimalloc |
| 20b Open-source readiness | done — CONTRIBUTING, GOVERNANCE, code of conduct, CHANGELOG, issue/PR templates, CODEOWNERS, Dependabot; security contact published; Apache-2.0 for code, CC BY 4.0 for prose, separate trademark policy |
| 21 Long runs and per-effect CPU | done — linear ledger validation, exact length counting, budget-ledger compaction (ADR-0003): runs beyond 64 effects, sequential 0.59→0.37 ms, ~10.4k effects/s single tenant |
| 22 Overload protection; spec proposal | done — load shedding, per-tenant rate and dispatch-concurrency limits; `docs/proposals/spec-0001` drafted for the spec maintainers |
| 23 Delegation (subagent lanes) | done — envelope binding and narrowing, parent-funded sub-budgets, attested run links, capacity-locking close, HTTP API |
| 24 Executor failover | done — kernel run lifecycle per run, generation-fenced effectful API (re-checked before claim), takeover via suspend/resume, generation forwarded to providers |
| 25 Run lifecycle | done — complete/fail/cancel via kernel transitions; outstanding effects and children tracked; recursive cancellation with dispatch-stop acknowledgement from the budget ledger |
| 26 Decisions and evidence | done — verified DecisionRecords with evidence-gate enforcement, replay packets, run evidence bundles, paged audit export |
| 27a Python HTTP client | done — stdlib-only client, typed outcomes, generation fencing, `governed_tool`, end-to-end test in CI |
| 27b TypeScript client | done — fetch-based, typed (`client.d.ts` checked with tsc), same flow tested end to end in CI |
| 28a Dispatch store reads | done — four reads per effect removed (one run-state read, compaction from the reserve's own state, reused fast-path read, outcome from the response) |
| 28b PostgreSQL validated | done — store suite and full gateway on PostgreSQL 16; 13→8 statements per effect, concurrent fact fetching, seeded transactions, no per-acquire ping; ~5,100 effects/s single tenant over a socket; `scripts/dev-postgres.sh` |
| 29 Audit batching | `AuditWriter::append_all` (consecutive entries in one batch). Deferring the authorization decision to share the claim's batch measured no gain on PostgreSQL (group commit already batches under load), so it was not adopted; per-run audit streams wait for a workload that needs them |
| 30 MCP gateway mode | done — per-run MCP server (tools/list of surfaced capabilities, governed tools/call, input_required passthrough, retry-safe operation identity); manifest input schemas enforced |
| 31 Security review | done — six findings fixed with regression tests (see the threat model's review log) |
| 32 Data permissions in dispatch | done — DataFlowProvider port, binding checks, kernel evaluate_data_flow, audited decisions, remote provider and config |
| 33 Active boundary | done — BoundaryProvider port; kernel readiness at start/resume and per dispatch; start no longer reports an unchecked boundary as ready when a controller exists |
| 34 Memory lifecycle | done — MemoryPolicyProvider port, kernel validate_memory_lifecycle, audited decisions, memory state, HTTP routes. Every kernel capability is now reachable through the server |
| 35 Agent loop example | done — plan, read-only delegated research lane, critic, governed effect, verified decision, completion and evidence over the Python client; runs in CI |
| 36 Release gate | done — kernel `release_gate` (capability, policy, evidence-gate widenings; compile regressions), `ctx gate`, replay-case export from runs |
| 37 API description | done — OpenAPI 3.1 for every route, bodies referencing the normative schemas by `$id`, served at `/v1/openapi.json`; tests keep it in step with the router and resolve every reference |
| 38 Independent scoring | done — `RunScore` scorecards for decisions from separate evaluator principals (`evaluate` scope, separation of duties enforced), runtime-measured cost, signed and in the evidence bundle |
| 39 Scorecard gate | done — kernel `scorecard_gate` and `ctx scorecard-gate`: floors per scorecard, no policy/safety regression, bounded utility/latency/cost deltas, missing/unmeasured/underpowered fail |
| 40 Kill switch | done — tenant/pack/agent/adapter/capability revocation (`control` scope), enforced in the concurrent authorization reads and at admission, audited before effect, restorable |
| 41 Cluster-wide limits | done — replica membership heartbeat (CAS on one document), per-replica share of tenant rate/burst/dispatch cap, no per-request store traffic, `contextos_replicas` gauge |
| 42 Erasure | done — operator erasure of a finished run's replay case and compiled context into audited tombstones (digest of removed content), 410 for erased cases; time-based retention next |
| 43 Retention | done — `DocumentStore::expiring` (age scan excluding tombstones, cursor-paged; PG index), leader-elected sweeper erasing finished runs after `run_content_days` |
| 44 Conformance over HTTP | done — `POST /v1/conformance/assess` with server-supplied identity, support, registry, clock and per-tenant trust anchors; outcomes audited |
| 45 Staged rollout | done — per-tenant baseline→candidate rollouts, sticky hash routing (children follow parents), shadow governance diffs off the request path, audited control-plane changes |
| 46 Model and replan budgets | done — usage reserve/settle on the run's budget ledger, metering principals (`meter`) verify usage, self-reports charged in full, compaction, clients |
| 47 Loop guard | done — per-run counts of identical calls (capability + canonical arguments) read in the authorization join and written alongside the provider call; `loop_detected` with `change_approach` |
| 48 Orchestrator checkpoints | done — fenced, revisioned, audited checkpoints of orchestrator state for resume after failover; erased with the run; clients |
| 49 Independent audit verification | done — published audit keys, `ctx audit-verify` (digests, hashes, signatures, linkage from genesis) |
| 50+ Audit, keys, feedback | done — independent and incremental audit verification, key rotation with windows and recorded rotations, KMS signing, multi-replica load test on PostgreSQL, operator feedback as replay obligations |
| 51 Framework integrations | done — guides and runnable examples for LangGraph, OpenAI Agents SDK (Python, TypeScript), Google ADK, Claude Agent SDK, CrewAI, Pydantic AI, LlamaIndex, Microsoft Agent Framework, Vercel AI SDK and Mastra, each on the framework's own loop with scripted models offline; `ToolPaused.kind`, `governed_tool` call ids, MCP result ids and effect-aware refusal text |
| 52 Approvals end to end | done — the development approval service records requests and grants exact approvals for a reviewer; `--approval` runs every framework example through its own human-in-the-loop path (pause, approve, identical re-send redeems once), plain and approval runs of all eleven in CI |
| 53 Async client and budget errors | done — `contextos.aio` (`AsyncClient`/`AsyncRun`, async `governed_tool`, async audit paging), `BudgetExhausted` in both clients, `budgeted_model_call` / `budgetedModelCall`; the async framework examples use them |
| 54 Repeated effects | done — a new operation repeating an effect the run already applied (same capability and canonical arguments, any key or route) is refused with `effect_repeated`, naming the applying operation; definitive non-application is not recorded; `repeatable` manifests and `[guards] refuse_repeated_effects` opt out |
| 55 Metered model usage | done — `ContextOS-Run-Id` / `ContextOS-Usage-Reservation` headers, `metering_headers` and `budgeted_model_call(metered=True)` in both clients, a reference metering proxy for OpenAI and Anthropic APIs (streamed or not) settling measured tokens and cost with the `meter` scope; tested end to end in CI |
| 56 MCP tool names | done — the MCP endpoint lists capabilities under names model APIs accept (`[A-Za-z0-9_-]{1,64}`, digest-suffixed on collision or length), with the capability id in `title` and `_meta`; calls take either name and dispatch the resolved capability |
| 57 Race-free repeated effects | done — an effect's signature is claimed by compare-and-swap after the operation claim and before dispatch, so of identical effects racing under different keys exactly one is sent (the rest withheld, budget released); released on definitive non-application; fails closed when the guard cannot write |
| 58 Performance re-baseline | done — guard claim and loop count in one write seeded from the authorization read (guards: +1 concurrent read, +1 write per effect, from +3/+2); store-operation counting in the dispatch benchmark; PostgreSQL and multi-replica numbers re-measured with default guards |
| 59 Admission audit and governance reads | done — `run_admitted` audit entry (agent, pack, contract, controls, surfaced capabilities, release refs); `GET /v1/deployment`, `GET /v1/packs`, audit page `head` |
| 60 Configuration review | done — `config` scope (not with `admit`/`dispatch`); running configuration with effective values and posture; dry-run validation with every change classified tightens/loosens/changes, for CI |
| 61 Tower governance plane | done — `towerd`: verified multi-runtime ingest, agent inventory and declarations, authority graph and required control profiles, findings, guardrails (JsonLogic over agent facts), waivers, reviews and drift, anomalies, fleet kill switch, signed journal, roles with separation of duties; intelligence (Claude): Ask Tower with checked citations, guardrail drafting with inventory checks, intake review drafts, anomaly briefs, run explanations; Tower UI; `examples/tower` |
| 62 Shared business guarantees | opt-in runtime extension — conserved resource exposure across independent runs and replicas; exact-attempt dispatch activation/abort; retained unknown/partial exposure; signed settlement and observation refusals; recovery and tenant-scoped inspection; local multi-agent demo. See [strategy](research/2026-10-22-value-proposition.md) and [guide](SHARED_GUARANTEES.md). |
| 110 Enterprise readiness | done (alpha.30) — [gap review](research/2026-12-19-enterprise-readiness.md) closed: Tower as approval, authority and constraints services; REST, credential and MCP reach; durable operations, audit archive and trimming; scoped Tower views, admin roles and versioned guard documents |
| 111 Guard skill and quieter inline edits | done (alpha.31) — `skills/contextos-guard` with a plugin manifest; inline Python writes judged by the paths their names stand for |
| 112 Self-hosted platform | done (alpha.32) — [multi-team rollout](PLATFORM.md), replicated Tower deployment, scoped assessments, versioned assignments, deadlines and alerts. Findings are separate records with a tested migration, and local drills cover sign-in, load and recovery. Site acceptance still requires the same checks on the target infrastructure, plus alert delivery. |
| 113 Credential flows in the endpoint guard | done (alpha.32) — credential files followed through shell constructs, copies and archives for the session; credential stores and the endpoint itself guarded inside the permitted roots; signed pauses. Limits in [coding agents](design/coding-agents.md) |
| Next | Validate the shared-resource opportunity with design partners; trusted dynamic balances, accounted ledger rollover, Tower exposure views and PostgreSQL contention measurements remain proposed. |
| 63 Peer task coordination | alpha runtime extension — root-owned task board, dependency-aware discovery, conditional leased claims, takeover/expiry recovery, caller-to-admission binding, erasure fencing, HTTP clients and a local example. Advisory metadata only; 256 tasks/1 MiB per board. See [guide](PEER_COORDINATION.md). |
| 64 Governed compensation | done — manifests declare the compensating capability and argument sources (call arguments or the protected provider reference); compensation records written before dispatch; compensation as a new governed operation linked by `compensates_operation_id` and checked by the kernel at the claim; at most once per effect; saga rollback newest first that stops at any effect in doubt; listing, erasure, HTTP routes, clients and a local example. See [guide](COMPENSATION.md). |
| 65 Shared findings and peer notices | alpha runtime extension — typed team findings (`claim`, `observed` with a basis taken from the operation ledger), falsification by the author or an observed refutation, transitive `suspect` marking, priority notices on tool results (REST metadata, MCP text and `_meta`) peeked until acknowledged, erasure with the root, HTTP, clients and the peer example. 256 findings/1 MiB/256 notices per root. See [guide](FINDINGS.md). |
| 66 Pack tests | done — `ctx test`: suites of merge-patched cases with partial expectations (verdict, rules, obligations, capabilities, evidence gates, compile refusal) read through admission's composition (shared with the release gate); JUnit output; example suite for the support pack |
| 67 Tool-call checks | done — `POST /v1/runs/{id}/tool-calls/check`: the dispatch pipeline in check mode (no intermediate writes, approval requests, escalations or redemption; stops before reserve/claim), one `tool_call_check` audit entry, `not_evaluated` disclosure; Python and Node clients |
| 68 Decision plans | done — `ctx plan`: rules for a principal and intent as always / when / unless a residual condition over `request.*`, reachable verdicts composed as admission composes them; exact JsonLogic partial evaluation (`contextos_policy::partial_apply`, property-tested against full evaluation) |
| 69 Pack sources | done — `pack_dirs` + `pack_reload_secs` + `POST /v1/packs/reload`: add-only reload of pack versions (references immutable by canonical digest, removed files keep their version, unknown tenants and invalid files refused alone), `pack_loaded` audit entries, `sha256` in `GET /v1/packs` |
| 70 Rule libraries | done — `ctx build`: pack sources (base + merge patch + rule-library imports with bundle subsets, priority and intent scoping that only narrows) assembled offline into plain context-pack.v2 documents; no runtime or spec change; `--check` drift gate in CI; example 5.3.0 pack built from the support pack and a chargeback library, with its own tests |
| 71 Audit sinks | done — `[[audit_sinks]]`: chain-as-outbox delivery per sink and tenant (leader, cursor documents, signed batches, retry without skipping, kind filter, genesis or head start), payload masking by member name or wildcard JSON Pointer to keyed HMAC tokens, spine-only verification of masked copies (`verify_spine`, `verify_chain_withheld`, `ctx audit-verify` reports `payload_unverified_sequences`), batch metrics |
| 72 Pack-authoring skill | done — `skills/contextos-pack-authoring`: SKILL.md workflow (cases → rules → tests → plans → gate, widenings reported not acknowledged), reference of composition semantics and pitfalls taken from the compiler, `check_pack.sh` (schema, unresolved names, tests, per-role plans, gate) exercised on the example packs in CI; shipped in release archives |
| 73 Plans over HTTP | done — `POST /v1/plan` (`compile`), tenant-bound packs and principals, `policy_eval_failed` for rules that fail on the principal; Python and Node `plan`, plus `reload_packs` / `reloadPacks` |
| 74 `ctx inspect` | done — review summary (intents → rules, tools, gates, decisions with binding rules) and `problems` (unresolved gates, bindings, prohibitions, permissions; duplicate ids; missing rationale), used by the pack-authoring skill |
| 75 `ctx repl` | done — one-case sessions over an admission body or replay case (`set`/`unset`/`decide`/`plan`/`show`/`reset`), JSON-line answers, scriptable; `pack_test::decide` |
| 76 `llms.txt` | done — agent-oriented index of docs, API, schemas, clients, skills and examples, links checked by a script test |
| 77 Deployment recipes | done — `deploy/README.md` (packs from git with pack CI and rollout timing; audit to a SIEM with a signature-checking receiver), Helm `packSync` (git-sync init container + sidecar) rendered and validated in CI |
| 78 Consequential-tool gate (alpha.18) | done — from the [enterprise problems research](research/2026-11-08-enterprise-agent-problems.md): replay of recorded tool calls and the design-partner kit, intent keys across runs, resume-safe client keys with LangGraph and OpenAI Agents adapters, environment guard and starter profiles, spend caps per agent and window, approval events, timeouts and Tower's approval quality |
| 79 Identity and evidence (alpha.19) | done — multi-hop delegation chains with `user` and `delegation` revocation, `required_user_roles`, Entra ID and Okta guides with conformance tests, Tower SSO and pinned audit history, information-flow presets, `ctx evidence-pack` for SOC 2, ISO/IEC 42001, the EU AI Act and the OWASP agentic list |
| 80 Review round 14 (alpha.20) | done — intent claims on every attempt and released by recovery, erasure of the delegation chain, effects breakers count only calls sent, approval-timeout audit without duplicates, Tower SSO token-response cap and HTTPS discovered endpoints |
| 81 Evaluation gates | done — from the [agent evaluation research](research/2026-11-12-agent-evaluation-sources.md), plan in [design/evaluation.md](design/evaluation.md): reliability gate (pass^k, paired non-inferiority, path convergence), tool-call evaluations in the OpenTelemetry shape, evaluator calibration against human labels, an evaluation platform as an independent evaluator |
| 82 Acceptance evidence and archive onboarding (alpha.21) | done — from the 13 November external review: conformance acceptance under a pinned suite policy (`[[conformance.accepted_suites]]`, required cases, explicit optional-failure rule), evidence packs report `events_recorded` rather than claim controls were evidenced, archive pack checks and receipt verification run without overrides |
| 83 Agent governance platform (alpha.22) | done — plan in [release/NEXT_RELEASE_PLAN.md](release/NEXT_RELEASE_PLAN.md), themes A–E: inventory, shadow findings and approved lifecycle; risk tiers, change windows, `ctx simulate`, control packs; data categories and boundaries, legal holds and subject erasure; delegation paths, SPIFFE identities, access reviews, break-glass; a global kill switch, approval analytics and a reference approval relay; upgrade and Quickstart release gates (threats T45–T58) |
| 84 Agent governance platform (alpha.23) | done — themes F–J: governance dashboard, incident cases, behaviour flags, evaluation-gated releases; model allow-lists, usage ceilings across runs, chargeback; tool quarantine, signed packs, Sigstore-signed release assets; compliance coverage and `ctx audit-pack`; SIEM formats and GenAI metrics (threats T59–T72). Planned, not built: a Failure Lab timeout scenario, the ext_authz backend, OPA/Cerbos policy import, GenAI token-usage metrics |
| 85 Independent review fixes (alpha.24) | done — from the 26 November review of alpha.20 to alpha.23: usage ceilings count metered overage and compact their ledgers; the subject index grows in pages and each run records its subjects (a frequent subject no longer fails admission); quarantine release limited to named principals; keyed subject digests; release-evaluation case floors and suite versions; documented trust limits of allow-lists, break-glass, holds and change windows |
| 86 Coding agents on the endpoint | done (steps 1–4) — plan in [design/coding-agents.md](design/coding-agents.md): `contextos-endpoint` and `ctx endpoint`: Claude Code hooks deciding every proposed tool call from a normalized action model (shell, file, Git, network and cloud analyzers; secret detectors and pipeline taint), task authorizations, single-use approvals by digest, holds on unknown outcomes, MCP configuration pins, a restrictive-only contextual evaluator, the controlled executor (tickets, re-resolution, scoped credentials, macOS sandbox), signed policy bundles with offline and suspension rules, coverage reporting and shadow mode (threats T77–T84). Next: Tower endpoint enrollment and acknowledgements, scanner findings |
| 87 Coding-agent endpoints in Tower | done — `ctx endpoint enroll` and `report` with a device key; Tower `/api/endpoints`: enrollment tokens, signed and numbered reports, bundle assignment under `[endpoints] policy_keys`, acknowledgement, coverage and health issues, device revocation, journaled state changes (threat T85). Next: scanner findings |
| 88 Scanner findings as release evidence | done — `ctx scan-findings`: SARIF 2.1.0 into a findings ledger with stable ids; fixes with tests, an independent reviewer and the verified journal of the agent session that made them; accepted risks with another approver and an end date; false positives; a release gate (open, unreviewed suppressions, ineffective, untested or self-reviewed fixes, expired or self-approved acceptances, scans of another commit) that writes its evidence |
| 89 Endpoint and scan-gate review fixes (alpha.25) | done — from the 4 December review: here-documents, here-strings and `$'…'` escapes read; run-time targets and inline-code process calls ask; container bind mounts, `su -c` and `busybox` looked through; signed grants stay required once approvers were listed (`[approvals] require_signed`); scans and decisions signed for the scan-findings gate, which releases the checked-out commit |
| 90 Endpoint review fixes (alpha.26) | done — from two reviews of the endpoint on 5 December: bubblewrap confinement on Linux, on by default where it works; credential stores hidden from confined commands; tickets decided again at dispatch and refused when the dispatch cannot be journalled; hook timeouts block (`onFailure`) and failed calls are outcomes; more commands started from program arguments read; an opt-in live check against Claude Code |
| 91 Endpoint authority and recovery at dispatch | done (alpha.27) — from the review of alpha.26: typed obligations (an approval covers only what was reviewed, never an unknown outcome or an operation in progress); execution grants carried by tickets, verified and redeemed once at dispatch, never outliving the approval; an endpoint-wide operation ledger with cross-session recovery, failed consequential commands held, holds never dropped on storage failure; signed reconciliation; posture with explicit prerequisites and `ctx endpoint verify`. [ADR 0007](adr/0007-endpoint-authority-at-dispatch.md); later phases in [the endpoint platform plan](design/endpoint-platform.md) |
| 92 Continuous release evaluations | done (alpha.27) — [evidence at admission and dispatch](RELEASE_EVALUATIONS.md), expiry, evaluator selection, delegation and model spending, signed decisions and Tower refusal history |
| 93 Signed evaluator reports | done (alpha.27) — [signed completion times](RELEASE_EVALUATIONS.md#sign-reports-and-prevent-replay), retry protection across replicas, CLI signing and key rotation |
| 94 Workload attestation | done (alpha.27) — [independent workload measurements](WORKLOAD_ATTESTATION.md) bound to the evaluated artifact, run and executor certificate, live expiry checks, CLI signing, Python mTLS and Tower visibility |
| 95 Workload renewal | done (alpha.27) — [fresh measurements and certificate handoff](WORKLOAD_ATTESTATION.md#renew-a-proof-or-rotate-a-certificate) with guarded storage, executor fencing, delegation, SDK support and Tower confirmations |
| 96 Proactive workload governance | done (alpha.27) — [scheduled verifier refresh](WORKLOAD_ATTESTATION.md#schedule-renewals) in Python and Node, Tower mTLS sources and [fleet expiry alerts](tower/06-api.md#get-apiworkload-alerts) |
| 97 Automated governance response | done (alpha.27) — [per-tenant workload quarantine](WORKLOAD_ATTESTATION.md#quarantine-a-run-on-loss-of-trust), incident repair, signed authorization and independent recovery through the Tower inbox |
| 98 Verifiable incident evidence | done (alpha.27) — [offline recovery proofs](INCIDENT_EVIDENCE.md), selective disclosure, confirmed writes, Tower download and journal digest verification |
| 99 Unified incident provenance | done (alpha.27) — [signed Tower reviews](INCIDENT_EVIDENCE.md) linked to the committed runtime release, separate trust keys and offline verification of both chains |
| 100 Policy-enforced workload recovery | done (alpha.27) — [signed Tower approvals](WORKLOAD_ATTESTATION.md#require-signed-tower-approval) with tenant key pins, measurement checks, bounded age, guarded release and offline enforcement verification |
| 101 Recovery policy continuity | done (alpha.27) — [opening requirements](INCIDENT_EVIDENCE.md#verify-the-opening-requirements) survive renewals and policy changes, restrict reviewer and key rotation, flag incompatible replicas and support offline verification |
| 102 Cluster policy | done (alpha.27) — [tenant release policy activation](RELEASE_EVALUATIONS.md#activate-a-policy-across-replicas), shared version checks, guarded admission writes and Tower findings |
| 103 Independent verifier | done (alpha.27) — [Kubernetes reference issuer](../integrations/kubernetes-verifier/README.md) with SPIFFE certificates and signed image provenance |
| 104 Evaluation evidence | done (alpha.27) — [private archives](RELEASE_EVALUATIONS.md#archive-the-private-report-and-verify-it-offline), signed case manifests, offline verification and optional gate |
| 105 Provider coverage | done (alpha.27) — [provider reconciliation](COVERAGE.md) for tools and models with Markdown summaries and a CI exit code |
| 106 Incident simulation | done (alpha.27) — [workload drill](../examples/evaluation-loop/README.md) with policy activation, report tampering, quarantine, recovery and duplicate-provider detection |
| 107 Enterprise interoperability | done (alpha.27) — [live OPA and Envoy](../integrations/opa-envoy/README.md) in front of ContextOS preflight and governed dispatch |
| 108 Coding-agent fleet governance | done (alpha.28) — [fleet activity, findings, suggestions and policy lifecycle](design/coding-agents.md) in Tower; Codex and Cursor; agent allow lists per platform, execution limits, bounded pausing, AI inventory and resource use on the endpoint; users page and Slack alerts |
| 109 Reviewed endpoint policy authoring | done (alpha.29) — [guided policy authoring](../tower/README.md#author-an-endpoint-policy) with validated model proposals, decision examples and version-checked saves; [reviewed rollouts](tower/10-policy-rollouts.md) with pilots and independent risk decisions; visual guardrail builder |
| Next | Shared limits at payment scale (balances from the system of record, ledger rollover, several guarantees per capability, HA and partition drills, compensation after a run ends) only once design partners confirm the need; see `research/design-partner-kit.md` |

## Non-negotiables carried from the spec

- Schema validity, caller labels and compilation never authorize an effect.
- Unknown or unverifiable required facts block; nothing fails open.
- Policy-expression errors are structured non-success, never a false predicate.
- Profile names are not certification; synthetic evidence never establishes deployed conformance.
- Unknown effect outcomes are reconciled before any retry that could duplicate them; cancellation does not erase effects; resume never resets original budgets.

## Open decisions for the maintainers

- **License.** Decided for this runtime: Apache-2.0 for code, CC BY 4.0 for prose, the name and logo under `TRADEMARKS.md`. The spec repository matched it on 2026-10-22 (CC BY 4.0 prose, Apache-2.0 reference code, schemas and fixtures) but is not yet public. Crates stay `publish = false`; the first alpha distributes binaries and source through GitHub Releases.
