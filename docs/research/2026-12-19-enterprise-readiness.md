# Enterprise readiness review (2026-12-19)

This review asks whether ContextOS works end to end for an organisation that deploys
it across many teams, not whether each feature exists. Six code-level audits covered
gateway operations, identity and tenancy, Tower, the integration surface, governance
semantics, and a baseline of what buyers expect. Every finding cites the code; docs
were treated as claims to verify.

## Verdict

The enforcement core is finished work. Authorization binds exact action digests,
budgets and shared limits are conserved across replicas, the audit chain is signed
and verifiable offline, and crash semantics never resend an effect to find out what
happened. There are no stubs, `todo!` or placeholder code paths in the Rust crates.

What is unfinished is the layer that turns a correct engine into a product an
organisation can run:

1. **Services the customer must build before anything is governed.** Dispatch needs
   authority, constraints and approval services. ContextOS ships only development
   and reference versions, and the reference approval relay keeps state in memory.
2. **Reach into existing systems.** The HTTP adapter can only `POST {endpoint}/{tool}`,
   downstream credentials are one static token per adapter, and upstream MCP servers
   must speak the newest stateless protocol over HTTP.
3. **Operations at scale.** A request timeout or pod termination can cancel a dispatch
   mid-flight, the Postgres store has no timeouts or transient retry, secrets and API
   keys only change on restart, data grows without bound, and Tower's fleet model is
   rebuilt in memory per request without pagination.
4. **Lifecycle around controls.** Guard settings change only by redeploy, findings
   have no state or owner, notifications cover a handful of events, SIEM export lacks
   OCSF, CEF and OpenTelemetry logs, and Tower has no tenant boundary.

## What buyers treat as table stakes

Public sources agree on the shape of the requirement: an independent control layer
with visibility, continuous assurance and runtime enforcement
([Gartner Market Guide summary](https://thehackernews.com/2026/03/5-learnings-from-first-ever-gartner.html)),
governance scaled to autonomy
([Gartner, May 2026](https://gartner.com/en/newsroom/press-releases/2026-05-26-gartner-says-applying-uniform-governance-across-ai-agents-will-lead-to-enterprise-ai-agent-failure)),
inventory including shadow agents
([Gartner, April 2026](https://www.gartner.com/en/newsroom/press-releases/2026-04-28-gartner-identifies-six-steps-to-manage-artificial-intelligence-agent-sprawl)),
human oversight that can understand, override and stop
([EU AI Act Art. 14](https://artificialintelligenceact.eu/article/14/)), automatic logs
kept at least six months ([Art. 12](https://artificialintelligenceact.eu/article/12/),
[Art. 26](https://artificialintelligenceact.eu/article/26/)), tool-misuse and identity
abuse controls ([OWASP Agentic Top 10](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications/)),
and MCP authorization without token passthrough
([MCP security best practices](https://modelcontextprotocol.io/specification/draft/basic/security_best_practices)).
Table stakes also include SSO, SCIM and role separation for administrators, SIEM
export in standard formats, high availability with zero-downtime upgrades, and
approvals in the chat and ticketing tools people already use.

## Ranked gaps

Size: S (days), M (a week or two), L (several weeks). Status is updated as work lands.

### Correctness and safety at scale

| # | Gap | Evidence | Fix | Size | Status |
|---|---|---|---|---|---|
| A1 | Tower's fleet checkpoint is one document over the store's 10 000 value limit, so it never saves past a few busy agents and every restart re-verifies every chain | `towerd/src/checkpoint.rs` (single document, canonical digest) | Chunked checkpoint in two slots with a manifest digest | S | Done (#431) |
| A2 | A request timeout, disconnect or pod termination cancels a dispatch mid-flight, leaving an unknown effect for manual reconciliation; manifest timeouts can exceed the request timeout | `contextosd/src/app.rs` timeout layer, `app/execution.rs`, `gateway/src/manifest.rs` | Detach dispatch from the request, refuse manifest timeouts at or over the request timeout, drain on shutdown | M | Done (#432, with shutdown drain; manifest timeouts at or over the request or drain timeout refused) |
| A3 | Postgres store has no acquire or statement timeout and no transient retry; failover fails every pooled connection once | `contextos-store/src/postgres.rs` pool options | Timeouts, connection checks, retry on connection-class errors, pool metrics | S | Done (#433; pool metrics open) |
| A4 | Production accepts the memory store (gateway and Tower) with a warning; config loads are not in the audit chain; the reserved `_cluster` tenant id is not refused; plain HTTP has no header timeout or connection cap | `contextosd/src/main.rs`, `towerd/src/config.rs`, `membership.rs` | Refuse, audit `config_loaded`, validate, harden listener | S | Done (#434; plain HTTP connection cap, idle and header timeouts) |
| A5 | Capped per-tenant indexes degrade silently (approval timeouts past 10 000 are not timed out) | `gateway/src/approval_timeout.rs` | Fail loudly, fill-ratio gauges, then paged indexes | M | Done (#439: caps fit one document, `index_full` audited, fill-ratio alert; approval timeouts paged to 72 000 per tenant) |
| A6 | Tower's kill switch fans out sequentially with no retry or acknowledgement tracking | `towerd/src/api/decisions.rs` | Parallel delivery, durable per-source intent with retry, propagation status and alert | M | Done (#436; `towerd_revocations_oldest_pending_seconds` and the `TowerKillSwitchUndelivered` alert) |

### Operating it

| # | Gap | Evidence | Fix | Size | Status |
|---|---|---|---|---|---|
| B1 | Webhooks cover escalations and aged holds only; nothing warns before a usage ceiling is exhausted | `contextosd/src/notifications.rs` | Events for breakers, revocations, quarantine, break-glass, approval requests; ceiling utilization gauge and alert | S | Done (#435 events, #442 near-ceiling event) |
| B2 | Audit sinks lack OCSF, CEF/syslog and OpenTelemetry logs | `contextosd/src/audit_sink_formats.rs` | New sink formats | S–M | Done (#440: OpenTelemetry logs and CEF; OCSF not shipped, since API Activity requires cloud and endpoint fields ContextOS would have to invent) |
| B3 | Downstream credentials are a static environment token or OAuth client credentials for every call; no API-key headers, per-capability credentials, file or vault secrets, or token exchange | `contextosd/src/runtime.rs`, `adapters/src/transport.rs` | Credential broker configuration with these sources | M–L | Done (#447: env or rotating file, any header, bearer/basic/raw, per capability; RFC 8693 token exchange of the workload token) |
| B4 | HTTP adapter cannot front an existing REST API | `adapters/src/http.rs` | Per-capability method, path, query and header mapping; OpenAPI importer in `ctx` | M | Done (#437 routes, #438 OpenAPI importer, #451 header mapping) |
| B5 | API keys have no expiry, key id or hot reload; revoking a leaked admin key needs a restart | `contextosd/src/config/sections.rs`, `auth.rs` | Key lifecycle fields, reloadable key file, revocation on every request | M | Done (#443: `key_id`, `expires_at`, listing, store-backed revocation on every replica) |
| B6 | Vault token is read once and never renewed; signing failures are not retried | `contextosd/src/kms.rs` | Token file reload, Kubernetes auth with renewal, retry | M | Done (#444: `token_file`, `renew_token`, retries; Kubernetes auth) |
| B7 | No metrics for store latency, pool, audit append, KMS, sink lag or leadership; readiness ignores KMS and shutdown | `contextosd/src/metrics.rs`, `http.rs` | Metrics and readiness | M | Done (#445: store, audit log, KMS, pool and leader metrics with alerts; closes A3's pool metrics) |
| B8 | Helm chart lacks preStop, configurable grace, ServiceAccount, Ingress, spread defaults | `deploy/helm/contextosd` | Templates and values; chaos step in kind e2e | S | Done (#441; chaos step in the kind end-to-end test) |
| B9 | Tower has no metrics, readiness, rate limiting, request timeout or retention; production accepts the memory store | `towerd/src/api.rs`, `main.rs` | Operational layers and retention | M | Done (#446: readiness, metrics, timeout, concurrency cap; memory store was already refused; retention with C7) |

### Products the customer currently builds

| # | Gap | Evidence | Fix | Size | Status |
|---|---|---|---|---|---|
| C1 | Durable approvals: routing, escalation timers, Slack/Teams/email, an approve queue that issues the signed approval facts the kernel verifies | `examples/approval-relay` (in-memory reference) | Approval service in Tower on the existing store | L | Done: durable requests, routes, tiers, delegation, Approve page, journaled decisions, verified against a live runtime; Slack (with signed Approve and Deny buttons), Teams, e-mail and signed-webhook notices that escalate with the tiers, delivered durably and journaled |
| C2 | Authority and constraints providers | `examples/support-refund/dev_services.py` | Built-in authority from OIDC claims and grants; constraints from configuration | L | |
| C3 | Admin authorization is 14 flat scopes; Tower has no tenant boundary and any viewer reads all evidence | `contextosd/src/oidc.rs`, `towerd/src/callers.rs` | Roles, deployment versus tenant scope, scoped reads in Tower | M–L | Tower part done: keys and groups limited by source or business unit, unscoped routes refused by default. Open: scoped access to the remaining Tower views; contextosd admin roles |
| C4 | Tower's fleet model is per replica, rebuilt per request, unpaginated; endpoint devices live in one document | `towerd/src/api/inventory.rs`, `ops/endpoints.rs` | Persisted read model with cursors; per-device rows | L | |
| C5 | Guard configuration has no versioned, staged lifecycle | `contextosd/src/configs.rs` | Versioned guard documents with hot reload and simulation | M–L | |
| C6 | No outbound argument screening and no ready content-safety adapters | `gateway/src/result_screening.rs` | Argument screening port and first adapters | M | Done: built-in secret scanning of arguments (observe or block) and results (redact); the port already existed as the action monitor |
| C7 | Audit log and documents grow without archive or anchor | `contextos-store` migrations | Partitioning, signed segment export, anchoring | L | Archive done: signed, linked segments to S3 (Object Lock) or a directory, verified offline by `ctx audit-verify-archive`, live in the gate. Open: trimming archived entries from the store, archiving Tower's journal |
| C8 | Upstream MCP needs the stateless protocol over HTTP; the gateway serves tools only on a per-run URL | `adapters/src/mcp.rs`, `contextosd/src/mcp.rs` | Session-ful and stdio upstreams; stable agent endpoint; resources and prompts | M–L | Session-based and stdio upstreams done (`mcp_protocol = "session"` / `"stdio"`), a stable agent endpoint (`/v1/mcp/{profile}`, each session a run), and governed resources and prompts (`mcp_primitive`), all checked against the official SDK. Done |
| C9 | Tower findings have no state, owner or alerting | `towerd/src/governance.rs` | Persisted finding lifecycle through the outbox | M | Done: opened, escalated, reopened and resolved, with owners and alerts |

### Reach

Framework packages beyond LangGraph and the OpenAI Agents SDK, generated Go, Java and
.NET clients, a live-system `ctx remote` and a CI action, MDM packaging and Windows for
the endpoint, an A2A adapter, Kong and Istio assets, IANA time zones in change windows,
multi-currency ceilings, period-bounded compliance reports and scheduled evidence packs.

## Order of work

A (correctness at scale) first, because each item can lose evidence or strand effects
in a deployment that works in a demo. B next, because each is what an operator meets in
the first month. C items are products and ship one at a time behind their existing
ports, so a customer who already runs such a service keeps it.
