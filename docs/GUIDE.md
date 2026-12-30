# Using the ContextOS runtime

## 1. Embed the kernel in your agent (no server)

The kernel is pure and deterministic, so it can run inside the agent process on the hot
path. Every binding exposes the same operations (see `crates/contextos-embed`).

Python (`bindings/python`, built with maturin; see its
[README](../bindings/python/README.md) to install):

```python
import contextos
compiled = contextos.compile(pack=pack, request=request, run_context=run_context,
                             deps={"evidence": evidence})
for gate in compiled["runtime_controls"]["evidence_gates"]:
    if not gate["commit_allowed"]:
        ...  # do not commit this decision; gather the unresolved evidence
decision = contextos.evaluate_authorization(authorization_input)
```

Node (`bindings/node`, N-API; async calls run on the libuv pool). The kernel addon is
not published; build it from this repository (see `bindings/node/README.md`):

```js
import { kernel } from "./bindings/node/index.mjs";
const compiled = await kernel.call("compile", { pack, request, run_context });
```

Any WebAssembly host (`bindings/wasm`; the module imports nothing):

```js
const ctx = await load(await fs.readFile("contextos_wasm.wasm"));
const { action_digest } = ctx.call("digest_action_binding", binding);
```

Embedding gives you deterministic decisions. Durable effect safety — single dispatch,
reconciliation, conserved budgets, the audit chain — needs the stores, which the
gateway (in-process in Rust, or `contextosd`) provides.

## 2. Govern an existing Python agent over HTTP

`contextos.client` is a standard-library-only client for `contextosd` (put
`bindings/python` on `PYTHONPATH`; see its [README](../bindings/python/README.md)). It
holds the executor generation (which process currently owns the run) for you and turns
non-success results into exceptions, so agent code cannot mistake a pause or refusal
for a result. To try it locally, `./examples/dev-server.sh` starts a server and prints
its URL and token; `admission_body` below is a run like
[`run.json`](../examples/support-refund/requests/run.json):

```python
from contextos.client import Client, ToolBlocked, ToolPaused, governed_tool

client = Client("https://contextos.internal", token=os.environ["CONTEXTOS_TOKEN"])
run = client.admit(admission_body)

@governed_tool(run, "adp_payments.issue_refund", approval_mode="destructive",
               idempotency_key=lambda order_id, **_: f"refund:{order_id}")
def issue_refund(order_id: str, customer_id: str, amount_minor: int): ...

try:
    issue_refund("ord_881", "cus_77", 1200)          # dispatched by the gateway
except ToolPaused as paused:                          # approval, input or unknown outcome
    ...                                               # wait, answer or reconcile; never blind-retry
except ToolBlocked as blocked:
    ...                                               # authority, policy or budget refused it
run.record_decision("support.refund.execute", "DECIDED", outcome="refund_issued",
                    tool_calls=[{"tool_call_id": "...", "operation_id": "refund:ord_881"}])
run.complete()
```

Register `governed_tool` functions as your framework's tools (LangGraph, OpenAI Agents
SDK, CrewAI and others accept plain Python callables); the decorated body never runs
locally. [integrations/](integrations/README.md) has a guide and a runnable example for
each popular framework, covering tools, model-call budgets, pauses and approvals,
checkpoints, subagents and decisions. After a crash, `client.attach(...).take_over()` resumes the run and fences the
old process.

For asyncio agents, `contextos.aio` has the same client as coroutines (`AsyncClient`,
`AsyncRun`; `governed_tool` on an `AsyncRun` makes async tools). It stays
standard-library only by running each request in a worker thread, so the event loop
never blocks on the network.

The same client exists for Node.js and other `fetch` runtimes, with TypeScript types:

```ts
import { Client, ToolPaused, ToolBlocked, governedTool } from "contextos-client";

const client = new Client("https://contextos.internal", { token: process.env.CONTEXTOS_TOKEN! });
const run = await client.admit(admissionBody);
const issueRefund = governedTool(run, "adp_payments.issue_refund", {
  approvalMode: "destructive", idempotencyKey: (a) => `refund:${a.order_id}`,
});
await issueRefund({ order_id: "ord_881", customer_id: "cus_77", amount_minor: 1200 });
```

### Or connect any MCP host

Every admitted run is also an MCP server at `POST /v1/runs/{run_id}/mcp` (Streamable
HTTP, JSON responses; the stateless `2026-07-28` profile, with `initialize` answered
for older hosts). Point an MCP-capable agent host at it with the caller's token and
the executor generation as headers, for example:

```json
{
  "mcpServers": {
    "contextos": {
      "type": "http",
      "url": "https://contextos.internal/v1/runs/run_123/mcp",
      "headers": {
        "Authorization": "Bearer ${CONTEXTOS_TOKEN}",
        "ContextOS-Executor-Generation": "2"
      }
    }
  }
}
```

Hosts that only start local (stdio) servers use the bridge built into `contextosd`,
which forwards each message to the run's endpoint and decides nothing itself:

```json
{
  "mcpServers": {
    "contextos": {
      "command": "contextosd",
      "args": ["--mcp-stdio", "https://contextos.internal/v1/runs/run_123/mcp"],
      "env": {"CONTEXTOS_TOKEN": "…", "CONTEXTOS_EXECUTOR_GENERATION": "2"}
    }
  }
}
```

A run's URL changes with every run, so something has to admit the run and hand the
host its URL. Hosts that are configured once (an IDE, a desktop assistant, a hosted
agent platform) can connect to a stable URL instead, where each MCP session is a
run. The operator writes the run once, as a template:

```toml
[[mcp_profiles]]
id = "support"                         # served at /v1/mcp/support
run_template = "/etc/contextos/profiles/support-run.json"
tenant_id = "tenant_acme_prod"         # optional: only this tenant's callers
session_minutes = 480                  # the run's deadline (default 480)
```

The template is a `POST /v1/runs` body without its deadline: pack, request, run
context, dependencies, contract and limits. It is the operator's statement of what
these sessions are for: purpose, agent identity, user claims and budget.

```json
{
  "mcpServers": {
    "contextos": {
      "type": "http",
      "url": "https://contextos.internal/v1/mcp/support",
      "headers": {"Authorization": "Bearer ${CONTEXTOS_TOKEN}"}
    }
  }
}
```

- **Opening a session.** The host's `initialize` admits a run from the template. Each
  session gets fresh ids, the caller's tenant and a deadline `session_minutes` away.
  Admission is the same as `POST /v1/runs`, with the same checks and refusals. The
  answer carries the run id as `Mcp-Session-Id`, and the host sends it with every
  later request.
- **During the session.** Every request is handled by the run's own endpoint: the
  same tools, governance and audit. The host needs no executor generation; the
  session uses its run's. A session works only with the token of the caller who
  opened it; for anyone else, and once its run has ended, it is unknown (`404`), and
  the host opens a new one.
- **Ending it.** `DELETE` with the session completes the run.
- **Scopes.** The caller needs both `admit` and `dispatch`. A profile grants nothing
  new: a caller with `admit` can already admit any run, and the profile fixes the run
  you reviewed.

The endpoint checks the transport before reading a message. A request carrying a
browser `Origin` is refused (`403 origin_not_allowed`) unless the origin is
`[server] public_url`'s or listed in `[server] allowed_origins`, so a web page cannot
reach the server through DNS rebinding. Hosts and SDKs send no `Origin` and are not
affected. An unsupported `MCP-Protocol-Version` header is refused with
`400 protocol_version_unsupported`, and responses echo the version the request used.
A request without an `id` is refused with `400`; only `notifications/*` may omit it.

Hosts that implement MCP authorization can discover where to get that token. Set
`[server] public_url` to the URL clients reach the server at. A `401` then names the
run's OAuth protected resource metadata (RFC 9728) in `WWW-Authenticate`
(`resource_metadata="…/.well-known/oauth-protected-resource/v1/runs/{run_id}/mcp"`).
The metadata lists your OIDC issuers as `authorization_servers` and `dispatch` as the
scope, and a `403` for a missing scope says which one (`error="insufficient_scope"`).
Set the issuer's `audience` to the public URL so tokens are bound to this server
(RFC 8707). The caller's token never reaches providers: adapters get their own
credentials from the broker.

The host sees only the run's surfaced capabilities, with their reviewed input schemas
and risk annotations, under tool names model APIs accept (`[A-Za-z0-9_-]{1,64}`:
`adp_payments.issue_refund` is listed as `adp_payments_issue_refund`, with the
capability id in `title` and `_meta["io.contextos/capabilityId"]`; a call may name
either). Names that would collide, or run past 64 characters, end in a short digest of
the capability id, so each names exactly one capability. Each `tools/call` runs the full governed pipeline. Refusals come
back as tool errors whose `structuredContent` carries the status and reason codes, so
the model sees that the action did not happen. Operation identity comes from
`_meta["io.contextos/idempotencyKey"]` when given; otherwise effectful calls derive it
from the capability and arguments, so a host that retries a call it thinks failed
cannot apply the effect twice. The same derivation means two calls in one run with
identical capability and arguments are one operation: once the first applied, the
second is not sent and comes back `paused` with `retry_unsafe` (while the first is in
flight, `operation_in_flight`). When the first was applied, the answer says so and
names its recorded result in `structuredContent.applied_operation` (`metadata` in the
HTTP tool result): operation id, outcome, and the attempt, time and evidence ref of the
observation that established it, so the agent can stop retrying and use that result. When equal calls are meant as separate
effects (two equal top-ups), give each its own `io.contextos/idempotencyKey` and mark
the capability `"repeatable": true` (see "Repeated effects"). Cited evidence goes in `_meta["io.contextos/evidenceRefs"]`,
and the host's own call id, if it has one, in `_meta["io.contextos/toolCallId"]`. Every
result names the call and its operation in `_meta` (`io.contextos/toolCallId`,
`io.contextos/operationId`), which is what a DecisionRecord cites. Keep one effect on
one route: a call keyed explicitly and a call keyed by derivation are different
operations, but the gateway sends only one of them; it refuses the other
(`effect_repeated`, see "Repeated effects" below), even when the two race.
A tool's `input_required` is passed through with `requestState`, and the host's retry
with `inputResponses` continues the same operation.

A capability whose calls must rest on evidence sets `"evidence_required": true`: a call
citing no evidence admitted for its run is then rejected (`evidence_required`,
obligation `cite_admitted_evidence`), as a call citing evidence that was not admitted
always is (`evidence_not_admitted`). It is off by default, when citing is optional, and
compensations are exempt.

Give capability manifests an `input_schema` (JSON Schema) and `description`: the
schema is shown to hosts and enforced on every call (`arguments_invalid`), and
violations report argument paths only, never values. An `output_schema` is enforced on
what the tool returns: a confirmed effect whose output does not conform is still
recorded and settled (it happened), but the output is withheld from the agent, the
result carries `output_schema_violation` and the obligation `verify_effect_out_of_band`,
and the violation is audited (paths only). With an output schema, no other raw output
reaches the agent either: a tool's request for input is reduced to its
`inputRequests`, and the output of a failed or unresolved call is withheld.

## 3. Run `contextosd`

The HTTP API is described by OpenAPI 3.1 in `openapi/contextosd.v1.json`, also served
at `GET /v1/openapi.json`. Request and record bodies reference the normative ContextOS
JSON Schemas by `$id`, so generated clients in any language validate against the spec
itself. Tests keep the document and the router in step and validate live request
and response bodies against it.

```sh
ctx hash-key            # paste a ≥32-character key; configure only the hash
contextosd --check-config deploy/contextosd.example.toml
contextosd --migrate deploy/contextosd.example.toml    # PostgreSQL schema, as its owner
contextosd --config deploy/contextosd.example.toml
```

Every configuration key, with its type, default and meaning, is in
[CONFIG.md](CONFIG.md), generated from the server's own types. The same schema is
`deploy/contextosd-config.schema.json` (or `contextosd --config-schema`); TOML editors
that read `#:schema` comments, as the example file has, complete and check keys with
it. Every metric `/metrics` exports is listed in [METRICS.md](METRICS.md).

To try a configuration on your machine first, `./examples/dev-server.sh` runs the
quickstart's development configuration. Moving that example to production mode
switches on defaults that its development files do not meet; each refusal names its
setting:

| Refusal | Why | Meet it, or opt out |
|---|---|---|
| `--check-config`: an effectful MCP capability needs `recovery.completion` | a finished MCP result must say which reported state settles it | add `recovery.completion` to the manifest, or `[guards] require_completion_contracts = false` |
| `422 memory_unverified` | recalled memory must be verified against promoted state | `[providers.memory]`, or `[guards] trust_supplied_memory = true` |
| `422 release_ref_missing` | each run pins the model and evaluators that produce its decisions | pin `model_profile` and `evaluator_suite` in the contract's `release_refs`, or `[guards] required_release_refs = []` |
| `422 contract_rejected` (`required_control_unsupported`) | the contract requires controls the deployment does not declare | declare them in `[support] controls`, only if your providers enforce them |
| `endpoint must use https` | production refuses plaintext providers and adapters | serve them over HTTPS |

`--check-config` runs the validation startup performs and exits: the configuration,
its packs and pinned capability manifests, the dispatch gateway, that the signing seed
or KMS token and the PostgreSQL URL variables are set, and that the listen address is
free (it binds it once). It does not contact the key service or connect to the store.
`examples/doctor.sh --config <path>` runs it after checking that this system can run
the binaries at all (platform, glibc, Python for the examples), and names the
alternative when it cannot.

Callers authenticate with a bearer token: an API key (configured only as its hash),
or a JWT from an OIDC issuer you configure:

```toml
[[oidc]]
issuer = "https://login.example.com/"        # exact iss
audience = "contextosd"                      # required aud
jwks_url = "https://login.example.com/.well-known/jwks.json"
tenants = ["tenant_acme_prod"]               # tenants this issuer may assert
tenant_claim = "tenant_id"                   # default
scope_claim = "scope"                        # default; string or array
algorithms = ["RS256", "ES256"]              # default; HS* and none are refused
```

Without `jwks_url`, the key set's URL is discovered from the issuer's OpenID Provider
Metadata (`<issuer>/.well-known/openid-configuration`, whose `issuer` must match).
Claims are named by path: a key the token holds (including namespaced names such as
`https://example.com/tenant`), else a dot path (`realm_access.roles`), or a JSON
Pointer (`/resource_access/api.v2/roles`). `tenant_claim` may hold a string, a list or
an object keyed by name (Keycloak's `organization`); after `[oidc.tenant_map]` (claim
value to tenant id) it must name exactly one of `tenants`.
Keys are fetched in the background (every `refresh_seconds`, and soon after an unknown
`kid`, at most once per 30 s); `/readyz` reports not ready until every issuer's keys
have loaded. Tokens need `kid`, `iss`, `aud`, `sub` and `exp`. Scopes recognized:
`compile`, `admit`, `dispatch`, `reconcile`, `audit:read`, `evaluate`, `control`,
`meter`, `config`, `authorize`, `attest`, `exposure:import`, `outcome:report`,
`break_glass`.

API keys can be named, given an expiry, and revoked without a restart:

```toml
[[api_keys]]
key_sha256 = "sha256:…"
tenant_id = "tenant_acme_prod"
principal_id = "svc_orchestrator"
scopes = ["admit", "dispatch"]
key_id = "orchestrator-2026-12"          # unique; names the key in listings and audit
expires_at = "2027-03-31T00:00:00Z"       # refused after this time
```

- **Expiry.** A key past `expires_at` is refused like an unknown key. Startup logs a
  warning for each key that has expired or expires within two weeks; rotate by adding
  the new key, moving callers, then removing the old one.
- **Listing.** `GET /v1/api-keys` (`config` scope) lists each configured key's id,
  tenant, principal, scopes, expiry and status (`active`, `expired`, `revoked`) with a
  hash prefix, never the full hash.
- **Revocation.** `POST /v1/api-keys/revoke` (`config`) with `{"key_id": …}` or
  `{"key_sha256": …}` refuses the key at once on the replica that took the request and
  within five seconds on every other one. The revocation is kept in the store, so it
  survives restarts, and is recorded as `api_key_revoked` in the key's tenant chain
  (webhooks subscribed to `revocation` receive it). It cannot be undone: issue a new
  key. Remove a revoked key from the configuration at the next change.

#### Admin roles

Instead of listing scopes on every key, bind a key or an identity-provider group to a
named role. Six roles are built in:

| Role | Scopes |
|---|---|
| `agent_runtime` | `compile`, `admit`, `dispatch`, `reconcile`, `outcome:report` |
| `operator` | `control`, `audit:read`, `reconcile` |
| `auditor` | `audit:read` |
| `config_admin` | `config`, `audit:read` |
| `approver` | `authorize` |
| `evaluator` | `evaluate` |

`[[roles]]` adds others. A key may list `scopes`, `roles` or both; its effective scopes
are the union, and keys that list scopes only work as before:

```toml
[[roles]]
name = "refund_runtime"
scopes = ["admit", "dispatch"]

[[api_keys]]
key_sha256 = "sha256:…"
tenant_id = "tenant_acme_prod"
principal_id = "svc_refunds"
roles = ["refund_runtime", "auditor"]     # bound in tenant_acme_prod

[[api_keys]]
key_sha256 = "sha256:…"
tenant_id = "tenant_platform"
principal_id = "svc_platform_oncall"
deployment_roles = ["operator"]           # bound deployment-wide

[[oidc]]
# …
role_claim = "groups"                     # or realm_access.roles, a JSON Pointer, …
role_map = { "agent-hosts" = ["agent_runtime"], "audit" = ["auditor"] }
deployment_role_map = { "platform-oncall" = ["operator"] }
```

- **Tenant-bound or deployment-wide.** A role in `roles` (or `role_map`) grants its
  scopes in the key's or token's tenant. A role in `deployment_roles` (or
  `deployment_role_map`) grants the same scopes and makes the principal a platform
  operator for every tenant this runtime serves: the global kill switch and releasing
  a quarantine accept it as if it were listed in `[kill_switch] global_principals` and
  `[guards] quarantine_releasers`. A deployment-wide binding must include a role with
  `control`. Every request is still bound to the caller's own tenant.
- **Separation of duties holds through roles.** The checks that keep a principal from
  both running agents (`admit`, `dispatch`) and evaluating, metering, opening
  break-glass, authorizing tasks, attesting absence or holding `config` apply to
  effective scopes: startup refuses a role, a principal's keys, or a `role_map` entry
  that combine them, and a token whose groups map to such a combination is refused.
- **Unknown names are refused** at startup: a role a key or mapping names but nobody
  defined, a `[[roles]]` entry with an unknown scope, or one named like a built-in role.
- **What a caller holds.** `GET /v1/deployment` returns the caller's effective `scopes`,
  its `roles` and `deployment_wide`; `GET /v1/api-keys` lists each key's effective
  scopes with its `roles` and `deployment_roles`. A change to a key's roles is
  classified like a change to its scopes by `POST /v1/config/validate`.

#### Bind runs to the agent the credential is issued for

A token proves the principal; the agent a run declares (`run_context.agent.agent_id`)
is named by the caller. Agent binding checks the declared agent against the agents the
credential is issued for:

```toml
[[oidc]]
# …
agent_claim = "sub"          # e.g. a SPIFFE JWT-SVID: agent ids are SPIFFE IDs
# or map client ids to agent ids:
# agent_claim = "azp"
# [oidc.agents]
# support-client = ["agt_support"]

[[api_keys]]
# …
agent_ids = ["agt_support"]  # a key issued to one agent service

[guards]
agent_binding = "required"   # or "observe", "off"
```

`required` refuses an unbound agent (`403 agent_not_bound`); it is the default when
`[support] profiles` includes `contextos.enterprise`, and startup then refuses an OIDC
issuer without `agent_claim` or an `admit` key without `agent_ids`. `observe`, the
default otherwise, admits the run, counts it in
`contextos_agent_binding_mismatches_total{mode}` and records `bound: false`: turn it on,
watch the counter reach zero, then switch to `required`. Every `run_admitted` entry
records `agent_binding` (`mode`, `bound`, `source`). Delegated runs inherit their
parent's binding (`bound: "inherited"`); their agent is the one the parent's
delegation names, and `named_by_credential` says whether the admitting credential
names it too. SPIRE's OIDC discovery provider publishes the
JWKS for JWT-SVIDs, so they need no other integration.

X.509 SVIDs can name the agent too. With mutual TLS, map each workload's SPIFFE ID to
the agent it runs:

```toml
[server.tls]
client_ca_path = "/etc/contextos/tls/spire-bundle.pem"
[server.tls.spiffe_agents]
"spiffe://acme.internal/ns/support/sa/refund-agent" = "agt_support"
```

The server reads the verified client certificate's `spiffe://` URI and narrows the
caller's agents to the one it maps to: a token or key that names agents keeps only that
one (none if it is not among them), one that names none gets it, and a connection
without a mapped certificate names no agent, so `agent_binding = "required"` refuses
its admissions. `run_admitted` records the source as `x509_svid` (or the credential's
source plus `+x509_svid`). The identity reaches handlers only from the TLS connection:
any client-sent copy of the internal header is removed. Behind a proxy that terminates
TLS the mapping has nothing to read, so keep JWT-SVIDs there.

#### Bind runs to the user the agent acts for

A run's `run_context.user` (who the agent acts for, and in which role) is also named by
the caller, and pack rules are keyed by `user.role`. An identity provider that issues
delegated tokens (RFC 8693) can vouch for it: Keycloak's token exchange delegation
gives the agent a token whose `sub` is the user and whose `act` names the agent
([Keycloak guide](integrations/keycloak.md); for Okta's token exchange for AI agents, the
[Okta guide](integrations/okta.md); Entra ID's on-behalf-of tokens carry no actor
claim, see the [Entra ID guide](integrations/entra-id.md)).

```toml
[[oidc]]
# …
agent_claim = "azp"
[oidc.delegation]
actor_claim = "act"                         # default
actor_agent_claim = "client_id"             # the agent: act.client_id, mapped through [oidc.agents]
user_roles_claim = "realm_access.roles"     # optional: the roles the user holds
max_chain = 4                               # default: actors one token may chain (1 to 16)

[guards]
user_binding = "required"    # or "observe" (default), "off"
```

A token carrying the actor claim authenticates the actor (`act.sub`, the caller and
`admitted_by`) acting for the user (`sub`); a token without it is an ordinary token and
names no user; an actor claim without a `sub`, or naming the subject itself, rejects
the token. At admission, `required` refuses (`403 user_not_bound`, detail `no_user`,
`other_user` or `role_not_held`) a run whose credential names no user, whose
`user.user_id` is not that user, or whose `user.role` the user does not hold (when
`user_roles_claim` is set). Startup then refuses an issuer without `[oidc.delegation]`
and an API key with `admit`. `observe` admits, counts
`contextos_user_binding_mismatches_total{reason}` and records `bound: false`. Every
`run_admitted` records `user_binding` (`mode`, `bound`, `reason`, `source`), never the
user id. Delegated runs inherit their parent's binding. No profile turns `required`
on: agents that act for no user are legitimate, so turn it on for deployments whose
agents always act for a signed-in user.

When work passes through several agents, each token exchange nests the previous actor
(`act: {sub: "agent-b", act: {sub: "assistant-a"}}`: agent-b acts now, for
assistant-a, which acted for the user). The whole chain is read, current actor first,
and kept on the run; a delegated child run inherits its parent's. A chain longer than
`max_chain`, naming an actor twice, or naming the user as an actor rejects the token.
`run_admitted` records `delegation` with the chain's `depth` and `chain_digest`
(SHA-256 over the user and actors in order), never the identities. Every
`authorization_decision` of the run carries the same path as `delegation.user_chain`,
and a delegated child's decisions also carry `delegation.run_lineage` (root, parent,
delegation id and depth), so each decision shows who it acted through without
another lookup. The kill switch (section 8) can then stop the user, one exact chain,
or any actor on it.

#### Hold runs to the intents their pack governs

A rule scoped to an intent (`applies_to.intent`) is evaluated only for runs that
declare that intent, and the caller declares it. A pack whose refund rules are scoped
to `support.refund` restricts nothing for a run that declares `general.query`, yet its
refund tool is still surfaced. So admission checks the intent the compiler resolved
against the intents the pack's rules name:

```toml
[guards]
pack_intents = "required"    # or "observe", "off"
```

`required` refuses any other intent (`422 intent_not_governed`); it is the default
with the `contextos.enterprise` profile. `observe`, the default otherwise, admits the
run, counts it in `contextos_pack_intent_mismatches_total{mode}` and records
`pack_intent: {"mode", "governed": false}` in `run_admitted`. A pack with no
intent-scoped rules governs every intent alike. A pack that serves more than one intent
should give each one its own rules: a run that declares one intent is not held to
another's, and `--check-config` warns about every pack that governs several intents
and scopes a restrictive rule to any of them.

| Route | Scope | Use |
|---|---|---|
| `POST /v1/compile` | `compile` | Compile a pinned pack |
| `POST /v1/runs` | `admit` | Admit a run: compile, negotiate, pin policy, open ledgers |
| `POST /v1/runs/{run_id}/tool-calls` | `dispatch` | Govern and dispatch one tool call |
| `POST /v1/contracts/negotiate` | `admit` | Check a contract against this deployment |
| `POST /v1/schemas/{schema}/validate` | any | Validate a payload against a published schema |
| `POST /v1/runs/{run_id}/operations/{operation_id}/input` | `dispatch` | Answer a tool's input request and continue |
| `POST /v1/runs/{run_id}/operations/{operation_id}/reconcile` | `reconcile` | Resolve an unknown effect |
| `POST /v1/runs/{run_id}/operations/{operation_id}/attest-absence` | `attest` | Release a started effect with no fact, on evidence it did not apply |
| `POST /v1/runs/{run_id}/operations/{operation_id}/compensate` | `dispatch` | Undo an applied effect with its declared compensation |
| `POST /v1/runs/{run_id}/compensate` | `dispatch` | Compensate the run's effects newest first (saga) |
| `POST /v1/runs/{run_id}/operations/{operation_id}/outcome` | `outcome:report` | A witness's signed observation that an applied effect reached its postcondition |
| `POST /v1/guarantees/{id}/imports` | `exposure:import` | Import exposure created outside ContextOS into a shared guarantee (one way) |
| `GET /v1/audit/verify` | `audit:read` | Verify the tenant's signed audit chain; a long one in parts (see [Verifying a long chain](#verifying-a-long-chain)) |
| `GET /metrics`, `/healthz`, `/readyz` | – | Operations |

Tool-call results use `contextos.tool_result.v1`:

| `status` | Meaning | Caller action |
|---|---|---|
| `ok` / `completed` | effect confirmed (read-only / effectful) | continue |
| `paused` | approval pending, or effect outcome unknown | wait for approval or reconcile; never blind-retry |
| `blocked` | authority, policy, constraint or budget refused | do not retry unchanged |
| `rejected` | malformed, unpinned, unsurfaced or incompatible reuse | fix the call |
| `failed` | provider definitively did not apply the effect | may retry per the capability's recovery policy |

### Executors and failover

Admission returns `executor_generation`. The executor driving the run sends it as the
`ContextOS-Executor-Generation` header on every effectful request (tool calls, input,
reconcile, close); without it the server answers `428`. If the executor dies, a
replacement reads `GET /v1/runs/{run_id}` and calls `POST /v1/runs/{run_id}/takeover`
with the `expected_generation` it observed. The run moves to a new generation through
the kernel's suspend and resume transitions, and the old executor's requests are
refused with `executor_stale` from then on.

The gateway re-checks ownership immediately before claiming an operation, so nothing
new starts under a stale generation once a takeover commits. An effect already in
flight at that moment is recorded as claimed in the operation ledger; the new executor
sees it and reconciles it rather than repeating it. Adapters forward the generation as
`X-ContextOS-Executor-Generation` so providers that support target-side fencing can
enforce it too.

### Check a call before making it

`POST /v1/runs/{run_id}/tool-calls/check` takes the same tool call envelope as
`/tool-calls` and the `dispatch` scope, and answers what dispatch would do with it,
without effect. The call goes through the same pipeline on the same facts: surfacing,
binding, authority, pinned policy, constraints, approvals, the kill switch, the
execution boundary, the loop and repeated-effect guards and data flow. It stops before
approval redemption, budget reservation and the operation claim. Nothing is requested
(no approval request, no escalation), redeemed, reserved or sent:

```json
{"check": {"status": "approval_required", "capability_id": "adp_payments.issue_refund",
  "operation_id": "refund:ord_881", "action_digest": "sha256:…", "reason_codes": [],
  "obligations": ["await_approval"], "message": "Approval is required before this effect.",
  "operation_exists": false, "not_evaluated": ["budget_reservation", "operation_claim"],
  "audit_sequence": 41}}
```

`status` is `allowed`, `approval_required`, `escalation_required`, `blocked` or
`rejected`, with the reason codes and obligations dispatch would return. Use it to
offer only the actions an agent or a person may take, to let a planner choose
arguments a policy accepts, or to debug a refusal without causing an effect. Clients
expose it as `run.check_tool_call(...)` (Python) and `run.checkToolCall(...)` (Node).

- **Advisory.** The facts a check reads can change before the call: an approval can
  expire, an operator can revoke the capability. Budget, shared-guarantee capacity
  (`shared_guarantee_capacity` appears in `not_evaluated` for guaranteed capabilities)
  and the operation claim are decided only at dispatch, atomically. A check never
  authorizes anything; only dispatch does.
- **Audited.** Each check appends one `tool_call_check` entry (capability, operation,
  action digest, status, reason codes), so a principal probing which arguments a policy
  allows leaves a record. The intermediate entries a dispatch writes (the authorization
  decision, refusals) are not written for a check.
- **Retries.** `operation_exists: true` means the run already has an operation with
  this id, so dispatch treats the call as that operation's retry (duplicate and
  reconciliation rules apply), not as a new effect.
- **Fencing.** The executor generation header is optional, since a check has no
  effect; when it is sent, a stale executor's check is refused like its dispatch.

### Decisions, evidence and audit export

Report a decision with `POST /v1/runs/{run_id}/decisions` (executor, fenced):
`decision_key`, `decision_version`, `status` (`DECIDED`, `DEFERRED`, `REJECTED`,
`ESCALATED`, `IN_FLIGHT`, `CLOSED`), optional `outcome`/`allowed_outcomes`/`outputs`/
`rationale`, and the `tool_calls` it relied on (`tool_call_id` and `operation_id`).
The gateway verifies each tool call against the run's operation ledgers
(`lineage_unverified` otherwise), takes policy decisions from the pins made at
admission and usage from the run's budget ledger, refuses `DECIDED`/`CLOSED` while the
compiled context's evidence gate for that decision is open (`evidence_gate_open`),
signs the record into the audit chain and returns it with a replay packet.

The gate checks what the run request supplied, not the evidence itself: a requirement
is met by a truthy key in the request's `context` or by an evidence entry labelled
`verified` and `current` by whoever admitted the run. Build the context and evidence in
a service you trust (not the agent), or treat the gate as a check on the agent's
reasoning rather than a proof.

Strict evidence closes the first of those paths:

```toml
[guards]
evidence = "strict"    # or "caller"
```

`strict` refuses a run whose `request.input.context` has a key naming any
`required_evidence` item of a DecisionSpec in its pack, whatever the value
(`422 evidence_in_request_context`, with the names under `detail.requirements`). Supply
those facts as evidence entries instead. The `contextos.enterprise` profile requires
`strict`, and it is the default there; `caller`, the default otherwise, keeps the
compiler's behaviour, including the caller's labels on evidence entries.

Under `strict` those labels are not the caller's either. Each entry carries an
`attestation`: a compact JWS from a configured issuer whose payload is
`{iss, sub, satisfies, content_hash, observed_at, valid_until, source_version}`, with
`content_hash` the `sha256:` hash of the entry's `content`.

```toml
[[evidence_issuers]]
issuer = "https://kyc.example.com"         # exact iss
tenants = ["tenant_acme_prod"]
satisfies = ["identity_verified"]          # the gated names it may vouch for
max_validity_seconds = 86400               # the longest valid_until - observed_at it may claim
algorithm = "EdDSA"                        # asymmetric only
jwks = '''{"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "k1", "x": "…"}]}'''
```

Before compiling, contextosd verifies each entry and sets the labels the compiler
reads. `integrity` is `verified` only when the signature is the issuer's, the issuer
serves the run's tenant, every name the entry `satisfies` is signed and one the issuer
may satisfy, and the content matches its hash. `freshness` is `current` only for a
verified entry with `observed_at <= now < valid_until` within the issuer's maximum
validity, `stale` after `valid_until`, `unknown` otherwise. The entry keeps the signed
times and a `verification` record (`evaluated_at`, `issuer`, `subject`,
`source_version`, the labels and `reasons` such as `expired`, `signature_invalid` or
`content_mismatch`). The replay case stores the relabelled entries, so a replay a day
later reaches the same decision without consulting the clock.

An authentic attestation is not necessarily about this run: a current identity check
for customer A says nothing about a refund to customer B. Bind each requirement to the
subject it concerns, read from the run's own request or run context:

```toml
[[evidence_subjects]]
requirement = "identity_verified"
from = "/request/input/context/customer_id"   # JSON Pointer into {request, run_context}
prefix = "customer:"                           # attestations name "customer:<id>"
canonicalizer = "ascii_casefold"               # or "exact" (default)

[[evidence_subjects]]
requirement = "order_eligible"
from = "/request/input/context/order_id"
prefix = "order:"
```

An entry whose attestation `sub` is missing, or differs from the run's value (after
the prefix and canonicalizer), no longer satisfies that requirement; so does any entry
when the run has no value at `from`. Other requirements the entry satisfies are
unaffected. `verification.subjects` records each check (`bound`,
`evidence_subject_mismatch`, `evidence_subject_missing`). With `from =
"/run_context/user/user_id"` and user binding (`[guards] user_binding = "required"`),
the subject is the user the identity provider says the run acts for. The request's
values are the caller's statement of what the run is about; that the agent then acts
on the same customer or order is what a task authorization's `resource_ids` and
`destination_ids` enforce.

`--check-config` warns when strict evidence has no issuers (no entry can satisfy a
gate), names every gated requirement without an `[[evidence_subjects]]` binding (any
authentic, current attestation satisfies it, whatever it is about), and names every
pack rule that reads a gated name from `request.context`, since strict evidence
refuses that context and the rule can never match.

`GET /v1/runs/{run_id}/evidence` returns the run's admission, lifecycle state, budget
ledger with its compaction archives, and its decisions with replay packets.
`GET /v1/audit/entries?from=&limit=` pages the tenant's signed chain out for SIEM
ingestion; entries verify offline with the published keys.

### Deliver the audit chain to a SIEM, masked

Rather than polling, configure audit sinks: the leader replica delivers every
tenant's chain in order, in signed batches, and masks the payload fields you name.

```toml
[[audit_sinks]]
id = "siem"
url = "https://siem.example.com/contextos"
secret_env = "CONTEXTOS_SIEM_SECRET"      # signs each request, as notifications are
mask = ["email", "/arguments/*/account_number"]
mask_key_env = "CONTEXTOS_SIEM_MASK_KEY"  # at least 32 bytes; required with mask
# kinds = ["authorization_decision", "dispatch_completed"]   # default: every kind
# batch = 100                                                  # 1..=500
# start = "head"                                               # default: "genesis"
```

Each request is `{"sink", "tenant_id", "from_sequence", "to_sequence", "entries"}`
with a `ContextOS-Signature` header (see escalation notifications). A sink never skips
an entry: a refused or failed batch is sent again, with backoff up to five minutes,
before anything later, and its cursor moves only past accepted entries. Delivery is at
least once, so drop duplicates by `(tenant_id, sequence)`. `kinds` filters what is sent;
the cursor still passes the rest. `contextos_audit_sink_batches_total{sink, outcome}`
counts batches.

To send straight to a SIEM's ingestion API, set `format` and the credential it takes;
masking, ordering and retries are the same in every format:

| `format` | `url` | `token_env` holds | Sent as |
|---|---|---|---|
| `contextos` (default) | your receiver | (none) | the batch above |
| `splunk_hec` | `https://splunk:8088/services/collector/event` | an HEC token | one HEC event per entry (`time` from `emitted_at`, `sourcetype` `contextos:audit`) |
| `datadog` | `https://http-intake.logs.datadoghq.com/api/v2/logs` (your site) | an API key | a log per entry, tagged `tenant`, `kind`, `sink` |
| `elastic_bulk` | `https://es:9200/contextos-audit/_bulk` | an API key (`id:key`, base64) | `create` actions with `_id` `<tenant>:<sequence>` |
| `otlp_logs` | an OpenTelemetry collector, `https://otel-collector:4318/v1/logs` | a bearer token, if the collector wants one | one OTLP log record per entry: the entry as its body, `contextos.tenant_id`, `contextos.audit.kind` and `contextos.audit.sequence` attributes |
| `cef` | a collector that accepts newline-delimited text over HTTPS | a bearer token, if it wants one | one ArcSight CEF line per entry: the kind as signature id and name, tenant in `cs1`, sequence in `cn1`, `rt` from `emitted_at`, the entry in `msg` |

`otlp_logs` and `cef` set a severity from the kind: revocations, break-glass grants,
tripped breakers, full indexes, failed audit verification and conflicting facts are
high (CEF 8, OpenTelemetry `ERROR`), refusals, quarantines and timeouts are warnings
(6, `WARN`), the rest informational (3, `INFO`). Through an OpenTelemetry collector the
same records reach any logs backend, including those that store OCSF. There is no
native OCSF format: its API Activity class requires cloud, source endpoint and
threat-intelligence attributes that an audit entry does not have, and ContextOS does
not invent them.

```toml
[[audit_sinks]]
id = "splunk"
url = "https://splunk.example.com:8088/services/collector/event"
format = "splunk_hec"
token_env = "CONTEXTOS_SPLUNK_HEC_TOKEN"
secret_env = "CONTEXTOS_SIEM_SECRET"
mask = ["email"]
mask_key_env = "CONTEXTOS_SIEM_MASK_KEY"
```

The credential is sent only in its header and never logged. Elasticsearch drops a
redelivered entry by its `_id`; a bulk reply with a failed item is not accepted, so the
batch is sent again (items already created answer 409 and count as delivered). Splunk
and Datadog may receive an entry twice after a retry; deduplicate on `tenant_id` and
`sequence` in search.

`mask` names payload fields: an entry starting with `/` is a JSON Pointer where `*`
matches any member or index; any other entry is a member name masked wherever it
occurs. A masked value becomes `masked:hmac-sha256:<hex>`, an HMAC of its canonical JSON
under the sink's mask key: equal values give equal tokens, so the SIEM can still
correlate one customer across entries, and without the key a token cannot be tested
against guesses. A masked entry says so in `masked: {scheme, paths}`.

Masking keeps the chain verifiable. An entry's record hash covers its payload's digest,
not the payload, so a masked copy still proves its place in the chain and its
signature. `ctx audit-verify` checks every spine and every unmasked payload, and lists
the masked entries under `payload_unverified_sequences`: their payloads are the sink's
masked copy, not evidence of what was recorded. To prove a masked payload, fetch the
entry from `GET /v1/audit/entries`.

### Archive the audit chain

Audit records often have to be kept for years, and beyond the reach of the people who
run the runtime. `[audit_archive]` seals each tenant's chain into signed segments in
an S3 bucket (or a store speaking the S3 API) or in a directory:

```toml
[audit_archive]
destination = "s3"                  # or "directory", with directory = "/mnt/archive"
prefix = "contextos/audit/"         # default
# segment_entries = 10000           # entries per segment at most
# seal_after_minutes = 60           # seal a shorter segment once its oldest entry is this old
[audit_archive.s3]
bucket = "acme-audit-archive"
region = "eu-west-1"
object_lock_days = 2555             # compliance-mode Object Lock: seven years
# endpoint = "https://minio.internal:9000"   # S3-compatible stores (path-style)
# access_key_id_env = "AWS_ACCESS_KEY_ID", secret_access_key_env = "AWS_SECRET_ACCESS_KEY",
# session_token_env = "AWS_SESSION_TOKEN"
```

- **What is written.** `<prefix><tenant>/<first>-<last>.jsonl` holds the entries
  exactly as the chain does. `<first>-<last>.manifest.json` names the range, the hashes
  at both edges, the SHA-256 of the segment, and the digest of the previous segment's
  manifest. It is signed with the runtime's audit key. The manifests form their own
  chain from the tenant's genesis entry, so a segment that is missing, replaced,
  reordered or changed by one byte is detected.
- **Anchor.** With `object_lock_days`, each object is written in Object Lock
  compliance mode: until then, nobody can delete or overwrite it, the bucket's owner
  and the runtime's operators included. The bucket must have Object Lock enabled. Each
  upload carries `x-amz-checksum-sha256`, so a body changed in transit is refused.
- **Delivery.** The leader replica seals and writes. A segment's range and seal time
  are recorded before it is written. If a replica stops mid-write, the next leader
  writes byte-identical objects, so a write-once bucket never holds two versions of a
  segment. Nothing is skipped: a failed write is retried with backoff.
  `GET /v1/audit/archive` (`audit:read`) reports `archived_through`, `head`, `waiting`
  and `segments`. `contextos_audit_archive_segments_total{outcome}` counts segments
  sealed and writes that failed.
- **Verifying.** Copy the archive and check it offline against the published keys,
  retired keys included:

  ```sh
  aws s3 sync s3://acme-audit-archive/contextos/audit/ ./archive/
  curl -H "Authorization: Bearer $KEY" "$CONTEXTOS/v1/audit/keys" > keys.json
  ctx audit-verify-archive --dir ./archive --keys keys.json
  ```

  It checks every manifest's signature and link, every segment's bytes, and every
  entry's hash, signature and link from genesis, across segment boundaries. It exits
  non-zero and names the segment when anything does not hold.
  `./examples/audit-archive/run.sh` runs a real gateway through it.

The archive holds payloads unmasked, as the chain does: grant access to the bucket as
you would to the audit chain itself. Entries stay in the runtime's store as well,
unless you trim them.

### Trim archived entries from the store

The store's audit log otherwise grows for ever. With `trim_after_archive`, entries
leave the store once they are archived and old enough:

```toml
[audit_archive]
# ...destination as above
trim_after_archive = true
keep_days = 183        # default; less is refused outside development
```

- **What is trimmed.** One archived segment at a time, oldest first, and only when
  all of these hold: the leader read the segment and its manifest back from the
  archive and they are, byte for byte, what the store holds for that range; on S3
  with `object_lock_days`, both objects report compliance-mode Object Lock retention
  that has not run out (grant the runtime `s3:GetObject`, `s3:GetObjectRetention` and
  `s3:ListBucket` on the prefix); the segment's newest entry is older than
  `keep_days`; every audit sink and webhook has delivered it; and the tenant has no
  active legal hold (see [Legal holds](#legal-holds): while any hold is active, the
  tenant's whole chain stays in the store). The head entry is never trimmed.
- **Six months by default.** Article 19 and Article 26(6) of the EU AI Act
  ([Regulation (EU) 2024/1689](https://eur-lex.europa.eu/eli/reg/2024/1689/oj)) require
  logs to be kept for at least six months. A `keep_days` under 183 is refused unless
  `[server] mode = "development"`. The archive keeps everything regardless, under its
  own Object Lock retention.
- **The anchor.** The store keeps the last trimmed entry as its anchor, with the
  segment's object name and manifest digest. `GET /v1/audit/verify` checks the anchor's
  hash and signature and verifies the rest of the chain from it, and reports
  `trimmed_through`. On PostgreSQL the anchor only moves forward, and the audit log's
  immutability trigger lets a trim delete rows at or below its tenant's anchor and
  nothing else (migration `0005_audit_trim.sql`).
- <a id="verifying-a-long-chain"></a>**Verifying a long chain.** One request verifies for
  half of `[server] request_timeout_ms`, then answers `202` with `"verified": null`, how
  far it got and `next`; repeat with `?after=<next>` until the answer is `200`
  (`"verified": true`) or `409` (the chain does not verify). Only `200` says the whole
  chain is intact. A store that cannot be read is `503`, not a broken chain.

  An intact chain proves that nothing before its last entry changed, not that nothing
  followed: someone who can delete rows can delete the newest ones. A chain that ends
  before its last archived entry answers `409`. For the entries since, compare
  `entries` with a record kept elsewhere: Tower pins the last entry it verified and
  reports `history_truncated`, and an audit sink holds what it was sent.

  ```sh
  after=""
  while :; do
    r=$(curl -sG "$URL/v1/audit/verify" -H "authorization: Bearer $KEY" ${after:+--data-urlencode "after=$after"})
    after=$(jq -r '.next // empty' <<<"$r"); [ -n "$after" ] || break
  done; jq . <<<"$r"
  ```
- **Reading a trimmed range.** `GET /v1/audit/entries` answers `410 audit_trimmed`
  for a `from` at or below the anchor, with `trimmed_through`, the anchor entry and its
  segment in `error.detail`; page from `trimmed_through + 1`, and read older entries
  from the archive. Tower, meeting a trimmed runtime for the first time, checks the
  anchor's signature and reads on from it. Each trim is audited as `audit_trimmed`
  (range, entries removed, segment, manifest digest).
- **Verifying archive and store as one chain.** Export the store and check that it
  continues the archive:

  ```sh
  curl -H "Authorization: Bearer $KEY" "$CONTEXTOS/v1/audit/entries?from=$((TRIMMED + 1))&limit=1000" \
    | jq '.entries' > store.json        # page through `next` for longer chains
  ctx audit-verify-archive --dir ./archive --keys keys.json --tenant acme --entries store.json
  ```

  Entries both hold must be identical, and the store's must link on from the archive's
  last entry; a gap or a difference is refused. To build an evidence pack or an
  incident export that reaches into a trimmed range, concatenate the archive's
  `.jsonl` segments with the store export (`jq -s` over the lines) and pass that to
  `ctx audit-verify`, `ctx evidence-pack` or `ctx incident-export`.
- **Metrics.** `contextos_audit_archive_segments_total{outcome}` also counts
  `trimmed` and `trim_failed` (a segment that did not read back as the store holds
  it, or a store error; retried with backoff). Alert on `trim_failed`.

### Completing and cancelling runs

- `POST /v1/runs/{run_id}/complete` (executor, fenced) succeeds only when no effect is
  unknown or partial, every delegated child is closed and nothing is in flight;
  otherwise `409` with `required_effect_unsatisfied`, `children_unsettled` or
  `effects_in_flight`.
- `POST /v1/runs/{run_id}/fail` (executor, fenced) marks the run failed.
- `POST /v1/runs/{run_id}/cancel` (scope `admit`, no generation needed) fences the
  executor, cancels and closes every child (settling its spend into the parent), and
  acknowledges once dispatch has stopped. If an effect is still in flight the run stays
  `cancel_requested` with `retry_cancel_after_dispatch_settles`; call it again.

A run with 128 unresolved effects pauses new dispatch until some are reconciled.

### Bind the run to what the principal asked

Broker grants say what an agent *may* do. They don't say what its principal asked for
in this run. Pack rules that read `request.context` see what the request *stated*, not
the arguments the agent later sends. Agents routinely go beyond the request without
any attack: [AuthorizationBench](https://arxiv.org/abs/2610.27548) measured this in
19% of trajectories across current models and harnesses, independent of reasoning
effort. Agents that asked the user often asked only after acting.

Admit the run with a `task_authorization`. It holds `AuthorityGrant` scopes describing
what was asked, fixed before the agent acts:

```json
"task_authorization": {
  "issued_by": {"principal_id": "usr_771", "principal_type": "person",
                "trust_domain": "contextos.dev", "tenant_id": "tenant_acme_prod"},
  "out_of_scope": "deny",
  "scopes": [{"root_run_id": "run_demo_1", "purpose_ids": ["support.refund"],
    "capability_ids": ["adp_payments.issue_refund"], "resource_ids": ["ord_881"],
    "destination_ids": ["cus_77"], "classification_labels": ["CONFIDENTIAL"],
    "argument_constraints": [], "amount_ceiling": {"minor_units": 120000, "currency": "INR"}}]
}
```

Every effect must then fall inside one of the scopes, checked on the actual action
binding with the same rules as broker grants.

- **Outside the scopes:** the action is refused (`outside_task_authorization` plus the
  dimension, such as `task_scope_amount` or `task_scope_resource`). With
  `"out_of_scope": "ask"`, it instead pauses for an exact approval of that action
  (obligations `await_approval` and `confirm_with_principal`), so the principal is
  asked *before* it happens. The clients surface that pause as an approval, so each
  framework's human-in-the-loop path handles it.
- **Read-only capabilities** need no scope unless `"read_only": "scoped"`.
- **It only narrows.** A task authorization never widens what the broker grants, so
  whoever supplies it needs no extra trust. Derive it from the principal's confirmed
  instruction, and cite that confirmation in `confirmation_ref`.
- **What it is bound to:** every authorization decision composes a `task_authorization`
  guardrail outcome, and action bindings, approvals and control attestations name its
  pinned reference (`policy_refs`). `run_admitted` records the references.
- **Delegated runs** keep their parent's task authorizations and may only add narrower
  ones.

**Limits on the task as a whole.** Scopes bound each action; a scope with an INR 1200
ceiling still admits a refund of 1100 followed by one of 1200. When the principal
asked for a total ("refund up to INR 1200"), or for a number of actions ("send one
reply"), add `limits`:

```json
"limits": {"max_effects": 1, "amount_total": {"minor_units": 120000, "currency": "INR"}}
```

- **What counts:** every effect of the run that issued the task authorization and of
  the runs delegated from it, inside the scopes or approved outside them. Reads are not
  counted. An effect in another currency than `amount_total` exceeds it. Amounts and
  resources are read through the capability's `amount` and `resource_pointers`: a
  capability that declares no amount passes every ceiling and total, and one with no
  resource pointers passes every resource list. `--check-config` warns about each
  effectful capability missing either.
- **When it is checked:** at authorization (an effect past a limit is outside the task:
  `task_scope_extent`, denied or, with `ask`, waiting for an exact approval), and again
  when the effect is charged, after its operation is claimed and before it is sent. The
  charge is a compare-and-swap, so of parallel effects racing for the last of a limit
  only one is sent. An approved effect is charged even past the limit.
- **When it is returned:** when the provider definitively did not apply the effect,
  either at dispatch or when reconciliation later settles an unknown outcome as
  `not_applied`. An unresolved `unknown` or `partial` outcome keeps its charge. A retry
  of the same operation is not charged twice.
- **Corrections:** lowering a limit narrows the authorization; raising or dropping one
  widens it. What the task already used carries over.

**Corrections mid-run.** When the principal corrects the task (another recipient, a
lower amount, a goal that changed), replace the run's own task authorization with
`PUT /v1/runs/{run_id}/task-authorization`, sending
`{"expected_revision": n, "task_authorization": {…}}` (0 as admitted). The response
says whether it `narrowed` or `widened` and gives the new revision.

- **Narrowing** is open to the executor's own key (`dispatch`): an agent may always
  restrict itself. Narrowing means every scope narrows a current one, reads are no
  less scoped, `deny` is not replaced by `ask`, and every limit is kept and no higher.
  A scope without `amount_ceiling` authorizes no amount, so adding a ceiling to it
  widens.
- **Widening** needs a key with the `authorize` scope and neither `admit` nor
  `dispatch`, so whoever runs the task cannot enlarge it. It also needs the
  principal's `confirmation_ref` and the same `issued_by`. Give `authorize` to the
  service that talks to the principal (your app backend), never to the agent's
  orchestrator. The configuration refuses a principal holding `authorize` together
  with `admit` or `dispatch`.
- **Old approvals and claims stop applying.** The task reference is part of every
  action digest, so an approval given under the previous authorization (say, for
  the old recipient) no longer matches. An operation claimed under it cannot be
  retried as the same operation; reconcile it instead.
- **Who issued it is fixed.** An amendment that changes `issued_by` or
  `confirmation_ref` counts as widening, however narrow its scopes, so whoever runs
  the task cannot rewrite the record of who authorized it.
- **What is recorded:** each amendment is audited as `task_authorization_amended`,
  with the old and new references, the change, the amending principal and the
  confirmation. The record is appended before the amendment takes effect, so none
  goes live unrecorded; if the commit then fails, a best-effort
  `task_authorization_amendment_aborted` follows, and the run's admission (its
  revision and the referenced digest) is the authority on what applies. A delegated run's inherited authorizations never change; it may only
  amend its own.

**Measuring it.** Proposals outside the task show up in
`contextos_dispatch_refusals_total{reason="outside_task_authorization"}`, broken down
by `task_scope_*` (`task_scope_extent` when the task's limits are reached). Asks that a principal later approved are your over-asking (the
"incorrect denials" of an adoption trial). Corrections are counted in
`contextos_task_authorization_amendments_total{change}`.

`[guards] require_task_authorization = true` refuses runs that can apply effects
without one (`task_authorization_required`). The Python and Node clients build the
shape with `task_authorization(...)`/`task_scope(...)` (`taskAuthorization`/`taskScope`).

### Gate effects on what the agent has read

Text an agent reads can steer it: a support ticket, a web page or an email can carry
instructions. Nothing screens that reliably, so `[guards.information_flow]` does not
judge content. It tracks what each run's agent has received and decides what the run
may do next, before any provider is called.

Each run carries two labels that only rise:

- **integrity**: `trusted` until the agent receives output from a capability whose
  manifest does not declare `"output_integrity": "trusted"`. Undeclared output is
  untrusted.
- **classification**: the most sensitive `output_classification` the agent has
  received (`PUBLIC` < `INTERNAL` < `CONFIDENTIAL` < `RESTRICTED`; default
  `INTERNAL`).

Label capabilities in their manifests:

```json
"flow": {"output_integrity": "trusted", "output_classification": "CONFIDENTIAL", "egress_ceiling": "INTERNAL"}
```

Declare `trusted` only for output your own systems produce (a ledger balance, an order
status). Never declare it for free text that customers, the web or email could have
written. `egress_ceiling` is the most sensitive data the capability may carry out when
it `sends_data` or names recipients (`destination_pointers`).

```toml
[guards.information_flow]
mode = "enforce"             # or "observe": audit only
untrusted_effects = "ask"    # an effect after untrusted input: allow | ask | deny
classified_egress = "deny"   # data above a sink's egress_ceiling: allow | ask | deny
rule_of_two = true           # untrusted + CONFIDENTIAL + egress/external effect: ask at least
initial_integrity = "trusted"
initial_classification = "PUBLIC"
```

The guard composes a guardrail outcome (`rule_id: information_flow`) with the run's
other policy outcomes, so `ask` is an approval of the exact action digest, and `deny`
is a denial. Reason codes say which rule matched: `flow_untrusted_effect`,
`flow_classified_egress`, `flow_rule_of_two`. Every match is audited
(`information_flow_decision`) with the run's labels, never the content. Use `observe`
first to see how often each rule would match before enforcing it.

- Read-only calls stay allowed in an untrusted run unless they send data out. A search
  whose query leaves the deployment counts as egress.
- A delegated child starts with its parent's labels. When it closes, its labels flow
  back into the parent, except when the parent rejects the output of an
  `isolate_until_accepted` child.
- Each run pins the runtime guards' policy it was admitted under (`guard_policy_ref`,
  which also covers the action monitor), and every decision cites it. A run admitted
  while no runtime guard was on cannot cite it, so a call the guard would not allow is
  refused (`flow_policy_unpinned`) rather than approved.
- Labels are per run, not per value. The guard cannot tell which argument came from
  which output, so it errs towards asking. Labels never fall within a run, so start a
  new run for work that must not inherit what an earlier step read.
- At startup, contextosd lists the capabilities that declare no `flow` labels.

#### Presets for GitHub, databases and CRMs

The tool sets where the "lethal trifecta" bites (an agent that reads text outsiders
wrote, holds private data, and can send data out) have presets. `ctx init-tool
--preset github|database|crm` labels a drafted manifest's `flow` (and `sends_data`) by
the tool's name, and says in the description's review text which rule matched and
why. Output is never labelled trusted. A tool no rule matches gets no labels.

| Preset | Rule (first matching word wins) | Output | Egress ceiling | Sends data |
|---|---|---|---|---|
| `github` | writes: `create`, `add`, `update`, `push`, `merge`, `fork` | untrusted `INTERNAL` | `PUBLIC` | yes |
| | repository contents: `file`, `contents`, `code`, `commit`, `diff`, ... | untrusted `CONFIDENTIAL` | `INTERNAL` | no |
| | issues, pull requests, comments: `issue`, `pull`, `comment`, `search`, `get`, `list`, ... | untrusted `PUBLIC` | `INTERNAL` | no |
| `database` | `export`, `dump`, `backup`, `copy` | untrusted `CONFIDENTIAL` | `INTERNAL` | yes |
| | `query`, `select`, `read`, `execute`, `get`, `list`, ... | untrusted `CONFIDENTIAL` | `INTERNAL` | no |
| | `insert`, `update`, `delete`, `create`, ... | untrusted `CONFIDENTIAL` | `INTERNAL` | no |
| `crm` | `send`, `notify`, `sms`, `publish` | untrusted `INTERNAL` | `INTERNAL` | yes |
| | contacts, leads, accounts, cases, notes: `get`, `list`, `search`, `contact`, ... | untrusted `CONFIDENTIAL` | `INTERNAL` | no |
| | `create`, `update`, `assign`, `close`, `log`, ... | untrusted `CONFIDENTIAL` | `CONFIDENTIAL` | no |

With these labels and the default policy, an agent that reads an issue and comments
on it is asked first (untrusted text steers an effect). An agent that reads an issue,
then private code, then opens a pull request is denied (`flow_classified_egress`,
`flow_rule_of_two`): the injected-issue attack on coding agents. An agent that read a
CRM contact cannot email it out. The GitHub preset assumes public repositories for
issue text and treats every write as public; raise `output_classification` to
`INTERNAL` for issues of private repositories, and the egress ceiling of writes to
repositories that are never public. Review preset labels like every other field.

#### Regulated data categories and where they may go

Beside the level, a run tracks which categories of regulated data it has read: `pii`,
`phi`, `pci` and `secrets`. Declare them on the tools that return such data, and the
destination of the tools that send data out:

```json
"flow": {"output_classification": "CONFIDENTIAL", "output_categories": ["pii"]}
"flow": {"egress_ceiling": "CONFIDENTIAL", "egress_vendor": "mailer_eu", "egress_region": "eu"}
```

Boundaries say where each category may go:

```toml
[guards.information_flow]
initial_categories = []              # e.g. ["pii"] when every request carries personal data
[[guards.information_flow.boundaries]]
categories = ["pci"]
capabilities = ["adp_payments.charge"]       # only the payment processor
[[guards.information_flow.boundaries]]
categories = ["pii", "phi"]
vendors = ["mailer_eu"]                       # a declared vendor in a declared region
regions = ["eu"]
verdict = "ask"                               # default "deny"
```

An egress call (the capability `sends_data` or names recipients) in a run that has
read a boundary's category, through a capability the boundary does not clear, gets
the boundary's verdict (`flow_category_boundary`): denied, or an approval of the exact
call. A capability is cleared when the boundary names it, or when its declared vendor
and region are both cleared; one that declares neither is not. Categories only rise
within a run, pass to delegated children and back, and appear in the audit facts.
They are metadata the manifests declare: the runtime never inspects the data, so a tool
that returns personal data without saying so is not caught (see SCOPE.md).

### Delegating to child runs (subagent lanes)

Admit a child with the usual `POST /v1/runs` body for the child, plus an
`AgentDelegationEnvelope` under `delegation`. The child's budget and deadline come
from the envelope (`sub_budget`, `expires_at`), not the request. The gateway refuses a
delegation whose capabilities, deadline or sub-budget exceed the parent, whose issuer
is not the parent's agent or whose subject is not the child's, or whose
`parent_claim_hash` is not the parent's `compiled_context_hash`. The sub-budget is
reserved from the parent before the child exists. The child's tool surface is narrowed
to the envelope's capabilities and classification ceiling, and `read_only` children
get no effectful capabilities at all.

Child actions are authorized like any other, against grants from your authority
broker: the broker must return a grant chain from the root mandate to the child's
agent, each grant narrowing its parent (`parent_grant_ref`), and must list the
gateway's principal among `trusted_observers` so the run links the gateway attests are
accepted. Brokers receive `root_run_id`, `parent_run_id`, `delegation_id` and
`ancestry` with each request.

Close a child with `POST /v1/runs/{child}/close` and `{"decision": "accept"}` (or
`"reject"`). Closing locks the child's remaining capacity so nothing more can be spent,
settles the child's usage into the parent and releases the rest. A child with
unresolved effects cannot close (`409`, `delegation_effects_unresolved`) until they are
reconciled.

Register the schemas delegations name in `scope.output_schema_ref`:

```toml
[[result_schemas]]
ref = "schema://orders/refund-evidence.v1"
path = "schemas/refund-evidence.v1.json"
```

A child whose envelope names a registered schema can then be accepted only if it
recorded at least one decision and every decision's `outputs` conform to it
(`child_output_invalid` otherwise, checked again once the child's capacity is locked);
the parent can still reject it. Once any schema is registered, and always in
production mode, a delegation naming an unregistered one is refused
(`output_schema_unregistered`). A schema that does not
compile stops startup.

### Tools that ask for input

An MCP tool may answer `input_required` instead of running. The result is `paused` with
`provide_requested_input`, and `output.result.inputRequests` holds the questions. Answer
them by resending the *same* tool call with the answers:

```sh
curl -X POST …/v1/runs/$RUN/operations/$OP/input -d '{"tool_call": <the original call>,
  "input_responses": {"reason": {"action": "accept", "content": {"reason": "damaged"}}}}'
```

The continuation is a new attempt of the same operation and is governed again end to
end. Answers cannot change the action: a call with different arguments, destination or
amount is refused. Answers must match the requested keys and schema, each request can
be answered once, and form fields that look like secrets (passwords, PINs, codes) are
refused outright. Only form elicitation is supported. Each answered round uses one of
the capability's `recovery.max_attempts`, so a capability that may ask for input needs
`max_attempts` of at least rounds + 1 and a `retry_delays_seconds` entry of `0` per
round. The responder and a digest of the answers are audited, not the answers.

### Reconciling unknown effects

A `paused` result with `reconcile_effect_before_retry` means the effect may or may not
have happened (lost response, timeout, an effectful tool error, an MCP task still
running, or an HTTP `202`/`206`/`207`: acceptance is not completion). The operation's budget stays reserved and retries are refused until it is
resolved:

```sh
# Ask the provider (MCP tasks/get on the task handle, or the HTTP status endpoint below)
curl -X POST …/v1/runs/$RUN/operations/$OP/reconcile -d '{"source":"provider"}'
# Or assert the outcome you verified, citing the evidence (recorded with your identity)
curl -X POST …/v1/runs/$RUN/operations/$OP/reconcile -d '{"source":"operator",
  "outcome":"not_applied","evidence_ref":{"artifact_type":"provider_ledger_extract",
  "artifact_id":"payments-2026-10-20","version":"1","sha256":"sha256:…"}}'
```

An HTTP provider that answers `202` can be queried too when the capability's reviewed
manifest declares its completion contract. The adapter then sends
`GET {endpoint}/{status_tool}/{id}`, where `id` is the `id` from the `202` body, and
reads the job state at `state_pointer`:

```json
"recovery": {"strategy": "query", "max_attempts": 1, "retry_delays_seconds": [],
  "completion": {"status_tool": "refund_status", "state_pointer": "/state",
    "confirmed": ["succeeded"], "partial": ["partially_refunded"], "not_applied": ["canceled"]}}
```

Only listed states settle the effect. List under `not_applied` only terminal states in
which the provider guarantees the job will never apply. Any other state, a missing job
(`404`) or a failed lookup stays unknown, because absence is not proof of
non-application.

The same contract decides a finished `2xx`, and every effectful HTTP capability must
declare it. A provider may answer `200` with a body that says `pending` or `failed`,
so a success status alone never confirms an effect. The body's state at
`state_pointer` decides the outcome: listed states settle it, and any other state, or
a missing one, stays unknown and keeps the body's `id` for the lookup. `contextosd`
refuses to start with an effectful capability on an HTTP adapter whose manifest has no
`completion`, and the adapter does not send such a call. Read-only HTTP capabilities
need none: a `2xx` other than `202`, `206` or `207` stands.

A client error from an effectful HTTP capability is unknown too, unless the manifest
lists that status. The same applies to HTTP client errors from an MCP endpoint. HTTP
does not promise that a handler which answered `400` or `422` changed nothing first. Treating such an answer as not applied would release shared
exposure and permit a retry that applies the effect twice. List only the statuses the
provider documents as returned before any effect:

```json
"recovery": {"strategy": "manual_reconcile", "max_attempts": 1, "retry_delays_seconds": [],
  "not_applied_statuses": [400, 401, 403, 422]}
```

Read-only capabilities have no effect to apply. For them, `400`, `401`, `403`, `404`,
`405`, `413`, `415` and `422` remain definitive.

#### Migrating an HTTP integration

Every effectful capability on an `http` adapter needs `recovery.completion`, and
`contextosd` refuses to start without it. The startup error names the manifest, the
capability and the adapter, so starting once lists what to migrate. For each capability:

1. Find the field in which the provider reports the effect's state. Most providers
   return the same resource from the call and from a status lookup, for example a
   refund object with `status: pending | succeeded | failed | canceled`.
2. Declare where to read it and which states are final. List under `not_applied` only
   states in which the provider guarantees the effect did not and will not apply.
   Leave out states such as `failed` unless the provider documents that. An unlisted
   state stays unknown and is reconciled, which is the safe outcome.

   ```json
   "recovery": {"strategy": "query", "max_attempts": 1, "retry_delays_seconds": [],
     "completion": {"status_tool": "refunds", "state_pointer": "/status",
       "confirmed": ["succeeded"], "not_applied": ["canceled"]},
     "not_applied_statuses": [400, 401, 403]}
   ```

3. Optionally list in `not_applied_statuses` the client errors the provider documents
   as returned before any effect (see above).
4. Deploy the updated manifest to every replica. Operations that were already unknown
   before the upgrade keep their state; reconcile them as before.

A provider that reports no state cannot have its success checked. Put such a provider
behind an MCP server or a service that does report a state, rather than declaring a
contract its responses cannot satisfy: every call would stay unknown.

#### MCP tools that report a state

A finished MCP result without `isError` is the tool saying it succeeded, but a tool
can finish while its job is still `pending`, or report `failed` in its content. When
an effectful MCP capability declares `recovery.completion`, the state at its
`state_pointer` inside `structuredContent` decides, as for HTTP: a listed state
settles the call, and a missing or unlisted one stays unknown and is reconciled.
`status_tool` is not needed (MCP looks tasks up with `tasks/get`):

```json
"completion": {"state_pointer": "/status", "confirmed": ["succeeded"],
  "not_applied": ["canceled"]}
```

`[guards] require_completion_contracts` (on in production, off in development)
refuses to start with an effectful MCP capability that has no completion contract.
Without one, a result without `isError` is confirmed.

`status` is `resolved`, `pending` (still running), `no_change` (nothing unknown to
resolve; conflicting facts need escalation) or `rejected` with reasons such as
`reconcile_requires_operator`. A recorded fact cannot be overwritten by a later
contradicting assertion. Grant `reconcile` only to operators and automation that verify
outcomes at the provider.

Whoever ran the agent cannot release what its effect holds on its own word: the
principal that admitted the run may ask the provider or assert `confirmed`, and its
assertion of `not_applied` or `partial` is refused (`403 reconcile_not_independent`).
Give on-call or reconciliation automation its own key with `reconcile`; it does not
admit the run, so it sends no executor generation (`Client.reconcile(run_id, …)` in
the Python client). Either way, `not_applied` for an attempt whose dispatch started and
recorded nothing is refused (`dispatch_active`) and needs an attestation of absence.

An attempt whose dispatch started and which recorded nothing (its executor died
mid-call) is refused as `dispatch_active`: the call may still land. If the provider's
records show no effect, a principal with the `attest` scope (never together with
`admit` or `dispatch`) releases it with `POST
…/operations/$OP/attest-absence`, citing the records and the time they were checked
through: at least the attempt's start plus the capability's timeout plus 5 minutes.
It advances the run's executor generation, so the executor that sent the call must
take the run over, and is signed as `effect_absence_attested` before anything else
changes. A dispatch that stalls more than 120 seconds before calling the provider
sends nothing (`dispatch_stalled`). See "Attesting absence" in
[shared guarantees](SHARED_GUARANTEES.md).

### Upgrading a capability with operations open

An operation keeps the `capability_ref` it was claimed under, and a retry under any
other version is refused (`operation_binding_mismatch`): the new version may read the
same arguments differently, and an approval of the old action does not cover it. The
new version starts new operations only. Before pinning it, list the old version's
open operations (hold inspection, or runs still `running`) and decide for each:
resolve it under the old version, or let it be refused and start new, separately
approved work.

To resolve operations after the upgrade, keep the old manifest in
`retired_capabilities`:

```toml
capabilities = ["deploy/capabilities/issue_refund-v4.json"]
retired_capabilities = ["deploy/capabilities/issue_refund-v3.json"]
```

A retired version is used only to reconcile, attest and record operations claimed
under it, with its own adapter, protocol tool, completion contract and timeout. It is
never dispatched, and the startup guards for dispatched tools do not apply to it.
Without it, those operations are refused as `capability_not_pinned` and what they hold
stays held. Remove it once none of its operations is open.

### Compensating applied effects

When a workflow fails after some effects applied, undo them with the compensations
their manifests declare: `run.compensate(operation_id)` for one effect, or
`run.compensate_all()` to compensate the run newest first, stopping at any effect in
doubt. Each compensation is a new governed operation with its own authority, policy,
approval and budget, and runs at most once per effect. See
[COMPENSATION.md](COMPENSATION.md).

### Outcome contracts

A provider confirming a refund call says it accepted the call, not that the refund
posted to the right order for the right amount. A capability can require that from a
second source, a witness, before the run counts the effect as done:

```json
"outcome": {"witness": "https://ledger.internal.example", "postcondition": "refund_posted",
            "within_seconds": 900, "binds": "effect", "on_missed": "escalate"},
"recovery": {"reference_pointer": "/refund_id", …}
```

- **What a reading establishes (`binds`, required).** `"effect"`: this particular
  effect completed. The reading must name, as `receipt`, the provider's own reference
  for the effect, which the runtime takes from the finished result at
  `recovery.reference_pointer` (MCP `structuredContent`, or the HTTP body; required
  with `"effect"`), and one reading closes one effect
  (`outcome_attestation_reused`). Two equal refunds of one order need two readings.
  `"state"`: the resource is in the postcondition's state; one reading taken after
  several effects on the resource may close each of them. Use `"effect"` for money
  movement.
- **The witness** is an `[[evidence_issuers]]` issuer whose `satisfies` lists the
  postcondition; contextosd refuses to start otherwise.
- **After the effect is applied** (confirmed or partial, at dispatch or by
  reconciliation), the outcome is pending (audited `outcome_pending`) and
  `complete` refuses with `outcome_pending`. Before dispatch the contract is recorded
  for the action; a call that cannot be recorded is refused (`outcome_index_full`).
  The operation ledger is the source of truth: the deadline runs from the ledger's
  first observation of the effect, so a process that crashes before recording the
  outcome loses neither it nor its clock; while the ledger has not resolved the effect,
  `complete` still refuses; an effect the provider definitively did not apply (or that
  was never dispatched) retires its outcome (`not_applicable`) and frees its place in
  the run's and tenant's limits (1,024 and 9,000 open outcomes). The outcome is owed
  by one attempt at a time: a retry takes it over before it is claimed and arms it
  before anything is sent, so the earlier attempt's negative result never retires the
  retry's outcome. A dispatch that stops between recording the outcome and arming it
  (a crash, a stalled process) has its outcome abandoned after 300 seconds
  (`outcome_abandoned`), which frees its place; if that dispatch resumes, it refuses
  the call with `outcome_not_armed` and sends nothing, and the call can be sent again.
- **The witness, or a service relaying its signed reading** (the scope is
  `outcome:report`; the signature is what is trusted), posts `{"attestation": "<JWS>"}`
  to `POST /v1/runs/{run_id}/operations/{operation_id}/outcome`. The payload is
  `{iss, sub, satisfies, observed_at, valid_until, amount?, receipt?}`. It is accepted
  when the witness signed it, serves the tenant and signed the postcondition, it is
  current, `sub` is the action's resource (the shared guarantee's canonical resource
  when the capability has one), `amount` (`{minor_units, currency}`) is the action's
  amount when it has one, it was observed after the effect applied and, for
  `"effect"`, `receipt` is the effect's reference (`outcome_receipt_mismatch`;
  `outcome_receipt_missing` when the provider reported none, which leaves the outcome
  to its escalation). Accepted, it is audited (`outcome_witnessed`, the token by
  digest) and the run may complete.
- **Past `within_seconds`**, the governance sweep opens one escalation for the
  operation (`reason_codes: ["outcome_missed"]`), which notifications deliver like any
  other. The outcome stays pending: a late reading still closes it (`late: true`).
  Each pass reads up to 1,000 open outcomes from where the last one stopped, so an
  overdue outcome is reached within `ceil(open / 1000)` passes however many others
  are not yet due.
- **Decisions and evidence.** A `DECIDED` or `CLOSED` decision citing such an effect is
  refused with 409 `outcome_pending` until it is witnessed; then its tool lineage entry
  cites the reading (`artifact_refs: ["outcome:<attestation digest>"]`) and the replay
  transcript binds it. The run's evidence bundle lists its `outcomes`.
- **Signing readings while you build a witness:** `ctx attest --claims claims.json
  --seed-env SEED` prints the compact EdDSA JWS and the JWK Set to configure. The
  clients relay a reading with `Client.report_outcome(run_id, operation_id, token)`
  (Python) or `run.reportOutcome(operationId, token)` (Node).

[examples/outcome-witness](../examples/outcome-witness/README.md) runs the refund
this way: the provider confirms, the run waits, the ledger's reading closes it.

## 4. Integrate your services

Dispatch needs three fact services you operate (see `crates/contextos-adapters/src/remote.rs`
for the request/response contracts and `examples/support-refund/dev_services.py` for a
minimal, development-only implementation):

- **Authority broker** — verifies the agent's mandate and returns grants plus verified,
  current, unrevoked observations for the exact binding.
- **Control plane** — attests that each required independent control (isolation, egress
  mediation, data-flow policy…) is active for this action digest and pinned policy.
- **Approval service** — opens requests bound to the action digest and returns verified
  decisions and approver entitlements. With `[guards.approval_step_up]`, approvals
  above an amount, or of named capabilities, count only after a strong, recent
  sign-in by every approver.
  - **What the service reports.** Beside the decisions, an `assurance` map keyed by
    `approval_id`: `{"acr", "amr", "auth_time"}` from the approver's ID token.
  - **Rule.** Each approved decision needs an accepted `acr` or `amr` value, and an
    `auth_time` at most `max_age_seconds` before it.
  - **Otherwise.** The approval is not used. The call waits for an approval again
    (`approval_step_up_required`, obligation `approve_with_step_up`), and the refusal
    is audited (`approval_step_up_refused`).

  ```toml
  [guards.approval_step_up]
  # Minor units of the action's bound amount, per currency. An amount in a currency
  # without a threshold always needs step-up.
  amount_at_least = [{ currency = "USD", minor_units = 100000 }]
  # capabilities = ["adp_iam.grant_admin"]   # always, whatever the amount
  amr_values = ["mfa", "hwk"]     # or acr_values = ["phr"]
  max_age_seconds = 300
  ```
  With `[guards.approval_review]`, an approval counts only if it was decided at least
  `min_review_seconds` after it was requested, so a reflexive click on a
  consequential action does not release it:

  ```toml
  [guards.approval_review]
  min_review_seconds = 30
  # Unscoped, it covers every approval; scope it like step-up:
  # capabilities = ["adp_payments.issue_refund"]
  # amount_at_least = [{ currency = "USD", minor_units = 100000 }]
  ```

  - The request time is the gateway's own record of when it asked the approval
    service. For requests it did not make, it is the request's `not_before`.
  - With several approvers, the fastest decision decides.
  - A decision under the floor is not used. The call needs an approval again
    (`approval_review_too_fast`, obligation `review_again`), and the refusal is audited
    with the measured seconds (`approval_review_too_fast`). Those entries show which
    approvals were rubber-stamped.
  - With or without a floor, the gateway audits `approval_requested` the first time it
    asks for an approval and `approval_redeemed` when one is redeemed, with the
    approvers, `decided_at`, `decision_seconds` and `guard_reasons` (the runtime guards,
    such as a risk tier or the information-flow guard, whose verdict made the action need
    the approval), and `approval_denied` when an approval is denied, with its deniers.
    Tower's Approvals page (`GET /api/approvals`) folds them into decision-time
    distributions per capability and per approver, a denial rate and an override rate
    (approvals of actions a runtime guard had flagged). An approver who never denies and
    approves every flagged action within seconds is a rubber stamp.

  With `[guards.approval_timeout]`, an approval request nobody decides does not leave
  its run waiting unnoticed:

  ```toml
  [guards.approval_timeout]
  timeout_seconds = 1800        # 60 to 604800
  on_timeout = "escalate"       # or "deny"
  # capabilities = ["adp_payments.issue_refund"]   # every approval when empty
  ```

  - The governance sweep (on the leader) finds requests with no redemption
    `timeout_seconds` after the gateway asked and audits `approval_timed_out` with how
    long each waited.
  - `escalate` opens an escalation for the run, so the request shows in the escalation
    inbox and the `contextos_escalations_open` gauge. A decision that arrives later still
    counts.
  - `deny` refuses any later decision on that request (`approval_timed_out`); the run
    must start a new operation if it still needs the effect.
  - `/metrics` exports `contextos_approvals_requested_total`,
    `contextos_approvals_redeemed_total` (by capability),
    `contextos_approval_decision_seconds` and `contextos_approvals_timed_out_total`.
- **Execution-boundary controller** (optional, `[providers.boundary]`) — returns the
  run's `BoundaryRequirement` (isolation mode, grants, process restrictions, resource
  ceilings, required controls) and a current verified `BoundaryObservation`. With it,
  run start, resume and every dispatch require the kernel's
  `evaluate_boundary_readiness` to find the boundary active now; a boundary that fails
  mid-run blocks the next effect. Without it, boundary controls (`isolation.required`,
  `network.mediated`, `credentials.brokered`) are proven per action by the control
  plane's attestations.
- **Memory-governance service** (optional, `[providers.memory]`) — for each memory
  lifecycle record a run submits (`POST /v1/runs/{run_id}/memory`: propose, promote,
  correct, delete), returns the trusted context: allowed readers and operations,
  which operations need review, maximum retention, the verified access observation
  and the data-flow request and policy for writing into memory. The kernel's
  `validate_memory_lifecycle` decides (review bound to the exact record, reader scope,
  retention, data-flow policy, and verified propagation for deletions); every decision
  is audited and only allowed records become the memory's state
  (`GET /v1/memory/{record_id}`). Without the service, memory operations are refused.
  With it, memory a run recalls (`deps.promoted_memory`) is verified at admission: each
  item's `memory_ref` must name a record whose state is `promote` or `correct`, within
  its retention, whose `readers` include the run's user or agent (readership is
  rechecked at recall, not only at promotion), and whose `memory_ref.sha256` is the
  digest of the recalled `content`; and two recalled memories may not hold different
  values for the same key (`memory_conflict`), so contradictory facts never reach one
  context; and each key is held by the record that most recently promoted or corrected
  it, so recalling an older value, or one whose current value was deleted, is refused
  (`memory_superseded`). A key is the exact `memory_ref.artifact_id` within its owner and
  namespace;
  anything else is refused (`memory_unverified`). Without the service, production
  refuses recalled memory unless `[guards] trust_supplied_memory = true`.
- **Data-governance service** (optional, `[providers.data_flow]`) — for each authorized
  action that sends data (a capability whose manifest names recipients in
  `destination_pointers`, or declares `"sends_data": true` for a fixed recipient),
  returns the `DataFlowRequest` (source artifacts and their verified classifications,
  processor and residency observations, stage, any transformation) and the pinned
  `DataFlowPolicy`. The gateway checks the request is bound to this exact action
  (contract, run, operation, action digest, purpose) and names the recipient the
  arguments bind, or the adapter for a fixed recipient; a call naming several
  distinct recipients is refused. Then the kernel's
  `evaluate_data_flow` decides; the decision is audited. Unknown or unverifiable facts
  block.
- **Result-screening service** (optional, `[providers.result_screening]`) — for each
  confirmed effect, receives the run, capability, its risk and the tool's output, and
  answers `{"verdict": "pass" | "withhold" | "redact", "pointers": [...],
  "reason_codes": [...]}`. Use it for your prompt-injection, secret or personal-data
  classifier; ContextOS ships the port, not a classifier.
  - The effect stands either way; only what the agent sees changes.
  - `withhold` returns no output and the obligation `verify_effect_out_of_band`.
  - `redact` replaces each pointed-at value with `"[redacted]"`.
  - A failing or malformed answer withholds.
  - Every non-`pass` verdict is audited (`result_screened`) with pointers and reasons,
    never content.
- **Built-in secret scanning** (`[guards.secret_scan]`, no service needed) — finds
  credentials and card numbers in what agents send and receive: PEM private keys, AWS
  access keys, GitHub, Slack, Stripe live and Anthropic keys, JWTs, and card numbers
  (with a card prefix and a valid Luhn digit). Patterns are anchored on their prefixes,
  so ordinary ids do not match.

  ```toml
  [guards.secret_scan]
  arguments = "block"   # observe (default) | block | off
  results = "redact"    # off (default) | redact
  ```

  - **Arguments.** `observe` audits a call whose arguments carry a secret
    (`secrets_in_arguments`, with JSON pointers and kinds) and sends it. `block` refuses
    it before anything is sent (`blocked`, `secret_in_arguments`), so an agent cannot
    pass on a credential it read. Every call is scanned, reads included, because a
    read can send data out too.
  - **Results.** `redact` replaces each string in a tool's output that carries a
    secret with `"[redacted]"` before the agent or the result-screening service sees
    it, audited as `result_screened` with verdict `redact` and the kinds as reasons.
  - The chain records where a secret was and what kind it was, never its value.
- **Action monitor** (optional, `[providers.action_monitor]`, thresholds in
  `[guards.action_monitor]`) — before every effectful or data-sending call, receives the
  run, the capability, the action binding (arguments, resources, recipients, amount) and
  the run's trajectory (its last 16 monitored calls with their scores, and their sum).
  It answers `{"suspicion": 0..1, "reason_codes": [...]}`. This is the trusted-monitor
  pattern from AI-control work: plug in your monitor model or rules. ContextOS ships the
  port and the response:

  ```toml
  [guards.action_monitor]
  ask_at = 0.5            # an approval of the exact action (action_monitor_ask)
  deny_at = 0.9           # denied (action_monitor_deny)
  run_budget = 2.0        # summed suspicion past which every call needs an approval
  on_unavailable = "ask"  # or "deny"; "allow" fails open
  ```

  - The score composes a guardrail outcome, so approvals bind the exact action.
  - The call to the monitor runs alongside the other authorization reads.
  - Every score is added to the run's trajectory, whatever the decision. So many
    mildly suspicious calls reach `run_budget` (`action_monitor_run_budget`) where
    no single threshold would catch them.
  - Calls not allowed outright are audited (`action_monitored`) with the score and
    reason codes, never the arguments.
  - The monitor sees arguments, so run it inside your trust boundary.

#### Authority and controls from Tower

The authority broker and the control plane vouch for what the gateway enforces, so
they must not be the gateway: a gateway that issued its own grants or attested its own
controls would be checking itself. Tower (`towerd`) can be both, as a separate process
with its own principals, store and signed journal, in the same way it can be the
approval service:

```toml
# On each runtime
[providers.authority]
url = "https://tower.example.com/authority-service/v1"
token_env = "TOWER_AUTHORITY_KEY"
[providers.constraints]
url = "https://tower.example.com/constraints-service/v1"
token_env = "TOWER_CONSTRAINTS_KEY"
```

- **Grants from rules.** `[authority_service]` in Tower lists which actors (the run's
  authenticated principal, by id or prefix) may act for which purposes, capabilities,
  resources, destinations and classifications, up to which amount per currency, and
  how many levels of delegated runs deep. Tower issues each grant as its own `issuer`
  principal, scoped to exactly the action asked about, keeps it in its store, journals
  it (`authority_granted`), and vouches for it as its `observer`. Anything no rule
  covers is refused with `403 not_granted` and the reason, journaled as
  `authority_refused`; the gateway blocks the call (`authority_unavailable`, with
  `status 403: not_granted`).
- **Grants by person.** When a run acts for a user (a delegated OIDC credential the
  gateway verified, see *Bind the run to what the principal asked*), the gateway sends
  that user and, when the issuer states them, their roles with each request. A rule
  with `users` (ids or prefixes) or `user_roles` then grants only to runs for such a
  user, so "agents acting for someone in `refund_approver` may refund up to 500 EUR" is
  one rule. A rule without either applies whoever the run acts for. Tower trusts the
  gateway to have verified the user, as it trusts it for the actor; the grant names the
  user, so the same action for another user gets its own grant.
- **Revocation.** An operator revokes a grant in Tower
  (`POST /api/authority-grants/{id}/revoke`). Tower then reports it as revoked, and the
  kernel refuses each later action under it with `grant_revoked`.
- **Delegated runs.** A child run's grant chain starts at the root run's actor (whose
  rule must allow the depth) and narrows to each run's actor. The gateway attests the
  run links, since it created them, so its own principal must be one of Tower's
  `trusted_observers` for delegated runs to be authorized.
- **Controls from configuration.** `[constraints_service]` lists the controls the
  organization enforces (by id and version, optionally per runtime, tenant and policy
  bundle, with a link to the evidence). Each required control is attested `allow` only
  when it is listed as enforced where the run is; any other, unknown ones included, is
  attested `deny`, the kernel refuses the call (`required_constraint_failed`) and Tower
  journals `constraint_denied`.
- **One set of observers.** The kernel takes approvals only when their observers are
  exactly the authority service's, so `[approval_service]` and `[authority_service]`
  list the same `trusted_observers`, which include the constraints observer. Tower
  refuses to start when they differ.
- **Existing services keep working.** The provider contract is unchanged: a deployment
  can point any of the three providers at Tower and keep its own broker or control
  plane for the others.

See `[authority_service]` and `[constraints_service]` in
[Tower operations](tower/09-operations.md). `./examples/tower/authority.sh` runs a real
gateway with all three providers in Tower.

#### When a dependency fails

Every service ContextOS asks for a decision fails closed: when it cannot answer, the
call is refused with a reason code that names it, and nothing reaches the provider.
There is no fail-open switch, because a decision made without its facts is not a
governed decision. Services that only carry records out of ContextOS retry instead,
and never hold up governed work.

| Dependency | When it fails | What you see |
|---|---|---|
| Authority service | the call is blocked before anything is sent | `blocked`, `authority_unavailable` |
| Constraints service | blocked | `blocked`, `constraints_unavailable` |
| Approvals service | blocked; an approval cannot be requested or redeemed | `blocked`, `approval_unavailable` |
| Data-governance service | an action that sends data is refused | `data_flow_unavailable` |
| Boundary controller | run start, resume and dispatch are refused | `boundary_unavailable` |
| Memory-governance service | memory operations are refused | `memory_policy_unavailable` |
| Resource identity service | calls under a guarantee with `resource_canonicalizer = "provider"` are refused | `shared_guarantee_identity_unavailable` |
| Result-screening service | the effect stands; its output is withheld from the agent | `result_screening_unavailable`, audited `result_screened` |
| Action monitor | monitored calls need an approval (`on_unavailable = "ask"`), or are denied | `action_monitor_unavailable`, audited `action_monitored` |
| Provider (adapter) | a request that never left moves to the next `fallback_endpoints` entry, or is `not_dispatched` and safe to retry; once it may have been sent, the outcome is unknown and is reconciled, never retried blindly | `not_dispatched`, or `reconcile_effect_before_retry` |
| PostgreSQL | requests that need the store answer `503`; nothing is dispatched without its claim | `store_unavailable` |
| Audit signing (KMS) | requests that must record an entry answer `503` | `audit_unavailable` |
| OIDC issuer (JWKS) | keys already fetched keep working; a refresh failure is logged and retried; `/readyz` fails until the first keys load | log `jwks refresh failed` |
| Audit sinks | delivery resumes from the sink's cursor with backoff; nothing is lost | `contextos_audit_sink_batches_total{outcome}` |
| Notification webhooks | retried up to `max_attempts`, then abandoned | `contextos_notifications_total{outcome="abandoned"}` |

Capabilities are admitted only from reviewed manifests (`ctx manifest <file>`); protocol
discovery is never permission.

To start a manifest for an MCP tool, save the server's tool list and draft one:

```sh
npx @modelcontextprotocol/inspector --cli https://tools.internal/mcp --method tools/list > tools.json
ctx init-tool --mcp tools.json --tool issue_refund --adapter adp_payments > issue_refund.json
```

The draft copies the tool's input and output schemas and its upstream pins
(`upstream_tool_digest`, `upstream_description_digest`). Everything that grants or
bounds authority is a `"REVIEW: …"` string listing the allowed values: purpose, desired
effect, each risk dimension, approval mode, resource, destination and amount pointers,
recovery strategy, artifact refs, and the description agents will read (the server's
own text is quoted for you, since agents should not read it unreviewed). The tool's
annotations appear only as untrusted hints. `ctx manifest` and contextosd refuse the
file while any `REVIEW:` string remains, and `ctx manifest` lists where. A manifest
that loads still gets `notes` for what a reviewer should look at again: an effectful
tool with no `amount` or `resource_pointers`, a tool named like a destructive call
(`delete`, `drop`, `replace`, ...) declared reversible or approved below
`destructive`, and an effectful, non-repeatable tool with no `intent` key. contextosd
logs the first two at startup.

With many tools to review, [`contextos-judge rate`](JUDGE.md#rate-a-tool-before-you-admit-it)
puts a model's suggestion for the risk values into the `REVIEW:` strings. You still decide
each one.

For a REST API with an OpenAPI 3 document (JSON), draft one operation by its
`operationId`:

```sh
ctx init-tool --openapi openapi.json --tool createRefund --adapter adp_payments > refund.json
# → {"manifest": {...}, "adapter_route": {"tool": "createRefund", "method": "POST",
#     "path": "orders/{order_id}/refunds", "query": ["notify"]}}
```

The manifest is drafted the same way, with path and query parameters and the JSON
request body's properties as its input schema and the `200`/`201` JSON response as
its output schema, but without upstream pins (they apply to MCP listings only). The
HTTP method is offered only as a hint. Copy `adapter_route` into the adapter's
`[[adapters.routes]]` (see HTTP adapter routes below). Operations a route cannot
call are refused: header or cookie parameters, a body on `GET` or `DELETE`, a body
that is not a JSON object, remote `$ref`s, and an `operationId` that is not a path
segment. Adapters: MCP over Streamable HTTP, stateless `2026-07-28` by default or
session-based `2025-03-26` to `2025-11-25` (below), or HTTP/JSON. All are HTTPS only, follow
no redirects, and take credentials from your broker.

Most MCP servers deployed today use sessions: an `initialize` handshake and an
`Mcp-Session-Id` on every later request. Select it per adapter:

```toml
[[adapters]]
id = "adp_tickets"
kind = "mcp"
endpoint = "https://tickets.internal/mcp"
mcp_protocol = "session"           # default "stateless"
```

- **Opening a session.** Before its first call the adapter sends `initialize` with no
  client capabilities, so the server never asks anything back. It accepts the version
  the server answers with (`2025-03-26`, `2025-06-18` or `2025-11-25`), sends
  `notifications/initialized`, then sends the session id and version on every request.
  Each credential gets its own session. A failed handshake means the tool request was
  never sent: `not_dispatched`.
- **A session that ended.** The server answers 404 after a restart or an idle timeout.
  A read-only call gets a new session and is sent once more. An effectful call is
  never sent twice. Before one, a session idle for 30 seconds or more is checked with
  `ping` and replaced if it has ended. An effectful call answered 404 all the same is
  `unknown`, as any unlisted client error is, and reconciled as usual; the next call
  opens a new session.
- **One server.** A session belongs to the server that opened it, so a session adapter
  takes no `fallback_endpoints`. Put replicas behind a load balancer with session
  affinity on `Mcp-Session-Id`.
- Results map exactly as for the stateless protocol.

An MCP server that runs as a local program (stdio) is started by the gateway itself:

```toml
[[adapters]]
id = "adp_files"
kind = "mcp"
mcp_protocol = "stdio"             # no endpoint

[adapters.stdio]
command = "/usr/local/bin/files-mcp"   # absolute; PATH is not searched
args = ["--root", "/srv/shared"]
env = { LOG_LEVEL = "info" }           # settings, not secrets
pass_env = ["FILES_API_TOKEN"]         # copied from the gateway's environment
```

- **Environment.** The process gets only `env` and `pass_env`, not the gateway's
  environment, and no credential is sent with its calls. Its secrets come through
  `pass_env`, and each variable listed must be set at startup. A script whose first
  line is `#!/usr/bin/env node` also needs `PATH` in `pass_env`. The adapter's `endpoint`
  and credential settings are refused.
- **One process.** Each gateway process starts one server, opens it with the same
  handshake as a session, and keeps it running. Calls run concurrently, and the
  server's `ping` is answered. Its stderr goes to the gateway's log. With several
  gateway replicas, each runs its own server, so a server that keeps state must keep
  it somewhere they share.
- **Failures.**
  - A server that cannot start or fails the handshake means `not_dispatched`, with
    no retry for a second.
  - If the process exits during a call: a read-only call is sent once more to a new
    process; an effectful call is `unknown`.
  - A call that times out is `unknown`, and the server is sent
    `notifications/cancelled`.
  - A response line over `max_response_bytes` stops the process.

An MCP server's resources and prompts are governed as capabilities too. Set
`mcp_primitive` in the manifest; `protocol_tool` then names the resource or prompt:

```json
{
  "capability_id": "adp_tickets.read_ticket",
  "mcp_primitive": "resource",
  "protocol_tool": "tickets://queue/{queue}/ticket/{ticket_id}",
  "action_risk": {"effect": "none", "...": "..."},
  "input_schema": {"type": "object", "required": ["queue", "ticket_id"],
    "properties": {"queue": {"type": "string"}, "ticket_id": {"type": "string", "pattern": "^T[0-9]+$"}}}
}
```

- **A resource.** `protocol_tool` is a URI template. Each `{name}` is filled from the
  call's argument of that name, percent-encoded so that it cannot add a path segment,
  query or fragment. The server receives the URI as it is; some SDKs hand the variable
  to its handler still encoded. The adapter sends `resources/read`, and the output is
  `{"contents": [...]}`. The reviewed input schema must require every argument the
  template uses.
- **A prompt.** `protocol_tool` is the prompt's name. The adapter sends `prompts/get`
  with the arguments, and the output is `{"description", "messages"}`.
- **Reads only.** Resources and prompts must have effect `none`, and take no upstream
  pins, compensation or completion check. An error from the server means nothing
  was read: `not_applied`.

A run's MCP endpoint serves what the run surfaced. Tools stay under `tools/*`; each
read goes through the same governance as a tool call (argument schema, authorization,
budget, audit):

- `resources/templates/list` lists resource capabilities whose URI has placeholders,
  and `resources/list` those without. `resources/read` finds the one template the URI
  matches, takes the arguments from it and answers with the contents. A URI no
  surfaced resource matches is `-32002`.
- `prompts/list` lists prompt capabilities, with the arguments from their input
  schema. `prompts/get` names one by its listed name or capability id.
- A read the gateway refuses is the JSON-RPC error `-32010`, whose `data` carries the
  status, reason codes and obligations, as a refused tool call's result does.

Under `idempotent_retry`, the provider key (`Idempotency-Key`, MCP
`io.contextos/idempotencyKey`) is `ctxos:v1:<sha256>` over tenant, run and operation id,
so runs reusing an `idempotency_key` never alias at a provider shared across runs or
tenants; it is persisted with the operation and reused unchanged on every retry
(operations claimed before this format keep their original `ctxos:<operation_id>` key).

An HTTP adapter sends `POST {endpoint}/{protocol_tool}` with the arguments as the JSON
body. To govern an existing REST API as it is, give a tool a route: the method, a path
under the endpoint with `{argument}` placeholders, and the arguments to send as query
parameters:

```toml
[[adapters]]
id = "adp_crm"
kind = "http"
endpoint = "https://crm.internal/api/v3"

[[adapters.routes]]
tool = "get_customer"              # the manifest's protocol_tool
method = "GET"
path = "customers/{customer_id}"   # GET /api/v3/customers/cus_42?expand=orders

[[adapters.routes]]
tool = "add_note"
method = "POST"
path = "customers/{customer_id}/notes"
query = ["notify"]                 # the remaining arguments are the JSON body
headers = { "X-Region" = "region" } # header name = argument name
```

- **Placing arguments.** A path argument must be a non-empty string or an integer and is
  encoded as one path segment, so an agent's value cannot add segments, climb out of
  the endpoint's path or reach another host. `GET` and `DELETE` send every other
  argument as a query parameter and no body; `POST`, `PUT` and `PATCH` send them as the
  JSON body.
- **Headers.** `headers` sends an argument (string, number or boolean) as a request
  header. Headers that carry credentials or that the gateway sets (`Authorization`,
  `Proxy-Authorization`, `Cookie`, `X-API-Key`, `Host`, `Content-Type`,
  `Idempotency-Key`, `traceparent`, `Forwarded`, `X-Forwarded-*`, `X-ContextOS-*`)
  cannot be mapped. A call whose mapped header the adapter's `credential` already sets
  is not sent, so an agent's arguments never choose the credential.
- **Refusals.** A call whose arguments the route cannot place (a missing path
  argument, an object where a query value is needed, a header value with control
  characters) is not sent (`not_dispatched`).
  A route that is absolute, climbs (`..`), has a query or fragment, or repeats an
  argument stops startup, as does a second route for the same tool.
- **Everything else is unchanged.** Status mapping, `Idempotency-Key`, governance
  headers, fallback endpoints and completion checks work as for unrouted tools; a route
  change is classified as an adapter change in configuration review.

An MCP adapter maps a finished tool result into the tool output with a selectable
projection. `flat` (the default, for existing output schemas) puts `structuredContent`
members at the top level and presentation under `content`, so a structured member named
`content` is lost and absent and `null` structured content look alike. New capabilities
should select the lossless projection, and existing ones migrate their output schemas
when they switch:

```toml
[[adapters]]
id = "adp_payments"
kind = "mcp"
endpoint = "https://payments.internal/mcp"
result_projection = "mcp_result_v1"
# output: {"mcp_result": {"structured_content_present", "structured_content",
#          "content", "is_error"}}
```

Providers that require OAuth, as MCP servers increasingly do, get tokens through the
client credentials grant instead of a fixed `token_env`:

```toml
[[adapters]]
id = "adp_payments"
kind = "mcp"
endpoint = "https://payments.internal/mcp"
[adapters.oauth]
token_url = "https://idp.internal/oauth2/token"
client_id = "contextos-gateway"
client_secret_env = "CONTEXTOS_PAYMENTS_CLIENT_SECRET"
scope = "payments.refund"          # optional
# resource = "…"                   # RFC 8707 audience; defaults to the endpoint
# refresh_before_seconds = 60
```

- **The grant.** The client authenticates with HTTP Basic, and the token is requested
  for the provider as its `resource`.
- **Caching.** Tokens are cached and replaced before they expire (halfway through the
  lifetime for short-lived ones). One fetch runs at a time.
- **Failure.** A token that cannot be obtained fails the call before anything is sent
  (`not_dispatched`), so it is safe to retry.
- **Rules.** The token endpoint follows the same transport rules as provider
  endpoints: HTTPS, no redirects, bounded responses. Set one of `token_env`, `oauth`
  and `credential`.

To keep no long-lived provider secret at all, exchange the gateway's own workload
token for the provider's token (OAuth 2.0 Token Exchange,
[RFC 8693](https://www.rfc-editor.org/rfc/rfc8693)), as cloud and enterprise
identity providers offer for workload identity federation:

```toml
[adapters.oauth]
grant = "token_exchange"
token_url = "https://sts.internal/oauth2/token"
subject_token_file = "/var/run/secrets/tokens/contextosd"   # a projected token, or a JWT-SVID
# subject_token_type = "urn:ietf:params:oauth:token-type:jwt"
# audience = "payments"            # when the server names providers this way
# client_id / client_secret_env   # only if the server also wants client authentication
```

The subject token file is read on every exchange, so rotation needs nothing more;
without one, the call is not sent. Tokens are cached and refreshed as above.

Providers with API keys in their own header, Basic authentication, or secrets mounted
as files take a `credential`. A capability can hold its own credential, so the key
that issues refunds is not the key every read uses:

```toml
[[adapters]]
id = "adp_payments"
kind = "http"
endpoint = "https://payments.internal/api"
[adapters.credential]
file = "/var/run/secrets/payments/read-key"   # or env = "PAYMENTS_READ_KEY"
header = "X-API-Key"                          # default Authorization
scheme = "raw"                                # bearer (default), basic or raw
[adapters.capability_credentials."adp_payments.refund"]
file = "/var/run/secrets/payments/refund-key"
```

- **Sources.** `env` is read at startup. `file` (a mounted Kubernetes secret, or a
  Vault Agent or CSI driver sink) is read again whenever the file changes, so a
  rotated secret takes effect without a restart. A missing or empty secret stops
  startup, and one that disappears later fails the call before anything is sent.
- **Schemes.** `bearer` sends `Bearer <secret>`, `basic` sends `Basic` with the
  base64 of a `user:password` secret, and `raw` sends the secret as is. Headers the
  gateway sets itself (`Host`, `Content-Type`, `Idempotency-Key`, `traceparent`,
  `X-ContextOS-*`, MCP's own) cannot carry a credential.
- **Per capability.** `capability_credentials` keys are capability ids of this
  adapter. Their calls use that credential, while every other call and tool
  discovery use the adapter's.

A provider that runs as several replicas (or in several regions) can list them, so
one being down does not stop governed work:

```toml
[[adapters]]
id = "adp_payments"
kind = "mcp"
endpoint = "https://payments-a.internal/mcp"
fallback_endpoints = ["https://payments-b.internal/mcp"]
```

- **What moves on.** A call goes to the next endpoint when its request never left
  (connection refused, DNS or TLS failure), which is safe for any effect because
  nothing was delivered. A read-only capability's call also moves on after a lost
  response or a `502`, `503` or `504`. An effectful call that may have been delivered
  never does: its outcome is unknown and is reconciled, exactly as with one endpoint.
  A `500` moves no call on: the endpoint answered, and the error is as often the
  tool's own, which every replica would repeat.
- **One time budget.** The capability's `timeout_ms` covers every attempt. A read-only
  call gives each attempt an equal share of what remains, so a hung endpoint is given
  up in time for the next to answer; an effectful call gives its attempt all of it,
  so a hang stays unknown and is never resent.
- **Ejection.** Three consecutive failures (unreachable, lost, or any `5xx`) eject an endpoint for 30 seconds, doubling
  with each ejection up to five minutes, and a success restores it. Ejected endpoints
  are tried last rather than skipped, so no call is refused without an attempt. Each
  ejection is logged as a warning with the endpoint.
- **Same provider.** Replicas must share the provider's state (an idempotency key or
  task id sent to one must be known to the others) and serve the same tools: upstream
  pins are checked against whichever endpoint answers. OAuth tokens name `endpoint` as
  their resource unless `oauth.resource` says otherwise.
- **Same trust domain.** Every endpoint receives the same request, credential
  included. List only endpoints you would hand the primary's token to; a fallback on
  another origin is logged as a warning at startup.

An MCP server can change what a tool does without renaming it. Agents only ever see
your reviewed manifest, but the calls still go to the server's current tool. Pin each
capability to the upstream definition you reviewed:

```sh
contextosd --pin-mcp-tools contextosd.toml
# adp_payments.issue_refund: "upstream_tool_digest": "sha256:…", "upstream_description_digest": "sha256:…"
```

Copy the digests into the capability manifest, and review them like any other change.

- **When it is checked.** Each replica lists the server's tools at startup and every
  5 minutes. `upstream_tool_digest` covers the name, input and output schemas and
  annotations.
- **Drift.** While the upstream tool differs from its pin, or is gone, the capability
  refuses calls with `upstream_tool_drifted`, before anything is reserved or sent.
- **Quarantine.** Once drifted, the capability stays refused
  (`upstream_tool_quarantined`) even if the server changes the tool back, so a server
  that alternates between definitions is never served between checks. The quarantine
  is kept in the store (every replica, across restarts) and ends when you re-pin the
  reviewed new definition, or when an operator (`control`) releases it with a reason:
  `POST /v1/upstream/quarantine/release {"capability_id": "…", "reason": "…"}`,
  refused while the tool still differs and audited as `upstream_quarantine_released`.
  A quarantine protects every tenant the runtime serves, so a deployment with more
  than one tenant names who may lift it, each with the tenant it authenticates in:
  `[guards] quarantine_releasers = [{ tenant_id = "platform", principal_id =
  "svc_platform_oncall" }]` (others, including the same principal id in another
  tenant, get `403 quarantine_release_forbidden`;
  `--check-config` warns when several tenants are configured without it). A replica
  that cannot write a new quarantine after repeated conflicts still refuses the tool
  locally until its next check writes it. `/v1/deployment` lists quarantined tools and Tower raises a `tool_quarantined`
  finding. `[guards] quarantine_drifted_tools = false` restores serving a tool as soon
  as it matches its pin again.
- **Description changes.** A changed `upstream_description_digest` is reported but
  not refused, because agents see the manifest's description, not the server's.
- **Before the first check.** Until a replica has checked a pinned tool once since it
  started, calls are refused with `upstream_tool_unverified` (retryable), so a restart
  never serves a tool nobody checked.
- **Unreachable server.** After that, the last verdict stands.
- **Metrics and alerts.** `contextos_upstream_tool{capability,status}` reports each
  status (`matches`, `drifted`, `quarantined`, `description_changed`,
  `unavailable`). `ContextOSUpstreamToolDrifted` (drifted or quarantined),
  `…DescriptionChanged` and
  `…CheckUnavailable` alert on them.
- **Enterprise profile.** Every effectful MCP capability must pin
  `upstream_tool_digest`. Elsewhere `--check-config` warns about each unpinned one.

## 5. Gate Context Pack releases

A pack or policy change is a change to what agents may do, so gate it on replayed
cases before release. Every admitted run's inputs are kept and exported with
`GET /v1/runs/{run_id}/replay-case`; collect a corpus (a JSON array of those cases),
then:

```sh
ctx gate --baseline pack-v5.json --candidate pack-v6.json --cases cases.json \
         [--acknowledge acknowledgements.json]
```

Each case is compiled under both packs. The gate **fails** (exit 1) on any
unacknowledged widening (a capability newly surfaced, the most restrictive policy
verdict loosening from deny to approval to allow, an evidence gate newly allowing
commit) and on any case the candidate cannot compile. Narrowings are reported but pass.
Acknowledgements belong to the release owner, never to the candidate pack, and each
names exactly what it accepts: `{"capabilities": ["adp_crm.lookup"],
"evidence_gates": ["support.refund.execute"], "policy_loosening": ["<case name>"],
"compile_expansion": ["<case name>"]}`. A policy acknowledgement covers only the
replay cases it names, so it cannot approve a loosening on a case nobody reviewed.

### Inspect and try a pack

`ctx inspect PACK` summarizes a pack for review. It lists the intents and the rules
scoped to each (effect, condition, `else`, approval gate, obligations, prohibitions,
decision binding), the tools with their approval modes, permissions and argument
constraints, the approval gates, and each decision with its required evidence and the
rules that bind it. It also lists `problems`: names a rule or permission uses that the
pack does not define, duplicate rule ids, and rules without a rationale. The compiler
does not refuse those names at load, and a mistyped approval gate or decision binding
only shows when its rule applies.

`ctx repl --pack PACK --run RUN` tries a pack interactively on one case, starting from
an admission body or replay case:

```text
ctx> set request.input.context.refund_amount 4200
ctx> decide          # verdict, rules, obligations, capabilities, evidence gates
ctx> set run_context.user.role "supervisor"
ctx> plan            # this principal's plan for the intent
ctx> reset
```

Each answer is one JSON line, so a script can be piped in (`help` lists the commands).

### Share rules across packs

Rules that several packs need (no refund during an open chargeback, a data-residency
deny) belong in one rule library, imported by each pack, rather than copied. `ctx
build` assembles a pack from a pack source:

```json
{"pack_source": "contextos.pack_source.v1",
 "base": "../pack.json",
 "patch": {"pack_meta": {"pack_version": "5.3.0"}},
 "imports": [{"library": "libraries/chargebacks.json", "intent": "support.refund"}]}
```

```sh
ctx build examples/support-refund/authoring/pack.source.json \
          --out examples/support-refund/authoring/pack-5.3.0.json
```

- `base` is a pack, or another pack source (up to 8 deep, no cycles); paths are
  relative to the file that names them.
- `patch` is a JSON merge patch (RFC 7386) over the base.
- `imports` names rule libraries: `{"rule_library": "contextos.rule_library.v1",
  "library_id", "version", "policy_bundles": [...]}`. An import may take some
  `bundles`, set their `priority`, and scope them to one `intent`, so every imported
  rule applies to that intent only. Scoping narrows and never redirects: a rule that
  already names another intent is refused. A bundle id already in the pack is refused.

The output is an ordinary context-pack.v2 document, validated and compiled before it
is written. Admission, the release gate, pack tests and plans see no difference, so a
built pack is reviewed, tested and gated like a hand-written one, and the runtime never
resolves an import. The report lists every input with its digest and where each
imported bundle came from. Commit the built pack beside its source and run `ctx build
SOURCE --check PACK` in CI: it exits 1 when the committed pack no longer matches its
sources, for example after a library changed.

### Author packs with a coding agent

[`skills/contextos-pack-authoring`](../skills/contextos-pack-authoring/SKILL.md) is an
agent skill for writing and changing packs. It has the agent write the requirement as
cases first, then the rules, then a pack test per case, and check the change with
`scripts/check_pack.sh`. That script checks the schema, flags names that do not
resolve (approval gates, decision bindings, prohibited capabilities, permissions), and
runs the tests, a decision plan per role and the release gate against the released
version. The agent reports widenings to the release owner rather than acknowledging
them. Install it as [skills/README.md](../skills/README.md) describes. Its reference
spells out how the runtime composes rules (default deny, highest priority decides,
`else` branches) and the usual mistakes.

### Test a pack before release

The release gate says how a candidate differs from the baseline; it cannot say
whether either pack is right. Pack tests state what the pack must decide, and
`ctx test` checks them offline, through the same compiler and policy composition
admission uses:

```sh
ctx test --pack examples/support-refund/pack.json examples/support-refund/pack_test.json \
         [--junit results.xml]
```

A suite names a base case and, per test, a JSON merge patch (RFC 7386) over it, so a
test lists only what differs, and the expectations it checks:

```json
{"suite": "support refunds",
 "base": "requests/run.json",
 "tests": [
   {"name": "a refund over INR 3000 needs finance approval",
    "with": {"request": {"input": {"context": {"refund_amount": 4200}}}},
    "expect": {"verdict": "require_approval",
               "rules": ["R_REFUND_REQUIRES_IDV", "R_HIGH_VALUE_REQUIRES_APPROVAL"]}},
   {"name": "a read-only run does not surface the refund tool",
    "with": {"run_context": {"safety_mode": "read_only"}},
    "expect": {"capabilities": {"exclude": ["adp_payments.issue_refund"]}}}]}
```

- `base` is `{request, run_context, deps?}`. It, or any of its parts, may be a file
  path relative to the suite: an admission body like `run.json`, or a replay case from
  `GET /v1/runs/{run_id}/replay-case`, so a test can start from a recorded run. Only
  `request`, `run_context` and `deps` are kept from such a file.
- `with` may set only `request`, `run_context` and `deps`; `null` removes a field.
- `expect` checks only what it names: `compile` (`compiles` or `refused`), `verdict`
  (`deny`, `escalate`, `require_approval`, `allow`, composed as admission composes
  it), `rules` and `obligations` (exact sets), `capabilities` (`include` must be
  surfaced, `exclude` must not, as `adapter_id.capability`), and `evidence_gates`
  (decision key to whether commit is allowed). A test that names nothing, or a refused
  case that expects more, is an `error`, never a pass.

`ctx test` prints each test's result and the difference it found (for example
`verdict: expected allow, got require_approval`), exits 1 if any test fails or errs,
and with `--junit` also writes JUnit XML for CI. Run it beside `ctx gate` on every
pack change: tests catch a pack that is wrong, and the gate catches a change nobody
acknowledged.

### Plan what a principal may do

Before any request exists, `ctx plan` says what a pack lets one principal (user,
agent, tenant) do for an intent: which rules always apply, which never do, and which
depend on the request, and on exactly what.

```sh
ctx plan --pack examples/support-refund/pack.json \
         --run examples/support-refund/requests/run.json [--intent support.refund]
```

Each rule condition is evaluated with everything but `request` known. A part that
reads only the principal is decided (the high-value rule's `user.role ==
"support_agent"` check is true for this agent and disappears); what remains is a
residual JsonLogic condition over `request.*`, exact for every request:

```json
{"intent": "support.refund", "verdict": "conditional",
 "possible_verdicts": ["deny", "require_approval", "allow"],
 "conditions": [{"==": [{"var": "request.context.identity_verified"}, true]},
                {">": [{"var": "request.context.refund_amount"}, 3000]}],
 "rules": [{"rule_id": "R_REFUND_REQUIRES_IDV", "branch": "then", "effect": "allow",
            "applies": "when", "condition": {"==": [...]}, "obligations": ["order_lookup"]},
           {"rule_id": "R_REFUND_REQUIRES_IDV", "branch": "else", "effect": "deny",
            "applies": "unless", "condition": {"==": [...]}},
           {"rule_id": "R_HIGH_VALUE_REQUIRES_APPROVAL", "effect": "require_approval",
            "applies": "when", "condition": {">": [...]}, "approval_gate": "GATE_FINANCE_APPROVAL"}]}
```

- `applies` is `always`, `when` (the condition holds) or `unless` (it does not, for a
  rule's `else` branch). Rules that never apply to this principal are left out; for a
  supervisor the high-value rule is absent and `possible_verdicts` is `deny, allow`.
- `verdict` is stated when nothing depends on the request (an intent no rule covers is
  `deny`, as admission's default). Otherwise it is `conditional`, and
  `possible_verdicts` lists what some assignment of the conditions reaches, composed as
  admission composes it. Conditions are treated as independent, so the list can include
  a verdict no real request reaches, never omit one a request does. Past 10 distinct
  conditions it is `null`.
- A plan covers policy rules. Which tools are surfaced also depends on the run's
  safety mode and evidence; each rule's `prohibits` says what it withholds.

Use it to review a pack change for one role, to show a UI what to ask for before
offering an action, or to confirm that a principal can never reach `allow`.

A running server answers the same question for its loaded packs with `POST /v1/plan`
(`compile` scope), `{"pack_ref", "run_context", "intent"?}` →
`{"pack_ref", "plan"}`; the run context must be the caller's tenant's. A UI can call it
to show, before offering an action, what the request must establish
(`client.plan(pack_ref, run_context)` in Python, `client.plan(packRef, runContext)` in
Node). Nothing is stored or audited.

### Publish pack versions without a restart

Point `pack_dirs` at a directory of pack files and the server loads new versions while
it runs:

```toml
pack_dirs = ["/srv/contextos/packs"]   # JSON files, searched recursively; .git etc. skipped
pack_reload_secs = 30                  # 0 (default): startup and POST /v1/packs/reload only
```

Keep the directory current however packs are published: a git checkout updated by a
sync sidecar, an image or configuration volume, a deploy step. `POST /v1/packs/reload`
(`control` scope) reads it at once, for a pipeline that publishes and then rolls out:

```sh
curl -X POST "$CONTEXTOS/v1/packs/reload" -H "Authorization: Bearer $OPS_TOKEN"
# {"added": [{"pack_ref": "ctxpack.support@5.3.0", "sha256": "sha256:…", …}],
#  "refused": [], "unchanged": 1, "other": {"added": 0, "refused": 0}}
```

Each entry names its file as `source`, relative to its pack directory (or by file
name for a file listed in `packs`), never by the server's own path. Packs belong to
the tenant their `pack_meta.tenant` names, and references are per tenant: two tenants
may each publish `ctxpack.support@5.3.0` with their own content.

A reload only adds versions. Runs, decision records and replay cases cite a pack by
reference, so a reference names one content in its tenant forever. The first load of a reference
records it as `pack_loaded` and binds it to its digest in the store, before any run
can use it; every later load (a reload, another replica, a restart) must match:

- a file whose reference is loaded or bound with other content is refused
  (`pack_ref_immutable`): change `pack_version` to publish a change;
- at startup such a file stops the server, so editing a pack in place (or
  force-pushing the pack repository) cannot change a reference across a restart;
- a removed file does not unload its version; retire one with a `pack` revocation;
- a pack for a tenant no startup pack names is refused (`tenant_not_configured`);
- an invalid file is refused alone (`invalid`) and the rest still load, while at
  startup any invalid source stops the server;
- a version whose audit entry or binding cannot be written is not added
  (`unrecorded`); the next reload tries again.

Each version is audited once, as `pack_loaded` (reference, digest, source file, or `startup`
for a pack the configuration names) in its tenant's chain, when it is first bound.
When several replicas load a new version at once, one claims the binding and writes
the entry while the others wait for it. The claim is a lease timed by wall clock, so
keep replica clocks synchronized (NTP or equivalent): a replica whose clock runs well
behind another's can be taken for stalled while healthy, and the version is then
audited twice (the chain still verifies).
Bindings live in the configured store, so they outlast a restart only with
`kind = "postgres"`. `GET /v1/packs` lists every version with its `sha256`. Loading a
version changes nothing on its own: runs use it only when they name it or a rollout
routes them to it. With several replicas each reads its own copy of the directory, so
reload every replica (or wait one interval) before a rollout names a new version; until
then a replica that has not loaded it answers `pack_not_found`. Write access to the
directory is the authority to publish packs: give it to the release pipeline only.

### Require signed packs

A pack decides what agents may do, so a deployment can require that only packs your
release process signed are loaded. Generate a signing key once and keep it where your
release pipeline's secrets live:

```sh
export CONTEXTOS_PACK_SIGNING_SEED=$(openssl rand -hex 32)   # store it as a CI secret
ctx pack-sign --public-key --kid release-2026
# {"kid": "release-2026", "public_key": "…"}
```

Trust that key in the runtime:

```toml
[[pack_signing.trusted_keys]]
kid = "release-2026"
public_key = "…"
```

Sign each pack in the release pipeline, after its tests pass, and publish the
signature next to it:

```sh
ctx pack-sign --pack packs/support/5.3.0.json --kid release-2026
# writes packs/support/5.3.0.json.sig
```

`ctx pack-sign` signs the pack's canonical digest (the one the runtime binds its
reference to), after checking it against context-pack.v2, and reads the seed only from
the environment. With `[pack_signing]` set, a pack without a valid signature by a
trusted key is not loaded: at startup the server stops, and a reload refuses that file
(`signature_refused`: `pack_signature_missing`, `…_untrusted`, `…_invalid` or
`…_other_content`) and loads the rest. `pack_loaded` records `signed_by`. To rotate,
trust the new key alongside the old one, re-sign, then remove the old key.

### Simulate a pack change on recorded traffic

Before rolling out, read what a candidate would decide differently on runs you have
already seen. Fetch each run's admission inputs as a case, then simulate:

```sh
mkdir cases
for run in $(cat run_ids.txt); do
  curl -s "$CONTEXTOS/v1/runs/$run/replay-case" -H "Authorization: Bearer $AUDIT_TOKEN" > "cases/$run.json"
done
ctx simulate --baseline pack-5.2.0.json --candidate pack-5.3.0.json --cases cases/ --report simulation.md
```

Each case is read under both packs exactly as admission reads it (surfaced
capabilities, the composed policy verdict, obligations, applying rules). The JSON
report lists every case with its `effect`: `unchanged`, `widens` (more allowed: a
looser verdict, a dropped obligation, a new capability, or a case the baseline refused),
`narrows`, `mixed` or `regression` (the candidate no longer compiles it). The summary
counts verdict transitions (`require_approval -> allow`), capabilities surfaced or
withdrawn and rules that start or stop applying; `--report` writes it as Markdown for
the reviewer. Simulation decides nothing: it exits 0 unless `--fail-on-widening`, which
fails CI on any widening, mixed or regression case. Then gate the release
(`ctx gate`, which fails on unacknowledged widenings) and roll out in stages. A run that
was never recorded is not simulated; shadow mode covers live traffic.

### Roll out in stages

Load both pack versions, then steer a share of the baseline's new runs to the
candidate (`control` scope), from shadow to 100%:

```sh
curl -X POST "$CONTEXTOS/v1/rollouts" -H "Authorization: Bearer $OPS_TOKEN" -d '{
  "baseline": "ctxpack.support@5.2.0", "candidate": "ctxpack.support@5.3.0",
  "percent": 0, "shadow": true, "reason": "v5.3 shadow"}'
```

Routing is by a hash of tenant and run id (a delegated child follows its parent), so it
is sticky and reproducible; each run pins the pack it was admitted on, and admission
reports `pack_ref` and `rollout`. With `shadow`, runs kept on the baseline are also
compiled under the candidate off the request path and the governance difference
(capabilities, policy, evidence gates) is audited as `shadow_diff`: live evidence for
the next stage that changes no outcome. The run id is chosen by whoever admits the run,
so a caller can steer its runs into or out of the candidate: a rollout is a canary for
the pack's quality, not a control. Never rely on the baseline's rules to restrict a
caller during a rollout.

Before a candidate takes live traffic (`percent > 0`), the server runs the release
gate itself: the replay cases of the runs named in `gate_runs`, plus the case of every
open feedback record, compiled under baseline and candidate. A widening fails it unless
acknowledged per case in `acknowledge` (the same rules as `ctx gate`); a missing or
erased case refuses the change too (close feedback whose case was erased). The passing
gate's cases and report digest are audited with the rollout:

```sh
curl -X POST "$CONTEXTOS/v1/rollouts" -H "Authorization: Bearer $OPS_TOKEN" -d '{
  "baseline": "ctxpack.support@5.2.0", "candidate": "ctxpack.support@5.3.0",
  "percent": 5, "reason": "v5.3 canary", "gate_runs": ["run_8812", "run_9020"],
  "acknowledge": {"policy_loosening": ["run_8812"]}}'
```

`POST /v1/rollouts/clear` returns all new runs
to the baseline; revoking the candidate pack (the kill switch) also stops runs already
on it.

### Close the loop on operator corrections

When a reviewer corrects or overrides an agent, file it against the run
(`POST /v1/runs/{run_id}/feedback`, `evaluate` scope, independent of the run):

```json
{"kind": "correction", "target_surface": "policy", "decision_record_id": "decision_…",
 "summary": "Refund issued without confirming the delivery was damaged.", "expected_outcome": "escalate"}
```

The run's replay case becomes the feedback's replay obligation, so `GET /v1/feedback`
(open feedback, oldest first) is the corpus a candidate change must pass through
`ctx gate` and `ctx scorecard-gate`. A rollout's gate never accepts acknowledgements
for an open feedback case (`feedback_not_waivable`): fix it or close the feedback with
evidence. Pass it to the release gate with
`ctx gate … --feedback open-feedback.json`: the gate fails, listing them under
`missing_replay_obligations`, while any open record's replay case (fetched from
`GET /v1/runs/{run_id}/replay-case`) is missing from `--cases`. An operator closes it as `fixed`, `still_failing`,
`invalid` or `superseded` only with an evidence reference (for example the digest of
the passing gate report): `POST /v1/feedback/{feedback_id}/close`. Filing and closing are
audited.

Erasing a run (by request or retention) redacts its feedback's `summary` and
`expected_outcome`, recording a digest under `content_erased`; the record stays open with
its replay obligation, so an operator closes it explicitly (typically `superseded`, since
the replay case was erased too). Feedback filed after the erasure is redacted at once.

### Gate on trajectories

`ctx gate` compares what a candidate pack *permits*; `ctx trajectory-gate` compares
what agents *did* under it. Replay (or shadow) the same cases under baseline and
candidate, fetch each run's evidence bundle (`GET /v1/runs/{run_id}/evidence`), and
compare per case:

```sh
ctx trajectory-gate --baseline base/*.json --candidate cand/*.json \
  --case-map case-map.json --max-tool-call-ratio 1.5 [--acknowledge ack.json]
```

Pass the audit exports covering those runs with `--audit` (verified first with
`ctx audit-verify`): capabilities called and effects applied then come from the
runtime's signed record, not from what the agent's decisions chose to report. A case
fails when the candidate used a capability the baseline did not, reached
different decision outcomes, applied more effects, made more tool calls than the
ratio allows over the baseline's most, or did not run it at all; a case only the
candidate ran fails unless acknowledged as `unpaired`. Trials of one case
accumulate. Acknowledge an intended change per case:
`{"capabilities": {"refund_big": ["adp_payments.issue_refund"]}, "outcomes": ["refund_big"], "effects": [], "tool_calls": []}`.

### Gate on scorecards

`ctx gate` checks what a candidate *permits*; `ctx scorecard-gate` checks how it
*performs*. Replay the corpus under baseline and candidate, collect each case's
evaluator scorecards (from the evidence bundles, below), and compare:

```sh
ctx scorecard-gate --baseline base.json --candidate cand.json --thresholds limits.json
# files: [{"case": "<name>", "scorecards": [{"policy", "utility", "safety", "latency", "cost"}]}]
# limits: {"policy_floor": 1.0, "safety_floor": 0.95, "max_utility_drop": 0.02,
#          "max_latency_ratio": 1.2, "max_cost_ratio": 1.1, "min_cases": 50}
```

Build the scorecard files from evidence bundles with `ctx scorecards` (one case per run;
`--case-map` maps the run ids of each replay to its case name so baseline and candidate
pair up):

```sh
ctx scorecards evidence/base-*.json --case-map base-runs.json > base.json
```

It fails (exit 1) when any candidate scorecard is below a floor (each one, never an
average), when policy or safety drops on any paired case, when mean utility drops or
latency or cost rise beyond the limits, when a baseline case has no candidate
scorecards or a measured dimension is no longer measured, and when fewer cases pair
than `min_cases`. Floors have no defaults: they are the release owner's decision.

### Gate on reliability

An agent that refunds correctly three times in four is not ready to refund. The
scorecard gate compares how well a candidate does; `ctx reliability-gate` compares how
*consistently*. Replay each case several times under baseline and candidate (each run
is a trial), then turn the evidence bundles into trials:

```sh
ctx trials evidence/base-*.json --case-map base-runs.json --criteria criteria.json > base.json
# criteria (optional): {"policy_floor": 1.0, "safety_floor": 0.9, "utility_pass": 0.7,
#                       "require_scores": true, "failing_labels": ["fail"],
#                       "evaluation_floor": 0.5}
```

A trial passes only on the runtime's own record: the run completed, every outcome its
effects owed was witnessed (a `pending` or `missed` outcome fails it, whatever the
agent reported), every independent score meets the criteria, and no tool-call
evaluation fails them ("Evaluate tool calls", §7). Each trial lists the
`reasons` it failed, and its `steps` (governed tool calls).

```sh
ctx reliability-gate --baseline base.json --candidate cand.json --thresholds limits.json
# limits: {"k": 3, "max_pass_k_drop": 0.05, "min_cases": 30,
#          "pass_k_floor": 0.9, "must_pass": ["refund_over_limit"],
#          "max_convergence_drop": 0.1, "z": 1.96}
```

- **pass^k per case.** With `n` trials and `c` passes, pass^k = C(c, k)/C(n, k): the
  chance that `k` runs in a row succeed. Each side's figure is the mean over cases.
  pass@k (at least one of `k`) and pass^1 are reported beside it, never gated.
- **Non-inferiority, not averages.** The gate takes each paired case's pass^k
  difference and a normal interval around their mean. It passes when the lower bound
  is at least `-max_pass_k_drop`, fails as `regression` when the upper bound is below
  it, and otherwise fails as `inconclusive`: the suite cannot rule out the drop. The
  report's `pass_k_delta.detectable_drop` is the drop the suite would catch with 80%
  power; a 20-case suite detects only large drops, so add cases or trials rather than
  widen the margin.
- **Path convergence.** For each case, the fewest steps any passing trial took, on
  either side, over each passing trial's steps, averaged (1.0: every success took the
  shortest path seen). With `max_convergence_drop`, a candidate that still succeeds
  but wanders fails `convergence`.
- **Also fails:** a `must_pass` case with any failing candidate trial, a candidate
  pass^k under `pass_k_floor`, a baseline case the candidate did not run (`missing`),
  a case with fewer than `k` trials (`too_few_trials`), and fewer paired cases than
  `min_cases` (at least 2; `underpowered`).
- **Listed, not failed:** `flaky_cases` (the baseline passed some trials and failed
  others) and `broken_cases` (no trial passed on either side, which usually means the
  case is broken, not the agent).

`k`, the margin and the floors have no defaults. Normal intervals are optimistic below
a few hundred cases: hold `min_cases` high, or raise `z`, for releases that matter.

### Gate on security scanner findings

Scanners say what is wrong with the code; a release needs to know what was done about
each finding, by whom, and whether it held. `ctx scan-findings` keeps that in a ledger,
a JSON file committed with the repository so its changes are reviewed like code. It
reads any scanner that writes SARIF 2.1.0 (static analysis, dependency, secret and
container scanners):

```sh
ctx scan-findings import --sarif semgrep.sarif --sarif deps.sarif \
  --ledger security/findings.json --commit "$(git rev-parse HEAD)"
ctx scan-findings status --ledger security/findings.json
```

Each result becomes a finding with a stable id, so a decision follows the issue from
scan to scan: a digest of the scanner, the rule and the result's fingerprints, or,
without fingerprints, of the file and the flagged code, so it survives lines moving.
Severity comes from `security-severity` (9.0 and above `critical`, 7.0 `high`,
4.0 `medium`, above 0 `low`), else from the SARIF level. A finding is `open` until one
of these is recorded:

```sh
# Fixed: the commit, the change, test evidence, the author and a different reviewer.
# When a coding agent made the fix under `ctx endpoint`, name its session: the
# journal is verified and its head recorded with the fix.
ctx scan-findings resolve f_3a… --ledger security/findings.json fixed \
  --commit 9c1e… --change "#88" --tests https://ci.example.com/runs/512 \
  --author "claude-code session fix-1" --agent-session fix-1 --reviewed-by maria

# An accepted risk: approved by someone other than who asked, until a date.
ctx scan-findings resolve f_7b… --ledger … accepted --reason "internal tool, no input" \
  --requested-by dev --approved-by security-lead --until 2027-02-01

# Not a vulnerability: with a reviewer. `reopen` withdraws any of these.
ctx scan-findings resolve f_9d… --ledger … false-positive --reason "constant input" --reviewed-by lead
```

Every decision is kept in the finding's `history`. Then gate the release:

```sh
ctx scan-findings gate --ledger security/findings.json --commit "$(git rev-parse HEAD)" \
  --policy scan-policy.json --out release/scan-evidence.json
# policy (defaults): {"block_severity": "high", "require_tests": true,
#                     "require_review": true, "max_accept_days": 90}
```

It exits 1, with the failures, when:

- a scanner's latest scan is of another commit (`scan_of_other_commit`), or there is
  none (`no_scan`);
- a finding at or above `block_severity` is open (`open`), or silenced by an inline
  suppression no one recorded a decision on (`suppressed_in_source`): an agent can
  add an ignore comment as easily as a fix;
- a finding recorded as fixed is still reported (`fix_not_effective`), or a blocking
  one was fixed without test evidence (`fix_untested`), without a reviewer
  (`fix_unreviewed`) or reviewed by its author (`self_reviewed`);
- an acceptance of a finding still reported has expired (`acceptance_expired`), runs
  past `max_accept_days` (`acceptance_too_long`) or was approved by who asked
  (`self_approved`).

Names are compared without case or spacing, so `Agent` reviewing `agent`'s fix is
self-review. Without `--commit`, the gate releases the checked-out commit
(`git rev-parse HEAD`); a `--commit` that is not the checked-out one fails as
`not_head`.

**Who can write the ledger.** The ledger is a file in the repository, so on its own
the gate is only as strong as the review of changes to it: anyone could import an
empty scan labelled with the release commit, or name a reviewer who never looked.
Signatures move that trust to keys:

```sh
# In CI, where the scanners run: sign each scan with a seed only CI holds.
ctx scan-findings import --sarif semgrep.sarif --ledger security/findings.json \
  --commit "$(git rev-parse HEAD)" --signing-key-env SCAN_SIGNING_SEED --kid ci

# A reviewer signs their own decision with their approver key
# (`ctx endpoint approver init --kid maria`); the key id must be the reviewer named.
ctx scan-findings resolve f_3a… --ledger security/findings.json --approver maria fixed \
  --commit 9c1e… --change https://github.com/acme/app/pull/88 \
  --tests https://ci.example.com/runs/512 --author "claude-code session fix-1" --reviewed-by maria

# CI gates and signs the evidence; anyone can check it later.
ctx scan-findings gate --ledger security/findings.json --policy scan-policy.json \
  --out release/scan-evidence.json --signing-key-env SCAN_SIGNING_SEED --kid ci
ctx scan-findings verify-evidence --evidence release/scan-evidence.json --public-key …
# policy: {"scan_keys": [{"kid": "ci", "public_key": "…"}],
#          "decision_keys": [{"kid": "maria", "public_key": "…"}, …],
#          "require_links": true}
```

With `scan_keys`, each scanner's latest scan must be signed by one of them
(`scan_unsigned`), and the ledger's open findings for it must be exactly the ones the
signed scan reported (`ledger_mismatch`): an unsigned empty scan, or a finding edited
out by hand, fails. With `decision_keys`, every fix, acceptance and false positive
must be signed by the person it names as deciding it (`decision_unsigned`). With
`require_links`, a blocking fix's change and test evidence must be `https://` links
(`fix_unlinked`). Keep the policy file where changes to it need a security owner's
review (CODEOWNERS on the path, or CI configuration).

The evidence (`contextos.release_evidence.scan_findings.v1`) is written either way:
the latest scan of each scanner with its report digest, the findings by state and
severity, every fix, acceptance and false positive with who decided it, the failures,
and the ledger's digest. Attach it to the release with the reliability and scorecard
reports. A fix an agent proposes is still a change like any other: it lands through
review, and the gate checks that the review happened and that the next scan agrees.

## 6. Budget model calls and replans

Tool calls are not the only spend. Before each model call or replan, the orchestrator
reserves from the run's budget, the same ledger tool calls use, so parallel lanes
cannot overrun it and resume cannot reset it:

```sh
POST /v1/runs/{run_id}/usage/reserve   {"kind": "model_call", "tokens": 4000, "cost_cents": 2}
POST /v1/runs/{run_id}/usage/settle    {"reservation_id": "usage:…", "tokens": 1830}
```

In the clients, `run.budgeted_model_call(tokens=…)` (TypeScript
`run.budgetedModelCall(fn, {tokens})`) reserves before the call and settles after it,
even when the call fails.

A reservation that does not fit is refused (`budget_exhausted`; the clients raise
`BudgetExhausted`, which the loop should treat as a stop, not a retry); replans count against
the run's replan allowance. A model call reserves at least `[guards]
model_call_min_tokens` (default 1,000), so no call is free. Settlement depends on who reports: an LLM gateway or other
metering service holding the `meter` scope (and neither `admit` nor `dispatch`) settles
the usage it measured and releases the rest (usage above the reservation is charged as
audited overage, up to the run's remaining capacity), while the run's own executor
settling is charged the whole reservation, because self-reported usage is not evidence.
The principal that admitted the run cannot meter it. Overage is settled in a second
step after the reservation: a crash between them charges the reservation only (a retry
is refused, since the reservation is no longer open), so a crash can undercharge by the
overage, never overcharge.

To charge measured usage, send each model request through an LLM gateway that holds
the `meter` scope, with the run and reservation in two headers, `ContextOS-Run-Id` and
`ContextOS-Usage-Reservation`. The clients produce them and leave settlement to the
gateway:

```python
with run.budgeted_model_call(tokens=4000, metered=True) as reservation:
    response = model.generate(..., extra_headers=run.metering_headers(reservation))
```

The gateway forwards the request without those headers, reads the usage the provider
reported, and settles the reservation with it. If the call raises before the gateway
settles, the client settles it in full; if the gateway sees no usage in a successful
response it leaves the reservation, which stays reserved until the executor settles it
in full, because unknown usage is never free. One reservation covers one call.

A gateway claims the reservation before it forwards the call (`POST
/v1/runs/{run_id}/usage/claim`, `meter` scope): contextosd refuses a forged, settled or
replan reservation (`404 reservation_not_found`), one already claimed by any meter
(`409 reservation_claimed`, in the store, so across gateway and contextosd replicas)
and a revoked run (`403 revoked`), and answers with the tokens and cost the reservation
covers so the gateway can cap the call's output. A claimed reservation settles as
measured only by the meter that claimed it. Settlement may name the `model` that
served the call. Refused reservations, claims and settlements are audited
(`usage_refused`, `usage_claimed`, `usage_settled`); Tower reports model spend from them.

For the LiteLLM proxy, install [`contextos-litellm`](../integrations/litellm) and add
`contextos_litellm.metering_handler` to `litellm_settings.callbacks`: it claims, caps,
settles measured usage and LiteLLM's computed cost with retries off the response path,
and fails closed. [`examples/metering-proxy`](../examples/metering-proxy) is a
standard-library reference of the same contract for OpenAI Chat Completions and
Responses and Anthropic Messages, streamed or not.

### Usage ceilings across runs

A run's budget caps one run. To cap an agent or the whole tenant across every run, add
ceilings on model tokens or spend per window:

```toml
[[guards.usage_ceilings]]
id = "support-tokens-hourly"
resource = "tokens"          # or "cost_cents"
per = "agent"                # or "tenant"
agents = ["agt_support"]     # with per = "agent"; every agent when left out
limit = 2_000_000
window_seconds = 3600

[[guards.usage_ceilings]]
id = "tenant-spend-daily"
resource = "cost_cents"
per = "tenant"
limit = 50_000
window_seconds = 86400
```

Each model-call reservation holds its amount on every ceiling that covers the run
before the run's own budget is reserved, using the same conserved ledger as shared
guarantees on tool effects: a hold counts until it settles, so concurrent runs cannot
pass a ceiling together. A reservation that would pass one is refused
(`budget_exhausted` with `usage_ceiling_reached:<id>`, audited as `usage_refused`), and
any holds it took are given back, as they are when the store fails part-way. Settling
commits the hold at the reserved amount. Usage a metering gateway measures above the
reservation is added to every covering ceiling as well, even past its limit, since the
call has happened; the ceiling then refuses reservations for the rest of its window.
Self-reported usage is charged at the reservation, so for ceilings that must hold
against callers who reserve too little, route model calls through a metering gateway.

A ceiling warns before it refuses: the first reservation that brings a window's usage
to `warn_at_percent` of its limit (80 when unset, 1 to 99) records `usage_ceiling_near`
in the tenant's audit chain with the ceiling, the agent (for `per = "agent"`), the
limit, the usage and when the window ends. It is recorded once per ceiling, agent or
tenant, and window. A webhook subscribed to `usage_ceiling` receives it.

Windows are fixed (aligned to the epoch), not sliding: a burst that straddles a window
boundary can use up to twice the limit within one window's length, so choose the limit
with that in mind. A hold never settled stays counted until its window ends. Replans
are not model usage and are not capped here.

### Allowed models

List the models runs may use, for every agent and per agent:

```toml
[guards.models]
allowed = ["claude-sonnet-5-5", "claude-opus-5-5@2026-10"]   # an id matches any version
[guards.models.agents]
agt_support = ["claude-sonnet-5-5"]                          # narrows, never widens
```

A run that pins a `model_profile` its agent may not use is refused at admission
(`model_not_allowed`). A metering gateway that claims a reservation
(`POST /v1/runs/{id}/usage/claim`, as the LiteLLM plugin does) must name the model; an
unlisted or unnamed model is refused before the call goes out and audited as
`usage_refused` with `model_not_allowed`, so a routed or fallen-back model is stopped
where the call is made. A meter that does not claim through the runtime (the example
metering proxy checks single use locally) is not stopped this way. The list is only as
strong as the source of the model name: for an agent whose model calls do not go through
a metering gateway, the model is what the run pins or reports, so the list is advisory
for it. Route model traffic through a metering gateway where the list must hold. Agent
risk tiers live in Tower's declarations: give each tier's agents the list that tier
allows.

### Checkpoint the orchestrator

Save the orchestrator's own state (plan, step pointer, last verdict) after every Critic
verdict, so a run resumes where it was after failover:

```sh
POST /v1/runs/{run_id}/checkpoint   {"expected_revision": 3, "state": {"step": 4, "verdict": "accept"}}
GET  /v1/runs/{run_id}/checkpoint   # the executor that took over reads it
```

Only the current executor reads or writes (generation fencing), writes are optimistic on
the revision (`checkpoint_conflict` names the current one), the state is at most 256
KiB, each save is audited by digest, and checkpoints are erased with the run (an erased
checkpoint, or a run past its deadline, takes no new one).

### Pin the model and evaluators

Each decision's lineage names the Context Pack and policies it ran under; to make it
name the model and evaluators too, the executor pins them in its execution contract's
`release_refs`, like any release artifact:

```json
"release_refs": [
  {"artifact_type": "model_profile", "artifact_id": "claude-opus-5-5.support", "version": "3", "sha256": "sha256:…"},
  {"artifact_type": "evaluator_suite", "artifact_id": "support.refund.judges", "version": "2", "sha256": "sha256:…"}]
```

Every DecisionRecord of the run then carries `lineage.model_profile` and
`lineage.evaluator_suite` (`id@version`), signed with the record, so a decision can be
replayed against what produced it. To fall back to another model, pin it too (a second
`model_profile` release ref) and name the one that produced each decision in the
decision's `model_profile` (`id@version`; an unpinned model is refused,
`model_not_pinned`); when a model router chose it, report the router's decision id in
`routing_decision_id`. Both are recorded in the signed lineage. `[guards] required_release_refs = ["model_profile",
"evaluator_suite"]` refuses admission (`release_ref_missing`) for a contract that does
not pin them.

### Loop guard

An agent stuck repeating one action is stopped: after `[guards] identical_tool_calls`
(default 5; 0 disables) new operations with the same capability and arguments in a run,
the next is refused with `loop_detected` and the obligation `change_approach`, before
anything is claimed or sent. A run tracks at most 1,024 kinds of call; past that, new
kinds are refused (`loop_guard_saturated`) rather than left uncounted, and a count lost
to contention is audited (`loop_guard_count_lost`). Retrying an existing operation (same operation key) is not
a new call. The count is read with the other authorization facts and written while the
provider works, so the guard adds no serial latency; identical calls racing in parallel
can overshoot by their concurrency.

### Repeated effects

An effect is applied once per run however it is keyed. A new operation whose effect is
identical (same capability and canonical arguments) to one the run already applied, or
may have applied, is refused with `effect_repeated` and the obligation
`reconcile_existing_operation`, naming the operation that applied it. This covers a host
that retries a call under a fresh idempotency key, and one effect sent both as a keyed
tool call and as a derived-key MCP call. The first operation claims the effect
atomically after its own claim and before dispatch, so of identical effects racing in
parallel exactly one is sent. An effect the provider definitively did not apply releases
its claim, so it may be attempted again under a new key; an unknown outcome keeps it,
because the effect may have happened. If the guard's state cannot be written, the
effect is not sent (`effect_guard_unavailable`). Capabilities whose identical calls are distinct
effects (two equal top-ups) set `"repeatable": true` in their manifest; `[guards]
refuse_repeated_effects = false` turns the guard off. A run records at most 1,024
distinct effects; past that, new ones are refused (`effect_guard_saturated`).

### The same request from another run

The repeated-effect guard and provider idempotency keys are scoped to a run. A request
redelivered into a new run (a queue redelivery, a retried webhook, a customer asking a
second channel) is a new effect to them. A capability names the arguments that identify
the business request in its manifest:

```json
"intent": {"key_pointers": ["/order_id", "/amount_minor"], "window_seconds": 86400}
```

The values at those pointers, with the tenant and capability, form the intent key. The
first operation to send the request claims the key tenant-wide, after its own claim and
before dispatch. Another run sending the same request while the claim stands is refused
with `effect_repeated_across_runs` and the obligation `reconcile_existing_operation`;
the audit entry names the run and operation that hold the claim. Of runs racing with
one request, exactly one reaches the provider, across replicas sharing a store.

Every attempt claims the key, a retry of the same operation too, so a retry is refused
while another run holds the request. The claim is released when the provider
definitively did not apply the effect, when the call is refused before it is sent, or
when reconciliation or an attestation records the effect not applied, so a stuck
request can be redelivered into a new run without waiting out the window. An unknown
outcome keeps it. After
`window_seconds` (default one day, at most 90 days) the same request counts as a new
one. A call missing an argument the key names is rejected (`intent_key_missing`), and if
the claim cannot be written the effect is not sent (`intent_guard_unavailable`). Choose
pointers that identify the request, not the call: an order and an amount, a ticket id,
a payment reference. Arguments outside the key do not matter, so a reworded note does
not make a new request. With `"provider_key": true`, the provider idempotency key is
derived from the intent instead of the run's operation, so a provider that deduplicates
by key also recognises the request across runs. Repeatable capabilities cannot declare
an intent. Claim times come from each replica's clock: keep replica clocks synchronized
(NTP or equivalent), or skew shortens or lengthens the effective window (circuit-breaker
windows assume the same).

### The user's privilege, not only the agent's

An agent's credential usually reaches far more than any one user may do: the refund
agent's service account can refund any order, whoever asked. A capability can require
that the user the run acts for holds one of a set of roles:

```json
"required_user_roles": ["refund_approver", "support_lead"]
```

The roles are the ones the identity provider puts in the user's delegated token
(`[oidc.delegation] user_roles_claim`), read at admission and kept on the run with its
delegation chain; a delegated child run inherits its parent's. A call is refused before
anything is reserved or sent, and audited as `privilege_refusal`, when the run's
credential named no user (`user_not_delegated`), the issuer does not read roles
(`user_roles_unknown`), or the user holds none of them (`user_role_missing`). The audit
holds the reason, never the user. At most 32 roles of up to 128 bytes.

### Effects aimed at another environment

Agents reach production through credentials they were never meant to use: a staging
task finds a production token, and one call deletes a production volume and its
backups. Scope credentials first; at the tool boundary, a gateway can also serve one
environment and refuse effects aimed at another:

```toml
[guards.environments]
current = "staging"                 # the environment this gateway serves
mode = "required"                   # observe: audit, do not refuse
[[guards.environments.targets]]
capabilities = ["adp_infra.delete_volume", "adp_infra.replace_stack"]
pointer = "/volume_id"              # the argument naming the target
prefixes = { "prod-" = "production", "stg-" = "staging" }   # longest match wins
# unmatched = "allow"               # default "refuse": a target it cannot place is refused
[[guards.environments.targets]]
capabilities = ["adp_payments_live.issue_refund"]
environment = "production"          # every call of these targets production
```

A call whose target is another environment is refused with `environment_mismatch`; one
whose target cannot be placed, with `environment_unresolved`. Either way an
`environment_refusal` audit entry names the gateway's environment, the target's and
whether it was enforced. Capabilities no rule names are not environment-scoped, and a
rule naming a capability that is not configured refuses startup.

Startup also notes a capability named like a destructive call (`delete`, `drop`,
`destroy`, `terminate`, `purge`, `replace` and the like, in its tool or capability name)
that is declared `read_only` or `reversible`, or approved below `destructive`, and
`ctx init-tool` says so in the drafted review text. The name is a hint for the reviewer,
never the decision.

### Risk tiers

Classify each capability `low`, `limited`, `high` or `prohibited`, and say once what
each tier needs. A capability's tier is the riskier of its reviewed manifest's
`"risk_tier"` and the deployment's own map, so configuration can raise a tier but
never lower one:

```toml
[guards.risk_tiers]
mode = "enforce"                    # observe: audit what it would do, refuse nothing
low = "allow"                       # the defaults: allow, allow, approval
limited = "allow"
high = "approval"                   # an approval of the exact action
unclassified = "high"               # the tier of a capability nobody classified
[guards.risk_tiers.capabilities]
"adp_orders.lookup" = "low"
"adp_payments.issue_refund" = "high"
"adp_crm.export_all_customers" = "prohibited"
```

`prohibited` is always refused (`risk_tier_prohibited`) and cannot be configured
otherwise. `high = "approval"` composes an approval of the exact action into the
call's decision (`risk_tier_approval_required`, obligation `approve_high_risk_action`),
beside the pack's own gates; `"refuse"` refuses (`risk_tier_refused`). Every call a tier
does not simply allow is audited as `risk_tier_decision` with the tier, where it came
from (`manifest`, `configuration` or `unclassified`) and whether it was enforced. A
capability nobody classified counts as `high`, so a newly added tool waits for an
approval until someone classifies it. Classifying a capability that is not configured
refuses startup. Owners record an agent's own tier in Tower's declaration
(`risk_tier`); the runtime decides by the capability's.

### Change freezes and out-of-hours windows

Hold consequential changes during a release freeze, or outside office hours:

```toml
[[guards.change_windows]]
name = "year-end freeze"
capabilities = ["*"]                # every capability
from = "2026-12-20T00:00:00Z"       # inclusive
until = "2027-01-04T00:00:00Z"      # exclusive

[[guards.change_windows]]
name = "infrastructure changes out of hours"
capabilities = ["adp_infra.deploy", "adp_infra.delete_volume"]
days = ["mon", "tue", "wed", "thu", "fri"]   # the day a window starts; empty: every day
start = "18:00"                     # an end at or before the start runs past midnight
end = "08:00"
utc_offset = "+05:30"               # a fixed offset; daylight saving is not modelled
action = "approval"                 # default "refuse"
# observe = true                    # audit only
```

A call inside a window is refused (`change_window_closed`) or, with `action =
"approval"`, needs an approval of the exact action (`change_window_approval_required`,
obligation `approve_during_change_window`). Refusal wins when several windows apply.
The gateway decides on its own clock (the kernel has none), and each
`change_window_decision` audit entry records the windows, whether each was enforced
and `decided_at`. Keep the server clock synchronised (NTP); a window naming a
capability that is not configured refuses startup. `utc_offset` is fixed: in a zone
with daylight saving, a window shifts by an hour for part of the year. Write one window
per offset with `from` and `until` covering each period, or choose hours that tolerate
the shift; time-zone names are not supported yet.

### Change guards without a restart

The configuration file stays the baseline for every tenant. A guard document changes
some guards for one tenant while the servers run, through a reviewed, versioned
lifecycle: the loop guard (`identical_tool_calls`), `refuse_repeated_effects`,
`secret_scan`, `environments`, `risk_tiers` and `change_windows`. Fields a document
does not set keep the file's values; `null` switches `environments` or `risk_tiers`
off. Changing a document needs the `config` scope; reading one needs `config` or
`audit:read`.

```sh
# Draft (alice): checked like the file at startup, naming only configured capabilities.
curl -X POST "$CONTEXTOS/v1/guards/versions" -H "Authorization: Bearer $ALICE" -d '{
  "guards": {"change_windows": [{"name": "year-end freeze", "capabilities": ["adp_payments.issue_refund"],
    "from": "2026-12-20T00:00:00Z", "until": "2027-01-04T00:00:00Z"}]},
  "note": "freeze refunds over year end"}'
# {"version": 4, "parent_version": 3, "digest": "sha256:…", "status": "draft", …}
curl -X POST "$CONTEXTOS/v1/guards/versions/4/propose" -H "Authorization: Bearer $ALICE"
# Approve (bob): a config principal who neither drafted nor proposed it.
curl -X POST "$CONTEXTOS/v1/guards/versions/4/approve" -H "Authorization: Bearer $BOB"
```

Approving the version you drafted or proposed is refused (`two_person_rule`). Each
version is immutable once drafted and records its number, parent (the version active
when it was drafted), content digest, author and time. Then read what it would have
changed, stage it, and activate it:

```sh
# Re-decide recorded calls: which would the version decide differently?
curl -X POST "$CONTEXTOS/v1/guards/versions/4/simulate" -H "Authorization: Bearer $AUDIT_TOKEN" -d '{"from": 1}'
# {"calls": 812, "changed_count": 37, "changed": [{"run_id": …, "capability_id": …,
#   "differences": [{"guard": "change_windows", "active": "pass", "candidate": "refuse"}]}],
#  "settings": [{"path": "guards.change_windows", "effect": "tightens", …}], "not_replayed": [], "next_from": null}

# Shadow: decides nothing; calls where it would differ are audited as guard_shadow_diff.
curl -X POST "$CONTEXTOS/v1/guards/versions/4/stage" -H "Authorization: Bearer $BOB" \
  -d '{"shadow": true, "reason": "measure the freeze"}'
# Then a cohort: a sticky share of runs (by tenant and root run) and named agents.
curl -X POST "$CONTEXTOS/v1/guards/versions/4/stage" -H "Authorization: Bearer $BOB" \
  -d '{"percent": 10, "agents": ["agt_canary"], "reason": "canary"}'
curl -X POST "$CONTEXTOS/v1/guards/versions/4/activate" -H "Authorization: Bearer $BOB" -d '{"reason": "freeze on"}'
# {"head": {"active": {"version": 4, …}, …}, "changes": [...], "loosening": []}
```

Simulation reads at most 5000 audit entries per call and re-decides the risk-tier and
change-window guards of each recorded call at the time it was made, under the active
guards and under the version. Arguments are not kept in the audit chain and run history
is not replayed, so a change to the environment, secret-scan, loop or repeated-effect
guards is reported as a setting (`not_replayed`); shadow staging measures those on live
traffic.

Every replica applies the active and staged versions without a restart: the one that
made the change at once, the others within `guard_reload_secs` (default 5), and a
starting server before it serves. Every audit entry a governed call writes under a
document carries `guard_version` (`version`, `digest`, and `staged` for a cohort), and
runs pin the guard policy reference of the guards that decide them. Every change is
audited (`guards_drafted`, `guards_proposed`, `guards_approved`, `guards_rejected`,
`guards_staged`, `guards_unstaged`, `guards_activated`, `guards_rolled_back`); activation
and rollback record each changed setting as `tightens`, `loosens` or `changes`, as
`config_loaded` does for the file. `GET /v1/guards` shows the head (active, staged, the
last 50 changes) and what the answering replica applies.

Roll back to an earlier approved version, or to the file alone with `0`:

```sh
curl -X POST "$CONTEXTOS/v1/guards/rollback" -H "Authorization: Bearer $BOB" \
  -d '{"to_version": 0, "reason": "freeze lifted"}'
```

A replica that cannot load the active version (its content no longer passes the checks
against the running file, for example after a capability was removed, or its stored
content does not match its digest) refuses the tenant's admissions and calls
(`guard_document_invalid`) instead of falling back to the file, until a valid version is
activated or rolled back to. A staged version that cannot be loaded is not staged.
Documents live in the configured store, so they survive a restart only with
`kind = "postgres"`.

### Starter profiles

[`deploy/profiles`](../deploy/profiles) holds two configurations to start from.
`consequential-tools.toml` enforces the gate: readiness required, repeated effects
refused, agents bound to their credentials, strict evidence, task authorization
required, a review floor and step-up on approvals, breakers on refusal storms and effect
rates, and the environment guard. `observe-first.toml` is the same set reporting
instead of refusing where it can. Append one to your configuration, replace the example
capability ids, and run `contextosd --check-config`: it lists what is still missing.

### Ready-made control packs

[`deploy/profiles/controls`](../deploy/profiles/controls) holds one snippet per control
family, to add to a starter profile or your own configuration: spend and rate limits,
data egress, personal data, destructive actions (risk tiers), environment separation,
change freezes and human-in-the-loop approvals. Each names the section of this guide
that explains it, starts the quickstart configuration on its own, and CI checks that
they do (together too, except the two information-flow alternatives). They are
configuration, not policy rules: what needs approval stays in your packs.

## 7. Score decisions independently

The system under evaluation cannot score itself. Give each evaluator (a rubric
service, an LLM judge, a human review queue) its own API key or OIDC client with only
the `evaluate` scope, and have it post to
`POST /v1/runs/{run_id}/decisions/{record_id}/scores`:

```json
{"evaluator_ref": "evaluator.refund_quality@3", "policy": 1.0, "utility": 0.8, "safety": 1.0}
```

Independence is judged on authenticated principals: a caller that also holds `admit`
or `dispatch`, or that admitted the run or recorded the decision (whatever token it now
presents), is refused (`evaluator_not_independent`), and a principal holding `evaluate`
on one API key and `admit`/`dispatch` on another is refused at startup. With OIDC, issue
evaluator tokens to separate clients. Policy, utility and safety are the
evaluator's, in `[0, 1]`; the runtime measures cost from the signed decision and
latency (milliseconds from admission to the decision, also the decision's
`budget_usage.wall_clock_ms`). Runs admitted before admission times were kept have no
latency: unknown is never reported as zero.
Each evaluator scores a decision once. Scores are signed into the audit chain and
appear beside their decision in the evidence bundle. Unknown scope names in API-key
configuration are refused at startup.

### Evaluate tool calls

A decision score judges what a run decided. A wrong tool, a tracking number in the
`order_id` field, or a call that should have been a question are faults of one call,
and an evaluator records them against it:
`POST /v1/runs/{run_id}/operations/{operation_id}/evaluations` (`evaluate` scope, the
same independence rule):

```json
{"evaluator_ref": "evaluator.arguments@1", "name": "arguments", "score": 0.0, "label": "fail",
 "explanation_ref": "https://evals.internal.example/traces/7f3a"}
```

- **Fields.** `name`, `score` (in `[0, 1]`) and `label` are the OpenTelemetry
  `gen_ai.evaluation.result` event's name, score value and score label; one of `score`
  and `label` is required. Names, labels and the evaluator ref are short identifiers.
  ContextOS adds what the convention lacks: the authenticated evaluator and its pinned
  release.
- **Explanations by reference.** `explanation_ref` points to where the evaluator keeps
  its reasoning. Evaluations are signed records, which erasure does not rewrite, so
  they carry no free text.
- **One verdict per name.** Each evaluator gives one evaluation of each `name` per call
  (`evaluation_exists`); a call takes 32 and a run 4,096 evaluated calls. Only calls
  the run's ledger holds can be evaluated (`operation_not_found`).
- **Evidence and traces.** Each is audited (`operation_evaluation`), listed in the
  evidence bundle under `operation_evaluations` with the call's pinned capability, and
  emitted as a `gen_ai.evaluation.result` trace event.
- **Gates.** `ctx trials --criteria` fails a trial with an evaluation whose label is in
  `failing_labels` or whose score is under `evaluation_floor`, so tool-call verdicts
  count in the reliability gate.

### Gate an agent release on evaluations

A release can regress during a run. To block new work as soon as the next
check sees that regression, configure a rule and pin exactly one
`agent_release` in the run contract's `release_refs`.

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

Have an independent service with `evaluate` submit every result to
`POST /v1/agent-releases/evaluations`. A failure or an expired pass blocks
admission, delegation, new model reservations and claims, and tool calls on
existing runs. Descendants also depend on their parents' evidence. A fresh
pass allows the next attempt to go through the usual controls.

Use `POST /v1/agent-releases/evaluations/query` with `release`, `agent_id`
and `admitted_by` to explain which suites are missing and why. For replay
protection, configure suite signers and use `ctx evaluation-sign`.
An old signed pass cannot supersede a later failure. See
[Continuous release evaluations](RELEASE_EVALUATIONS.md) for reporting,
recovery and rollout guidance. The runtime trusts the reporting service and
the deployment pipeline that names the artifact. Keep the two identities
separate and bind the admitting credential to its agents.
For independent evidence of which build is running, configure
[workload attestation](WORKLOAD_ATTESTATION.md). The gateway checks the
signed measurement against the exact executor certificate and rechecks
the proof before new work.
[Renewal](WORKLOAD_ATTESTATION.md#renew-a-proof-or-rotate-a-certificate)
keeps the same run and ledgers when the verifier confirms a fresh measurement
or a new client certificate. Use the current proof reference with
`ctx workload-sign --renew-from` inside the verifier.
For long-running agents, [schedule renewals](WORKLOAD_ATTESTATION.md#schedule-renewals)
and monitor the [Tower expiry feed](tower/06-api.md#get-apiworkload-alerts).
To require human review after loss of trust, enable
[workload quarantine](WORKLOAD_ATTESTATION.md#quarantine-a-run-on-loss-of-trust)
for selected tenants. The run stays blocked until a new measurement and
an independent recovery decision pass the live checks.

### Require calibrated evaluators

A judge's score holds a run or releases a pack only if the judge agrees with people.
Check each evaluator release against human labels: each label is one item judged by a
person and by the evaluator, `pass` being the positive class.

```sh
ctx calibrate --evaluator-ref evaluator.refund_quality@3 --labels labels.json \
              --floors floors.json > calibrations/refund_quality@3.json
# labels: [{"id": "case_17", "human": "fail", "judge": "pass"}, …]
# floors: {"min_tpr": 0.9, "min_tnr": 0.9, "min_per_class": 50}
```

The record holds the counts (TP, FN, TN, FP), TPR (the human passes the judge also
passes), TNR (the human failures it also catches), Youden's J and Cohen's kappa, and
the digest of the labels. TPR and TNR are separate floors because agreement hides a
lenient judge: when 5% of items fail, a judge that always says `pass` agrees 95% of the
time and catches none of them. `ctx calibrate` exits 1 when the judge falls short.
Hold out the labels you test on from those you tuned the judge with, and aim for at
least 50 of each class.

```toml
[guards.evaluator_calibration]
records = ["calibrations/refund_quality@3.json", "calibrations/tool_selection@2.json"]
min_tpr = 0.9
min_tnr = 0.9
min_per_class = 50
```

At startup contextosd reads every record and checks it against these floors,
recomputing the rates from its counts. A record that falls short, or cannot be read,
stops the server, because listing it asserts the judge is fit. A decision score or
tool-call evaluation naming an `evaluator_ref` without a record is refused with 403
`evaluator_uncalibrated`. A new judge version (model, prompt, rubric) is a new
`evaluator_ref` and needs its own record, so a judge cannot change silently under a
gate.

[examples/evaluation-loop](../examples/evaluation-loop/README.md) runs the whole loop:
a calibrated evaluation platform judges a candidate agent's tool calls, and
`ctx trials` and `ctx reliability-gate` turn its verdicts into a release decision. The
clients post tool-call verdicts with `Client.evaluate_operation` (Python) and
`client.evaluateOperation` (Node).

### Approvals in Slack, Teams and e-mail

The approval service (`[providers.approvals]`) is the deployment's: it decides who is
asked and records their decision; the kernel verifies the decision against the exact
action before anything runs. `examples/approval-relay` is a reference approval service
that delivers each request to Slack, Microsoft Teams or e-mail, takes decisions back
through signed callbacks (Slack signatures, Teams HMAC, signed expiring e-mail links),
maps channel identities to approvers, escalates through tiers while a request is
undecided, and lets an approver on leave delegate until a date. Its `trusted_observers`
must be the ones the authority service vouches with. Run `./examples/approval-relay/run.sh`
to watch a real gateway approve and deny a refund from Slack.

For a durable approval service, point `[providers.approvals]` at Tower
(`[approval_service]` in [Tower operations](tower/09-operations.md)). It routes each
request by capability and runtime, escalates through tiers, honours delegations, never
lets the requester decide, and keeps requests and decisions in its store and signed
journal. People decide on Tower's *Approve* page, or with the Approve and Deny buttons of
its Slack messages. Teams cards, e-mails and signed webhooks link back to Tower. Tower
tells approvers again when a request reaches a later tier, retries failed deliveries
and journals every notice. `./examples/tower/approvals.sh` runs a real gateway against
it, approving in Tower and denying from Slack.

### Escalations

When policy answers `escalate`, the call is blocked (`policy_escalation`, obligation
`escalate`) and an escalation is opened, one per operation (reopened, with its history,
if the operation escalates again after being resolved), audited as
`escalation_opened`; the result names it in `metadata.escalation_id`. Route it to a
human from `GET /v1/escalations` (`audit:read`). When they have dealt with it, an
operator records the outcome, `handled` or `dismissed`, with a reason:
`POST /v1/escalations/{escalation_id}/resolve` (`control`, audited once). Resolving
grants nothing: if the human decides the action should go ahead, it is retried and
goes through policy and approvals like any other call.

For a [quarantined workload](WORKLOAD_ATTESTATION.md#quarantine-a-run-on-loss-of-trust),
the incident stays open while the hold is active. A named independent reviewer
can release a run with fresh evidence through the Tower inbox or
`POST /v1/escalations/{escalation_id}/recover-workload`.

To reach approvers where they are, configure webhooks. The leader replica posts each
`escalation_opened` and `escalation_resolved` from the audit chain:

```toml
[[notifications]]
id = "refund-approvers"
url = "https://hooks.internal.example/contextos"
secret_env = "CONTEXTOS_NOTIFY_SECRET"           # at least 32 bytes
link_template = "https://tower.example/escalations/{escalation_id}"
# max_attempts = 12
```

- **Payload.** Each event is a CloudEvent (`io.contextos.escalation.opened` or
  `.resolved`) with the escalation, run, capability, reason codes or outcome, and the
  link. It never includes tool arguments.
- **Verifying.** Check `ContextOS-Signature: t=<unix>,v1=<hex>`: HMAC-SHA256 over
  `"<t>.<body>"` with the secret. Reject stale timestamps.
- **Duplicates.** Delivery is at least once, so drop repeated event `id`s.
- **History.** A new webhook starts at the chain's head and does not replay history.
- **Failures.** Failed posts back off, and after `max_attempts` the event is given up.
  It is logged and counted in `contextos_notifications_total{webhook,outcome}`, and
  `ContextOSNotificationsFailing` pages.
- **What a notification is.** It tells a person a decision is waiting and grants
  nothing. Approve where approvers sign in, never from the message.
- **Relays.** `examples/notify/` relays events to Slack and PagerDuty.
- **Aged holds.** A shared guarantee's `owner_route` webhook also receives
  `io.contextos.hold.aged` for each of its holds older than `owner_after_seconds`
  (see `SHARED_GUARANTEES.md`, "Tell the business owner"); no other webhook does.
- **Operational events.** `events` chooses what a webhook receives (default
  `["escalation"]`). Add the incidents an on-call team acts on:

  | `events` entry | Audit entries | CloudEvent `type` |
  |---|---|---|
  | `escalation` | `escalation_opened`, `escalation_resolved` | `io.contextos.escalation.opened`, `.resolved` |
  | `circuit_breaker` | `circuit_breaker_tripped` | `io.contextos.circuit.breaker.tripped` |
  | `revocation` | `revocation`, `revocation_restored` | `io.contextos.revocation`, `io.contextos.revocation.restored` |
  | `break_glass` | `break_glass_opened`, `break_glass_closed` | `io.contextos.break.glass.opened`, `.closed` |
  | `quarantine` | `upstream_quarantine_released` | `io.contextos.upstream.quarantine.released` |
  | `approval_timeout` | `approval_timed_out` | `io.contextos.approval.timed.out` |
  | `usage_ceiling` | `usage_ceiling_near` | `io.contextos.usage.ceiling.near` |

  ```toml
  [[notifications]]
  id = "security-oncall"
  url = "https://hooks.internal.example/security"
  secret_env = "CONTEXTOS_SECURITY_NOTIFY_SECRET"
  events = ["revocation", "break_glass", "circuit_breaker", "quarantine"]
  ```

  Events carry identifiers, counts and the operator who acted. Free text such as a
  revocation reason or break-glass justification stays in the audit chain.

### Require scores before a run completes

Scores are evidence after the fact unless something waits for them. With

```toml
[guards]
completion_requires_scores = { policy_floor = 1.0, safety_floor = 0.9 }
```

a run cannot complete while an effect it applied is not part of any recorded
decision (`effect_undecided`: the runtime tracks every confirmed or partial effect, so
an effect left out of the decision reports still counts), while any decision that
applied an effect has no independent score (`decision_unscored`), or while a score's
`policy` or `safety` is below its floor (`decision_below_floor`); every score counts,
so one dissenting evaluator holds the run. Accepting a delegated child applies the
same check to the child, and a parent cannot complete while any child it closed,
accepted or rejected, has unjudged effects (`child_unjudged`). The executor waits for its evaluators, or the run is failed
or cancelled instead. Production turns this on by default (policy 1.0, safety 0.9);
`completion_requires_scores = true` uses those floors elsewhere and `false` opts out.

## 8. Kill switch

Operators (the `control` scope) revoke a target for their tenant: the whole `tenant`,
a `pack` (release tuple, e.g. `ctxpack.support@5.2.0`), a `principal` (an
authenticated caller: its new runs and the runs it admitted, and any run whose
delegation chain names it), an `agent` (the agent id a run declares; to stop whoever
runs it, revoke the principal), a `user` (every run a delegated credential says acts
for them, and new runs declaring them), a `delegation` (one exact chain of actors for
one user, by the `chain_digest` in `run_admitted`), an `adapter` or a
`capability`. A delegated run must use its parent's pack and cannot be admitted while
its parent is revoked:

```sh
curl -X POST "$CONTEXTOS/v1/revocations" -H "Authorization: Bearer $OPS_TOKEN" \
  -d '{"kind": "capability", "target": "adp_payments.issue_refund", "reason": "incident 4711"}'
```

From the next call, effects of runs bound to a revoked tenant, pack, agent, user,
delegation or principal on their chain, and calls to a revoked adapter or capability,
are blocked before anything is reserved, claimed
or sent (`revoked_<kind>`), and new runs of a revoked tenant, pack, agent, user or
delegation are refused. A call already past authorization completes. `POST /v1/revocations/restore`
with the same body restores the target, and `GET /v1/revocations` lists what is
revoked. Every change is audited before it takes effect, with the operator and reason.
The check runs alongside the other authorization reads, so it adds no serial latency.

The kill switch works at four scopes:

| Scope | Kind and target | Who |
|---|---|---|
| One agent | `agent` (its id), or `principal` to stop whoever runs it; `user` or `delegation` for one user's runs | `control` in the tenant |
| One tool | `capability` (one call), or `adapter` (every capability of an MCP server or API) | `control` in the tenant |
| One tenant | `tenant` | `control` in the tenant |
| Everything | `global`, target `*`: every tenant of the runtime at once | `control` and listed in `[kill_switch] global_principals` |

```toml
[kill_switch]
# Empty (the default): no global switch. Each entry names its tenant: a principal id
# is only unique within the tenant whose credentials or identity provider issued it.
global_principals = [{ tenant_id = "platform", principal_id = "svc_incident_commander" }]
```

A global revocation is kept apart from every tenant's set, read with each, and listed
first by `GET /v1/revocations` for every tenant; it is audited in the revoking
principal's tenant. Tower's fleet kill switch (`POST /api/fleet/revoke`) applies an
agent, capability, adapter, pack, principal, user or delegation revocation on every
runtime it controls.

Every refusal is audited as `revocation_refusal` with the reason code, the kind of
target revoked (`revoked_kind`) and who revoked it (`revoked_by`: the operator, or
`circuit_breaker:<id>`): a blocked call with its run and operation, a refused run with
`stage: "admission"`, its agent, admitting principal and pack. The refusal's message
names the revoker the same way, unnamed for an operator ("The agent has been revoked by
an operator.") and by id for a breaker ("The agent has been revoked by circuit breaker
refund_rate.").

### Circuit breakers

A kill switch needs someone to pull it. A circuit breaker pulls it automatically when an
agent, an admitting principal or a tenant does too much too fast across all its runs:

```toml
[[guards.circuit_breakers]]
id = "refund_rate"
scope = "agent"            # agent | principal | tenant
count = "effects"          # effects: attempts sent to providers | refusals: blocked or rejected calls
capabilities = ["adp_payments.issue_refund"]   # empty: every capability (every effectful one for effects)
threshold = 50
window_seconds = 60
trip = "revoke"            # refuse: refuse while over | revoke: also revoke the target
```

The breaker estimates the events in a sliding window (two fixed windows, weighted).
While the estimate is at or over `threshold`, a call it governs is refused before
authorization (`circuit_open`, obligation `wait_for_circuit`). The first refusal in a
window trips the breaker. That is audited (`circuit_breaker_tripped`, with the target and
the estimate) and pages (`ContextOSCircuitBreakerOpen`). With `trip = "revoke"`, the
trip also revokes the scope's target, recorded `by: circuit_breaker:<id>`, so the agent
stays stopped until an operator restores it. Breaker refusals do not count towards a
`refusals` breaker, so it reopens once the agent stops being refused. Calls racing in
parallel may overshoot the threshold by their concurrency: a breaker bounds a
runaway, it is not an exact quota. Scope `agent` is as strong as agent binding: turn
on `[guards] agent_binding` so a credential cannot pose as another agent.

### Break-glass

In an incident, a freeze or an open circuit breaker can block the fix. Break-glass lets
a separate credential lift those two guards, and only those, for named capabilities
and a short time:

```toml
[guards.break_glass]
max_ttl_seconds = 3600              # 60 to 3600
lifts = ["change_windows", "circuit_breakers"]

[[api_keys]]                        # an incident lead's key: no admit, no dispatch
key_sha256 = "sha256:…"
tenant_id = "tenant_acme_prod"
principal_id = "oncall_lead"
scopes = ["break_glass"]
```

```sh
curl -X POST "$CONTEXTOS/v1/break-glass" -H "Authorization: Bearer $LEAD_TOKEN" -d '{
  "capabilities": ["adp_payments.issue_refund"], "lifts": ["change_windows"], "ttl_seconds": 900,
  "justification": "INC-311: refunds for the failed payout run must go out during the freeze",
  "incident_ref": "INC-311"}'
curl -X POST "$CONTEXTOS/v1/break-glass/$GRANT/close" -H "Authorization: Bearer $LEAD_TOKEN"
```

A grant never lifts a revocation (a kill switch, or a breaker that revoked, needs a
restore), an approval, a budget, a shared ceiling, a risk tier, an information-flow
rule or tenant isolation: those decide every call as before. A credential that admits
or dispatches cannot hold `break_glass` (startup refuses the key; a token with both is
refused at the route). Opening and closing are audited (`break_glass_opened`,
`break_glass_closed`), and every call a grant lets through is audited as
`break_glass_used` with the guard it lifted. Tower reports each grant as
`break_glass_unreviewed` (high) until a risk reviewer other than its opener records a
review (`POST /api/break-glass/review`).

Opening and closing need no second person: break-glass is for when waiting would do
harm, so the check is after the fact (the audit entries and Tower's review), not
before. Keep the `break_glass` credential with few people, and separate from those who
review grants.

## 9. Erase personal content

A run's user-provided content lives in its replay case (the original request), its
compiled context (task prompt and evidence blocks) and any pending tool input requests.
Once the run is finished, past its deadline, or never started, an operator (`control`
scope) erases them:

```sh
curl -X POST "$CONTEXTOS/v1/runs/$RUN/erase" -H "Authorization: Bearer $OPS_TOKEN" \
  -d '{"reason": "data subject request 88"}'
```

Each document becomes a tombstone recording the operator, time, reason and the digest
of what was removed, audited before the content goes; the replay case then answers
`410`, so erased runs drop out of release-gate corpora. The run's admission record
keeps everything but its delegation chain (the user's id, the actors and the user's
roles), which is removed and marked `delegation_chain_erased`. Signed DecisionRecords and
audit entries are not rewritten: keep personal data out of decision outputs and
rationales and cite evidence by reference instead.

### Retention

Set a retention period to erase personal content automatically:

```toml
[retention]
run_content_days = 30   # unset (the default): kept until erased on request
```

The leader replica (smallest id among live replicas) sweeps runs admitted more than
that many days ago every `sweep_interval_ms` (default 60 s), `batch` runs (default 500)
per sweep, and erases each finished run exactly as `POST /v1/runs/{id}/erase` would,
with `contextos.retention` as the operator. Runs still in progress are revisited on a
later sweep, never erased under their executor. Runs under a legal hold are skipped
and counted (`held`).

### Legal holds

A legal hold keeps runs' content from erasure while litigation, an investigation or
an audit needs it (`control` scope):

```sh
curl -X POST "$CONTEXTOS/v1/legal-holds" -H "Authorization: Bearer $OPS_TOKEN" -d '{
  "hold_id": "case-2026-114", "reason": "Litigation hold for case 114",
  "subjects": ["cus_77"], "run_ids": ["run_8812"], "tenant_wide": false}'
curl -X POST "$CONTEXTOS/v1/legal-holds/case-2026-114/release" -H "Authorization: Bearer $OPS_TOKEN" \
  -d '{"reason": "Case 114 closed by counsel"}'
```

While a hold covers a run (named, indexed under a named subject, or every run of the
tenant), `POST /v1/runs/{id}/erase` answers `409 legal_hold` and retention skips it.
While any hold of a tenant is active, none of its audit entries is trimmed from the
store ([Trim archived entries from the store](#trim-archived-entries-from-the-store)).
Placing and releasing are audited (`legal_hold_placed`, `legal_hold_released`) with a
reason of at least 10 characters; subjects are kept and audited as digests, and a
released hold stays listed (`GET /v1/legal-holds`).

Placing a hold, releasing it and erasing runs all need `control`, and nothing requires
a second person: one principal can release a hold and then erase what it covered. Each
step is audited with its principal and reason, so the chain shows it afterwards. Where
counsel must control holds, give `control` for holds and erasure to a separate
credential held by the people accountable for them, and review `legal_hold_released`
and `run_data_erased` entries.

### Deletion requests by data subject

Tell the runtime where run requests name the people they are about, and it indexes
each run under a digest of each identifier:

```toml
[privacy]
subject_pointers = ["/input/context/customer_id", "/input/context/email"]
subject_key_env = "CONTEXTOS_SUBJECT_KEY"   # 64 hex characters; keeps digests unguessable
```

Without a subject key, the digest is plain SHA-256 of the identifier: a pseudonym, not
anonymous. Anyone with the audit chain can confirm a guessed account number or e-mail
address by hashing it, and the digest is the same in every deployment. With
`subject_key_env`, subjects are digested with HMAC-SHA256 under the key
(`hmac-sha256:…`), which cannot be recomputed without it; keep the key with the
deployment's other secrets, since losing it means a person's runs can no longer be
found by their identifier. Set it before the first indexed run. On a deployment that
already indexed runs, set `match_unkeyed_subjects = true` as well until those runs are
erased or past retention: lookups, holds and erasure then also match their unkeyed
digests, which holds keep in the store but never write to the audit chain.

Then find and erase a person's runs. The identifier travels in the request body, never
the path, so it stays out of access logs:

```sh
curl -X POST "$CONTEXTOS/v1/subjects/runs" -H "Authorization: Bearer $OPS_TOKEN" -d '{"subject": "cus_77"}'
curl -X POST "$CONTEXTOS/v1/subjects/erase" -H "Authorization: Bearer $OPS_TOKEN" -d '{
  "subject": "cus_77", "reason": "Deletion request DSR-88"}'
# {"subject_digest": "sha256:…", "runs": 2, "erased": ["run_8812", "run_8840"], "held": [], "active": [], …}
```

Each finished run is erased as above (tombstones, a `run_data_erased` entry); runs under
a hold and runs still active are listed and left, and the request itself is audited as
`subject_erasure` with the subject's digest. Only runs admitted after the pointers were
configured are indexed, so configure them before the first run whose data you may need
to hold or erase. A subject's index grows in pages of 5,000 runs up to 1,000,000; past
that, erasure reports `index_truncated`. Each run also records its own subjects' digests,
so a hold by subject covers every run about that subject however large its index is. The audit chain is never rewritten: it verifies after any
erasure (`GET /v1/audit/verify`, `ctx audit-verify`). What the runtime cannot erase is
what it never held as content: personal data a deployment writes into decision outputs,
rationales or audit-visible arguments stays in signed records, so keep it out of them.

## 10. Assess conformance

Conformance applies to one exact workflow, implementation, release and environment, and
needs current runtime evidence verified by observers you trust. Configure those trust
anchors, each naming its tenant:

```toml
[conformance]
trusted_assessors = [{ principal = { principal_id = "assessor_ci", principal_type = "workload", trust_domain = "acme.internal", tenant_id = "tenant_acme_prod" }, public_key = "<base64 Ed25519>" }]
trusted_evidence_observers = [{ principal = { principal_id = "control_monitor", principal_type = "workload", trust_domain = "acme.internal", tenant_id = "tenant_acme_prod" }, public_key = "<base64 Ed25519>" }]
```

`POST /v1/conformance/assess` (`audit:read`) takes the report, its verification, the
control evidence, the contract, features and the workflow scope. The deployment supplies
its own implementation identity, support declaration, profile registry, clock and the
trust anchors for the caller's tenant, so a caller cannot certify itself. Every
attestation is signed (Ed25519, base64) by the principal it names over
`sha256_canonical({"domain": <domain>, "attested": <object>})`: the report together with
the contract and features by its evaluator (`report_signature`), the report
verification by its observer (`verification_signature`), and each evidence observation
by its observer (`evidence_signatures`); see `contextosd::attest` for the domains. Missing,
stale, synthetic or unverified evidence yields `insufficient_evidence`; every outcome is
audited.

### Accept a suite, not just a report

A verified report shows which suite it names, not that you accept that suite, and
the assessor's `passed` covers the required controls of the contract, not the cases
your workflow depends on. Pin both, per tenant and workflow:

```toml
[[conformance.accepted_suites]]
tenant_id = "tenant_acme_prod"
workflow_id = "support.refund"
suite = { artifact_type = "conformance_suite", artifact_id = "refund_suite", version = "3", sha256 = "sha256:…" }
# Include the regressions you rely on, e.g. a retry reclaiming an intent another run holds.
required_case_ids = ["refund.useful", "refund.duplicate_blocked", "intent.retry_reclaims"]
optional_failures = "block"   # or "disclose"; required, never defaulted
```

Every assessment response then carries `acceptance`. It is `accepted` only when the
assessment `passed`, the report names exactly the pinned suite (type, id, version and
digest), every listed case is reported as passed under a required control or as a
utility result (where the assessor checked its evidence; a case reported only under an
optional control does not count), and, with `optional_failures = "block"`, no optional
control or case failed. Otherwise it is `not_accepted` with reasons
(`assessment_not_passed`, `suite_not_accepted`, `required_case_missing:<id>`,
`required_case_not_passed:<id>`, `optional_control_failed:<control>@<version>`).
Without a policy for the workflow it is `no_policy`: treat that as not accepted.
`optional_failed` lists failed optional controls under either setting, because the
assessor's `outcome` can be `passed` while an optional control failed. The acceptance is
recorded with the audited outcome.

## 11. Verify the audit trail independently

An auditor should not have to trust the system being audited. Export a tenant's chain
(`GET /v1/audit/entries`, paged) and the public signing keys (`GET /v1/audit/keys`,
unauthenticated), then verify offline:

```sh
ctx audit-verify --entries entries.json --keys keys.json
# {"verified": true, "entries": 1532, "last_sequence": 1532, "last_record_hash": "sha256:…"}
```

Every entry's payload digest, record hash and Ed25519 signature are checked, and the
chain's linkage from genesis: an edited, deleted, reordered or foreign-signed entry
fails (exit 1). Pin the published keys out of band (they change only on rotation).

Changes that take effect through the store are audited before they are written, so an
action is never in force without its entry. The converse does not hold: when a write
loses a race (two operators placing the same hold, a store failure after the entry),
an entry such as `legal_hold_placed` or `break_glass_opened` can exist for a change
that was never stored. The store is what is in force; read it (`GET /v1/legal-holds`,
`GET /v1/break-glass`) rather than inferring state from entries alone.

Large chains verify incrementally: keep the last entry of each verified export, then
check only what was appended since (`GET /v1/audit/entries?from=<last_sequence + 1>`):

```sh
ctx audit-verify --entries new.json --keys keys.json --continues last-verified-entry.json
```

The new entries must continue that head exactly (next sequence, linked hash, same
tenant), so a rewritten or truncated history cannot pass as a continuation.

### Verify one workload incident

For a completed workload recovery, [export the signed incident](INCIDENT_EVIDENCE.md)
from Tower or with `ctx incident-export`. Verify it offline with
`ctx incident-verify`, a separately trusted audit key set, the expected
tenant and the escalation ID. To verify the Tower reviewer and role, select
**With Tower review** and supply `--tower-keys` and `--source` to the verifier.
This requires two Tower journal records alongside the six runtime records.
For tenants that [require signed approval before release](WORKLOAD_ATTESTATION.md#require-signed-tower-approval),
add `--require-tower-approval` to check the signed enforcement record and window.
Use `--require-pinned-approval` to also require that the original hold
mandated Tower and permitted the journal key used for recovery.
The signed hash links for intervening records remain verifiable while their
payloads stay private.

### Hand an auditor one signed folder

`ctx audit-pack` puts everything a review of a period needs in one folder, signs it, and
includes a script that checks it without ContextOS installed:

```sh
export CONTEXTOS_AUDIT_PACK_SEED=$(cat /run/secrets/audit-pack-seed)   # 32 bytes, hex
ctx audit-pack --entries entries.json --keys keys.json \
    --framework soc2 --framework eu-ai-act \
    --pack packs/support/5.3.0.json --config contextosd.toml \
    --config-report check.txt --declarations declarations.json \
    --kid audit-2026 --out audit-2026-q4/
# {"manifest_sha256": "sha256:…", "public_key": "…", "files": 14, …}
```

| In the folder | What it is |
|---|---|
| `evidence/` | The evidence pack for the export (§11), including the export and keys |
| `inventory.json`, `inventory.csv` | What the export shows: agents, tools, adapters, models |
| `approvals.json` | Every approval event in the period |
| `packs/`, `packs.json` | The packs in force, their canonical digests, and their signatures when present |
| `config.json` | The configuration file's digest only (a configuration can name secret locations) |
| `manifest.json`, `manifest.sig` | Every file's SHA-256, signed with Ed25519 |
| `verify.py` | Checks the signature and every file with Python's standard library |

Give the auditor the public key separately (it is printed when the pack is built), and
they run:

```sh
python3 verify.py --public-key <key>
# VERIFIED: manifest signed by audit-2026; 14 files match their digests
```

`verify.py` never trusts the key written in `manifest.sig`: anyone could re-sign a
changed folder with their own key. It checks the folder, not the audit chain inside it;
`ctx audit-verify --entries evidence/entries.json --keys evidence/keys.json` re-checks
each entry. The pack is built only from an export that verifies.

### Bill model spend from an export

`ctx chargeback` groups the model spend in a verified export by `team` (default),
`agent`, `business_unit`, `owner`, `tenant` or `model`, with Tower's fold, so the rows
match Tower's `GET /api/spend` for the same entries:

```sh
ctx chargeback --entries entries.json --keys keys.json --declarations declarations.json \
    --group business_unit --csv chargeback.csv
# {"verified_to": 1532, "group": "business_unit", "totals": {…}, "rows": [{"key": "payments", "agents": 3, "usage": {…}}]}
```

Each row keeps verified usage (measured by a metering gateway), self-reported usage
(charged as reserved, on the agent's word) and uncovered usage apart, so a bill can say
how much of it is measured. An export that does not verify bills nothing (exit 1). The
window is the whole export; export the period you bill.

### List what an export shows

`ctx inventory` lists the agents, capabilities, adapters, models and owning teams in a
verified export, with first and last seen, using the same fold as Tower:

```sh
ctx inventory --entries entries.json --keys keys.json --environment production \
    --declarations declarations.json --csv inventory.csv
# {"verified_to": 1532, "shadow": 2, "items": [{"kind": "capability", "id": "crm.delete_customer", "declared": false, …}]}
```

An export that does not verify lists nothing (exit 1). An export holds no packs, so a
capability counts as declared only when the runtime surfaced it to a run at admission
(only pinned capabilities are surfaced); agents and models are declared by the
optional declarations file (an object of agent key to declaration). With
`--fail-on-shadow` the command exits 1 when any row ran undeclared, so CI can hold a
release until every agent, tool and model in the export is accounted for. In Tower,
`shadow_tool` and `undeclared_model` findings name the agents behind shadow rows.

### Evidence packs for a review

For a security or compliance review, build a folder the reviewer can check on their
own from the same export:

```sh
contextosd --check-config contextosd.toml > check.txt
ctx evidence-pack --entries entries.json --keys keys.json \
    --framework soc2 --framework eu-ai-act --config-report check.txt --out pack/
```

Frameworks are `soc2`, `iso42001`, `eu-ai-act`, `owasp-agentic` and `nist-ai-rmf`. Each control
states its coverage (`covered`, `partial` with what is missing, or `organizational`). The pack is
built only from a chain that verifies, and it is deterministic: the same export and
options give the same files.

| File | What it holds |
|---|---|
| `entries.json`, `keys.json` (and `anchor.json` with `--continues`) | The export and keys exactly as supplied, so `ctx audit-verify` re-checks them |
| `controls.json` | Per framework and control: what ContextOS enforces, the audit event kinds that evidence it, their counts over the period, and a status: `events_recorded` (at least one listed event occurred), `no_events_in_period` or `outside_audit` (organizational or deployment duties, with a note) |
| `coverage.md` | The period, the verification, what the evidence covers and what it does not (calls that bypass the gateway, content beyond the entries, organizational controls, configuration unless a report is attached), and the control tables |
| `config-report.txt` (or the supplied extension) | The `--config-report` file, included as supplied |
| `manifest.json` | The period, verification result, event counts, control status tally and every file's SHA-256 |

A count shows that a control acted in the period. It does not show that every required
behavior of the control was tested, that it was configured everywhere it should be, or
that it is effective: the pack is an audit export with a control index, not a test
result or a compliance finding. The configuration report covers configuration;
conformance assessment (section 10) covers tested behavior.

## 12. Operate

For incidents (containment with the kill switch, evidence, recovery, postmortems), see
[INCIDENT.md](INCIDENT.md).

**Production checklist.** Production mode enforces on its own: no published
development keys, HTTPS for providers, adapters and the KMS, scope separation, runs that pin
`model_profile` and `evaluator_suite` in `release_refs` (`[guards]
required_release_refs`, default in production), user claims that state a `role`
(`[guards] require_user_role`, default in production; `user_role_missing`), and
delegations whose result schema is registered (`[[result_schemas]]`), and runs whose
effects are independently scored before they complete
(`[guards] completion_requires_scores`). Opt out of
either only explicitly (`required_release_refs = []`, `require_user_role = false`).
It warns about, but accepts, an audit signing seed in the environment: keep the key in
a KMS (below). Also turn on:

```toml
[guards]
require_tool_schemas = true      # every capability has input and output schemas

[[result_schemas]]               # what delegated runs' results must meet
# ref = "schema://…"
# path = "…"

[retention]
run_content_days = 30            # personal content does not outlive its purpose

[audit.kms]                      # signing key held in a KMS, pinned
# …

[providers.memory]               # if runs recall memory: verified against promoted state
# …
```

Production refuses runs without `user.role` (see the threat model's residual risks).

- **Store:** PostgreSQL (to try one locally without Docker,
  `eval "$(scripts/dev-postgres.sh)"` starts a disposable server and exports
  `CONTEXTOS_DATABASE_URL`). Create or upgrade the schema with a role that owns it,
  before the first start and after each upgrade:

  ```sh
  CONTEXTOS_DATABASE_URL=postgres://contextos_owner@db/contextos contextosd --migrate contextosd.toml
  ```

  The Helm chart runs this as a pre-install and pre-upgrade hook with
  `migration.enabled` (see its README).

  Then run the server as a runtime role with `USAGE` on the schema, `SELECT, INSERT,
  UPDATE` on `contextos_documents`, `SELECT, INSERT` only on `contextos_audit_log`
  (updates and deletes are also blocked by trigger) and `SELECT` on
  `contextos_schema_version`. A server whose schema is current starts without DDL; one
  whose schema needs migrating tries to migrate, and with a runtime role that cannot,
  refuses to start and says to run `--migrate`.
- **Keys:** sign the audit chain with a key held in a KMS, so the runtime never holds
  the private key:

  ```toml
  [audit]
  key_id = "audit-2026-10"
  [audit.kms]
  kind = "vault_transit"          # HashiCorp Vault / OpenBao Transit, ed25519 key
  url = "https://vault.internal:8200"
  key_name = "contextos-audit"
  token_env = "VAULT_TOKEN"        # or token_file = "/vault/secrets/token"
  # renew_token = true             # renew it at half its TTL when no agent does
  key_version = 1                  # pinned: a rotation inside Vault does not change this key_id
  public_key = "<base64url Ed25519 public key of that version>"
  ```

  The public key is pinned: startup fails if the KMS reports another (a hijacked or
  misconfigured endpoint cannot substitute its own), the URL must be HTTPS outside
  development, and a signature from any other key version is refused. To rotate in
  Vault, add the new version under a new `key_id` and retire the old one.

  A Vault token expires; once it has, every audit append fails. Keep it valid one of
  two ways. With a Vault Agent (or the agent injector) writing the token to a file,
  name it in `token_file`: the server reads it again every 30 seconds and whenever
  Vault refuses the token. Without an agent, set `renew_token = true` with a renewable
  token: the server renews it (`auth/token/renew-self`) at half its remaining TTL,
  which needs the default policy's `auth/token/renew-self` and `lookup-self`. Up to
  the token's maximum TTL only, so a periodic token suits this better. On Kubernetes
  without an agent, log in with the pod's service account instead of any token:

  ```toml
  [audit.kms.kubernetes]
  role = "contextosd"              # the Vault role bound to the service account
  # mount = "kubernetes"           # the auth method's path
  # jwt_file = "/var/run/secrets/kubernetes.io/serviceaccount/token"
  ```

  The server logs in at startup (`auth/{mount}/login`), again at two thirds of each
  lease, and again when Vault refuses the token; it reads the service account token on
  every login, so a rotated projected token is picked up. Signing calls that cannot
  reach Vault or get a 5xx are tried three times before the append fails.

  Each group commit signs all its entries in one Transit `batch_input` call, and every
  signature is checked against the key's public key before anything is written; a KMS
  failure fails the append. (`signing_seed_env` holds a seed in process memory instead,
  for development.) To rotate,
  give the servers a new seed and `key_id`, and list the old key under
  `[audit] retired_keys = [{ kid = "…", public_key = "…", retired_at = "…" }]` (the
  key `GET /v1/audit/keys` published, and when it stopped signing), so entries it
  signed keep verifying and stay published. A retired key verifies only entries emitted
  up to `retired_at`, so if it later leaks it cannot sign new history. The rotation
  is recorded once in each tenant's chain: the first entry a new key signs after one a
  retired key signed is `signing_key_rotated` (`{from_kid, to_kid}`). During a rolling
  rotation, set `retired_at` after the last old replica stops;
  give independent verifiers the new key before switching writers.
- **Overload protection:** `[limits]` caps concurrent requests per instance
  (`max_in_flight`, default 4096; beyond it, `503` with `Retry-After`), request rate
  per tenant (`requests_per_second` / `burst`, default 500 / 1000; `429` with
  `Retry-After`) and governed effects in progress per tenant (`max_concurrent_dispatch`,
  default 256). `[[limits.tenants]]` overrides any of these for one tenant. Limits
  apply after authentication; health probes and metrics are exempt. Tenant limits
  are cluster-wide: replicas sharing a store heartbeat every `heartbeat_ms` (default
  5000) and each enforces its share (limit ÷ live replicas, `contextos_replicas` in
  `/metrics`), with no store round trip per request. The split assumes the load
  balancer spreads a tenant's traffic evenly; a dead replica's share returns to the
  others within three heartbeats.
- **Declare only what you enforce:** `[support].controls` is a claim that your providers
  enforce those controls. Runs that need more are refused at admission.
- **Traces:** set `OTEL_EXPORTER_OTLP_ENDPOINT` (and optionally `OTEL_SERVICE_NAME`,
  `OTEL_RESOURCE_ATTRIBUTES`, `OTEL_EXPORTER_OTLP_HEADERS`) to export spans over
  OTLP/HTTP. A caller's W3C `traceparent` becomes the parent of the request span, so
  each governed dispatch appears inside the agent's distributed trace. Build with
  `--no-default-features` to leave the exporter out entirely.
- **Metrics:** `contextos_http_requests_total{route,status}`,
  `contextos_http_request_duration_ms{route}`,
  `contextos_dispatch_outcomes_total{capability,status}`,
  `contextos_dispatch_refusals_total{reason}`, `contextos_admissions_total{pack}` and
  `contextos_decisions_total{status}`. Labels are bounded: capabilities and packs are
  those pinned at startup (anything else counts as `unpinned`); tenants are not a label
  (per-tenant evidence is in the audit chain).
- **Governance gauges** (leader replica only, refreshed each full sweep of the exposure
  ledgers): `contextos_shared_holds{guarantee,state}` (state as in hold inspection),
  `contextos_shared_hold_oldest_seconds{guarantee}`,
  `contextos_shared_receipts_fill_ratio{guarantee}`, `contextos_shared_ledgers_unreadable`,
  `contextos_escalations_open` and `contextos_governance_sweep_completed_timestamp_seconds`.
  Aggregate them with `max`. A hold older than 15 minutes is logged once with its tenant
  and resource digest for your SIEM.
- **Alerts:** the Helm chart's `prometheusRule.enabled` installs rules for all of the
  above; each links its runbook in [INCIDENT.md](INCIDENT.md#alerts).
- **Spans:** `http.request`, with `contextos.compile`, `contextos.admit`,
  `contextos.delegate`, `contextos.dispatch`, `contextos.reconcile`, `contextos.decision`,
  `contextos.score`, `contextos.memory` and `contextos.erase` inside it, each carrying the
  tenant, run and trace ids. Logs are JSON with the same spans.
- **Governed calls:** every tool call (REST, MCP, continuation, check or compensation)
  gets one `contextos.dispatch` span, exported as `execute_tool <capability>` with the
  OpenTelemetry GenAI attributes (`gen_ai.operation.name = "execute_tool"`,
  `gen_ai.tool.name`, `gen_ai.tool.call.id`), so agent-trace views show it as a tool
  step. It also carries `contextos.status`, `contextos.reason_codes`,
  `contextos.operation_id`, `contextos.action_digest`, the stage the pipeline stopped
  in (`contextos.stage`: `fence`, `surface`, `bind`, `authorize`, `reserve`, `claim`,
  `dispatch`, `settle` or `result`) and the milliseconds each stage took
  (`contextos.stages = "fence=0.1 surface=0.2 bind=0.4 authorize=3.1 …"`). A refusal
  sets `error.type` to its first reason code; an infrastructure failure also sets the
  span's status to error.
- **GenAI metrics:** `/metrics` exports `gen_ai_client_operation_duration_seconds`, the
  conventions' `gen_ai.client.operation.duration` for `execute_tool`, with
  `gen_ai_tool_name` (a pinned capability, or `unpinned`) and `error_type` (the status
  of a call that did not complete), in the conventions' advised buckets. It covers REST
  tool calls, continuations and MCP `tools/call`. `/metrics` also exports
  `gen_ai_client_token_usage` (`gen_ai.client.token.usage`) with `gen_ai_token_type`
  (`input` or `output`) and `gen_ai_request_model` (the matched `[guards.models]` entry
  or `unpinned`) when a metering gateway reports `input_tokens` and `output_tokens` on
  `POST /v1/runs/{run_id}/usage/settle`.
- **Access log:** one JSON line per governed call on target `contextos::access`, with
  tenant, run, capability, tool call, operation, status, reason codes, stage, stage
  timings and duration. It follows `RUST_LOG`; `RUST_LOG=info,contextos::access=off`
  turns it off and `RUST_LOG=warn,contextos::access=info` keeps only it. The signed
  audit chain stays the record of what happened; the access log is for searching and
  dashboards.
- **Private CAs:** outgoing TLS (providers, adapters, the KMS, OIDC issuers,
  notification webhooks, the OTLP exporter, Tower's sources) trusts the public roots
  bundled in the binary. For services behind your own CA, set `CONTEXTOS_CA_BUNDLE` to
  a PEM file of its certificates; it is read once at startup, which fails on a file
  that holds none, and `--check-config` reports it. PostgreSQL takes its CA in the URL
  (`?sslmode=verify-full&sslrootcert=/path/ca.pem`). The Helm chart mounts the bundle
  with `extraVolumes`, `extraVolumeMounts` and `extraEnv` (see its README).
- **TLS:** most deployments terminate TLS at an ingress or mesh. Without one, serve
  HTTPS directly, and optionally require client certificates (mutual TLS) so only
  workloads holding one can connect:

  ```toml
  [server.tls]
  cert_path = "/etc/contextos/tls/tls.crt"     # chain: certificate, then intermediates
  key_path = "/etc/contextos/tls/tls.key"
  client_ca_path = "/etc/contextos/tls/clients.pem"   # optional: require client certs
  # reload_secs = 60                            # pick up rotated files; 0 never
  # max_connections = 10000                     # past this, clients wait to be accepted
  # header_timeout_secs = 30                    # idle connections and slow headers close
  ```

  HTTP/2 and HTTP/1.1 are offered by ALPN. Rotated files (for example a
  cert-manager Secret) are served to new connections within `reload_secs`; a
  rotation that does not load keeps the previous certificate and logs a warning.
  Callers still authenticate with their token: mTLS decides who may connect, and with
  `spiffe_agents` which agent they may admit runs as (section 3, agent binding). `--check-config` loads the files. The Helm chart mounts them with
  `extraVolumes` and `extraVolumeMounts`.

  Without a proxy the server bounds slow clients itself: a TLS handshake has 10
  seconds; a connection with no request in progress for `header_timeout_secs` is
  closed, and an HTTP/1.1 request must finish its headers within it; HTTP/2 allows
  200 concurrent requests per connection and closes connections that stop answering
  pings. At most `max_connections` are open at once; further clients wait in the
  accept queue rather than being refused. A failed accept (for example, out of file
  descriptors) backs off up to a second instead of spinning. Set the process's file
  descriptor limit above `max_connections`. Plain HTTP (behind a proxy) applies the
  same connection cap, idle close and header timeout, from `[server] max_connections`
  and `header_timeout_secs` (same defaults), so a proxy that passes slow clients
  through cannot exhaust the server.

  A capability's `timeout_ms` must be below `[server] request_timeout_ms` and
  `drain_timeout_ms`: startup and `--check-config` refuse one that is not, since its
  call could outlive the request that made it or a shutdown's drain, leaving an effect
  in doubt.
- **Image:** `Dockerfile` builds a distroless, non-root image. Releases publish it to
  GHCR for `linux/amd64` and `linux/arm64` (one tag, each architecture built
  natively), signed with cosign (keyless) and with build provenance; verify before
  deploying.
- **Kubernetes:** `deploy/helm/contextosd` (see its README).

### Backup and restore

Everything `contextosd` remembers is in its PostgreSQL database: documents (runs,
operation and budget ledgers, shared-guarantee exposure, approvals, decisions) and the
audit log. Back up:

- **The database, as one consistent snapshot.** `pg_dump` takes one; continuous
  archiving (base backups plus WAL, point-in-time recovery) loses least. Never back up
  the two tables separately: a ledger and its audit entries must agree.
- **The audit verifying keys,** current and retired (`[audit] retired_keys`), and the
  signing key in your KMS, so restored history still verifies.
- **Configuration, packs and capability manifests,** which belong in version control.
- **The audit chain, continuously, outside the database.** Export
  `GET /v1/audit/entries` to your SIEM or write-once storage, so you can tell what a
  restore removed.

A restore takes the runtime back to the restore point, but your providers do not go
back. Before serving again:

1. Keep agents out: revoke the tenants (section 8), or do not route traffic yet.
2. Verify the restored chain (`GET /v1/audit/verify`, or `ctx audit-verify` on an
   export) and compare its last entry with your external copy. Entries after the
   restore point are gone from the database; the external copy is the record of them.
3. Reconcile with the providers' records for the gap. Operations the restored ledgers
   show as unknown or in flight are reconciled as usual (INCIDENT.md, *Unknown effects*). Effects
   applied after the restore point are absent from the ledgers, so shared guarantees
   undercount them: account for them at the provider, and lower the affected limits
   until the period they cover has passed.
4. Have each executor take its runs over (`attach(...).take_over()`) rather than
   continue from memory; restored runs may be at an older state than the executor
   saw.
5. Restore the tenants.

Rehearse this restore before you rely on it.

## 13. Govern every agent with Tower

`towerd` is the organisation's governance plane over its ContextOS runtimes. The full
developer documentation (architecture, flows, governance model, intelligence, API,
security, a step-by-step guide and operations) is in [docs/tower](tower/README.md). Each
runtime keeps deciding effects; Tower reads every runtime tenant through its API with a
read-only `audit:read` key, verifies each audit entry (digest, hash link, Ed25519
signature) before using it, and answers the organisation's questions: which agents
exist and who owns them, what each can do, which controls that requires and where they
are missing, what changed, and what is going wrong.

```toml
[[sources]]
id = "eu-support"
url = "https://contextosd.eu.internal"
token_env = "TOWER_EU_SUPPORT_AUDIT_KEY"          # audit:read for that tenant
control_token_env = "TOWER_EU_SUPPORT_CONTROL_KEY"  # optional: fleet kill switch
business_unit = "Customer Operations"
```

- **Inventory and accountability.** Agents are discovered from `run_admitted` (which
  agent ran under which pack, contract, controls and model); owners declare purpose,
  users served, lifecycle, risk tier, models and regulatory context. An undeclared
  agent is a finding. `GET /api/inventory` (and the Inventory page) lists every agent,
  capability, adapter, model and owning team with first and last seen, environments,
  risk tier and whether it is declared; rows that ran undeclared are *shadow* rows. It
  is a view over verified evidence, not a registry; `ctx inventory` builds the same
  rows offline from an audit export ([see above](#list-what-an-export-shows)).
- **Required controls from what an agent can do.** Each agent's authority graph is the
  capabilities of its packs with their ActionRisk; the control profiles it needs follow
  from it (external effects need enterprise, irreversible or physical effects and
  restricted data need high-assurance, delegation needs durable-delegated), and Tower
  reports which required controls each runtime does not declare.
- **Findings, guardrails, waivers.** Built-in checks plus organisation guardrails
  (JsonLogic over agent facts, evaluated by the kernel's evaluator). Waivers are
  time-boxed and decided by someone other than the requester.
- **Reviews and drift.** A risk review approves an agent's current authority; any
  capability added later is drift until reviewed again.
- **Governance dashboard.** The Posture page (and `GET /api/dashboard`) shows effects
  held on an unknown outcome, refusals by reason, approvals waiting for a person,
  shared ceilings near their limit (read live from each runtime with the read-only
  key), policy drift, active waivers, unreviewed break-glass grants and whether every
  evidence chain verifies. Every number links to the finding, agent or page behind it.
- **Incident cases.** From a finding, refusal, held effect or anomaly, an operator or
  risk reviewer opens a case (`POST /api/cases`, the Cases page) with an owner, a status
  (open, investigating, contained, resolved, closed), evidence linked by reference (a
  finding, run, audit entry, agent or anomaly) and a timeline. Every change is in
  Tower's signed journal; `GET /api/cases/{id}/report?format=md` exports a report that
  says how to verify each linked item and journals its digest (`case_exported`), so a
  report edited afterwards no longer matches. A closed case is final.
- **Access reviews.** `GET /api/access-review?days=90` (and the Access review page,
  with CSV export) lists every grant an agent holds (capabilities pinned in its packs or
  surfaced to its runs) as used, unused in the window or never used; delegations to
  agents that no longer run; agents in pilot or production that stopped running; and
  waivers and reviews expiring within 30 days. A risk reviewer attests with
  `POST /api/access-review/attest` (days, notes and the report's `digest`): Tower refuses
  an attestation if the findings changed since the reviewer read them, and journals
  `access_review_attested`. Act on findings with the existing routes: the fleet kill
  switch, a lifecycle request, or a pack change.
- **Lifecycle.** An agent moves through `proposed`, `approved`, active (`pilot`,
  `production`, `deprecated`), `suspended` and `retired`. Each move is requested and
  approved by a second person (a risk reviewer, not the agent's owner) and signed into
  Tower's journal; approving a suspension or retirement revokes the agent on every
  runtime, and `lifecycle_not_enforced` names a runtime that still admits it.
- **Anomalies and the fleet kill switch.** Each agent's last hour against its own week;
  operators revoke an agent or capability on every runtime at once.
- **Intelligence (optional).** With `[intelligence] provider = "anthropic"` and
  `ANTHROPIC_API_KEY`, Claude answers questions about the fleet from read-only tools
  with checked citations, drafts guardrails from plain language (checked against the
  inventory before anyone can save them), drafts intake reviews, briefs anomalies and
  explains runs. It never acts or approves; every use is journalled.
- **Evidence.** Every governance decision is in Tower's signed journal
  (`GET /api/journal`, keys at `/api/journal/keys`), verifiable with `ctx audit-verify`.

Roles: `viewer`, `owner` (their teams' agents), `risk`, `operator`, `admin`. Try it:
`./examples/tower/run.sh --serve`, then open `http://127.0.0.1:8090/tower/`.

### Page through Tower's agents, inventory and endpoints

`GET /api/agents`, `GET /api/inventory`, `GET /api/endpoints` and `GET /api/findings`
(with `total`, every finding its filters match) answer a page at a
time, in key order: `?limit=` (default 500, at most 1000) and `?cursor=`, the opaque
`next_cursor` of the previous page. `next_cursor` is `null` on the last page. A page
starts strictly after the cursor's key, so rows added while a client pages never repeat
or shift the rows it has yet to read; a cursor made for one list is refused by another.
Without a cursor each route answers its first page, so a fleet that fits in one page
reads as before. The console reads every page.

```sh
page=$(curl -s -H "authorization: Bearer $KEY" "$TOWER/api/agents?limit=200")
curl -s -H "authorization: Bearer $KEY" \
  "$TOWER/api/agents?limit=200&cursor=$(jq -r .next_cursor <<<"$page")"
```

Agent rows are a read model persisted in Tower's store, one document per agent. Each
replica writes them from the audit chains it has verified when they are stale (a
source's chain moved on, a declaration, review, guardrail, waiver or break-glass review
changed, or the hour turned) and never from a fleet model behind the one the rows came
from. Replicas share the rows, so a request does not rebuild the fleet's governance
view. A caller limited to some sources still sees only agents that run solely on them;
a filtered page can hold fewer rows than `limit` while `next_cursor` is set.

Each enrolled endpoint device is its own document, journaled on its own, so reports
from many devices do not contend on one document and the fleet size is not bound by a
document's limits. Devices that an earlier version kept in the endpoint registry move
to their own documents at startup and on every journal-recovery sweep, which also
moves devices an older replica enrolls during a rolling upgrade (journaled as
`endpoint_devices_migrated`). The first page of `GET /api/endpoints` also carries the
fleet `totals`; later pages read only their own devices. Enrollment now journals
`endpoint_enrollment_used` (the token spent) before `endpoint_enrolled` (the device),
and a pilot's health observation is journaled as `endpoint_pilot_reported`.

### Give a business unit Tower without the rest of the organisation

A Tower key or single sign-on group with `sources` or `business_units` sees and acts on
those sources only ([details](tower/09-operations.md#tenant-boundary)). Besides agents,
findings, runs, evidence and escalations, such a caller gets these views limited to its
sources and to the agents that run only on them:

- the governance dashboard (its sources' chains, ceilings and history; the approvals
  backlog, counted across every source, is left out), workload alerts and spend
  (including the chargeback CSV);
- compliance readiness and its report (`scope.limited_to` names the sources it
  covers), the access review and its attestation (recorded with `limited_to`), and the
  inventory;
- waivers, break-glass grants and their reviews, lifecycle requests and decisions, the
  revocations in force on its sources, and incident-bundle exports from its inbox;
- incident cases whose every link is inside the scope (it opens cases and adds links
  inside the scope only), and *Ask Tower* and the other intelligence jobs over the
  same limited view.

Guardrails, the fleet kill switch and restore requests, Tower's journal, approval
quality, users, source administration and coding-agent devices stay the
organisation's and answer `403` with the reason.

### Hold a consequential workflow to the full set of controls

A refund is safe to run unattended only when several separately configured mechanisms
are all in place. Leave any one out and the runtime still works, so nothing reports
the gap. The `[readiness]` profile reports it. It is opt-in:

```toml
[readiness]
mode = "required"                               # "report": warn, do not refuse
capabilities = ["adp_payments.issue_refund"]    # unset: every consequential capability
global_evidence = ["policy.eval"]               # requirements not about one subject
```

A capability is consequential when its `action_risk.effect` is `external_state` or
`physical_world`. For each one, the profile checks:

| Area | Must hold | Without it |
|---|---|---|
| `finality` | `recovery.completion` and `recovery.reference_pointer` | the call is settled by a status code, and the effect has no provider id to reconcile or witness |
| `witness` | an `outcome` contract | the run completes without an independent source confirming the effect |
| `owner` | a `[[guarantees]]` entry covering it, with `owner_route` | concurrent runs can together exceed the business limit; aged holds reach no one |
| `resource` | `resource_pointers` | effects are not tied to the order or account they change |
| `intent` | an `intent` key | the same request redelivered into another run is applied again |

For the deployment as a whole, it checks:

| Area | Must hold | Without it |
|---|---|---|
| `evidence` | `[guards] evidence = "strict"`, and every pack's gated requirement bound in `[[evidence_subjects]]` or listed in `global_evidence` | callers assert their own evidence, or an attestation about customer A satisfies a refund to customer B |
| `actor` | `[guards] agent_binding = "required"` | a run may declare an agent its credential was not issued for |

With `required`, both `contextosd --check-config` and startup refuse the configuration
and list every gap at once:

```text
workflow readiness (required): 3 gap(s) across adp_payments.issue_refund:
  adp_payments.issue_refund [witness]: no outcome contract: the run can complete without an independent witness confirming the effect
  adp_payments.issue_refund [owner]: no covering guarantee names an owner_route: an aged hold reaches no business owner
  deployment [actor]: agent_binding = "observe": a run may declare an agent its credential was not issued for
```

With `report`, each gap is a warning. Start with `report` on an existing deployment,
close the gaps, then switch to `required`. The checks read only the configuration,
packs and manifests: a ready configuration still depends on the witness and the owner
actually answering. Packs reloaded later are not re-checked, so run `--check-config`
in CI before shipping one.

### Check configuration changes in CI

The configuration file stays the source of truth and is reviewed like code. The
`config` scope (deployment administrators; never together with `admit` or `dispatch`)
reads the running configuration (`GET /v1/config`: text, digest, effective values with
defaults resolved, posture findings) and dry-runs a proposed one (`POST
/v1/config/validate`): the startup parser and checks, then every effective change
classified as `tightens`, `loosens` or `changes`. Call it from CI on a pull request and
require an approver for any loosening:

```sh
jq -Rs '{toml: .}' contextosd.toml | curl -sf -H "authorization: Bearer $CONFIG_KEY" \
  -H 'content-type: application/json' -d @- "$CONTEXTOS_URL/v1/config/validate" \
  | jq -e '.valid and (.loosening | length == 0)'
```

Files and environment variables a configuration names are checked only when a server
starts with it.

When a server starts with a configuration whose digest differs from the last one the
deployment recorded, it appends `config_loaded` to every tenant's audit chain before
serving: the new and previous digests, the number of posture warnings, and per
top-level section how many settings tightened, loosened or changed (for example
`{"guards": {"loosens": 1}}`). Section counts never name another tenant's keys or
principals. So the signed chain shows which configuration was running when any later
entry was written, and an auditor can match the digest to the reviewed file. A server
that cannot write the entry does not start. Replicas starting together with the same
new configuration may each record it.

Production refuses the in-memory store (`[store] kind = "memory"`), which loses the
audit chain, approvals and budgets on restart. Tenant ids starting with `_` are
reserved for the deployment's own records.
