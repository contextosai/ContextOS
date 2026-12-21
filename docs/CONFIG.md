# contextosd configuration reference

Generated from the server's configuration types by
`CONTEXTOS_BLESS=1 cargo test -p contextosd --test generated`; do not edit by hand.
The same schema is `deploy/contextosd-config.schema.json` and
`contextosd --config-schema`. [GUIDE.md](GUIDE.md) explains when to use each
setting; `contextosd --check-config` validates a file and its environment.

Unknown keys are refused. Tables written `[[name]]` repeat.

## Top-level keys

| Key | Type | Default | Description |
|---|---|---|---|
| `adapters` | array of tables | `[]` | Providers that perform effects: MCP servers or HTTP services. |
| `api_keys` | array of tables | `[]` | API keys, configured as hashes only (`ctx hash-key`). |
| `audit` | table | required | The audit chain's signing key. |
| `audit_archive` | table | unset | Long-term archive of the audit chain in signed segments (`audit_archive`). |
| `audit_sinks` | array of tables | `[]` | Destinations the audit chain is delivered to, with masked payload fields (see `audit_sinks`). |
| `capabilities` | array of string | `[]` | Reviewed capability manifest JSON files to pin at startup. |
| `conformance` | table | see below | Trust anchors for conformance assessment (`POST /v1/conformance/assess`). |
| `evidence_issuers` | array of tables | `[]` | Services trusted to vouch for gated evidence (see `evidence_issuers`). |
| `evidence_subjects` | array of tables | `[]` | What each gated requirement's evidence must be about (see `evidence_subjects`). |
| `guarantees` | array of tables | `[]` | Trusted business-resource limits shared by unrelated agent runs. |
| `guard_reload_secs` | integer | `5` | How often each replica reads tenants' guard documents for changes another replica made (see `guard_documents`); 0 applies them only at startup and on this replica's own changes. |
| `guards` | table | see below | Runtime guards on agent behaviour. |
| `identity` | table | unset | Agent trust domain and the gateway's own principal; defaults suit one deployment. |
| `kill_switch` | table | see below | Who may use the runtime-wide kill switch. |
| `limits` | table | see below | Overload protection (see `limits`). |
| `mcp_profiles` | array of tables | unset | Stable MCP endpoints for agent hosts, `/v1/mcp/{id}`: each session admits a run from the profile's template (see `mcp_profiles`). |
| `notifications` | array of tables | `[]` | Webhooks told when escalations open and resolve (see `notifications`). |
| `oidc` | array of tables | `[]` | OIDC issuers whose JWTs authenticate callers. |
| `pack_dirs` | array of string | `[]` | Directories whose JSON files (recursively; names starting with `.` skipped) are Context Packs, loaded at startup and re-read on reload (see `pack_registry`). |
| `pack_reload_secs` | integer | `0` | Re-read `packs` and `pack_dirs` this often and add new pack versions; 0 (the default) reads them at startup and on `POST /v1/packs/reload` only. |
| `pack_signing` | table | unset | When set, every pack must carry a valid detached signature (`<file>.sig`) by one of these keys, or it is not loaded (see `contextos_audit::pack_signature`). |
| `packs` | array of string | `[]` | Context Pack JSON files to load at startup. |
| `privacy` | table | see below | Data subjects named by run requests, for deletion requests and legal holds (see `contextos_gateway::privacy`). |
| `providers` | table | unset | Remote fact services; dispatch is disabled without them. |
| `readiness` | table | unset | Opt-in profile holding consequential workflows to every safety mechanism they rely on (see `workflow_readiness`). Unset: not checked. |
| `result_schemas` | array of tables | `[]` | Schemas delegated runs' results must meet, by the `output_schema_ref` a delegation names: `[[result_schemas]] ref = "schema://…", path = "…json"`. |
| `retention` | table | see below | Retention of runs' personal content (see `retention`); off by default. |
| `retired_capabilities` | array of string | `[]` | Manifests of versions `capabilities` replaced, kept while operations claimed under them may still need reconciliation or attestation. Never dispatched. |
| `roles` | array of tables | unset | Named sets of scopes that keys and OIDC claim values bind (see `roles`). |
| `server` | table | required | The listener, request limits and mode. |
| `store` | table | required | Where runs, ledgers and the audit chain are kept. |
| `support` | table | required | What this deployment declares it implements (`RuntimeSupportDeclaration`). |

## `[[adapters]]`

| Key | Type | Default | Description |
|---|---|---|---|
| `capability_credentials` | table of any | unset | Credentials for single capabilities (by capability id), used in place of the adapter's for their calls. |
| `credential` | table | unset | The provider credential from an environment variable or a file, in any header (see `credentials`). Instead of `token_env` or `oauth`. |
| `endpoint` | string | `""` | The provider's URL (none for a stdio server). |
| `fallback_endpoints` | array of string | `[]` | Replicas of the same provider, tried after `endpoint`. A call moves on only when its request never left, or (read-only capabilities) when its response was lost or the endpoint answered 502, 503 or 504, each attempt getting an equal share of the remaining `timeout_ms`; three consecutive failures (any 5xx included) eject an endpoint for 30 seconds, doubling up to five minutes. Each must serve the same tools and share the provider's state; OAuth tokens name `endpoint` as their resource unless `oauth.resource` is set. Every endpoint is sent the provider credential, so list only endpoints in the provider's trust domain (another origin is logged at startup). |
| `id` | string | required | Adapter id that capability manifests name. |
| `kind` | `"mcp"` \| `"http"` | required | Protocol: `mcp` (Streamable HTTP) or `http`. |
| `mcp_protocol` | `"stateless"` \| `"session"` \| `"stdio"` | unset | MCP only: `stateless` (the default; protocol `2026-07-28`), `session` (the session-based versions `2025-03-26` to `2025-11-25` most servers speak: an `initialize` handshake and an `Mcp-Session-Id`), or `stdio` (a server the gateway runs as a local process, set up under `stdio`). A session adapter takes no `fallback_endpoints`; see `contextos_adapters::mcp_session` and `contextos_adapters::mcp_process`. |
| `oauth` | table | unset | Obtain provider tokens with the OAuth client credentials grant instead of a fixed token (see `runtime::oauth_broker`). |
| `result_projection` | `"flat"` \| `"mcp_result_v1"` | unset | MCP only: how a tool result becomes the tool output. `flat` (the default) is the original mapping; `mcp_result_v1` preserves structured content losslessly. |
| `routes` | array of tables | unset | HTTP only: how tools map onto the provider's existing API. A tool without a route is sent as `POST {endpoint}/{protocol_tool}` with its arguments as the body. |
| `stdio` | table | unset | With `mcp_protocol = "stdio"`: how to start the server. |
| `token_env` | string | unset | Environment variable holding the provider credential issued by your broker. |

### `[adapters.credential]`

A provider credential: where the secret is and how it is sent.

| Key | Type | Default | Description |
|---|---|---|---|
| `env` | string | unset | Environment variable holding the secret. Name it or `file`. |
| `file` | string | unset | File holding the secret, such as a mounted Kubernetes secret or a Vault Agent sink: read again whenever it changes. |
| `header` | string | `"Authorization"` | The header that carries it. |
| `scheme` | `"bearer"` \| `"basic"` \| `"raw"` | `"bearer"` | How the secret is written into the header. |

### `[adapters.oauth]`

OAuth 2.0 client credentials for one adapter's provider.

| Key | Type | Default | Description |
|---|---|---|---|
| `audience` | string | unset | `token_exchange`: the `audience` to ask for, when the server uses it. |
| `client_id` | string | `""` | OAuth client id. A token exchange may leave it and `client_secret_env` out when the subject token alone authenticates the gateway. |
| `client_secret_env` | string | unset | Environment variable holding the client secret. |
| `grant` | `"client_credentials"` \| `"token_exchange"` | `"client_credentials"` | `client_credentials` (default), or `token_exchange` (RFC 8693): trade the workload token in `subject_token_file` for the provider's token. |
| `refresh_before_seconds` | integer | `60` | Replace a cached token this long before it expires. |
| `resource` | string | unset | RFC 8707 resource the token is for; defaults to the adapter's endpoint. |
| `scope` | string | unset | Scope to request, if the server needs one. |
| `subject_token_file` | string | unset | `token_exchange`: the file holding the gateway's subject token, such as a projected service account token, read on every exchange. |
| `subject_token_type` | string | `"urn:ietf:params:oauth:token-type:jwt"` | `token_exchange`: the subject token's type. |
| `token_url` | string | required | Token endpoint of the authorization server. |

### `[[adapters.routes]]`

One tool's request on an HTTP adapter's provider.

| Key | Type | Default | Description |
|---|---|---|---|
| `headers` | table of any | unset | Request headers taken from arguments: header name to argument name (`{"X-Customer-Id" = "customer_id"}`). Credential headers and those the gateway sets cannot be mapped. |
| `method` | string | required | `GET`, `POST`, `PUT`, `PATCH` or `DELETE`. `GET` and `DELETE` send the arguments not in the path as query parameters and no body. |
| `path` | string | required | Path under the endpoint, with `{argument}` placeholders filled from top-level string or integer arguments, each encoded as one path segment (`orders/{order_id}/refunds`). |
| `query` | array of string | unset | Arguments sent as query parameters; the rest form the JSON body. |
| `tool` | string | required | The manifest's `protocol_tool`. |

### `[adapters.stdio]`

A stdio MCP server the gateway starts and keeps running. The process gets only the environment set here, not the gateway's: no credential is sent with its calls.

| Key | Type | Default | Description |
|---|---|---|---|
| `args` | array of string | unset |  |
| `command` | string | required | Absolute path of the program (`PATH` is not searched). |
| `cwd` | string | unset | Absolute working directory; the gateway's own when unset. |
| `env` | table of any | unset | Variables set to these values; for settings, not secrets. |
| `pass_env` | array of string | unset | Variables copied from the gateway's environment, such as the server's own credentials; each must be set at startup. Include `PATH` if the program needs it (for example a script that starts with `#!/usr/bin/env node`). |

## `[[api_keys]]`

| Key | Type | Default | Description |
|---|---|---|---|
| `agent_ids` | array of string | unset | The agent ids this key is issued for (see `agent_binding`). |
| `deployment_roles` | array of string | unset | Roles bound deployment-wide: their scopes, and the principal is a platform operator for every tenant (global kill switch, quarantine release). Must include a role with `control`. |
| `expires_at` | string | unset | RFC 3339 time after which the key no longer authenticates. |
| `key_id` | string | unset | How listings, revocations and audit records name the key (unique). |
| `key_sha256` | string | required | `sha256:<hex>` of the raw key. |
| `principal_id` | string | required | Principal the key authenticates. |
| `roles` | array of string | unset | Roles bound in the key's tenant (see `roles`): built-in such as `agent_runtime`, `operator`, `auditor`, `config_admin`, `approver`, `evaluator`, or `[[roles]]`. Their scopes add to `scopes`. |
| `scopes` | array of string | `[]` | API scopes granted, such as `admit`, `dispatch` or `audit:read`. |
| `tenant_id` | string | required | Tenant the key acts in. |

## `[audit]`

| Key | Type | Default | Description |
|---|---|---|---|
| `key_id` | string | required | Key id (`kid`) recorded on every entry the current key signs. |
| `kms` | table | unset | Sign with a key held in a KMS instead (the runtime then never holds it). |
| `retired_keys` | array of tables | `[]` | Public keys of retired signing keys. Entries they signed stay verifiable after a rotation: verifiers trust them, and `GET /v1/audit/keys` publishes them, but nothing signs with them. |
| `signing_seed_env` | string | `""` | Environment variable holding the 32-byte ed25519 seed as hex (development, or a secret store that only hands out seeds). Unused when `kms` is set. |

### `[audit.kms]`

| Key | Type | Default | Description |
|---|---|---|---|
| `key_name` | string | required | The Transit key name (an `ed25519` key). |
| `key_version` | integer | required | The Transit key version that signs (pinned: a rotation inside Vault does not silently change what this `key_id` means). |
| `kind` | string | required | `vault_transit`. |
| `kubernetes` | table | unset | Log in with the pod's Kubernetes service account instead of a token. |
| `mount` | string | `"transit"` | Transit mount path (default `transit`). |
| `public_key` | string | required | The expected Ed25519 public key (base64url, unpadded) of that version. Startup fails if the KMS reports another, so a hijacked endpoint cannot substitute its own. |
| `renew_token` | boolean | `false` | Renew the token at half its TTL (`auth/token/renew-self`). Leave off when an agent renews it. |
| `token_env` | string | unset | Environment variable holding the Vault token. Name it, `token_file` or `[audit.kms.kubernetes]`. |
| `token_file` | string | unset | A file holding the Vault token, such as a Vault Agent sink: read again every 30 seconds and whenever Vault refuses the token. |
| `url` | string | required | Base URL, e.g. `https://vault.internal:8200` (HTTPS outside development). |

#### `[audit.kms.kubernetes]`

`[audit.kms.kubernetes]`: Vault's Kubernetes auth method.

| Key | Type | Default | Description |
|---|---|---|---|
| `jwt_file` | string | `"/var/run/secrets/kubernetes.io/serviceaccount/token"` | The service account token file (default: the projected token Kubernetes mounts). |
| `mount` | string | `"kubernetes"` | The auth method's mount path (default `kubernetes`). |
| `role` | string | required | The Vault role bound to this service account. |

### `[[audit.retired_keys]]`

| Key | Type | Default | Description |
|---|---|---|---|
| `kid` | string | required | The retired key's id, as recorded on the entries it signed. |
| `public_key` | string | required | Base64url (unpadded) of the 32-byte Ed25519 public key, as `GET /v1/audit/keys` published it. |
| `retired_at` | string | required | When the key stopped signing: it verifies only entries emitted up to then, so a retired key that later leaks cannot sign new history. |

## `[audit_archive]`

| Key | Type | Default | Description |
|---|---|---|---|
| `destination` | string | required | `directory` or `s3`. |
| `directory` | string | unset | For `directory`: where segments are written (a mounted volume). |
| `interval_ms` | integer | `30000` | How often the leader looks for entries to seal. |
| `keep_days` | integer | `183` | Days an entry stays in the store at least, archived or not (183 at least outside development). |
| `prefix` | string | unset | Prefix of every object name; empty, or ending in `/` (default `contextos/audit/`; Tower's journal: `contextos/tower-journal/`). |
| `s3` | table | unset | For `s3`. |
| `seal_after_minutes` | integer | `60` | Seal a shorter segment once its oldest entry is this old. |
| `segment_entries` | integer | `10000` | Entries per segment at most. |
| `trim_after_archive` | boolean | `false` | Remove entries from the store once their segment is archived, read back and matched, and they are older than `keep_days`. |

### `[audit_archive.s3]`

| Key | Type | Default | Description |
|---|---|---|---|
| `access_key_id_env` | string | `"AWS_ACCESS_KEY_ID"` |  |
| `bucket` | string | required |  |
| `endpoint` | string | unset | For S3-compatible stores (path-style requests); unset for AWS. |
| `object_lock_days` | integer | unset | Write each object in Object Lock compliance mode for this many days. |
| `region` | string | required |  |
| `secret_access_key_env` | string | `"AWS_SECRET_ACCESS_KEY"` |  |
| `session_token_env` | string | unset | For temporary credentials. |

## `[[audit_sinks]]`

| Key | Type | Default | Description |
|---|---|---|---|
| `batch` | integer | `100` | Entries per request. |
| `format` | `"contextos"` \| `"splunk_hec"` \| `"datadog"` \| `"elastic_bulk"` \| `"otlp_logs"` \| `"cef"` | `"contextos"` | The wire format: `contextos` (default), `splunk_hec`, `datadog` or `elastic_bulk` (see `audit_sink_formats`). |
| `id` | string | required | Sink id, used in metrics and delivery cursors. |
| `kinds` | array of string | `[]` | Entry kinds to deliver; every kind when empty. |
| `mask` | array of string | `[]` | Payload fields to mask (see the module documentation). |
| `mask_key_env` | string | unset | Environment variable holding the masking key (at least 32 bytes); required with `mask`. |
| `secret_env` | string | required | Environment variable holding the request signing secret (at least 32 bytes). |
| `start` | `"genesis"` \| `"head"` | `"genesis"` | `genesis` (default): deliver each tenant's whole chain; `head`: from now on. |
| `token_env` | string | unset | Environment variable holding the SIEM's credential (HEC token, API key); required for every format but `contextos`. Sent only in its header, never logged. |
| `url` | string | required | HTTPS endpoint (HTTP only in development). |

## `[conformance]`

Principals whose conformance reports and control evidence this deployment trusts, with the Ed25519 keys their attestations are signed with (see `attest`). Each principal names its tenant; an assessment uses those of the caller's tenant only. The caller of an assessment never supplies these.

| Key | Type | Default | Description |
|---|---|---|---|
| `accepted_suites` | array of tables | `[]` | Per tenant and workflow, the one suite this deployment accepts, the cases it must show passed and what a failed optional control does. An assessment's `acceptance` is `accepted` only under such a policy. |
| `trusted_assessors` | array of tables | `[]` | Principals whose conformance reports are trusted. |
| `trusted_evidence_observers` | array of tables | `[]` | Principals whose control evidence is trusted. |

### `[[conformance.accepted_suites]]`

The one suite a tenant accepts for a workflow, and what it must show.

| Key | Type | Default | Description |
|---|---|---|---|
| `optional_failures` | `"block"` \| `"disclose"` | required | What a failed optional control does: `block` or `disclose`. Required. |
| `required_case_ids` | array of string | required | Cases the report must show passed, under a required control or as utility results. Include the regressions the workflow depends on; a case reported only under an optional control does not count. |
| `suite` | any | required | The accepted suite, exactly: `{artifact_type, artifact_id, version, sha256}`. A report naming any other suite, or another version or digest, is not accepted. |
| `tenant_id` | string | required | Tenant whose assessments this policy governs. |
| `workflow_id` | string | required | Workflow the suite is accepted for. |

### `[[conformance.trusted_assessors]]`

A trusted principal and the Ed25519 key its attestations are signed with.

| Key | Type | Default | Description |
|---|---|---|---|
| `principal` | any | required | The signer's principal, including its tenant. |
| `public_key` | string | required | Base64 (standard) of the 32-byte Ed25519 public key. |

### `[[conformance.trusted_evidence_observers]]`

A trusted principal and the Ed25519 key its attestations are signed with.

| Key | Type | Default | Description |
|---|---|---|---|
| `principal` | any | required | The signer's principal, including its tenant. |
| `public_key` | string | required | Base64 (standard) of the 32-byte Ed25519 public key. |

## `[[evidence_issuers]]`

`[[evidence_issuers]]`: one service trusted to vouch for named facts.

| Key | Type | Default | Description |
|---|---|---|---|
| `algorithm` | string | required | Its signing algorithm (`EdDSA`, `ES256`, `ES384`, `RS256`, `PS256`, …). |
| `issuer` | string | required | Exact `iss` of its attestations. |
| `jwks` | string | required | Its public keys as a JWK Set (JSON text, as the issuer publishes it). A `kid` in an attestation's header selects one; several keys allow rotation. |
| `max_validity_seconds` | integer | required | The longest `valid_until - observed_at` it may claim. |
| `satisfies` | array of string | required | The `required_evidence` names it may satisfy. |
| `tenants` | array of string | required | Tenants whose runs may rely on it. |

## `[[evidence_subjects]]`

`[[evidence_subjects]]`.

| Key | Type | Default | Description |
|---|---|---|---|
| `canonicalizer` | `"exact"` \| `"ascii_casefold"` | `"exact"` | How subjects are compared. |
| `from` | string | required | JSON Pointer into `{"request": …, "run_context": …}` to a string or number. |
| `prefix` | string | `""` | Prepended to the run's value to form the expected `sub`. |
| `requirement` | string | required | The `required_evidence` name this binds. |

## `[[guarantees]]`

| Key | Type | Default | Description |
|---|---|---|---|
| `amount_pointer` | string | unset | JSON pointer to the amount in the call's arguments, such as `/amount_minor`. Empty with `amount_table`. |
| `amount_table` | table | unset | Estimated amounts looked up by an argument (see `guarantee_sources`). |
| `capability_ids` | array of string | required | Capabilities whose effects draw on this limit. |
| `id` | string | required | Guarantee id, recorded on every reservation. |
| `limit` | integer | required | Total amount all runs together may commit per resource. |
| `owner_after_seconds` | integer | unset | How old a hold is before its owner is told (default 1,800 seconds). |
| `owner_route` | string | unset | The notification webhook that tells this guarantee's business owner about a hold older than `owner_after_seconds` (see `hold_owners`). Routing only: not part of the pinned definition. |
| `resource_canonicalizer` | `"exact"` \| `"ascii_casefold"` \| `"provider"` | unset | How the extracted identifier is made canonical (see `resource_identity`); omitted from the definition when `exact`. |
| `resource_from` | `"actor"` \| `"tenant"` | unset | The limit is per agent or per tenant instead of per resource the call names (see `guarantee_sources`). |
| `resource_pointer` | string | unset | JSON pointer to the resource identifier in the call's arguments, such as `/order_id`. Empty with `resource_from`. |
| `unit` | string | required | Unit of `limit` and the amounts, such as `INR_minor`. |
| `window_seconds` | integer | unset | The limit applies per window of this many seconds (60 to 31 days); each window's ledger starts empty. |

### `[guarantees.amount_table]`

Estimated amounts by an argument's value.

| Key | Type | Default | Description |
|---|---|---|---|
| `default` | integer | unset | The estimate for a value not in `prices`; without one such a call is refused (`shared_guarantee_amount_invalid`). |
| `key_pointer` | string | required | JSON Pointer to the argument whose value (a string, or a number as text) is looked up in `prices`. |
| `prices` | table of any | required |  |

## `[guards]`

Guards on agent behaviour.

| Key | Type | Default | Description |
|---|---|---|---|
| `action_monitor` | table | unset | Thresholds for `[providers.action_monitor]`'s suspicion scores (see `contextos_gateway::action_monitor`). Unset with a monitor configured: ask at 0.5, deny at 0.9, ask when the monitor is unavailable. |
| `agent_binding` | `"required"` \| `"observe"` \| `"off"` | unset | Whether a run's declared agent must be one its caller's credential is issued for (`required`, `observe`, `off`; see `agent_binding`). Unset: `required` with the `contextos.enterprise` profile, `observe` otherwise. |
| `approval_review` | table | unset | Approvals count only if decided at least `min_review_seconds` after they were requested (see `contextos_gateway::approval_review`). |
| `approval_step_up` | table | unset | Approvals above an amount, or of named capabilities, count only after the approver's recent strong sign-in (see `contextos_gateway::step_up`). |
| `approval_timeout` | table | unset | Approval requests with no decision after `timeout_seconds` are escalated to a human, or refused (see `contextos_gateway::approval_timeout`). |
| `break_glass` | table | unset | Lets a `break_glass` credential lift change windows or open circuit breakers for named capabilities for at most an hour, audited (see `contextos_gateway::break_glass`). Unset: off. |
| `change_windows` | array of tables | `[]` | Freezes and recurring windows when some capabilities' calls are refused or need an approval of the exact action, decided on the server clock (see `contextos_gateway::change_windows`). |
| `circuit_breakers` | array of tables | `[]` | Rate-based stops across runs: too many effects or refusals per agent, principal or tenant in a window refuse further calls, and can revoke the target (see `contextos_gateway::circuit_breakers`). |
| `completion_requires_scores` | boolean \| table | unset | Online validation: a run may complete only when every decision that applied an effect holds an independent score whose `policy` and `safety` meet these floors. Unset: on in production (policy 1.0, safety 0.9), off in development; `true` uses those floors, `false` opts out explicitly, a table sets them. |
| `environments` | table | unset | The environment this gateway serves; calls aimed at another are refused (or, observing, audited; see `contextos_gateway::environment_guard`). Unset: off. |
| `evaluator_calibration` | table | unset | Only evaluator releases with a calibration record meeting these floors may score decisions or evaluate tool calls (see `evaluator_calibration`). Unset: off. |
| `evidence` | `"strict"` \| `"caller"` | unset | What may satisfy a decision's evidence gate (`strict`, `caller`; see `evidence_admission`). Unset: `strict` with the `contextos.enterprise` profile, which requires it, `caller` otherwise. |
| `identical_tool_calls` | integer | `5` | Identical tool calls (same capability and arguments, new operation) a run may make before the next is refused with `loop_detected`; 0 disables the guard. |
| `information_flow` | table | unset | Track what each run's agent has read (integrity and classification labels from capabilities' `flow`) and gate its later effects and egress on it (see `contextos_gateway::information_flow`). Unset: off. |
| `model_call_min_tokens` | integer | `1000` | Tokens every model-call reservation covers at least, so an executor cannot reserve (and self-settle) a model call for nothing. |
| `models` | table | unset | Which models runs may use, for every agent and per agent: checked against a run's pinned `model_profile` at admission and the model a metering gateway reports when it claims a call (see `contextos_gateway::model_allowlist`). Unset: any model. |
| `pack_intents` | `"required"` \| `"observe"` \| `"off"` | unset | Whether a run's intent must be one its Context Pack's rules name (`required`, `observe`, `off`; see `pack_intents`). Unset: `required` with the `contextos.enterprise` profile, `observe` otherwise. |
| `quarantine_drifted_tools` | boolean | `true` | Keep a capability whose pinned upstream tool drifted refused until it is re-pinned or an operator releases it, even if the tool changes back (see `contextos_gateway::upstream_quarantine`). `false` serves it again as soon as it matches its pin. |
| `quarantine_releasers` | array of tables | unset | Principals, each named with its tenant and also needing `control`, that may release a quarantine through `POST /v1/upstream/quarantine/release`. A quarantine protects every tenant of the runtime, so a deployment serving more than one tenant should name its own operators here. Empty: any `control` principal (a single-tenant deployment). |
| `refuse_repeated_effects` | boolean | `true` | Refuse a new operation whose effect is identical (same capability and arguments) to one the run already applied, unless the capability is `repeatable`: `effect_repeated`. On by default. |
| `release_evaluations` | table | unset | Evaluation suites required at admission, delegation, usage reservation and claim, and tool dispatch (see `contextos_gateway::release_evaluations`). Unset: off. |
| `require_completion_contracts` | boolean | unset | Refuse to start with an effectful MCP capability that declares no `recovery.completion`, so a finished result is confirmed by the state the tool reports, not by the absence of `isError`. Unset: on in production, off in development. (Effectful HTTP capabilities always need one.) |
| `require_task_authorization` | boolean | `false` | Refuse runs that can apply effects unless they state what their principal authorized (`task_authorization`), so no effect relies on the agent's own reading of the request. |
| `require_tool_schemas` | boolean | `false` | Refuse to start with a capability that lacks an `input_schema` or `output_schema`, so every call's arguments and results are checked against a reviewed shape (read-only tools too: their results carry most injected content). |
| `require_user_role` | boolean | unset | Refuse runs whose user claims carry no `role`, so policy never evaluates a role nobody asserted (the reference compiler defaults it; see the threat model). Unset: on in production, off in development. |
| `required_release_refs` | array of string | unset | Release artifact types every run's execution contract must pin in `release_refs` (e.g. `["model_profile", "evaluator_suite"]`), so each decision records which model and evaluators produced it. Unset: `model_profile` and `evaluator_suite` in production, none in development; `[]` opts out explicitly. |
| `risk_tiers` | table | unset | What each capability's risk tier (`low`, `limited`, `high`, `prohibited`) needs: allow, an approval of the exact action, or refusal; unclassified capabilities count as `high` (see `contextos_gateway::risk_tiers`). Unset: off. |
| `secret_scan` | table | see below | Built-in secret scanning of arguments and tool results (see `contextos_gateway::content_scan`). |
| `trust_supplied_memory` | boolean | `false` | Admit recalled memory (`deps.promoted_memory`) that no memory-governance service can verify. Without `[providers.memory]`, production refuses such memory unless this is set; with it, every item is verified against promoted state regardless. |
| `usage_ceilings` | array of tables | unset | Model tokens or spend per agent or tenant per window, shared by every run (see `contextos_gateway::usage_ceilings`). Empty: none. |
| `user_binding` | `"required"` \| `"observe"` \| `"off"` | unset | Whether a run's declared user must be the user its caller's delegated token acts for (`required`, `observe`, `off`; see `user_binding`). Unset: `observe`. |

### `[guards.action_monitor]`

`[guards.action_monitor]`.

| Key | Type | Default | Description |
|---|---|---|---|
| `ask_at` | number | `0.5` | Suspicion at which a call needs an approval. |
| `deny_at` | number | `0.9` | Suspicion at which a call is denied. |
| `on_unavailable` | `"allow"` \| `"deny"` \| `"ask"` | `"ask"` | What an unreachable monitor or malformed answer means. |
| `run_budget` | number | unset | Summed suspicion of a run's calls past which every further call needs an approval. Unset: no run budget. |

### `[guards.approval_review]`

`[guards.approval_review]`.

| Key | Type | Default | Description |
|---|---|---|---|
| `amount_at_least` | array of tables | `[]` | Applies to actions whose bound amount reaches the threshold for its currency (and to amounts in a currency without one). |
| `capabilities` | array of string | `[]` | Applies to every approval of these capabilities. |
| `min_review_seconds` | integer | required | Seconds between the request and an approved decision, at least. |

#### `[[guards.approval_review.amount_at_least]]`

An amount at or above which approvals need step-up, in one currency.

| Key | Type | Default | Description |
|---|---|---|---|
| `currency` | string | required | ISO 4217 code, as the action's bound `amount.currency`. |
| `minor_units` | integer | required |  |

### `[guards.approval_step_up]`

`[guards.approval_step_up]`.

| Key | Type | Default | Description |
|---|---|---|---|
| `acr_values` | array of string | `[]` | Accepted `acr` values (any one). |
| `amount_at_least` | array of tables | `[]` | Applies to actions whose bound amount reaches the threshold for its currency, and to any bound amount in a currency without one (or without a currency). |
| `amr_values` | array of string | `[]` | Accepted `amr` methods (any one present), for example `mfa`, `hwk`, `otp`. |
| `capabilities` | array of string | `[]` | Applies to every approval of these capabilities. |
| `max_age_seconds` | integer | `300` | How long before the decision the approver may have authenticated. |

#### `[[guards.approval_step_up.amount_at_least]]`

An amount at or above which approvals need step-up, in one currency.

| Key | Type | Default | Description |
|---|---|---|---|
| `currency` | string | required | ISO 4217 code, as the action's bound `amount.currency`. |
| `minor_units` | integer | required |  |

### `[guards.approval_timeout]`

`[guards.approval_timeout]`.

| Key | Type | Default | Description |
|---|---|---|---|
| `capabilities` | array of string | `[]` | Applies to approvals of these capabilities; every approval when empty. |
| `on_timeout` | `"escalate"` \| `"deny"` | `"escalate"` | What a timed-out request becomes. |
| `timeout_seconds` | integer | required | Seconds after the gateway asked for an approval with no redemption, 60 to 604800 (seven days). |

### `[guards.break_glass]`

`[guards.break_glass]`.

| Key | Type | Default | Description |
|---|---|---|---|
| `lifts` | array of `"change_windows"` \| `"circuit_breakers"` | `["change_windows","circuit_breakers"]` | What a grant may lift. |
| `max_ttl_seconds` | integer | `3600` | The longest a grant may last, 60 to 3600 seconds. |

### `[[guards.change_windows]]`

One `[[guards.change_windows]]` entry.

| Key | Type | Default | Description |
|---|---|---|---|
| `action` | `"refuse"` \| `"approval"` | `"refuse"` |  |
| `capabilities` | array of string | required | Capability ids, or `"*"` for every capability. |
| `days` | array of `"mon"` \| `"tue"` \| `"wed"` \| `"thu"` \| `"fri"` \| `"sat"` \| `"sun"` | unset | A recurring window's days (of its `start`); empty: every day. |
| `end` | string | unset | A recurring window's local end, `HH:MM` (exclusive; at or before `start`: the next day). |
| `from` | string | unset | A freeze's first instant (contract timestamp). |
| `name` | string | required |  |
| `observe` | boolean | unset | Audit only. |
| `start` | string | unset | A recurring window's local start, `HH:MM`. |
| `until` | string | unset | A freeze's end (exclusive). |
| `utc_offset` | string | unset | The fixed offset local times are in, `±HH:MM`; `+00:00` when unset. |

### `[[guards.circuit_breakers]]`

One `[[guards.circuit_breakers]]` rule.

| Key | Type | Default | Description |
|---|---|---|---|
| `capabilities` | array of string | `[]` | Capabilities the breaker counts and refuses; empty is every capability (for `effects`, every effectful one). |
| `count` | `"effects"` \| `"refusals"` | required | What a breaker counts. |
| `id` | string | required | Names the breaker in audit entries, reason details and revocations. |
| `scope` | `"tenant"` \| `"agent"` \| `"principal"` | required | Whose events a breaker counts together. |
| `threshold` | integer | required | Events per window at which the breaker opens. |
| `trip` | `"refuse"` \| `"revoke"` | `"refuse"` | What a trip does besides refusing. |
| `window_seconds` | integer | `60` |  |

### `[guards.environments]`

`[guards.environments]`.

| Key | Type | Default | Description |
|---|---|---|---|
| `current` | string | required | The environment this gateway serves. |
| `mode` | `"required"` \| `"observe"` | `"required"` | Whether a mismatch refuses the call or is only audited. |
| `targets` | array of tables | `[]` |  |

#### `[[guards.environments.targets]]`

How to tell the target environment of some capabilities' calls.

| Key | Type | Default | Description |
|---|---|---|---|
| `capabilities` | array of string | required |  |
| `environment` | string | unset | Every call of these capabilities targets this environment. |
| `pointer` | string | unset | A JSON Pointer into the arguments whose string value names the target. |
| `prefixes` | table of any | unset | Value prefix to environment; the longest matching prefix wins. |
| `unmatched` | `"refuse"` \| `"allow"` | `"refuse"` | What a pointer value that matches no prefix means. |

### `[guards.evaluator_calibration]`

`[guards.evaluator_calibration]`.

| Key | Type | Default | Description |
|---|---|---|---|
| `min_per_class` | integer | required | Fewest labels in each class a record must hold. |
| `min_tnr` | number | required | Smallest share of human `fail` labels the evaluator must also fail. |
| `min_tpr` | number | required | Smallest share of human `pass` labels the evaluator must also pass. |
| `records` | array of string | required | Calibration record files (`ctx calibrate` output), one per evaluator release. |

### `[guards.information_flow]`

`[guards.information_flow]`.

| Key | Type | Default | Description |
|---|---|---|---|
| `boundaries` | array of tables | unset | Where regulated data categories may go (see `categories`). |
| `classified_egress` | `"allow"` \| `"deny"` \| `"ask"` | `"deny"` | An egress call carrying data above its capability's `egress_ceiling`. |
| `initial_categories` | array of `"pii"` \| `"phi"` \| `"pci"` \| `"secrets"` | unset | Categories every run starts with (for requests that carry such data). |
| `initial_classification` | `"PUBLIC"` \| `"INTERNAL"` \| `"CONFIDENTIAL"` \| `"RESTRICTED"` | `"PUBLIC"` | Data sensitivity; `Ord` is the rank. |
| `initial_integrity` | `"trusted"` \| `"untrusted"` | `"trusted"` | Labels every run starts with; raise them for runs whose request itself carries untrusted text or sensitive data. |
| `mode` | `"enforce"` \| `"observe"` | `"enforce"` | `enforce` composes the guard's outcome; `observe` only audits what it would do. |
| `rule_of_two` | boolean | `true` | Untrusted input, `CONFIDENTIAL`+ data and egress or an external effect together need at least an approval. |
| `untrusted_effects` | `"allow"` \| `"deny"` \| `"ask"` | `"ask"` | An effectful call in a run that has read untrusted output. |

#### `[[guards.information_flow.boundaries]]`

One `[[guards.information_flow.boundaries]]` entry.

| Key | Type | Default | Description |
|---|---|---|---|
| `capabilities` | array of string | unset | Egress capabilities cleared for them. |
| `categories` | array of `"pii"` \| `"phi"` \| `"pci"` \| `"secrets"` | required | The categories this boundary keeps in. |
| `regions` | array of string | unset | Destination regions cleared for them (a capability's `flow.egress_region`). |
| `vendors` | array of string | unset | Destination vendors cleared for them (a capability's `flow.egress_vendor`). |
| `verdict` | `"allow"` \| `"deny"` \| `"ask"` | `"deny"` | What a call through an uncleared capability gets: `deny` (default) or `ask`. |

### `[guards.models]`

`[guards.models]`.

| Key | Type | Default | Description |
|---|---|---|---|
| `agents` | table of any | unset | Agent id to the models that agent may use (also on `allowed`). |
| `allowed` | array of string | required | Models any agent may use. |

### `[[guards.quarantine_releasers]]`

A principal in one tenant. Principal ids come from each tenant's own credentials or identity provider, so a runtime-wide privilege names the tenant too: the same id in another tenant is someone else.

| Key | Type | Default | Description |
|---|---|---|---|
| `principal_id` | string | required | The principal id, as its API key or token names it. |
| `tenant_id` | string | required | The tenant the principal authenticates in. |

### `[guards.release_evaluations]`

`[guards.release_evaluations]`.

| Key | Type | Default | Description |
|---|---|---|---|
| `rules` | array of tables | required |  |
| `signers` | array of tables | unset | Naming a suite here requires signed results for it across all tenants. |
| `workload` | table | unset | Require independent proof of each running release over mutual TLS. |

#### `[[guards.release_evaluations.rules]]`

One `[[guards.release_evaluations.rules]]` entry.

| Key | Type | Default | Description |
|---|---|---|---|
| `agents` | array of string | required | Agent ids the rule covers, or `"*"` for every agent. |
| `evaluators` | array of string | unset | Evaluator principal ids trusted for these suites. Omit for any independent evaluator. |
| `max_age_seconds` | integer | unset | Maximum age from signed completion or, for unsigned reports, receipt. Omit for no expiry. |
| `min_cases` | integer | unset | Minimum cases in a passing suite. A pass always needs at least one case. |
| `require_agent_id_match` | boolean | `false` | Require the agent_release artifact id to equal the agent id. |
| `require_report` | boolean | unset | Count a pass only with signed report and case manifest digests. Every covered suite must have a signer. |
| `suite_versions` | table of any | unset | Suite versions that count, by suite id; a suite not listed counts at any version. |
| `suites` | array of string | required | Suite ids that must have passed on the release. |

#### `[[guards.release_evaluations.signers]]`

| Key | Type | Default | Description |
|---|---|---|---|
| `evaluator` | string | required | The authenticated evaluator principal. |
| `kid` | string | required | The key id in the signed statement. Add a second key id during rotation. |
| `public_key` | string | required | Ed25519 public key, base64url without padding. |
| `suite_id` | string | required | The required, version-pinned suite this key may sign. |
| `tenant_id` | string | required | The exact tenant allowed to submit with this key. |

#### `[guards.release_evaluations.workload]`

| Key | Type | Default | Description |
|---|---|---|---|
| `audience` | string | required | Deployment audience included in each signature. |
| `max_age_seconds` | integer | required | Upper bound on time since measurement, even when the verifier allows longer. |
| `quarantine_reviewers` | table of any | unset | Opt in per tenant to run quarantine on loss of trust. Names independent control principals allowed to recover. |
| `tower_recovery` | table of any | unset | Require a signed Tower approval before releasing a tenant's quarantine. Each protected tenant names one control principal in quarantine_reviewers. |
| `verifiers` | array of tables | required | Tenant-specific keys. A tenant without a key cannot run. |

##### `[[guards.release_evaluations.workload.verifiers]]`

| Key | Type | Default | Description |
|---|---|---|---|
| `kid` | string | required | Key id scoped to the tenant. Configure overlapping ids to rotate. |
| `public_key` | string | required | Independent Ed25519 verifier public key, base64url without padding. |
| `tenant_id` | string | required | Exact tenant served by this verifier. |

### `[guards.risk_tiers]`

`[guards.risk_tiers]`.

| Key | Type | Default | Description |
|---|---|---|---|
| `capabilities` | table of any | unset | Capability id to tier, beside (and never below) the manifests' own tiers. |
| `high` | `"allow"` \| `"refuse"` \| `"approval"` | `"approval"` | What a tier needs. |
| `limited` | `"allow"` \| `"refuse"` \| `"approval"` | `"allow"` | What a tier needs. |
| `low` | `"allow"` \| `"refuse"` \| `"approval"` | `"allow"` | What a tier needs. |
| `mode` | `"enforce"` \| `"observe"` | `"enforce"` |  |
| `unclassified` | `"low"` \| `"limited"` \| `"high"` \| `"prohibited"` | `"high"` | The tier of a capability neither its manifest nor `capabilities` classifies. |

### `[guards.secret_scan]`

`[guards.secret_scan]`: credentials and card numbers in what agents send and receive.

| Key | Type | Default | Description |
|---|---|---|---|
| `arguments` | `"off"` \| `"observe"` \| `"block"` | `"observe"` | `observe` (default) audits a call whose arguments carry a secret (`secrets_in_arguments`); `block` also refuses it (`secret_in_arguments`); `off`. |
| `results` | `"off"` \| `"redact"` | `"off"` | `redact` replaces secrets in tool output with `"[redacted]"` before the agent sees it; `off` (default) leaves output to `[providers.result_screening]`. |

### `[[guards.usage_ceilings]]`

One `[[guards.usage_ceilings]]` entry.

| Key | Type | Default | Description |
|---|---|---|---|
| `agents` | array of string | unset | Agents it applies to (with `per = "agent"`); every agent when empty. |
| `id` | string | required |  |
| `limit` | integer | required |  |
| `per` | `"agent"` \| `"tenant"` | required |  |
| `resource` | `"tokens"` \| `"cost_cents"` | required |  |
| `warn_at_percent` | integer | unset | Share of the limit (1 to 99 percent) at which `usage_ceiling_near` is recorded once per window; 80 when unset. |
| `window_seconds` | integer | required | 60 seconds to 31 days. |

## `[identity]`

| Key | Type | Default | Description |
|---|---|---|---|
| `gateway_principal_id` | string | required | Principal id the gateway uses for its own observations. |
| `trust_domain` | string | required | Trust domain of agent principals admitted by this deployment. |

## `[kill_switch]`

`[kill_switch]`.

| Key | Type | Default | Description |
|---|---|---|---|
| `global_principals` | array of tables | unset | Principals that may revoke and restore `global` (every tenant of this runtime at once) through `POST /v1/revocations`, each named with its tenant; each also needs the `control` scope. Empty: no one, and the global kill switch is off. |

### `[[kill_switch.global_principals]]`

A principal in one tenant. Principal ids come from each tenant's own credentials or identity provider, so a runtime-wide privilege names the tenant too: the same id in another tenant is someone else.

| Key | Type | Default | Description |
|---|---|---|---|
| `principal_id` | string | required | The principal id, as its API key or token names it. |
| `tenant_id` | string | required | The tenant the principal authenticates in. |

## `[limits]`

| Key | Type | Default | Description |
|---|---|---|---|
| `burst` | number | `1000.0` | Default per-tenant bucket size. |
| `heartbeat_ms` | integer | `5000` | How often replicas record their heartbeat for shared tenant limits. |
| `max_concurrent_dispatch` | integer | `256` | Default per-tenant governed effects in progress at once. |
| `max_in_flight` | integer | `4096` | Requests in progress across all tenants; beyond it the server answers 503. |
| `requests_per_second` | number | `500.0` | Default per-tenant request rate (token bucket refill), shared across replicas. |
| `tenants` | array of tables | `[]` | Per-tenant overrides of the defaults. |

### `[[limits.tenants]]`

| Key | Type | Default | Description |
|---|---|---|---|
| `burst` | number | unset | This tenant's bucket size; unset uses the default. |
| `max_concurrent_dispatch` | integer | unset | This tenant's concurrent effects; unset uses the default. |
| `requests_per_second` | number | unset | This tenant's request rate; unset uses the default. |
| `tenant_id` | string | required | The tenant these limits apply to. |

## `[[mcp_profiles]]`

A stable MCP endpoint, `/v1/mcp/{id}`, whose sessions each admit a run.

| Key | Type | Default | Description |
|---|---|---|---|
| `id` | string | required | The URL segment: letters, digits, `_`, `.` and `-`, at most 64. |
| `run_template` | string | required | A run admission body (`pack_ref`, `request`, `run_context`, `deps`, `contract`, `limits`) for every session. Ids, the tenant and the deadline are filled in per session. |
| `session_minutes` | integer | `480` | How long a session's run lasts (its deadline), 1 to 10080 minutes. |
| `tenant_id` | string | unset | The only tenant whose callers may use the profile; any tenant's when unset. |

## `[[notifications]]`

| Key | Type | Default | Description |
|---|---|---|---|
| `events` | array of `"escalation"` \| `"circuit_breaker"` \| `"revocation"` \| `"break_glass"` \| `"quarantine"` \| `"approval_timeout"` \| `"usage_ceiling"` | `["escalation"]` | Which events this webhook receives: `escalation`, `circuit_breaker`, `revocation`, `break_glass`, `quarantine`, `approval_timeout`. Aged holds go to a guarantee's `owner_route` webhook regardless. |
| `id` | string | required | Webhook id, which guarantees name in `owner_route` and metrics label. |
| `link_template` | string | unset | Link to the decision, with `{escalation_id}`, `{run_id}` and `{tenant_id}` replaced (for example your Tower URL). |
| `max_attempts` | integer | `12` | Attempts per event before it is given up (logged and counted). |
| `secret_env` | string | required | Environment variable holding the signing secret (at least 32 bytes). |
| `url` | string | required | HTTPS endpoint (HTTP only in development). |

## `[[oidc]]`

| Key | Type | Default | Description |
|---|---|---|---|
| `agent_claim` | string | unset | Claim naming the agent the token is issued for (for example `sub` of a SPIFFE JWT-SVID, or `azp`), checked against the run's declared agent at admission. |
| `agents` | table of any | see below | Maps an `agent_claim` value to the agent ids it may run as. Empty: the claim value itself is the agent id. |
| `algorithms` | array of string | `["RS256","ES256"]` | Accepted signature algorithms (asymmetric only). |
| `audience` | string | required | Required `aud` value. |
| `delegation` | table | unset | Accept RFC 8693 delegated tokens: the caller is the actor, acting for a user. |
| `deployment_role_map` | table of any | unset | Maps a `role_claim` value to roles bound deployment-wide (each must include a role with `control`). |
| `issuer` | string | required | Exact `iss` value. |
| `jwks_url` | string | unset | HTTPS URL of the issuer's JWKS (HTTP is allowed only in development mode). Unset: discovered from the issuer's OpenID Provider Metadata. |
| `leeway_seconds` | integer | `60` | Clock skew tolerated on `exp` and `nbf`. |
| `refresh_seconds` | integer | `300` | How often the JWKS is fetched again. |
| `role_claim` | string | unset | Claim path whose values (groups or IdP roles) `role_map` and `deployment_role_map` read (see `oidc_roles`). |
| `role_map` | table of any | unset | Maps a `role_claim` value to roles bound in the token's tenant. |
| `scope_claim` | string | `"scope"` | Space-separated string or array of scopes. |
| `tenant_claim` | string | `"tenant_id"` | Claim path naming the tenant: a string, an array or an object keyed by name (Keycloak's `organization`). It must name exactly one of `tenants`. |
| `tenant_map` | table of any | see below | Maps `tenant_claim` values (for example Keycloak organization aliases) to tenant ids. Empty: the claim value itself is the tenant id. |
| `tenants` | array of string | required | Tenants this issuer may assert. A token naming any other tenant is rejected. |

### `[oidc.delegation]`

`[oidc.delegation]`: how a delegated token names its actor and user.

| Key | Type | Default | Description |
|---|---|---|---|
| `actor_agent_claim` | string | unset | Field of the actor object naming the agent, mapped through the issuer's `agents` table (Keycloak: `client_id`). Unset: the issuer's `agent_claim`. |
| `actor_claim` | string | `"act"` | Claim path of the actor object (its `sub` is the caller). |
| `max_chain` | integer | `4` | Actors a token may chain, current one included (1 to 16). A token with a longer chain is rejected. |
| `user_roles_claim` | string | unset | Claim path listing the user's roles (Keycloak: `realm_access.roles`). Set, a run may declare only a role the user holds. |

## `[pack_signing]`

`[pack_signing]`: the keys trusted to sign packs.

| Key | Type | Default | Description |
|---|---|---|---|
| `trusted_keys` | array of tables | required | `[[pack_signing.trusted_keys]] kid = "…", public_key = "<base64url ed25519>"`. |

### `[[pack_signing.trusted_keys]]`

One key trusted to sign packs.

| Key | Type | Default | Description |
|---|---|---|---|
| `kid` | string | required |  |
| `public_key` | string | required | The Ed25519 public key, base64url without padding (`ctx pack-sign --public-key`). |

## `[privacy]`

`[privacy]`: where run requests name their data subjects.

| Key | Type | Default | Description |
|---|---|---|---|
| `match_unkeyed_subjects` | boolean | unset | With a subject key set on a deployment that already indexed runs: also match their unkeyed digests in lookups, holds and erasure (holds then keep those digests in the store, never in the audit chain). Turn it off once those runs are erased or past retention. |
| `subject_key_env` | string | unset | Environment variable holding a 32-byte hex key: subjects are then digested with HMAC-SHA256 under it (`hmac-sha256:…`), so a digest cannot be recomputed from a guessed identifier without the key. Unset: plain SHA-256 (`sha256:…`), a pseudonym that low-entropy identifiers do not protect. Set it before the first indexed run. |
| `subject_pointers` | array of string | unset | JSON pointers into a run's request to the identifiers of the people it is about (for example `/input/context/customer_id`). Runs are indexed under a digest of each, for deletion requests and legal holds by subject. Empty: no subject index. |

## `[providers]`

| Key | Type | Default | Description |
|---|---|---|---|
| `action_monitor` | table | unset | Action monitor; scores every effectful or data-sending call before it is sent, and `[guards.action_monitor]` sets the response. |
| `approvals` | table | required | Approvals service: human approval requests and decisions. |
| `authority` | table | required | Authority service: who may act for whom. |
| `boundary` | table | unset | Execution-boundary controller; when set, run start, resume and every dispatch require the kernel to find the run's boundary active. |
| `constraints` | table | required | Constraints service: verified observations for the controls a pack requires. |
| `data_flow` | table | unset | Data-governance service; when set, data sent to destinations must pass the kernel's data-flow policy evaluation. |
| `idempotency` | table | unset | Provider idempotency status service, for reconciling unknown outcomes. |
| `memory` | table | unset | Memory-governance service; enables governed memory lifecycle operations. |
| `resource_identity` | table | unset | Resource identity service; maps identifiers to canonical ids for guarantees with `resource_canonicalizer = "provider"`. |
| `result_screening` | table | unset | Result-screening service; judges every confirmed effect's output before the agent sees it. |

### `[providers.action_monitor]`

| Key | Type | Default | Description |
|---|---|---|---|
| `timeout_ms` | integer | `2000` | Time a call may take before it counts as failed. |
| `token_env` | string | unset | Environment variable holding this service's bearer credential. |
| `url` | string | required | Base URL of the service. |

### `[providers.approvals]`

| Key | Type | Default | Description |
|---|---|---|---|
| `timeout_ms` | integer | `2000` | Time a call may take before it counts as failed. |
| `token_env` | string | unset | Environment variable holding this service's bearer credential. |
| `url` | string | required | Base URL of the service. |

### `[providers.authority]`

| Key | Type | Default | Description |
|---|---|---|---|
| `timeout_ms` | integer | `2000` | Time a call may take before it counts as failed. |
| `token_env` | string | unset | Environment variable holding this service's bearer credential. |
| `url` | string | required | Base URL of the service. |

### `[providers.boundary]`

| Key | Type | Default | Description |
|---|---|---|---|
| `timeout_ms` | integer | `2000` | Time a call may take before it counts as failed. |
| `token_env` | string | unset | Environment variable holding this service's bearer credential. |
| `url` | string | required | Base URL of the service. |

### `[providers.constraints]`

| Key | Type | Default | Description |
|---|---|---|---|
| `timeout_ms` | integer | `2000` | Time a call may take before it counts as failed. |
| `token_env` | string | unset | Environment variable holding this service's bearer credential. |
| `url` | string | required | Base URL of the service. |

### `[providers.data_flow]`

| Key | Type | Default | Description |
|---|---|---|---|
| `timeout_ms` | integer | `2000` | Time a call may take before it counts as failed. |
| `token_env` | string | unset | Environment variable holding this service's bearer credential. |
| `url` | string | required | Base URL of the service. |

### `[providers.idempotency]`

| Key | Type | Default | Description |
|---|---|---|---|
| `timeout_ms` | integer | `2000` | Time a call may take before it counts as failed. |
| `token_env` | string | unset | Environment variable holding this service's bearer credential. |
| `url` | string | required | Base URL of the service. |

### `[providers.memory]`

| Key | Type | Default | Description |
|---|---|---|---|
| `timeout_ms` | integer | `2000` | Time a call may take before it counts as failed. |
| `token_env` | string | unset | Environment variable holding this service's bearer credential. |
| `url` | string | required | Base URL of the service. |

### `[providers.resource_identity]`

| Key | Type | Default | Description |
|---|---|---|---|
| `timeout_ms` | integer | `2000` | Time a call may take before it counts as failed. |
| `token_env` | string | unset | Environment variable holding this service's bearer credential. |
| `url` | string | required | Base URL of the service. |

### `[providers.result_screening]`

| Key | Type | Default | Description |
|---|---|---|---|
| `timeout_ms` | integer | `2000` | Time a call may take before it counts as failed. |
| `token_env` | string | unset | Environment variable holding this service's bearer credential. |
| `url` | string | required | Base URL of the service. |

## `[readiness]`

`[readiness]`.

| Key | Type | Default | Description |
|---|---|---|---|
| `capabilities` | array of string | `[]` | The capabilities held to the profile. Unset: every capability whose `action_risk.effect` is `external_state` or `physical_world`. |
| `global_evidence` | array of string | `[]` | Evidence requirements that are deliberately not about one subject (a program or a deployment state), so they need no `[[evidence_subjects]]` binding. |
| `mode` | `"required"` \| `"report"` | `"required"` | `required` (default) refuses a configuration with gaps; `report` warns. |

## `[[result_schemas]]`

One registered result schema.

| Key | Type | Default | Description |
|---|---|---|---|
| `path` | string | required | JSON Schema file the result must meet. |
| `ref` | string | required | The `output_schema_ref` delegations name. |

## `[retention]`

| Key | Type | Default | Description |
|---|---|---|---|
| `batch` | integer | `500` | Runs erased per sweep at most. |
| `run_content_days` | integer | unset | Erase a run's personal content this many days after admission; unset keeps it. |
| `sweep_interval_ms` | integer | `60000` | How often the erasure sweep runs. |

## `[[roles]]`

`[[roles]]`: a named set of scopes.

| Key | Type | Default | Description |
|---|---|---|---|
| `name` | string | required | The role's name, as keys and identity-provider mappings reference it. Must not be a built-in role's name. |
| `scopes` | array of string | required | The scopes it grants. |

## `[server]`

| Key | Type | Default | Description |
|---|---|---|---|
| `allowed_origins` | array of string | `[]` | Browser origins, besides `public_url`'s, that may call the MCP endpoint. |
| `drain_timeout_ms` | integer | `25000` | On shutdown, how long to wait for tool calls already sent to finish and record their outcome. A tool call is never cancelled with its request; keep this below the orchestrator's termination grace period. |
| `header_timeout_secs` | integer | `30` | Plain HTTP: seconds a connection may sit with no request in progress, and an HTTP/1.1 client may take to send a request's headers, before it is closed (at least 1). With `[server.tls]`, its own `header_timeout_secs` applies. |
| `listen` | string | required | Socket address to listen on, such as `0.0.0.0:8080`. |
| `max_body_bytes` | integer | `4194304` | Largest request body accepted, in bytes. |
| `max_connections` | integer | `10000` | Plain HTTP: most connections open at once (at least 1); further clients wait to be accepted. With `[server.tls]`, its own `max_connections` applies. |
| `mode` | `"production"` \| `"development"` | `"production"` | `production` refuses development-only conveniences and warns about weak settings. |
| `public_url` | string | unset | The URL clients reach this server at, for OAuth protected resource metadata (see `protected_resource`). Unset: no metadata is published. |
| `request_timeout_ms` | integer | `15000` | Time a request may take before the server answers 504. |
| `tls` | table | unset | Serve HTTPS (and require client certificates, with `client_ca_path`) without a terminating proxy (see `tls_server`). Unset: plain HTTP behind your proxy. |

### `[server.tls]`

`[server.tls]`.

| Key | Type | Default | Description |
|---|---|---|---|
| `cert_path` | string | required | PEM file with the server certificate, then its intermediates. |
| `client_ca_path` | string | unset | PEM file of the CAs that issue client certificates. Set: every client must present one (mutual TLS). Unset: clients are not asked for a certificate. |
| `header_timeout_secs` | integer | `30` | Seconds a connection may sit with no request in progress, and an HTTP/1.1 client may take to send a request's headers, before it is closed (at least 1). |
| `key_path` | string | required | PEM file with the server's private key (PKCS#8, PKCS#1 or SEC1). |
| `max_connections` | integer | `10000` | Most connections open at once (at least 1); further clients wait to be accepted. |
| `reload_secs` | integer | `60` | How often to check the files for a rotated certificate; 0 never reloads. |
| `spiffe_agents` | table of any | unset | SPIFFE IDs of client certificates to the agent each may admit runs as (see `svid`). Needs `client_ca_path`; set, a caller's agents are narrowed to its certificate's. |

## `[store]`


### `store` with `kind = "memory"`

| Key | Type | Default | Description |
|---|---|---|---|
| `kind` | `"memory"` | required |  |

### `store` with `kind = "postgres"`

| Key | Type | Default | Description |
|---|---|---|---|
| `acquire_timeout_ms` | integer | `3000` | Longest wait for a pooled connection before the request fails with 503. Keep it below the request timeout. |
| `kind` | `"postgres"` | required |  |
| `max_connections` | integer | `32` | PostgreSQL connection pool size. |
| `statement_timeout_ms` | integer | `10000` | Server-side limit on one statement (`statement_timeout`); migrations are exempt. |
| `url_env` | string | required | Environment variable holding the connection URL. |

## `[support]`

| Key | Type | Default | Description |
|---|---|---|---|
| `controls` | array of string | required | Controls this deployment actually enforces through its integrated providers. Declaring a control here is a claim about the deployment, not a grant. |
| `implementation_id` | string | required | Implementation id published in the support declaration. |
| `implementation_version` | string | required | Implementation version published in the support declaration. |
| `profiles` | array of string | required | Conformance profiles this deployment claims. |
