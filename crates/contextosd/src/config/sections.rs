//! The configuration's sections, each a table of the TOML file. Doc comments here are
//! the descriptions in `docs/CONFIG.md` and the published configuration schema.

use std::net::SocketAddr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    #[default]
    Production,
    /// Enables development-only conveniences; never use with real tenants.
    Development,
}

#[derive(Debug, Clone, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Socket address to listen on, such as `0.0.0.0:8080`.
    pub listen: SocketAddr,
    /// Largest request body accepted, in bytes.
    #[serde(default = "default_max_body")]
    pub max_body_bytes: usize,
    /// Time a request may take before the server answers 504.
    #[serde(default = "default_timeout")]
    pub request_timeout_ms: u64,
    /// On shutdown, how long to wait for tool calls already sent to finish and record
    /// their outcome. A tool call is never cancelled with its request; keep this below
    /// the orchestrator's termination grace period.
    #[serde(default = "default_drain")]
    pub drain_timeout_ms: u64,
    /// `production` refuses development-only conveniences and warns about weak settings.
    #[serde(default)]
    pub mode: Mode,
    /// The URL clients reach this server at, for OAuth protected resource metadata
    /// (see [`crate::protected_resource`]). Unset: no metadata is published.
    #[serde(default)]
    pub public_url: Option<String>,
    /// Browser origins, besides `public_url`'s, that may call the MCP endpoint.
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    /// Serve HTTPS (and require client certificates, with `client_ca_path`) without a
    /// terminating proxy (see `tls_server`). Unset: plain HTTP behind your proxy.
    #[serde(default)]
    pub tls: Option<crate::tls_server::TlsConfig>,
    /// Plain HTTP: most connections open at once (at least 1); further clients wait
    /// to be accepted. With `[server.tls]`, its own `max_connections` applies.
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
    /// Plain HTTP: seconds a connection may sit with no request in progress, and an
    /// HTTP/1.1 client may take to send a request's headers, before it is closed (at
    /// least 1). With `[server.tls]`, its own `header_timeout_secs` applies.
    #[serde(default = "default_header_timeout")]
    pub header_timeout_secs: u64,
}

fn default_max_connections() -> usize {
    10_000
}

fn default_header_timeout() -> u64 {
    30
}

fn default_max_body() -> usize {
    4 * 1024 * 1024
}

fn default_timeout() -> u64 {
    15_000
}

fn default_drain() -> u64 {
    25_000
}

#[derive(Debug, Clone, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields, tag = "kind", rename_all = "snake_case")]
pub enum StoreConfig {
    Memory,
    Postgres {
        /// Environment variable holding the connection URL.
        url_env: String,
        /// PostgreSQL connection pool size.
        #[serde(default = "default_connections")]
        max_connections: u32,
        /// Longest wait for a pooled connection before the request fails with 503.
        /// Keep it below the request timeout.
        #[serde(default = "default_acquire_timeout")]
        acquire_timeout_ms: u64,
        /// Server-side limit on one statement (`statement_timeout`); migrations are exempt.
        #[serde(default = "default_statement_timeout")]
        statement_timeout_ms: u64,
    },
}

fn default_connections() -> u32 {
    32
}

fn default_acquire_timeout() -> u64 {
    3_000
}

fn default_statement_timeout() -> u64 {
    10_000
}

#[derive(Debug, Clone, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuditConfig {
    /// Environment variable holding the 32-byte ed25519 seed as hex (development, or
    /// a secret store that only hands out seeds). Unused when `kms` is set.
    #[serde(default)]
    pub signing_seed_env: String,
    /// Key id (`kid`) recorded on every entry the current key signs.
    pub key_id: String,
    /// Sign with a key held in a KMS instead (the runtime then never holds it).
    #[serde(default)]
    pub kms: Option<crate::kms::KmsConfig>,
    /// Public keys of retired signing keys. Entries they signed stay verifiable after a
    /// rotation: verifiers trust them, and `GET /v1/audit/keys` publishes them, but
    /// nothing signs with them.
    #[serde(default)]
    pub retired_keys: Vec<RetiredKey>,
}

#[derive(Debug, Clone, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RetiredKey {
    /// The retired key's id, as recorded on the entries it signed.
    pub kid: String,
    /// Base64url (unpadded) of the 32-byte Ed25519 public key, as `GET /v1/audit/keys`
    /// published it.
    pub public_key: String,
    /// When the key stopped signing: it verifies only entries emitted up to then, so a
    /// retired key that later leaks cannot sign new history.
    pub retired_at: String,
}

impl RetiredKey {
    pub fn verifying_key(&self) -> Option<ed25519_dalek::VerifyingKey> {
        use base64::Engine as _;
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&self.public_key)
            .ok()?;
        ed25519_dalek::VerifyingKey::from_bytes(&bytes.try_into().ok()?).ok()
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApiKey {
    /// `sha256:<hex>` of the raw key.
    pub key_sha256: String,
    /// Tenant the key acts in.
    pub tenant_id: String,
    /// Principal the key authenticates.
    pub principal_id: String,
    /// API scopes granted, such as `admit`, `dispatch` or `audit:read`.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Roles bound in the key's tenant (see [`crate::roles`]): built-in such as
    /// `agent_runtime`, `operator`, `auditor`, `config_admin`, `approver`, `evaluator`,
    /// or `[[roles]]`. Their scopes add to `scopes`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<String>,
    /// Roles bound deployment-wide: their scopes, and the principal is a platform
    /// operator for every tenant (global kill switch, quarantine release). Must include
    /// a role with `control`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deployment_roles: Vec<String>,
    /// The agent ids this key is issued for (see [`crate::agent_binding`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_ids: Option<Vec<String>>,
    /// How listings, revocations and audit records name the key (unique).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    /// RFC 3339 time after which the key no longer authenticates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SupportConfig {
    /// Implementation id published in the support declaration.
    pub implementation_id: String,
    /// Implementation version published in the support declaration.
    pub implementation_version: String,
    /// Controls this deployment actually enforces through its integrated providers.
    /// Declaring a control here is a claim about the deployment, not a grant.
    pub controls: Vec<String>,
    /// Conformance profiles this deployment claims.
    pub profiles: Vec<String>,
}

/// Principals whose conformance reports and control evidence this deployment trusts,
/// with the Ed25519 keys their attestations are signed with (see [`crate::attest`]).
/// Each principal names its tenant; an assessment uses those of the caller's tenant
/// only. The caller of an assessment never supplies these.
#[derive(Debug, Clone, Default, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ConformanceConfig {
    /// Principals whose conformance reports are trusted.
    #[serde(default)]
    pub trusted_assessors: Vec<crate::attest::TrustedSigner>,
    /// Principals whose control evidence is trusted.
    #[serde(default)]
    pub trusted_evidence_observers: Vec<crate::attest::TrustedSigner>,
    /// Per tenant and workflow, the one suite this deployment accepts, the cases it must
    /// show passed and what a failed optional control does. An assessment's
    /// `acceptance` is `accepted` only under such a policy.
    #[serde(default)]
    pub accepted_suites: Vec<crate::conformance_acceptance::AcceptedSuite>,
}

#[derive(Debug, Clone, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IdentityConfig {
    /// Trust domain of agent principals admitted by this deployment.
    pub trust_domain: String,
    /// Principal id the gateway uses for its own observations.
    pub gateway_principal_id: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoteProvider {
    /// Base URL of the service.
    pub url: String,
    /// Environment variable holding this service's bearer credential.
    #[serde(default)]
    pub token_env: Option<String>,
    /// Time a call may take before it counts as failed.
    #[serde(default = "default_provider_timeout")]
    pub timeout_ms: u64,
}

fn default_provider_timeout() -> u64 {
    2_000
}

#[derive(Debug, Clone, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProvidersConfig {
    /// Authority service: who may act for whom.
    pub authority: RemoteProvider,
    /// Constraints service: verified observations for the controls a pack requires.
    pub constraints: RemoteProvider,
    /// Approvals service: human approval requests and decisions.
    pub approvals: RemoteProvider,
    /// Provider idempotency status service, for reconciling unknown outcomes.
    #[serde(default)]
    pub idempotency: Option<RemoteProvider>,
    /// Data-governance service; when set, data sent to destinations must pass the
    /// kernel's data-flow policy evaluation.
    #[serde(default)]
    pub data_flow: Option<RemoteProvider>,
    /// Execution-boundary controller; when set, run start, resume and every dispatch
    /// require the kernel to find the run's boundary active.
    #[serde(default)]
    pub boundary: Option<RemoteProvider>,
    /// Memory-governance service; enables governed memory lifecycle operations.
    #[serde(default)]
    pub memory: Option<RemoteProvider>,
    /// Result-screening service; judges every confirmed effect's output before the
    /// agent sees it.
    #[serde(default)]
    pub result_screening: Option<RemoteProvider>,
    /// Action monitor; scores every effectful or data-sending call before it is sent,
    /// and `[guards.action_monitor]` sets the response.
    #[serde(default)]
    pub action_monitor: Option<RemoteProvider>,
    /// Resource identity service; maps identifiers to canonical ids for guarantees with
    /// `resource_canonicalizer = "provider"`.
    #[serde(default)]
    pub resource_identity: Option<RemoteProvider>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AdapterKind {
    Mcp,
    Http,
}

#[derive(Debug, Clone, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AdapterConfig {
    /// Adapter id that capability manifests name.
    pub id: String,
    /// Protocol: `mcp` (Streamable HTTP) or `http`.
    pub kind: AdapterKind,
    /// The provider's URL (none for a stdio server).
    #[serde(default)]
    pub endpoint: String,
    /// Replicas of the same provider, tried after `endpoint`. A call moves on only when
    /// its request never left, or (read-only capabilities) when its response was lost
    /// or the endpoint answered 502, 503 or 504, each attempt getting an equal share of
    /// the remaining `timeout_ms`; three consecutive failures (any 5xx included) eject
    /// an endpoint for 30 seconds, doubling up to five minutes. Each must serve the
    /// same tools and share the provider's state; OAuth tokens name `endpoint` as their
    /// resource unless `oauth.resource` is set. Every endpoint is sent the provider
    /// credential, so list only endpoints in the provider's trust domain (another
    /// origin is logged at startup).
    #[serde(default)]
    pub fallback_endpoints: Vec<String>,
    /// Environment variable holding the provider credential issued by your broker.
    #[serde(default)]
    pub token_env: Option<String>,
    /// Obtain provider tokens with the OAuth client credentials grant instead of a
    /// fixed token (see [`crate::runtime::oauth_broker`]).
    #[serde(default)]
    pub oauth: Option<OAuthClientConfig>,
    /// MCP only: how a tool result becomes the tool output. `flat` (the default) is the
    /// original mapping; `mcp_result_v1` preserves structured content losslessly.
    #[serde(default)]
    pub result_projection: Option<ResultProjectionConfig>,
    /// MCP only: `stateless` (the default; protocol `2026-07-28`), `session` (the
    /// session-based versions `2025-03-26` to `2025-11-25` most servers speak: an
    /// `initialize` handshake and an `Mcp-Session-Id`), or `stdio` (a server the
    /// gateway runs as a local process, set up under `stdio`). A session adapter takes
    /// no `fallback_endpoints`; see [`contextos_adapters::mcp_session`] and
    /// [`contextos_adapters::mcp_process`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_protocol: Option<McpProtocolConfig>,
    /// With `mcp_protocol = "stdio"`: how to start the server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdio: Option<McpStdioConfig>,
    /// HTTP only: how tools map onto the provider's existing API. A tool without a
    /// route is sent as `POST {endpoint}/{protocol_tool}` with its arguments as the body.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<HttpRouteConfig>,
    /// The provider credential from an environment variable or a file, in any header
    /// (see [`crate::credentials`]). Instead of `token_env` or `oauth`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<CredentialConfig>,
    /// Credentials for single capabilities (by capability id), used in place of the
    /// adapter's for their calls.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub capability_credentials: std::collections::BTreeMap<String, CredentialConfig>,
}

/// A provider credential: where the secret is and how it is sent.
#[derive(Debug, Clone, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CredentialConfig {
    /// Environment variable holding the secret. Name it or `file`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env: Option<String>,
    /// File holding the secret, such as a mounted Kubernetes secret or a Vault Agent
    /// sink: read again whenever it changes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// The header that carries it.
    #[serde(default = "default_credential_header")]
    pub header: String,
    /// How the secret is written into the header.
    #[serde(default)]
    pub scheme: CredentialScheme,
}

fn default_credential_header() -> String {
    "Authorization".into()
}

/// How a credential's secret is written into its header.
#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CredentialScheme {
    /// `Bearer <secret>`.
    #[default]
    Bearer,
    /// `Basic <base64 of the secret>`; the secret is `user:password`.
    Basic,
    /// The secret as is (API-key headers such as `X-API-Key`).
    Raw,
}

impl AdapterConfig {
    /// The adapter's routes, checked: one per tool, each a safe template.
    pub fn http_routes(&self) -> Result<Vec<(String, contextos_adapters::http_routes::Route)>, String> {
        let mut routes: Vec<(String, contextos_adapters::http_routes::Route)> = Vec::new();
        for r in &self.routes {
            if !contextos_gateway::is_path_segment(&r.tool) || routes.iter().any(|(tool, _)| tool == &r.tool) {
                return Err(format!(
                    "{}: route tool {:?} is not a unique tool name",
                    self.id, r.tool
                ));
            }
            let route = contextos_adapters::http_routes::Route::new(&r.method, &r.path, r.query.clone())
                .and_then(|route| route.with_headers(r.headers.clone()))
                .map_err(|e| format!("{}: route {}: {e}", self.id, r.tool))?;
            routes.push((r.tool.clone(), route));
        }
        Ok(routes)
    }
}

/// One tool's request on an HTTP adapter's provider.
#[derive(Debug, Clone, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HttpRouteConfig {
    /// The manifest's `protocol_tool`.
    pub tool: String,
    /// `GET`, `POST`, `PUT`, `PATCH` or `DELETE`. `GET` and `DELETE` send the
    /// arguments not in the path as query parameters and no body.
    pub method: String,
    /// Path under the endpoint, with `{argument}` placeholders filled from top-level
    /// string or integer arguments, each encoded as one path segment
    /// (`orders/{order_id}/refunds`).
    pub path: String,
    /// Arguments sent as query parameters; the rest form the JSON body.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub query: Vec<String>,
    /// Request headers taken from arguments: header name to argument name
    /// (`{"X-Customer-Id" = "customer_id"}`). Credential headers and those the gateway
    /// sets cannot be mapped.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub headers: std::collections::BTreeMap<String, String>,
}

/// OAuth 2.0 client credentials for one adapter's provider.
#[derive(Debug, Clone, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OAuthClientConfig {
    /// Token endpoint of the authorization server.
    pub token_url: String,
    /// `client_credentials` (default), or `token_exchange` (RFC 8693): trade the
    /// workload token in `subject_token_file` for the provider's token.
    #[serde(default)]
    pub grant: OAuthGrant,
    /// OAuth client id. A token exchange may leave it and `client_secret_env` out
    /// when the subject token alone authenticates the gateway.
    #[serde(default)]
    pub client_id: String,
    /// Environment variable holding the client secret.
    #[serde(default)]
    pub client_secret_env: Option<String>,
    /// `token_exchange`: the file holding the gateway's subject token, such as a
    /// projected service account token, read on every exchange.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_token_file: Option<String>,
    /// `token_exchange`: the subject token's type.
    #[serde(default = "default_subject_token_type")]
    pub subject_token_type: String,
    /// `token_exchange`: the `audience` to ask for, when the server uses it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audience: Option<String>,
    /// Scope to request, if the server needs one.
    #[serde(default)]
    pub scope: Option<String>,
    /// RFC 8707 resource the token is for; defaults to the adapter's endpoint.
    #[serde(default)]
    pub resource: Option<String>,
    /// Replace a cached token this long before it expires.
    #[serde(default = "default_refresh_before")]
    pub refresh_before_seconds: u64,
}

fn default_refresh_before() -> u64 {
    60
}

fn default_subject_token_type() -> String {
    "urn:ietf:params:oauth:token-type:jwt".into()
}

/// How `[adapters.oauth]` obtains tokens.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OAuthGrant {
    #[default]
    ClientCredentials,
    TokenExchange,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ResultProjectionConfig {
    Flat,
    McpResultV1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum McpProtocolConfig {
    Stateless,
    Session,
    Stdio,
}

/// A stdio MCP server the gateway starts and keeps running. The process gets only the
/// environment set here, not the gateway's: no credential is sent with its calls.
#[derive(Debug, Clone, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct McpStdioConfig {
    /// Absolute path of the program (`PATH` is not searched).
    pub command: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    /// Variables set to these values; for settings, not secrets.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub env: std::collections::BTreeMap<String, String>,
    /// Variables copied from the gateway's environment, such as the server's own
    /// credentials; each must be set at startup. Include `PATH` if the program needs
    /// it (for example a script that starts with `#!/usr/bin/env node`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pass_env: Vec<String>,
    /// Absolute working directory; the gateway's own when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
}

/// One registered result schema.
#[derive(Debug, Clone, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResultSchemaConfig {
    /// The `output_schema_ref` delegations name.
    #[serde(rename = "ref")]
    pub schema_ref: String,
    /// JSON Schema file the result must meet.
    pub path: PathBuf,
}

/// A stable MCP endpoint, `/v1/mcp/{id}`, whose sessions each admit a run.
#[derive(Debug, Clone, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct McpProfileConfig {
    /// The URL segment: letters, digits, `_`, `.` and `-`, at most 64.
    pub id: String,
    /// A run admission body (`pack_ref`, `request`, `run_context`, `deps`, `contract`,
    /// `limits`) for every session. Ids, the tenant and the deadline are filled in per
    /// session.
    pub run_template: PathBuf,
    /// The only tenant whose callers may use the profile; any tenant's when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    /// How long a session's run lasts (its deadline), 1 to 10080 minutes.
    #[serde(default = "default_session_minutes")]
    pub session_minutes: u64,
}

fn default_session_minutes() -> u64 {
    480
}
