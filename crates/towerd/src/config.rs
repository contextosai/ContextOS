//! `towerd` configuration (TOML). As in `contextosd`, the file holds no secrets: keys
//! are hashes, and credentials are named by environment variable.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::Deserialize;

/// Roles a caller may hold.
pub const ROLES: [&str; 5] = ["viewer", "owner", "risk", "operator", "admin"];

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub server: ServerConfig,
    #[serde(default)]
    pub store: StoreConfig,
    pub journal: JournalConfig,
    /// Runtime tenants Tower governs.
    #[serde(default)]
    pub sources: Vec<SourceConfig>,
    #[serde(default)]
    pub api_keys: Vec<ApiKey>,
    #[serde(default)]
    pub intelligence: IntelligenceConfig,
    #[serde(default)]
    pub collector: CollectorConfig,
    #[serde(default)]
    pub governance: GovernanceConfig,
    /// The Tower UI build (`tower/dist`).
    #[serde(default)]
    pub tower: Option<TowerConfig>,
    /// Sign-in with the organization's identity provider (see [`crate::sso`]).
    #[serde(default)]
    pub sso: Option<crate::sso::SsoConfig>,
    /// Coding-agent endpoints enrolled with Tower (see [`crate::ops::endpoints`]).
    #[serde(default)]
    pub endpoints: EndpointsConfig,
    /// Tower as the runtimes' approval service (see [`crate::approval_service`]).
    #[serde(default)]
    pub approval_service: Option<crate::approval_service::ApprovalServiceConfig>,
    /// Tower as the runtimes' authority service (see [`crate::authority_service`]).
    #[serde(default)]
    pub authority_service: Option<crate::authority_service::AuthorityServiceConfig>,
    /// Tower as the runtimes' constraints service (see [`crate::constraints_service`]).
    #[serde(default)]
    pub constraints_service: Option<crate::constraints_service::ConstraintsServiceConfig>,
    /// Long-term archive of the journal in signed segments (see [`crate::journal_archive`]).
    #[serde(default)]
    pub journal_archive: Option<contextos_adapters::archive::ArchiveConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    pub listen: SocketAddr,
    #[serde(default)]
    pub development: bool,
    /// Longest a request may run before it gets 504, in milliseconds (model calls
    /// included).
    #[serde(default = "default_request_timeout")]
    pub request_timeout_ms: u64,
    /// Requests in progress at most; past this a request gets 503 with `Retry-After`.
    #[serde(default = "default_max_concurrent")]
    pub max_concurrent_requests: usize,
}

fn default_request_timeout() -> u64 {
    120_000
}

fn default_max_concurrent() -> usize {
    256
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, tag = "kind", rename_all = "snake_case")]
pub enum StoreConfig {
    #[default]
    Memory,
    Postgres {
        url_env: String,
        #[serde(default = "default_connections")]
        max_connections: u32,
        /// Longest wait for a pooled connection, in milliseconds.
        #[serde(default = "default_acquire_timeout")]
        acquire_timeout_ms: u64,
        /// Server-side limit on one statement, in milliseconds; migrations are exempt.
        #[serde(default = "default_statement_timeout")]
        statement_timeout_ms: u64,
    },
}

fn default_connections() -> u32 {
    8
}

fn default_acquire_timeout() -> u64 {
    3_000
}

fn default_statement_timeout() -> u64 {
    10_000
}

/// Tower signs its own governance actions (reviews, waivers, guardrails, intelligence
/// use) into its own hash-chained journal.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalConfig {
    pub signing_seed_env: String,
    pub key_id: String,
}

/// One runtime tenant: a `contextosd` URL and a tenant-bound `audit:read` key. Keys are
/// referenced, never written here: by environment variable (`*_env`) or by the path of
/// a mounted secret file (`*_file`, re-read when credentials are reloaded).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceConfig {
    pub id: String,
    pub url: String,
    /// Optional mounted PEM with the Tower client certificate chain and key.
    /// Configured sources only. Never accept an identity path from the console.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_identity_file: Option<String>,
    /// Environment variable holding the `audit:read` key for this tenant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_env: Option<String>,
    /// File holding the `audit:read` key (instead of `token_env`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_file: Option<String>,
    /// Environment variable holding a `control` key, for the fleet kill switch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_token_env: Option<String>,
    /// File holding a `control` key (instead of `control_token_env`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_token_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub business_unit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
}

fn env_name(v: &str) -> bool {
    let b = v.as_bytes();
    !b.is_empty()
        && b.len() <= 128
        && (b[0].is_ascii_uppercase() || b[0] == b'_')
        && b.iter()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == b'_')
}

fn file_path(v: &str) -> bool {
    v.starts_with('/') && v.len() <= 4096 && !v.contains('\0') && !v.split('/').any(|seg| seg == "..")
}

impl SourceConfig {
    /// Checks the definition alone (uniqueness is the caller's): an id, a URL Tower
    /// may call, exactly one reference for the read key and at most one for the
    /// control key.
    pub fn check(&self, development: bool) -> Result<(), String> {
        let id = self.id.as_bytes();
        if id.is_empty()
            || id.len() > 64
            || !id[0].is_ascii_alphanumeric()
            || !id.iter().all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(c))
        {
            return Err(format!(
                "source id {:?} must be 1-64 letters, digits, '-', '_' or '.', starting with a letter or digit",
                self.id
            ));
        }
        let url = self
            .url
            .parse::<reqwest::Url>()
            .map_err(|_| format!("source {}: invalid url", self.id))?;
        if url.scheme() != "https" && !(development && url.scheme() == "http") {
            return Err(format!("source {}: url must use https", self.id));
        }
        if !url.username().is_empty() || url.password().is_some() || url.query().is_some() || url.fragment().is_some() {
            return Err(format!(
                "source {}: url must not carry credentials, a query or a fragment",
                self.id
            ));
        }
        if self
            .client_identity_file
            .as_ref()
            .is_some_and(|v| url.scheme() != "https" || !file_path(v))
        {
            return Err(format!(
                "source {}: client_identity_file requires https and an absolute path",
                self.id
            ));
        }
        match (&self.token_env, &self.token_file) {
            (Some(v), None) if env_name(v) => {}
            (None, Some(v)) if file_path(v) => {}
            (Some(_), Some(_)) | (None, None) => {
                return Err(format!(
                    "source {}: name the audit:read key with exactly one of token_env or token_file",
                    self.id
                ));
            }
            _ => {
                return Err(format!(
                    "source {}: token_env must be an environment variable name (A-Z, 0-9, _) and token_file an absolute path",
                    self.id
                ));
            }
        }
        match (&self.control_token_env, &self.control_token_file) {
            (None, None) => {}
            (Some(v), None) if env_name(v) => {}
            (None, Some(v)) if file_path(v) => {}
            (Some(_), Some(_)) => {
                return Err(format!(
                    "source {}: name the control key with at most one of control_token_env or control_token_file",
                    self.id
                ));
            }
            _ => {
                return Err(format!(
                    "source {}: control_token_env must be an environment variable name and control_token_file an absolute path",
                    self.id
                ));
            }
        }
        for (name, v) in [
            ("business_unit", &self.business_unit),
            ("region", &self.region),
            ("environment", &self.environment),
        ] {
            if v.as_ref()
                .is_some_and(|v| v.len() > 128 || v.chars().any(char::is_control))
            {
                return Err(format!(
                    "source {}: {name} must be at most 128 printable characters",
                    self.id
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiKey {
    pub key_sha256: String,
    pub principal_id: String,
    pub roles: Vec<String>,
    /// Teams whose agents an `owner` may declare and fix.
    #[serde(default)]
    pub teams: Vec<String>,
    /// Source ids this key is limited to (see [`crate::tenant_scope`]). With
    /// `business_units` empty too, the key covers the whole organisation.
    #[serde(default)]
    pub sources: Vec<String>,
    /// Business units this key is limited to: the sources configured with them.
    #[serde(default)]
    pub business_units: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntelligenceConfig {
    /// `anthropic` or `off`.
    #[serde(default = "default_provider")]
    pub provider: String,
    #[serde(default = "default_key_env")]
    pub api_key_env: String,
    #[serde(default = "default_model")]
    pub model: String,
    #[serde(default = "default_effort")]
    pub effort: String,
    #[serde(default = "default_base_url")]
    pub base_url: String,
    /// Tool-use turns a question may take.
    #[serde(default = "default_max_turns")]
    pub max_turns: usize,
}

impl Default for IntelligenceConfig {
    fn default() -> Self {
        Self {
            provider: default_provider(),
            api_key_env: default_key_env(),
            model: default_model(),
            effort: default_effort(),
            base_url: default_base_url(),
            max_turns: default_max_turns(),
        }
    }
}

fn default_provider() -> String {
    "off".into()
}
fn default_key_env() -> String {
    "ANTHROPIC_API_KEY".into()
}
fn default_model() -> String {
    "claude-opus-5-5".into()
}
fn default_effort() -> String {
    "high".into()
}
fn default_base_url() -> String {
    "https://api.anthropic.com".into()
}
fn default_max_turns() -> usize {
    8
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollectorConfig {
    #[serde(default = "default_poll")]
    pub poll_ms: u64,
    /// Recent run summaries kept for search and drill-down (raw evidence stays in the runtime).
    #[serde(default = "default_recent")]
    pub recent_runs: usize,
    /// Hours of per-agent activity kept for trends and anomaly baselines.
    #[serde(default = "default_hours")]
    pub hours: usize,
    /// How often each replica converges its sources with the ones managed from the
    /// console (and with their pause, retry and reload requests).
    #[serde(default = "default_reconcile")]
    pub reconcile_ms: u64,
}

impl Default for CollectorConfig {
    fn default() -> Self {
        Self {
            poll_ms: default_poll(),
            recent_runs: default_recent(),
            hours: default_hours(),
            reconcile_ms: default_reconcile(),
        }
    }
}

fn default_poll() -> u64 {
    2_000
}
fn default_reconcile() -> u64 {
    10_000
}
fn default_recent() -> usize {
    50_000
}
fn default_hours() -> usize {
    24 * 30
}

/// How Tower's own governance actions are approved.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GovernanceConfig {
    #[serde(default)]
    pub finding_target_hours: crate::remediation::Targets,
    /// Restoring a revoked target needs a second operator: one requests the restore,
    /// another approves it, and only the approval acts on the runtimes. Revoking stays
    /// a single operator's action, so containment is never slowed down.
    #[serde(default = "default_true")]
    pub two_person_restore: bool,
    /// An agent's lifecycle stage changes only through a request that a risk reviewer
    /// other than the requester (and the agent's owner) approves; a new declaration
    /// starts at `proposed`. Off: a declaration sets any stage, as before 0.1.0-alpha.22.
    #[serde(default = "default_true")]
    pub lifecycle_approval: bool,
}

impl Default for GovernanceConfig {
    fn default() -> Self {
        Self {
            finding_target_hours: crate::remediation::Targets::default(),
            two_person_restore: true,
            lifecycle_approval: true,
        }
    }
}

fn default_true() -> bool {
    true
}

/// Coding-agent endpoints: enrollment, reports and policy distribution.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointsConfig {
    /// Keys the organization signs endpoint policy bundles with (`ctx endpoint policy
    /// key`). Tower assigns only a bundle that verifies under one of them, and gives
    /// them to an endpoint at its first enrollment.
    #[serde(default)]
    pub policy_keys: Vec<contextos_endpoint::bundle::TrustedKey>,
    /// An endpoint not heard from for this long is listed as stale.
    #[serde(default = "default_stale_minutes")]
    pub stale_after_minutes: u64,
    /// Restrict assignment to reviewed fleet rollouts.
    #[serde(default)]
    pub require_rollout: bool,
    /// Minimum span of healthy pilot reports before promotion.
    #[serde(default = "default_observation")]
    pub rollout_observation_seconds: u64,
    /// Require protected integrations and no unverified guarantees for pilots.
    #[serde(default)]
    pub rollout_require_protected: bool,
    /// Webhooks told of risk findings (`[[endpoints.alerts]]`, see `endpoint_alerts`).
    #[serde(default)]
    pub alerts: Vec<crate::endpoint_alerts::AlertWebhook>,
}

impl Default for EndpointsConfig {
    fn default() -> Self {
        Self {
            policy_keys: Vec::new(),
            stale_after_minutes: default_stale_minutes(),
            require_rollout: false,
            rollout_observation_seconds: default_observation(),
            rollout_require_protected: false,
            alerts: Vec::new(),
        }
    }
}

fn default_stale_minutes() -> u64 {
    24 * 60
}

fn default_observation() -> u64 {
    1800
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TowerConfig {
    pub dir: PathBuf,
}

/// Keys published in examples/tower; refused unless `[server] development`.
const PUBLISHED: [&str; 5] = [
    "dev-ciso-0123456789abcdef0123456789abcde",
    "dev-owner-0123456789abcdef0123456789abcd",
    "dev-risk-a-0123456789abcdef0123456789abc",
    "dev-risk-b-0123456789abcdef0123456789abc",
    "dev-oncall-0123456789abcdef0123456789abc",
];

fn hash_key(raw: &str) -> String {
    use sha2::Digest;
    format!("sha256:{}", hex::encode(sha2::Sha256::digest(raw.as_bytes())))
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read {0}: {1}")]
    Read(PathBuf, std::io::Error),
    #[error("invalid configuration: {0}")]
    Parse(String),
    #[error("{0}")]
    Invalid(String),
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|e| ConfigError::Read(path.to_owned(), e))?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let config: Config = toml::from_str(text).map_err(|e| ConfigError::Parse(e.to_string()))?;
        config.check()?;
        Ok(config)
    }

    fn check(&self) -> Result<(), ConfigError> {
        self.governance
            .finding_target_hours
            .validate()
            .map_err(ConfigError::Invalid)?;
        if self.endpoints.rollout_observation_seconds > 604_800 {
            return Err(ConfigError::Invalid(
                "rollout_observation_seconds exceeds 7 days".into(),
            ));
        }
        crate::endpoint_alerts::check(&self.endpoints.alerts, self.server.development).map_err(ConfigError::Invalid)?;
        let mut ids = std::collections::BTreeSet::new();
        for source in &self.sources {
            if !ids.insert(&source.id) {
                return Err(ConfigError::Invalid(format!(
                    "source ids must be unique: {:?}",
                    source.id
                )));
            }
            source.check(self.server.development).map_err(ConfigError::Invalid)?;
        }
        for key in &self.api_keys {
            let hex = key.key_sha256.strip_prefix("sha256:").unwrap_or_default();
            if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
                return Err(ConfigError::Invalid(format!(
                    "api key for {} must be a lowercase sha256: hash",
                    key.principal_id
                )));
            }
            if let Some(role) = key.roles.iter().find(|r| !ROLES.contains(&r.as_str())) {
                return Err(ConfigError::Invalid(format!(
                    "api key for {} has unknown role {role:?}",
                    key.principal_id
                )));
            }
            if key.roles.is_empty() {
                return Err(ConfigError::Invalid(format!(
                    "api key for {} needs a role",
                    key.principal_id
                )));
            }
            crate::tenant_scope::Scope::check(
                &format!("api key for {}", key.principal_id),
                &key.roles,
                &key.sources,
                &key.business_units,
            )
            .map_err(ConfigError::Invalid)?;
        }
        if self.server.request_timeout_ms < 1_000 || self.server.max_concurrent_requests == 0 {
            return Err(ConfigError::Invalid(
                "[server] request_timeout_ms must be at least 1000 and max_concurrent_requests at least 1".into(),
            ));
        }
        // The example keys are published; only a development Tower accepts them.
        if !self.server.development {
            for key in &self.api_keys {
                if PUBLISHED.iter().any(|raw| hash_key(raw) == key.key_sha256) {
                    return Err(ConfigError::Invalid(format!(
                        "api key for {} is a published example key; generate your own with `ctx hash-key`",
                        key.principal_id
                    )));
                }
            }
        }
        if let Some(sso) = &self.sso {
            sso.validate(self.server.development).map_err(ConfigError::Invalid)?;
        }
        if let Some(archive) = &self.journal_archive {
            archive
                .check("journal_archive", self.server.development)
                .map_err(ConfigError::Invalid)?;
        }
        if let Some(approvals) = &self.approval_service {
            approvals.check().map_err(ConfigError::Invalid)?;
            crate::approval_channels::check(approvals, self.server.development).map_err(ConfigError::Invalid)?;
        }
        crate::authority_service::check_services(self).map_err(ConfigError::Invalid)?;
        if !matches!(self.intelligence.provider.as_str(), "anthropic" | "off") {
            return Err(ConfigError::Invalid(
                "[intelligence] provider must be anthropic or off".into(),
            ));
        }
        if !matches!(
            self.intelligence.effort.as_str(),
            "low" | "medium" | "high" | "xhigh" | "max"
        ) {
            return Err(ConfigError::Invalid(
                "[intelligence] effort must be low, medium, high, xhigh or max".into(),
            ));
        }
        Ok(())
    }
}
