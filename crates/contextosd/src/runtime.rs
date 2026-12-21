//! Runtime wiring for governed dispatch: system clock, identifiers and gateway setup.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use contextos_contract::execution::WorkflowFeatureSet;
use contextos_contract::types::{ActionEffect, ActionInteraction, CompiledContext, DataClassification};
use contextos_contract::validation::format_unix_micros;
use contextos_gateway::{Adapter, CapabilityManifest, Clock, Gateway, IdSource, Ports};
use contextos_store::{AppendLog, DocumentStore};
use serde_json::Value;

/// Wall clock with microsecond contract timestamps.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> String {
        let micros = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_micros()).unwrap_or(i64::MAX));
        format_unix_micros(micros)
    }
}

/// Time-ordered UUIDv7 identifiers.
#[derive(Debug, Clone, Copy, Default)]
pub struct UuidIds;

impl IdSource for UuidIds {
    fn new_id(&self, prefix: &str) -> String {
        format!("{prefix}_{}", uuid::Uuid::now_v7().simple())
    }
}

/// Everything needed to enable governed dispatch.
pub struct DispatchSetup {
    pub ports: Ports,
    pub adapters: Vec<(String, Arc<dyn Adapter>)>,
    pub manifests: Vec<CapabilityManifest>,
    /// Replaced versions (`retired_capabilities`), read for recovery only.
    pub retired: Vec<CapabilityManifest>,
    pub trust_domain: String,
    pub gateway_principal_id: String,
    /// Loop guard limit (`[guards] identical_tool_calls`); `None` disables it.
    pub loop_limit: Option<u64>,
    /// `[guards] refuse_repeated_effects`.
    pub refuse_repeated_effects: bool,
    /// `[guards] model_call_min_tokens`.
    pub model_call_floor: u64,
    /// Registered result schemas for delegations (`[[result_schemas]]`), by reference.
    pub result_schemas: Vec<(String, serde_json::Value)>,
    /// `[guards] completion_requires_scores` as (policy, safety) floors.
    pub completion_floor: Option<(f64, f64)>,
    /// Production: every delegation names a registered result schema.
    pub require_result_schemas: bool,
    pub guarantees: Vec<contextos_gateway::SharedGuarantee>,
    /// `[guards.approval_step_up]`.
    pub approval_step_up: Option<contextos_gateway::step_up::StepUpPolicy>,
    /// `[guards.approval_review]`.
    pub approval_review: Option<contextos_gateway::approval_review::ReviewPolicy>,
    /// `[guards.approval_timeout]`.
    pub approval_timeout: Option<contextos_gateway::approval_timeout::TimeoutPolicy>,
    /// `[guards.information_flow]`.
    pub information_flow: Option<contextos_gateway::information_flow::FlowPolicy>,
    /// `[guards.environments]`.
    pub environments: Option<contextos_gateway::environment_guard::EnvironmentPolicy>,
    /// `[guards.risk_tiers]`.
    pub risk_tiers: Option<contextos_gateway::risk_tiers::TierPolicy>,
    /// `[privacy] subject_pointers`.
    pub subject_pointers: Vec<String>,
    /// `[privacy] subject_key_env`, read, with `match_unkeyed_subjects`.
    pub subject_key: Option<([u8; 32], bool)>,
    /// `[guards.break_glass]`.
    pub break_glass: Option<contextos_gateway::break_glass::BreakGlassPolicy>,
    /// `[guards.release_evaluations]`.
    pub release_evaluations: Option<contextos_gateway::release_evaluations::ReleaseEvaluationPolicy>,
    /// `[[guards.usage_ceilings]]`.
    pub usage_ceilings: Vec<contextos_gateway::usage_ceilings::UsageCeiling>,
    /// `[guards] quarantine_drifted_tools`.
    pub quarantine_drifted_tools: bool,
    /// `[[guards.change_windows]]`.
    pub change_windows: Vec<contextos_gateway::change_windows::ChangeWindow>,
    /// `[[guards.circuit_breakers]]`.
    pub circuit_breakers: Vec<contextos_gateway::circuit_breakers::BreakerRule>,
    /// `[guards.secret_scan]`.
    pub secret_scan: contextos_gateway::content_scan::SecretScan,
    /// `[providers.action_monitor]` with `[guards.action_monitor]`.
    pub action_monitor: Option<(
        Arc<dyn contextos_gateway::action_monitor::ActionMonitorProvider>,
        contextos_gateway::action_monitor::MonitorPolicy,
    )>,
    /// `[providers.result_screening]`.
    pub result_screening: Option<Arc<dyn contextos_gateway::result_screening::ResultScreeningProvider>>,
    /// `[providers.resource_identity]`.
    pub resource_identity: Option<Arc<dyn contextos_gateway::ResourceIdentityProvider>>,
}

impl std::fmt::Debug for DispatchSetup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DispatchSetup")
            .field("trust_domain", &self.trust_domain)
            .finish_non_exhaustive()
    }
}

pub(crate) fn build_gateway<S, L>(
    store: Arc<S>,
    audit: Arc<contextos_audit::AuditWriter<L>>,
    setup: DispatchSetup,
) -> Result<Gateway<S, L>, contextos_gateway::GatewayError>
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let mut gateway = Gateway::new(store, audit, setup.ports);
    for (id, adapter) in setup.adapters {
        gateway.register_adapter(id, adapter);
    }
    for manifest in setup.manifests {
        gateway.pin_capability(manifest)?;
    }
    for manifest in setup.retired {
        gateway.retire_capability(manifest)?;
    }
    for (schema_ref, schema) in &setup.result_schemas {
        gateway
            .register_result_schema(schema_ref, schema)
            .map_err(|e| contextos_gateway::manifest::ManifestError::OutputSchema(schema_ref.clone(), e))?;
    }
    gateway.set_loop_limit(setup.loop_limit);
    gateway.set_refuse_repeated_effects(setup.refuse_repeated_effects);
    gateway.set_model_call_floor(setup.model_call_floor);
    gateway.set_completion_floor(setup.completion_floor);
    gateway.require_result_schemas(setup.require_result_schemas);
    if let Some(identity) = setup.resource_identity {
        gateway.set_resource_identity(identity);
    }
    gateway.set_shared_guarantees(setup.guarantees)?;
    gateway.set_approval_step_up(setup.approval_step_up);
    gateway.set_approval_review(setup.approval_review);
    gateway.set_approval_timeout(setup.approval_timeout);
    gateway.set_information_flow(setup.information_flow);
    gateway.set_environments(setup.environments);
    gateway.set_risk_tiers(setup.risk_tiers);
    gateway.set_change_windows(setup.change_windows);
    gateway.set_subject_pointers(setup.subject_pointers);
    if let Some((key, match_unkeyed)) = setup.subject_key {
        gateway.set_subject_key(Some(key), match_unkeyed);
    }
    gateway.set_break_glass(setup.break_glass);
    gateway.set_release_evaluations(setup.release_evaluations);
    gateway.set_usage_ceilings(setup.usage_ceilings);
    gateway.set_quarantine_drifted_tools(setup.quarantine_drifted_tools);
    gateway.set_circuit_breakers(setup.circuit_breakers);
    gateway.set_secret_scan(setup.secret_scan);
    gateway.set_action_monitor(setup.action_monitor);
    if let Some(screening) = setup.result_screening {
        gateway.set_result_screening(screening);
    }
    Ok(gateway)
}

/// Workflow features derived from what the run can actually do. Callers may add
/// features (`requested`), never remove derived ones.
pub fn derive_features<S, L>(
    gateway: &Gateway<S, L>,
    compiled: &CompiledContext,
    pack_classification: DataClassification,
    requested: &Value,
) -> Result<WorkflowFeatureSet, &'static str>
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let mut features = WorkflowFeatureSet {
        sensitive_data: pack_classification >= DataClassification::Confidential,
        ..Default::default()
    };
    for tool in &compiled.manifests.tool_manifest {
        for capability in &tool.capabilities {
            let Some(manifest) = gateway.manifest(&format!("{}.{capability}", tool.adapter_id)) else {
                continue;
            };
            let risk = &manifest.action_risk;
            features.external_network = true;
            features.external_effects |= risk.effect != ActionEffect::None;
            features.arbitrary_code |= risk.interaction == ActionInteraction::Computer;
            features.delegation |= risk.interaction == ActionInteraction::AgentToAgent;
            features.sensitive_data |= risk.data_scope >= DataClassification::Confidential;
        }
    }
    if !requested.is_null() {
        let object = requested.as_object().ok_or("features must be an object of booleans")?;
        let mut merged = serde_json::to_value(features).map_err(|_| "features")?;
        for (key, value) in object {
            let flag = value.as_bool().ok_or("features must be an object of booleans")?;
            let slot = merged.get_mut(key).ok_or("unknown workflow feature")?;
            *slot = Value::Bool(slot.as_bool().unwrap_or(false) || flag);
        }
        features = serde_json::from_value(merged).map_err(|_| "features")?;
    }
    Ok(features)
}

/// The adapter's OAuth broker (client credentials or token exchange), with any secret
/// from the environment.
pub fn oauth_broker(
    adapter: &crate::config::AdapterConfig,
    oauth: &crate::config::OAuthClientConfig,
    policy: &contextos_adapters::TransportPolicy,
) -> Result<contextos_adapters::OAuthClientCredentials, String> {
    if adapter.token_env.is_some() {
        return Err(format!("{}: set token_env or oauth, not both", adapter.id));
    }
    let secret = oauth
        .client_secret_env
        .as_ref()
        .map(|var| std::env::var(var).map_err(|_| format!("{var} is not set")))
        .transpose()?;
    let resource = oauth.resource.clone().unwrap_or_else(|| adapter.endpoint.clone());
    let refresh_before = std::time::Duration::from_secs(oauth.refresh_before_seconds);
    let broker = match oauth.grant {
        crate::config::OAuthGrant::ClientCredentials => {
            let (Some(secret), false) = (secret, oauth.client_id.is_empty()) else {
                return Err(format!(
                    "{}: oauth client_credentials needs client_id and client_secret_env",
                    adapter.id
                ));
            };
            contextos_adapters::OAuthClientCredentials::new(
                &oauth.token_url,
                &oauth.client_id,
                secret,
                oauth.scope.clone(),
                resource,
                refresh_before,
                policy,
            )
        }
        crate::config::OAuthGrant::TokenExchange => {
            let Some(file) = oauth.subject_token_file.clone() else {
                return Err(format!("{}: oauth token_exchange needs subject_token_file", adapter.id));
            };
            let client = match (oauth.client_id.is_empty(), secret) {
                (true, None) => None,
                (false, Some(secret)) => Some((oauth.client_id.clone(), secret)),
                _ => {
                    return Err(format!(
                        "{}: oauth token_exchange takes client_id and client_secret_env together, or neither",
                        adapter.id
                    ));
                }
            };
            let exchange = contextos_adapters::TokenExchange {
                subject_token_file: file,
                subject_token_type: oauth.subject_token_type.clone(),
                audience: oauth.audience.clone(),
            };
            contextos_adapters::OAuthClientCredentials::token_exchange(
                &oauth.token_url,
                client,
                exchange,
                oauth.scope.clone(),
                resource,
                refresh_before,
                policy,
            )
        }
    };
    broker.map_err(|e| format!("{}: oauth token_url: {e}", adapter.id))
}

fn env_credential(var: Option<&String>) -> Result<Option<contextos_adapters::Credential>, String> {
    var.map(|var| {
        std::env::var(var)
            .map(contextos_adapters::Credential::bearer)
            .map_err(|_| format!("{var} is not set"))
    })
    .transpose()
}

/// Builds dispatch wiring from configuration; `None` when no providers are configured.
pub fn dispatch_setup_from_config(config: &crate::Config) -> Result<Option<DispatchSetup>, String> {
    use contextos_adapters::{
        RemoteApprovals, RemoteAuthority, RemoteConstraints, RemoteFacts, RemoteIdempotency, TransportPolicy,
    };
    let Some(providers) = &config.providers else {
        if !config.guarantees.is_empty() {
            return Err("shared guarantees require configured dispatch providers".into());
        }
        return Ok(None);
    };
    let identity = config
        .identity
        .as_ref()
        .ok_or("dispatch requires an [identity] section")?;
    let policy = TransportPolicy {
        allow_loopback_http: config.server.mode == crate::config::Mode::Development,
        ..TransportPolicy::default()
    };
    let remote = |p: &crate::config::RemoteProvider| -> Result<Arc<RemoteFacts>, String> {
        let credential = env_credential(p.token_env.as_ref())?;
        let timeout = std::time::Duration::from_millis(p.timeout_ms);
        RemoteFacts::new(&p.url, credential, policy.clone(), timeout)
            .map(Arc::new)
            .map_err(|e| format!("{}: {e}", p.url))
    };
    let ports = Ports {
        clock: Arc::new(SystemClock),
        ids: Arc::new(UuidIds),
        authority: Arc::new(RemoteAuthority(remote(&providers.authority)?)),
        policy: Arc::new(contextos_gateway::PinnedPolicy),
        constraints: Arc::new(RemoteConstraints(remote(&providers.constraints)?)),
        approvals: Arc::new(RemoteApprovals(remote(&providers.approvals)?)),
        idempotency: match &providers.idempotency {
            Some(p) => Some(Arc::new(RemoteIdempotency(remote(p)?))),
            None => None,
        },
        data_flow: match &providers.data_flow {
            Some(p) => Some(Arc::new(contextos_adapters::remote::RemoteDataFlow(remote(p)?))),
            None => None,
        },
        boundary: match &providers.boundary {
            Some(p) => Some(Arc::new(contextos_adapters::remote::RemoteBoundary(remote(p)?))),
            None => None,
        },
        memory: match &providers.memory {
            Some(p) => Some(Arc::new(contextos_adapters::remote::RemoteMemoryPolicy(remote(p)?))),
            None => None,
        },
    };
    let mut adapters: Vec<(String, Arc<dyn Adapter>)> = Vec::new();
    for adapter in &config.adapters {
        let built = crate::upstream_adapters::build(adapter, &policy)?;
        adapters.push((adapter.id.clone(), built));
    }
    let mut result_schemas = Vec::new();
    for schema in &config.result_schemas {
        let path = &schema.path;
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let value = contextos_contract::ingress::parse_strict(text.as_bytes(), 1 << 20)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        contextos_contract::schema::ArgumentSchema::compile(&value).map_err(|e| format!("{}: {e}", path.display()))?;
        result_schemas.push((schema.schema_ref.clone(), value));
    }
    let mut manifests = Vec::new();
    for path in &config.capabilities {
        let manifest = read_manifest(path)?;
        // Read-only tools included: what they return is where injected content arrives.
        if config.guards.require_tool_schemas && (manifest.input_schema.is_none() || manifest.output_schema.is_none()) {
            return Err(format!(
                "{}: [guards] require_tool_schemas: {} needs input_schema and output_schema",
                path.display(),
                manifest.capability_id
            ));
        }
        // Only an MCP server lists its tools, so a pin elsewhere could never be checked
        // and would refuse every call.
        if !config
            .adapters
            .iter()
            .any(|a| a.id == manifest.adapter_id && a.kind == crate::config::AdapterKind::Mcp)
            && (manifest.upstream_tool_digest.is_some() || manifest.upstream_description_digest.is_some())
        {
            return Err(format!(
                "{}: {} pins an upstream tool, but adapter {} is not an MCP adapter, whose tools \
                 could be listed and checked",
                path.display(),
                manifest.capability_id,
                manifest.adapter_id
            ));
        }
        // An HTTP success status is not proof of the effect: the provider's reported
        // state is, so an effectful HTTP capability must declare how to read it.
        let http = config
            .adapters
            .iter()
            .any(|a| a.id == manifest.adapter_id && a.kind == crate::config::AdapterKind::Http);
        let effectful = manifest.action_risk.effect != contextos_contract::types::ActionEffect::None;
        if http
            && effectful
            && manifest
                .recovery
                .completion
                .as_ref()
                .is_none_or(|c| c.status_tool.is_empty())
        {
            return Err(format!(
                "{}: {} is effectful on HTTP adapter {} and needs recovery.completion: the provider's \
                 reported-state contract that decides its 2xx responses, with a status_tool",
                path.display(),
                manifest.capability_id,
                manifest.adapter_id
            ));
        }
        // Nor is an MCP result without `isError`: a tool can finish reporting a pending
        // or failed job. Its reported state decides once the contract is declared.
        let mcp = config
            .adapters
            .iter()
            .any(|a| a.id == manifest.adapter_id && a.kind == crate::config::AdapterKind::Mcp);
        if mcp && effectful && manifest.recovery.completion.is_none() && config.require_completion_contracts() {
            return Err(format!(
                "{}: [guards] require_completion_contracts: {} is effectful on MCP adapter {} and needs \
                 recovery.completion (state_pointer into structuredContent and the states that settle it)",
                path.display(),
                manifest.capability_id,
                manifest.adapter_id
            ));
        }
        // An upstream MCP server can change what a tool does under the same name; the
        // enterprise profile requires each effectful one to be pinned to its review.
        if mcp
            && effectful
            && manifest.upstream_tool_digest.is_none()
            && config.support.profiles.iter().any(|p| p == "contextos.enterprise")
        {
            return Err(format!(
                "{}: {} is effectful on MCP adapter {} and needs upstream_tool_digest under the enterprise \
                 profile (print it with `contextosd --pin-mcp-tools <config>`)",
                path.display(),
                manifest.capability_id,
                manifest.adapter_id
            ));
        }
        manifests.push(manifest);
    }
    if let Some(environments) = &config.guards.environments {
        for id in environments.targets.iter().flat_map(|t| &t.capabilities) {
            if !manifests.iter().any(|m| &m.capability_id == id) {
                return Err(format!(
                    "[guards.environments] names {id}, which is not a configured capability"
                ));
            }
        }
    }
    if let Some(tiers) = &config.guards.risk_tiers {
        for id in tiers.capabilities.keys() {
            if !manifests.iter().any(|m| &m.capability_id == id) {
                return Err(format!(
                    "[guards.risk_tiers] classifies {id}, which is not a configured capability"
                ));
            }
        }
    }
    for window in &config.guards.change_windows {
        for id in window.capabilities.iter().filter(|c| *c != "*") {
            if !manifests.iter().any(|m| &m.capability_id == id) {
                return Err(format!(
                    "[[guards.change_windows]] {} names {id}, which is not a configured capability",
                    window.name
                ));
            }
        }
    }
    // Startup guards are for what is dispatched; a retired version only recovers.
    let retired = config
        .retired_capabilities
        .iter()
        .map(|path| read_manifest(path))
        .collect::<Result<_, _>>()?;
    Ok(Some(DispatchSetup {
        ports,
        adapters,
        manifests,
        retired,
        trust_domain: identity.trust_domain.clone(),
        gateway_principal_id: identity.gateway_principal_id.clone(),
        loop_limit: Some(config.guards.identical_tool_calls).filter(|n| *n > 0),
        refuse_repeated_effects: config.guards.refuse_repeated_effects,
        model_call_floor: config.guards.model_call_min_tokens,
        result_schemas,
        completion_floor: config
            .completion_score_floors()
            .map(|f| (f.policy_floor, f.safety_floor)),
        require_result_schemas: config.server.mode == crate::config::Mode::Production,
        guarantees: config.guarantees.clone(),
        approval_step_up: config.guards.approval_step_up.clone(),
        approval_review: config.guards.approval_review.clone(),
        approval_timeout: config.guards.approval_timeout.clone(),
        information_flow: config.guards.information_flow.clone(),
        environments: config.guards.environments.clone(),
        risk_tiers: config.guards.risk_tiers.clone(),
        change_windows: config.guards.change_windows.clone(),
        subject_pointers: config.privacy.subject_pointers.clone(),
        subject_key: subject_key(config)?.map(|key| (key, config.privacy.match_unkeyed_subjects)),
        break_glass: config.guards.break_glass.clone(),
        release_evaluations: config.guards.release_evaluations.clone(),
        usage_ceilings: config.guards.usage_ceilings.clone(),
        quarantine_drifted_tools: config.guards.quarantine_drifted_tools,
        circuit_breakers: config.guards.circuit_breakers.clone(),
        secret_scan: config.guards.secret_scan.scan(),
        action_monitor: match &providers.action_monitor {
            Some(p) => Some((
                Arc::new(contextos_adapters::remote::RemoteActionMonitor(remote(p)?)) as _,
                config.guards.action_monitor.clone().unwrap_or_default(),
            )),
            None => None,
        },
        result_screening: match &providers.result_screening {
            Some(p) => Some(Arc::new(contextos_adapters::remote::RemoteResultScreening(remote(p)?))),
            None => None,
        },
        resource_identity: match &providers.resource_identity {
            Some(p) => Some(Arc::new(contextos_adapters::remote::RemoteResourceIdentity(remote(p)?))),
            None => None,
        },
    }))
}

fn read_manifest(path: &std::path::Path) -> Result<CapabilityManifest, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let value = contextos_contract::ingress::parse_strict(text.as_bytes(), 1 << 20)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let unreviewed = contextos_gateway::unreviewed(&value);
    if !unreviewed.is_empty() {
        return Err(format!(
            "{}: a drafted manifest with fields still marked \"{}\" ({}); decide each one, then check it with `ctx manifest`",
            path.display(),
            contextos_gateway::REVIEW_MARKER,
            unreviewed.join(", ")
        ));
    }
    let manifest: CapabilityManifest = serde_json::from_value(value).map_err(|e| format!("{}: {e}", path.display()))?;
    manifest.validate().map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(manifest)
}

/// Refuses capabilities whose `timeout_ms` reaches `[server] request_timeout_ms` or
/// `drain_timeout_ms`. A tool call outlives its request (the caller gets 504 and must
/// look the outcome up) and, past the drain timeout, outlives a shutdown, leaving an
/// effect in doubt to reconcile; keep every tool's timeout below both.
pub fn timeout_refusal(
    manifests: &[CapabilityManifest],
    request_timeout_ms: u64,
    drain_timeout_ms: u64,
) -> Option<String> {
    let over: Vec<String> = manifests
        .iter()
        .filter(|m| m.timeout_ms >= request_timeout_ms || m.timeout_ms >= drain_timeout_ms)
        .map(|m| format!("{} ({} ms)", m.capability_id, m.timeout_ms))
        .collect();
    (!over.is_empty()).then(|| {
        format!(
            "capability timeout_ms must be below [server] request_timeout_ms ({request_timeout_ms}) and drain_timeout_ms ({drain_timeout_ms}), so a caller and a shutdown can wait a tool call out: {}",
            over.join(", ")
        )
    })
}

/// Startup notes on capabilities. Effectful capabilities whose actions carry no amount,
/// or name no resource: a task scope's `amount_ceiling` or `resource_ids`, and a task's
/// `amount_total`, pass them whatever they move. Declare `amount` and
/// `resource_pointers` for money-moving tools. With information flow on, capabilities
/// without `flow` labels get the defaults, which may not be what was reviewed.
pub fn unbounded_capabilities(setup: &DispatchSetup) -> Vec<String> {
    use contextos_gateway::manifest_review::{destructive_name_note, unbounded_note};
    let mut notes = Vec::new();
    notes.extend(setup.manifests.iter().filter_map(unbounded_note));
    notes.extend(setup.manifests.iter().filter_map(destructive_name_note));
    if setup.information_flow.is_some() {
        for m in setup.manifests.iter().filter(|m| m.flow.is_none()) {
            notes.push(format!(
                "{} declares no flow labels: with [guards.information_flow] its output counts as untrusted INTERNAL and it may send out at most INTERNAL data",
                m.capability_id
            ));
        }
    }
    notes
}

/// `[privacy] subject_key_env`: 32 bytes, hex.
fn subject_key(config: &crate::Config) -> Result<Option<[u8; 32]>, String> {
    let Some(var) = &config.privacy.subject_key_env else {
        return Ok(None);
    };
    let text = std::env::var(var).map_err(|_| format!("{var} is not set (the subject key: 64 hex characters)"))?;
    let bytes = hex::decode(text.trim()).map_err(|_| format!("{var} must be hex"))?;
    let key: [u8; 32] = bytes.try_into().map_err(|_| format!("{var} must hold 32 bytes"))?;
    Ok(Some(key))
}
