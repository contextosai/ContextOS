//! `contextosd`: the ContextOS runtime server.

pub mod absence;
pub mod agent_binding;
pub mod api_keys;
pub mod app;
pub mod attest;
pub mod audit_archive;
pub use contextos_adapters::archive_store as audit_archive_store;
pub mod audit_sink_formats;
pub mod audit_sinks;
pub mod auth;
pub mod break_glass_api;
pub mod check;
pub mod compensation;
pub mod config;
pub mod config_record;
pub mod config_schema;
pub mod configs;
pub mod conformance_acceptance;
pub mod credentials;
pub mod decision_plans;
pub mod evaluations_api;
pub mod evaluator_calibration;
pub mod evidence_admission;
pub mod evidence_issuers;
pub mod evidence_subjects;
pub mod exposure;
pub mod exposure_import;
pub mod ext_authz;
pub mod feedback;
pub mod findings;
pub mod governance_sweep;
pub mod guard_documents;
pub mod guards;
pub mod http;
pub mod in_flight;
pub mod kms;
pub mod kms_token;
pub mod limits;
pub mod mcp;
pub mod mcp_profiles;
pub mod mcp_reads;
pub mod mcp_stdio;
pub mod mcp_transport;
pub mod membership;
pub mod metrics;
pub mod metrics_reference;
pub mod notification_events;
pub mod notifications;
pub mod oidc;
pub mod oidc_claims;
pub mod oidc_delegation;
pub mod oidc_roles;
pub mod outcome_witness;
pub mod pack_binding;
pub mod pack_intents;
pub mod pack_registry;
pub mod privacy_api;
pub mod protected_resource;
pub mod quarantine_api;
pub mod reconcile;
pub mod release_evaluations_api;
pub mod retention;
pub mod roles;
pub mod rollout;
pub mod runtime;
pub mod store_metrics;
pub mod svid;
pub mod task_amendment;
pub mod telemetry;
pub mod tls_server;
pub mod tool_call_check;
pub mod upstream_adapters;
pub mod upstream_check;
pub mod usage_api;
pub mod user_binding;
pub mod workflow_readiness;

use std::sync::Arc;

use contextos_audit::{AuditSigner, AuditWriter, KeyRing};
use contextos_kernel::STANDARD_PROFILE_REGISTRY;
use serde_json::{Value, json};

pub use app::{AppState, LoadedPack, load_pack, router};
pub use config::{Config, ConfigError};

/// The configured audit signer: a KMS-held key, or a seed from the environment.
pub async fn audit_signer(config: &Config) -> Result<AuditSigner, String> {
    match &config.audit.kms {
        Some(kms) => {
            let development = config.server.mode == config::Mode::Development;
            kms::vault_transit_signer(kms, &config.audit.key_id, development).await
        }
        None => signer_from_env(&config.audit.signing_seed_env, &config.audit.key_id),
    }
}

/// Reads a 32-byte hex seed from the named environment variable.
pub fn signer_from_env(var: &str, key_id: &str) -> Result<AuditSigner, String> {
    let hex_seed =
        std::env::var(var).map_err(|_| format!("{var} is not set (the audit signing seed: 64 hex characters)"))?;
    let bytes = hex::decode(hex_seed.trim()).map_err(|_| format!("{var} must be hex"))?;
    let seed: [u8; 32] = bytes.try_into().map_err(|_| format!("{var} must hold 32 bytes"))?;
    Ok(AuditSigner::from_seed(key_id, seed))
}

/// The deployment's `RuntimeSupportDeclaration`.
pub fn support_declaration(config: &Config) -> Value {
    let profiles: Vec<Value> = config
        .support
        .profiles
        .iter()
        .map(|p| json!({"profile_id": p, "profile_version": "1"}))
        .collect();
    let controls: Vec<Value> = config
        .support
        .controls
        .iter()
        .map(|c| json!({"control_id": c, "control_version": "1"}))
        .collect();
    json!({
        "implementation_id": config.support.implementation_id,
        "implementation_version": config.support.implementation_version,
        "supported_profiles": profiles,
        "supported_controls": controls,
    })
}

/// What this deployment enforces, for operators (`GET /v1/deployment`): mode, support,
/// resolved guards, which fact services and adapters are wired, and how audit is
/// signed. Names only: no endpoint, credential or environment variable is included.
/// The HTTP API generation, the `/v1` prefix every route carries.
pub const API_VERSION: &str = "v1";

pub fn deployment_summary(config: &Config) -> Value {
    let providers = config.providers.as_ref().map(|p| {
        json!({
            "authority": true,
            "constraints": true,
            "approvals": true,
            "idempotency": p.idempotency.is_some(),
            "data_flow": p.data_flow.is_some(),
            "boundary": p.boundary.is_some(),
            "memory": p.memory.is_some(),
        })
    });
    let adapters: Vec<Value> = config
        .adapters
        .iter()
        .map(|a| {
            let kind = match a.kind {
                config::AdapterKind::Mcp => "mcp",
                config::AdapterKind::Http => "http",
            };
            json!({"id": a.id, "kind": kind})
        })
        .collect();
    let floors = config
        .completion_score_floors()
        .map(|f| json!({"policy_floor": f.policy_floor, "safety_floor": f.safety_floor}));
    json!({
        // Clients compare these with their own release (see the HTTP clients'
        // compatibility check): `api_version` changes only with a new URL prefix.
        "runtime_version": env!("CARGO_PKG_VERSION"),
        "api_version": API_VERSION,
        "mode": match config.server.mode {
            config::Mode::Production => "production",
            config::Mode::Development => "development",
        },
        "support": support_declaration(config),
        "store": match config.store {
            config::StoreConfig::Memory => "memory",
            config::StoreConfig::Postgres { .. } => "postgres",
        },
        "dispatch": config.providers.is_some(),
        "guarantees": config.guarantees,
        "providers": providers,
        "adapters": adapters,
        "guards": {
            "identical_tool_calls": config.guards.identical_tool_calls,
            "refuse_repeated_effects": config.guards.refuse_repeated_effects,
            "model_call_min_tokens": config.guards.model_call_min_tokens,
            "required_release_refs": config.required_release_refs(),
            "release_evaluations": config.guards.release_evaluations.as_ref().map(|policy| json!({
                "rules": policy.rules.len(),
                "workload_max_age_seconds": policy.workload.as_ref().map(|p| p.max_age_seconds),
                "tower_recovery_tenants": policy.workload.as_ref().map_or(0, |p| p.tower_recovery.len()),
                "signed_suites": policy.signers.iter().map(|s| &s.suite_id).collect::<std::collections::BTreeSet<_>>().len(),
                "expires": policy.rules.iter().filter(|rule| rule.max_age_seconds.is_some()).count(),
                "evaluator_restricted": policy.rules.iter().filter(|rule| rule.evaluators.is_some()).count(),
                "all_agents": policy.rules.iter().any(|rule| rule.agents.iter().any(|agent| agent == "*"))
            })),
            "require_user_role": config.require_user_role(),
            "trust_supplied_memory": config.server.mode == config::Mode::Development || config.guards.trust_supplied_memory,
            "require_tool_schemas": config.guards.require_tool_schemas,
            "completion_requires_scores": floors,
            "require_task_authorization": config.guards.require_task_authorization,
            "evidence": evidence_admission::mode(config).as_str(),
            "evidence_issuers": config.evidence_issuers.iter().map(|i| &i.issuer).collect::<Vec<_>>(),
        },
        "audit": {
            "key_id": config.audit.key_id,
            "signer": if config.audit.kms.is_some() { "kms" } else { "local" },
            "retired_key_ids": config.audit.retired_keys.iter().map(|k| k.kid.clone()).collect::<Vec<_>>(),
        },
        "authentication": {"api_keys": !config.api_keys.is_empty(), "oidc_issuers": config.oidc.len()},
        "retention": {"run_content_days": config.retention.run_content_days},
    })
}

/// Reads and validates the configured context packs, each with its reference.
pub fn load_packs(config: &Config) -> Result<pack_registry::LoadedPacks, String> {
    pack_registry::load_all(&pack_registry::PackSources::of(config))
}

fn guarantees_need_dispatch(config: &Config, dispatch: bool) -> Result<(), String> {
    if !config.guarantees.is_empty() && !dispatch {
        return Err("shared guarantees require an active dispatch gateway".into());
    }
    Ok(())
}

/// Assembles server state for any store backend.
#[allow(clippy::implicit_hasher)]
pub fn build_state<S, L>(
    config: &Config,
    store: Arc<S>,
    log: L,
    signer: AuditSigner,
    packs: impl IntoIterator<Item = (String, LoadedPack)>,
    dispatch: Option<runtime::DispatchSetup>,
) -> Result<Arc<AppState<S, L>>, String>
where
    S: contextos_store::DocumentStore + 'static,
    L: contextos_store::AppendLog + 'static,
{
    guarantees_need_dispatch(config, dispatch.is_some())?;
    let packs: pack_registry::LoadedPacks = packs.into_iter().collect();
    let mut keys = KeyRing::new();
    keys.insert(signer.kid(), signer.verifying_key());
    for retired in &config.audit.retired_keys {
        if let Some(key) = retired.verifying_key() {
            keys.insert_retired(&retired.kid, key, &retired.retired_at);
        }
    }
    if let Some(workload) = dispatch
        .as_ref()
        .and_then(|d| d.release_evaluations.as_ref())
        .and_then(|p| p.workload.as_ref())
    {
        workload.check_audit_keys(&keys)?;
    }
    let _ = &*STANDARD_PROFILE_REGISTRY;
    let audit = Arc::new(
        AuditWriter::new(log, signer).with_retired_kids(config.audit.retired_keys.iter().map(|k| k.kid.clone())),
    );
    let (trust_domain, gateway_principal_id) = dispatch
        .as_ref()
        .map(|d| (d.trust_domain.clone(), d.gateway_principal_id.clone()))
        .unwrap_or_default();
    let gateway = match dispatch {
        Some(setup) => Some(Arc::new(
            runtime::build_gateway(store.clone(), audit.clone(), setup).map_err(|e| e.to_string())?,
        )),
        None => None,
    };
    if let Some(gateway) = &gateway {
        outcome_witness::check(&gateway.outcome_contracts(), &config.evidence_issuers)?;
    }
    let development = config.server.mode == config::Mode::Development;
    let roles = config.role_table().map_err(|e| e.to_string())?;
    let issuers = config
        .oidc
        .iter()
        .map(|c| {
            oidc::OidcIssuer::new(c.clone(), development)
                .and_then(|i| i.with_roles(roles.clone()))
                .map(Arc::new)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let limits = Arc::new(limits::Limiter::new(config.limits.clone()));
    let metrics = Arc::new(metrics::Metrics::default());
    let leader = Arc::new(std::sync::atomic::AtomicBool::new(false));
    if let Ok(runtime) = tokio::runtime::Handle::try_current() {
        for issuer in &issuers {
            runtime.spawn(issuer.clone().run_refresh());
        }
        runtime.spawn(audit_sinks::run(
            audit_sinks::Exporter::new(
                store.clone(),
                audit.clone(),
                metrics.clone(),
                audit_sinks::sinks(config)?,
                packs.iter().map(|(_, p)| p.tenant_id.clone()).collect(),
                development,
            ),
            leader.clone(),
            std::time::Duration::from_secs(5),
        ));
        if let Some(archive) = &config.audit_archive {
            let destination = archive.destination(&|k| std::env::var(k).ok(), development)?;
            // Entries leave the store only once every sink and webhook delivered them.
            let mut deliveries: Vec<String> = config
                .audit_sinks
                .iter()
                .map(|s| format!("audit_sink:{}", s.id))
                .collect();
            if gateway.is_some() {
                deliveries.extend(config.notifications.iter().map(|w| format!("webhook:{}", w.id)));
            }
            runtime.spawn(audit_archive::run(
                audit_archive::archiver(
                    store.clone(),
                    audit.clone(),
                    metrics.clone(),
                    destination,
                    archive.clone(),
                    packs.iter().map(|(_, p)| p.tenant_id.clone()).collect(),
                    deliveries,
                ),
                leader.clone(),
            ));
        }
        runtime.spawn(membership::run(
            store.clone(),
            limits.clone(),
            leader.clone(),
            std::time::Duration::from_millis(config.limits.heartbeat_ms),
        ));
        if let Some(gateway) = &gateway {
            runtime.spawn(retention::run(
                store.clone(),
                gateway.clone(),
                leader.clone(),
                config.retention.clone(),
            ));
            let tenants: Vec<String> = packs.iter().map(|(_, p)| p.tenant_id.clone()).collect();
            runtime.spawn(notifications::run(
                notifications::Dispatcher::new(
                    store.clone(),
                    audit.clone(),
                    metrics.clone(),
                    notifications::webhooks(config)?,
                    tenants.clone(),
                    development,
                ),
                leader.clone(),
                std::time::Duration::from_secs(5),
            ));
            runtime.spawn(upstream_check::run(gateway.clone(), metrics.clone()));
            runtime.spawn(governance_sweep::watch_workloads(
                gateway.clone(),
                leader.clone(),
                tenants.clone(),
            ));
            runtime.spawn(governance_sweep::run(
                gateway.clone(),
                metrics.clone(),
                leader.clone(),
                tenants,
                governance_sweep::SweepConfig::default(),
            ));
        }
    }
    let state = Arc::new(AppState {
        store,
        audit,
        audit_keys: keys,
        auth: auth::Authenticator::new(&config.api_keys, &roles).with_issuers(issuers),
        metrics,
        packs: pack_registry::PackRegistry::new(packs, pack_registry::PackSources::of(config)),
        support: support_declaration(config),
        deployment: deployment_summary(config),
        running: Arc::new(configs::Running::of(config)),
        max_body_bytes: config.server.max_body_bytes,
        gateway,
        trust_domain,
        gateway_principal_id,
        limits,
        conformance: config.conformance.clone(),
        shadow_slots: Arc::new(tokio::sync::Semaphore::new(4)),
        required_release_refs: config.required_release_refs(),
        require_user_role: config.require_user_role(),
        require_task_authorization: config.guards.require_task_authorization,
        trust_supplied_memory: development || config.guards.trust_supplied_memory,
        agent_binding: agent_binding::mode(config),
        user_binding: user_binding::mode(config),
        pack_intents: pack_intents::mode(config),
        evidence: evidence_admission::mode(config),
        evidence_issuers: Arc::new(evidence_issuers::Issuers::new(&config.evidence_issuers)?),
        evidence_subjects: Arc::new(config.evidence_subjects.clone()),
        calibrated_evaluators: evaluator_calibration::load(config.guards.evaluator_calibration.as_ref())?.map(Arc::new),
        public_url: config.server.public_url.clone(),
        global_kill_switch: config.kill_switch.global_principals.clone(),
        quarantine_releasers: config.guards.quarantine_releasers.clone(),
        models: config.guards.models.clone(),
        spiffe_agents: config
            .server
            .tls
            .as_ref()
            .map(|t| t.spiffe_agents.clone())
            .filter(|m| !m.is_empty()),
        mcp_profiles: crate::mcp_profiles::load(&config.mcp_profiles)?,
        mcp_origins: crate::mcp_transport::AllowedOrigins::new(
            config.server.public_url.as_deref(),
            &config.server.allowed_origins,
        ),
        in_flight: Arc::default(),
        leader,
        guard_documents: Arc::new(guard_documents::GuardRuntime::new(guard_documents::Baseline::of(
            config,
        ))),
    });
    if let Ok(runtime) = tokio::runtime::Handle::try_current() {
        runtime.spawn(api_keys::run(Arc::downgrade(&state)));
    }
    for warning in api_keys::expiry_warnings(&config.api_keys) {
        tracing::warn!("{warning}");
    }
    if config.guard_reload_secs > 0
        && let Ok(runtime) = tokio::runtime::Handle::try_current()
    {
        runtime.spawn(guard_documents::reload::run(
            Arc::downgrade(&state),
            std::time::Duration::from_secs(config.guard_reload_secs),
        ));
    }
    if config.pack_reload_secs > 0
        && let Ok(runtime) = tokio::runtime::Handle::try_current()
    {
        runtime.spawn(pack_registry::run(
            Arc::downgrade(&state),
            std::time::Duration::from_secs(config.pack_reload_secs),
        ));
    }
    Ok(state)
}
