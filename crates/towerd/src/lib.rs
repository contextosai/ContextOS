//! `towerd`: ContextOS Tower, the organisation's governance plane over ContextOS
//! runtimes. See docs/design/tower-governance-plane.md.

pub mod access_review;
pub mod api;
pub mod approval_channels;
pub mod approval_messages;
pub mod approval_notify;
pub mod approval_service;
pub mod approval_store;
pub mod approvals;
pub mod authority;
pub mod authority_facts;
pub mod authority_grants;
pub mod authority_service;
pub mod callers;
pub mod chargeback;
pub mod checkpoint;
pub mod checkpoint_store;
pub mod collector;
pub mod compliance;
pub mod config;
pub mod console;
pub mod constraints_service;
pub mod dashboard;
pub mod endpoint_alerts;
pub mod endpoint_alerts_format;
pub mod escalated;
pub mod finding_ledger;
pub mod finding_rows;
pub mod fleet;
pub mod governance;
mod guardrail_fields;
pub mod inbox;
pub mod intel;
pub mod inventory;
pub mod journal_archive;
pub mod operations;
pub mod ops;
pub mod paging;
pub mod pins;
mod platform;
pub mod read_model;
pub mod records;
pub mod registry;
pub mod remediation;
pub mod revocation_outbox;
pub mod revocations;
pub mod source;
pub mod sources_admin;
pub mod spend;
pub mod sso;
mod sso_validation;
pub mod tenant_scope;

use std::sync::Arc;

use contextos_audit::{AuditSigner, AuditWriter};
use contextos_store::{AppendLog, DocumentStore};
use serde_json::{Value, json};
use tokio::sync::RwLock;

pub use config::Config;

/// The service: fleet model, sources, records, intelligence, callers.
pub struct Tower<S, L> {
    pub config: Config,
    pub fleet: Arc<RwLock<fleet::Fleet>>,
    /// The runtime sources and their collectors.
    pub sources: registry::Registry,
    /// This replica's view of the sources managed from the console.
    pub source_admin: sources_admin::State,
    pub records: records::Records<S, L>,
    /// Persisted fleet checkpoints for fast tamper-safe collector restarts.
    pub checkpoints: Arc<checkpoint::StoreCheckpoints<S>>,
    pins: Arc<dyn pins::Pins>,
    pub model: Option<Arc<dyn intel::Model>>,
    pub callers: api::Callers,
    /// Single sign-on with the organization's identity provider (`[sso]`).
    pub sso: Option<Arc<sso::Sso>>,
    pub console: Option<Arc<console::Console>>,
    /// Tower's journal signing key, published for independent verification.
    pub journal_keys: Value,
    /// Where people hear of approval requests, with their secrets read
    /// ([`Tower::with_approval_channels`]).
    pub approval_channels: Option<Arc<approval_channels::Channels>>,
}

impl<S, L> std::fmt::Debug for Tower<S, L> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tower")
            .field("sources", &self.sources)
            .finish_non_exhaustive()
    }
}

/// Reads a 32-byte hex seed from the named environment variable.
pub fn signer_from_env(var: &str, key_id: &str) -> Result<AuditSigner, String> {
    let hex_seed = std::env::var(var).map_err(|_| format!("{var} is not set"))?;
    let bytes = hex::decode(hex_seed.trim()).map_err(|_| format!("{var} must be hex"))?;
    let seed: [u8; 32] = bytes.try_into().map_err(|_| format!("{var} must hold 32 bytes"))?;
    Ok(AuditSigner::from_seed(key_id, seed))
}

impl<S: DocumentStore + 'static, L: AppendLog + 'static> Tower<S, L> {
    /// Assembles the service. Sources whose key is missing fail startup: a governance
    /// plane that silently skips a business unit would report a clean posture for it.
    pub fn build(
        config: Config,
        store: Arc<S>,
        log: L,
        signer: AuditSigner,
        model: Option<Arc<dyn intel::Model>>,
    ) -> Result<Self, String> {
        let sources = config
            .sources
            .iter()
            .map(|s| {
                source::Source::new(s.clone())
                    .map(Arc::new)
                    .map_err(|e| format!("source {}: {e}", s.id))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Self::assemble(config, sources, store, log, signer, model)
    }

    /// Assembles the service from sources already holding their keys.
    pub fn assemble(
        config: Config,
        sources: Vec<Arc<source::Source>>,
        store: Arc<S>,
        log: L,
        signer: AuditSigner,
        model: Option<Arc<dyn intel::Model>>,
    ) -> Result<Self, String> {
        let console = match &config.tower {
            Some(t) => Some(Arc::new(console::Console::load(&t.dir)?)),
            None => None,
        };
        let public = base64_key(&signer);
        let journal_keys = json!({"keys": [{"kid": signer.kid(), "alg": "ed25519", "public_key": public}]});
        let pins: Arc<dyn pins::Pins> = Arc::new(pins::StorePins::new(store.clone()));
        let checkpoints = Arc::new(checkpoint::StoreCheckpoints::new(store.clone()));
        let journal = Arc::new(AuditWriter::new(log, signer));
        let mut fleet = fleet::Fleet::new(config.collector.recent_runs, config.collector.hours);
        for s in &config.sources {
            fleet.source(&s.id);
        }
        let sso = config.sso.clone().map(sso::Sso::new).transpose()?;
        Ok(Self {
            callers: api::Callers::new(&config.api_keys, sso.clone()),
            sso,
            fleet: Arc::new(RwLock::new(fleet)),
            sources: registry::Registry::new(sources.into_iter().map(|s| (s, registry::Origin::Config)))
                .with_pins(pins.clone()),
            source_admin: sources_admin::State::default(),
            records: records::Records::new(store, journal),
            checkpoints,
            pins,
            model,
            console,
            journal_keys,
            approval_channels: None,
            config,
        })
    }

    /// Reads the approval channels' URLs and secrets through `env`; a missing secret
    /// fails startup rather than leaving approvers unaware.
    pub fn with_approval_channels(mut self, env: &dyn Fn(&str) -> Option<String>) -> Result<Self, String> {
        if let Some(config) = self.config.approval_service.as_ref().filter(|c| !c.channels.is_empty()) {
            let channels = approval_channels::Channels::new(config, env, self.config.server.development)?;
            self.approval_channels = Some(Arc::new(channels));
        }
        Ok(self)
    }

    /// Restores the last checksummed fleet checkpoint from the store (if any) before
    /// starting collectors so restarts continue from the verified anchor instead of
    /// re-verifying every chain from genesis.
    pub async fn restore_checkpoint(&self) {
        let mut fleet = self.fleet.write().await;
        match self.checkpoints.restore(&mut fleet, self.pins.as_ref()).await {
            Ok(0) => {}
            Ok(n) => tracing::info!(sources = n, "restored persisted collector checkpoint"),
            Err(error) => tracing::warn!(%error, "could not restore collector checkpoint; rebuilding from genesis"),
        }
    }

    /// Periodically persists the verified fleet checkpoint whenever new entries have
    /// been folded in.
    pub fn spawn_checkpoint_saver(self: &Arc<Self>) {
        let tower = self.clone();
        tokio::spawn(async move {
            let mut last_saved = 0u64;
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
            tick.tick().await;
            loop {
                tick.tick().await;
                let snapshot = {
                    let fleet = tower.fleet.read().await;
                    if fleet.revision == last_saved {
                        continue;
                    }
                    checkpoint::capture(&fleet)
                };
                let rev = snapshot.revision;
                let saved = tower.checkpoints.save_snapshot(snapshot).await;
                match saved {
                    Ok(true) => last_saved = rev,
                    Ok(false) => {}
                    Err(error) => tracing::warn!(%error, "could not persist collector checkpoint"),
                }
            }
        });
    }

    /// Journals, once per publish lease, any change a crashed writer left committed but
    /// unjournaled, starting immediately.
    pub fn spawn_journal_recovery(self: &Arc<Self>) {
        let tower = self.clone();
        let every = std::time::Duration::from_micros(records::PUBLISH_LEASE_MICROS);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(every);
            loop {
                tick.tick().await;
                for collection in records::COLLECTIONS {
                    if let Err(e) = tower.records.recover(collection).await {
                        tracing::warn!(collection, error = %e, "journal recovery deferred");
                    }
                }
                if let Err(error) = finding_rows::recover(&tower).await {
                    tracing::warn!(%error, "finding journal recovery deferred");
                }
                // Devices an older replica still enrolls into the registry, and device
                // rows a stopped writer left with a pending entry.
                tower.migrate_endpoint_devices().await;
                if let Err(e) = ops::device_rows::recover(&tower).await {
                    tracing::warn!(error = %e, "device journal recovery deferred");
                }
            }
        });
    }

    /// Moves endpoint devices still kept in the registry document into their own rows
    /// (see [`ops::device_rows`]); run at startup and on every recovery sweep.
    pub async fn migrate_endpoint_devices(&self) {
        match ops::device_rows::migrate(self).await {
            Ok(0) => {}
            Ok(n) => tracing::info!(devices = n, "moved endpoint devices into their own rows"),
            Err(error) => tracing::warn!(%error, "endpoint device migration deferred"),
        }
    }

    /// Keeps the persisted agent rows ([`read_model`]) up to date with this replica's
    /// fleet model.
    pub fn spawn_read_model(self: &Arc<Self>) {
        let tower = self.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
            loop {
                tick.tick().await;
                if let Err(e) = read_model::refresh(&tower).await {
                    tracing::warn!(error = e.message(), "agent rows not refreshed");
                }
            }
        });
    }

    /// Keeps the identity provider's keys and endpoints fresh, with `[sso]`.
    pub fn spawn_sso(&self) {
        if let Some(sso) = &self.sso {
            tokio::spawn(sso.clone().run());
        }
    }

    /// How often each collector polls its source.
    pub fn poll_interval(&self) -> std::time::Duration {
        std::time::Duration::from_millis(self.config.collector.poll_ms)
    }

    /// Starts one collector per source that is not paused.
    pub fn spawn_collectors(&self) {
        self.sources.start_all(&self.fleet, self.poll_interval());
    }
}

fn base64_key(signer: &AuditSigner) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signer.verifying_key().as_bytes())
}
