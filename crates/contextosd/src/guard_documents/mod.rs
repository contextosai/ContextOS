//! Guard documents: a tenant's runtime guards, versioned in the store and changed
//! without a restart.
//!
//! The configuration file's `[guards]` stays the baseline. A guard document sets some
//! of the guards that otherwise change only by redeploy (the loop guard, the
//! repeated-effect guard, secret scanning, the environment guard, risk tiers and change
//! windows) for one tenant; fields it does not set keep the file's values, and `null`
//! switches an optional guard off. The merged guards pass the same checks the file does
//! at startup, and name only configured capabilities.
//!
//! Each version is immutable once drafted: a number, its parent (the version active
//! when it was drafted), the digest of its content, author and time. It is proposed,
//! then approved by a `config` principal who neither drafted nor proposed it (two
//! people), then optionally staged (to a share of runs and named agents, or in shadow:
//! evaluated on every call and differences audited, never enforced), then activated.
//! A rollback re-activates a version that was active before, or the file alone.
//! Every change is audited; activation records which guards tightened or loosened.
//!
//! Every replica polls the tenant's head document (`guard_reload_secs`) and applies a
//! changed active or staged version to its gateway (see
//! [`contextos_gateway::guard_documents`]). A version that cannot be loaded (its content
//! no longer validates against the file, or its digest does not match) refuses the
//! tenant's calls until a valid version is activated or rolled back to.

pub(crate) mod api;
pub mod reload;
pub(crate) mod simulate;
pub mod store;

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use contextos_contract::canonical::sha256_canonical;
use contextos_gateway::change_windows::ChangeWindow;
use contextos_gateway::environment_guard::EnvironmentPolicy;
use contextos_gateway::risk_tiers::TierPolicy;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};

use crate::guards::{GuardsConfig, SecretScanConfig};

/// Largest guard document content, in canonical JSON bytes.
pub const MAX_DOCUMENT_BYTES: usize = 64 * 1024;

/// A field that is present, even as `null` (which switches a guard off).
#[allow(clippy::option_option)]
fn present<'de, D, T>(d: D) -> Result<Option<Option<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(d).map(Some)
}

/// The guards a document sets. Absent fields keep the configuration file's values;
/// `null` switches `environments` or `risk_tiers` off.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::option_option)]
pub struct GuardOverrides {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identical_tool_calls: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refuse_repeated_effects: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_scan: Option<SecretScanConfig>,
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    pub environments: Option<Option<EnvironmentPolicy>>,
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    pub risk_tiers: Option<Option<TierPolicy>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_windows: Option<Vec<ChangeWindow>>,
}

impl GuardOverrides {
    /// `base` with this document's fields in place of its own.
    #[must_use]
    pub fn apply(&self, base: &GuardsConfig) -> GuardsConfig {
        let mut out = base.clone();
        if let Some(n) = self.identical_tool_calls {
            out.identical_tool_calls = n;
        }
        if let Some(on) = self.refuse_repeated_effects {
            out.refuse_repeated_effects = on;
        }
        if let Some(scan) = self.secret_scan {
            out.secret_scan = scan;
        }
        if let Some(env) = &self.environments {
            out.environments.clone_from(env);
        }
        if let Some(tiers) = &self.risk_tiers {
            out.risk_tiers.clone_from(tiers);
        }
        if let Some(windows) = &self.change_windows {
            out.change_windows.clone_from(windows);
        }
        out
    }

    fn is_empty(&self) -> bool {
        self.identical_tool_calls.is_none()
            && self.refuse_repeated_effects.is_none()
            && self.secret_scan.is_none()
            && self.environments.is_none()
            && self.risk_tiers.is_none()
            && self.change_windows.is_none()
    }
}

/// What a document is validated against: the file's guards and what they may name.
#[derive(Debug, Clone)]
pub struct Baseline {
    pub guards: GuardsConfig,
    /// `[providers.action_monitor]` is configured.
    pub action_monitor: bool,
    /// The server verifies client certificates.
    pub mutual_tls: bool,
}

impl Baseline {
    #[must_use]
    pub fn of(config: &crate::config::Config) -> Self {
        Self {
            guards: config.guards.clone(),
            action_monitor: config.providers.as_ref().is_some_and(|p| p.action_monitor.is_some()),
            mutual_tls: config
                .server
                .tls
                .as_ref()
                .and_then(|tls| tls.client_ca_path.as_ref())
                .is_some(),
        }
    }

    /// Parses and checks a document's content; returns the merged guards.
    ///
    /// # Errors
    /// Why the document is refused.
    pub fn check(&self, content: &Value, known: impl Fn(&str) -> bool) -> Result<GuardsConfig, String> {
        let text = contextos_contract::canonical::canonicalize(content).map_err(|e| e.to_string())?;
        if text.len() > MAX_DOCUMENT_BYTES {
            return Err(format!("a guard document is at most {MAX_DOCUMENT_BYTES} bytes"));
        }
        let overrides: GuardOverrides = serde_json::from_value(content.clone()).map_err(|e| e.to_string())?;
        if overrides.is_empty() {
            return Err("a guard document must set at least one guard".into());
        }
        let merged = overrides.apply(&self.guards);
        merged.validate(self.action_monitor, self.mutual_tls)?;
        merged.check_capabilities(known)?;
        Ok(merged)
    }
}

/// This replica's view: the baseline documents are checked against, and which head
/// it last applied per tenant.
#[derive(Debug)]
pub struct GuardRuntime {
    pub baseline: Baseline,
    loaded: Mutex<HashMap<String, String>>,
}

impl GuardRuntime {
    #[must_use]
    pub fn new(baseline: Baseline) -> Self {
        Self {
            baseline,
            loaded: Mutex::default(),
        }
    }

    fn loaded(&self, tenant_id: &str) -> Option<String> {
        self.loaded
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(tenant_id)
            .cloned()
    }

    fn mark(&self, tenant_id: &str, fingerprint: String) {
        self.loaded
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(tenant_id.to_owned(), fingerprint);
    }
}

/// `sha256:<hex>` binding a document's content to its tenant.
#[must_use]
pub fn digest(tenant_id: &str, content: &Value) -> String {
    sha256_canonical(&json!(["contextos.guard-document.v1", tenant_id, content])).unwrap_or_default()
}

/// The guards' effective values, for diffs classified like configuration changes.
#[must_use]
pub fn effective(guards: &GuardsConfig) -> Value {
    json!({"guards": serde_json::to_value(guards).unwrap_or(Value::Null)})
}

#[cfg(test)]
mod tests;
