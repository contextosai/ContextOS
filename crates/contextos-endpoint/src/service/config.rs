//! `[service]` in the endpoint policy: whether the service is required and which
//! operating-system users may call each kind of verb.

use serde::{Deserialize, Serialize};

use super::wire::Role;
use crate::policy::Profile;

/// The policy's `[service]` section. In a managed deployment it arrives in the
/// signed bundle, so the organization decides who may administer the service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceConfig {
    /// Refuse tool calls when the service cannot be reached. `managed` and
    /// `high_assurance` always do; this makes an `individual` endpoint do so too.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub required: bool,
    /// Users whose agents may send events. Default: the service's own user.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_uids: Option<Vec<u32>>,
    /// Users who may revoke approvals and actions. Default: the service's own user
    /// under `individual`, nobody otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver_uids: Option<Vec<u32>>,
    /// Users who may list holds. Default as for approvers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reconciler_uids: Option<Vec<u32>>,
    /// Users who may sweep, reload and stop the service. Default as for approvers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_uids: Option<Vec<u32>>,
    /// Seconds between recovery sweeps.
    #[serde(default = "sweep_secs")]
    pub sweep_secs: u64,
    /// Connections served at once; more are refused as `busy`.
    #[serde(default = "max_connections")]
    pub max_connections: usize,
    /// Bound on reading a request, deciding it and writing the answer.
    #[serde(default = "request_timeout_ms")]
    pub request_timeout_ms: u64,
    /// The socket's permission bits, in octal: `0600` (the service's user only) or
    /// `0660` (and its group, for a service running under its own identity).
    #[serde(default = "socket_mode")]
    pub socket_mode: String,
}

fn sweep_secs() -> u64 {
    60
}
fn max_connections() -> usize {
    64
}
fn request_timeout_ms() -> u64 {
    10_000
}
fn socket_mode() -> String {
    "0600".into()
}

impl Default for ServiceConfig {
    fn default() -> Self {
        Self {
            required: false,
            agent_uids: None,
            approver_uids: None,
            reconciler_uids: None,
            admin_uids: None,
            sweep_secs: sweep_secs(),
            max_connections: max_connections(),
            request_timeout_ms: request_timeout_ms(),
            socket_mode: socket_mode(),
        }
    }
}

impl ServiceConfig {
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// The socket's mode; never writable by others than the owner and group.
    pub fn socket_mode(&self) -> Result<u32, String> {
        let mode = u32::from_str_radix(self.socket_mode.trim_start_matches("0o"), 8).map_err(|_| {
            format!(
                "[service] socket_mode {:?}: use octal such as \"0600\"",
                self.socket_mode
            )
        })?;
        if mode & !0o660 != 0 || mode & 0o600 != 0o600 {
            return Err(format!(
                "[service] socket_mode {:?}: allowed are 0600 and 0660",
                self.socket_mode
            ));
        }
        Ok(mode)
    }

    /// The users holding `role` when the service runs as `service_uid`.
    #[must_use]
    pub fn holders(&self, role: Role, service_uid: u32, profile: Profile) -> Vec<u32> {
        let own = || vec![service_uid];
        let privileged = |listed: &Option<Vec<u32>>| match listed {
            Some(uids) => uids.clone(),
            None if profile.is_individual() => own(),
            None => Vec::new(),
        };
        match role {
            Role::Agent => self.agent_uids.clone().unwrap_or_else(own),
            Role::Approver => privileged(&self.approver_uids),
            Role::Reconciler => privileged(&self.reconciler_uids),
            Role::Admin => privileged(&self.admin_uids),
            Role::Peer => [Role::Agent, Role::Approver, Role::Reconciler, Role::Admin]
                .into_iter()
                .flat_map(|r| self.holders(r, service_uid, profile))
                .collect(),
        }
    }

    /// Whether a hook must refuse tool calls when the service cannot be reached.
    #[must_use]
    pub fn required_under(&self, profile: Profile) -> bool {
        self.required || !profile.is_individual()
    }
}
