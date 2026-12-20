//! Who is calling Tower: a person or service holding a configured key, or, with
//! `[sso]`, a person signed in with the organization's identity provider.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};

use crate::config::ApiKey;

#[derive(Debug, Clone)]
pub struct Caller {
    pub principal_id: String,
    pub roles: Vec<String>,
    pub teams: Vec<String>,
    /// The sources this caller is limited to; `None` is the whole organisation.
    pub scope: Option<crate::tenant_scope::Scope>,
}

impl Caller {
    pub fn has(&self, role: &str) -> bool {
        self.roles.iter().any(|r| r == role || r == "admin") || (role == "viewer" && !self.roles.is_empty())
    }
}

#[derive(Clone, Default)]
pub struct Callers {
    keys: Vec<([u8; 32], Caller)>,
    /// ID tokens from the organization's identity provider, besides keys.
    sso: Option<Arc<crate::sso::Sso>>,
    /// Who this replica has authenticated, and when last (see [`Callers::seen`]).
    seen: Arc<Mutex<HashMap<String, Seen>>>,
}

/// A principal this replica authenticated: when it was last seen and how.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Seen {
    pub principal_id: String,
    pub roles: Vec<String>,
    pub teams: Vec<String>,
    /// `key` or `sso`.
    pub via: &'static str,
    /// Seconds since the Unix epoch.
    pub last_seen: u64,
}

/// The most principals remembered; the longest unseen is forgotten first.
const MAX_SEEN: usize = 10_000;

impl std::fmt::Debug for Callers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Callers")
            .field("keys", &self.keys.len())
            .field("sso", &self.sso.is_some())
            .field("seen", &self.seen.lock().map_or(0, |m| m.len()))
            .finish()
    }
}

impl Callers {
    pub fn new(keys: &[ApiKey], sso: Option<Arc<crate::sso::Sso>>) -> Self {
        let keys = keys
            .iter()
            .filter_map(|k| {
                let digest: [u8; 32] = hex::decode(k.key_sha256.strip_prefix("sha256:")?)
                    .ok()?
                    .try_into()
                    .ok()?;
                Some((
                    digest,
                    Caller {
                        principal_id: k.principal_id.clone(),
                        roles: k.roles.clone(),
                        teams: k.teams.clone(),
                        scope: crate::tenant_scope::Scope::from_lists(&k.sources, &k.business_units),
                    },
                ))
            })
            .collect();
        Self {
            keys,
            sso,
            seen: Arc::default(),
        }
    }

    /// The principals this replica authenticated since it started, most recent first.
    #[must_use]
    pub fn seen(&self) -> Vec<Seen> {
        let mut seen: Vec<Seen> = self
            .seen
            .lock()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default();
        seen.sort_by(|a, b| b.last_seen.cmp(&a.last_seen).then(a.principal_id.cmp(&b.principal_id)));
        seen
    }

    fn remember(&self, caller: &Caller, via: &'static str) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let Ok(mut seen) = self.seen.lock() else { return };
        if seen.len() >= MAX_SEEN && !seen.contains_key(&caller.principal_id) {
            let oldest = seen
                .values()
                .min_by_key(|s| s.last_seen)
                .map(|s| s.principal_id.clone());
            if let Some(oldest) = oldest {
                seen.remove(&oldest);
            }
        }
        seen.insert(
            caller.principal_id.clone(),
            Seen {
                principal_id: caller.principal_id.clone(),
                roles: caller.roles.clone(),
                teams: caller.teams.clone(),
                via,
                last_seen: now,
            },
        );
    }

    pub(crate) fn authenticate(&self, header: Option<&str>) -> Option<Caller> {
        let token = header?.strip_prefix("Bearer ")?.trim();
        // A JWT (three dot-separated parts) is an ID token for single sign-on.
        if let Some(sso) = &self.sso
            && token.len() <= 16 * 1024
            && token.split('.').count() == 3
        {
            let caller = sso.authenticate(token);
            if let Some(c) = &caller {
                self.remember(c, "sso");
            }
            return caller;
        }
        if token.is_empty() || token.len() > 512 {
            return None;
        }
        let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        let mut found = None;
        for (candidate, caller) in &self.keys {
            // Every key is compared, so timing does not reveal which matched.
            if candidate
                .iter()
                .zip(digest.iter())
                .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                == 0
            {
                found = Some(caller.clone());
            }
        }
        if let Some(c) = &found {
            self.remember(c, "key");
        }
        found
    }
}
