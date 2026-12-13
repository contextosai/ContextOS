//! Caller authentication.
//!
//! Callers present either an API key or an OIDC-issued JWT as a bearer token. API
//! keys are configured as SHA-256 hashes and compared in constant time; JWTs are
//! verified against each issuer's published keys (see [`crate::oidc`]). Every
//! authenticated caller is bound to exactly one tenant; handlers reject any request
//! whose tenant differs.

use std::sync::Arc;

use sha2::{Digest, Sha256};

use crate::config::ApiKey;
use crate::oidc::{OidcIssuer, authenticate_jwt};

const MAX_API_KEY_BYTES: usize = 512;
const MAX_JWT_BYTES: usize = 8 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    /// Set from the verified TLS connection after credential authentication.
    pub peer_certificate_sha256: Option<String>,
    pub tenant_id: String,
    pub principal_id: String,
    pub scopes: Vec<String>,
    /// The agent ids this credential is issued for, if it names any (see
    /// [`crate::agent_binding`]).
    pub agents: Option<Vec<String>>,
    /// Where `agents` came from: `api_key`, or `oidc:<issuer>#<claim>`.
    pub agent_source: Option<String>,
    /// The user a delegated credential acts for (see [`crate::user_binding`]).
    pub user: Option<VerifiedUser>,
}

/// The user an identity provider says a delegated credential acts for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedUser {
    pub user_id: String,
    /// The user's roles, when the issuer is configured to read them.
    pub roles: Option<Vec<String>>,
    /// `oidc:<issuer>#<actor claim>`.
    pub source: String,
    /// The actors the token names, current (the caller) first, then each earlier one
    /// (see [`crate::oidc_delegation`]).
    pub actors: Vec<String>,
}

impl Caller {
    pub(crate) fn owns(&self, run: &contextos_gateway::RunAdmission) -> bool {
        !run.admitted_by.is_empty()
            && run.admitted_by == self.principal_id
            && run
                .workload
                .as_ref()
                .is_none_or(|binding| self.peer_certificate_sha256.as_ref() == Some(&binding.client_cert_sha256))
    }

    pub fn has(&self, scope: &str) -> bool {
        self.scopes.iter().any(|s| s == scope)
    }
}

#[derive(Debug, Clone)]
pub struct Authenticator {
    keys: Vec<([u8; 32], Caller)>,
    issuers: Vec<Arc<OidcIssuer>>,
}

fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= std::hint::black_box(*x ^ *y);
    }
    std::hint::black_box(diff) == 0
}

impl Authenticator {
    pub fn new(keys: &[ApiKey]) -> Self {
        let keys = keys
            .iter()
            .filter_map(|k| {
                let bytes = hex::decode(k.key_sha256.strip_prefix("sha256:")?).ok()?;
                let digest: [u8; 32] = bytes.try_into().ok()?;
                Some((
                    digest,
                    Caller {
                        peer_certificate_sha256: None,
                        tenant_id: k.tenant_id.clone(),
                        principal_id: k.principal_id.clone(),
                        scopes: k.scopes.clone(),
                        agents: k.agent_ids.clone(),
                        agent_source: k.agent_ids.as_ref().map(|_| "api_key".to_owned()),
                        user: None,
                    },
                ))
            })
            .collect();
        Self {
            keys,
            issuers: Vec::new(),
        }
    }

    #[must_use]
    pub fn with_issuers(mut self, issuers: Vec<Arc<OidcIssuer>>) -> Self {
        self.issuers = issuers;
        self
    }

    pub fn issuers(&self) -> &[Arc<OidcIssuer>] {
        &self.issuers
    }

    /// Whether every OIDC issuer has a key set loaded.
    pub fn ready(&self) -> bool {
        self.issuers.iter().all(|i| i.ready())
    }

    /// Authenticates an `Authorization: Bearer <token>` header value.
    pub fn authenticate(&self, header: Option<&str>) -> Option<Caller> {
        let token = header?.strip_prefix("Bearer ")?.trim();
        if !self.issuers.is_empty() && token.bytes().filter(|b| *b == b'.').count() == 2 {
            return (token.len() <= MAX_JWT_BYTES).then(|| authenticate_jwt(&self.issuers, token))?;
        }
        if token.is_empty() || token.len() > MAX_API_KEY_BYTES {
            return None;
        }
        let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        // Scan every key so timing does not reveal which entry matched.
        let mut found = None;
        for (candidate, caller) in &self.keys {
            if constant_time_eq(candidate, &digest) {
                found = Some(caller.clone());
            }
        }
        found
    }
}

/// `sha256:<hex>` for configuring a raw key.
pub fn hash_api_key(raw: &str) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(raw.as_bytes())))
}
