//! API key lifecycle: expiry, key ids, and revocation without a restart.
//!
//! A configured key may carry `key_id` (how audit records and listings name it) and
//! `expires_at` (after which it no longer authenticates). Holders of the `config`
//! scope list the configured keys (`GET /v1/api-keys`, never the hashes in full) and
//! revoke one by its id or hash (`POST /v1/api-keys/revoke`). A revocation is kept in
//! the store, applied at once on the replica that took it and within five seconds on
//! every other replica, and recorded as `api_key_revoked` in the key's tenant chain.
//! It cannot be undone: issue a new key in the configuration instead.

use std::collections::HashSet;
use std::sync::{Arc, RwLock, Weak};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use contextos_store::{AppendLog, DocKey, DocKind, DocumentStore};
use serde_json::{Value, json};

use crate::app::{ApiError, ApiResult, AppState, authorize, parse_body};
use crate::config::ApiKey;

/// Revoked keys kept at most.
pub const MAX_REVOKED: usize = 2_000;
/// How often each replica reloads the revocations.
const REFRESH: Duration = Duration::from_secs(5);

fn revoked_key() -> DocKey {
    DocKey::new(
        crate::membership::SYSTEM_TENANT,
        DocKind::Governance,
        "api_keys/revoked",
    )
}

/// The SHA-256 digest a configured `key_sha256` names.
pub(crate) fn digest(key: &ApiKey) -> Option<[u8; 32]> {
    hex::decode(key.key_sha256.strip_prefix("sha256:")?)
        .ok()?
        .try_into()
        .ok()
}

/// Unix seconds of an RFC 3339 time.
pub(crate) fn unix_seconds(at: &str) -> Option<u64> {
    contextos_contract::validation::elapsed_millis("1970-01-01T00:00:00Z", at).map(|ms| ms / 1000)
}

pub(crate) fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The revoked key digests this replica refuses.
#[derive(Debug, Default)]
pub struct Revoked(RwLock<HashSet<[u8; 32]>>);

impl Revoked {
    pub fn contains(&self, digest: &[u8; 32]) -> bool {
        self.0
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(digest)
    }

    fn insert(&self, digest: [u8; 32]) {
        self.0
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(digest);
    }

    fn replace(&self, digests: HashSet<[u8; 32]>) {
        *self.0.write().unwrap_or_else(std::sync::PoisonError::into_inner) = digests;
    }
}

fn entries(body: Option<&Value>) -> Vec<Value> {
    body.and_then(|b| b["revoked"].as_array().cloned()).unwrap_or_default()
}

fn parse_digest(entry: &Value) -> Option<[u8; 32]> {
    hex::decode(entry["key_sha256"].as_str()?.strip_prefix("sha256:")?)
        .ok()?
        .try_into()
        .ok()
}

/// Loads the stored revocations into `revoked`.
pub async fn refresh<S: DocumentStore>(store: &S, revoked: &Revoked) -> Result<(), String> {
    let doc = store.get(&revoked_key()).await.map_err(|e| e.to_string())?;
    let digests = entries(doc.as_ref().map(|d| &d.body))
        .iter()
        .filter_map(parse_digest)
        .collect();
    revoked.replace(digests);
    Ok(())
}

/// Reloads revocations every few seconds while the server runs.
pub async fn run<S, L>(state: Weak<AppState<S, L>>)
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let mut tick = tokio::time::interval(REFRESH);
    loop {
        tick.tick().await;
        let Some(state) = state.upgrade() else { return };
        if let Err(error) = refresh(state.store.as_ref(), state.auth.revoked()).await {
            tracing::warn!(%error, "could not reload API key revocations");
        }
    }
}

/// Adds `entry` to the stored revocations; `false` when it was already there.
async fn store_revocation<S: DocumentStore>(store: &S, entry: &Value) -> Result<bool, String> {
    for _ in 0..16 {
        let current = store.get(&revoked_key()).await.map_err(|e| e.to_string())?;
        let mut list = entries(current.as_ref().map(|d| &d.body));
        if list.iter().any(|e| e["key_sha256"] == entry["key_sha256"]) {
            return Ok(false);
        }
        if list.len() >= MAX_REVOKED {
            return Err(format!(
                "{MAX_REVOKED} keys are revoked already: remove revoked keys from the configuration"
            ));
        }
        list.push(entry.clone());
        let body = json!({"revoked": list});
        let written = match &current {
            Some(doc) => store
                .compare_and_swap(&revoked_key(), doc.revision, &body)
                .await
                .map(|_| ()),
            None => store.create(&revoked_key(), &body).await.map(|_| ()),
        };
        match written {
            Ok(()) => return Ok(true),
            Err(e) if e.is_conflict() => {}
            Err(e) => return Err(e.to_string()),
        }
    }
    Err("the revocation list kept changing".into())
}

fn short(sha: &str) -> String {
    sha.chars().take("sha256:".len() + 12).collect()
}

/// `GET /v1/api-keys`: the configured keys, their status and expiry (`config`).
pub(crate) async fn list<S, L>(State(state): State<Arc<AppState<S, L>>>, headers: HeaderMap) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    authorize(&state, &headers, Some("config"))?;
    let now = now_unix();
    let keys: Vec<Value> = state
        .auth
        .configured()
        .iter()
        .map(|k| {
            let revoked = digest(k).is_some_and(|d| state.auth.revoked().contains(&d));
            let expired = k.expires_at.as_deref().and_then(unix_seconds).is_some_and(|t| t <= now);
            let status = if revoked {
                "revoked"
            } else if expired {
                "expired"
            } else {
                "active"
            };
            let grant = state
                .auth
                .roles()
                .grant(&k.scopes, &k.roles, &k.deployment_roles)
                .unwrap_or_default();
            json!({"key_id": k.key_id, "key_sha256_prefix": short(&k.key_sha256), "tenant_id": k.tenant_id,
                "principal_id": k.principal_id, "scopes": grant.scopes, "roles": k.roles,
                "deployment_roles": k.deployment_roles, "expires_at": k.expires_at, "status": status})
        })
        .collect();
    Ok(axum::Json(json!({"api_keys": keys})).into_response())
}

/// `POST /v1/api-keys/revoke` with `{"key_id"}` or `{"key_sha256"}` (`config`).
pub(crate) async fn revoke<S, L>(State(state): State<Arc<AppState<S, L>>>, headers: HeaderMap, body: Bytes) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let caller = authorize(&state, &headers, Some("config"))?;
    let request = parse_body(&state, &body)?;
    let by_id = request["key_id"].as_str();
    let by_hash = request["key_sha256"].as_str();
    let key = state
        .auth
        .configured()
        .iter()
        .find(|k| match (by_id, by_hash) {
            (Some(id), None) => k.key_id.as_deref() == Some(id),
            (None, Some(hash)) => k.key_sha256 == hash,
            _ => false,
        })
        .cloned()
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "unknown_api_key",
                "Name one configured key by key_id or key_sha256.",
            )
        })?;
    let digest = digest(&key)
        .ok_or_else(|| ApiError::new(StatusCode::CONFLICT, "unknown_api_key", "The key's hash is malformed."))?;
    let now = crate::pack_registry::now(&state);
    let entry = json!({"key_sha256": key.key_sha256, "key_id": key.key_id, "tenant_id": key.tenant_id,
        "principal_id": key.principal_id, "revoked_by": caller.principal_id, "revoked_at": now});
    let added = store_revocation(state.store.as_ref(), &entry)
        .await
        .map_err(|e| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "store_unavailable", e))?;
    state.auth.revoked().insert(digest);
    if added {
        let facts = json!({"key_id": key.key_id, "key_sha256_prefix": short(&key.key_sha256),
            "principal_id": key.principal_id, "revoked_by": caller.principal_id});
        state
            .audit
            .append(&key.tenant_id, "api_key_revoked", facts, &now)
            .await
            .map_err(|e| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "audit_unavailable", e.to_string()))?;
    }
    Ok(axum::Json(json!({"revoked": true, "already_revoked": !added, "key_id": key.key_id})).into_response())
}

/// Startup notes on keys that expired or expire within two weeks.
pub fn expiry_warnings(keys: &[ApiKey]) -> Vec<String> {
    let now = now_unix();
    keys.iter()
        .filter_map(|k| {
            let at = unix_seconds(k.expires_at.as_deref()?)?;
            let name = k.key_id.as_deref().unwrap_or(&k.principal_id);
            if at <= now {
                Some(format!(
                    "API key {name} expired at {}",
                    k.expires_at.as_deref().unwrap_or("")
                ))
            } else if at - now < 14 * 86_400 {
                Some(format!(
                    "API key {name} expires at {}",
                    k.expires_at.as_deref().unwrap_or("")
                ))
            } else {
                None
            }
        })
        .collect()
}
