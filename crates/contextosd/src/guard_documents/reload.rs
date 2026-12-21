//! Every replica applies each tenant's active and staged guard documents to its
//! gateway: at startup before serving, after each change it writes itself, and every
//! `guard_reload_secs` for changes other replicas wrote.

use std::sync::{Arc, Weak};
use std::time::Duration;

use contextos_gateway::guard_documents::{GuardSet, GuardVersion, Staging, TenantGuards};
use contextos_store::{AppendLog, DocumentStore};
use serde_json::{Value, json};

use super::store::{head_body, head_key, version_key};
use crate::app::AppState;

/// Loads one version as the gateway applies it; the inner `Err` says why it is refused.
async fn version<S, L>(
    state: &AppState<S, L>,
    tenant_id: &str,
    pointer: &Value,
) -> Result<Result<(GuardVersion, GuardSet), String>, String>
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let n = pointer["version"].as_u64().unwrap_or(0);
    let Some(doc) = state
        .store
        .get(&version_key(tenant_id, n))
        .await
        .map_err(|e| e.to_string())?
    else {
        return Ok(Err(format!("version {n} is missing")));
    };
    let body = &doc.body;
    let digest = body["digest"].as_str().unwrap_or_default();
    if body["status"] != "approved"
        || pointer["digest"] != digest
        || super::digest(tenant_id, &body["guards"]) != digest
    {
        return Ok(Err(format!("version {n} is not the approved content its head names")));
    }
    let gateway = state.gateway.as_ref().ok_or("dispatch is disabled")?;
    Ok(state
        .guard_documents
        .baseline
        .check(&body["guards"], |id| gateway.manifest(id).is_some())
        .map(|merged| {
            (
                GuardVersion {
                    version: n,
                    digest: digest.to_owned(),
                },
                merged.guard_set(),
            )
        })
        .map_err(|e| format!("version {n}: {e}")))
}

async fn tenant_guards<S, L>(state: &AppState<S, L>, tenant_id: &str, head: &Value) -> Result<TenantGuards, String>
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let mut out = TenantGuards::default();
    if !head["active"].is_null() {
        match version(state, tenant_id, &head["active"]).await? {
            Ok((v, set)) => out.active = Some((v, Arc::new(set))),
            Err(reason) => {
                // Fail closed: the tenant's calls are refused until a valid version is
                // activated or rolled back to.
                tracing::error!(tenant_id, %reason, "guard document refused; the tenant's calls are refused");
                out.invalid = Some(reason);
                return Ok(out);
            }
        }
    }
    let staged = &head["staged"];
    if !staged.is_null() {
        match version(state, tenant_id, staged).await? {
            Ok((v, set)) => {
                out.staged = Some(Staging {
                    version: v,
                    guards: Arc::new(set),
                    percent: u8::try_from(staged["percent"].as_u64().unwrap_or(0).min(100)).unwrap_or(0),
                    agents: staged["agents"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|a| a.as_str().map(str::to_owned))
                        .collect(),
                    shadow: staged["shadow"].as_bool().unwrap_or(false),
                });
            }
            // A staged version never widens what the active one decides: without it the
            // cohort stays on the approved active guards.
            Err(reason) => tracing::error!(tenant_id, %reason, "staged guard document refused; not staged"),
        }
    }
    Ok(out)
}

/// Applies `tenant_id`'s guard documents when its head changed since this replica
/// last applied it. Returns whether it changed; `Err` when the store is unreachable
/// (what was applied stays).
pub async fn load_tenant<S, L>(state: &AppState<S, L>, tenant_id: &str) -> Result<bool, String>
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let Some(gateway) = state.gateway.as_ref() else {
        return Ok(false);
    };
    let head = state.store.get(&head_key(tenant_id)).await.map_err(|e| e.to_string())?;
    let head = head_body(head.as_ref());
    let fingerprint = json!([head["active"], head["staged"]]).to_string();
    if state.guard_documents.loaded(tenant_id).as_deref() == Some(fingerprint.as_str()) {
        return Ok(false);
    }
    let guards = if head["active"].is_null() && head["staged"].is_null() {
        None
    } else {
        Some(tenant_guards(state, tenant_id, &head).await?)
    };
    gateway.guard_documents().set(tenant_id, guards);
    state.guard_documents.mark(tenant_id, fingerprint);
    tracing::info!(
        tenant_id,
        active = %head["active"]["version"],
        staged = %head["staged"]["version"],
        "guard documents applied"
    );
    Ok(true)
}

/// Applies every served tenant's guard documents; returns how many changed.
///
/// # Errors
/// The first tenant whose documents could not be read (the others are applied).
pub async fn refresh<S, L>(state: &AppState<S, L>) -> Result<usize, String>
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let (mut changed, mut failed) = (0, None);
    for tenant in crate::config_record::tenants(state) {
        match load_tenant(state, &tenant).await {
            Ok(true) => changed += 1,
            Ok(false) => {}
            // One unreadable tenant does not hold back the others.
            Err(e) => failed = failed.or(Some(format!("tenant {tenant}: {e}"))),
        }
    }
    failed.map_or(Ok(changed), Err)
}

/// Polls for other replicas' changes until the server stops.
pub async fn run<S, L>(state: Weak<AppState<S, L>>, every: Duration)
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    loop {
        tokio::time::sleep(every).await;
        let Some(state) = state.upgrade() else {
            return;
        };
        if let Err(error) = refresh(&state).await {
            tracing::warn!(%error, "guard documents not refreshed; the last applied stay in effect");
        }
    }
}
