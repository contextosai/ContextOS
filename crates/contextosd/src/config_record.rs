//! Each configuration a deployment starts with is recorded in every tenant's audit chain.
//!
//! Configuration is a file, reviewed and deployed outside ContextOS, so the signed chain
//! alone could not say which configuration was running when an entry was written. At
//! startup a server compares its configuration's digest with the last one recorded for
//! the deployment. When it differs, it appends `config_loaded` to each tenant's chain
//! with the new and previous digests and, per top-level section, how many settings
//! tightened, loosened or changed. Section counts say that, for example, guards were
//! loosened without exposing another tenant's keys or principals.
//!
//! The record is written before the deployment's current digest is updated, so a crash
//! in between repeats the entry rather than losing it, and replicas starting together
//! with the same new configuration may each record it.

use std::collections::{BTreeMap, BTreeSet};

use contextos_audit::AuditWriter;
use contextos_store::{AppendLog, DocKey, DocKind, DocumentStore};
use serde_json::{Map, Value, json};

use crate::configs::{Running, diff};

/// Where the deployment's last recorded configuration is kept.
fn current_key() -> DocKey {
    DocKey::new(crate::membership::SYSTEM_TENANT, DocKind::Governance, "config/running")
}

/// Changes per top-level section: `{"guards": {"loosens": 1}}`.
fn sections(previous: &Value, next: &Value) -> Value {
    let mut out: BTreeMap<String, BTreeMap<&'static str, u64>> = BTreeMap::new();
    for change in diff(previous, next) {
        let section = change.path.split(['.', '[']).next().unwrap_or_default().to_owned();
        *out.entry(section).or_default().entry(change.effect).or_default() += 1;
    }
    serde_json::to_value(out).unwrap_or(Value::Null)
}

/// Records `running` in each of `tenants`' chains unless it is the configuration last
/// recorded. Returns whether it was recorded.
pub async fn record<S, L>(
    store: &S,
    audit: &AuditWriter<L>,
    running: &Running,
    tenants: &BTreeSet<String>,
    now: &str,
) -> Result<bool, String>
where
    S: DocumentStore,
    L: AppendLog,
{
    let current = store.get(&current_key()).await.map_err(|e| e.to_string())?;
    let previous_digest = current.as_ref().and_then(|c| c.body["digest"].as_str());
    if previous_digest == Some(running.digest.as_str()) {
        return Ok(false);
    }
    let mut entry = Map::new();
    entry.insert("config_digest".into(), json!(running.digest));
    entry.insert("previous_digest".into(), json!(previous_digest));
    if let Some(previous) = current.as_ref().map(|c| &c.body["effective"]).filter(|v| !v.is_null()) {
        entry.insert("sections".into(), sections(previous, &running.effective));
    }
    let warnings = running.findings.iter().filter(|f| f.severity != "info").count();
    entry.insert("warnings".into(), json!(warnings));
    for tenant in tenants {
        audit
            .append(tenant, "config_loaded", Value::Object(entry.clone()), now)
            .await
            .map_err(|e| format!("tenant {tenant}: {e}"))?;
    }
    // Keep the effective configuration for the next comparison when it fits in one
    // document; otherwise the digest alone (the next entry then has no section counts).
    let mut body = json!({"digest": running.digest, "recorded_at": now, "effective": running.effective});
    let written = match &current {
        Some(c) => store
            .compare_and_swap(&current_key(), c.revision, &body)
            .await
            .map(|_| ()),
        None => store.create(&current_key(), &body).await.map(|_| ()),
    };
    let written = match written {
        Err(contextos_store::StoreError::Encoding(_)) => {
            body["effective"] = Value::Null;
            match &current {
                Some(c) => store
                    .compare_and_swap(&current_key(), c.revision, &body)
                    .await
                    .map(|_| ()),
                None => store.create(&current_key(), &body).await.map(|_| ()),
            }
        }
        other => other,
    };
    match written {
        // Another replica recorded a configuration meanwhile; both entries stand.
        Ok(()) => Ok(true),
        Err(e) if e.is_conflict() => Ok(true),
        Err(e) => Err(e.to_string()),
    }
}

/// The tenants the deployment serves: those its packs and API keys name.
pub(crate) fn tenants<S, L>(state: &crate::app::AppState<S, L>) -> BTreeSet<String> {
    let mut tenants: BTreeSet<String> = state.packs.snapshot().values().map(|p| p.tenant_id.clone()).collect();
    let keys = state.running.effective["api_keys"].as_array();
    tenants.extend(
        keys.into_iter()
            .flatten()
            .filter_map(|k| k["tenant_id"].as_str().map(str::to_owned)),
    );
    tenants
}

/// Records the running configuration at startup for every tenant the deployment serves:
/// those its packs and API keys name.
pub async fn record_startup<S, L>(state: &crate::app::AppState<S, L>) -> Result<bool, String>
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let tenants = tenants(state);
    let now = crate::pack_registry::now(state);
    record(state.store.as_ref(), &state.audit, &state.running, &tenants, &now).await
}

#[cfg(test)]
mod tests {
    use contextos_audit::AuditSigner;
    use contextos_store::{MemoryLog, MemoryStore};

    use super::*;

    fn running(digest: &str, effective: Value) -> Running {
        Running {
            source: String::new(),
            digest: digest.into(),
            effective,
            findings: Vec::new(),
        }
    }

    #[tokio::test]
    async fn a_new_configuration_is_recorded_once_per_tenant() {
        let store = MemoryStore::new();
        let audit = AuditWriter::new(MemoryLog::new(), AuditSigner::from_seed("k", [1; 32]));
        let tenants: BTreeSet<String> = ["t_a".to_owned(), "t_b".to_owned()].into();
        let first = running(
            "sha256:1",
            json!({"guards": {"agent_binding": "required"}, "api_keys": []}),
        );
        assert!(
            record(&store, &audit, &first, &tenants, "2026-12-19T00:00:00Z")
                .await
                .unwrap()
        );
        // The same configuration again (a restart, another replica) is not recorded.
        assert!(
            !record(&store, &audit, &first, &tenants, "2026-12-19T00:01:00Z")
                .await
                .unwrap()
        );

        let second = running(
            "sha256:2",
            json!({"guards": {"agent_binding": "observe"}, "api_keys": []}),
        );
        assert!(
            record(&store, &audit, &second, &tenants, "2026-12-19T00:02:00Z")
                .await
                .unwrap()
        );
        let rows = audit.log().range("t_a", 1, 10).await.unwrap();
        assert_eq!(rows.len(), 2);
        let last = &rows[1].body["payload"];
        assert_eq!(last["config_digest"], "sha256:2");
        assert_eq!(last["previous_digest"], "sha256:1");
        assert!(last["sections"]["guards"].is_object(), "{last}");
        assert_eq!(audit.log().range("t_b", 1, 10).await.unwrap().len(), 2);
    }
}
