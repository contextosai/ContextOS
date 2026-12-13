//! A policy is activated by an independent administrator, never by the first
//! replica to start. An absent document is legacy mode. Before the first guarded
//! write we materialize revision one so even the first activation can fence it.
use super::ReleaseEvaluationPolicy;
use crate::{Gateway, GatewayError};
use contextos_contract::canonical::{is_sha256_digest, sha256_canonical};
use contextos_store::{AppendLog, DocKey, DocKind, DocumentStore, StoreError, Versioned};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;

pub const MISMATCH: &str = "release_policy_mismatch";

fn key(tenant: &str) -> DocKey {
    DocKey::new(tenant, DocKind::ReleasePolicy, "active")
}

impl ReleaseEvaluationPolicy {
    /// Suite signing is deployment-wide even when no local signer serves this tenant.
    fn fingerprint(&self, tenant: &str) -> Result<String, StoreError> {
        let signed: BTreeSet<_> = self.signers.iter().map(|s| &s.suite_id).collect();
        let mut local = self.clone();
        local.signers.retain(|s| s.tenant_id == tenant);
        if let Some(w) = &mut local.workload {
            w.verifiers.retain(|v| v.tenant_id == tenant);
            w.quarantine_reviewers.retain(|id, _| id == tenant);
            w.tower_recovery.retain(|id, _| id == tenant);
        }
        sha256_canonical(&json!(["contextos.release-policy.v1", tenant, signed, local]))
            .map_err(|_| StoreError::Integrity)
    }
}

#[derive(Debug, Serialize)]
pub struct PolicyStatus {
    pub version: u64,
    pub local_sha256: Option<String>,
    pub active_sha256: Option<String>,
    pub state: &'static str,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Activation {
    pub expected_version: u64,
    pub policy_sha256: String,
    pub reason: String,
}

#[derive(Debug, thiserror::Error)]
pub enum ActivationError {
    #[error("The requested policy does not match a configured policy on this replica or the reason is invalid.")]
    Invalid,
    #[error("The active policy changed or this policy is already active.")]
    Conflict,
    #[error(transparent)]
    Unavailable(#[from] GatewayError),
}

fn status(doc: Option<&Versioned>, local: Option<String>) -> Result<PolicyStatus, StoreError> {
    let (version, active) = match doc {
        None => (0, None),
        Some(d) if d.revision == 1 && d.body == json!({"version":0}) => (0, None),
        Some(d) => {
            let digest = d.body["policy_sha256"]
                .as_str()
                .filter(|s| is_sha256_digest(s))
                .ok_or(StoreError::Integrity)?;
            if d.revision < 2 || d.body["version"].as_u64() != Some(d.revision - 1) {
                return Err(StoreError::Integrity);
            }
            (d.revision - 1, Some(digest.to_owned()))
        }
    };
    let state = if active.is_none() {
        "unmanaged"
    } else if active == local {
        "matched"
    } else {
        "mismatch"
    };
    Ok(PolicyStatus {
        version,
        active_sha256: active,
        local_sha256: local,
        state,
    })
}

impl<S: DocumentStore + 'static, L: AppendLog + 'static> Gateway<S, L> {
    fn local_policy(&self, tenant: &str) -> Result<Option<String>, StoreError> {
        self.release_evaluations
            .as_ref()
            .map(|p| p.fingerprint(tenant))
            .transpose()
    }

    pub async fn release_policy_status(&self, tenant: &str) -> Result<PolicyStatus, StoreError> {
        let doc = self.store.get(&key(tenant)).await?;
        status(doc.as_ref(), self.local_policy(tenant)?)
    }

    pub async fn policy_matches(&self, tenant: &str) -> Result<bool, StoreError> {
        let Some(doc) = self.store.get(&key(tenant)).await? else {
            return Ok(true);
        };
        Ok(status(Some(&doc), self.local_policy(tenant)?)?.state != "mismatch")
    }

    async fn anchor(&self, key: &DocKey) -> Result<Versioned, StoreError> {
        if let Some(doc) = self.store.get(key).await? {
            return Ok(doc);
        }
        match self.store.create(key, &json!({"version":0})).await {
            Err(e) if e.is_conflict() => self.store.get(key).await?.ok_or(StoreError::Integrity),
            result => result,
        }
    }

    pub(super) async fn policy_guard(&self, tenant: &str) -> Result<(DocKey, u64), StoreError> {
        let key = key(tenant);
        let doc = self.anchor(&key).await?;
        if status(Some(&doc), self.local_policy(tenant)?)?.state == "mismatch" {
            return Err(StoreError::Conflict {
                expected: None,
                actual: Some(doc.revision),
            });
        }
        Ok((key, doc.revision))
    }

    pub(super) async fn workload_guard(&self, tenant: &str) -> Result<(DocKey, u64), super::renewal::RenewalError> {
        self.policy_guard(tenant).await.map_err(|e| {
            if e.is_conflict() {
                super::renewal::RenewalError::Refused(MISMATCH)
            } else {
                e.into()
            }
        })
    }

    /// A rollback must be another explicit, version-checked activation. A failed
    /// audit append before the CAS never changes authority. The durable row links
    /// the authorization even if confirmation delivery fails after commit.
    pub async fn activate_release_policy(
        &self,
        tenant: &str,
        by: &str,
        request: Activation,
    ) -> Result<Value, ActivationError> {
        use ActivationError::{Conflict, Invalid};
        let local = self.local_policy(tenant).map_err(GatewayError::from)?;
        if local.as_ref() != Some(&request.policy_sha256)
            || request.reason.trim().is_empty()
            || request.reason.len() > 512
            || by.trim().is_empty()
        {
            return Err(Invalid);
        }
        let key = key(tenant);
        let doc = self.anchor(&key).await.map_err(GatewayError::from)?;
        let before = status(Some(&doc), local).map_err(GatewayError::from)?;
        if request.expected_version != before.version || before.state == "matched" {
            return Err(Conflict);
        }
        let now = self.now();
        let mut body = json!({"version":doc.revision,"previous_sha256":before.active_sha256,
            "policy_sha256":request.policy_sha256,"by":by,"reason":request.reason,"activated_at":now});
        let auth = self
            .audit
            .append(tenant, "release_policy_authorized", body.clone(), &now)
            .await
            .map_err(GatewayError::from)?;
        body["authorization_sequence"] = json!(auth.sequence);
        match self.store.compare_and_swap(&key, doc.revision, &body).await {
            Err(e) if e.is_conflict() => return Err(Conflict),
            Err(e) => return Err(GatewayError::from(e).into()),
            Ok(_) => (),
        }
        if let Err(error) = self
            .audit
            .append(tenant, "release_policy_activated", body.clone(), &self.now())
            .await
        {
            tracing::warn!(?error, "policy active, confirmation unavailable");
            body["confirmation_pending"] = json!(true);
        }
        Ok(body)
    }
}
