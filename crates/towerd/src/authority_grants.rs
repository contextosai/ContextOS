//! Grants in Tower's store (see [`crate::authority_service`]).
//!
//! Each grant is one document (`authority_grant/{id}`): the runtime, tenant, run, the
//! actors from the root run's down to the acting run's, the rule and the scope. Its id
//! is derived from those, so the same action type in the same run finds the same grant.
//! A grant gets a new revision (a new window) when it is about to expire, never after it
//! is revoked. Issuing, renewing and revoking are recorded in Tower's signed journal
//! before the grant is used: a document marks whether its current state is journaled,
//! and is journaled again until it is. Refusals are journaled too.
//!
//! Tower also remembers each root run's actor (`authority_run/{digest}`), the first
//! time it grants that run anything, so a delegated run's chain can start from it.

use axum::http::StatusCode;
use contextos_contract::canonical::sha256_canonical;
use contextos_contract::validation::format_unix_micros;
use contextos_store::{AppendLog, DocKey, DocKind, DocumentStore, StoreError};
use serde_json::{Value, json};

use crate::Tower;
use crate::api::ApiError;
use crate::approval_store::now_micros;
use crate::authority_facts;
use crate::authority_service::{AuthorityServiceConfig, decide};
use crate::records::{NAMESPACE, RecordError};

pub const PREFIX: &str = "authority_grant/";

fn grant_key(id: &str) -> DocKey {
    DocKey::new(NAMESPACE, DocKind::Governance, format!("{PREFIX}{id}"))
}

fn run_key(source: &str, tenant: &str, run_id: &str) -> DocKey {
    let digest = sha256_canonical(&json!([source, tenant, run_id])).unwrap_or_default();
    DocKey::new(
        NAMESPACE,
        DocKind::Governance,
        format!("authority_run/{}", &digest[7..39]),
    )
}

fn store_error(e: StoreError) -> ApiError {
    RecordError::from(e).into()
}

fn not_granted(message: String) -> ApiError {
    ApiError::new(StatusCode::FORBIDDEN, "not_granted", message)
}

/// The actors of the runs between the root run and `run`, the root's direct child
/// first and `run`'s own actor last; empty for a root run.
fn delegated_actors(run: &Value) -> Result<Vec<Value>, ApiError> {
    let bad = |m: &str| Err(ApiError::bad(format!("run lineage: {m}")));
    let (run_id, root) = (&run["run_id"], &run["root_run_id"]);
    if run.get("parent_run_id").is_none_or(Value::is_null) {
        return if root == run_id {
            Ok(Vec::new())
        } else {
            bad("a run without a parent is its own root")
        };
    }
    let links = run["ancestry"].as_array().map(Vec::as_slice).unwrap_or_default();
    if links.is_empty() || links.len() > 16 || links[0]["child_run_id"] != *run_id {
        return bad("ancestry must start at this run");
    }
    if links[0]["parent_run_id"] != run["parent_run_id"] || links[0]["subject"] != run["actor"] {
        return bad("ancestry must name this run's parent and actor");
    }
    for pair in links.windows(2) {
        if pair[0]["parent_run_id"] != pair[1]["child_run_id"] {
            return bad("ancestry links must join");
        }
    }
    let top = &links[links.len() - 1];
    if top["parent_run_id"] != *root || links.iter().any(|l| !l["subject"].is_object()) {
        return bad("ancestry must end at the root run and name each run's actor");
    }
    Ok(links.iter().rev().map(|l| l["subject"].clone()).collect())
}

/// Checks the run against the binding the runtime sent with it.
fn check_request(run: &Value, binding: &Value) -> Result<(), ApiError> {
    // The runtime asks before it knows the grants, so the binding names none yet.
    let mut whole = binding.clone();
    whole["authority_refs"] = json!([{"artifact_type": "authority_grant", "artifact_id": "pending", "version": "1",
        "sha256": format!("sha256:{}", "0".repeat(64))}]);
    if !contextos_kernel::authorization::valid_binding(&whole) {
        return Err(ApiError::bad("binding is not a valid action binding"));
    }
    let tenant = &binding["tenant_id"];
    if run["tenant_id"] != *tenant || run["run_id"] != binding["run_id"] || run["actor"] != binding["actor"] {
        return Err(ApiError::bad("the run must match the binding's tenant, run and actor"));
    }
    if run["actor"]["tenant_id"] != *tenant || run["actor"]["principal_type"] == "person" {
        return Err(ApiError::bad(
            "the actor must be a workload or agent of the binding's tenant",
        ));
    }
    if !run["root_run_id"].is_string() {
        return Err(ApiError::bad("root_run_id is required"));
    }
    Ok(())
}

/// The root run's actor: recorded now for a root run, looked up for a delegated one.
async fn root_actor<S: DocumentStore, L: AppendLog>(
    t: &Tower<S, L>,
    source: &str,
    run: &Value,
    delegated: bool,
) -> Result<Value, ApiError> {
    let tenant = run["tenant_id"].as_str().unwrap_or_default();
    let root = run["root_run_id"].as_str().unwrap_or_default();
    let key = run_key(source, tenant, root);
    let store = t.records.store();
    let recorded = if delegated {
        store.get(&key).await.map_err(store_error)?.map(|v| v.body)
    } else {
        let record = json!({"source": source, "tenant": tenant, "run_id": root, "actor": run["actor"]});
        match store.create(&key, &record).await {
            Ok(created) => Some(created.body),
            Err(StoreError::Conflict { .. }) => store.get(&key).await.map_err(store_error)?.map(|v| v.body),
            Err(e) => return Err(store_error(e)),
        }
    };
    let Some(recorded) = recorded else {
        return Err(not_granted(format!(
            "Tower has granted nothing to the root run {root} yet, so it cannot tell whose authority this \
             delegated run carries."
        )));
    };
    if !delegated && recorded["actor"] != run["actor"] {
        return Err(ApiError::bad("this run was first authorized for another actor"));
    }
    Ok(recorded["actor"].clone())
}

/// Journals the grant's current state, if it is not yet, and marks it journaled.
async fn ensure_journaled<S: DocumentStore, L: AppendLog>(
    t: &Tower<S, L>,
    revision: u64,
    doc: &Value,
) -> Result<(), ApiError> {
    if doc["journaled"] == true {
        return Ok(());
    }
    let revoked = doc["status"] == "revoked";
    let leaf = doc["subjects"]
        .as_array()
        .and_then(|s| s.last())
        .map_or(Value::Null, |s| s["principal_id"].clone());
    let mut payload = json!({"grant_id": doc["id"], "revision": doc["revision"], "source": doc["source"],
        "tenant": doc["tenant"], "run_id": doc["run_id"], "root_run_id": doc["root_run_id"], "rule": doc["rule"],
        "subject": leaf, "capability": doc["scope"]["capability_ids"][0], "purpose": doc["scope"]["purpose_ids"][0],
        "delegated_levels": doc["subjects"].as_array().map_or(0, |s| s.len().saturating_sub(1)),
        "expires_at": doc["expires_at"]});
    if revoked {
        payload["revoked_by"] = doc["revoked"]["by"].clone();
        payload["reason"] = doc["revoked"]["reason"].clone();
    }
    let kind = if revoked {
        "authority_grant_revoked"
    } else {
        "authority_granted"
    };
    t.records.note(kind, payload, &format_unix_micros(now_micros())).await?;
    let mut marked = doc.clone();
    marked["journaled"] = json!(true);
    match t
        .records
        .store()
        .compare_and_swap(&grant_key(doc["id"].as_str().unwrap_or_default()), revision, &marked)
        .await
    {
        Ok(_) | Err(StoreError::Conflict { .. }) => Ok(()),
        Err(e) => Err(store_error(e)),
    }
}

/// Journals a refusal and returns it as the answer.
async fn refuse<S: DocumentStore, L: AppendLog>(
    t: &Tower<S, L>,
    source: &str,
    binding: &Value,
    reason: String,
) -> ApiError {
    let payload = json!({"source": source, "tenant": binding["tenant_id"], "run_id": binding["run_id"],
        "actor": binding["actor"]["principal_id"], "capability": binding["capability_id"],
        "purpose": binding["purpose_id"], "reason": reason});
    if let Err(e) = t
        .records
        .note("authority_refused", payload, &format_unix_micros(now_micros()))
        .await
    {
        tracing::warn!(error = %e, "could not journal an authority refusal");
    }
    not_granted(reason)
}

/// The authority facts for one action of `run`: the stored grant for it, issued or
/// renewed when needed, or a refusal.
pub async fn authorize<S, L>(
    t: &Tower<S, L>,
    config: &AuthorityServiceConfig,
    source: &str,
    run: &Value,
    binding: &Value,
) -> Result<Value, ApiError>
where
    S: DocumentStore,
    L: AppendLog,
{
    check_request(run, binding)?;
    let below = delegated_actors(run)?;
    let root = root_actor(t, source, run, !below.is_empty()).await?;
    let user = run.get("user").filter(|u| u["user_id"].is_string());
    let (rule, mut scope) = match decide(config, source, &root, user, binding, below.len()) {
        Ok(found) => found,
        Err(refusal) => return Err(refuse(t, source, binding, refusal.0).await),
    };
    scope["root_run_id"] = run["root_run_id"].clone();
    let subjects: Vec<Value> = std::iter::once(root).chain(below).collect();
    let tenant = binding["tenant_id"].as_str().unwrap_or_default();
    let identity = json!({"source": source, "tenant": tenant, "root_run_id": run["root_run_id"],
        "run_id": run["run_id"], "subjects": subjects, "rule": rule.id, "depth": rule.delegation_depth, "scope": scope,
        "user": user.map(|u| &u["user_id"])});
    let digest = sha256_canonical(&identity).map_err(|_| ApiError::bad("the request is not canonical JSON"))?;
    let id = format!("agr_{}", &digest[7..39]);
    let key = grant_key(&id);
    let now = now_micros();
    let lifetime = i64::try_from(config.grant_seconds(rule)).unwrap_or(3_600) * 1_000_000;
    let skew = i64::try_from(config.clock_skew_seconds).unwrap_or(0) * 1_000_000;
    let vouch = i64::try_from(config.observation_seconds).unwrap_or(0) * 1_000_000;
    let window = |revision: u64| {
        json!({"revision": revision, "issued_at": format_unix_micros(now), "not_before": format_unix_micros(now - skew),
            "expires_at": format_unix_micros(now + lifetime), "expires_us": now + lifetime, "journaled": false})
    };
    let store = t.records.store();
    let (mut revision, mut doc) = if let Some(found) = store.get(&key).await.map_err(store_error)? {
        (found.revision, found.body)
    } else {
        let mut doc = json!({"id": id, "source": source, "tenant": tenant, "rule": rule.id,
            "root_run_id": run["root_run_id"], "run_id": run["run_id"], "subjects": subjects,
            "delegation_depth": rule.delegation_depth, "scope": scope, "status": "active", "revoked": null});
        merge(&mut doc, &window(1));
        match store.create(&key, &doc).await {
            Ok(created) => (created.revision, created.body),
            Err(StoreError::Conflict { .. }) => grant(t, &id).await?.ok_or_else(|| ApiError::not_found("grant"))?,
            Err(e) => return Err(store_error(e)),
        }
    };
    if doc["source"] != source {
        return Err(ApiError::forbidden("This grant belongs to another runtime."));
    }
    // About to lapse: a new revision with a new window, unless it was revoked.
    if doc["status"] == "active" && doc["expires_us"].as_i64().unwrap_or(0) - now < vouch {
        let mut renewed = doc.clone();
        merge(&mut renewed, &window(doc["revision"].as_u64().unwrap_or(1) + 1));
        match store.compare_and_swap(&key, revision, &renewed).await {
            Ok(written) => (revision, doc) = (written.revision, written.body),
            // Another request renewed or revoked it first: answer from that.
            Err(StoreError::Conflict { .. }) => {
                (revision, doc) = grant(t, &id).await?.ok_or_else(|| ApiError::not_found("grant"))?;
            }
            Err(e) => return Err(store_error(e)),
        }
    }
    ensure_journaled(t, revision, &doc).await?;
    let facts = authority_facts::facts(config, &doc, run, now);
    let problems = authority_facts::kernel_check(binding, &facts, run, &format_unix_micros(now));
    if !problems.is_empty() {
        tracing::error!(grant = %id, ?problems, "authority facts do not verify");
        return Err(ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "facts_invalid",
            format!("The authority facts do not verify: {}.", problems.join(", ")),
        ));
    }
    Ok(facts)
}

fn merge(doc: &mut Value, fields: &Value) {
    for (k, v) in fields.as_object().into_iter().flatten() {
        doc[k] = v.clone();
    }
}

/// A stored grant.
pub async fn grant<S: DocumentStore, L: AppendLog>(
    t: &Tower<S, L>,
    id: &str,
) -> Result<Option<(u64, Value)>, ApiError> {
    Ok(t.records
        .store()
        .get(&grant_key(id))
        .await
        .map_err(store_error)?
        .map(|v| (v.revision, v.body)))
}

/// Revokes a grant: every later answer for it says `revoked`, so the kernel refuses
/// each action under it (`grant_revoked`). Revocation is final.
pub async fn revoke<S: DocumentStore, L: AppendLog>(
    t: &Tower<S, L>,
    id: &str,
    by: &str,
    reason: &str,
) -> Result<Value, ApiError> {
    let (revision, doc) = grant(t, id).await?.ok_or_else(|| ApiError::not_found("grant"))?;
    if doc["status"] == "revoked" {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "conflict",
            "The grant is already revoked.",
        ));
    }
    let mut revoked = doc;
    revoked["status"] = json!("revoked");
    revoked["journaled"] = json!(false);
    revoked["revoked"] = json!({"by": by, "reason": reason, "at": format_unix_micros(now_micros())});
    let written = t
        .records
        .store()
        .compare_and_swap(&grant_key(id), revision, &revoked)
        .await
        .map_err(|e| match e {
            StoreError::Conflict { .. } => ApiError::new(StatusCode::CONFLICT, "conflict", "The grant changed; retry."),
            other => store_error(other),
        })?;
    ensure_journaled(t, written.revision, &written.body).await?;
    Ok(written.body)
}

/// Up to `limit` grant ids after `cursor` (a grant id), in id order, and whether more
/// may follow.
pub async fn page<S: DocumentStore, L: AppendLog>(
    t: &Tower<S, L>,
    cursor: Option<&str>,
    limit: usize,
) -> Result<(Vec<String>, bool), ApiError> {
    let after = cursor.map_or_else(|| PREFIX.to_owned(), |c| format!("{PREFIX}{c}"));
    let ids = t
        .records
        .store()
        .list(NAMESPACE, DocKind::Governance, Some(&after), limit)
        .await
        .map_err(|e| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "store_unavailable", e.to_string()))?;
    let full = ids.len() == limit;
    let grants: Vec<String> = ids
        .into_iter()
        .take_while(|id| id.starts_with(PREFIX))
        .map(|id| id[PREFIX.len()..].to_owned())
        .collect();
    let more = full && grants.len() == limit;
    Ok((grants, more))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(child: &str, parent: &str, actor: &str) -> Value {
        json!({"child_run_id": child, "parent_run_id": parent, "subject": {"principal_id": actor}})
    }

    #[test]
    fn lineage_is_read_from_the_root_down_and_checked() {
        let root = json!({"run_id": "r0", "root_run_id": "r0", "actor": {"principal_id": "a0"}});
        assert_eq!(delegated_actors(&root).unwrap(), Vec::<Value>::new());
        let mut child = json!({"run_id": "r2", "root_run_id": "r0", "parent_run_id": "r1",
            "actor": {"principal_id": "a2"}, "ancestry": [link("r2", "r1", "a2"), link("r1", "r0", "a1")]});
        let actors: Vec<Value> = delegated_actors(&child)
            .unwrap()
            .iter()
            .map(|a| a["principal_id"].clone())
            .collect();
        assert_eq!(actors, vec![json!("a1"), json!("a2")]);
        child["ancestry"][1]["parent_run_id"] = json!("elsewhere");
        assert!(delegated_actors(&child).is_err());
        child["ancestry"] = json!([link("r2", "r1", "a2"), link("rX", "r0", "a1")]);
        assert!(delegated_actors(&child).is_err());
        let orphan = json!({"run_id": "r2", "root_run_id": "r0", "actor": {}});
        assert!(delegated_actors(&orphan).is_err());
    }
}
