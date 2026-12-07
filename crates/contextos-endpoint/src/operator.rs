//! What a person does to the endpoint's state: approve an action, authorize a task,
//! revoke either, reconcile a hold. One implementation for `ctx endpoint` acting on
//! a state directory it may write, and for the endpoint service acting for a caller
//! whose role it checked.

use serde_json::json;

use crate::approval::Approval;
use crate::decide::TaskAuthorization;
use crate::ledger::Reconciliation;
use crate::store::{Hold, Store, read_json, safe};

/// Why an operator action was not recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    /// The same grant was already used: grant it again with a later time.
    AlreadyUsed,
    /// It is not acceptable as given (unsigned where a signature is needed, unknown id).
    Invalid(String),
    /// The state could not be read or durably written.
    State(String),
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AlreadyUsed => f.write_str("this exact approval was already used; grant it again"),
            Self::Invalid(m) | Self::State(m) => f.write_str(m),
        }
    }
}

/// Who must sign: everyone once approvers are listed; and, under a managed
/// profile, a caller who also runs agents, so that an agent acting as its user
/// cannot grant itself authority with an unsigned record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signing {
    AsListed,
    Required,
}

fn require_signer(store: &Store, signing: Signing, kid: Option<&String>) -> Result<(), Refused> {
    if signing == Signing::Required && (store.approvers().is_empty() || kid.is_none()) {
        return Err(Refused::Invalid(
            "this user also runs agents: the record must be signed by an approver listed in trust.json".into(),
        ));
    }
    Ok(())
}

/// Records `approval` of one exact action.
pub fn approve(store: &Store, approval: &Approval, signing: Signing) -> Result<(), Refused> {
    if !contextos_contract::canonical::is_sha256_digest(&approval.action_digest) {
        return Err(Refused::Invalid("an approval names an action digest (sha256:…)".into()));
    }
    require_signer(store, signing, approval.kid.as_ref())?;
    if !crate::approver::approval_valid(approval, &store.approvers()) {
        return Err(Refused::Invalid(
            "approvers are listed: the approval must be signed by one".into(),
        ));
    }
    if store.approval_used(approval) {
        return Err(Refused::AlreadyUsed);
    }
    store.approve(approval).map_err(Refused::State)
}

/// Records a task authorization.
pub fn authorize(store: &Store, auth: &TaskAuthorization, signing: Signing) -> Result<(), Refused> {
    // A revoked authorization stays revoked: its signed record sent again is refused.
    if store.revoked(&auth.id) {
        return Err(Refused::Invalid(format!(
            "{} was revoked; grant a new authorization",
            auth.id
        )));
    }
    require_signer(store, signing, auth.kid.as_ref())?;
    if !crate::approver::authorization_valid(auth, &store.approvers()) {
        return Err(Refused::Invalid(
            "approvers are listed: the authorization must be signed by one".into(),
        ));
    }
    store.grant(auth).map_err(Refused::State)
}

/// Revokes a task authorization (`auth_…`), an approval or execution grant (`apr-…`)
/// or the approvals of an action digest; returns every id revoked.
pub fn revoke(store: &Store, id: &str, by: &str, now: u64) -> Result<Vec<String>, Refused> {
    let mut revoked = vec![id.to_string()];
    let auth = store.dir.join("authorizations").join(format!("{}.json", safe(id)));
    if contextos_contract::canonical::is_sha256_digest(id) {
        // The waiting approval of this action, by its own id too.
        let path = store.dir.join("approvals").join(format!("{}.json", safe(id)));
        if let Ok(Some(a)) = read_json::<Approval>(&path) {
            store.revoke(&a.id(), by, now).map_err(Refused::State)?;
            revoked.push(a.id());
        }
        let _ = std::fs::remove_file(&path);
    } else if auth.exists() {
        std::fs::remove_file(&auth).map_err(|e| Refused::State(format!("{id}: {e}")))?;
    } else if !id.starts_with("apr-") {
        return Err(Refused::Invalid(format!(
            "{id}: no task authorization, approval or grant by that id"
        )));
    }
    store.revoke(id, by, now).map_err(Refused::State)?;
    Ok(revoked)
}

/// Releases a hold with what a person found, and records it in the session's
/// journal. The record under `reconciled/` is written before the hold is released;
/// a journal that could not record it is reported, not hidden.
pub fn reconcile(store: &Store, rec: &Reconciliation, signing: Signing, now: u64) -> Result<Hold, Refused> {
    require_signer(store, signing, rec.kid.as_ref())?;
    let held = store
        .holds_checked()
        .map_err(Refused::State)?
        .into_iter()
        .find(|h| h.id == rec.hold)
        .ok_or_else(|| Refused::Invalid(format!("no hold {}", rec.hold)))?;
    store.reconcile(rec).map_err(Refused::Invalid)?;
    store
        .with_session(&held.session_id, now, |_, journal| {
            journal.record(json!({"kind": "reconciled", "hold": held.id, "operation": held.operation,
                "action_digest": held.action_digest, "outcome": rec.outcome, "evidence": rec.evidence,
                "by": rec.by, "kid": rec.kid}));
        })
        .map_err(|e| {
            Refused::State(format!(
                "hold {} was reconciled (record kept under reconciled/) but the session journal could not record it: {e}",
                held.id
            ))
        })?;
    Ok(held)
}
