//! `ctx endpoint authorize|revoke|approve|holds|recover|reconcile|pause|resume`: what a person
//! does to the endpoint's state.
//!
//! With the endpoint service running, each goes through it: the service owns the
//! state under a managed profile, and checks the caller's role (and, for a user who
//! also runs agents, an approver's signature). Without one, they act on the state
//! directory directly, as before the service existed.

use contextos_endpoint::approval::Review;
use contextos_endpoint::decide::TaskAuthorization;
use contextos_endpoint::engine::{fresh_id, now};
use contextos_endpoint::ledger::Reconciliation;
use contextos_endpoint::observation::OpKind;
use contextos_endpoint::operator::{self, Refused, Signing};
use contextos_endpoint::service::client::{self, CallError, socket_path};
use contextos_endpoint::service::wire::{Request, Verb};
use contextos_endpoint::store::{Approval, Hold, Store};
use serde_json::{Value, json};

use crate::Failure;
use crate::endpoint::{cwd, duration, endpoint, state_dir, user};
use crate::endpoint_args::{EndpointCommand, Reconciled};
use crate::endpoint_service::ipc_timeout;

/// The service's answer to `verb`; `None` when no service answered, so the caller
/// acts on the state directly. A refusal is final.
fn ask(verb: Verb, body: Value) -> Result<Option<Value>, Failure> {
    let socket = socket_path(&state_dir());
    match client::call(&socket, &Request::new(verb, body, now()), ipc_timeout()) {
        Ok(answer) => Ok(Some(answer)),
        Err(CallError::Refused(r)) => Err(Failure::Rejected(
            json!({"refused_by": "endpoint service", "code": r.code, "reason": r.message}),
        )),
        Err(_) => Ok(None),
    }
}

fn direct(r: Refused) -> Failure {
    Failure::Usage(r.to_string())
}

/// Runs the operator commands; gives any other command back.
pub(crate) fn run(command: EndpointCommand, store: &Store) -> Result<Result<Value, Failure>, Box<EndpointCommand>> {
    Ok(match command {
        EndpointCommand::Authorize {
            task,
            environments,
            operations,
            repo,
            duration: d,
            signer,
        } => (|| {
            let operations: Vec<OpKind> = operations
                .iter()
                .map(|o| serde_json::from_value(json!(o)).map_err(|_| Failure::Usage(format!("unknown operation {o}"))))
                .collect::<Result<_, _>>()?;
            let repo_dir = cwd(repo.as_ref())?;
            let repository = contextos_endpoint::paths::repository_root(&repo_dir).unwrap_or(repo_dir);
            let mut auth = TaskAuthorization {
                id: fresh_id("auth"),
                task,
                repository: Some(repository.to_string_lossy().into_owned()),
                environments,
                operations,
                granted_by: user(),
                granted_at: now(),
                expires_at: now() + duration(&d)?,
                kid: None,
                signature: None,
            };
            if let Some((kid, key)) = crate::endpoint_approver::signing_key(store, &signer)? {
                contextos_endpoint::approver::sign_authorization(&mut auth, &kid, &key).map_err(Failure::Usage)?;
            }
            let body = serde_json::to_value(&auth).map_err(|e| Failure::Usage(e.to_string()))?;
            if ask(Verb::Authorize, body)?.is_none() {
                operator::authorize(store, &auth, Signing::AsListed).map_err(direct)?;
            }
            Ok(json!({"authorization": auth}))
        })(),
        EndpointCommand::Revoke { id } => (|| {
            if let Some(answer) = ask(Verb::Revoke, json!({"id": id}))? {
                return Ok(answer);
            }
            let revoked = operator::revoke(store, &id, &user(), now()).map_err(direct)?;
            Ok(json!({"revoked": revoked}))
        })(),
        EndpointCommand::Approve {
            digest,
            duration: d,
            note,
            any_session,
            session,
            signer,
        } => approve(store, digest, &d, note, any_session, session.as_deref(), &signer),
        EndpointCommand::Holds => (|| {
            if let Some(answer) = ask(Verb::Holds, Value::Null)? {
                return Ok(answer);
            }
            endpoint().migrate_legacy().map_err(Failure::Usage)?;
            let recovered = store.recover(now()).map_err(Failure::Usage)?;
            Ok(json!({"holds": store.holds(), "operations": store.operations(), "recovered": recovered}))
        })(),
        EndpointCommand::Pause {
            minutes,
            reason,
            signer,
        } => (|| {
            use contextos_endpoint::pause;
            let mut signed = None;
            if let Some((kid, key)) = crate::endpoint_approver::signing_key(store, &signer)? {
                // Whoever records it checks it against the policy in force there.
                let at = now();
                let mut p = pause::Pause {
                    at,
                    until: at + u64::from(minutes) * 60,
                    reason: reason.trim().to_owned(),
                    by: user(),
                    kid: None,
                    signature: None,
                };
                p.sign(&kid, &key).map_err(Failure::Usage)?;
                signed = Some(p);
            }
            let request = json!({"minutes": minutes, "reason": reason, "signed": signed});
            if let Some(answer) = ask(Verb::Pause, request)? {
                return Ok(answer);
            }
            let policy = &endpoint().policy;
            let proposed = pause::propose(policy, minutes, &reason, &user(), now()).map_err(Failure::Usage)?;
            let pause = signed.unwrap_or(proposed);
            pause::record(&store.dir, policy, &pause, now()).map_err(Failure::Usage)?;
            Ok(json!({"paused": pause}))
        })(),
        EndpointCommand::Resume => (|| {
            if let Some(answer) = ask(Verb::Resume, Value::Null)? {
                return Ok(answer);
            }
            contextos_endpoint::pause::end(&store.dir, &endpoint().policy, now())
                .map(|ended| json!({"resumed": ended}))
                .map_err(Failure::Usage)
        })(),
        EndpointCommand::Recover => (|| {
            if let Some(answer) = ask(Verb::Sweep, Value::Null)? {
                return Ok(answer);
            }
            endpoint().migrate_legacy().map_err(Failure::Usage)?;
            let recovered = store.recover(now()).map_err(Failure::Usage)?;
            Ok(json!({"recovered": recovered, "operations": store.operations()}))
        })(),
        EndpointCommand::Reconcile {
            hold,
            outcome,
            evidence,
            signer,
        } => (|| {
            let holds: Vec<Hold> = match ask(Verb::Holds, Value::Null)? {
                Some(answer) => serde_json::from_value(answer["holds"].clone()).unwrap_or_default(),
                None => store.holds_checked().map_err(Failure::Usage)?,
            };
            let held = holds
                .into_iter()
                .find(|h| h.id == hold)
                .ok_or_else(|| Failure::Usage(format!("no hold {hold}")))?;
            let mut rec = Reconciliation {
                hold: held.id.clone(),
                operation: held.operation.clone(),
                action_digest: held.action_digest.clone(),
                outcome: match outcome {
                    Reconciled::Applied => "applied",
                    Reconciled::NotApplied => "not_applied",
                }
                .into(),
                evidence,
                by: user(),
                at: now(),
                kid: None,
                signature: None,
            };
            if let Some((kid, key)) = crate::endpoint_approver::signing_key(store, &signer)? {
                contextos_endpoint::approver::sign_reconciliation(&mut rec, &kid, &key).map_err(Failure::Usage)?;
            }
            let body = serde_json::to_value(&rec).map_err(|e| Failure::Usage(e.to_string()))?;
            if let Some(answer) = ask(Verb::Reconcile, body)? {
                return Ok(answer);
            }
            operator::reconcile(store, &rec, Signing::AsListed, now()).map_err(direct)?;
            Ok(json!({"reconciled": held.id, "outcome": rec.outcome, "signed": rec.kid.is_some()}))
        })(),
        other => return Err(Box::new(other)),
    })
}

fn approve(
    store: &Store,
    digest: String,
    d: &str,
    note: String,
    any_session: bool,
    session: Option<&str>,
    signer: &crate::endpoint_args::Signer,
) -> Result<Value, Failure> {
    if !contextos_contract::canonical::is_sha256_digest(&digest) {
        return Err(Failure::Usage(
            "approve takes an action digest (sha256:…) from `ctx endpoint check` or the journal".into(),
        ));
    }
    // What the person reviewed: the approval covers those obligations, for the
    // session that asked, and nothing that arises later.
    let mut reviews: Vec<Review> = match ask(Verb::Reviews, json!({"digest": digest}))? {
        Some(answer) => serde_json::from_value(answer["reviews"].clone()).unwrap_or_default(),
        None => store.reviews(&digest),
    };
    if let Some(session) = session {
        reviews.retain(|r| r.session_id == session);
    }
    if reviews.len() > 1 {
        let sessions: Vec<&str> = reviews.iter().map(|r| r.session_id.as_str()).collect();
        return Err(Failure::Usage(format!(
            "several sessions asked about this action ({}); name one with --session",
            sessions.join(", ")
        )));
    }
    let review = reviews.pop();
    if let Some(r) = &review {
        // Shown before the passphrase is asked for: what this approval covers.
        eprintln!("approving {} in session {}: {}", r.tool, r.session_id, r.summary);
        for o in &r.obligations {
            eprintln!("  covers {}: {}", o.code, o.detail);
        }
    }
    let mut approval = Approval {
        action_digest: digest,
        granted_by: user(),
        granted_at: now(),
        expires_at: now() + duration(d)?,
        note,
        session_id: review.as_ref().filter(|_| !any_session).map(|r| r.session_id.clone()),
        covers: review
            .as_ref()
            .map(|r| r.obligations.iter().map(|o| o.id.clone()).collect()),
        kid: None,
        signature: None,
    };
    let signing = crate::endpoint_approver::signing_key(store, signer)?;
    // The same grant made again within a second would match the one already used; a
    // later grant time makes it a new one.
    for _ in 0..64 {
        if let Some((kid, key)) = &signing {
            contextos_endpoint::approver::sign_approval(&mut approval, kid, key).map_err(Failure::Usage)?;
        }
        let body = serde_json::to_value(&approval).map_err(|e| Failure::Usage(e.to_string()))?;
        let recorded = match ask(Verb::Approve, body) {
            Ok(Some(_)) => Ok(()),
            Ok(None) => operator::approve(store, &approval, Signing::AsListed),
            Err(Failure::Rejected(v)) if v["code"] == "already_used" => Err(Refused::AlreadyUsed),
            Err(e) => return Err(e),
        };
        match recorded {
            Ok(()) => {
                return Ok(json!({"approval": approval, "id": approval.id(), "reviewed": review,
                    "note": "single use: it covers this exact action once, and only the obligations reviewed"}));
            }
            Err(Refused::AlreadyUsed) => {
                approval.granted_at += 1;
                approval.expires_at += 1;
            }
            Err(e) => return Err(direct(e)),
        }
    }
    Err(Failure::Usage("could not record a new approval of this action".into()))
}
