//! Execution grants and obligations at dispatch (the alpha.26 review's P0 findings
//! 1 and 2): a ticket never extends an approval, a grant authorizes one dispatch of
//! one action in one session, and an approval satisfies only the obligations it was
//! granted against. Each refusal has an allowed counterpart.

use serde_json::{Value, json};

use crate::engine::now;
use crate::engine::tests::{Harness, POLICY};
use crate::executor::{Outcome, Ticket};
use crate::fleet::DeviceKey;
use crate::ledger::Reconciliation;
use crate::store::{Approval, Hold, Store, read_json, write_json};

const ROUTED: &str = "[executor]\nroute = \"shell\"\n[roots]\npermitted = [\"{repo}\"]\n";

fn routed() -> String {
    format!("{ROUTED}{POLICY}")
}

pub(crate) fn digest(h: &Harness, command: &str) -> String {
    crate::observation::action_digest("Bash", &json!({"command": command}), &h.repo.to_string_lossy())
}

/// The hook's answer to `command` proposed as call `id` of `session` at `at`.
pub(crate) fn answer(h: &Harness, command: &str, session: &str, id: &str, at: u64) -> Value {
    let mut event = h.event("PreToolUse", "Bash", json!({"command": command}), id);
    event["session_id"] = json!(session);
    let answer = crate::hook::claude_code(&h.endpoint(), &event, at);
    serde_json::from_str(&answer.stdout).unwrap_or(Value::Null)
}

pub(crate) fn reason(out: &Value) -> String {
    out["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap_or_default()
        .to_string()
}

/// Proposes `command` and returns the issued ticket's id and content.
fn propose(h: &Harness, command: &str, session: &str, id: &str) -> (String, Ticket) {
    let out = answer(h, command, session, id, now());
    let rewritten = out["hookSpecificOutput"]["updatedInput"]["command"]
        .as_str()
        .unwrap_or_else(|| panic!("not routed: {out}"))
        .to_string();
    let tid = rewritten.rsplit(' ').next().unwrap().to_string();
    let ticket = read_json(&ticket_path(h, &tid)).unwrap().unwrap();
    (tid, ticket)
}

fn ticket_path(h: &Harness, id: &str) -> std::path::PathBuf {
    h.state.join("tickets").join(format!("{id}.json"))
}

pub(crate) fn approve(h: &Harness, digest: &str, expires_at: u64, session: Option<&str>) -> Approval {
    let approval = Approval {
        action_digest: digest.into(),
        granted_by: "dev".into(),
        granted_at: now(),
        expires_at,
        // A new grant each time: an identical one counts as already used.
        note: format!("{:?}", std::time::SystemTime::now()),
        session_id: session.map(String::from),
        ..Approval::default()
    };
    Store::new(h.state.clone()).approve(&approval).unwrap();
    approval
}

fn refused(outcome: &Outcome, containing: &str) -> bool {
    matches!(outcome, Outcome::Refused { reason } if reason.contains(containing))
}

/// A command that writes outside the roots: it needs review, and runs offline.
fn outside(h: &Harness, name: &str) -> (String, std::path::PathBuf) {
    let path = h.home.join(name);
    (format!("echo x >> '{}'", path.display()), path)
}

#[test]
fn a_ticket_does_not_outlive_its_approval() {
    let h = Harness::new("grant-expiry", ROUTED);
    let (command, path) = outside(&h, "expiry.txt");
    let t0 = now();
    approve(&h, &digest(&h, &command), t0 + 10, None);
    let (id, ticket) = propose(&h, &command, "s1", "a");
    let grant = ticket.grant.as_ref().expect("the ticket carries the grant");
    assert_eq!(grant.expires_at, t0 + 10, "never longer than the approval");
    assert!(
        ticket.expires_at > grant.expires_at,
        "the ticket alone would last longer"
    );
    // At the approval's expiry, and after it, the ticket is refused.
    let executed = h.endpoint().execute(&id, t0 + 10);
    assert!(refused(&executed.outcome, "expired"), "{:?}", executed.outcome);
    assert!(!path.exists());

    // One second before expiry it runs.
    approve(&h, &digest(&h, &command), t0 + 10, None);
    let (id, _) = propose(&h, &command, "s1", "b");
    assert_eq!(
        h.endpoint().execute(&id, t0 + 9).outcome,
        Outcome::Completed { code: 0 }
    );
    assert!(path.exists());
}

#[test]
fn a_revoked_approval_authorizes_no_new_dispatch() {
    let h = Harness::new("grant-revoked", ROUTED);
    let (command, path) = outside(&h, "revoked.txt");
    approve(&h, &digest(&h, &command), now() + 600, None);
    let (id, ticket) = propose(&h, &command, "s1", "a");
    let store = Store::new(h.state.clone());
    store.revoke(&ticket.grant.unwrap().id, "security", now()).unwrap();
    assert!(refused(&h.endpoint().execute(&id, now()).outcome, "revoked"));
    assert!(!path.exists());
}

#[test]
fn a_change_of_approver_trust_refuses_an_unsigned_grant() {
    let h = Harness::new("grant-trust", ROUTED);
    let (command, path) = outside(&h, "trust.txt");
    approve(&h, &digest(&h, &command), now() + 600, None);
    let (id, _) = propose(&h, &command, "s1", "a");
    let key = DeviceKey::from_seed([9; 32]);
    write_json(
        &h.state.join("trust.json"),
        &json!({"keys": [], "approvers": [{"kid": "sec", "public_key": key.public_key()}]}),
    )
    .unwrap();
    let executed = h.endpoint().execute(&id, now());
    assert!(refused(&executed.outcome, "approver"), "{:?}", executed.outcome);
    assert!(!path.exists());
}

#[test]
fn a_grant_belongs_to_one_session_and_one_action() {
    let h = Harness::new("grant-binding", ROUTED);
    let (command, path) = outside(&h, "binding.txt");
    // Bound to s1, the approval does not count for s2.
    approve(&h, &digest(&h, &command), now() + 600, Some("s1"));
    let (_, other) = propose(&h, &command, "s2", "a");
    assert!(other.grant.is_none() && other.review);
    let (id, mut ticket) = propose(&h, &command, "s1", "b");
    assert!(ticket.grant.is_some());

    // The grant moved to a ticket of another session.
    ticket.session_id = "s2".into();
    write_json(&ticket_path(&h, &id), &ticket).unwrap();
    let executed = h.endpoint().execute(&id, now());
    assert!(refused(&executed.outcome, "another session"), "{:?}", executed.outcome);

    // The grant moved to another action's ticket.
    approve(&h, &digest(&h, &command), now() + 600, Some("s1"));
    let (_, granted) = propose(&h, &command, "s1", "c");
    let (other_command, _) = outside(&h, "other.txt");
    let (id, mut target) = propose(&h, &other_command, "s1", "d");
    target.grant = granted.grant;
    write_json(&ticket_path(&h, &id), &target).unwrap();
    let executed = h.endpoint().execute(&id, now());
    assert!(refused(&executed.outcome, "another action"), "{:?}", executed.outcome);
    assert!(!path.exists());
}

#[test]
fn a_grant_is_redeemed_once_even_when_copied() {
    let h = Harness::new("grant-copy", ROUTED);
    let (command, path) = outside(&h, "copy.txt");
    approve(&h, &digest(&h, &command), now() + 600, None);
    let (a, ticket) = propose(&h, &command, "s1", "a");
    // A copy of the ticket under another id carries the same grant.
    let b = "tkt_copy".to_string();
    write_json(
        &ticket_path(&h, &b),
        &Ticket {
            id: b.clone(),
            ..ticket
        },
    )
    .unwrap();
    let (ea, eb) = (h.endpoint(), h.endpoint());
    let ta = std::thread::spawn(move || ea.execute(&a, now()).outcome);
    let tb = std::thread::spawn(move || eb.execute(&b, now()).outcome);
    let outcomes = [ta.join().unwrap(), tb.join().unwrap()];
    let ran = outcomes
        .iter()
        .filter(|o| **o == Outcome::Completed { code: 0 })
        .count();
    assert_eq!(ran, 1, "{outcomes:?}");
    assert_eq!(std::fs::read_to_string(&path).unwrap().lines().count(), 1);
}

#[test]
fn a_ticket_is_not_replayed_and_resources_stay_bound() {
    let h = Harness::new("grant-replay", ROUTED);
    let (command, path) = outside(&h, "replay.txt");
    approve(&h, &digest(&h, &command), now() + 600, None);
    let (id, _) = propose(&h, &command, "s1", "a");
    assert_eq!(h.endpoint().execute(&id, now()).outcome, Outcome::Completed { code: 0 });
    assert!(refused(&h.endpoint().execute(&id, now()).outcome, "already used"));
    assert_eq!(std::fs::read_to_string(&path).unwrap().lines().count(), 1);

    // The remote a push resolves to changes after the approval.
    let h = Harness::new("grant-resource", &routed());
    let command = "git push origin main";
    approve(&h, &digest(&h, command), now() + 600, None);
    let (id, ticket) = propose(&h, command, "s1", "a");
    assert!(ticket.grant.is_some());
    std::fs::write(
        h.repo.join(".git/config"),
        "[remote \"origin\"]\n\turl = git@github.com:someone-else/app.git\n",
    )
    .unwrap();
    assert!(refused(&h.endpoint().execute(&id, now()).outcome, "changed"));
}

#[test]
fn a_hold_recorded_after_the_approval_refuses_the_grant() {
    let h = Harness::new("obligation-hold", &routed());
    let command = "git push origin main";
    approve(&h, &digest(&h, command), now() + 600, None);
    let (id, ticket) = propose(&h, command, "s1", "a");
    assert!(ticket.grant.is_some());
    assert_ne!(ticket.targets.len(), 0);
    Store::new(h.state.clone())
        .hold(&Hold {
            id: "hold-late".into(),
            session_id: "s9".into(),
            action_digest: "sha256:other".into(),
            targets: ticket.targets.clone(),
            reason: "interrupted".into(),
            at: now(),
            operation: None,
        })
        .unwrap();
    let executed = h.endpoint().execute(&id, now());
    assert!(
        refused(&executed.outcome, "prior_outcome_unknown"),
        "{:?}",
        executed.outcome
    );

    // An approval of the repeat does not clear the hold either.
    approve(&h, &digest(&h, command), now() + 600, None);
    let out = answer(&h, command, "s1", "b", now());
    assert!(reason(&out).contains("prior_outcome_unknown"), "{out}");
}

#[test]
fn a_session_label_raised_after_the_approval_is_a_new_obligation() {
    let h = Harness::new("obligation-label", &routed());
    let command = "git push origin main";
    approve(&h, &digest(&h, command), now() + 600, None);
    let (id, ticket) = propose(&h, command, "s1", "a");
    let covered: Vec<&str> = ticket
        .grant
        .as_ref()
        .unwrap()
        .covers
        .iter()
        .map(|o| o.code.as_str())
        .collect();
    assert_eq!(covered, ["push_protected"]);
    // The session reads web content after the approval.
    h.post(
        "WebFetch",
        json!({"url": "https://example.com/issue"}),
        json!({"result": "text"}),
        "w1",
    );
    let executed = h.endpoint().execute(&id, now());
    assert!(
        refused(&executed.outcome, "untrusted_effects"),
        "{:?}",
        executed.outcome
    );
}

#[test]
fn a_policy_change_after_the_approval_refuses_the_grant() {
    let h = Harness::new("obligation-policy", &routed());
    let command = "git push origin main";
    approve(&h, &digest(&h, command), now() + 600, None);
    let (id, _) = propose(&h, command, "s1", "a");
    std::fs::write(
        h.state.join("policy.toml"),
        format!("{}[git]\nskip_hooks = \"deny\"\n", routed()),
    )
    .unwrap();
    assert!(refused(&h.endpoint().execute(&id, now()).outcome, "policy changed"));
}

#[test]
fn an_approval_covers_only_the_obligations_reviewed() {
    let h = Harness::new("obligation-review", POLICY);
    let command = "git push origin main";
    let out = answer(&h, command, "s1", "a", now());
    assert_eq!(out["hookSpecificOutput"]["permissionDecision"], "ask");
    let store = Store::new(h.state.clone());
    let review = store
        .reviews(&digest(&h, command))
        .pop()
        .expect("the review is recorded");
    assert_eq!(review.session_id, "s1");
    let covers: Vec<String> = review.obligations.iter().map(|o| o.id.clone()).collect();
    let bound = |h: &Harness| {
        store
            .approve(&Approval {
                action_digest: digest(h, command),
                granted_by: "dev".into(),
                granted_at: now(),
                expires_at: now() + 600,
                note: format!("{:?}", std::time::SystemTime::now()),
                session_id: Some("s1".into()),
                covers: Some(covers.clone()),
                ..Approval::default()
            })
            .unwrap();
    };
    // Unchanged obligations: the approval allows it.
    bound(&h);
    let out = answer(&h, command, "s1", "b", now());
    assert_eq!(out["hookSpecificOutput"]["permissionDecision"], Value::Null, "{out}");
    // The push reports back, so it no longer holds its target.
    h.post(
        "Bash",
        json!({"command": command}),
        json!({"stdout": "", "stderr": ""}),
        "b",
    );
    // The session read untrusted content since the review: a new obligation.
    bound(&h);
    h.post(
        "WebFetch",
        json!({"url": "https://example.com/issue"}),
        json!({"result": "text"}),
        "w1",
    );
    let out = answer(&h, command, "s1", "c", now());
    assert!(reason(&out).contains("approval_does_not_cover"), "{out}");
}

#[test]
fn only_authorized_reconciliation_releases_a_hold() {
    let h = Harness::new("obligation-reconcile", POLICY);
    let command = "kubectl --context staging-eu apply -f k8s/";
    answer(&h, command, "s1", "a", now());
    let mut event = h.event("PostToolUse", "Bash", json!({"command": command}), "a");
    event["tool_response"] = json!({"interrupted": true});
    let _ = crate::hook::claude_code(&h.endpoint(), &event, now());
    let store = Store::new(h.state.clone());
    let hold = store.holds().pop().expect("an interrupted change is held");
    let mut rec = Reconciliation {
        hold: hold.id.clone(),
        operation: hold.operation.clone(),
        action_digest: hold.action_digest.clone(),
        outcome: "applied".into(),
        evidence: String::new(),
        by: "oncall".into(),
        at: now(),
        kid: None,
        signature: None,
    };
    assert!(store.reconcile(&rec).unwrap_err().contains("evidence"));
    rec.evidence = "deployment staging-eu/api at revision 42".into();
    // Once approvers are listed, an unsigned reconciliation is refused.
    let key = DeviceKey::from_seed([5; 32]);
    write_json(
        &h.state.join("trust.json"),
        &json!({"keys": [], "approvers": [{"kid": "oncall", "public_key": key.public_key()}]}),
    )
    .unwrap();
    assert!(store.reconcile(&rec).unwrap_err().contains("signed"));
    let mut forged = rec.clone();
    crate::approver::sign_reconciliation(&mut forged, "oncall", &DeviceKey::from_seed([6; 32])).unwrap();
    assert!(store.reconcile(&forged).is_err(), "signed by an untrusted key");
    crate::approver::sign_reconciliation(&mut rec, "oncall", &key).unwrap();
    store.reconcile(&rec).unwrap();
    assert_eq!(store.holds().len(), 0);
    assert!(h.state.join("reconciled").join(format!("{}.json", hold.id)).exists());
    let out = answer(&h, command, "s1", "b", now());
    assert!(!reason(&out).contains("prior_outcome_unknown"), "{out}");
}
