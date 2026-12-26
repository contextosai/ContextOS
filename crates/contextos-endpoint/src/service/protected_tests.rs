//! Protected state: what the service requires of the state directory, what it does
//! when that is missing, and the verbs through which an agent's user changes state
//! it cannot write. Across real users these run in the Linux cross-user check.

use std::os::unix::fs::PermissionsExt;

use base64::Engine;
use serde_json::{Value, json};

use super::{agent_uid, ask, hook_body, managed, protected_service};
use crate::engine::now;
use crate::engine::tests::{Harness, POLICY};
use crate::policy::Profile;
use crate::service::state::{Protection, unprotected};
use crate::service::wire::Verb;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;
const ROUTED: &str = "[executor]\nroute = \"shell\"\nconfinement = \"none\"\n[roots]\npermitted = [\"{repo}\"]\n";

fn me() -> u32 {
    rustix::process::geteuid().as_raw()
}

fn chmod(path: &std::path::Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn code(response: &super::super::wire::Response) -> String {
    response.error.as_ref().map_or("ok".into(), |e| e.code.clone())
}

#[test]
fn managed_state_must_belong_to_the_service_alone() {
    let h = Harness::new("prot-check", POLICY);
    let state = h.state.canonicalize().unwrap();
    let agents = [me() + 1];
    chmod(&h.state, 0o755);
    // Others could read and traverse it: fine for an individual, not for managed.
    assert!(matches!(
        Protection::check(&state, me(), Profile::Individual, &agents),
        Protection::Individual(_)
    ));
    assert!(matches!(
        Protection::check(&state, me(), Profile::Managed, &agents),
        Protection::Violated(_)
    ));
    chmod(&h.state, 0o700);
    assert_eq!(
        Protection::check(&state, me(), Profile::Managed, &agents),
        Protection::Protected
    );
    assert_eq!(
        Protection::check(&state, me(), Profile::HighAssurance, &agents),
        Protection::Protected
    );
    // A service running as a user whose agents it serves protects nothing.
    let reason = match Protection::check(&state, me(), Profile::Managed, &[me()]) {
        Protection::Violated(reason) => reason,
        other => panic!("{other:?}"),
    };
    assert!(reason.contains("whose agents it serves"), "{reason}");
    // Owned by someone else (as the service sees it).
    assert!(unprotected(&state, me() + 1).unwrap_err().contains("owned by"));
}

#[test]
fn trusted_files_must_be_the_services_own_and_unlinked() {
    let h = Harness::new("prot-files", POLICY);
    chmod(&h.state, 0o700);
    let state = h.state.canonicalize().unwrap();
    let policy = state.join("policy.toml");
    assert!(unprotected(&state, me()).is_ok());
    chmod(&policy, 0o666);
    assert!(unprotected(&state, me()).unwrap_err().contains("policy.toml"));
    chmod(&policy, 0o600);
    // A second link could be changed from outside the protected directory.
    let outside = h.home.join("policy-link");
    std::fs::hard_link(&policy, &outside).unwrap();
    assert!(unprotected(&state, me()).unwrap_err().contains("one link"));
    std::fs::remove_file(&outside).unwrap();
    assert!(unprotected(&state, me()).is_ok());
    // A state directory reached through a link is refused.
    let link = h.home.join("state-link");
    std::os::unix::fs::symlink(&h.state, &link).unwrap();
    assert!(unprotected(&link, me()).unwrap_err().contains("symbolic link"));
    // An ancestor anyone may write lets another user replace the directory.
    // So is one reached through a link higher up: whoever can write the directory
    // holding the link could repoint it.
    let via = h.home.join("via");
    std::os::unix::fs::symlink(state.parent().unwrap(), &via).unwrap();
    assert!(
        unprotected(&via.join("endpoint"), me())
            .unwrap_err()
            .contains("goes through a symbolic link")
    );
    let parent = state.parent().unwrap();
    let mode = std::fs::metadata(parent).unwrap().permissions().mode();
    chmod(parent, 0o777);
    assert!(unprotected(&state, me()).unwrap_err().contains("replace"));
    chmod(parent, mode);
}

#[test]
fn a_managed_service_will_not_start_on_state_its_agents_could_write() {
    // Run single-user, the agents default to the service's own user.
    let h = Harness::new("prot-start", &format!("profile = \"managed\"\n{POLICY}"));
    chmod(&h.state, 0o700);
    let error = crate::service::net::start(crate::service::net::Options {
        dir: h.state.clone(),
        socket: super::socket_tests::socket_dir("prot").join("s.sock"),
        executor_command: "ctx endpoint exec".into(),
    })
    .unwrap_err();
    assert!(
        error.contains("not protected") && error.contains("whose agents it serves"),
        "{error}"
    );
}

#[test]
fn a_service_that_loses_its_protection_fails_closed() {
    let h = Harness::new("prot-lost", &managed(POLICY));
    let s = protected_service(&h);
    let push = |id: &str| {
        let event = h.event("PreToolUse", "Bash", json!({"command": "git push origin main"}), id);
        ask(&s, agent_uid(), Verb::Hook, hook_body(&h, event)).body["stdout"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert!(!push("t1").contains("\"deny\""));
    assert_eq!(s.health(super::peer(agent_uid()), now())["state"]["protected"], true);
    chmod(&h.state, 0o770);
    s.tick(now());
    let health = s.health(super::peer(agent_uid()), now());
    assert_eq!(health["state"]["protected"], false, "{health}");
    assert_eq!(health["healthy"], false);
    let denied = push("t2");
    assert!(
        denied.contains("\"deny\"") && denied.contains("not protected"),
        "{denied}"
    );
    chmod(&h.state, 0o700);
    s.tick(now());
    assert!(!push("t3").contains("\"deny\""), "restored protection decides again");
}

#[test]
fn a_policy_that_cannot_be_read_is_invalid_not_absent() {
    let h = Harness::new("prot-unreadable", POLICY);
    std::fs::remove_file(h.state.join("policy.toml")).unwrap();
    std::fs::create_dir(h.state.join("policy.toml")).unwrap();
    let (_, source) = crate::engine::load_policy(&h.state);
    assert!(
        matches!(source, crate::engine::PolicySource::Invalid { .. }),
        "{source:?}"
    );
    // And without the service, a hook that cannot read the policy refuses.
    let event = h.event("PreToolUse", "Bash", json!({"command": "ls"}), "t1");
    let answer = super::super::client::without_service(&h.endpoint(), &event, &super::super::client::CallError::Absent)
        .expect("refused, not decided in process");
    assert!(answer.stdout.contains("\"deny\""), "{}", answer.stdout);
    // Without permission to look (meaningful only when not running as root).
    if me() != 0 {
        let h = Harness::new("prot-noperm", POLICY);
        chmod(&h.state, 0o000);
        let (_, source) = crate::engine::load_policy(&h.state);
        chmod(&h.state, 0o700);
        assert!(
            matches!(source, crate::engine::PolicySource::Invalid { .. }),
            "{source:?}"
        );
    }
}

#[test]
fn markers_that_cannot_be_checked_count_as_used() {
    let h = Harness::new("prot-markers", POLICY);
    let store = crate::store::Store::new(h.state.clone());
    let marker = h.state.join("m/one");
    assert_eq!(crate::store::create_marker(&marker), Ok(true));
    assert_eq!(crate::store::create_marker(&marker), Ok(false));
    // A directory in the way of a marker or a revocation: it cannot be checked.
    std::fs::write(h.state.join("grants"), "").unwrap();
    std::fs::write(h.state.join("revoked"), "").unwrap();
    assert!(store.grant_redeemed("g1"), "an unknown redemption is a redemption");
    assert!(!store.redeem_grant("g1"), "and nothing redeems it");
    assert!(store.revoked("apr-x"), "an unknown revocation is a revocation");
    assert!(crate::store::write_json(&h.state.join("grants/x.json"), &json!({})).is_err());
}

/// Proposes `command` through the service and returns the ticket id.
fn propose(h: &Harness, s: &super::Service, command: &str) -> String {
    let event = h.event("PreToolUse", "Bash", json!({"command": command}), "t-exec");
    let body = ask(s, agent_uid(), Verb::Hook, hook_body(h, event)).body;
    let out: Value = serde_json::from_str(body["stdout"].as_str().unwrap()).unwrap();
    let rewritten = out["hookSpecificOutput"]["updatedInput"]["command"]
        .as_str()
        .unwrap_or_else(|| panic!("not routed: {out}"));
    rewritten.rsplit(' ').next().unwrap().to_string()
}

#[test]
fn the_executor_claims_and_reports_through_the_service() {
    let h = Harness::new("prot-exec", &managed(ROUTED));
    let s = protected_service(&h);
    let id = propose(&h, &s, "echo governed");
    let env = json!({"HOME": h.home});
    // Only an agent may claim, and only once.
    assert_eq!(
        code(&ask(&s, me() + 2, Verb::ExecBegin, json!({"ticket": id}))),
        "unauthorized"
    );
    let begun = ask(&s, agent_uid(), Verb::ExecBegin, json!({"ticket": id, "env": env}));
    assert!(begun.ok, "{begun:?}");
    let config = &begun.body["executor"];
    assert_eq!(
        config["credentials"],
        json!([]),
        "where credentials come from stays with the service"
    );
    let ticket: crate::executor::Ticket = serde_json::from_value(begun.body["ticket"].clone()).unwrap();
    assert_eq!(ticket.command, "echo governed");
    let again = ask(&s, agent_uid(), Verb::ExecBegin, json!({"ticket": id, "env": env}));
    assert_eq!(code(&again), "ticket_refused");
    assert_eq!(s.health(super::peer(agent_uid()), now())["executing"], 1);
    // The command runs in the executor's process; the service records it.
    let executor: crate::executor::ExecutorConfig = serde_json::from_value(config.clone()).unwrap();
    let (outcome, stdout, stderr) = crate::executor::run_with(&executor, &ticket, Some(&h.home), &[]);
    let report =
        json!({"ticket": id, "outcome": outcome, "stdout": B64.encode(&stdout), "stderr": B64.encode(&stderr)});
    let ended = ask(&s, agent_uid(), Verb::ExecEnd, report.clone());
    assert!(ended.ok, "{ended:?}");
    assert_eq!(
        B64.decode(ended.body["stdout"].as_str().unwrap()).unwrap(),
        b"governed\n"
    );
    assert_eq!(ended.body["outcome"]["status"], "completed");
    // Reported once.
    assert_eq!(code(&ask(&s, agent_uid(), Verb::ExecEnd, report)), "unknown_ticket");
    let journal = std::fs::read_to_string(h.state.join("sessions/s1/journal.jsonl")).unwrap();
    assert!(
        journal.contains("\"executed\"") && journal.contains("completed"),
        "{journal}"
    );
}

#[test]
fn another_user_cannot_report_a_claimed_ticket() {
    let other = me() + 3;
    let policy = format!(
        "profile = \"managed\"\n[service]\nagent_uids = [{}, {other}]\n{ROUTED}",
        agent_uid()
    );
    let h = Harness::new("prot-exec-other", &policy);
    let s = protected_service(&h);
    let id = propose(&h, &s, "echo mine");
    let begun = ask(
        &s,
        agent_uid(),
        Verb::ExecBegin,
        json!({"ticket": id, "env": {"HOME": h.home}}),
    );
    assert!(begun.ok, "{begun:?}");
    let report = json!({"ticket": id, "outcome": {"status": "completed", "code": 0}});
    assert_eq!(code(&ask(&s, other, Verb::ExecEnd, report.clone())), "unknown_ticket");
    // Nor claim one from another user's session, which leaves it unused.
    let theirs = propose(&h, &s, "echo theirs");
    let stolen = ask(
        &s,
        other,
        Verb::ExecBegin,
        json!({"ticket": theirs, "env": {"HOME": h.home}}),
    );
    assert_eq!(code(&stolen), "foreign_session", "{stolen:?}");
    assert!(
        ask(
            &s,
            agent_uid(),
            Verb::ExecBegin,
            json!({"ticket": theirs, "env": {"HOME": h.home}})
        )
        .ok
    );
    assert!(ask(&s, agent_uid(), Verb::ExecEnd, report).ok);
}

fn approval(digest: &str) -> Value {
    json!({"action_digest": digest, "granted_by": "dev", "granted_at": now(), "expires_at": now() + 600})
}

/// The agent's user may ask the service for a pause, from code the hook does not read
/// too: only one an approver signed stops enforcement.
#[test]
fn an_agents_user_cannot_pause_protection_unsigned() {
    use crate::fleet::DeviceKey;
    let policy = format!(
        "profile = \"managed\"\n[service]\nagent_uids = [{}]\n[pause]\nallowed = true\n{POLICY}",
        agent_uid()
    );
    let h = Harness::new("prot-pause", &policy);
    let s = protected_service(&h);
    let request = |signed: Value| json!({"minutes": 10, "reason": "debugging the build", "signed": signed});
    let unsigned = ask(&s, agent_uid(), Verb::Pause, request(Value::Null));
    assert_eq!(code(&unsigned), "refused", "{unsigned:?}");
    let key = DeviceKey::from_seed([3; 32]);
    let trust = json!({"approvers": [{"kid": "maria", "public_key": key.public_key()}]});
    let trust: crate::engine::Trust = serde_json::from_value(trust).unwrap();
    crate::store::Store::new(h.state.clone()).write_trust(&trust).unwrap();
    let mut pause = crate::pause::Pause {
        at: now(),
        until: now() + 600,
        reason: "debugging the build".into(),
        by: "maria".into(),
        kid: Some("maria".into()),
        signature: None,
    };
    assert_eq!(
        code(&ask(&s, agent_uid(), Verb::Pause, request(json!(pause)))),
        "refused"
    );
    pause.sign("maria", &key).unwrap();
    let signed = ask(&s, agent_uid(), Verb::Pause, request(json!(pause)));
    assert!(signed.ok, "{signed:?}");
}

#[test]
fn an_agents_user_cannot_grant_itself_authority_unsigned() {
    let approver = me() + 4;
    let policy = format!(
        "profile = \"managed\"\n[service]\nagent_uids = [{agent}]\napprover_uids = [{agent}, {approver}]\nreconciler_uids = [{agent}]\n{POLICY}",
        agent = agent_uid()
    );
    let h = Harness::new("prot-approve", &policy);
    let s = protected_service(&h);
    let digest = format!("sha256:{}", "a".repeat(64));
    // The user whose agents run: only with an approver's signature.
    let unsigned = ask(&s, agent_uid(), Verb::Approve, approval(&digest));
    assert_eq!(code(&unsigned), "invalid", "{unsigned:?}");
    let auth = json!({"id": "auth_x", "task": "t", "environments": [], "operations": [],
        "granted_by": "dev", "granted_at": now(), "expires_at": now() + 600});
    assert_eq!(code(&ask(&s, agent_uid(), Verb::Authorize, auth.clone())), "invalid");
    let rec = json!({"hold": "h1", "action_digest": digest, "outcome": "applied", "evidence": "checked",
        "by": "dev", "at": now()});
    assert_eq!(code(&ask(&s, agent_uid(), Verb::Reconcile, rec)), "invalid");
    // A person who runs no agents, with no approvers listed, records as before.
    assert!(ask(&s, approver, Verb::Approve, approval(&digest)).ok);
    assert!(ask(&s, approver, Verb::Authorize, auth.clone()).ok);
    // Revoked, its record sent again does not bring it back.
    assert!(ask(&s, approver, Verb::Revoke, json!({"id": "auth_x"})).ok);
    let replayed = ask(&s, approver, Verb::Authorize, auth);
    assert_eq!(code(&replayed), "invalid", "{replayed:?}");
    assert!(
        crate::store::Store::new(h.state.clone())
            .authorization_for(None, now())
            .is_none()
    );
    let store = crate::store::Store::new(h.state.clone());
    assert!(store.approval_for(&digest, None, now()).is_some());
    // Revoking goes through the same rules as the command line.
    assert_eq!(
        code(&ask(&s, approver, Verb::Revoke, json!({"id": "auth_missing"}))),
        "invalid"
    );
    assert!(ask(&s, approver, Verb::Revoke, json!({"id": digest})).ok);
    assert!(store.approval_for(&digest, None, now()).is_none());
    // Reviews are for approvers; agents' users without that role cannot list them.
    assert!(ask(&s, approver, Verb::Reviews, json!({"digest": digest})).ok);
    assert_eq!(
        code(&ask(&s, me() + 5, Verb::Reviews, json!({"digest": digest}))),
        "unauthorized"
    );
}

#[test]
fn the_timer_holds_a_dispatch_no_executor_holds_and_keeps_one_that_runs() {
    let h = Harness::new("prot-lease", &managed(ROUTED));
    let s = protected_service(&h);
    let store = crate::store::Store::new(h.state.clone());
    let id = propose(&h, &s, "git push origin feature/login");
    let begun = ask(
        &s,
        agent_uid(),
        Verb::ExecBegin,
        json!({"ticket": id, "env": {"HOME": h.home}}),
    );
    assert!(begun.ok, "{begun:?}");
    let ops = store.operations();
    assert_eq!(ops.len(), 1, "{ops:?}");
    assert_eq!(ops[0].lease, Some(std::process::id()));
    let later = now() + 90;
    // The executor that claimed it through this service still holds it.
    s.tick(later);
    assert_eq!(store.operations().len(), 1);
    assert_eq!(store.holds().len(), 0);
    // A restarted service cannot settle it: held now, not at the deadline.
    let restarted = protected_service(&h);
    restarted.tick(later);
    assert_eq!(store.operations().len(), 0);
    let holds = store.holds();
    assert_eq!(holds.len(), 1);
    assert!(holds[0].reason.contains("no longer holds it"), "{}", holds[0].reason);
    let health = restarted.health(super::peer(agent_uid()), later);
    let level = |name: &str| {
        health["checks"]["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == name)
            .unwrap()["level"]
            .clone()
    };
    assert_eq!(level("abandoned_claims"), "ok");
    assert_eq!(level("leases_and_fencing"), "ok");
    assert_eq!(level("pending_holds"), "warning");
    assert_eq!(level("recovery"), "ok");
    assert_eq!(level("integration"), "unverified");
    assert_eq!(level("state_integrity"), "ok");
    assert_eq!(level("connectivity"), "not_applicable");
    assert_eq!(health["checks"]["healthy"], true, "{health}");
    assert!(health["verification"]["synthetic"].is_null());
}
