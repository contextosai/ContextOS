//! Moving an existing endpoint to a managed service: state an individual endpoint
//! wrote in its own process is taken over as it stands, and nothing it recorded is
//! lost or loosened on the way.

use std::os::unix::fs::{MetadataExt, PermissionsExt};

use serde_json::{Value, json};

use super::{agent_uid, ask, hook_body, managed, protected_service};
use crate::engine::now;
use crate::engine::tests::{Harness, POLICY};
use crate::service::wire::Verb;
use crate::store::{Approval, Store};

fn code(response: &super::super::wire::Response) -> String {
    response.error.as_ref().map_or("ok".into(), |e| e.code.clone())
}

#[test]
fn state_an_individual_endpoint_wrote_is_adopted_by_a_managed_service() {
    let h = Harness::new("migrate", POLICY);
    // Written by the developer's own endpoint, in process: a claim in flight, a
    // waiting approval and a revocation.
    let (_, allowed) = h.pre("Bash", json!({"command": "git push origin main"}));
    assert!(!allowed.to_string().contains("\"deny\""), "{allowed}");
    let store = Store::new(h.state.clone());
    let claimed = store.operations();
    assert_eq!(claimed.len(), 1);
    // A hold the developer's endpoint recorded.
    store.hold_operation(&claimed[0], "no outcome reported", now()).unwrap();
    let digest = format!("sha256:{}", "b".repeat(64));
    store
        .approve(&Approval {
            action_digest: digest.clone(),
            granted_by: "dev".into(),
            granted_at: now(),
            expires_at: now() + 3600,
            note: "before the migration".into(),
            session_id: None,
            covers: None,
            kid: None,
            signature: None,
        })
        .unwrap();
    store.revoke("apr-old", "dev", now()).unwrap();
    // The administrator's step: the policy becomes managed and the directory the
    // service's alone (here, the same user stands in for the service's).
    std::fs::write(h.state.join("policy.toml"), managed(POLICY)).unwrap();
    std::fs::set_permissions(&h.state, std::fs::Permissions::from_mode(0o700)).unwrap();
    let s = protected_service(&h);
    let health = s.health(super::peer(agent_uid()), now());
    assert_eq!(health["state"]["protected"], true, "{health}");
    assert_eq!(health["profile"], "managed");
    // The service reports the profile's guarantees from what it can check itself.
    let guarantees = health["guarantees"]["guarantees"].as_array().unwrap();
    let named = |n: &str| guarantees.iter().find(|g| g["name"] == n).unwrap()["state"].clone();
    assert_eq!(named("protected_state"), "passed", "{health}");
    assert_eq!(named("service"), "passed");
    assert_eq!(named("signed_policy"), "failed");
    assert_eq!(named("enrollment"), "failed");
    assert_eq!(named("verified_integration"), "unverified");
    // Everything recorded before counts: the hold stays, the approval still waits,
    // the revocation still revokes. (A claim still in flight is recovered under the
    // profile it was made under: migrating does not strengthen a past guarantee.)
    s.tick(now() + 7200);
    assert_eq!(store.operations().len(), 0);
    let holds = store.holds_checked().unwrap();
    assert!(
        holds
            .iter()
            .any(|h| h.id.contains("git") || h.targets.iter().any(|t| t.contains("git"))),
        "{holds:?}"
    );
    assert!(store.approval_for(&digest, None, now()).is_some());
    assert!(store.revoked("apr-old"));
    // And the held target refuses the same push for the agent until reconciled.
    let event = h.event("PreToolUse", "Bash", json!({"command": "git push origin main"}), "t9");
    let answer = ask(&s, agent_uid(), Verb::Hook, hook_body(&h, event)).body;
    assert!(answer["stdout"].as_str().unwrap().contains("\"deny\""), "{answer}");
}

#[test]
fn corrupted_state_refuses_rather_than_overlooks() {
    let h = Harness::new("migrate-corrupt", &managed(POLICY));
    let s = protected_service(&h);
    std::fs::create_dir_all(h.state.join("holds")).unwrap();
    std::fs::write(h.state.join("holds/h-bad.json"), "{ not json").unwrap();
    let event = h.event("PreToolUse", "Bash", json!({"command": "git push origin main"}), "t1");
    let answer = ask(&s, agent_uid(), Verb::Hook, hook_body(&h, event)).body;
    assert!(answer["stdout"].as_str().unwrap().contains("\"deny\""), "{answer}");
    // The reconciler's listing reports it rather than skipping it.
    let policy = format!(
        "profile = \"managed\"\n[service]\nagent_uids = [{}]\nreconciler_uids = [{}]\n{POLICY}",
        agent_uid(),
        agent_uid()
    );
    std::fs::write(h.state.join("policy.toml"), policy).unwrap();
    s.tick(now());
    assert_eq!(
        code(&ask(&s, agent_uid(), Verb::Holds, Value::Null)),
        "state_unreadable"
    );
}

#[test]
fn records_are_created_readable_by_their_owner_only() {
    let h = Harness::new("migrate-modes", POLICY);
    let path = h.state.join("authorizations/a.json");
    crate::store::write_json(&path, &json!({"id": "a"})).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
    let (_, _) = h.pre("Bash", json!({"command": "ls"}));
    let journal = h.state.join("sessions/s1/journal.jsonl");
    assert_eq!(std::fs::metadata(&journal).unwrap().mode() & 0o777, 0o600);
    let device = crate::fleet::Device {
        device_id: "d".into(),
        tower: "https://tower.invalid".into(),
        key: "00".repeat(32),
        sequence: 0,
    };
    crate::fleet::save_device(&h.state, &device).unwrap();
    assert_eq!(
        std::fs::metadata(h.state.join("device.json")).unwrap().mode() & 0o777,
        0o600
    );
    // The marker left once approvers are listed is a trusted file too: a group-writable
    // one (under umask 002) would make a managed service refuse its own state.
    let trust = json!({"approvers": [{"kid": "k", "public_key": "AAAA"}]});
    crate::store::write_json(&h.state.join("trust.json"), &trust).unwrap();
    assert_eq!(Store::new(h.state.clone()).approvers().len(), 1);
    let seen = std::fs::metadata(h.state.join("approvers.required")).unwrap();
    assert_eq!(seen.mode() & 0o777, 0o600);
    assert_eq!(
        std::fs::metadata(h.state.join("authorizations")).unwrap().mode() & 0o777,
        0o700
    );
}
