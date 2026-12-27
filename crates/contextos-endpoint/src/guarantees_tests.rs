use super::*;

fn policy(text: &str) -> Policy {
    Policy::parse(text).unwrap()
}

fn signed() -> PolicySource {
    PolicySource::Signed {
        bundle_digest: "sha256:x".into(),
        issuer: "acme".into(),
        kid: "k".into(),
        valid_until: u64::MAX,
        offline_verdict: crate::policy::Verdict::Deny,
        suspended: false,
    }
}

fn all_known() -> Facts {
    Facts {
        service_running: Some(true),
        protected_state: Some(Ok(())),
        enrolled: Some(true),
        integration: Some(Status::ConfinedExecutionVerified),
        credentials_private: Some(Ok(())),
        live: Some((CheckState::Passed, "denied, not run".into())),
    }
}

fn state(g: &Guarantees, name: &str) -> (bool, CheckState) {
    let found = g.guarantees.iter().find(|x| x.name == name).expect(name);
    (found.required, found.state)
}

#[test]
fn an_individual_endpoint_requires_only_its_own_guarantees() {
    let p = policy("");
    let local = PolicySource::Local {
        path: "policy.toml".into(),
    };
    let g = evaluate(
        &p,
        &local,
        0,
        &Facts {
            integration: Some(Status::Protected),
            ..Facts::default()
        },
    );
    assert_eq!(g.profile, Profile::Individual);
    // Unsigned, no service, no enrollment: shown, not required.
    assert_eq!(state(&g, "signed_policy"), (false, CheckState::Failed));
    assert_eq!(state(&g, "service"), (false, CheckState::Unverified));
    assert!(g.degraded.is_empty(), "{g:?}");
    assert!(g.kept, "{g:?}");
}

#[test]
fn a_managed_endpoint_names_every_missing_guarantee() {
    let p = policy("profile = \"managed\"");
    let local = PolicySource::Local {
        path: "policy.toml".into(),
    };
    let facts = Facts {
        service_running: Some(true),
        protected_state: Some(Err("/var/lib/x has mode 755".into())),
        enrolled: Some(false),
        integration: Some(Status::PartiallyProtected),
        credentials_private: None,
        live: None,
    };
    let g = evaluate(&p, &local, 0, &facts);
    assert_eq!(
        g.degraded,
        ["signed_policy", "protected_state", "enrollment", "verified_integration"]
    );
    // Not provided yet, so never reported as kept.
    assert_eq!(g.unverified, ["controlled_upgrades"]);
    assert!(!g.kept);
    // High-assurance requirements are listed, not required.
    assert_eq!(state(&g, "confined_execution"), (false, CheckState::Failed));
    // Nothing refuses unread code under this profile, and the report says so.
    let unread = |p: &Policy| {
        let g = evaluate(p, &local, 0, &facts);
        let found = g.guarantees.into_iter().find(|x| x.name == "confined_execution");
        found.unwrap().detail
    };
    assert!(unread(&p).contains("run unread"), "{}", unread(&p));
    let denied = policy("profile = \"managed\"\n[rules]\nopaque_script = \"deny\"");
    assert!(unread(&denied).contains("are refused"), "{}", unread(&denied));
    let protected = g.guarantees.iter().find(|x| x.name == "protected_state").unwrap();
    assert_eq!(protected.on_failure, OnFailure::FailClosed);
    assert!(protected.detail.contains("mode 755"));
}

#[test]
fn a_managed_endpoint_with_everything_in_place_is_degraded_only_by_what_is_not_provided() {
    let p = policy("profile = \"managed\"");
    let g = evaluate(&p, &signed(), 0, &all_known());
    assert!(g.degraded.is_empty(), "{g:?}");
    assert_eq!(g.unverified, ["controlled_upgrades"]);
}

#[test]
fn high_assurance_refuses_unconfined_execution_rather_than_downgrading() {
    let unconfined = policy("profile = \"high_assurance\"\n[executor]\nroute = \"shell\"\nconfinement = \"none\"");
    assert!(refusal(&unconfined).unwrap().contains("refusing"));
    let no_route = policy("profile = \"high_assurance\"");
    assert!(refusal(&no_route).is_some());
    let wrapped = policy(
        "profile = \"high_assurance\"\n[executor]\nroute = \"shell\"\nconfinement = \"none\"\nwrapper = [\"runner\"]",
    );
    assert!(refusal(&wrapped).is_none());
    // A managed policy is not refused for the same configuration.
    assert!(refusal(&policy("profile = \"managed\"")).is_none());

    let g = evaluate(&unconfined, &signed(), 0, &all_known());
    assert!(g.degraded.contains(&"confined_execution".to_string()), "{g:?}");
    assert!(g.degraded.contains(&"restricted_filesystem_and_network".to_string()));
    // The wrapper's own limits are not something the endpoint can check.
    let g = evaluate(&wrapped, &signed(), 0, &all_known());
    assert_eq!(state(&g, "confined_execution"), (true, CheckState::Passed));
    assert_eq!(
        state(&g, "restricted_filesystem_and_network"),
        (true, CheckState::Unverified)
    );
    assert_eq!(state(&g, "durable_claims"), (true, CheckState::Passed));
}

#[test]
fn brokered_credentials_need_the_service_and_private_credential_files() {
    let p = policy(
        "profile = \"high_assurance\"\n[executor]\nroute = \"shell\"\nconfinement = \"none\"\nwrapper = [\"runner\"]",
    );
    let mut facts = all_known();
    facts.credentials_private = Some(Err("credential gh: readable by others".into()));
    let g = evaluate(&p, &signed(), 0, &facts);
    assert_eq!(state(&g, "brokered_credentials"), (true, CheckState::Failed));
    facts.credentials_private = None;
    let g = evaluate(&p, &signed(), 0, &facts);
    assert_eq!(state(&g, "brokered_credentials"), (true, CheckState::Unverified));
    facts.service_running = Some(false);
    let g = evaluate(&p, &signed(), 0, &facts);
    assert_eq!(state(&g, "brokered_credentials"), (true, CheckState::Failed));
    assert_eq!(state(&g, "service"), (true, CheckState::Failed));
}

#[test]
fn credential_files_must_be_the_services_alone() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("ctx-cred-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("token");
    std::fs::write(&file, "synthetic").unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
    let p = policy(&format!(
        "[executor]\n[[executor.credentials]]\nname = \"gh\"\nenv = \"GH_TOKEN\"\nfrom_file = \"{}\"\noperations = [\"git_push\"]",
        file.display()
    ));
    let me = rustix::process::geteuid().as_raw();
    assert!(credentials_private(&p, me).unwrap_err().contains("readable by others"));
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(credentials_private(&p, me).is_ok());
    assert!(credentials_private(&p, me + 1).is_err());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn an_expired_or_invalid_policy_is_never_a_kept_guarantee() {
    let p = policy("");
    let mut expired = signed();
    if let PolicySource::Signed { valid_until, .. } = &mut expired {
        *valid_until = 10;
    }
    let g = evaluate(&p, &expired, 20, &all_known());
    assert_eq!(state(&g, "policy_valid"), (true, CheckState::Failed));
    let invalid = PolicySource::Invalid {
        reason: "bad signature".into(),
    };
    let g = evaluate(&p, &invalid, 0, &all_known());
    assert_eq!(g.degraded, ["policy_valid"]);
}

#[test]
fn a_high_assurance_endpoint_that_cannot_confine_denies_all_but_reads() {
    use crate::engine::tests::{Harness, POLICY};
    let text = format!("profile = \"high_assurance\"\n{POLICY}\n[executor]\nroute = \"shell\"\nconfinement = \"none\"");
    let h = Harness::new("ha-unconfined", &text);
    let endpoint = h.endpoint();
    assert!(matches!(endpoint.source, PolicySource::Invalid { ref reason } if reason.contains("unconfined")));
    // The profile stays what the policy names: never lowered to run commands anyway.
    assert_eq!(endpoint.policy.profile, Profile::HighAssurance);
    let (_, shell) = h.pre("Bash", serde_json::json!({"command": "echo hi"}));
    assert!(shell.to_string().contains("\"deny\""), "{shell}");
    let (_, read) = h.pre("Read", serde_json::json!({"file_path": h.repo.join("README.md")}));
    assert!(!read.to_string().contains("\"deny\""), "{read}");
}

#[test]
fn what_one_side_cannot_check_is_taken_from_the_other() {
    let p = policy("profile = \"managed\"");
    // The developer's status reads agent settings, not the service's state.
    let local = Facts {
        integration: Some(Status::Protected),
        live: Some((CheckState::Passed, "denied, not run".into())),
        ..Facts::default()
    };
    let mine = evaluate(&p, &signed(), 0, &local);
    assert!(mine.unverified.contains(&"protected_state".to_string()));
    let service = Facts {
        service_running: Some(true),
        protected_state: Some(Err("mode 755".into())),
        enrolled: Some(true),
        integration: None,
        credentials_private: Some(Ok(())),
        live: None,
    };
    let theirs = evaluate(&p, &signed(), 0, &service);
    let both = mine.completed_by(&theirs);
    assert_eq!(both.degraded, ["protected_state"]);
    assert_eq!(both.unverified, ["controlled_upgrades"]);
    assert_eq!(state(&both, "verified_integration"), (true, CheckState::Passed));
    assert_eq!(
        weakest([Status::Protected, Status::Unsupported, Status::Degraded]),
        Status::Degraded
    );
    assert_eq!(weakest([Status::Unsupported]), Status::NotInstalled);
}

#[test]
fn a_synthetic_probe_does_not_verify_the_agent_integration() {
    let p = policy("profile = \"managed\"");
    let with = |live| Facts { live, ..all_known() };
    let g = evaluate(&p, &signed(), 0, &with(None));
    assert_eq!(state(&g, "verified_integration"), (true, CheckState::Unverified));
    assert!(g.unverified.contains(&"verified_integration".to_string()));
    let stale = Some((CheckState::Unverified, "stale: agent version changed".into()));
    let g = evaluate(&p, &signed(), 0, &with(stale));
    assert!(
        g.guarantees
            .iter()
            .any(|x| x.name == "verified_integration" && x.detail.contains("stale"))
    );
    let g = evaluate(
        &p,
        &signed(),
        0,
        &with(Some((CheckState::Failed, "its effect appeared".into()))),
    );
    assert_eq!(g.degraded, ["verified_integration"]);
}
