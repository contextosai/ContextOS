//! Regressions from an independent review of the execution-integrity changes:
//! waived holds, superseded prompts, push URLs and rewrites, kubeconfig and AWS
//! resolution, events without a tool call id, revocation timing and claims from
//! before resource identities.

use serde_json::{Value, json};

use crate::engine::now;
use crate::engine::tests::{Harness, POLICY};
use crate::grant_tests::{answer, approve, digest, reason};
use crate::ledger::{Operation, OperationState, Via, operation_id};
use crate::store::{Hold, Store};

const ROUTED: &str = "[executor]\nroute = \"shell\"\n[roots]\npermitted = [\"{repo}\"]\n";
const DEPLOY: &str = "kubectl --context staging-eu apply -f k8s/";

fn decision(out: &Value) -> &str {
    out["hookSpecificOutput"]["permissionDecision"]
        .as_str()
        .unwrap_or("allow")
}

/// The resource identities of `command`'s operations, as the hook observes it.
fn identities(h: &Harness, command: &str) -> Vec<String> {
    let endpoint = h.endpoint();
    let call = crate::observe::ToolCall {
        session_id: "probe".into(),
        tool_call_id: Some("x".into()),
        agent: "claude-code".into(),
        agent_version: None,
        tool: "Bash".into(),
        input: json!({"command": command}),
        cwd: h.repo.to_string_lossy().into_owned(),
    };
    let mut found: Vec<String> =
        crate::observe::observe(&call, &endpoint.policy, &endpoint.machine, endpoint.detectors())
            .operations
            .into_iter()
            .filter_map(|o| o.identity)
            .collect();
    found.dedup();
    found
}

fn hold(store: &Store, target: &str) {
    store
        .hold(&Hold {
            id: "hold-earlier".into(),
            session_id: "s0".into(),
            action_digest: "sha256:earlier".into(),
            targets: vec![target.into()],
            reason: "interrupted".into(),
            at: now(),
            operation: None,
        })
        .unwrap();
}

#[test]
fn with_holds_waived_a_tool_call_still_runs_once() {
    let policy = format!("{ROUTED}[rules]\nunknown_outcome = \"allow\"\n{POLICY}");
    let h = Harness::new("review-waived", &policy);
    let store = Store::new(h.state.clone());
    let _ = answer(&h, DEPLOY, "s0", "probe", now());
    let target = store.operations().pop().unwrap().targets[0].clone();
    let op = store.operations().pop().unwrap();
    assert!(store.settle_operation(&op.id, &op.attempt, "completed", now()).unwrap());
    hold(&store, &target);
    let ticket = |out: &Value| {
        out["hookSpecificOutput"]["updatedInput"]["command"]
            .as_str()
            .map(|c| c.rsplit(' ').next().unwrap().to_string())
    };
    let first = ticket(&answer(&h, DEPLOY, "s1", "t1", now())).expect("waived: routed");
    let second = ticket(&answer(&h, DEPLOY, "s1", "t1", now()));
    let endpoint = h.endpoint();
    assert!(endpoint.claim(&first, now()).is_ok(), "the hold is waived");
    if let Some(second) = second {
        assert!(endpoint.claim(&second, now()).is_err(), "but the call runs once");
    }
}

#[test]
fn a_held_prompt_is_not_superseded_by_the_same_proposal() {
    let h = Harness::new("review-supersede", &format!("profile = \"managed\"\n{POLICY}"));
    let store = Store::new(h.state.clone());
    let push = "git push origin main";
    let _ = answer(&h, push, "s1", "a", now());
    // Accepted and run, but its report was lost; the agent proposes it again.
    let _ = answer(&h, push, "s1", "b", now());
    assert_eq!(store.operations().len(), 2, "the first prompt keeps its claim");
    assert_eq!(store.recover(now() + 3600).unwrap().len(), 2);
}

#[test]
fn a_superseded_prompt_cannot_be_claimed_again() {
    let h = Harness::new("review-supersede-individual", POLICY);
    let push = "git push origin main";
    let _ = answer(&h, push, "s1", "a", now());
    let _ = answer(&h, push, "s1", "b", now());
    let store = Store::new(h.state.clone());
    assert_eq!(store.terminal(&operation_id("s1", "a")).unwrap().outcome, "superseded");
    let out = answer(&h, push, "s1", "a", now());
    assert!(reason(&out).contains("replayed_tool_call"), "{out}");
}

#[test]
fn a_push_is_claimed_where_it_goes() {
    let h = Harness::new("review-pushurl", POLICY);
    std::fs::write(
        h.repo.join(".git/config"),
        "[remote \"origin\"]\n\turl = git@github.com:acme/app.git\n[remote \"mirror\"]\n\turl = https://github.com/acme/mirror\n\tpushurl = git@github.com:acme/app.git\n[remote \"short\"]\n\turl = gh:acme/app\n[url \"git@github.com:\"]\n\tinsteadOf = gh:\n",
    )
    .unwrap();
    let out = answer(&h, "git push origin feature/login", "s1", "a", now());
    assert_eq!(decision(&out), "allow", "{out}");
    for (remote, session) in [("mirror", "s2"), ("short", "s3")] {
        let out = answer(&h, &format!("git push {remote} feature/login"), session, "b", now());
        assert!(reason(&out).contains("operation_in_progress"), "{remote}: {out}");
    }
}

#[test]
fn push_instead_of_applies_to_pushes() {
    let h = Harness::new("review-pushinsteadof", POLICY);
    std::fs::write(
        h.repo.join(".git/config"),
        "[remote \"origin\"]\n\turl = https://github.com/acme/app\n[url \"git@github.com:acme/protected\"]\n\tpushInsteadOf = https://github.com/acme/app\n",
    )
    .unwrap();
    assert_eq!(
        identities(&h, "git push origin feature/login"),
        ["git:github.com/acme/protected#refs/heads/feature/login"]
    );
}

#[test]
fn an_explicit_server_or_cluster_names_the_cluster() {
    let h = Harness::new("review-kube-flags", POLICY);
    std::fs::write(
        h.home.join(".kube/config"),
        "clusters:\n- cluster:\n    server: https://k8s.staging.example\n  name: staging\n- cluster:\n    server: https://k8s.prod.example\n  name: prod\ncontexts:\n- context:\n    cluster: staging\n  name: staging-eu\ncurrent-context: staging-eu\n",
    )
    .unwrap();
    assert_eq!(identities(&h, DEPLOY), ["k8s:https://k8s.staging.example"]);
    assert_eq!(
        identities(
            &h,
            "kubectl --context staging-eu --server https://K8S.prod.example:443/ apply -f k8s/"
        ),
        ["k8s:https://k8s.prod.example"]
    );
    assert_eq!(
        identities(&h, "kubectl --context staging-eu --cluster=prod apply -f k8s/"),
        ["k8s:https://k8s.prod.example"]
    );
}

#[test]
fn environment_access_keys_take_precedence_over_a_profile() {
    let h = Harness::new("review-aws-env", POLICY);
    std::fs::create_dir_all(h.home.join(".aws")).unwrap();
    std::fs::write(
        h.home.join(".aws/config"),
        "[profile deploy]\nsso_account_id = 111122223333\nregion = eu-west-1\n",
    )
    .unwrap();
    let found = identities(
        &h,
        "AWS_PROFILE=deploy AWS_ACCESS_KEY_ID=AKIAEXAMPLE aws ecs update-service --cluster web --service api",
    );
    let identity = found.first().unwrap();
    assert!(
        identity.starts_with("aws-unresolved:"),
        "not the profile's account: {identity}"
    );
}

#[test]
fn without_a_tool_call_id_an_identical_command_is_not_a_replay() {
    let h = Harness::new("review-no-id", POLICY);
    for _ in 0..2 {
        let mut event = h.event("PreToolUse", "Bash", json!({"command": DEPLOY}), "x");
        event.as_object_mut().unwrap().remove("tool_use_id");
        let out = crate::hook::claude_code(&h.endpoint(), &event, now());
        assert!(out.stdout.is_empty(), "{}", out.stdout);
        let mut post = h.event("PostToolUse", "Bash", json!({"command": DEPLOY}), "x");
        post.as_object_mut().unwrap().remove("tool_use_id");
        post["tool_response"] = json!({"stdout": ""});
        let _ = crate::hook::claude_code(&h.endpoint(), &post, now());
    }
}

#[test]
fn a_digest_revocation_voids_an_approval_stamped_after_it() {
    let h = Harness::new("review-revoke-ahead", POLICY);
    let push = "git push origin main";
    let store = Store::new(h.state.clone());
    let _ = answer(&h, push, "s1", "a", now());
    // An approval stamped a second ahead (as `approve` does after an identical one
    // was used, or a clock running fast) is waiting when the action is revoked.
    let ahead = crate::approval::Approval {
        granted_at: now() + 1,
        ..approve(&h, &digest(&h, push), now() + 600, None)
    };
    store.approve(&ahead).unwrap();
    store.revoke(&digest(&h, push), "security", now()).unwrap();
    assert!(store.approval_revoked(&ahead));
    let out = answer(&h, push, "s1", "b", now() + 1);
    assert_eq!(decision(&out), "ask", "{out}");
}

#[test]
fn a_claim_from_before_identities_still_blocks_the_same_change() {
    let h = Harness::new("review-upgrade", POLICY);
    let store = Store::new(h.state.clone());
    // Recorded by the previous version: targets by label.
    store
        .record_operation(&Operation {
            id: operation_id("old", "o"),
            session_id: "old".into(),
            tool_call_id: "o".into(),
            action_digest: "sha256:old".into(),
            targets: vec!["staging-eu".into()],
            labels: Vec::new(),
            exclusive: vec!["staging-eu".into()],
            via: Via::Hook,
            state: OperationState::Claimed,
            claimed_at: now(),
            deadline: now() + 600,
            lease: None,
            grant: None,
            detached: false,
            asked: false,
            silence_holds: false,
            attempt: String::new(),
            generation: 0,
            derived_id: false,
        })
        .unwrap();
    let out = answer(&h, DEPLOY, "s1", "a", now());
    assert!(reason(&out).contains("operation_in_progress"), "{out}");
}

#[test]
fn rewrites_in_the_users_git_configuration_apply() {
    let h = Harness::new("review-global-rewrite", POLICY);
    std::fs::write(h.repo.join(".git/config"), "[remote \"origin\"]\n\turl = gh:acme/app\n").unwrap();
    std::fs::write(
        h.home.join(".gitconfig"),
        "[url \"git@github.com:\"]\n\tinsteadOf = gh:\n",
    )
    .unwrap();
    assert_eq!(
        identities(&h, "git push origin feature/login"),
        ["git:github.com/acme/app#refs/heads/feature/login"]
    );
}

#[test]
fn every_push_url_is_claimed() {
    let h = Harness::new("review-pushurls", POLICY);
    std::fs::write(
        h.repo.join(".git/config"),
        "[remote \"both\"]\n\turl = git@github.com:acme/app.git\n\tpushurl = git@github.com:acme/app.git\n\tpushurl = git@gitlab.com:acme/app.git\n",
    )
    .unwrap();
    assert_eq!(
        identities(&h, "git push both feature/login"),
        [
            "git:github.com/acme/app#refs/heads/feature/login",
            "git:gitlab.com/acme/app#refs/heads/feature/login"
        ]
    );
}

#[test]
fn a_routed_command_without_a_tool_call_id_can_be_repeated() {
    let h = Harness::new("review-no-id-routed", &format!("{ROUTED}{POLICY}"));
    let endpoint = h.endpoint();
    for round in 0..2 {
        let mut event = h.event("PreToolUse", "Bash", json!({"command": DEPLOY}), "x");
        event.as_object_mut().unwrap().remove("tool_use_id");
        let out: Value = serde_json::from_str(&crate::hook::claude_code(&endpoint, &event, now()).stdout).unwrap();
        let command = out["hookSpecificOutput"]["updatedInput"]["command"]
            .as_str()
            .unwrap_or_else(|| panic!("round {round}: {out}"));
        let running = endpoint
            .claim(command.rsplit(' ').next().unwrap(), now())
            .expect("dispatched");
        let done = crate::dispatch::Executed {
            outcome: crate::executor::Outcome::Completed { code: 0 },
            stdout: Vec::new(),
            stderr: Vec::new(),
            redacted: 0,
            hold: None,
        };
        let _ = endpoint.finish(&running, done, now());
    }
}
