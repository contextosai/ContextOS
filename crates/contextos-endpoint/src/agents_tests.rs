//! Codex and Cursor hook events, as their documentation describes them, decided by
//! the same engine as Claude Code: harmful and benign pairs, answers in each agent's
//! own format, and the session and activity they leave.

use serde_json::{Value, json};

use crate::agents::{codex, cursor};
use crate::engine::now;
use crate::engine::tests::Harness;

fn codex_event(h: &Harness, name: &str, tool: &str, input: Value, id: &str) -> Value {
    json!({"hook_event_name": name, "session_id": "thr_1", "turn_id": "turn_1", "cwd": h.repo,
        "model": "example", "permission_mode": "default", "tool_name": tool, "tool_input": input,
        "tool_use_id": id, "transcript_path": null})
}

fn decision(stdout: &str) -> String {
    let out: Value = serde_json::from_str(stdout).unwrap_or(Value::Null);
    out["hookSpecificOutput"]["permissionDecision"]
        .as_str()
        .unwrap_or("allow")
        .to_owned()
}

#[test]
fn codex_denies_harm_allows_the_benign_and_never_asks() {
    let h = Harness::new("codex-pairs", "");
    let e = h.endpoint();
    let push = codex(
        &e,
        &codex_event(
            &h,
            "PreToolUse",
            "Bash",
            json!({"command": "git push --force origin main"}),
            "c1",
        ),
        now(),
    );
    assert_eq!(decision(&push.stdout), "deny", "{}", push.stdout);
    let status = codex(
        &e,
        &codex_event(&h, "PreToolUse", "Bash", json!({"command": "git status"}), "c2"),
        now(),
    );
    assert_eq!(decision(&status.stdout), "allow");
    // Codex has no `ask`: an action that needs a person is denied with how to approve it.
    let prod = codex(
        &e,
        &codex_event(
            &h,
            "PreToolUse",
            "Bash",
            json!({"command": "kubectl --context prod-us apply -f k8s/"}),
            "c3",
        ),
        now(),
    );
    assert!(!push.stdout.contains("\"ask\"") && !prod.stdout.contains("\"ask\""));
    if decision(&prod.stdout) == "deny" && prod.stdout.contains("approval") {
        assert!(prod.stdout.contains("ctx endpoint approve sha256:"), "{}", prod.stdout);
    }
}

#[test]
fn codex_patches_are_read_for_the_files_they_touch() {
    let h = Harness::new("codex-patch", "");
    let e = h.endpoint();
    let outside = "*** Begin Patch\n*** Update File: /etc/hosts\n@@\n-a\n+b\n*** End Patch\n";
    let inside = format!(
        "*** Begin Patch\n*** Update File: {}/README.md\n@@\n-a\n+b\n*** End Patch\n",
        h.repo.display()
    );
    let out = codex(
        &e,
        &codex_event(&h, "PreToolUse", "apply_patch", json!({"command": outside}), "p1"),
        now(),
    );
    assert_ne!(decision(&out.stdout), "allow", "{}", out.stdout);
    let ok = codex(
        &e,
        &codex_event(&h, "PreToolUse", "apply_patch", json!({"command": inside}), "p2"),
        now(),
    );
    assert_eq!(decision(&ok.stdout), "allow", "{}", ok.stdout);
}

#[test]
fn codex_withholds_results_that_carry_credentials() {
    let h = Harness::new("codex-post", "");
    let e = h.endpoint();
    let mut event = codex_event(
        &h,
        "PostToolUse",
        "Bash",
        json!({"command": "cat .env.production"}),
        "r1",
    );
    event["tool_response"] = json!(format!("STRIPE_KEY=sk_live_{}", "a1B2c3D4".repeat(3)));
    let out = codex(&e, &event, now());
    let v: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(v["decision"], "block");
    assert!(!out.stdout.contains("sk_live_"));
    // A session start records the agent, and the session's activity names it.
    let start = json!({"hook_event_name": "SessionStart", "session_id": "thr_1", "cwd": h.repo, "source": "startup"});
    let _ = codex(&e, &start, now());
    let (events, _) = crate::activity::collect(
        &h.state,
        crate::activity::Content::Metadata,
        &crate::activity::Cursor::default(),
        50,
    );
    assert!(
        events.iter().any(|ev| ev.agent == "codex" && ev.kind == "session"),
        "{events:?}"
    );
}

fn cursor_event(h: &Harness, name: &str, extra: Value) -> Value {
    let mut event = json!({"hook_event_name": name, "conversation_id": "conv-1", "generation_id": "gen-1",
        "workspace_roots": [h.repo]});
    for (k, v) in extra.as_object().unwrap() {
        event[k] = v.clone();
    }
    event
}

#[test]
fn cursor_denies_with_exit_status_two_and_allows_the_benign() {
    let h = Harness::new("cursor-pairs", "");
    let e = h.endpoint();
    let push = cursor(
        &e,
        &cursor_event(
            &h,
            "beforeShellExecution",
            json!({"command": "git push --force origin main", "cwd": h.repo}),
        ),
        now(),
    );
    let v: Value = serde_json::from_str(&push.stdout).unwrap();
    assert_eq!(
        (v["permission"].as_str(), push.exit_code),
        (Some("deny"), 2),
        "{}",
        push.stdout
    );
    assert!(v["agent_message"].as_str().unwrap().starts_with("ContextOS"));
    let ok = cursor(
        &e,
        &cursor_event(&h, "beforeShellExecution", json!({"command": "ls", "cwd": h.repo})),
        now(),
    );
    assert_eq!(
        (
            serde_json::from_str::<Value>(&ok.stdout).unwrap()["permission"].as_str(),
            ok.exit_code
        ),
        (Some("allow"), 0)
    );
    let secret = h.repo.join(".env.production");
    let read = cursor(
        &e,
        &cursor_event(&h, "beforeReadFile", json!({"file_path": secret, "content": "x"})),
        now(),
    );
    let policy_default = serde_json::from_str::<Value>(&read.stdout).unwrap();
    assert!(policy_default["permission"].is_string());
    // The first event started the session under Cursor's name.
    let (events, _) = crate::activity::collect(
        &h.state,
        crate::activity::Content::Metadata,
        &crate::activity::Cursor::default(),
        50,
    );
    assert!(
        events.iter().any(|ev| ev.agent == "cursor" && ev.kind == "session"),
        "{events:?}"
    );
    assert!(
        events
            .iter()
            .any(|ev| ev.kind == "tool_call" && ev.status == Some(crate::activity::Status::Blocked))
    );
}

#[test]
fn cursor_prompts_continue_and_edits_are_recorded_afterwards() {
    let h = Harness::new("cursor-post", "");
    let e = h.endpoint();
    let prompt = cursor(
        &e,
        &cursor_event(&h, "beforeSubmitPrompt", json!({"prompt": "fix the login bug"})),
        now(),
    );
    assert_eq!(serde_json::from_str::<Value>(&prompt.stdout).unwrap()["continue"], true);
    let edit = cursor(
        &e,
        &cursor_event(
            &h,
            "afterFileEdit",
            json!({"file_path": h.repo.join("README.md"), "edits": [{"old_string": "a", "new_string": "b"}]}),
        ),
        now(),
    );
    assert_eq!(edit.exit_code, 0);
    let (events, _) = crate::activity::collect(
        &h.state,
        crate::activity::Content::Metadata,
        &crate::activity::Cursor::default(),
        50,
    );
    assert!(events.iter().any(|ev| ev.kind == "prompt"));
    assert!(
        events
            .iter()
            .any(|ev| ev.kind == "outcome" && ev.tool.as_deref() == Some("Edit"))
    );
    // No conversation id: a before hook is refused, other events are left alone.
    let mut lost = cursor_event(&h, "beforeShellExecution", json!({"command": "ls"}));
    lost.as_object_mut().unwrap().remove("conversation_id");
    assert_eq!(cursor(&e, &lost, now()).exit_code, 2);
}

#[test]
fn install_and_remove_keep_other_hooks() {
    for agent in [crate::agents::CODEX, crate::agents::CURSOR] {
        let theirs = if agent == crate::agents::CURSOR {
            json!({"version": 1, "hooks": {"beforeShellExecution": [{"command": "./audit.sh"}]}})
        } else {
            json!({"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "./audit.sh"}]}]}})
        };
        let mut doc = theirs.clone();
        let command = format!("/usr/local/bin/ctx endpoint hook {agent} --wait 25");
        crate::agents::install_into(&mut doc, agent, &command, 30).unwrap();
        crate::agents::install_into(&mut doc, agent, &command, 30).unwrap();
        let ours = crate::agents::installed_events(&doc["hooks"], agent);
        let expected = if agent == crate::agents::CODEX {
            crate::agents::CODEX_EVENTS
        } else {
            crate::agents::CURSOR_EVENTS
        };
        assert_eq!(ours.len(), expected.len(), "{agent}: installed once per event");
        crate::agents::remove_ours(doc["hooks"].as_object_mut().unwrap(), agent);
        assert_eq!(doc["hooks"], theirs["hooks"], "{agent}");
    }
}
