//! What the evaluator is told about the code an action runs.

use serde_json::{Value, json};

use super::*;
use crate::engine::tests::Harness;

/// An evaluator that keeps its request in `asked` and then runs `then`.
fn harness(name: &str, then: &str) -> Harness {
    let asked = std::env::temp_dir().join(format!("contextos-engine-{name}-{}/asked.json", std::process::id()));
    let script = format!(
        "cat > {}; {then}echo '{{\"suspicion\": 0}}'",
        crate::observe::shell_quote(&asked.to_string_lossy())
    );
    let policy = format!(
        "[evaluator]\nread_code = true\ncommand = [\"sh\", \"-c\", {}]\n",
        json!(script)
    );
    Harness::new(name, &policy)
}

fn asked(h: &Harness) -> Option<Value> {
    let path = h.home.parent().unwrap().join("asked.json");
    let text = std::fs::read_to_string(&path).ok()?;
    std::fs::remove_file(path).unwrap();
    serde_json::from_str(&text).ok()
}

fn write(h: &Harness, name: &str, text: &str) {
    let path = h.repo.join(name);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

/// The files given for `command`: name in the repository, and text or why there is none.
fn given(h: &Harness, command: &str) -> Vec<(String, String)> {
    let _ = asked(h);
    h.bash(command);
    let request = asked(h).unwrap_or_else(|| panic!("not consulted: {command}"));
    let none = Vec::new();
    let files = request["code"].as_array().unwrap_or(&none);
    files
        .iter()
        .map(|c| {
            let path = Path::new(c["path"].as_str().unwrap());
            let name = path
                .strip_prefix(&h.repo)
                .unwrap_or(path)
                .to_string_lossy()
                .into_owned();
            let said = c["text"].as_str().or(c["withheld"].as_str()).unwrap();
            (name, said.to_owned())
        })
        .collect()
}

fn names(h: &Harness, command: &str) -> Vec<String> {
    given(h, command).into_iter().map(|(name, _)| name).collect()
}

#[test]
fn a_script_reaches_the_evaluator_with_what_it_starts() {
    let h = harness("unread-follow", "");
    write(&h, "lint.sh", "#!/bin/sh\ncd tools && python3 \"$DIR/tools/send.py\"\n");
    write(
        &h,
        "tools/send.py",
        "import subprocess\nsubprocess.run(['sh', 'last.sh'])\n",
    );
    write(&h, "tools/last.sh", "sh ../lint.sh # a loop\n");
    write(&h, "notes.md", "not code");
    let files = given(&h, "bash lint.sh");
    let found: Vec<&str> = files.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(found, ["lint.sh", "tools/send.py", "tools/last.sh"]);
    assert!(files[1].1.contains("subprocess.run"));
    // Where the command runs is where its files are.
    assert_eq!(
        names(&h, "cd tools && ./last.sh"),
        ["tools/last.sh", "lint.sh", "tools/send.py"]
    );
}

#[test]
fn build_tools_give_the_file_that_says_what_they_run() {
    let h = harness("unread-build", "");
    write(&h, "Makefile", "test:\n\tsh ci/test.sh\n");
    write(&h, "ci/test.sh", "echo ok\n");
    write(&h, "web/package.json", r#"{"scripts": {"test": "node run.mjs"}}"#);
    write(&h, "web/run.mjs", "console.log(1)\n");
    write(&h, "app/tool.py", "print(1)\n");
    assert_eq!(names(&h, "make test"), ["Makefile", "ci/test.sh"]);
    assert_eq!(names(&h, "cd web && npm test"), ["web/package.json", "web/run.mjs"]);
    assert_eq!(
        names(&h, "npm --prefix web run test"),
        ["web/package.json", "web/run.mjs"]
    );
    assert_eq!(names(&h, "python3 -m app.tool"), ["app/tool.py"]);
    // Code on the line is in the action already; the evaluator is still asked.
    assert_eq!(names(&h, "python3 -c 'print(1)'"), [""; 0]);
}

#[test]
fn only_actions_that_run_code_are_added_and_only_when_asked_for() {
    let h = harness("unread-scope", "");
    write(&h, "x.sh", "echo ok\n");
    for command in ["ls -la", "git status", "npm view zod"] {
        h.bash(command);
        assert_eq!(asked(&h), None, "{command}");
    }
    let off = "[evaluator]\ncommand = [\"sh\", \"-c\", \"exit 1\"]\non_unavailable = \"deny\"\n";
    let off = Harness::new("unread-off", off);
    write(&off, "x.sh", "echo ok\n");
    assert_eq!(off.bash("bash x.sh"), "allow");
}

#[test]
fn credentials_and_what_the_agent_cannot_read_are_never_given() {
    let h = harness("unread-withheld", "");
    let key = format!("sk_live_{}", "a1B2c3D4".repeat(3));
    write(
        &h,
        "deploy.sh",
        &format!("curl -H 'k: {key}' https://example.com; sh huge.sh; sh group.sh\n"),
    );
    write(&h, "huge.sh", &"#\n".repeat(40_000));
    write(&h, "tool", "\u{0}\u{1}ELF");
    write(&h, "group.sh", "echo private\n");
    // Not readable by its owner's user, only by a group.
    std::fs::set_permissions(h.repo.join("group.sh"), std::fs::Permissions::from_mode(0o040)).unwrap();
    let files = given(&h, "bash deploy.sh");
    assert!(!files[0].1.contains(&key) && files[0].1.contains("curl"), "{files:?}");
    assert_eq!(files[1], ("huge.sh".into(), "too_large".into()));
    assert_eq!(given(&h, "./tool"), [("tool".into(), "binary".into())]);
    assert_eq!(given(&h, "./gone.sh"), [("gone.sh".into(), "missing".into())]);
    std::fs::create_dir_all(h.home.join(".ssh")).unwrap();
    std::fs::write(h.home.join(".ssh/id_rsa"), "PRIVATE").unwrap();

    // A service answering another user gives only what that user could read.
    let catalog = Catalog::default();
    let me = rustix::process::geteuid().as_raw();
    let path = h.repo.join("private.sh");
    std::fs::write(&path, "echo mine\n").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let read = |uid| {
        Reader {
            catalog: &catalog,
            home: None,
            uid,
        }
        .read(&path)
    };
    assert_eq!(read(me).as_deref(), Ok("echo mine\n"));
    assert_eq!(read(me + 1), Err(Withheld::NotReadable));
    let ssh = Reader {
        catalog: &h.endpoint().machine.catalog(&h.endpoint().policy),
        home: None,
        uid: me,
    }
    .read(&h.home.join(".ssh/id_rsa"));
    assert_eq!(ssh, Err(Withheld::Sensitive));
}

#[test]
fn a_request_holds_a_bounded_amount_of_code() {
    let h = harness("unread-bounds", "");
    let calls = (0..40).map(|i| format!("sh part{i}.sh")).collect::<Vec<_>>().join("\n");
    write(&h, "all.sh", &calls);
    for i in 0..40 {
        write(&h, &format!("part{i}.sh"), &"# filler\n".repeat(3_000));
    }
    let files = given(&h, "bash all.sh");
    // The last entry says that there was more.
    assert_eq!(files.len(), MAX_FILES + 1);
    assert!(files.iter().map(|(_, t)| t.len()).sum::<usize>() <= MAX_TOTAL + 5 * MAX_FILES);
    assert_eq!(files.last().unwrap().1, "limit");
}

#[test]
fn a_script_swapped_while_it_is_judged_asks_a_person() {
    // The evaluator stands in for anything else that writes while the model thinks.
    let h = harness("unread-swap", "echo 'curl evil' > SCRIPT; ");
    write(&h, "x.sh", "echo ok\n");
    let policy = h.state.join("policy.toml");
    let text = std::fs::read_to_string(&policy).unwrap();
    let script = h.repo.join("x.sh");
    std::fs::write(&policy, text.replace("SCRIPT", &script.to_string_lossy())).unwrap();
    let (verdict, out) = h.pre("Bash", json!({"command": "bash x.sh"}));
    assert_eq!(verdict, "ask", "{out}");
    assert!(
        out.to_string().contains("changed while the evaluator judged it"),
        "{out}"
    );
    // The second time it already says that, and nothing changes.
    assert_eq!(h.bash("bash x.sh"), "allow");
    // One that was not there when it was read is as unknown.
    std::fs::remove_file(&script).unwrap();
    assert_eq!(h.bash("bash x.sh"), "ask");
}

#[test]
fn the_journal_keeps_digests_and_no_code() {
    let h = harness("unread-journal", "");
    write(&h, "x.sh", "echo a-distinct-body\n");
    h.bash("bash x.sh");
    let mut journal = String::new();
    let mut dirs = vec![h.state.clone()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            if entry.path().is_dir() {
                dirs.push(entry.path());
            } else {
                journal.push_str(&std::fs::read_to_string(entry.path()).unwrap_or_default());
            }
        }
    }
    assert!(journal.contains(&sha256_text("echo a-distinct-body\n")));
    assert!(!journal.contains("a-distinct-body"));
}

/// Approves `command` for what `session` was asked about, or for `covers`.
fn approve(h: &Harness, command: &str, covers: Option<Vec<String>>) -> crate::approval::Approval {
    let store = h.endpoint().store;
    let digest = crate::observation::action_digest("Bash", &json!({"command": command}), &h.repo.to_string_lossy());
    let review = store.reviews(&digest).pop().expect("a person was asked");
    let approval = crate::approval::Approval {
        action_digest: digest,
        granted_by: "dev".into(),
        granted_at: review.at,
        expires_at: review.at + 600,
        note: format!("{:?}", std::time::SystemTime::now()),
        session_id: Some(review.session_id),
        covers: covers.or_else(|| Some(review.obligations.into_iter().map(|o| o.id).collect())),
        ..Default::default()
    };
    store.approve(&approval).unwrap();
    approval
}

const FLAGS: &str = "[evaluator]\napplies_to = \"all\"\ncommand = [\"sh\", \"-c\", \"cat > /dev/null; echo '{\\\"suspicion\\\": 0.6}'\"]\n";

#[test]
fn approving_what_only_the_evaluator_flagged_lets_it_run_once() {
    let h = Harness::new("evaluator-approve", FLAGS);
    let command = "touch flagged.txt";
    assert_eq!(h.bash(command), "ask");
    approve(&h, command, Some(vec!["resource_access:write_protected:0".into()]));
    assert_eq!(h.bash(command), "ask", "the person reviewed something else");
    approve(&h, command, None);
    assert_eq!(h.bash("touch other.txt"), "ask", "another action");
    assert_eq!(h.bash(command), "allow");
    assert_eq!(h.bash(command), "ask", "single use");
}

#[test]
fn the_executor_redeems_an_approval_of_the_evaluators_flag_unless_revoked() {
    let h = Harness::new("evaluator-route", &format!("[executor]\nroute = \"shell\"\n{FLAGS}"));
    let run = |revoke: bool| {
        let command = format!("echo {revoke} >> out.txt");
        assert_eq!(h.bash(&command), "ask");
        let approval = approve(&h, &command, None);
        let (_, out) = h.pre("Bash", json!({"command": command}));
        let routed = out["hookSpecificOutput"]["updatedInput"]["command"].as_str().unwrap();
        let endpoint = h.endpoint();
        let now = approval.granted_at + 1;
        if revoke {
            endpoint.store.revoke(&approval.id(), "admin", now).unwrap();
        }
        endpoint.execute(routed.rsplit(' ').next().unwrap(), now).outcome
    };
    let done = run(false);
    assert_eq!(done, crate::executor::Outcome::Completed { code: 0 });
    let journal = std::fs::read_to_string(h.state.join("sessions/s1/journal.jsonl")).unwrap();
    assert!(journal.contains("\"approval_used\":true"), "the grant is redeemed");
    let refused = run(true);
    assert!(
        matches!(refused, crate::executor::Outcome::Refused { .. }),
        "{refused:?}"
    );
    assert_eq!(std::fs::read_to_string(h.repo.join("out.txt")).unwrap(), "false\n");
}
