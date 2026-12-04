//! `ctx scan-findings`: SARIF into a ledger, dispositions, and the release gate.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{Value, json};

fn dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ctx-scan-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn ctx(env: &[(&str, &Path)], args: &[&str], stdin: Option<&str>) -> (i32, Value, String) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ctx"));
    command
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in env {
        command.env(k, v);
    }
    let mut child = command.spawn().unwrap();
    if let Some(input) = stdin {
        child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
    }
    let out = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    (
        out.status.code().unwrap(),
        serde_json::from_str(&stdout).unwrap_or(Value::Null),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn sarif(dir: &Path, name: &str, results: &Value) -> String {
    let report = json!({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "semgrep", "rules": [
        {"id": "sql-injection", "properties": {"security-severity": "8.8"}},
        {"id": "weak-hash", "properties": {"security-severity": "3.1"}}
    ]}}, "results": results}]});
    let path = dir.join(name);
    std::fs::write(&path, report.to_string()).unwrap();
    path.display().to_string()
}

fn result(rule: &str, uri: &str, line: u64) -> Value {
    json!({"ruleId": rule, "message": {"text": format!("{rule} in {uri}")},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": line}}}]})
}

fn reasons(evidence: &Value) -> Vec<&str> {
    let mut r: Vec<&str> = evidence["failures"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["reason"].as_str().unwrap())
        .collect();
    r.sort_unstable();
    r
}

#[test]
fn scan_fix_review_and_release() {
    let d = dir("flow");
    let ledger = d.join("findings.json").display().to_string();
    let none: &[(&str, &Path)] = &[];

    // Scan of c1: one high, one low.
    let first = sarif(
        &d,
        "c1.sarif",
        &json!([
            result("sql-injection", "api/orders.py", 40),
            result("weak-hash", "api/cache.py", 7)
        ]),
    );
    let (code, out, err) = ctx(
        none,
        &[
            "scan-findings",
            "import",
            "--sarif",
            &first,
            "--ledger",
            &ledger,
            "--commit",
            "c1",
        ],
        None,
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(out["new_findings"], 2);
    let (_, status, _) = ctx(none, &["scan-findings", "status", "--ledger", &ledger], None);
    let sqli = status["open"][0]["id"].as_str().unwrap().to_string();
    assert_eq!(status["open"][0]["severity"], "high");

    let gate = |commit: &str| {
        let out = d.join("evidence.json");
        let (code, value, err) = ctx(
            none,
            &[
                "scan-findings",
                "gate",
                "--ledger",
                &ledger,
                "--commit",
                commit,
                "--out",
                out.to_str().unwrap(),
            ],
            None,
        );
        let written: Value = serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
        assert_eq!(written["passed"], value["passed"], "{err}");
        (code, value)
    };
    let (code, evidence) = gate("c1");
    assert_eq!(
        (code, reasons(&evidence)),
        (1, vec!["open"]),
        "the low finding does not block"
    );

    // A coding agent fixes it in an endpoint session; the session's journal is checked.
    let state = d.join("endpoint");
    std::fs::create_dir_all(&state).unwrap();
    let event = json!({"hook_event_name": "PreToolUse", "session_id": "fix-1", "cwd": d,
        "tool_name": "Bash", "tool_input": {"command": "pytest -q"}, "tool_use_id": "t1"});
    let env: &[(&str, &Path)] = &[("CONTEXTOS_ENDPOINT_HOME", &state), ("HOME", &d)];
    let (code, _, err) = ctx(env, &["endpoint", "hook", "claude-code"], Some(&event.to_string()));
    assert_eq!(code, 0, "{err}");
    let fix = |extra: &[&str]| {
        let mut args = vec![
            "scan-findings",
            "resolve",
            &sqli,
            "--ledger",
            &ledger,
            "fixed",
            "--commit",
            "c2",
            "--change",
            "#88",
            "--author",
            "claude-code session fix-1",
        ];
        args.extend_from_slice(extra);
        ctx(env, &args, None)
    };
    let (code, _, err) = fix(&["--agent-session", "missing"]);
    assert_eq!(code, 2, "an unknown session is refused");
    assert!(err.contains("agent session missing"), "{err}");
    let (code, _, err) = fix(&["--reviewed-by", "claude-code session fix-1"]);
    assert_eq!(code, 2);
    assert!(err.contains("reviewer"), "{err}");
    let (code, out, err) = fix(&["--agent-session", "fix-1"]);
    assert_eq!(code, 0, "{err}");
    assert!(
        out["finding"]["disposition"]["agent_session"]["head"]
            .as_str()
            .unwrap()
            .len()
            >= 64
    );

    // Rescan of c2 no longer reports it; the fix still needs tests and a reviewer.
    let second = sarif(&d, "c2.sarif", &json!([result("weak-hash", "api/cache.py", 9)]));
    ctx(
        none,
        &[
            "scan-findings",
            "import",
            "--sarif",
            &second,
            "--ledger",
            &ledger,
            "--commit",
            "c2",
        ],
        None,
    );
    let (code, evidence) = gate("c2");
    assert_eq!((code, reasons(&evidence)), (1, vec!["fix_unreviewed", "fix_untested"]));
    let (code, _, err) = fix(&[
        "--agent-session",
        "fix-1",
        "--tests",
        "ci/runs/512",
        "--reviewed-by",
        "maria",
    ]);
    assert_eq!(code, 0, "{err}");
    let (code, evidence) = gate("c2");
    assert_eq!(code, 0, "{evidence}");
    assert_eq!(evidence["fixed"][0]["decision"]["reviewed_by"], "maria");
    assert_eq!(evidence["fixed"][0]["decision"]["agent_session"]["session"], "fix-1");
    assert!(evidence["ledger_sha256"].as_str().unwrap().starts_with("sha256:"));

    // Releasing a commit no scan read fails.
    let (code, evidence) = gate("c3");
    assert_eq!((code, reasons(&evidence)), (1, vec!["scan_of_other_commit"]));

    // The issue comes back: the recorded fix no longer holds.
    let third = sarif(&d, "c3.sarif", &json!([result("sql-injection", "api/orders.py", 52)]));
    ctx(
        none,
        &[
            "scan-findings",
            "import",
            "--sarif",
            &third,
            "--ledger",
            &ledger,
            "--commit",
            "c3",
        ],
        None,
    );
    let (code, evidence) = gate("c3");
    assert_eq!((code, reasons(&evidence)), (1, vec!["fix_not_effective"]));
}

#[test]
fn risk_acceptance_needs_another_approver_and_an_end() {
    let d = dir("accept");
    let ledger = d.join("findings.json").display().to_string();
    let none: &[(&str, &Path)] = &[];
    let report = sarif(&d, "c1.sarif", &json!([result("sql-injection", "legacy/report.py", 3)]));
    ctx(
        none,
        &[
            "scan-findings",
            "import",
            "--sarif",
            &report,
            "--ledger",
            &ledger,
            "--commit",
            "c1",
        ],
        None,
    );
    let (_, status, _) = ctx(none, &["scan-findings", "status", "--ledger", &ledger], None);
    let id = status["open"][0]["id"].as_str().unwrap().to_string();
    let accept = |by: &str, until: &str| {
        ctx(
            none,
            &[
                "scan-findings",
                "resolve",
                &id,
                "--ledger",
                &ledger,
                "accepted",
                "--reason",
                "internal only",
                "--requested-by",
                "dev",
                "--approved-by",
                by,
                "--until",
                until,
            ],
            None,
        )
    };
    assert_eq!(accept("dev", "2099-01-01").0, 2, "self-approval refused");
    assert_eq!(accept("lead", "2001-01-01").0, 2, "past date refused");
    assert_eq!(accept("lead", "next week").0, 2);
    assert_eq!(accept("lead", "2099-01-01").0, 0);
    let (code, evidence, _) = ctx(
        none,
        &["scan-findings", "gate", "--ledger", &ledger, "--commit", "c1"],
        None,
    );
    assert_eq!((code, reasons(&evidence)), (1, vec!["acceptance_too_long"]));

    let (code, _, _) = ctx(
        none,
        &[
            "scan-findings",
            "resolve",
            &id,
            "--ledger",
            &ledger,
            "reopen",
            "--reason",
            "scope changed",
        ],
        None,
    );
    assert_eq!(code, 0);
    let (code, out, _) = ctx(
        none,
        &[
            "scan-findings",
            "resolve",
            &id,
            "--ledger",
            &ledger,
            "false-positive",
            "--reason",
            "the input is a constant",
            "--reviewed-by",
            "lead",
        ],
        None,
    );
    assert_eq!(code, 0);
    assert_eq!(out["finding"]["history"].as_array().unwrap().len(), 3);
    let (code, evidence, _) = ctx(
        none,
        &["scan-findings", "gate", "--ledger", &ledger, "--commit", "c1"],
        None,
    );
    assert_eq!(code, 0, "{evidence}");
}
