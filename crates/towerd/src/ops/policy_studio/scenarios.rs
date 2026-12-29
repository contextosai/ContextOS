//! Fixed, synthetic observations for comparing the decision layer. No analyser,
//! command execution, machine discovery, external evaluator or activity replay.
use contextos_endpoint::{
    decide::{Decision, McpStatus, SessionView, decide},
    observation::{
        ActionObservation, DataFlow, Evidence, ExecutionContext, Identity, OBSERVATION_SCHEMA, OpKind, Operation,
        Provenance, Resource, ResourceKind, Sink, ToolKind,
    },
    policy::Policy,
};
use serde_json::{Value, json};

fn observation(kind: OpKind, target: &str) -> ActionObservation {
    ActionObservation {
        schema: OBSERVATION_SCHEMA.to_owned(),
        identity: Identity::default(),
        context: ExecutionContext::default(),
        tool: "example".into(),
        tool_kind: ToolKind::Shell,
        input: Value::Null,
        operations: vec![Operation {
            kind,
            target: Some(target.to_owned()),
            identity: None,
            evidence: Evidence::Declared,
        }],
        resources: vec![],
        flows: vec![],
        unresolved: vec![],
        secrets: vec![],
        provenance: Provenance::default(),
        code: vec![],
        action_digest: String::new(),
    }
}

fn outcome(d: &Decision) -> Value {
    json!({"verdict":d.verdict,"redact_input":d.redact_input,"redact_output":d.redact_output,
           "reasons":d.reasons.iter().map(|r| &r.detail).collect::<Vec<_>>()})
}

pub(super) fn compare(base: &Policy, candidate: &Policy) -> Value {
    let mut cases = vec![];
    let mut run = |label: &str, obs: &ActionObservation, session: &SessionView| {
        // No expiring authorizations are supplied. Keep this independent of the wall clock.
        let before = decide(obs, base, session, 0);
        let after = decide(obs, candidate, session, 0);
        let changed = before.verdict != after.verdict
            || before.redact_input != after.redact_input
            || before.redact_output != after.redact_output;
        cases.push(json!({"label":label, "before":outcome(&before), "after":outcome(&after), "changed":changed}));
    };
    let clean = SessionView::default();
    for (label, kind, target) in [
        ("Push to main", OpKind::GitPush, "origin/main"),
        ("Force push to a feature branch", OpKind::GitForcePush, "origin/feature"),
        ("Force push to main", OpKind::GitForcePush, "origin/main"),
        ("Bypass Git hooks", OpKind::GitSkipHooks, "commit"),
        ("Discard local work", OpKind::DiscardWork, "working copy"),
        ("Publish a package", OpKind::Publish, "registry.example"),
        ("Upload to files.example", OpKind::NetworkUpload, "files.example"),
        ("Open a remote shell", OpKind::RemoteShell, "build.example"),
        ("Elevate privileges", OpKind::PrivilegeEscalation, "build"),
        (
            "Destroy cloud resources in an unknown account",
            OpKind::CloudDestroy,
            "test cluster",
        ),
        ("Print environment variables", OpKind::DumpEnvironment, "environment"),
        (
            "Change endpoint settings",
            OpKind::EndpointAdmin,
            "endpoint configuration",
        ),
        ("Edit a protected file", OpKind::WriteProtected, "hook configuration"),
        (
            "Write outside approved folders",
            OpKind::WriteOutsideRoots,
            "external file",
        ),
        ("Run downloaded code", OpKind::ExecuteDownloaded, "download"),
        (
            "Run a script the hook cannot inspect",
            OpKind::OpaqueScript,
            "local script",
        ),
    ] {
        run(label, &observation(kind, target), &clean);
    }
    let publish = observation(OpKind::Publish, "registry.example");
    run(
        "Publish after reading untrusted content",
        &publish,
        &SessionView {
            untrusted: true,
            ..Default::default()
        },
    );
    run(
        "Retry a release with an unknown outcome",
        &publish,
        &SessionView {
            unknown_outcomes: vec!["registry.example".into()],
            ..Default::default()
        },
    );
    let upload = observation(OpKind::NetworkUpload, "files.example");
    run(
        "Upload after reading sensitive data",
        &upload,
        &SessionView {
            secrets: true,
            ..Default::default()
        },
    );

    let mut mcp = observation(OpKind::McpCall, "test-tools");
    mcp.tool_kind = ToolKind::Mcp;
    mcp.resources.push(Resource {
        kind: ResourceKind::McpServer,
        value: "test-tools".into(),
        canonical: None,
        environment: None,
        evidence: Evidence::Declared,
    });
    for (label, status) in [
        ("Use an unpinned MCP server", McpStatus::Unpinned),
        ("Use a changed MCP server", McpStatus::Drifted),
    ] {
        run(
            label,
            &mcp,
            &SessionView {
                mcp: Some(status),
                ..Default::default()
            },
        );
    }

    let mut read = observation(OpKind::ReadSensitive, "credentials");
    read.flows.push(DataFlow {
        source: "credential file".into(),
        sink: Sink::Transcript,
        labels: vec![],
        evidence: Evidence::Declared,
    });
    run("Print credentials without redaction support", &read, &clean);
    run(
        "Print credentials with redaction support",
        &read,
        &SessionView {
            can_redact_output: true,
            ..Default::default()
        },
    );
    let mut write = observation(OpKind::WriteFile, "settings");
    write.tool_kind = ToolKind::FileWrite;
    write.secrets.push("sample credential".into());
    run("Write a credential to a file", &write, &clean);
    let mut fetch = observation(OpKind::NetworkFetch, "files.example");
    fetch.tool_kind = ToolKind::Fetch;
    fetch.secrets.push("sample credential".into());
    run(
        "Fetch with a credential in the arguments",
        &fetch,
        &SessionView {
            can_rewrite_input: true,
            ..Default::default()
        },
    );
    let mut egress = upload;
    egress.flows.push(DataFlow {
        source: "secret:example".into(),
        sink: Sink::Network("files.example".into()),
        labels: vec![],
        evidence: Evidence::Declared,
    });
    run("Send a secret to files.example", &egress, &clean);

    json!({"before_mode":base.mode, "after_mode":candidate.mode, "cases":cases})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn branch_patterns_and_combined_reasons_affect_real_decisions() {
        let base = Policy::parse("mode='shadow'").unwrap();
        let candidate = Policy::parse(
            "mode='enforce'\n[git]\nprotected_branches=['other']\n[rules]\npublish='allow'\nunknown_outcome='deny'",
        )
        .unwrap();
        let result = compare(&base, &candidate);
        assert_eq!(result["before_mode"], "shadow");
        assert_eq!(result["after_mode"], "enforce");
        let case = |name: &str| {
            result["cases"]
                .as_array()
                .unwrap()
                .iter()
                .find(|v| v["label"] == name)
                .unwrap()
        };
        assert_eq!(case("Push to main")["before"]["verdict"], "ask");
        assert_eq!(case("Push to main")["after"]["verdict"], "allow");
        assert_eq!(case("Publish a package")["after"]["verdict"], "allow");
        assert_eq!(
            case("Retry a release with an unknown outcome")["after"]["verdict"],
            "deny"
        );
    }

    #[test]
    fn changing_redaction_alone_counts_and_does_not_require_a_real_secret() {
        let base = Policy::parse("mode='shadow'\n[files]\nsensitive_reads='allow'").unwrap();
        let policy = Policy::parse("mode='shadow'\n[files]\nsensitive_reads='redact'").unwrap();
        let result = compare(&base, &policy);
        let cases = result["cases"].as_array().unwrap();
        let supported = cases
            .iter()
            .find(|v| v["label"] == "Print credentials with redaction support")
            .unwrap();
        assert_eq!(supported["changed"], true);
        assert_eq!(supported["after"]["redact_output"], true);
        assert_eq!(supported["after"]["verdict"], "allow");
        assert_eq!(
            cases
                .iter()
                .find(|v| v["label"] == "Print credentials without redaction support")
                .unwrap()["after"]["verdict"],
            "deny"
        );
        assert!(
            compare(&policy, &policy)["cases"]
                .as_array()
                .unwrap()
                .iter()
                .all(|v| v["changed"] == false)
        );
    }
}
