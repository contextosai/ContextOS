//! `contextosd --check-config`: passes on a startable configuration and reports the
//! first problem otherwise (every missing environment variable at once), without
//! serving.

use std::path::PathBuf;
use std::process::Command;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The support-refund quickstart with its API key placeholder filled and the given
/// listen address, written under the target directory.
fn config(name: &str, listen: &str) -> PathBuf {
    let text = std::fs::read_to_string(root().join("examples/support-refund/contextosd.toml"))
        .unwrap()
        .replace("sha256:REPLACED_BY_RUN_SH", &format!("sha256:{}", "ab".repeat(32)))
        .replace("127.0.0.1:8080", listen);
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    std::fs::write(&path, text).unwrap();
    path
}

fn check(path: &PathBuf, seed: Option<&str>) -> (bool, String) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_contextosd"));
    command.arg("--check-config").arg(path).current_dir(root());
    command.env_remove("CONTEXTOS_AUDIT_SEED");
    if let Some(seed) = seed {
        command.env("CONTEXTOS_AUDIT_SEED", seed);
    }
    let output = command.output().unwrap();
    let text = String::from_utf8_lossy(&output.stdout).into_owned() + &String::from_utf8_lossy(&output.stderr);
    (output.status.success(), text)
}

#[test]
fn passes_on_a_startable_configuration() {
    let (ok, text) = check(&config("check-ok.toml", "127.0.0.1:0"), Some(&"11".repeat(32)));
    assert!(ok, "{text}");
    assert!(text.contains("ok: 1 context pack(s) valid"), "{text}");
    assert!(text.contains("ok: dispatch gateway and manifests valid"), "{text}");
    assert!(text.contains("ok: 127.0.0.1:0 is free"), "{text}");
}

#[test]
fn reports_a_missing_signing_seed() {
    let (ok, text) = check(&config("check-seed.toml", "127.0.0.1:0"), None);
    assert!(!ok);
    assert!(
        text.contains("CONTEXTOS_AUDIT_SEED (the audit signing seed: 64 hex characters)"),
        "{text}"
    );
}

#[test]
fn reports_every_missing_environment_variable_at_once() {
    let mut command = Command::new(env!("CARGO_BIN_EXE_contextosd"));
    command
        .arg("--check-config")
        .arg("deploy/contextosd.example.toml")
        .current_dir(root());
    for var in [
        "CONTEXTOS_AUDIT_SEED",
        "CONTEXTOS_DATABASE_URL",
        "CONTEXTOS_AUTHORITY_TOKEN",
        "CONTEXTOS_CONTROLS_TOKEN",
        "CONTEXTOS_APPROVALS_TOKEN",
        "CONTEXTOS_PAYMENTS_TOKEN",
    ] {
        command.env_remove(var);
    }
    let output = command.output().unwrap();
    let text = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    for expected in [
        "CONTEXTOS_AUTHORITY_TOKEN (the authority service token)",
        "CONTEXTOS_PAYMENTS_TOKEN (adapter adp_payments's provider token)",
        "CONTEXTOS_AUDIT_SEED (the audit signing seed",
        "CONTEXTOS_DATABASE_URL (the PostgreSQL URL)",
    ] {
        assert!(text.contains(expected), "{text}");
    }
}

#[test]
fn reports_a_listen_address_in_use() {
    let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let listen = busy.local_addr().unwrap().to_string();
    let (ok, text) = check(&config("check-busy.toml", &listen), Some(&"11".repeat(32)));
    assert!(!ok);
    assert!(text.contains(&format!("cannot listen on {listen}")), "{text}");
}

#[test]
fn reports_an_unreadable_pack() {
    let path = config("check-pack.toml", "127.0.0.1:0");
    let text = std::fs::read_to_string(&path).unwrap().replace(
        "examples/support-refund/pack.json",
        "examples/support-refund/missing.json",
    );
    std::fs::write(&path, text).unwrap();
    let (ok, text) = check(&path, Some(&"11".repeat(32)));
    assert!(!ok);
    assert!(text.contains("missing.json"), "{text}");
}

#[test]
fn warns_about_an_effectful_capability_limits_cannot_bound() {
    let (ok, text) = check(&config("check-bounded.toml", "127.0.0.1:0"), Some(&"11".repeat(32)));
    // The example's MCP capability is not pinned to an upstream definition (its local
    // provider is a fixture); that is the only caveat.
    let caveats: Vec<&str> = text
        .lines()
        .filter(|l| l.starts_with("warning:") && !l.contains("pins no upstream_tool_digest"))
        .collect();
    assert!(ok && caveats.is_empty(), "{text}");
    assert!(
        text.contains("adp_payments.issue_refund is effectful on an MCP adapter and pins no upstream_tool_digest"),
        "{text}"
    );

    // The same refund without its amount pointer: a task's amount ceiling passes it.
    let mut manifest: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(root().join("examples/support-refund/capabilities/issue_refund.json")).unwrap(),
    )
    .unwrap();
    manifest.as_object_mut().unwrap().remove("amount");
    let refund = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("issue_refund_unbounded.json");
    std::fs::write(&refund, manifest.to_string()).unwrap();
    let path = config("check-unbounded.toml", "127.0.0.1:0");
    let text = std::fs::read_to_string(&path).unwrap().replace(
        "examples/support-refund/capabilities/issue_refund.json",
        refund.to_str().unwrap(),
    );
    std::fs::write(&path, text).unwrap();
    let (ok, text) = check(&path, Some(&"11".repeat(32)));
    assert!(ok, "{text}");
    assert!(
        text.contains("warning: adp_payments.issue_refund is effectful and declares no amount:"),
        "{text}"
    );
}

#[test]
fn a_private_ca_bundle_is_checked() {
    let path = config("check-ca.toml", "127.0.0.1:0");
    let run = |bundle: &std::path::Path| {
        let output = Command::new(env!("CARGO_BIN_EXE_contextosd"))
            .arg("--check-config")
            .arg(&path)
            .current_dir(root())
            .env("CONTEXTOS_AUDIT_SEED", "11".repeat(32))
            .env("CONTEXTOS_CA_BUNDLE", bundle)
            .output()
            .unwrap();
        (
            output.status.success(),
            String::from_utf8_lossy(&output.stdout).into_owned() + &String::from_utf8_lossy(&output.stderr),
        )
    };
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    let empty = dir.join("no-certificates.pem");
    std::fs::write(&empty, "not a certificate\n").unwrap();
    let (ok, text) = run(&empty);
    assert!(!ok && text.contains("CONTEXTOS_CA_BUNDLE"), "{text}");
    // Any PEM certificate counts; the repository's test vectors have none, so reuse a
    // public root from the platform when there is one.
    let system = ["/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt"]
        .into_iter()
        .map(std::path::Path::new)
        .find(|p| p.exists());
    if let Some(bundle) = system {
        let (ok, text) = run(bundle);
        assert!(ok, "{text}");
        assert!(
            text.contains("private CA certificate(s) trusted from CONTEXTOS_CA_BUNDLE"),
            "{text}"
        );
    }
}

#[test]
fn readiness_required_refuses_the_quickstart_refund_and_names_each_gap() {
    let path = config("check-readiness.toml", "127.0.0.1:0");
    let text = std::fs::read_to_string(&path).unwrap() + "\n[readiness]\n";
    std::fs::write(&path, text).unwrap();
    let (ok, text) = check(&path, Some(&"11".repeat(32)));
    assert!(!ok, "{text}");
    for expected in [
        "workflow readiness (required): ",
        "adp_payments.issue_refund [finality]: no recovery.completion",
        "adp_payments.issue_refund [witness]: no outcome contract",
        "adp_payments.issue_refund [owner]: no [[guarantees]] entry covers it",
        "deployment [evidence]: evidence = \"caller\"",
        "requirement identity_verified [evidence]",
    ] {
        assert!(text.contains(expected), "{expected} missing from {text}");
    }
}

#[test]
fn readiness_report_warns_and_passes() {
    let path = config("check-readiness-report.toml", "127.0.0.1:0");
    let text = std::fs::read_to_string(&path).unwrap() + "\n[readiness]\nmode = \"report\"\n";
    std::fs::write(&path, text).unwrap();
    let (ok, text) = check(&path, Some(&"11".repeat(32)));
    assert!(ok, "{text}");
    assert!(text.contains("warning: workflow readiness (report): "), "{text}");
    assert!(
        text.contains("warning: readiness: adp_payments.issue_refund [witness]"),
        "{text}"
    );
}

/// The quickstart with a starter profile from deploy/profiles appended.
fn with_profile(name: &str, profile: &str) -> PathBuf {
    let path = config(name, "127.0.0.1:0");
    let text = std::fs::read_to_string(&path).unwrap()
        + "\n"
        + &std::fs::read_to_string(root().join("deploy/profiles").join(profile)).unwrap();
    std::fs::write(&path, text).unwrap();
    path
}

#[test]
fn the_observe_first_profile_starts_the_quickstart_and_reports_its_gaps() {
    let (ok, text) = check(
        &with_profile("check-observe-first.toml", "observe-first.toml"),
        Some(&"11".repeat(32)),
    );
    assert!(ok, "{text}");
    assert!(text.contains("warning: workflow readiness (report): "), "{text}");
    assert!(
        text.contains("warning: readiness: adp_payments.issue_refund [intent]"),
        "{text}"
    );
}

#[test]
fn the_enforced_profile_refuses_the_quickstart_until_its_gaps_are_closed() {
    let seed = "11".repeat(32);
    let path = with_profile("check-consequential.toml", "consequential-tools.toml");
    let (ok, text) = check(&path, Some(&seed));
    assert!(!ok, "{text}");
    assert!(text.contains("agent binding is required"), "{text}");

    // With the admitting key bound to its agent, readiness lists what is left.
    let bound = std::fs::read_to_string(&path).unwrap().replacen(
        "principal_id = \"svc_quickstart\"",
        "principal_id = \"svc_quickstart\"\nagent_ids = [\"agt_support\"]",
        1,
    );
    std::fs::write(&path, bound).unwrap();
    let (ok, text) = check(&path, Some(&seed));
    assert!(!ok, "{text}");
    for expected in [
        "workflow readiness (required): ",
        "adp_payments.issue_refund [intent]: no intent key",
        "adp_payments.issue_refund [witness]: no outcome contract",
    ] {
        assert!(text.contains(expected), "{expected} missing from {text}");
    }
}

/// The quickstart configuration with `packs` from `deploy/profiles/controls` appended.
fn with_controls(name: &str, packs: &[&str]) -> PathBuf {
    let path = config(name, "127.0.0.1:0");
    let mut text = std::fs::read_to_string(&path).unwrap();
    for pack in packs {
        text.push('\n');
        text.push_str(&std::fs::read_to_string(root().join("deploy/profiles/controls").join(pack)).unwrap());
    }
    std::fs::write(&path, text).unwrap();
    path
}

#[test]
fn every_control_pack_starts_the_quickstart_alone_and_together() {
    let seed = "11".repeat(32);
    let mut packs: Vec<String> = std::fs::read_dir(root().join("deploy/profiles/controls"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| std::path::Path::new(n).extension().is_some_and(|x| x == "toml"))
        .collect();
    packs.sort();
    assert_eq!(packs.len(), 7, "{packs:?}");
    for pack in &packs {
        let (ok, text) = check(&with_controls(&format!("check-control-{pack}"), &[pack]), Some(&seed));
        assert!(ok, "{pack}: {text}");
    }
    // data-egress and pii-touch are alternatives (both set [guards.information_flow]).
    let together: Vec<&str> = packs
        .iter()
        .map(String::as_str)
        .filter(|p| *p != "data-egress.toml")
        .collect();
    let (ok, text) = check(&with_controls("check-controls-all.toml", &together), Some(&seed));
    assert!(ok, "{text}");
}

#[test]
fn several_tenants_without_quarantine_releasers_are_warned() {
    let other_tenant = format!(
        "\n[[api_keys]]\nkey_sha256 = \"sha256:{}\"\ntenant_id = \"tenant_other\"\nprincipal_id = \"svc_other_ops\"\nscopes = [\"control\"]\n",
        "cd".repeat(32)
    );
    let warning = "warning: several tenants and no [guards] quarantine_releasers";
    let one = config("check-quarantine-one.toml", "127.0.0.1:0");
    let (ok, text) = check(&one, Some(&"11".repeat(32)));
    assert!(ok && !text.contains(warning), "{text}");

    let several = config("check-quarantine-several.toml", "127.0.0.1:0");
    let base = std::fs::read_to_string(&several).unwrap();
    std::fs::write(&several, format!("{base}{other_tenant}")).unwrap();
    let (ok, text) = check(&several, Some(&"11".repeat(32)));
    assert!(ok && text.contains(warning), "{text}");

    let named = config("check-quarantine-named.toml", "127.0.0.1:0");
    let named_text = format!(
        "{}{other_tenant}\n[guards]\nquarantine_releasers = [{{ tenant_id = \"tenant_a\", principal_id = \"svc_oncall\" }}]\n",
        std::fs::read_to_string(&named).unwrap()
    );
    std::fs::write(&named, named_text).unwrap();
    let (ok, text) = check(&named, Some(&"11".repeat(32)));
    assert!(ok && !text.contains(warning), "{text}");
}
