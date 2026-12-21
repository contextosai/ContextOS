//! Configuration review: diff classification and validation.

use super::*;

fn config(extra: &str) -> Config {
    Config::parse(&format!(
        r#"
        [server]
        listen = "127.0.0.1:0"
        [store]
        kind = "memory"
        [audit]
        signing_seed_env = "SEED"
        key_id = "k"
        [support]
        implementation_id = "contextos-rs"
        implementation_version = "0.1.0"
        profiles = ["contextos.core"]
        controls = []
        {extra}
        "#
    ))
    .unwrap()
}

fn changes(base: &str, next: &str) -> Vec<Change> {
    diff(&effective(&config(base)), &effective(&config(next)))
}

#[test]
fn identical_configurations_have_no_changes() {
    assert_eq!(changes("", ""), [] as [Change; 0]);
    // Spelling out a default is not a change of the effective configuration.
    assert_eq!(
        changes("", "[guards]\nrefuse_repeated_effects = true"),
        [] as [Change; 0]
    );
}

#[test]
fn shared_guarantee_changes_surface_weakened_or_changed_protection() {
    let rule = "[[guarantees]]\nid='refunds'\ncapability_ids=['payments.refund']\nresource_pointer='/order'\namount_pointer='/amount'\nlimit=100\nunit='USD_minor'";
    assert!(changes(rule, "").iter().any(|c| c.effect == "loosens"));
    assert!(
        changes(rule, &rule.replace("limit=100", "limit=200"))
            .iter()
            .any(|c| c.effect == "loosens")
    );
    assert!(
        changes(rule, &rule.replace("/order", "/customer"))
            .iter()
            .any(|c| c.effect == "loosens")
    );
    assert!(
        changes(rule, &rule.replace("limit=100", "limit=50"))
            .iter()
            .any(|c| c.effect == "tightens")
    );
}

#[test]
fn weakening_guards_loosens_and_strengthening_tightens() {
    let off = changes(
        "",
        "[guards]\nrefuse_repeated_effects = false\nidentical_tool_calls = 0\ntrust_supplied_memory = true",
    );
    let effects: Vec<(&str, &str)> = off.iter().map(|c| (c.path.as_str(), c.effect)).collect();
    assert!(effects.contains(&("guards.refuse_repeated_effects", "loosens")));
    assert!(effects.contains(&("guards.identical_tool_calls", "loosens")));
    assert!(effects.contains(&("guards.trust_supplied_memory", "loosens")));
    let on = changes(
        "",
        "[guards]\nrequire_tool_schemas = true\nidentical_tool_calls = 3\nrequire_task_authorization = true",
    );
    assert_eq!(on.len(), 3, "{on:?}");
    assert!(on.iter().all(|c| c.effect == "tightens"), "{on:?}");
    let scores = changes("", "[guards]\ncompletion_requires_scores = false");
    assert_eq!(scores[0].path, "guards.completion_requires_scores");
    assert_eq!(scores[0].effect, "loosens");
}

#[test]
fn credentials_and_scopes_are_compared_by_principal() {
    let key = |scopes: &str| {
        format!(
            "[[api_keys]]\nkey_sha256 = \"sha256:{}\"\ntenant_id = \"t\"\nprincipal_id = \"ops\"\nscopes = [{scopes}]",
            "a".repeat(64)
        )
    };
    let added = changes("", &key("\"control\""));
    assert_eq!(added.len(), 1);
    assert_eq!(
        (added[0].path.as_str(), added[0].effect),
        ("api_keys[t/ops]", "loosens")
    );
    let widened = changes(&key("\"control\""), &key("\"control\", \"config\""));
    assert_eq!(
        (widened[0].path.as_str(), widened[0].effect),
        ("api_keys[t/ops].scopes", "loosens")
    );
    assert_eq!(widened[0].to, json!(["config"]));
    let narrowed = changes(&key("\"control\", \"config\""), &key("\"control\""));
    assert_eq!(narrowed[0].effect, "tightens");
}

#[test]
fn the_review_names_loosenings_and_invalid_text() {
    let running = Running::of(&config(""));
    let bad = review(&running, "[server]\nlisten = 1");
    assert_eq!(bad["valid"], false);
    let text = config("[retention]\nrun_content_days = 30").source;
    let good = review(&running, &text);
    assert_eq!(good["valid"], true);
    assert_eq!(good["changes"][0]["effect"], "tightens");
    assert_eq!(good["identical"], false);
    assert_eq!(review(&running, &running.source)["identical"], true);
    let dev = review(
        &running,
        &config("")
            .source
            .replace("[server]", "[server]\nmode = \"development\""),
    );
    assert!(dev["loosening"].as_array().unwrap().contains(&json!("server.mode")));
}

#[test]
fn production_refuses_the_published_administrator_keys() {
    for raw in [
        "dev-admin-0123456789abcdef0123456789abcd",
        "dev-review-0123456789abcdef0123456789abc",
    ] {
        let error = Config::parse(&config("").source.replace(
            "controls = []",
            &format!(
                "controls = []\n[[api_keys]]\nkey_sha256 = \"{}\"\ntenant_id = \"t\"\nprincipal_id = \"p\"\nscopes = [\"config\"]",
                crate::auth::hash_api_key(raw)
            ),
        ))
        .unwrap_err();
        assert!(error.to_string().contains("published example key"), "{error}");
    }
}

#[test]
fn config_holders_do_not_run_agents() {
    let error = Config::parse(&config("").source.replace(
        "controls = []",
        &format!(
            "controls = []\n[[api_keys]]\nkey_sha256 = \"sha256:{}\"\ntenant_id = \"t\"\nprincipal_id = \"p\"\nscopes = [\"config\", \"dispatch\"]",
            "b".repeat(64)
        ),
    ))
    .unwrap_err();
    assert!(error.to_string().contains("cannot both hold config"), "{error}");
}
