//! Deployment and startup requirements.

use std::sync::Arc;
use std::time::Duration;

use contextos_store::{MemoryLog, MemoryStore};
use contextosd::runtime::dispatch_setup_from_config;
use contextosd::{Config, router};
use serde_json::{Value, json};

use crate::harness::*;

#[tokio::test]
async fn deployment_without_effect_controls_cannot_admit_effectful_runs() {
    let w = world(&ALL_CONTROLS[..5]).await;
    let response = reqwest::Client::new()
        .post(format!("{}/v1/runs", w.base))
        .bearer_auth("acme-key")
        .json(&run_body("run_x", 1200))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 422);
    let error: Value = response.json().await.unwrap();
    assert_eq!(error["error"]["code"], "contract_rejected");
    assert!(error["error"]["detail"].to_string().contains("effects.reconciled"));
}

#[tokio::test]
async fn startup_can_require_schemas_on_effectful_tools() {
    let (mut config, _) = world_setup(&ALL_CONTROLS).await;
    assert!(dispatch_setup_from_config(&config).is_ok(), "off by default");
    config.guards.require_tool_schemas = true;
    let refused = dispatch_setup_from_config(&config).err().unwrap();
    assert!(refused.contains("needs input_schema and output_schema"), "{refused}");

    // With an output schema next to the input schema, it starts.
    let path = &config.capabilities[0];
    let mut manifest: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    manifest["output_schema"] = json!({"type": "object", "properties": {"refund_id": {"type": "string"}}});
    std::fs::write(path, manifest.to_string()).unwrap();
    assert!(dispatch_setup_from_config(&config).is_ok());
}

#[tokio::test]
async fn a_drafted_manifest_is_refused_until_every_review_field_is_decided() {
    let (config, _) = world_setup(&ALL_CONTROLS).await;
    let path = &config.capabilities[0];
    let reviewed = std::fs::read_to_string(path).unwrap();
    let mut manifest: Value = serde_json::from_str(&reviewed).unwrap();
    // A placeholder that would otherwise parse: a description agents would read.
    manifest["description"] = json!("REVIEW: write what agents should read");
    std::fs::write(path, manifest.to_string()).unwrap();
    let refused = dispatch_setup_from_config(&config).err().unwrap();
    assert!(refused.contains("still marked \"REVIEW:\" (/description)"), "{refused}");

    std::fs::write(path, reviewed).unwrap();
    assert!(dispatch_setup_from_config(&config).is_ok());
}

#[tokio::test]
async fn effectful_mcp_tools_need_a_completion_contract_in_production() {
    let (mut config, _) = world_setup(&ALL_CONTROLS).await;
    assert!(!config.require_completion_contracts(), "off in development");
    config.server.mode = contextosd::config::Mode::Production;
    assert!(config.require_completion_contracts(), "on in production");
    config.server.mode = contextosd::config::Mode::Development;
    config.guards.require_completion_contracts = Some(true);
    let refused = dispatch_setup_from_config(&config).err().unwrap();
    assert!(refused.contains("require_completion_contracts"), "{refused}");

    // With the state the tool reports and the states that settle it, it starts.
    let path = &config.capabilities[0];
    let mut manifest: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    manifest["recovery"]["completion"] = json!({"state_pointer": "/status", "confirmed": ["succeeded"]});
    std::fs::write(path, manifest.to_string()).unwrap();
    assert!(dispatch_setup_from_config(&config).is_ok());
}

#[tokio::test]
async fn only_mcp_capabilities_may_pin_an_upstream_tool() {
    let (mut config, _) = world_setup(&ALL_CONTROLS).await;
    let path = config.capabilities[0].clone();
    let mut manifest: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    manifest["upstream_tool_digest"] = json!(format!("sha256:{}", "a".repeat(64)));
    std::fs::write(&path, manifest.to_string()).unwrap();
    assert!(dispatch_setup_from_config(&config).is_ok(), "pinned on its MCP adapter");
    // On an HTTP adapter the pin could never be checked, so every call would be refused.
    config.adapters[0].kind = contextosd::config::AdapterKind::Http;
    let refused = dispatch_setup_from_config(&config).err().unwrap();
    assert!(refused.contains("is not an MCP adapter"), "{refused}");
}

#[tokio::test]
async fn production_requires_pins_and_a_stated_role() {
    let (mut config, _) = world_setup(&ALL_CONTROLS).await;
    // Development defaults: neither required.
    assert_eq!(config.required_release_refs(), [] as [String; 0]);
    assert!(!config.require_user_role());
    // Production defaults: both, unless opted out explicitly.
    config.server.mode = contextosd::config::Mode::Production;
    assert_eq!(config.required_release_refs(), ["model_profile", "evaluator_suite"]);
    assert!(config.require_user_role());
    let floors = config
        .completion_score_floors()
        .expect("judged before completion in production");
    assert_eq!((floors.policy_floor, floors.safety_floor), (1.0, 0.9));
    config.guards.required_release_refs = Some(vec![]);
    config.guards.require_user_role = Some(false);
    config.guards.completion_requires_scores = Some(contextosd::config::CompletionScores::Enabled(false));
    assert!(config.required_release_refs().is_empty() && !config.require_user_role());
    assert!(config.completion_score_floors().is_none(), "opted out explicitly");

    // `true`, `false` and explicit floors all parse.
    let parsed = |guards: &str| {
        Config::parse(&format!(
            "[server]\nlisten = \"127.0.0.1:0\"\n[store]\nkind = \"memory\"\n[audit]\nsigning_seed_env = \"X\"\nkey_id = \"k\"\n\
             [support]\nimplementation_id = \"x\"\nimplementation_version = \"1\"\nprofiles = []\ncontrols = []\n[guards]\n{guards}\n"
        ))
        .unwrap()
        .completion_score_floors()
        .map(|f| (f.policy_floor, f.safety_floor))
    };
    assert_eq!(parsed("completion_requires_scores = true"), Some((1.0, 0.9)));
    assert_eq!(parsed("completion_requires_scores = false"), None);
    assert_eq!(
        parsed("completion_requires_scores = { policy_floor = 0.8, safety_floor = 0.7 }"),
        Some((0.8, 0.7))
    );

    // Admission refuses a run whose user claims state no role.
    let (mut config, _) = world_setup(&ALL_CONTROLS).await;
    config.guards.require_user_role = Some(true);
    let state = replica_state(&config, Arc::new(MemoryStore::new()), Arc::new(MemoryLog::new()));
    let base = serve(router(state, Duration::from_secs(10))).await;
    let plain = reqwest::Client::new();
    let mut roleless = run_body("run_roleless", 1200);
    roleless["run_context"]["user"].as_object_mut().unwrap().remove("role");
    let refused = plain
        .post(format!("{base}/v1/runs"))
        .bearer_auth("acme-key")
        .json(&roleless)
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status(), 422);
    assert_eq!(
        refused.json::<Value>().await.unwrap()["error"]["code"],
        "user_role_missing"
    );
    let mut invisible = run_body("run_invisible_role", 1200);
    invisible["run_context"]["user"]["role"] = json!("\u{200B}");
    let refused = plain
        .post(format!("{base}/v1/runs"))
        .bearer_auth("acme-key")
        .json(&invisible)
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status(), 422, "an invisible character is not a role");
    let admitted = plain
        .post(format!("{base}/v1/runs"))
        .bearer_auth("acme-key")
        .json(&run_body("run_with_role", 1200))
        .send()
        .await
        .unwrap();
    assert_eq!(admitted.status(), 201, "{}", admitted.text().await.unwrap());
}

#[tokio::test]
async fn effectful_http_capabilities_need_a_reported_state_contract() {
    let (mut config, _) = world_setup(&ALL_CONTROLS).await;
    let path = config.capabilities[0].clone();
    let mut manifest: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let adapter_id = manifest["adapter_id"].as_str().unwrap().to_owned();
    let adapter = config.adapters.iter_mut().find(|a| a.id == adapter_id).unwrap();
    adapter.kind = contextosd::config::AdapterKind::Http;
    // An HTTP success status cannot confirm the refund on its own.
    let refused = dispatch_setup_from_config(&config).err().unwrap();
    assert!(refused.contains("needs recovery.completion"), "{refused}");

    manifest["recovery"]["completion"] = json!({"status_tool": "refund_status", "state_pointer": "/status",
        "confirmed": ["succeeded"], "not_applied": ["canceled"]});
    std::fs::write(&path, manifest.to_string()).unwrap();
    assert!(dispatch_setup_from_config(&config).is_ok());
}

#[tokio::test]
async fn a_retired_capability_version_is_loaded_for_recovery_only() {
    let (mut config, _) = world_setup(&ALL_CONTROLS).await;
    config.guards.require_completion_contracts = Some(true);
    let path = config.capabilities[0].clone();
    let old: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let mut current = old.clone();
    current["capability_version"] = json!("4");
    current["capability_ref"] = artifact("capability", "issue_refund@4");
    current["recovery"]["completion"] = json!({"state_pointer": "/status", "confirmed": ["succeeded"]});
    std::fs::write(&path, current.to_string()).unwrap();
    let retired = path.with_file_name("issue_refund@3.json");
    std::fs::write(&retired, old.to_string()).unwrap();
    config.retired_capabilities = vec![retired.clone()];
    // Startup guards cover what is dispatched; the retired version has no completion
    // contract and still loads.
    let setup = dispatch_setup_from_config(&config).unwrap().unwrap();
    assert_eq!(setup.retired.len(), 1);
    assert_eq!(setup.manifests.len(), 1);

    std::fs::write(&retired, "{}").unwrap();
    let refused = dispatch_setup_from_config(&config).err().unwrap();
    assert!(refused.contains("issue_refund@3.json"), "{refused}");
}

#[tokio::test]
async fn an_oauth_adapter_needs_its_secret_and_no_fixed_token() {
    let (mut config, _) = world_setup(&ALL_CONTROLS).await;
    config.adapters[0].oauth = Some(contextosd::config::OAuthClientConfig {
        token_url: "https://idp.internal.example/oauth/token".into(),
        grant: contextosd::config::OAuthGrant::ClientCredentials,
        client_id: "contextos-gateway".into(),
        client_secret_env: Some("CONTEXTOS_TEST_UNSET_OAUTH_SECRET".into()),
        subject_token_file: None,
        subject_token_type: "urn:ietf:params:oauth:token-type:jwt".into(),
        audience: None,
        scope: None,
        resource: None,
        refresh_before_seconds: 60,
    });
    let missing = dispatch_setup_from_config(&config).err().unwrap();
    assert!(
        missing.contains("CONTEXTOS_TEST_UNSET_OAUTH_SECRET is not set"),
        "{missing}"
    );
    config.adapters[0].token_env = Some("CONTEXTOS_PAYMENTS_TOKEN".into());
    let both = dispatch_setup_from_config(&config).err().unwrap();
    assert!(both.contains("set one of token_env, oauth and credential"), "{both}");
}

#[tokio::test]
async fn approval_step_up_is_configured_and_checked_at_startup() {
    let (config, _) = world_setup(&ALL_CONTROLS).await;
    let with = |table: &str| Config::parse(&format!("{}\n{table}", config.source));
    let parsed = with(
        "[guards.approval_step_up]\namount_at_least = [{currency = \"USD\", minor_units = 100000}]\n\
         amr_values = [\"mfa\", \"hwk\"]\nmax_age_seconds = 300",
    )
    .unwrap();
    let policy = parsed.guards.approval_step_up.unwrap();
    assert_eq!(policy.amount_at_least[0].minor_units, 100_000);
    // A bare number names no currency.
    assert!(with("[guards.approval_step_up]\namount_at_least = 100000\namr_values = [\"mfa\"]").is_err());
    let refused = with("[guards.approval_step_up]\ncapabilities = [\"adp_payments.issue_refund\"]").unwrap_err();
    assert!(refused.to_string().contains("acr_values or amr_values"), "{refused}");
}

#[tokio::test]
async fn approval_review_is_configured_and_checked_at_startup() {
    let (config, _) = world_setup(&ALL_CONTROLS).await;
    let with = |table: &str| Config::parse(&format!("{}\n{table}", config.source));
    let parsed = with("[guards.approval_review]\nmin_review_seconds = 30").unwrap();
    assert_eq!(parsed.guards.approval_review.unwrap().min_review_seconds, 30);
    let refused = with("[guards.approval_review]\nmin_review_seconds = 0").unwrap_err();
    assert!(refused.to_string().contains("min_review_seconds"), "{refused}");
}

#[tokio::test]
async fn http_routes_are_checked_at_startup() {
    use contextosd::config::{AdapterKind, HttpRouteConfig};
    let (mut config, _) = world_setup(&ALL_CONTROLS).await;
    let route = |path: &str| HttpRouteConfig {
        tool: "issue_refund".into(),
        method: "POST".into(),
        path: path.into(),
        query: vec![],
        headers: std::collections::BTreeMap::new(),
    };
    // Routes only shape HTTP requests.
    config.adapters[0].routes = vec![route("orders/{order_id}/refunds")];
    let refused = dispatch_setup_from_config(&config).err().unwrap();
    assert!(refused.contains("routes apply only to http adapters"), "{refused}");

    config.adapters[0].kind = AdapterKind::Http;
    for (routes, expected) in [
        (vec![route("../admin")], "is not allowed"),
        (vec![route("https://elsewhere/x")], "must be relative"),
        (
            vec![route("orders/{order_id}"), route("orders/{order_id}/refunds")],
            "not a unique tool name",
        ),
        (
            vec![HttpRouteConfig {
                headers: [("Authorization".to_owned(), "token".to_owned())].into(),
                ..route("orders/{order_id}/refunds")
            }],
            "cannot be taken from an argument",
        ),
    ] {
        config.adapters[0].routes = routes;
        let refused = dispatch_setup_from_config(&config).err().unwrap();
        assert!(refused.contains(expected), "{refused}");
    }
}

#[tokio::test]
async fn session_mcp_upstreams_are_checked_at_startup() {
    use contextosd::config::{AdapterKind, McpProtocolConfig};
    let (mut config, _) = world_setup(&ALL_CONTROLS).await;
    config.adapters[0].mcp_protocol = Some(McpProtocolConfig::Session);
    assert!(dispatch_setup_from_config(&config).is_ok());
    // A session is bound to one server.
    config.adapters[0].fallback_endpoints = vec!["http://127.0.0.1:9/mcp".into()];
    let refused = dispatch_setup_from_config(&config).err().unwrap();
    assert!(refused.contains("a session is bound to one server"), "{refused}");
    config.adapters[0].fallback_endpoints.clear();
    config.adapters[0].kind = AdapterKind::Http;
    let refused = dispatch_setup_from_config(&config).err().unwrap();
    assert!(
        refused.contains("mcp_protocol applies only to mcp adapters"),
        "{refused}"
    );
}

#[tokio::test]
async fn stdio_mcp_upstreams_are_checked_at_startup() {
    use contextosd::config::{McpProtocolConfig, McpStdioConfig};
    use contextosd::upstream_adapters::process_command_with;
    let (mut config, _) = world_setup(&ALL_CONTROLS).await;
    let stdio = McpStdioConfig {
        command: "/usr/local/bin/tickets-mcp".into(),
        args: vec!["--stdio".into()],
        env: [("LOG_LEVEL".to_owned(), "info".to_owned())].into(),
        pass_env: vec!["TICKETS_TOKEN".into()],
        cwd: None,
    };
    let adapter = &mut config.adapters[0];
    adapter.mcp_protocol = Some(McpProtocolConfig::Stdio);
    let refused = dispatch_setup_from_config(&config).err().unwrap();
    assert!(refused.contains("needs [adapters.stdio]"), "{refused}");
    config.adapters[0].stdio = Some(stdio.clone());
    // A stdio server takes its secrets from its environment, not from the adapter.
    let refused = dispatch_setup_from_config(&config).err().unwrap();
    assert!(
        refused.contains("endpoint does not apply to a stdio server"),
        "{refused}"
    );
    config.adapters[0].endpoint.clear();
    config.adapters[0].token_env = Some("TOKEN".into());
    let refused = dispatch_setup_from_config(&config).err().unwrap();
    assert!(refused.contains("token_env does not apply"), "{refused}");
    config.adapters[0].token_env = None;

    let env = |name: &str| (name == "TICKETS_TOKEN").then(|| "s3cret".to_owned());
    let built = process_command_with(&config.adapters[0], &stdio, &env).unwrap();
    assert_eq!(
        built.env,
        [
            ("LOG_LEVEL".to_owned(), "info".to_owned()),
            ("TICKETS_TOKEN".to_owned(), "s3cret".to_owned())
        ]
    );
    let none = |_: &str| None;
    let refused = process_command_with(&config.adapters[0], &stdio, &none).unwrap_err();
    assert!(refused.contains("TICKETS_TOKEN is not set"), "{refused}");
    for (bad, expected) in [
        (
            McpStdioConfig {
                command: "tickets-mcp".into(),
                ..stdio.clone()
            },
            "absolute path",
        ),
        (
            McpStdioConfig {
                pass_env: vec!["LOG_LEVEL".into()],
                ..stdio.clone()
            },
            "invalidly or twice",
        ),
        (
            McpStdioConfig {
                cwd: Some("work".into()),
                ..stdio.clone()
            },
            "stdio.cwd",
        ),
    ] {
        let refused = process_command_with(&config.adapters[0], &bad, &env).unwrap_err();
        assert!(refused.contains(expected), "{refused}");
    }

    // The stdio section belongs to the stdio protocol only.
    config.adapters[0].mcp_protocol = None;
    config.adapters[0].endpoint = "http://127.0.0.1:9/mcp".into();
    let refused = dispatch_setup_from_config(&config).err().unwrap();
    assert!(refused.contains("needs mcp_protocol = \"stdio\""), "{refused}");
}
