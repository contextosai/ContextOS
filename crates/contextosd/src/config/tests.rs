//! Configuration parsing and checks.

use super::*;

const EXAMPLE: &str = include_str!("../../../../deploy/contextosd.example.toml");

#[test]
fn the_example_parses_and_unknown_scopes_are_refused() {
    Config::parse(EXAMPLE).unwrap();
    let typo = EXAMPLE.replace(r#""audit:read"]"#, r#""audit_read"]"#);
    assert_ne!(typo, EXAMPLE);
    let error = Config::parse(&typo).unwrap_err().to_string();
    assert!(error.contains("unknown scope"), "{error}");
    let second_key = format!(
        "{EXAMPLE}\n[[api_keys]]\nkey_sha256 = \"sha256:{}\"\ntenant_id = \"tenant_acme_prod\"\nprincipal_id = \"svc_orchestrator\"\nscopes = [\"evaluate\"]\n",
        "1".repeat(64)
    );
    let error = Config::parse(&second_key).unwrap_err().to_string();
    assert!(error.contains("cannot both evaluate"), "{error}");
    // Whoever runs a task cannot also widen it.
    let authorizer = second_key.replace(r#"scopes = ["evaluate"]"#, r#"scopes = ["authorize"]"#);
    let error = Config::parse(&authorizer).unwrap_err().to_string();
    assert!(error.contains("cannot both authorize tasks"), "{error}");
    // Nor attest that its effects did not apply.
    let attester = second_key.replace(r#"scopes = ["evaluate"]"#, r#"scopes = ["attest"]"#);
    let error = Config::parse(&attester).unwrap_err().to_string();
    assert!(error.contains("cannot both attest absence"), "{error}");
    // Published example keys are refused in production (the example file is).
    let published = EXAMPLE.replace(
        &format!("sha256:{}", "0".repeat(64)),
        &crate::auth::hash_api_key("dev-key-0123456789abcdef0123456789abcdef"),
    );
    assert_ne!(published, EXAMPLE);
    let error = Config::parse(&published).unwrap_err().to_string();
    assert!(error.contains("published example key"), "{error}");
    // The same principal_id in another tenant is a distinct principal.
    let other_tenant = format!(
        "{EXAMPLE}\n[[api_keys]]\nkey_sha256 = \"sha256:{}\"\ntenant_id = \"tenant_other\"\nprincipal_id = \"svc_orchestrator\"\nscopes = [\"evaluate\"]\n",
        "2".repeat(64)
    );
    assert!(Config::parse(&other_tenant).is_ok());
    // Empty tenant_id or principal_id in runtime-wide privilege lists is refused.
    let empty_global =
        format!("{EXAMPLE}\n[kill_switch]\nglobal_principals = [{{ tenant_id = \"\", principal_id = \"ops\" }}]\n");
    assert!(Config::parse(&empty_global).is_err());
}

#[test]
fn a_production_server_does_not_start_on_the_memory_store() {
    let memory = EXAMPLE.replace(
        "kind = \"postgres\"\nurl_env = \"CONTEXTOS_DATABASE_URL\"\nmax_connections = 32",
        "kind = \"memory\"",
    );
    assert_ne!(memory, EXAMPLE);
    let production = Config::parse(&memory).unwrap();
    assert!(startup_refusal(&production).is_some_and(|r| r.contains("durable store")));
    let development = Config::parse(&memory.replace("mode = \"production\"", "mode = \"development\"")).unwrap();
    assert!(startup_refusal(&development).is_none());
    assert!(startup_refusal(&Config::parse(EXAMPLE).unwrap()).is_none());
}

#[test]
fn reserved_tenants_are_refused() {
    let reserved = EXAMPLE.replace("tenant_id = \"tenant_acme_prod\"", "tenant_id = \"_cluster\"");
    assert_ne!(reserved, EXAMPLE);
    let error = Config::parse(&reserved).unwrap_err().to_string();
    assert!(error.contains("reserved"), "{error}");
}
