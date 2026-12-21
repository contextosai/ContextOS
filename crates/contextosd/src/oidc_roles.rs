//! Roles from an identity provider: an issuer maps values of one claim (a group or an
//! IdP role) to [roles](crate::roles), tenant-bound or deployment-wide.
//!
//! ```toml
//! [[oidc]]
//! issuer = "https://id.example.com/realms/acme"
//! role_claim = "groups"
//! role_map = { "agent-hosts" = ["agent_runtime"], "audit" = ["auditor"] }
//! deployment_role_map = { "platform-oncall" = ["operator"] }
//! ```
//!
//! The token's scopes are those of its scope claim and those of every role its claim
//! values map to. A token whose role-derived scopes would combine conflicting duties
//! ([`crate::roles::conflict`]) is refused; each mapping is also checked at load.

use std::collections::BTreeMap;

use serde_json::Value;

use crate::oidc::OidcConfig;
use crate::oidc_claims::{resolve, strings, valid_path};
use crate::roles::{Grant, Roles, conflict};

/// Checks an issuer's role mappings against the role table.
pub fn check(issuer: &OidcConfig, roles: &Roles) -> Result<(), String> {
    let who = &issuer.issuer;
    let mapped = !issuer.role_map.is_empty() || !issuer.deployment_role_map.is_empty();
    match &issuer.role_claim {
        None if mapped => return Err(format!("oidc issuer {who}: role_map needs role_claim")),
        Some(path) if !valid_path(path) => return Err(format!("oidc issuer {who}: invalid claim path {path:?}")),
        _ => {}
    }
    for (deployment, map) in [(false, &issuer.role_map), (true, &issuer.deployment_role_map)] {
        for (value, names) in map {
            let (tenant, wide): (&[String], &[String]) = if deployment { (&[], names) } else { (names, &[]) };
            let grant = roles
                .grant(&[], tenant, wide)
                .map_err(|e| format!("oidc issuer {who}: {value}: {e}"))?;
            if let Some(duty) = conflict(grant.scopes.iter().map(String::as_str)) {
                return Err(format!(
                    "oidc issuer {who}: {value} cannot both {duty} and admit or dispatch"
                ));
            }
        }
    }
    Ok(())
}

fn mapped(map: &BTreeMap<String, Vec<String>>, values: &[&str]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for v in values {
        for name in map.get(*v).into_iter().flatten() {
            if !out.contains(name) {
                out.push(name.clone());
            }
        }
    }
    out
}

/// The token's grant: `direct` scopes from its scope claim, and the roles its role
/// claim maps to. `None` refuses the token.
pub fn grant(issuer: &OidcConfig, roles: &Roles, claims: &Value, direct: Vec<String>) -> Option<Grant> {
    let Some(path) = &issuer.role_claim else {
        return Some(Grant {
            scopes: direct,
            ..Grant::default()
        });
    };
    let values = strings(resolve(claims, path));
    let tenant = mapped(&issuer.role_map, &values);
    let wide = mapped(&issuer.deployment_role_map, &values);
    if tenant.is_empty() && wide.is_empty() {
        return Some(Grant {
            scopes: direct,
            ..Grant::default()
        });
    }
    let grant = roles.grant(&direct, &tenant, &wide).ok()?;
    conflict(grant.scopes.iter().map(String::as_str))
        .is_none()
        .then_some(grant)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn issuer(extra: &str) -> OidcConfig {
        toml::from_str(&format!(
            "issuer = \"https://id.example\"\naudience = \"contextos\"\ntenants = [\"t\"]\n{extra}"
        ))
        .unwrap()
    }

    #[test]
    fn mappings_are_checked_at_load() {
        let roles = Roles::default();
        assert!(
            check(&issuer("role_map = { a = [\"auditor\"] }"), &roles)
                .unwrap_err()
                .contains("needs role_claim")
        );
        assert!(
            check(
                &issuer("role_claim = \"groups\"\nrole_map = { a = [\"ghost\"] }"),
                &roles
            )
            .unwrap_err()
            .contains("unknown role")
        );
        assert!(
            check(
                &issuer("role_claim = \"groups\"\nrole_map = { a = [\"agent_runtime\", \"evaluator\"] }"),
                &roles
            )
            .unwrap_err()
            .contains("cannot both evaluate")
        );
        assert!(
            check(
                &issuer("role_claim = \"groups\"\ndeployment_role_map = { a = [\"auditor\"] }"),
                &roles
            )
            .unwrap_err()
            .contains("control")
        );
        assert!(
            check(
                &issuer("role_claim = \"groups\"\nrole_map = { a = [\"auditor\"] }"),
                &roles
            )
            .is_ok()
        );
    }

    #[test]
    fn claim_values_add_role_scopes() {
        let roles = Roles::default();
        let i = issuer(
            "role_claim = \"realm_access.roles\"\nrole_map = { hosts = [\"agent_runtime\"] }\ndeployment_role_map = { oncall = [\"operator\"] }",
        );
        let claims = json!({"realm_access": {"roles": ["hosts", "other"]}});
        let g = grant(&i, &roles, &claims, vec!["audit:read".into()]).unwrap();
        assert!(g.scopes.contains(&"admit".to_owned()) && g.scopes.contains(&"audit:read".to_owned()));
        assert_eq!((g.roles, g.deployment), (vec!["agent_runtime".to_owned()], false));
        let g = grant(&i, &roles, &json!({"realm_access": {"roles": ["oncall"]}}), Vec::new()).unwrap();
        assert!(g.deployment && g.scopes.contains(&"control".to_owned()));
        let none = grant(&i, &roles, &json!({}), vec!["compile".into()]).unwrap();
        assert_eq!(none.scopes, ["compile"]);
        // Roles that together run agents and grade them refuse the token.
        let both = issuer("role_claim = \"g\"\nrole_map = { hosts = [\"agent_runtime\"], judges = [\"evaluator\"] }");
        assert!(grant(&both, &roles, &json!({"g": ["hosts", "judges"]}), Vec::new()).is_none());
    }
}
