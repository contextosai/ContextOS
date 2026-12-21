//! Named roles: a name for a set of scopes, bound to API keys and to identity-provider
//! claim values instead of listing scopes one by one.
//!
//! Built-in roles cover the usual duties; `[[roles]]` adds others:
//!
//! ```toml
//! [[roles]]
//! name = "refund_runtime"
//! scopes = ["admit", "dispatch"]
//!
//! [[api_keys]]
//! key_sha256 = "sha256:…"
//! tenant_id = "tenant_acme"
//! principal_id = "svc_refunds"
//! roles = ["refund_runtime"]
//! ```
//!
//! A binding is either tenant-bound (`roles`): the role's scopes, in the key's or
//! token's tenant; or deployment-wide (`deployment_roles`): the same scopes, and the
//! principal is also a platform operator for every tenant this runtime serves, so the
//! runtime-wide controls (the global kill switch, releasing a quarantine) accept it as
//! if it were listed in `[kill_switch] global_principals` and `[guards]
//! quarantine_releasers`. Every request is still bound to the caller's own tenant.
//!
//! Scopes listed directly keep working; a caller's effective scopes are the union.
//! Separation of duties is checked on effective scopes, so a role cannot combine what
//! the scopes may not ([`conflict`]).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::oidc::KNOWN_SCOPES;

/// The built-in roles and their scopes.
pub const BUILT_IN: [(&str, &[&str]); 6] = [
    (
        "agent_runtime",
        &["compile", "admit", "dispatch", "reconcile", "outcome:report"],
    ),
    ("operator", &["control", "audit:read", "reconcile"]),
    ("auditor", &["audit:read"]),
    ("config_admin", &["config", "audit:read"]),
    ("approver", &["authorize"]),
    ("evaluator", &["evaluate"]),
];

/// Custom roles at most.
const MAX_ROLES: usize = 64;

/// `[[roles]]`: a named set of scopes.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RoleConfig {
    /// The role's name, as keys and identity-provider mappings reference it. Must not be
    /// a built-in role's name.
    pub name: String,
    /// The scopes it grants.
    pub scopes: Vec<String>,
}

/// Duties a principal that admits or dispatches runs may not also hold, with how the
/// refusal names each.
const DUTIES: [(&[&str], &str); 5] = [
    (&["evaluate", "meter"], "evaluate or meter"),
    (&["break_glass"], "open break-glass"),
    (&["authorize"], "authorize tasks"),
    (&["attest"], "attest absence"),
    (&["config"], "hold config"),
];

/// The duty `scopes` hold that may not be combined with running agents, if they also
/// run agents (`admit` or `dispatch`): an evaluator does not grade its own runs, whoever
/// lifts guards, widens tasks, attests absence or changes configuration does not act
/// under them.
pub fn conflict<'a>(scopes: impl IntoIterator<Item = &'a str>) -> Option<&'static str> {
    let scopes: BTreeSet<&str> = scopes.into_iter().collect();
    if !scopes.contains("admit") && !scopes.contains("dispatch") {
        return None;
    }
    DUTIES
        .iter()
        .find(|(held, _)| held.iter().any(|s| scopes.contains(s)))
        .map(|(_, name)| *name)
}

/// The roles a deployment knows: built-in and configured.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Roles {
    custom: BTreeMap<String, Vec<String>>,
}

impl Roles {
    /// Checks `[[roles]]` and returns the table. Refuses unknown or conflicting scopes,
    /// duplicate names and names that shadow a built-in role.
    pub fn new(configured: &[RoleConfig]) -> Result<Self, String> {
        if configured.len() > MAX_ROLES {
            return Err(format!("at most {MAX_ROLES} [[roles]]"));
        }
        let mut custom = BTreeMap::new();
        for role in configured {
            let name = role.name.as_str();
            if name.is_empty()
                || name.len() > 64
                || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-.:".contains(&b))
            {
                return Err(format!(
                    "role name {name:?} must be 1 to 64 letters, digits, _ - . or :"
                ));
            }
            if BUILT_IN.iter().any(|(b, _)| *b == name) {
                return Err(format!("role {name} is built in; choose another name"));
            }
            if role.scopes.is_empty() {
                return Err(format!("role {name} grants no scopes"));
            }
            if let Some(unknown) = role.scopes.iter().find(|s| !KNOWN_SCOPES.contains(&s.as_str())) {
                return Err(format!("role {name} has unknown scope {unknown:?}"));
            }
            if let Some(duty) = conflict(role.scopes.iter().map(String::as_str)) {
                return Err(format!("role {name} cannot both {duty} and admit or dispatch"));
            }
            if custom.insert(name.to_owned(), role.scopes.clone()).is_some() {
                return Err(format!("role {name} is defined twice"));
            }
        }
        Ok(Self { custom })
    }

    /// The scopes of one role, if it exists.
    pub fn scopes_of(&self, name: &str) -> Option<Vec<String>> {
        BUILT_IN
            .iter()
            .find(|(b, _)| *b == name)
            .map(|(_, scopes)| scopes.iter().map(|s| (*s).to_owned()).collect())
            .or_else(|| self.custom.get(name).cloned())
    }

    /// `direct` scopes and those of every role in `roles`, in [`KNOWN_SCOPES`] order.
    /// Unknown role names are refused.
    pub fn effective<'a>(
        &self,
        direct: &[String],
        roles: impl IntoIterator<Item = &'a String>,
    ) -> Result<Vec<String>, String> {
        let mut held: BTreeSet<String> = direct.iter().cloned().collect();
        for name in roles {
            held.extend(self.scopes_of(name).ok_or_else(|| format!("unknown role {name:?}"))?);
        }
        Ok(KNOWN_SCOPES
            .iter()
            .filter(|s| held.contains(**s))
            .map(|s| (*s).to_owned())
            .collect())
    }

    /// Whether `roles` (deployment-wide bindings) grant a runtime-wide duty: `control`.
    pub fn grants_control<'a>(&self, roles: impl IntoIterator<Item = &'a String>) -> bool {
        roles
            .into_iter()
            .any(|r| self.scopes_of(r).is_some_and(|s| s.iter().any(|s| s == "control")))
    }
}

/// What a credential's role bindings resolve to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Grant {
    /// Every scope, direct and from roles.
    pub scopes: Vec<String>,
    /// The roles bound, tenant-bound then deployment-wide.
    pub roles: Vec<String>,
    /// Whether a deployment-wide binding is among them.
    pub deployment: bool,
}

impl Roles {
    /// Resolves a binding: direct scopes, tenant-bound roles and deployment-wide roles.
    /// A deployment-wide binding must grant `control`, the only scope with a
    /// runtime-wide use; anything else would claim a reach it does not have.
    pub fn grant(&self, scopes: &[String], roles: &[String], deployment_roles: &[String]) -> Result<Grant, String> {
        if !deployment_roles.is_empty() && !self.grants_control(deployment_roles) {
            return Err("deployment_roles must include a role with the control scope".into());
        }
        let effective = self.effective(scopes, roles.iter().chain(deployment_roles))?;
        let mut names: Vec<String> = Vec::new();
        for r in roles.iter().chain(deployment_roles) {
            if !names.contains(r) {
                names.push(r.clone());
            }
        }
        Ok(Grant {
            scopes: effective,
            roles: names,
            deployment: !deployment_roles.is_empty(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn role(name: &str, scopes: &[&str]) -> RoleConfig {
        RoleConfig {
            name: name.into(),
            scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    #[test]
    fn built_in_roles_hold_known_scopes_and_no_conflicts() {
        for (name, scopes) in BUILT_IN {
            assert!(scopes.iter().all(|s| KNOWN_SCOPES.contains(s)), "{name}");
            assert_eq!(conflict(scopes.iter().copied()), None, "{name}");
        }
    }

    #[test]
    fn custom_roles_are_checked() {
        assert!(Roles::new(&[role("refunds", &["admit", "dispatch"])]).is_ok());
        let err = |r: &[RoleConfig]| Roles::new(r).unwrap_err();
        assert!(err(&[role("operator", &["control"])]).contains("built in"));
        assert!(err(&[role("x", &[])]).contains("no scopes"));
        assert!(err(&[role("x", &["admin"])]).contains("unknown scope"));
        assert!(err(&[role("x", &["control"]), role("x", &["config"])]).contains("twice"));
        assert!(err(&[role("bad name", &["control"])]).contains("must be"));
        assert_eq!(
            err(&[role("judge_runner", &["evaluate", "admit"])]),
            "role judge_runner cannot both evaluate or meter and admit or dispatch"
        );
    }

    #[test]
    fn effective_scopes_join_direct_scopes_and_roles() {
        let roles = Roles::new(&[role("reader", &["audit:read"])]).unwrap();
        let g = roles
            .grant(&["compile".into()], &["reader".into(), "approver".into()], &[])
            .unwrap();
        assert_eq!(g.scopes, ["compile", "audit:read", "authorize"]);
        assert_eq!(g.roles, ["reader", "approver"]);
        assert!(!g.deployment);
        assert!(
            roles
                .grant(&[], &["ghost".into()], &[])
                .unwrap_err()
                .contains("unknown role")
        );
    }

    #[test]
    fn a_deployment_binding_needs_control() {
        let roles = Roles::default();
        let g = roles.grant(&[], &[], &["operator".into()]).unwrap();
        assert!(g.deployment);
        assert!(g.scopes.contains(&"control".to_owned()));
        assert!(roles.grant(&[], &[], &["auditor".into()]).is_err());
    }

    #[test]
    fn conflicts_name_the_duty() {
        assert_eq!(conflict(["dispatch", "config"]), Some("hold config"));
        assert_eq!(conflict(["admit", "break_glass"]), Some("open break-glass"));
        assert_eq!(conflict(["config", "break_glass"]), None);
    }
}
