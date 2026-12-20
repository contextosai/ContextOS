//! Who can use Tower, with which roles, and whose coding-agent devices are whose.
//!
//! | Route | Role | Purpose |
//! |---|---|---|
//! | `GET /api/users` | viewer | `roles` (what each grants), `people` (each principal with an API key or seen signing in, with roles, teams, how they sign in and when this replica last saw them), `sso_groups` (identity-provider groups and the roles they grant; `scope` when limited to sources) and `device_users` (operating-system users who enrolled coding-agent devices, with their devices) |
//!
//! Roles are granted where they always were, by `[[api_keys]]` and `[[sso.groups]]`,
//! not from this page: the identity provider stays the source of truth, and the page
//! shows what it grants. "Last seen" is kept in memory by each replica.

use std::collections::BTreeMap;

use axum::Router;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::routing::get;
use contextos_store::{AppendLog, DocumentStore};
use serde_json::{Value, json};

use super::endpoints::registry;
use crate::api::{ApiResult, Shared, caller, ok};

/// What each role grants, as the API documents it.
const ROLE_GRANTS: [(&str, &str); 5] = [
    ("viewer", "Read everything; ask; explain runs"),
    (
        "owner",
        "Viewer, plus declare agents of their teams, request waivers, draft intake reviews",
    ),
    (
        "risk",
        "Viewer, plus declare and review any agent, manage guardrails, decide waivers, brief anomalies",
    ),
    (
        "operator",
        "Viewer, plus the kill switch, restores, coding-agent policies, enrollment and devices",
    ),
    ("admin", "Everything"),
];

pub fn routes<S, L>() -> Router<Shared<S, L>>
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    Router::new().route("/api/users", get(users::<S, L>))
}

async fn users<S: DocumentStore, L: AppendLog>(State(t): State<Shared<S, L>>, headers: HeaderMap) -> ApiResult {
    caller(&t, &headers, "viewer")?;
    let mut people: BTreeMap<String, Value> = BTreeMap::new();
    for key in &t.config.api_keys {
        let entry = people.entry(key.principal_id.clone()).or_insert_with(
            || json!({"principal_id": key.principal_id, "roles": [], "teams": [], "via": [], "last_seen": null}),
        );
        merge(entry, &key.roles, &key.teams, "key");
        if let Some(scope) = crate::tenant_scope::Scope::from_lists(&key.sources, &key.business_units) {
            entry["scope"] = json!(scope);
        }
    }
    for seen in t.callers.seen() {
        let entry = people.entry(seen.principal_id.clone()).or_insert_with(
            || json!({"principal_id": seen.principal_id, "roles": [], "teams": [], "via": [], "last_seen": null}),
        );
        merge(entry, &seen.roles, &seen.teams, seen.via);
        if entry["last_seen"].as_u64() < Some(seen.last_seen) {
            entry["last_seen"] = json!(seen.last_seen);
        }
    }
    let mut people: Vec<Value> = people.into_values().collect();
    people.sort_by(|a, b| {
        b["last_seen"]
            .as_u64()
            .cmp(&a["last_seen"].as_u64())
            .then(a["principal_id"].as_str().cmp(&b["principal_id"].as_str()))
    });
    let groups: Vec<Value> = t
        .config
        .sso
        .as_ref()
        .map(|s| {
            s.groups
                .iter()
                .map(|g| {
                    json!({"group": g.group, "roles": g.roles, "teams": g.teams,
                        "scope": crate::tenant_scope::Scope::from_lists(&g.sources, &g.business_units)})
                })
                .collect()
        })
        .unwrap_or_default();
    let roles: Vec<Value> = ROLE_GRANTS
        .iter()
        .map(|(role, grants)| {
            let holders = people
                .iter()
                .filter(|p| p["roles"].as_array().is_some_and(|r| r.iter().any(|x| x == role)))
                .count();
            json!({"role": role, "grants": grants, "people": holders})
        })
        .collect();
    let items = registry(&t).await?;
    let mut device_users: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for (id, d) in items["devices"].as_object().into_iter().flatten() {
        let user = d["user"].as_str().unwrap_or("").to_owned();
        device_users.entry(user).or_default().push(json!({
            "id": id, "hostname": d["hostname"], "os": d["os"], "revoked": d["revoked"].is_object(),
        }));
    }
    let device_users: Vec<Value> = device_users
        .into_iter()
        .map(|(user, devices)| json!({"user": (!user.is_empty()).then_some(user), "devices": devices}))
        .collect();
    ok(
        json!({"roles": roles, "people": people, "sso_groups": groups, "device_users": device_users,
        "sso": t.config.sso.is_some()}),
    )
}

/// Adds roles, teams and a sign-in route to a person, without repeats.
fn merge(entry: &mut Value, roles: &[String], teams: &[String], via: &str) {
    for (field, values) in [("roles", roles), ("teams", teams)] {
        if let Some(list) = entry[field].as_array_mut() {
            for v in values {
                if !list.iter().any(|x| x == v.as_str()) {
                    list.push(json!(v));
                }
            }
        }
    }
    if let Some(list) = entry["via"].as_array_mut()
        && !list.iter().any(|x| x == via)
    {
        list.push(json!(via));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_person_with_a_key_who_also_signs_in_is_listed_once() {
        let mut entry = json!({"principal_id": "ana", "roles": [], "teams": [], "via": []});
        merge(&mut entry, &["viewer".into()], &["pay".into()], "key");
        merge(&mut entry, &["viewer".into(), "risk".into()], &[], "sso");
        assert_eq!(entry["roles"], json!(["viewer", "risk"]));
        assert_eq!(entry["via"], json!(["key", "sso"]));
        assert_eq!(entry["teams"], json!(["pay"]));
    }

    #[test]
    fn every_configured_role_is_described() {
        for role in crate::config::ROLES {
            assert!(ROLE_GRANTS.iter().any(|(r, _)| *r == role), "{role}");
        }
    }
}
