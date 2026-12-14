//! The fleet's AI inventory: the coding agents on each device, the MCP servers they
//! are configured with, and the plugins and skills that extend them, from each
//! device's latest signed report.
//!
//! | Route | Role | Purpose |
//! |---|---|---|
//! | `GET /api/endpoints/inventory` | viewer | `servers`: each MCP server by agent and name (devices, configurations, pin status, transport, launcher or host, package); `agents`: devices per agent by coverage status; `plugins`: by agent and name (devices, enabled, versions, marketplaces); `skills`: by agent, name and source (devices) |
//!
//! Reports carry no arguments, environment, headers or project paths (see
//! `contextos_endpoint::inventory`). A server configured differently on two devices
//! has two fingerprints: `configurations` says how many, which is how a server that
//! points somewhere else on one machine stands out.

use std::collections::{BTreeMap, BTreeSet};

use axum::Router;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::routing::get;
use contextos_endpoint::inventory::{MAX_SERVERS, McpServer};
use contextos_store::{AppendLog, DocumentStore};
use serde_json::{Value, json};

use super::endpoint_inventory_extensions::DeviceExtensions;
use super::endpoints::registry;
use crate::api::{ApiResult, Shared, caller, ok};

pub fn routes<S, L>() -> Router<Shared<S, L>>
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    Router::new().route("/api/endpoints/inventory", get(inventory::<S, L>))
}

/// Whether a report's servers are within bounds and name only known values.
pub(crate) fn valid(servers: &[McpServer]) -> bool {
    let short = |s: &str| s.len() <= 128;
    servers.len() <= MAX_SERVERS
        && servers.iter().all(|s| {
            short(&s.name)
                && ["claude-code", "codex", "cursor"].contains(&s.agent.as_str())
                && ["user", "project"].contains(&s.scope.as_str())
                && ["stdio", "http", "sse"].contains(&s.transport.as_str())
                && ["pinned", "unpinned", "drifted"].contains(&s.pin.as_str())
                && s.fingerprint.len() <= 80
                && s.launcher.as_deref().is_none_or(short)
                && s.package.as_deref().is_none_or(short)
        })
}

#[derive(Default)]
struct Row {
    devices: BTreeSet<String>,
    hosts: BTreeSet<String>,
    fingerprints: BTreeSet<String>,
    scopes: BTreeSet<String>,
    transports: BTreeSet<String>,
    launchers: BTreeSet<String>,
    packages: BTreeSet<String>,
    pins: BTreeMap<String, BTreeSet<String>>,
}

/// Groups each device's servers by agent and name.
pub(crate) fn aggregate(devices: &[(String, String, Vec<McpServer>)]) -> Vec<Value> {
    let mut rows: BTreeMap<(String, String), Row> = BTreeMap::new();
    for (id, hostname, servers) in devices {
        for s in servers {
            let r = rows.entry((s.agent.clone(), s.name.clone())).or_default();
            r.devices.insert(id.clone());
            r.hosts.insert(hostname.clone());
            r.fingerprints.insert(s.fingerprint.clone());
            r.scopes.insert(s.scope.clone());
            r.transports.insert(s.transport.clone());
            r.launchers.extend(s.launcher.clone());
            r.packages.extend(s.package.clone());
            r.pins.entry(s.pin.clone()).or_default().insert(id.clone());
        }
    }
    let mut out: Vec<Value> = rows
        .into_iter()
        .map(|((agent, name), r)| {
            let pins: BTreeMap<&String, usize> = r.pins.iter().map(|(k, v)| (k, v.len())).collect();
            json!({"agent": agent, "name": name, "devices": r.devices.len(), "configurations": r.fingerprints.len(),
                "scopes": r.scopes, "transports": r.transports, "launchers": r.launchers, "packages": r.packages,
                "pins": pins, "hosts": r.hosts.iter().take(5).collect::<Vec<_>>()})
        })
        .collect();
    out.sort_by(|a, b| {
        b["devices"]
            .as_u64()
            .cmp(&a["devices"].as_u64())
            .then(a["name"].as_str().cmp(&b["name"].as_str()))
    });
    out
}

async fn inventory<S: DocumentStore, L: AppendLog>(State(t): State<Shared<S, L>>, headers: HeaderMap) -> ApiResult {
    caller(&t, &headers, "viewer")?;
    let items = registry(&t).await?;
    let mut devices = Vec::new();
    let mut extensions = Vec::new();
    let mut reporting = 0;
    for (id, d) in items["devices"].as_object().into_iter().flatten() {
        if d["revoked"].is_object() {
            continue;
        }
        let Some((_, latest)) = t.records.status(&format!("endpoint/{id}")).await? else {
            continue;
        };
        reporting += 1;
        let report = &latest["report"];
        let servers: Vec<McpServer> = serde_json::from_value(report["mcp_servers"].clone()).unwrap_or_default();
        extensions.push(DeviceExtensions {
            id: id.clone(),
            plugins: serde_json::from_value(report["plugins"].clone()).unwrap_or_default(),
            skills: serde_json::from_value(report["skills"].clone()).unwrap_or_default(),
            agents: report["integrations"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|i| Some((i["agent"].as_str()?.to_owned(), i["status"].as_str()?.to_owned())))
                .collect(),
        });
        devices.push((
            id.clone(),
            d["hostname"].as_str().unwrap_or_default().to_owned(),
            servers,
        ));
    }
    let servers = aggregate(&devices);
    let with = devices.iter().filter(|(_, _, s)| !s.is_empty()).count();
    ok(
        json!({"servers": servers, "devices_reporting": reporting, "devices_with_servers": with,
        "agents": super::endpoint_inventory_extensions::agents(&extensions),
        "plugins": super::endpoint_inventory_extensions::plugins(&extensions),
        "skills": super::endpoint_inventory_extensions::skills(&extensions)}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server(name: &str, fingerprint: &str, pin: &str) -> McpServer {
        McpServer {
            name: name.into(),
            agent: "claude-code".into(),
            scope: "user".into(),
            transport: "stdio".into(),
            launcher: Some("npx".into()),
            package: Some("@scope/server".into()),
            fingerprint: fingerprint.into(),
            projects: 0,
            pin: pin.into(),
        }
    }

    #[test]
    fn servers_group_by_agent_and_name_and_count_configurations() {
        let rows = aggregate(&[
            (
                "d1".into(),
                "a".into(),
                vec![
                    server("github", "sha256:1", "pinned"),
                    server("db", "sha256:9", "unpinned"),
                ],
            ),
            ("d2".into(), "b".into(), vec![server("github", "sha256:2", "drifted")]),
        ]);
        assert_eq!(rows[0]["name"], "github");
        assert_eq!(
            (rows[0]["devices"].as_u64(), rows[0]["configurations"].as_u64()),
            (Some(2), Some(2))
        );
        assert_eq!(rows[0]["pins"], json!({"drifted": 1, "pinned": 1}));
        assert_eq!(rows[1]["name"], "db");
    }

    #[test]
    fn unknown_values_and_long_names_are_refused() {
        assert!(valid(&[server("github", "sha256:1", "pinned")]));
        assert!(!valid(&[server("github", "sha256:1", "trusted")]));
        assert!(!valid(&[server(&"x".repeat(129), "sha256:1", "pinned")]));
    }
}
