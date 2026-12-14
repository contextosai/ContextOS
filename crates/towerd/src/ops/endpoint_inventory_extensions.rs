//! The rest of the AI inventory: which coding agents each device runs, and the
//! plugins and skills that extend them, grouped across the fleet.

use std::collections::{BTreeMap, BTreeSet};

use contextos_endpoint::inventory_extensions::{MAX_ITEMS, Plugin, Skill};
use serde_json::{Value, json};

const AGENTS: [&str; 3] = ["claude-code", "codex", "cursor"];

/// Whether a report's plugins and skills are within bounds and name known values.
pub(crate) fn valid(plugins: &[Plugin], skills: &[Skill]) -> bool {
    let short = |s: &str| !s.is_empty() && s.len() <= 128;
    plugins.len() <= MAX_ITEMS
        && skills.len() <= MAX_ITEMS
        && plugins.iter().all(|p| {
            short(&p.name)
                && AGENTS.contains(&p.agent.as_str())
                && ["user", "project"].contains(&p.scope.as_str())
                && p.marketplace.as_deref().is_none_or(short)
                && p.version.as_deref().is_none_or(short)
        })
        && skills.iter().all(|s| {
            short(&s.name)
                && AGENTS.contains(&s.agent.as_str())
                && (s.source == "user" || s.source.strip_prefix("plugin:").is_some_and(short))
        })
}

/// What one device reported, as the inventory reads it.
pub(crate) struct DeviceExtensions {
    pub id: String,
    pub plugins: Vec<Plugin>,
    pub skills: Vec<Skill>,
    /// `(agent, coverage status)` from the report's integrations.
    pub agents: Vec<(String, String)>,
}

/// Agents by how many devices run each, and how they are covered there.
pub(crate) fn agents(devices: &[DeviceExtensions]) -> Vec<Value> {
    let mut by: BTreeMap<&str, BTreeMap<&str, u64>> = BTreeMap::new();
    for d in devices {
        for (agent, status) in &d.agents {
            *by.entry(agent).or_default().entry(status).or_default() += 1;
        }
    }
    by.into_iter()
        .map(|(agent, statuses)| json!({"agent": agent, "devices": statuses.values().sum::<u64>(), "statuses": statuses}))
        .collect()
}

/// Plugins by agent and name: devices, enabled on how many, versions, marketplaces.
pub(crate) fn plugins(devices: &[DeviceExtensions]) -> Vec<Value> {
    #[derive(Default)]
    struct Row {
        devices: BTreeSet<String>,
        enabled: BTreeSet<String>,
        versions: BTreeSet<String>,
        marketplaces: BTreeSet<String>,
    }
    let mut rows: BTreeMap<(String, String), Row> = BTreeMap::new();
    for d in devices {
        for p in &d.plugins {
            let r = rows.entry((p.agent.clone(), p.name.clone())).or_default();
            r.devices.insert(d.id.clone());
            if p.enabled {
                r.enabled.insert(d.id.clone());
            }
            r.versions.extend(p.version.clone());
            r.marketplaces.extend(p.marketplace.clone());
        }
    }
    let mut out: Vec<Value> = rows
        .into_iter()
        .map(|((agent, name), r)| {
            json!({"agent": agent, "name": name, "devices": r.devices.len(), "enabled": r.enabled.len(),
                "versions": r.versions, "marketplaces": r.marketplaces})
        })
        .collect();
    out.sort_by(|a, b| b["devices"].as_u64().cmp(&a["devices"].as_u64()));
    out
}

/// Skills by agent, name and source: devices.
pub(crate) fn skills(devices: &[DeviceExtensions]) -> Vec<Value> {
    let mut rows: BTreeMap<(String, String, String), BTreeSet<String>> = BTreeMap::new();
    for d in devices {
        for s in &d.skills {
            rows.entry((s.agent.clone(), s.name.clone(), s.source.clone()))
                .or_default()
                .insert(d.id.clone());
        }
    }
    let mut out: Vec<Value> = rows
        .into_iter()
        .map(|((agent, name, source), ids)| json!({"agent": agent, "name": name, "source": source, "devices": ids.len()}))
        .collect();
    out.sort_by(|a, b| b["devices"].as_u64().cmp(&a["devices"].as_u64()));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plugin(name: &str, version: &str, enabled: bool) -> Plugin {
        Plugin {
            name: name.into(),
            marketplace: Some("tools".into()),
            agent: "claude-code".into(),
            version: Some(version.into()),
            scope: "user".into(),
            enabled,
        }
    }

    #[test]
    fn plugins_skills_and_agents_group_across_devices() {
        let skill = |name: &str, source: &str| Skill {
            name: name.into(),
            agent: "claude-code".into(),
            source: source.into(),
        };
        let devices = [
            DeviceExtensions {
                id: "d1".into(),
                plugins: vec![plugin("review", "1.0", true)],
                skills: vec![skill("triage", "user")],
                agents: vec![
                    ("claude-code".into(), "protected".into()),
                    ("cursor".into(), "not_installed".into()),
                ],
            },
            DeviceExtensions {
                id: "d2".into(),
                plugins: vec![plugin("review", "1.1", false)],
                skills: vec![skill("triage", "user"), skill("code-review", "plugin:review")],
                agents: vec![("claude-code".into(), "protected".into())],
            },
        ];
        let p = plugins(&devices);
        assert_eq!((p[0]["devices"].as_u64(), p[0]["enabled"].as_u64()), (Some(2), Some(1)));
        assert_eq!(p[0]["versions"], json!(["1.0", "1.1"]));
        let s = skills(&devices);
        assert_eq!(
            (s[0]["name"].as_str(), s[0]["devices"].as_u64()),
            (Some("triage"), Some(2))
        );
        let a = agents(&devices);
        assert_eq!(
            a[0],
            json!({"agent": "claude-code", "devices": 2, "statuses": {"protected": 2}})
        );
        assert!(valid(&[plugin("review", "1.0", true)], &[skill("x", "plugin:review")]));
        assert!(!valid(&[], &[skill("x", "somewhere")]));
    }
}
