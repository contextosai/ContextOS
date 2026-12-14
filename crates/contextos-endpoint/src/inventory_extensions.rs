//! Skills and plugins in the AI inventory: what extends the coding agents on a device.
//!
//! - Claude Code plugins, from `~/.claude/plugins/installed_plugins.json`, with
//!   whether `~/.claude/settings.json` enables each (`enabledPlugins`).
//! - Skills: Claude Code's user skills (`~/.claude/skills/<name>/SKILL.md`), the
//!   skills each installed plugin ships (`skills/<name>/SKILL.md` in it), and Codex's
//!   (`$CODEX_HOME/skills`, else `~/.codex/skills`).
//!
//! Each is reported by name, agent and where it comes from, with a plugin's version.
//! Never a path, a skill's text or a plugin's files.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// At most this many skills, and plugins, are reported.
pub const MAX_ITEMS: usize = 300;
const MAX_TEXT: usize = 128;

/// One skill an agent can load.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Skill {
    pub name: String,
    /// `claude-code` or `codex`.
    pub agent: String,
    /// `user`, or `plugin:<plugin name>` for one a plugin ships.
    pub source: String,
}

/// One installed plugin.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plugin {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub marketplace: Option<String>,
    pub agent: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// `user` or `project`, as the agent installed it.
    pub scope: String,
    pub enabled: bool,
}

fn clip(s: &str) -> String {
    s.chars().take(MAX_TEXT).collect()
}

fn json(path: &Path) -> Option<Value> {
    let text = std::fs::read(path).ok()?;
    if text.len() > 4 * 1024 * 1024 {
        return None;
    }
    serde_json::from_slice(&text).ok()
}

/// Names of the skill directories under `dir` (each holding a `SKILL.md`).
fn skill_names(dir: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .flatten()
        .filter(|e| e.path().join("SKILL.md").is_file())
        .filter_map(|e| e.file_name().to_str().map(clip))
        .collect();
    names.sort();
    names.truncate(MAX_ITEMS);
    names
}

/// The plugins installed for Claude Code under `home`, and where each is installed.
fn claude_plugins(home: &Path) -> Vec<(Plugin, Option<PathBuf>)> {
    let Some(installed) = json(&home.join(".claude/plugins/installed_plugins.json")) else {
        return Vec::new();
    };
    let enabled = json(&home.join(".claude/settings.json")).map_or(Value::Null, |s| s["enabledPlugins"].clone());
    let mut out = Vec::new();
    for (id, installs) in installed["plugins"].as_object().into_iter().flatten() {
        let (name, marketplace) = id
            .split_once('@')
            .map_or((id.as_str(), None), |(n, m)| (n, Some(clip(m))));
        let installs: Vec<&Value> = match installs {
            Value::Array(list) => list.iter().collect(),
            other => vec![other],
        };
        for install in installs {
            let plugin = Plugin {
                name: clip(name),
                marketplace: marketplace.clone(),
                agent: "claude-code".into(),
                version: install["version"].as_str().map(clip),
                scope: if install["scope"] == "project" {
                    "project"
                } else {
                    "user"
                }
                .into(),
                enabled: enabled[id].as_bool().unwrap_or(false),
            };
            out.push((plugin, install["installPath"].as_str().map(PathBuf::from)));
        }
    }
    out
}

/// The plugins and skills configured under `home` (and Codex's `codex_home`).
#[must_use]
pub fn extensions(home: &Path, codex_home: Option<PathBuf>) -> (Vec<Plugin>, Vec<Skill>) {
    let mut skills = BTreeSet::new();
    for name in skill_names(&home.join(".claude/skills")) {
        skills.insert(Skill {
            name,
            agent: "claude-code".into(),
            source: "user".into(),
        });
    }
    let codex = codex_home.unwrap_or_else(|| home.join(".codex"));
    for name in skill_names(&codex.join("skills")) {
        skills.insert(Skill {
            name,
            agent: "codex".into(),
            source: "user".into(),
        });
    }
    let mut plugins = BTreeSet::new();
    for (plugin, path) in claude_plugins(home) {
        if let Some(path) = path {
            for name in skill_names(&path.join("skills")) {
                skills.insert(Skill {
                    name,
                    agent: "claude-code".into(),
                    source: format!("plugin:{}", plugin.name),
                });
            }
        }
        plugins.insert(plugin);
    }
    (
        plugins.into_iter().take(MAX_ITEMS).collect(),
        skills.into_iter().take(MAX_ITEMS).collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plugins_and_skills_are_read_by_name_without_paths() {
        let home = std::env::temp_dir().join(format!("ctx-extensions-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let plugin_dir = home.join(".claude/plugins/cache/tools/review");
        for dir in [
            home.join(".claude/skills/release-notes"),
            home.join(".codex/skills/triage"),
            plugin_dir.join("skills/code-review"),
        ] {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("SKILL.md"), "---\nname: x\n---\nsecret instructions\n").unwrap();
        }
        std::fs::create_dir_all(home.join(".claude/skills/not-a-skill")).unwrap();
        std::fs::write(
            home.join(".claude/plugins/installed_plugins.json"),
            serde_json::json!({"version": 2, "plugins": {"review@tools": [{"scope": "user", "installPath": plugin_dir, "version": "1.2.0"}]}})
                .to_string(),
        )
        .unwrap();
        std::fs::write(
            home.join(".claude/settings.json"),
            r#"{"enabledPlugins": {"review@tools": true}}"#,
        )
        .unwrap();
        let (plugins, skills) = extensions(&home, None);
        assert_eq!(plugins.len(), 1);
        assert_eq!(
            (plugins[0].name.as_str(), plugins[0].marketplace.as_deref()),
            ("review", Some("tools"))
        );
        assert!(plugins[0].enabled);
        let names: Vec<(&str, &str, &str)> = skills
            .iter()
            .map(|s| (s.name.as_str(), s.agent.as_str(), s.source.as_str()))
            .collect();
        assert_eq!(
            names,
            [
                ("code-review", "claude-code", "plugin:review"),
                ("release-notes", "claude-code", "user"),
                ("triage", "codex", "user")
            ]
        );
        let sent = serde_json::to_string(&(plugins, skills)).unwrap();
        assert!(!sent.contains("secret") && !sent.contains(home.to_str().unwrap()));
        let _ = std::fs::remove_dir_all(&home);
    }
}
