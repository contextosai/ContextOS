//! The AI inventory an endpoint reports: the MCP servers its coding agents are
//! configured to start or reach.
//!
//! Read from the agents' own configuration: Claude Code's `~/.claude.json` (the
//! user's servers and each project's), Cursor's `~/.cursor/mcp.json` and Codex's
//! `config.toml` (`$CODEX_HOME`, else `~/.codex`). Each server is reported by name,
//! agent, scope, transport, the program or host it uses, its configuration
//! fingerprint ([`crate::mcp::fingerprint`]) and its pin status. Never its
//! arguments (but a package name), environment, headers or the project paths.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::mcp::{Fingerprints, fingerprint};

/// At most this many servers are reported.
pub const MAX_SERVERS: usize = 200;
const MAX_TEXT: usize = 128;

/// One configured MCP server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpServer {
    pub name: String,
    /// `claude-code`, `codex` or `cursor`.
    pub agent: String,
    /// `user` (every project) or `project`.
    pub scope: String,
    /// `stdio`, `http` or `sse`.
    pub transport: String,
    /// The program a stdio server runs (its file name), or a remote server's host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launcher: Option<String>,
    /// The package a launcher such as `npx` or `uvx` starts, when one is named.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    pub fingerprint: String,
    /// Projects that configure it (for `project` scope).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub projects: u64,
    /// `pinned`, `unpinned` or `drifted` against `ctx endpoint mcp pin`.
    pub pin: String,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_zero(n: &u64) -> bool {
    *n == 0
}

fn clip(s: &str) -> String {
    s.chars().take(MAX_TEXT).collect()
}

fn file_name(s: &str) -> String {
    clip(Path::new(s).file_name().map_or(s, |n| n.to_str().unwrap_or(s)))
}

/// What a launcher starts: the first argument that is neither a flag nor a path nor
/// an assignment, as `npx -y @scope/server` names `@scope/server`.
fn package(args: Option<&Value>) -> Option<String> {
    args?
        .as_array()?
        .iter()
        .filter_map(Value::as_str)
        .find(|a| !a.starts_with('-'))
        .filter(|a| !a.starts_with(['/', '.', '~']) && !a.contains(['=', ' ', '\\', ':']) && a.len() <= MAX_TEXT)
        .map(str::to_owned)
}

fn host(url: &str) -> Option<String> {
    let rest = url.split_once("://")?.1;
    let host = rest.split(['/', '?', '#']).next()?;
    // Credentials in the URL are not the host.
    Some(clip(host.rsplit('@').next().unwrap_or(host)))
}

fn describe(name: &str, agent: &str, scope: &str, config: &Value, pins: &Fingerprints) -> McpServer {
    let url = config.get("url").and_then(Value::as_str);
    let command = config.get("command").and_then(Value::as_str);
    let transport = match (config.get("type").and_then(Value::as_str), url) {
        (Some(t), _) if ["http", "sse", "stdio"].contains(&t) => t,
        (_, Some(_)) => "http",
        _ => "stdio",
    };
    let digest = fingerprint(config);
    let pin = match pins.get(name) {
        None => "unpinned",
        Some(p) if *p == digest => "pinned",
        Some(_) => "drifted",
    };
    McpServer {
        name: clip(name),
        agent: agent.into(),
        scope: scope.into(),
        transport: transport.into(),
        launcher: url.and_then(host).or_else(|| command.map(file_name)),
        package: if url.is_some() {
            None
        } else {
            package(config.get("args"))
        },
        fingerprint: digest,
        projects: 0,
        pin: pin.into(),
    }
}

fn add(out: &mut BTreeMap<(String, String, String, String), McpServer>, server: McpServer) {
    let key = (
        server.agent.clone(),
        server.scope.clone(),
        server.name.clone(),
        server.fingerprint.clone(),
    );
    let counted = server.scope == "project";
    let entry = out.entry(key).or_insert(server);
    if counted {
        entry.projects += 1;
    }
}

fn servers_in(doc: Option<&Value>) -> Vec<(&String, &Value)> {
    doc.and_then(Value::as_object)
        .map(|m| m.iter().collect())
        .unwrap_or_default()
}

/// The MCP servers configured under `home`, at most [`MAX_SERVERS`].
#[must_use]
pub fn mcp_servers(home: &Path, codex_home: Option<PathBuf>, pins: &Fingerprints) -> Vec<McpServer> {
    let mut out = BTreeMap::new();
    let read = |p: PathBuf| crate::paths::read_config(p).and_then(|t| serde_json::from_str::<Value>(&t).ok());
    if let Some(doc) = read(home.join(".claude.json")) {
        for (name, config) in servers_in(doc.get("mcpServers")) {
            add(&mut out, describe(name, "claude-code", "user", config, pins));
        }
        for project in doc
            .get("projects")
            .and_then(Value::as_object)
            .into_iter()
            .flat_map(|m| m.values())
        {
            for (name, config) in servers_in(project.get("mcpServers")) {
                add(&mut out, describe(name, "claude-code", "project", config, pins));
            }
        }
    }
    if let Some(doc) = read(home.join(".cursor/mcp.json")) {
        for (name, config) in servers_in(doc.get("mcpServers")) {
            add(&mut out, describe(name, "cursor", "user", config, pins));
        }
    }
    let codex = codex_home.unwrap_or_else(|| home.join(".codex")).join("config.toml");
    if let Some(doc) = crate::paths::read_config(codex).and_then(|t| toml::from_str::<toml::Value>(&t).ok()) {
        let as_json = serde_json::to_value(doc).unwrap_or(Value::Null);
        for (name, config) in servers_in(as_json.get("mcp_servers")) {
            add(&mut out, describe(name, "codex", "user", config, pins));
        }
    }
    out.into_values().take(MAX_SERVERS).collect()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn servers_are_read_from_each_agent_without_their_secrets() {
        let home = std::env::temp_dir().join(format!("contextos-inventory-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(home.join(".cursor")).unwrap();
        std::fs::create_dir_all(home.join(".codex")).unwrap();
        let github = json!({"command": "/usr/local/bin/npx", "args": ["-y", "@modelcontextprotocol/server-github"],
            "env": {"GITHUB_TOKEN": "ghp_secret"}});
        let claude = json!({
            "mcpServers": {"github": github},
            "projects": {
                "/Users/dev/a": {"mcpServers": {"tickets": {"type": "http", "url": "https://user:pw@mcp.example.com/v1?key=x"}}},
                "/Users/dev/b": {"mcpServers": {"tickets": {"type": "http", "url": "https://user:pw@mcp.example.com/v1?key=x"}}},
            },
        });
        std::fs::write(home.join(".claude.json"), claude.to_string()).unwrap();
        std::fs::write(
            home.join(".cursor/mcp.json"),
            json!({"mcpServers": {"db": {"command": "uvx", "args": ["--from", "/tmp/x", "./run.py"]}}}).to_string(),
        )
        .unwrap();
        std::fs::write(
            home.join(".codex/config.toml"),
            "[mcp_servers.docs]\ncommand = \"docs-mcp\"\nenv = { API_KEY = \"k\" }\n",
        )
        .unwrap();
        let mut pins = Fingerprints::new();
        pins.insert("github".into(), fingerprint(&github));
        pins.insert("db".into(), "sha256:other".into());

        let found = mcp_servers(&home, None, &pins);
        let text = serde_json::to_string(&found).unwrap();
        for secret in ["ghp_secret", "pw", "key=x", "/Users/dev", "/tmp/x", "\"k\""] {
            assert!(!text.contains(secret), "{secret} leaked: {text}");
        }
        let by = |name: &str| found.iter().find(|s| s.name == name).unwrap().clone();
        let g = by("github");
        assert_eq!(
            (g.launcher.as_deref(), g.package.as_deref(), g.pin.as_str()),
            (Some("npx"), Some("@modelcontextprotocol/server-github"), "pinned")
        );
        let t = by("tickets");
        assert_eq!(
            (
                t.scope.as_str(),
                t.projects,
                t.launcher.as_deref(),
                t.transport.as_str()
            ),
            ("project", 2, Some("mcp.example.com"), "http")
        );
        let d = by("db");
        assert_eq!(
            (d.agent.as_str(), d.package, d.pin.as_str()),
            ("cursor", None, "drifted")
        );
        assert_eq!(by("docs").agent, "codex");
        assert_eq!(found.len(), 4);
    }
}
