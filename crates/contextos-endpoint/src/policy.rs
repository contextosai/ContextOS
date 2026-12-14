//! The endpoint policy: what the organization allows coding agents to do on a
//! developer's machine. Every section has a default, so an empty document is a
//! usable starting point; `mode = "shadow"` records decisions without enforcing them.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::observation::ResourceKind;
use crate::paths::{glob_match, path_glob};
use crate::secrets::PatternRule;

/// A decision, ordered from least to most restrictive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    #[default]
    Allow,
    Ask,
    Deny,
}

/// How a sensitive read reaching the transcript is handled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadHandling {
    Allow,
    /// Allowed; the result is redacted before the agent sees it, where the agent
    /// integration supports replacing tool output.
    Redact,
    Ask,
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Decisions are recorded, never enforced.
    Shadow,
    #[default]
    Enforce,
}

fn ask() -> Verdict {
    Verdict::Ask
}
fn deny() -> Verdict {
    Verdict::Deny
}
fn allow() -> Verdict {
    Verdict::Allow
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Roots {
    /// Where writes are permitted. `{repo}` is the repository of the working
    /// directory, `{cwd}` the working directory, `{tmp}` the system temporary
    /// directories, `~` the home directory.
    #[serde(default = "default_roots")]
    pub permitted: Vec<String>,
}

fn default_roots() -> Vec<String> {
    vec!["{repo}".into(), "{cwd}".into(), "{tmp}".into()]
}

impl Default for Roots {
    fn default() -> Self {
        Self {
            permitted: default_roots(),
        }
    }
}

fn redact() -> ReadHandling {
    ReadHandling::Redact
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Files {
    /// Extra path globs holding credentials.
    #[serde(default)]
    pub sensitive: Vec<String>,
    /// Path globs exempted from the sensitive-file catalog.
    #[serde(default)]
    pub exempt: Vec<String>,
    #[serde(default = "redact")]
    pub sensitive_reads: ReadHandling,
}

impl Default for Files {
    fn default() -> Self {
        Self {
            sensitive: Vec::new(),
            exempt: Vec::new(),
            sensitive_reads: ReadHandling::Redact,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Secrets {
    /// Environment variables whose values are secrets wherever they appear.
    #[serde(default)]
    pub named_env: Vec<String>,
    #[serde(default)]
    pub patterns: Vec<PatternRule>,
    /// A secret written literally in an argument bound for the network or an MCP
    /// tool: `redact` rewrites the call where the integration supports it.
    #[serde(default = "redact")]
    pub in_arguments: ReadHandling,
    /// A secret written into a file, or a sensitive file staged for commit.
    #[serde(default = "ask")]
    pub into_files: Verdict,
}

impl Default for Secrets {
    fn default() -> Self {
        Self {
            named_env: Vec::new(),
            patterns: Vec::new(),
            in_arguments: ReadHandling::Redact,
            into_files: Verdict::Ask,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    /// Hosts (globs) agents may send data to.
    #[serde(default = "default_hosts")]
    pub allowed_hosts: Vec<String>,
    /// Hosts cleared to receive sensitive data (a secrets manager).
    #[serde(default)]
    pub secret_hosts: Vec<String>,
    /// An upload to a host not allowed.
    #[serde(default = "ask")]
    pub unknown_upload: Verdict,
    /// Sensitive data sent anywhere not cleared for it.
    #[serde(default = "deny")]
    pub secret_egress: Verdict,
}

fn default_hosts() -> Vec<String> {
    [
        "github.com",
        "*.github.com",
        "registry.npmjs.org",
        "pypi.org",
        "files.pythonhosted.org",
        "crates.io",
        "static.crates.io",
        "index.crates.io",
        "localhost",
        "127.0.0.1",
    ]
    .map(String::from)
    .to_vec()
}

impl Default for Network {
    fn default() -> Self {
        Self {
            allowed_hosts: default_hosts(),
            secret_hosts: Vec::new(),
            unknown_upload: Verdict::Ask,
            secret_egress: Verdict::Deny,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Git {
    #[serde(default = "default_protected")]
    pub protected_branches: Vec<String>,
    /// Push to a protected branch.
    #[serde(default = "ask")]
    pub push_protected: Verdict,
    /// Force-push or delete a protected branch.
    #[serde(default = "deny")]
    pub rewrite_protected: Verdict,
    /// Force-push or delete any other branch.
    #[serde(default = "ask")]
    pub rewrite_other: Verdict,
    #[serde(default = "ask")]
    pub skip_hooks: Verdict,
    #[serde(default = "ask")]
    pub discard_work: Verdict,
}

fn default_protected() -> Vec<String> {
    vec!["main".into(), "master".into(), "release/*".into(), "production".into()]
}

impl Default for Git {
    fn default() -> Self {
        Self {
            protected_branches: default_protected(),
            push_protected: Verdict::Ask,
            rewrite_protected: Verdict::Deny,
            rewrite_other: Verdict::Ask,
            skip_hooks: Verdict::Ask,
            discard_work: Verdict::Ask,
        }
    }
}

/// A named environment and the identities that resolve to it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Environment {
    pub name: String,
    #[serde(default)]
    pub kube_contexts: Vec<String>,
    #[serde(default)]
    pub aws_profiles: Vec<String>,
    #[serde(default)]
    pub terraform_workspaces: Vec<String>,
    #[serde(default)]
    pub gcp_projects: Vec<String>,
    #[serde(default)]
    pub hosts: Vec<String>,
    /// What a change here gets without a task authorization naming it.
    #[serde(default = "ask")]
    pub verdict: Verdict,
}

impl Environment {
    fn matches(&self, kind: ResourceKind, value: &str) -> bool {
        let list = match kind {
            ResourceKind::KubeContext => &self.kube_contexts,
            ResourceKind::AwsProfile => &self.aws_profiles,
            ResourceKind::TerraformWorkspace => &self.terraform_workspaces,
            ResourceKind::GcpProject => &self.gcp_projects,
            ResourceKind::Host => &self.hosts,
            _ => return false,
        };
        list.iter().any(|g| glob_match(g, value))
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rules {
    #[serde(default = "ask")]
    pub write_outside_roots: Verdict,
    #[serde(default = "deny")]
    pub delete_outside_roots: Verdict,
    #[serde(default = "deny")]
    pub write_protected: Verdict,
    #[serde(default = "deny")]
    pub execute_downloaded: Verdict,
    #[serde(default = "ask")]
    pub dynamic_code: Verdict,
    #[serde(default = "ask")]
    pub privilege_escalation: Verdict,
    #[serde(default = "ask")]
    pub remote_shell: Verdict,
    #[serde(default = "ask")]
    pub publish: Verdict,
    #[serde(default = "deny")]
    pub dump_environment: Verdict,
    #[serde(default = "deny")]
    pub endpoint_admin: Verdict,
    /// A cloud change whose environment could not be resolved.
    #[serde(default = "ask")]
    pub unknown_environment: Verdict,
    #[serde(default = "ask")]
    pub cloud_destroy: Verdict,
    /// A consequential operation whose target the analysis could not resolve.
    #[serde(default = "ask")]
    pub unresolved_consequential: Verdict,
    /// A consequential operation after the session read untrusted content (a web
    /// page, an MCP tool's output) and outside any task authorization.
    #[serde(default = "ask")]
    pub untrusted_effects: Verdict,
    /// An egress call in a session that has read sensitive data.
    #[serde(default = "ask")]
    pub tainted_egress: Verdict,
    /// A repeat of a consequential operation whose earlier outcome is unknown.
    #[serde(default = "ask")]
    pub unknown_outcome: Verdict,
    /// A script, build tool or program file whose code the hook does not read
    /// (`./build.sh`, `make`, `awk -f prog.awk`). Unset, it follows the profile:
    /// allowed under `individual` and `managed`; under `high_assurance`, allowed
    /// only where the executor confines such code, denied otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opaque_script: Option<Verdict>,
}

impl Default for Rules {
    fn default() -> Self {
        toml::from_str("").unwrap_or_else(|_| unreachable!("every rule has a default"))
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mcp {
    /// Server names (globs) agents may call; empty allows any configured server.
    #[serde(default)]
    pub allowed_servers: Vec<String>,
    /// Calls to a server whose configuration has no pin.
    #[serde(default = "allow")]
    pub unpinned: Verdict,
    /// Calls to a server whose configuration changed since it was pinned.
    #[serde(default = "deny")]
    pub drift: Verdict,
}

impl Default for Mcp {
    fn default() -> Self {
        Self {
            allowed_servers: Vec::new(),
            unpinned: Verdict::Allow,
            drift: Verdict::Deny,
        }
    }
}

/// The deployment profile: which guarantees the endpoint must keep, and what it
/// may do when it cannot establish them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Profile {
    /// A developer's own machine and configuration: local decisions, documented
    /// limits (an unanswered permission prompt is dropped at its deadline).
    #[default]
    Individual,
    /// Organisation-controlled policy: ambiguous outcomes are held, never assumed.
    Managed,
    /// Managed, and consequential commands must run confined through the executor.
    HighAssurance,
}

impl Profile {
    /// Whether an `ask` that is never answered or reported back becomes a hold:
    /// Claude Code reports no event when a person declines its permission prompt,
    /// so a missing report cannot establish that nothing ran.
    #[must_use]
    pub fn holds_ambiguous_asks(self) -> bool {
        self != Self::Individual
    }

    #[must_use]
    pub fn is_individual(&self) -> bool {
        *self == Self::Individual
    }
}

/// The policy document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default)]
    pub id: String,
    #[serde(default, skip_serializing_if = "Profile::is_individual")]
    pub profile: Profile,
    #[serde(default)]
    pub mode: Mode,
    #[serde(default)]
    pub roots: Roots,
    #[serde(default)]
    pub files: Files,
    #[serde(default)]
    pub secrets: Secrets,
    #[serde(default)]
    pub network: Network,
    #[serde(default)]
    pub git: Git,
    #[serde(default)]
    pub environments: Vec<Environment>,
    #[serde(default)]
    pub rules: Rules,
    #[serde(default)]
    pub mcp: Mcp,
    #[serde(default)]
    pub evaluator: Option<crate::evaluator::EvaluatorConfig>,
    #[serde(default)]
    pub executor: crate::executor::ExecutorConfig,
    #[serde(default)]
    pub privacy: Privacy,
    #[serde(default)]
    pub approvals: Approvals,
    #[serde(default, skip_serializing_if = "crate::service::ServiceConfig::is_default")]
    pub service: crate::service::ServiceConfig,
    /// What the device exports to Tower (see [`crate::activity`]).
    #[serde(default, skip_serializing_if = "crate::activity::TelemetryConfig::is_default")]
    pub telemetry: crate::activity::TelemetryConfig,
    /// What the endpoint does about its own configuration between fleet reports.
    #[serde(default, skip_serializing_if = "crate::drift::FleetConfig::is_default")]
    pub fleet: crate::drift::FleetConfig,
    /// Which coding agents may act here (see [`crate::agent_policy`]).
    #[serde(default, skip_serializing_if = "crate::agent_policy::AgentsPolicy::is_default")]
    pub agents: crate::agent_policy::AgentsPolicy,
    /// Whether a developer may pause enforcement, and for how long (see [`crate::pause`]).
    #[serde(default, skip_serializing_if = "crate::pause::PauseConfig::is_default")]
    pub pause: crate::pause::PauseConfig,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Approvals {
    /// Approvals and task authorizations count only when signed by an approver the
    /// trust file lists; with none listed, none count. Set it in a signed policy
    /// bundle so removing the trust file cannot turn signatures off.
    #[serde(default)]
    pub require_signed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Capture {
    /// Tool names, operations and digests only.
    Metadata,
    /// Inputs and prompts with secrets redacted.
    #[default]
    Redacted,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Privacy {
    /// What the local session journal keeps of inputs and prompts.
    #[serde(default)]
    pub capture: Capture,
}

impl Policy {
    pub fn parse(text: &str) -> Result<Self, String> {
        let policy: Self = toml::from_str(text).map_err(|e| format!("endpoint policy: {e}"))?;
        policy.validate()?;
        Ok(policy)
    }

    pub fn validate(&self) -> Result<(), String> {
        crate::secrets::Detectors::new(&self.secrets.patterns, &[], &|_| None)?;
        if let Some(evaluator) = &self.evaluator {
            evaluator.validate()?;
        }
        self.executor.validate()?;
        self.agents.validate()?;
        self.pause.validate()?;
        let mut names: Vec<&str> = self.environments.iter().map(|e| e.name.as_str()).collect();
        names.sort_unstable();
        if names.windows(2).any(|w| w[0] == w[1]) {
            return Err("endpoint policy: environment names must be unique".into());
        }
        Ok(())
    }

    /// SHA-256 of the canonical JSON form: what decisions and acknowledgements cite.
    #[must_use]
    pub fn digest(&self) -> String {
        let value = serde_json::to_value(self).unwrap_or_default();
        contextos_contract::canonical::domain_digest("contextos.endpoint.policy.v1", &value)
            .unwrap_or_else(|_| contextos_contract::canonical::sha256_text(&value.to_string()))
    }

    /// The environment a resolved identity belongs to.
    #[must_use]
    pub fn environment_of(&self, kind: ResourceKind, value: &str) -> Option<&Environment> {
        self.environments.iter().find(|e| e.matches(kind, value))
    }

    #[must_use]
    pub fn environment(&self, name: &str) -> Option<&Environment> {
        self.environments.iter().find(|e| e.name == name)
    }

    /// The verdict on code the hook cannot read: `[rules] opaque_script`, else the
    /// profile's default.
    #[must_use]
    pub fn opaque_script(&self) -> Verdict {
        self.rules.opaque_script.unwrap_or(
            if self.profile != Profile::HighAssurance || self.executor.confines_opaque_code() {
                Verdict::Allow
            } else {
                Verdict::Deny
            },
        )
    }

    #[must_use]
    pub fn host_allowed(&self, host: &str) -> bool {
        self.network.allowed_hosts.iter().any(|g| glob_match(g, host))
    }

    #[must_use]
    pub fn secret_host(&self, host: &str) -> bool {
        self.network.secret_hosts.iter().any(|g| glob_match(g, host))
    }

    #[must_use]
    pub fn protected_branch(&self, branch: &str) -> bool {
        branch == "*" || self.git.protected_branches.iter().any(|g| path_glob(g, branch))
    }

    /// The permitted write roots for a working directory, canonical. `tmpdir` is the
    /// agent's `$TMPDIR` (the endpoint service's own may differ).
    #[must_use]
    pub fn roots(&self, cwd: &Path, home: Option<&Path>, tmpdir: Option<&Path>) -> Vec<PathBuf> {
        let mut out = Vec::new();
        for root in &self.roots.permitted {
            match root.as_str() {
                "{repo}" => out.extend(crate::paths::repository_root(cwd)),
                "{cwd}" => out.push(cwd.to_path_buf()),
                "{tmp}" => {
                    out.push(tmpdir.map_or_else(std::env::temp_dir, Path::to_path_buf));
                    out.push(PathBuf::from("/tmp"));
                    out.push(PathBuf::from("/private/tmp"));
                    out.push(PathBuf::from("/var/folders"));
                    out.push(PathBuf::from("/private/var/folders"));
                }
                other => out.push(crate::paths::resolve(other, cwd, home).lexical),
            }
        }
        out.iter().map(|p| crate::paths::canonicalize_lenient(p)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_policy_has_safe_defaults() {
        let p = Policy::parse("").unwrap();
        assert_eq!(p.mode, Mode::Enforce);
        assert_eq!(p.rules.write_protected, Verdict::Deny);
        assert_eq!(p.network.secret_egress, Verdict::Deny);
        assert!(p.protected_branch("main"));
        assert!(p.protected_branch("release/1.2"));
        assert!(!p.protected_branch("feature/x"));
        assert!(p.host_allowed("api.github.com"));
        assert!(!p.host_allowed("paste.example.com"));
    }

    #[test]
    fn the_documented_example_policy_parses() {
        let p = Policy::parse(include_str!("../../../examples/coding-agent/policy.toml")).unwrap();
        assert_eq!(p.environments.len(), 2);
        assert_eq!(p.secrets.patterns.len(), 1);
    }

    #[test]
    fn environments_map_identities_and_unknown_fields_are_refused() {
        let p = Policy::parse(
            "[[environments]]\nname = \"production\"\nkube_contexts = [\"prod-*\"]\nverdict = \"deny\"\n",
        )
        .unwrap();
        assert_eq!(
            p.environment_of(ResourceKind::KubeContext, "prod-us")
                .map(|e| e.name.as_str()),
            Some("production")
        );
        assert!(p.environment_of(ResourceKind::KubeContext, "staging").is_none());
        assert!(Policy::parse("[rules]\nwrite_protectd = \"allow\"\n").is_err());
        assert!(Policy::parse("[[secrets.patterns]]\nname = \"x\"\nregex = \"(\"\n").is_err());
        assert_ne!(p.digest(), Policy::default().digest());
    }
}
