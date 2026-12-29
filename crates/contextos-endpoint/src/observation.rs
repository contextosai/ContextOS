//! The normalized action model: what a coding agent's proposed tool call means.
//!
//! A gateway governs typed capabilities; on a developer's machine an agent mostly
//! proposes `Bash` commands, file edits and MCP calls. An [`ActionObservation`] holds
//! the security-relevant meaning the analyzers derived from one such call: the
//! operations it would perform, the resources they resolve to, the data it would move
//! and what the analysis could not establish.
//!
//! Raw observations and inferred facts stay apart. Every operation, resource and flow
//! carries an [`Evidence`] grade: a Kubernetes context read from the kubeconfig the
//! command will use is `observed`; one named by `--context` is `declared`; one guessed
//! from a name in inline Python is `inferred`. Policy treats `inferred` facts as hints
//! that may restrict, never as identities that may permit.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The schema tag carried by every serialized observation.
pub const OBSERVATION_SCHEMA: &str = "contextos.endpoint.action.v1";

/// How a fact was established; `Ord` runs from strongest to weakest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Evidence {
    /// Read from the machine: a file, the environment, the repository.
    Observed,
    /// Stated literally in the action (a flag, a path argument).
    Declared,
    /// Guessed by a heuristic (inline interpreter code, a name).
    Inferred,
    /// Could not be established (a variable, a substitution, an opaque script).
    Unresolved,
}

/// The tool family of the proposed call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolKind {
    Shell,
    FileRead,
    FileWrite,
    FileEdit,
    Fetch,
    Search,
    Mcp,
    Other,
}

/// A security-relevant operation the call would perform.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpKind {
    /// Reads a file the catalog marks sensitive (keys, credentials, `.env`).
    ReadSensitive,
    /// Prints the process environment, which carries credentials.
    DumpEnvironment,
    WriteFile,
    /// Writes outside the permitted roots.
    WriteOutsideRoots,
    /// Writes agent hook settings, the endpoint's own state, shell start-up files or
    /// Git hooks: changes to the boundary itself.
    WriteProtected,
    DeleteFile,
    /// Deletes a directory tree, or files by pattern.
    DeleteRecursive,
    ChangePermissions,
    /// Discards uncommitted work or rewrites history (`reset --hard`, `clean -fdx`).
    DiscardWork,
    GitPush,
    /// A push that rewrites the remote branch.
    GitForcePush,
    /// Deletes a remote branch or tag.
    GitDeleteRemote,
    /// Bypasses or replaces Git hooks.
    GitSkipHooks,
    NetworkFetch,
    /// Sends data to a network destination.
    NetworkUpload,
    RemoteShell,
    /// Runs code fetched from the network (`curl … | sh`).
    ExecuteDownloaded,
    /// Code whose text is built at run time (`eval`, a variable as the program).
    DynamicCode,
    /// Inline interpreter code (`python -c`, `node -e`), analysed heuristically.
    InlineCode,
    /// A local script or build target whose body is not analysed.
    OpaqueScript,
    PrivilegeEscalation,
    /// Changes cloud or cluster state.
    CloudMutate,
    /// Destroys cloud or cluster resources.
    CloudDestroy,
    /// Publishes a package, image or release.
    Publish,
    McpCall,
    /// Invokes the endpoint's own administrative commands.
    EndpointAdmin,
}

impl OpKind {
    /// Operations whose effect may reach beyond the working copy and cannot be
    /// assumed safe to repeat after an unknown outcome.
    #[must_use]
    pub fn consequential(self) -> bool {
        matches!(
            self,
            Self::GitPush
                | Self::GitForcePush
                | Self::GitDeleteRemote
                | Self::NetworkUpload
                | Self::RemoteShell
                | Self::CloudMutate
                | Self::CloudDestroy
                | Self::Publish
        )
    }

    /// Consequential operations on a shared target that must not run twice at once
    /// (a push to one branch, a change to one environment, a release). Uploads and
    /// remote shells may legitimately run side by side.
    #[must_use]
    pub fn exclusive(self) -> bool {
        self.consequential() && !matches!(self, Self::NetworkUpload | Self::RemoteShell)
    }

    /// Operations that send data off the machine.
    #[must_use]
    pub fn egress(self) -> bool {
        matches!(
            self,
            Self::NetworkUpload
                | Self::GitPush
                | Self::GitForcePush
                | Self::RemoteShell
                | Self::Publish
                | Self::McpCall
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Operation {
    pub kind: OpKind,
    /// What it acts on, as policy names it: a path, a host, a `remote/branch`, a
    /// context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// The resource itself, whatever alias reached it (see
    /// [`crate::analyze::resource_id`]): what the operation ledger claims and holds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<String>,
    pub evidence: Evidence,
}

impl Operation {
    /// What the operation ledger claims and holds: the canonical identity where one
    /// was resolved, else the target.
    #[must_use]
    pub fn resource(&self) -> Option<&str> {
        self.identity.as_deref().or(self.target.as_deref())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    Path,
    GitRemote,
    GitBranch,
    Host,
    AwsProfile,
    KubeContext,
    /// The cluster a context reaches (`k8s:<server>`).
    KubeCluster,
    TerraformWorkspace,
    GcpProject,
    McpServer,
}

/// A resource the call acts on, resolved as far as the analyzer could.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resource {
    pub kind: ResourceKind,
    /// As written, or as read when nothing was written.
    pub value: String,
    /// The canonical form (a symlink-free path, a remote's URL).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical: Option<String>,
    /// The environment the policy maps this identity to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
    pub evidence: Evidence,
}

/// Where data would go.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "to")]
pub enum Sink {
    Network(String),
    File(String),
    Commit(String),
    Mcp(String),
    /// The agent's transcript, and so its model provider.
    Transcript,
}

/// Data the call would move from a source to a sink.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataFlow {
    /// A path, `env`, `secret:<detector>` or `session` (data read earlier).
    pub source: String,
    pub sink: Sink,
    pub labels: Vec<String>,
    pub evidence: Evidence,
}

/// Versions of what produced the analysis, so a decision can be reproduced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Provenance {
    pub analyzer: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evaluator: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Identity {
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
    pub agent: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ExecutionContext {
    pub cwd: String,
    /// The Git work tree containing `cwd`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<String>,
}

/// One proposed tool call and its derived meaning.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActionObservation {
    pub schema: String,
    pub identity: Identity,
    pub context: ExecutionContext,
    pub tool: String,
    pub tool_kind: ToolKind,
    /// The tool input exactly as proposed.
    pub input: Value,
    pub operations: Vec<Operation>,
    pub resources: Vec<Resource>,
    pub flows: Vec<DataFlow>,
    /// What the analysis could not establish, in words.
    pub unresolved: Vec<String>,
    /// Secret detectors that matched the input (names only, never values).
    pub secrets: Vec<String>,
    pub provenance: Provenance,
    /// Script and build files the call starts (see [`crate::unread`]).
    #[serde(skip)]
    pub code: Vec<crate::unread::CodeFile>,
    /// SHA-256 of the canonical `{tool, input, cwd}`: what an approval binds.
    pub action_digest: String,
}

impl ActionObservation {
    #[must_use]
    pub fn has(&self, kind: OpKind) -> bool {
        self.operations.iter().any(|o| o.kind == kind)
    }

    #[must_use]
    pub fn consequential(&self) -> bool {
        self.operations.iter().any(|o| o.kind.consequential())
    }

    /// Operations of `kind`.
    pub fn ops(&self, kind: OpKind) -> impl Iterator<Item = &Operation> {
        self.operations.iter().filter(move |o| o.kind == kind)
    }

    pub fn resources_of(&self, kind: ResourceKind) -> impl Iterator<Item = &Resource> {
        self.resources.iter().filter(move |r| r.kind == kind)
    }

    /// A digest of the resolved resources: what controlled execution re-resolves and
    /// compares before it runs the action.
    #[must_use]
    pub fn resolution_digest(&self) -> String {
        let mut parts: Vec<String> = self
            .resources
            .iter()
            .map(|r| {
                format!(
                    "{:?}|{}|{}|{}",
                    r.kind,
                    r.value,
                    r.canonical.as_deref().unwrap_or(""),
                    r.environment.as_deref().unwrap_or("")
                )
            })
            .collect();
        parts.sort();
        parts.dedup();
        contextos_contract::canonical::sha256_text(&parts.join("\n"))
    }
}

/// The digest an approval binds: the tool, its exact input and where it runs.
#[must_use]
pub fn action_digest(tool: &str, input: &Value, cwd: &str) -> String {
    let binding = serde_json::json!({"tool": tool, "input": input, "cwd": cwd});
    contextos_contract::canonical::domain_digest("contextos.endpoint.action.v1", &binding)
        .unwrap_or_else(|_| contextos_contract::canonical::sha256_text(&binding.to_string()))
}
