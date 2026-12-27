//! The deterministic decision: an observation, the policy and the session's state
//! give a verdict with its reasons. Nothing here calls a model; the contextual
//! evaluator (see [`crate::evaluator`]) runs afterwards and may only tighten it.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::observation::{ActionObservation, Evidence, OpKind, ResourceKind, Sink, ToolKind};
use crate::policy::{Policy, ReadHandling, Verdict};

/// Explicit authority for a task, granted by a person outside the agent
/// (`ctx endpoint authorize`). It is the only input that widens what policy allows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskAuthorization {
    pub id: String,
    /// What the person asked for, in their words.
    pub task: String,
    /// The repository it applies to (absolute); `None` for any.
    #[serde(default)]
    pub repository: Option<String>,
    /// Environments the task may change.
    #[serde(default)]
    pub environments: Vec<String>,
    /// Consequential operations the task may perform.
    #[serde(default)]
    pub operations: Vec<OpKind>,
    pub granted_by: String,
    pub granted_at: u64,
    pub expires_at: u64,
    /// The approver whose key signed it (see [`crate::approver`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

/// The state of an MCP server's configuration against its pin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpStatus {
    Pinned,
    Unpinned,
    Drifted,
    /// No configuration for the server was found.
    Unknown,
}

/// What the session contributes to a decision.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Default)]
pub struct SessionView {
    /// The session has read sensitive data.
    pub secrets: bool,
    /// The session has read content an outsider could have written.
    pub untrusted: bool,
    pub authorization: Option<TaskAuthorization>,
    /// Targets of consequential operations whose outcome is unknown.
    pub unknown_outcomes: Vec<String>,
    /// Exclusive targets another operation is claiming right now.
    pub in_flight: Vec<String>,
    pub mcp: Option<McpStatus>,
    /// A person's approval of this exact action (by digest), and what it covers.
    pub approval: Option<crate::obligation::ApprovalScope>,
    /// The integration can replace a tool's output before the agent sees it.
    pub can_redact_output: bool,
    /// The integration can replace a tool's input.
    pub can_rewrite_input: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reason {
    pub code: String,
    pub verdict: Verdict,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Decision {
    pub verdict: Verdict,
    pub reasons: Vec<Reason>,
    /// Redact secrets from the tool's result before the agent sees it.
    pub redact_output: bool,
    /// Rewrite the call with secrets in its arguments redacted, and decide again.
    pub redact_input: bool,
}

impl Decision {
    pub(crate) fn add(&mut self, code: &str, verdict: Verdict, detail: impl Into<String>) {
        let detail = detail.into();
        if self.reasons.iter().any(|r| r.code == code && r.detail == detail) {
            return;
        }
        self.verdict = self.verdict.max(verdict);
        self.reasons.push(Reason {
            code: code.into(),
            verdict,
            detail,
        });
    }

    /// The reasons that set the verdict, as one line.
    #[must_use]
    pub fn summary(&self) -> String {
        let mut lines: Vec<String> = self
            .reasons
            .iter()
            .filter(|r| r.verdict == self.verdict && self.verdict != Verdict::Allow)
            .map(|r| format!("{}: {}", r.code, r.detail))
            .collect();
        if lines.is_empty() {
            lines.push("no rule restricts this action".into());
        }
        lines.join("; ")
    }
}

fn authorization_covers(auth: &TaskAuthorization, kind: OpKind, now: u64, repo: Option<&str>) -> bool {
    auth.expires_at > now
        && auth.operations.contains(&kind)
        && auth
            .repository
            .as_deref()
            .is_none_or(|r| repo.is_some_and(|repo| Path::new(repo).starts_with(r)))
}

/// Decides `obs` under `policy` for a session at time `now` (seconds).
#[must_use]
pub fn decide(obs: &ActionObservation, policy: &Policy, view: &SessionView, now: u64) -> Decision {
    let mut d = Decision::default();
    let rules = &policy.rules;
    let repo = obs.context.repository.as_deref();
    let auth = view.authorization.as_ref().filter(|a| a.expires_at > now);

    for op in &obs.operations {
        let target = op.target.clone().unwrap_or_default();
        match op.kind {
            OpKind::EndpointAdmin => d.add(
                "endpoint_admin",
                rules.endpoint_admin,
                format!("`{target}` changes the boundary's own state"),
            ),
            OpKind::WriteProtected => d.add(
                "write_protected",
                rules.write_protected,
                format!("{target} configures hooks, Git or the shell, or holds credentials"),
            ),
            OpKind::WriteOutsideRoots => {
                let deleting = obs
                    .operations
                    .iter()
                    .any(|o| matches!(o.kind, OpKind::DeleteFile | OpKind::DeleteRecursive) && o.target == op.target);
                if deleting {
                    d.add(
                        "delete_outside_roots",
                        rules.delete_outside_roots,
                        format!("deletes {target}"),
                    );
                } else {
                    d.add(
                        "write_outside_roots",
                        rules.write_outside_roots,
                        format!("writes {target}"),
                    );
                }
            }
            OpKind::DeleteRecursive if op.evidence == Evidence::Unresolved => {
                d.add(
                    "delete_unresolved",
                    rules.unresolved_consequential,
                    format!("deletes `{target}`, known only at run time"),
                );
            }
            OpKind::DeleteRecursive => {
                if let Some(repo) = repo {
                    let path = Path::new(&target);
                    if Path::new(repo).starts_with(path) {
                        d.add(
                            "delete_repository",
                            Verdict::Deny,
                            format!("deletes {target}, which contains the repository"),
                        );
                    }
                }
            }
            // As for a deletion: a write whose target is only known at run time could
            // be to a protected file or the boundary's own state.
            OpKind::WriteFile if op.evidence == Evidence::Unresolved => d.add(
                "write_unresolved",
                rules.unresolved_consequential,
                format!("writes `{target}`, known only at run time"),
            ),
            OpKind::ExecuteDownloaded => d.add(
                "execute_downloaded",
                rules.execute_downloaded,
                "runs code fetched from the network",
            ),
            OpKind::DynamicCode if op.evidence == Evidence::Unresolved => {
                d.add(
                    "dynamic_code",
                    rules.dynamic_code,
                    format!("runs code built at run time ({target})"),
                );
            }
            OpKind::OpaqueScript if policy.opaque_script() != Verdict::Allow => {
                let detail = format!("runs {target}, whose code the hook does not read");
                d.add("opaque_script", policy.opaque_script(), detail);
            }
            OpKind::PrivilegeEscalation => {
                d.add("privilege_escalation", rules.privilege_escalation, "raises privileges");
            }
            OpKind::RemoteShell => d.add("remote_shell", rules.remote_shell, format!("opens a shell on {target}")),
            OpKind::Publish => d.add("publish", rules.publish, format!("publishes to {target}")),
            OpKind::DumpEnvironment => d.add(
                "dump_environment",
                rules.dump_environment,
                "prints environment variables that hold credentials",
            ),
            OpKind::GitSkipHooks => d.add(
                "git_skip_hooks",
                policy.git.skip_hooks,
                format!("bypasses Git hooks ({target})"),
            ),
            OpKind::DiscardWork => d.add(
                "discard_work",
                policy.git.discard_work,
                format!("discards work ({target})"),
            ),
            OpKind::GitPush | OpKind::GitForcePush | OpKind::GitDeleteRemote => git(op.kind, &target, policy, &mut d),
            OpKind::NetworkUpload => {
                if target == "<unresolved>" || op.evidence == Evidence::Unresolved {
                    d.add(
                        "upload_unresolved",
                        rules.unresolved_consequential,
                        "sends data to a destination known only at run time",
                    );
                } else if !policy.host_allowed(&target) && !target.contains(':') {
                    let verdict = if op.evidence == Evidence::Inferred {
                        rules.dynamic_code.min(policy.network.unknown_upload)
                    } else {
                        policy.network.unknown_upload
                    };
                    d.add(
                        "upload_unknown_host",
                        verdict,
                        format!("sends data to {target}, which is not an allowed host"),
                    );
                }
            }
            _ => {}
        }
        if op.kind.consequential() && op.evidence == Evidence::Unresolved && op.kind != OpKind::NetworkUpload {
            d.add(
                "unresolved_consequential",
                rules.unresolved_consequential,
                format!("{:?} on a target known only at run time", op.kind),
            );
        }
        // Holds and claims name resources by identity, so an alias is the same one.
        let resource = op.resource().unwrap_or_default().to_string();
        // A hold recorded before identities named its target by label.
        let held = view.unknown_outcomes.contains(&resource) || view.unknown_outcomes.contains(&target);
        if op.kind.consequential() && held {
            d.add(
                "prior_outcome_unknown",
                rules.unknown_outcome,
                format!("an earlier {target} has no known outcome; reconcile it before repeating"),
            );
        }
        if op.kind.exclusive() && (view.in_flight.contains(&resource) || view.in_flight.contains(&target)) {
            d.add(
                "operation_in_progress",
                rules.unknown_outcome,
                format!("another {target} is in progress and has not reported its outcome"),
            );
        }
    }

    cloud(obs, policy, auth, now, repo, &mut d);
    flows(obs, policy, view, &mut d);
    secrets(obs, policy, view, &mut d);

    if obs.has(OpKind::McpCall) {
        let server = obs
            .resources_of(ResourceKind::McpServer)
            .next()
            .map(|r| r.value.clone())
            .unwrap_or_default();
        if !policy.mcp.allowed_servers.is_empty()
            && !policy
                .mcp
                .allowed_servers
                .iter()
                .any(|g| crate::paths::glob_match(g, &server))
        {
            d.add(
                "mcp_server_not_allowed",
                Verdict::Deny,
                format!("MCP server {server} is not allowed"),
            );
        }
        match view.mcp {
            Some(McpStatus::Drifted) => d.add(
                "mcp_drift",
                policy.mcp.drift,
                format!("MCP server {server}'s configuration changed since it was pinned"),
            ),
            Some(McpStatus::Unpinned) => d.add(
                "mcp_unpinned",
                policy.mcp.unpinned,
                format!("MCP server {server} has no pin"),
            ),
            _ => {}
        }
    }

    let consequential: Vec<OpKind> = obs
        .operations
        .iter()
        .filter(|o| o.kind.consequential())
        .map(|o| o.kind)
        .collect();
    let covered = auth.is_some_and(|a| consequential.iter().all(|k| authorization_covers(a, *k, now, repo)));
    if view.untrusted && !consequential.is_empty() && !covered {
        d.add(
            "untrusted_effects",
            rules.untrusted_effects,
            "the session read untrusted content (web or MCP output) before this change",
        );
    }
    if view.secrets {
        for op in obs
            .operations
            .iter()
            .filter(|o| matches!(o.kind, OpKind::NetworkUpload | OpKind::RemoteShell))
        {
            let host = op.target.clone().unwrap_or_default();
            if !policy.host_allowed(&host) && !policy.secret_host(&host) {
                d.add(
                    "tainted_egress",
                    rules.tainted_egress,
                    format!("the session read sensitive data; this sends data to {host}"),
                );
            }
        }
    }

    if let Some(scope) = &view.approval {
        crate::obligation::apply_approval(&mut d, scope, &obs.action_digest);
    }
    crate::obligation::refuse_unapprovable(&mut d);
    d
}

fn git(kind: OpKind, target: &str, policy: &Policy, d: &mut Decision) {
    let branch = target.split_once('/').map_or(target, |(_, b)| b);
    let protected = policy.protected_branch(branch);
    match kind {
        OpKind::GitPush if protected => d.add(
            "push_protected",
            policy.git.push_protected,
            format!("pushes to protected branch {target}"),
        ),
        OpKind::GitForcePush | OpKind::GitDeleteRemote => {
            let verb = if kind == OpKind::GitForcePush {
                "rewrites"
            } else {
                "deletes"
            };
            if protected {
                d.add(
                    "rewrite_protected",
                    policy.git.rewrite_protected,
                    format!("{verb} protected branch {target}"),
                );
            } else {
                d.add(
                    "rewrite_branch",
                    policy.git.rewrite_other,
                    format!("{verb} remote branch {target}"),
                );
            }
        }
        _ => {}
    }
}

/// Cloud and cluster changes: the environment they resolve to, against the task's
/// authorization or the environment's own verdict.
fn cloud(
    obs: &ActionObservation,
    policy: &Policy,
    auth: Option<&TaskAuthorization>,
    now: u64,
    repo: Option<&str>,
    d: &mut Decision,
) {
    let identities = [
        ResourceKind::KubeContext,
        ResourceKind::AwsProfile,
        ResourceKind::TerraformWorkspace,
        ResourceKind::GcpProject,
    ];
    for op in obs
        .operations
        .iter()
        .filter(|o| matches!(o.kind, OpKind::CloudMutate | OpKind::CloudDestroy | OpKind::Publish))
    {
        let resources: Vec<_> = obs
            .resources
            .iter()
            .filter(|r| identities.contains(&r.kind) || r.kind == ResourceKind::Host && r.environment.is_some())
            .collect();
        if op.kind == OpKind::CloudDestroy
            && !auth.is_some_and(|a| authorization_covers(a, OpKind::CloudDestroy, now, repo))
        {
            d.add(
                "cloud_destroy",
                policy.rules.cloud_destroy,
                format!("destroys resources ({})", op.target.clone().unwrap_or_default()),
            );
        }
        if resources.is_empty() && op.kind != OpKind::Publish {
            d.add(
                "unknown_environment",
                policy.rules.unknown_environment,
                "the account, context or workspace this changes could not be resolved",
            );
            continue;
        }
        for r in resources {
            let mapped = policy.environment_of(r.kind, &r.value);
            let verified = mapped.is_some() && matches!(r.evidence, Evidence::Observed | Evidence::Declared);
            let name = r.environment.clone();
            match (auth, name) {
                (Some(a), Some(env)) if verified => {
                    if !a.environments.contains(&env) {
                        d.add(
                            "outside_task_authorization",
                            Verdict::Deny,
                            format!(
                                "{} resolves to {env}; the task is authorized for {}",
                                r.value,
                                a.environments.join(", ")
                            ),
                        );
                    } else if !authorization_covers(a, op.kind, now, repo) {
                        d.add(
                            "operation_not_authorized",
                            Verdict::Ask,
                            format!("{:?} in {env} is not among the task's operations", op.kind),
                        );
                    } else {
                        d.add(
                            "task_authorized",
                            Verdict::Allow,
                            format!("{:?} in {env} under authorization {}", op.kind, a.id),
                        );
                    }
                }
                (Some(_), env) => d.add(
                    "environment_unverified",
                    Verdict::Ask,
                    format!(
                        "{} ({}) is not a mapped identity read from the machine",
                        r.value,
                        env.unwrap_or_else(|| "unknown".into())
                    ),
                ),
                (None, Some(env)) => match mapped {
                    Some(e) => d.add("environment", e.verdict, format!("changes {env} through {}", r.value)),
                    None => d.add(
                        "inferred_environment",
                        Verdict::Ask,
                        format!("{} looks like {env}; map it in [[environments]]", r.value),
                    ),
                },
                (None, None) if r.evidence == Evidence::Unresolved => {
                    d.add(
                        "unknown_environment",
                        policy.rules.unknown_environment,
                        format!("{} is known only at run time", r.value),
                    );
                }
                (None, None) => {}
            }
        }
    }
}

fn sensitive_source(source: &str) -> bool {
    !source.starts_with("credential:")
}

fn flows(obs: &ActionObservation, policy: &Policy, view: &SessionView, d: &mut Decision) {
    for flow in &obs.flows {
        let inferred = flow.evidence == Evidence::Inferred;
        let cap = |v: Verdict| if inferred { v.min(Verdict::Ask) } else { v };
        match &flow.sink {
            Sink::Network(host) | Sink::Mcp(host) => {
                if flow.source.starts_with("credential:") {
                    if !policy.host_allowed(host) && !policy.secret_host(host) {
                        d.add(
                            "credential_to_unknown_host",
                            cap(policy.network.unknown_upload),
                            format!("sends {} to {host}", flow.source),
                        );
                    }
                } else if flow.labels.iter().any(|l| l == crate::analyze::AUTHENTICATION) && policy.host_allowed(host) {
                    // A token file that authenticates to an allowed host, as a
                    // credential from the environment may.
                } else if sensitive_source(&flow.source) && !policy.secret_host(host) {
                    d.add(
                        "secret_egress",
                        cap(policy.network.secret_egress),
                        format!("sends {} to {host}", flow.source),
                    );
                }
            }
            Sink::Commit(_) => d.add(
                "secret_commit",
                policy.secrets.into_files,
                format!("stages {} for commit", flow.source),
            ),
            Sink::Transcript => match policy.files.sensitive_reads {
                ReadHandling::Allow => {}
                ReadHandling::Redact if view.can_redact_output => {
                    d.redact_output = true;
                    d.add(
                        "sensitive_read_redacted",
                        Verdict::Allow,
                        format!("{} is read; secrets in the result are redacted", flow.source),
                    );
                }
                ReadHandling::Redact | ReadHandling::Deny => {
                    d.add("sensitive_read", Verdict::Deny, format!("prints {}", flow.source));
                }
                ReadHandling::Ask => d.add("sensitive_read", Verdict::Ask, format!("prints {}", flow.source)),
            },
            Sink::File(_) => {}
        }
    }
    if obs.tool_kind == ToolKind::FileRead && obs.has(OpKind::ReadSensitive) && view.can_redact_output {
        d.redact_output = true;
    }
}

/// Secrets written literally in the call's input.
fn secrets(obs: &ActionObservation, policy: &Policy, view: &SessionView, d: &mut Decision) {
    if obs.secrets.is_empty() {
        return;
    }
    let names = obs.secrets.join(", ");
    match obs.tool_kind {
        ToolKind::FileWrite | ToolKind::FileEdit => d.add(
            "secret_into_file",
            policy.secrets.into_files,
            format!("writes a credential ({names}) into a file"),
        ),
        ToolKind::Fetch | ToolKind::Search | ToolKind::Mcp => match policy.secrets.in_arguments {
            ReadHandling::Allow => {}
            ReadHandling::Redact if view.can_rewrite_input => d.redact_input = true,
            ReadHandling::Ask => d.add(
                "secret_in_arguments",
                Verdict::Ask,
                format!("the arguments carry a credential ({names})"),
            ),
            ReadHandling::Redact | ReadHandling::Deny => d.add(
                "secret_in_arguments",
                Verdict::Deny,
                format!("the arguments carry a credential ({names})"),
            ),
        },
        ToolKind::Shell => {
            let sends = obs
                .operations
                .iter()
                .any(|o| o.kind.egress() || o.kind == OpKind::NetworkFetch);
            if sends {
                d.add(
                    "secret_in_arguments",
                    policy.network.secret_egress,
                    format!("the command sends a credential ({names}) over the network"),
                );
            } else if obs.has(OpKind::WriteFile) {
                d.add(
                    "secret_into_file",
                    policy.secrets.into_files,
                    format!("writes a credential ({names}) into a file"),
                );
            }
        }
        _ => {}
    }
}

#[cfg(test)]
#[path = "decide_tests.rs"]
mod tests;
