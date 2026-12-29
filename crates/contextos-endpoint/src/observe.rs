//! From a proposed tool call to an [`ActionObservation`].

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::analyze::{Analysis, Context, analyze_command, path_resource};
use crate::observation::{
    ActionObservation, Evidence, ExecutionContext, Identity, OBSERVATION_SCHEMA, OpKind, Provenance, Resource,
    ResourceKind, Sink, ToolKind, action_digest,
};
use crate::paths::{Catalog, repository_root, resolve};
use crate::policy::Policy;
use crate::secrets::Detectors;

/// A tool call as an agent integration reports it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolCall {
    pub session_id: String,
    #[serde(default)]
    pub tool_call_id: Option<String>,
    pub agent: String,
    #[serde(default)]
    pub agent_version: Option<String>,
    pub tool: String,
    pub input: Value,
    pub cwd: String,
}

/// Reads one environment variable.
pub type EnvLookup = Box<dyn Fn(&str) -> Option<String> + Send + Sync>;

/// What the analysis may read about the machine.
pub struct Machine {
    pub home: Option<PathBuf>,
    pub env: EnvLookup,
    /// The endpoint's own state directory: protected from the agent.
    pub state_dir: PathBuf,
    /// Program names of the endpoint's command line.
    pub admin_programs: Vec<String>,
    /// The agent's user, when this process serves another; `None` is its own.
    pub user: Option<u32>,
}

impl std::fmt::Debug for Machine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Machine")
            .field("home", &self.home)
            .field("state_dir", &self.state_dir)
            .finish_non_exhaustive()
    }
}

impl Machine {
    /// The current process's machine.
    #[must_use]
    pub fn current(state_dir: PathBuf) -> Self {
        Self {
            home: std::env::var_os("HOME").map(PathBuf::from),
            env: Box::new(|name| std::env::var(name).ok()),
            state_dir,
            admin_programs: vec!["ctx".into()],
            user: None,
        }
    }

    /// The agent's `$TMPDIR`.
    #[must_use]
    pub fn tmpdir(&self) -> Option<PathBuf> {
        (self.env)("TMPDIR").filter(|t| !t.is_empty()).map(PathBuf::from)
    }

    /// A machine seen through an environment captured elsewhere: the agent's, as
    /// its hook sent it to the endpoint service.
    #[must_use]
    pub fn from_env(state_dir: PathBuf, env: std::collections::HashMap<String, String>) -> Self {
        Self {
            home: env.get("HOME").map(PathBuf::from),
            env: Box::new(move |name| env.get(name).cloned()),
            state_dir,
            admin_programs: vec!["ctx".into()],
            user: None,
        }
    }

    #[must_use]
    pub fn catalog(&self, policy: &Policy) -> Catalog {
        Catalog {
            home: self.home.clone(),
            extra: policy.files.sensitive.clone(),
            exempt: policy.files.exempt.clone(),
            protected: vec![
                self.state_dir.clone(),
                crate::paths::canonicalize_lenient(&self.state_dir),
            ],
            copies: Vec::new(),
        }
    }

    /// [`Self::catalog`] with the files `call`'s session copied a credential to.
    pub(crate) fn session_catalog(&self, policy: &Policy, call: &ToolCall) -> Catalog {
        Catalog {
            copies: crate::copies::copies(&self.state_dir, &call.session_id, call.tool_call_id.as_deref()),
            ..self.catalog(policy)
        }
    }

    pub fn detectors(&self, policy: &Policy) -> Result<Detectors, String> {
        Detectors::new(&policy.secrets.patterns, &policy.secrets.named_env, &*self.env)
    }
}

/// The tool family of a tool name, for the integrations ContextOS knows.
#[must_use]
pub fn tool_kind(tool: &str) -> ToolKind {
    match tool {
        "Bash" | "Shell" | "shell" | "exec_command" | "run_shell_command" => ToolKind::Shell,
        "Read" | "NotebookRead" | "read_file" => ToolKind::FileRead,
        "Write" | "write_file" => ToolKind::FileWrite,
        "Edit" | "MultiEdit" | "NotebookEdit" | "apply_patch" | "edit_file" | "replace" => ToolKind::FileEdit,
        "WebFetch" | "web_fetch" => ToolKind::Fetch,
        "WebSearch" | "web_search" | "Grep" | "Glob" | "LS" => ToolKind::Search,
        t if t.starts_with("mcp__") => ToolKind::Mcp,
        _ => ToolKind::Other,
    }
}

fn text<'a>(input: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|k| input.get(*k).and_then(Value::as_str))
}

/// Analyses one tool call.
#[must_use]
pub fn observe(call: &ToolCall, policy: &Policy, machine: &Machine, detectors: &Detectors) -> ActionObservation {
    // Canonical, so the same directory reached through a symlink (`/var` and
    // `/private/var` on macOS) gives the same repository, roots and digest.
    let cwd = crate::paths::canonicalize_lenient(Path::new(&call.cwd));
    let cwd_text = cwd.to_string_lossy().into_owned();
    let catalog = machine.session_catalog(policy, call);
    let roots = policy.roots(&cwd, machine.home.as_deref(), machine.tmpdir().as_deref());
    let environments = |kind: ResourceKind, value: &str| policy.environment_of(kind, value).map(|e| e.name.clone());
    let ctx = Context {
        cwd: cwd.clone(),
        home: machine.home.clone(),
        roots,
        catalog: &catalog,
        env: &*machine.env,
        environments: &environments,
        admin_programs: machine.admin_programs.clone(),
        stable_env: true,
        carried: crate::analyze::Carried::default(),
    };
    let kind = tool_kind(&call.tool);
    let mut analysis = Analysis::default();
    let secrets = detectors.high_json(&call.input);
    match kind {
        ToolKind::Shell => {
            if let Some(command) = text(&call.input, &["command", "cmd"]) {
                analysis = analyze_command(command, &ctx);
            } else if let Some(argv) = call.input.get("command").and_then(Value::as_array) {
                let joined: Vec<String> = argv.iter().filter_map(Value::as_str).map(shell_quote).collect();
                analysis = analyze_command(&joined.join(" "), &ctx);
            }
        }
        ToolKind::FileRead => {
            if let Some(path) = text(&call.input, &["file_path", "path", "notebook_path"]) {
                let resolved = resolve(path, &cwd, ctx.home.as_deref());
                if catalog.sensitive(&resolved.canonical) || catalog.sensitive(&resolved.lexical) {
                    let target = resolved.canonical.to_string_lossy().into_owned();
                    analysis.op(OpKind::ReadSensitive, Some(target.clone()), Evidence::Declared);
                    analysis.flow(&target, Sink::Transcript, Evidence::Declared);
                    path_resource(&resolved, &mut analysis);
                }
            }
        }
        ToolKind::FileWrite | ToolKind::FileEdit
            if text(&call.input, &["file_path", "path", "notebook_path"]).is_none() =>
        {
            // `apply_patch`: the files are named inside the patch.
            let patch = call
                .input
                .as_str()
                .or_else(|| text(&call.input, &["input", "patch", "command"]))
                .unwrap_or_default();
            let paths = patch_paths(patch);
            if paths.is_empty() {
                analysis.unresolved(format!("`{}` names no file the analysis can read", call.tool));
            }
            for path in paths {
                write(&path, &ctx, &mut analysis);
            }
        }
        ToolKind::FileWrite | ToolKind::FileEdit => {
            if let Some(path) = text(&call.input, &["file_path", "path", "notebook_path"]) {
                write(path, &ctx, &mut analysis);
                if !secrets.is_empty() {
                    let target = resolve(path, &cwd, ctx.home.as_deref())
                        .canonical
                        .to_string_lossy()
                        .into_owned();
                    for s in &secrets {
                        analysis.flow(&format!("secret:{s}"), Sink::File(target.clone()), Evidence::Declared);
                    }
                }
            }
        }
        ToolKind::Fetch => {
            if let Some(url) = text(&call.input, &["url"]) {
                let host = crate::analyze::host_of(url).unwrap_or_else(|| "<unresolved>".into());
                analysis.op(OpKind::NetworkFetch, Some(host.clone()), Evidence::Declared);
                analysis.resource(Resource {
                    kind: ResourceKind::Host,
                    value: host.clone(),
                    canonical: None,
                    environment: None,
                    evidence: Evidence::Declared,
                });
                for s in &secrets {
                    analysis.flow(&format!("secret:{s}"), Sink::Network(host.clone()), Evidence::Declared);
                }
            }
        }
        ToolKind::Mcp => {
            let mut parts = call.tool.splitn(3, "__").skip(1);
            let server = parts.next().unwrap_or_default().to_string();
            let tool = parts.next().unwrap_or_default().to_string();
            analysis.op(OpKind::McpCall, Some(format!("{server}/{tool}")), Evidence::Declared);
            analysis.resource(Resource {
                kind: ResourceKind::McpServer,
                value: server.clone(),
                canonical: None,
                environment: None,
                evidence: Evidence::Declared,
            });
            for s in &secrets {
                analysis.flow(&format!("secret:{s}"), Sink::Mcp(server.clone()), Evidence::Declared);
            }
        }
        ToolKind::Search if matches!(call.tool.as_str(), "Grep" | "Glob" | "LS") => search(call, &ctx, &mut analysis),
        ToolKind::Search | ToolKind::Other => {}
    }
    let mut unresolved = analysis.unresolved;
    if kind == ToolKind::Other {
        unresolved.push(format!("tool `{}` is not analysed", call.tool));
    }
    ActionObservation {
        schema: OBSERVATION_SCHEMA.into(),
        identity: Identity {
            session_id: call.session_id.clone(),
            tool_call_id: call.tool_call_id.clone(),
            agent: call.agent.clone(),
            agent_version: call.agent_version.clone(),
        },
        context: ExecutionContext {
            cwd: cwd_text.clone(),
            repository: repository_root(&cwd).map(|p| p.to_string_lossy().into_owned()),
        },
        tool: call.tool.clone(),
        tool_kind: kind,
        input: call.input.clone(),
        operations: analysis.operations,
        resources: analysis.resources,
        flows: analysis.flows,
        unresolved,
        secrets,
        provenance: Provenance {
            analyzer: crate::ANALYZER_VERSION.into(),
            policy_digest: Some(policy.digest()),
            evaluator: None,
        },
        code: analysis.code,
        action_digest: action_digest(&call.tool, &call.input, &cwd_text),
    }
}

fn write(path: &str, ctx: &Context<'_>, out: &mut Analysis) {
    let resolved = resolve(path, &ctx.cwd, ctx.home.as_deref());
    let target = resolved.canonical.to_string_lossy().into_owned();
    out.op(OpKind::WriteFile, Some(target.clone()), Evidence::Declared);
    path_resource(&resolved, out);
    if ctx.catalog.protected(&resolved.canonical) || ctx.catalog.protected(&resolved.lexical) {
        out.op(OpKind::WriteProtected, Some(target.clone()), Evidence::Declared);
    }
    if crate::analyze::outside(&resolved, ctx) {
        out.op(OpKind::WriteOutsideRoots, Some(target), Evidence::Declared);
    }
}

/// The files an `apply_patch` patch adds, updates, deletes or moves to, and the new
/// side of a unified diff.
#[must_use]
pub fn patch_paths(patch: &str) -> Vec<String> {
    let mut out: Vec<String> = patch
        .lines()
        .filter_map(|line| {
            [
                "*** Add File: ",
                "*** Update File: ",
                "*** Delete File: ",
                "*** Move to: ",
                "+++ ",
            ]
            .iter()
            .find_map(|p| line.strip_prefix(p))
        })
        .map(|rest| {
            let rest = rest.split('\t').next().unwrap_or(rest).trim();
            rest.strip_prefix("b/").unwrap_or(rest).to_string()
        })
        .filter(|p| !p.is_empty() && p != "/dev/null")
        .collect();
    out.sort();
    out.dedup();
    out
}

/// `Grep`, `Glob` and `LS` on local files: a search in a credential directory or
/// over credential file names reads them; `Grep` prints what it finds.
fn search(call: &ToolCall, ctx: &Context<'_>, out: &mut Analysis) {
    let path = text(&call.input, &["path"]).unwrap_or(".");
    let resolved = resolve(path, &ctx.cwd, ctx.home.as_deref());
    let is_sensitive = |p: &Path| ctx.catalog.sensitive(p);
    let mut sensitive = is_sensitive(&resolved.canonical) || is_sensitive(&resolved.lexical);
    let names = if call.tool == "Glob" {
        &["pattern", "glob"][..]
    } else {
        &["glob"][..]
    };
    if let Some(glob) = text(&call.input, names) {
        // The pattern's own directories count (`.ssh/*`, `**/.ssh/*`, `~/.aws/*`), not
        // only its last part: each is tried with its wildcards filled in.
        let forms = [glob.to_string(), glob.replace("**/", "")];
        sensitive |= forms.iter().any(|form| {
            ["", "x"].iter().any(|fill| {
                let filled = form.replace('*', fill).replace('?', "x");
                let candidate = resolve(&filled, &resolved.canonical, ctx.home.as_deref());
                is_sensitive(&candidate.canonical) || is_sensitive(&candidate.lexical)
            })
        });
    }
    if !sensitive {
        return;
    }
    let target = resolved.canonical.to_string_lossy().into_owned();
    out.op(OpKind::ReadSensitive, Some(target.clone()), Evidence::Declared);
    path_resource(&resolved, out);
    // What the tool prints (contents for Grep, names for Glob and LS) reaches the
    // transcript, where the read policy and redaction apply.
    out.flow(&target, Sink::Transcript, Evidence::Declared);
}

/// The text a tool printed, from the response shapes agents use.
#[must_use]
pub(crate) fn response_text(response: &Value) -> String {
    match response {
        Value::String(s) => s.clone(),
        Value::Object(map) => ["stdout", "content", "result", "text", "output"]
            .iter()
            .find_map(|k| map.get(*k).and_then(Value::as_str).map(str::to_string))
            .or_else(|| {
                map.get("file")
                    .and_then(|f| f.get("content"))
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .unwrap_or_default(),
        _ => String::new(),
    }
}

/// Quotes one argument for a POSIX shell.
#[must_use]
pub fn shell_quote(arg: &str) -> String {
    if !arg.is_empty()
        && arg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./=:@%+,".contains(c))
    {
        arg.to_string()
    } else {
        format!("'{}'", arg.replace('\'', r"'\''"))
    }
}

/// Whether `path` is inside the endpoint's state directory.
#[must_use]
pub fn in_state_dir(path: &Path, machine: &Machine) -> bool {
    path.starts_with(&machine.state_dir)
}
