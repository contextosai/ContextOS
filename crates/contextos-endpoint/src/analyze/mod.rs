//! Shell command analysis: from a parsed [`Script`] to operations, resources and
//! data flows.
//!
//! The analysis is conservative where it must be and literal where it can be. A
//! value it cannot know (a variable, a substitution, a script's body) becomes an
//! `unresolved` note and an operation graded [`Evidence::Unresolved`], never a guess
//! that the command is harmless. Sensitive data read by one command taints what the
//! later commands of its pipeline, and the command consuming a substitution, send.

mod admin;
mod bindings;
mod carried;
mod clients;
mod cloud;
mod control;
mod curl;
mod find;
mod fs;
mod git;
mod inject;
mod interp;
mod launched;
mod net;
mod outputs;
mod publish;
pub mod resource_id;
mod runs;
mod stdin;
mod words;
mod wrap;

pub(crate) use carried::AUTHENTICATION;
pub use carried::Carried;
pub use net::host_of;

use std::path::{Path, PathBuf};

use crate::observation::{DataFlow, Evidence, OpKind, Operation, Resource, ResourceKind, Sink};
use crate::paths::{Catalog, Resolved, resolve, within};
use crate::shell::{Script, Simple, Word, parse};

/// Maps a resolved identity (a Kubernetes context, an AWS profile) to the name of
/// an environment, as the policy configures.
pub type EnvironmentOf<'a> = &'a dyn Fn(ResourceKind, &str) -> Option<String>;

/// What the analyzers may read about the machine.
#[derive(Clone)]
pub struct Context<'a> {
    pub cwd: PathBuf,
    pub home: Option<PathBuf>,
    /// Canonical roots inside which writes are permitted.
    pub roots: Vec<PathBuf>,
    pub catalog: &'a Catalog,
    /// The agent's environment.
    pub env: &'a dyn Fn(&str) -> Option<String>,
    pub environments: EnvironmentOf<'a>,
    /// Program names of the endpoint's own command line (`ctx`).
    pub admin_programs: Vec<String>,
    /// Whether `$HOME`, `$USER` and the other stable variables may be expanded from
    /// `env`; false for a line that reassigns one.
    pub stable_env: bool,
    /// Sensitive data the line's words hold; empty at the start of a line.
    pub carried: Carried,
}

impl std::fmt::Debug for Context<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Context")
            .field("cwd", &self.cwd)
            .finish_non_exhaustive()
    }
}

/// The analysis of one command line.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Analysis {
    pub operations: Vec<Operation>,
    pub resources: Vec<Resource>,
    pub flows: Vec<DataFlow>,
    pub unresolved: Vec<String>,
}

impl Analysis {
    pub fn op(&mut self, kind: OpKind, target: Option<String>, evidence: Evidence) {
        self.op_on(kind, target, None, evidence);
    }

    /// An operation on `target` (policy's name) whose resource is `identity`.
    pub fn op_on(&mut self, kind: OpKind, target: Option<String>, identity: Option<String>, evidence: Evidence) {
        let op = Operation {
            kind,
            target,
            identity,
            evidence,
        };
        if !self.operations.contains(&op) {
            self.operations.push(op);
        }
    }

    pub fn resource(&mut self, resource: Resource) {
        if !self.resources.contains(&resource) {
            self.resources.push(resource);
        }
    }

    pub fn flow(&mut self, source: &str, sink: Sink, evidence: Evidence) {
        self.labelled_flow(source, sink, &["secrets"], evidence);
    }

    fn labelled_flow(&mut self, source: &str, sink: Sink, labels: &[&str], evidence: Evidence) {
        let flow = DataFlow {
            source: source.into(),
            sink,
            labels: labels.iter().map(ToString::to_string).collect(),
            evidence,
        };
        if !self.flows.contains(&flow) {
            self.flows.push(flow);
        }
    }

    pub fn unresolved(&mut self, note: impl Into<String>) {
        let note = note.into();
        if !self.unresolved.contains(&note) {
            self.unresolved.push(note);
        }
    }

    fn merge(&mut self, other: Analysis) {
        for o in other.operations {
            self.op(o.kind, o.target, o.evidence);
        }
        for r in other.resources {
            self.resource(r);
        }
        for f in other.flows {
            if !self.flows.contains(&f) {
                self.flows.push(f);
            }
        }
        for u in other.unresolved {
            self.unresolved(u);
        }
    }

    /// Whether the analysis contains an operation of `kind`.
    #[must_use]
    pub fn has(&self, kind: OpKind) -> bool {
        self.operations.iter().any(|o| o.kind == kind)
    }
}

/// What one simple command does with data, for the pipeline around it.
#[derive(Debug, Default)]
pub(crate) struct Facts {
    /// Sensitive sources this command reads (paths, `env`).
    pub sources: Vec<String>,
    /// Hosts this command sends its standard input or payload to.
    pub sinks: Vec<String>,
    /// Hosts its payload arguments go to (sent whatever the pipeline carries).
    pub payload_sources: Vec<String>,
    /// Hosts that receive its standard input when something is piped to it.
    pub pipes_to: Vec<String>,
    /// It downloads content to standard output.
    pub fetches: bool,
    /// It runs code read from standard input.
    pub executes_stdin: bool,
    /// Hosts its standard output is redirected to (`> /dev/tcp/host/port`).
    pub prints_to: Vec<String>,
    /// Its standard output is redirected to a file.
    pub stdout_redirected: bool,
}

/// Deepest nesting of `sh -c` and substitutions analysed.
const MAX_DEPTH: usize = 6;
/// Most programs that start one another on one command (`sudo nice env …`) analysed.
const MAX_WRAPPED: usize = 24;

/// Analyses a command line.
#[must_use]
pub fn analyze_command(command: &str, ctx: &Context<'_>) -> Analysis {
    let script = parse(command);
    let mut out = Analysis::default();
    let local;
    let ctx = if words::reassigns_stable(command) {
        out.unresolved("the command reassigns $HOME or another variable naming the user's directories");
        local = Context {
            stable_env: false,
            ..ctx.clone()
        };
        &local
    } else {
        ctx
    };
    // Text the reader could not read may hold any command: it is decided as code
    // that cannot be seen (`dynamic_code`), never as nothing.
    for note in script.all_unparsed() {
        out.op(OpKind::DynamicCode, None, Evidence::Unresolved);
        out.unresolved(format!("shell text not read: {note}"));
    }
    script_into(&script, ctx, &ctx.cwd, &mut out, 0);
    out
}

pub(crate) fn script_into(script: &Script, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis, depth: usize) -> Facts {
    let mut last = Facts::default();
    if depth > MAX_DEPTH {
        out.op(OpKind::DynamicCode, None, Evidence::Unresolved);
        out.unresolved("commands nested too deeply to analyse");
        return last;
    }
    let mut cwd = cwd.to_path_buf();
    let mut dirs = words::Dirs::default();
    let mut locals = words::Locals::default();
    let mut scope = ctx.clone();
    let mut printed: Vec<String> = Vec::new();
    let mut outputs = carried::Outputs::default();
    // `cat key | sh -c '…'`: the script's commands read what the shell was given.
    let outer = ctx.carried.stdin().to_vec();
    for pipeline in &script.pipelines {
        let (mut tainted, mut fetched) = pipeline.input.map(|i| outputs.of(i)).unwrap_or_default();
        let mut prints = Vec::new();
        let count = pipeline.commands.len();
        for (i, command) in pipeline.commands.iter().enumerate() {
            let ctx = &scope;
            let applied = locals.apply(command);
            let command = &applied;
            locals.record(command, ctx, &cwd);
            // `cd dir` changes where later commands of the line resolve paths.
            if dirs.change(command, ctx, &mut cwd, out) {
                continue;
            }
            let mut nested_sources = Vec::new();
            let mut substituted = Vec::new();
            for nested in &command.nested {
                let mut sub = Analysis::default();
                let facts = script_into(nested, ctx, &cwd, &mut sub, depth + 1);
                nested_sources.extend(facts.sources.iter().cloned());
                substituted.push((nested.clone(), facts.sources));
                if facts.fetches {
                    nested_sources.push("network".into());
                }
                out.merge(sub);
            }
            scope.carried.substitute(substituted);
            let piped = i > 0 || pipeline.input.is_some();
            scope.carried.feed(if piped { tainted.clone() } else { outer.clone() });
            // `K=$(cat key) sh -c '…'`: only this command sees the assignment.
            let mut own = scope.clone();
            if !command.argv.is_empty() {
                own.carried.assign(
                    command
                        .env
                        .iter()
                        .map(|(n, v)| (n.clone(), carried::sources(v, &scope)))
                        .collect(),
                );
            }
            let ctx = &scope;
            let facts = simple_into(command, &own, &cwd, out, depth);
            for host in &facts.prints_to {
                for source in tainted.iter().chain(&nested_sources).chain(&facts.sources) {
                    if source != "network" {
                        out.flow(source, Sink::Network(host.clone()), Evidence::Declared);
                    }
                }
            }
            for host in &facts.sinks {
                for source in tainted.iter().chain(&nested_sources) {
                    if source != "network" {
                        out.flow(source, Sink::Network(host.clone()), Evidence::Declared);
                    }
                }
            }
            for host in &facts.payload_sources {
                for source in &nested_sources {
                    if source != "network" {
                        out.flow(source, Sink::Network(host.clone()), Evidence::Declared);
                    }
                }
            }
            if facts.executes_stdin && piped {
                if fetched {
                    out.op(OpKind::ExecuteDownloaded, None, Evidence::Declared);
                } else {
                    out.op(OpKind::DynamicCode, None, Evidence::Unresolved);
                    out.unresolved("a shell or interpreter runs code from its input");
                }
            }
            if nested_sources.iter().any(|s| s == "network") && command.program().is_some_and(runs_code) {
                out.op(OpKind::ExecuteDownloaded, None, Evidence::Declared);
            }
            let nothing = i > 0
                && pipeline.commands[i - 1]
                    .program()
                    .is_some_and(|p| matches!(p, "echo" | "true" | ":"));
            if piped && !nothing {
                for host in &facts.pipes_to {
                    out.op(OpKind::NetworkUpload, Some(host.clone()), Evidence::Declared);
                }
            }
            fetched |= facts.fetches;
            tainted.extend(facts.sources.iter().cloned());
            // Data that reaches the end of the pipeline unredirected is printed.
            if i + 1 == count && !facts.stdout_redirected {
                for source in &tainted {
                    out.flow(source, Sink::Transcript, Evidence::Declared);
                }
                printed.extend(tainted.iter().cloned());
                prints.clone_from(&tainted);
            }
            let assigned = carried::assigned(command, ctx, &facts);
            last = facts;
            scope.carried.assign(assigned);
        }
        outputs.push(prints, fetched);
    }
    // Whatever reads this script's output reads every source it printed, whichever
    // command of a pipeline read it (`$(cat key | base64)`).
    last.sources.extend(printed);
    last.sources.sort();
    last.sources.dedup();
    last
}

/// Programs that run code given as an argument or from a substitution's output:
/// `bash <(curl …)`, `source <(curl …)`, `eval "$(curl …)"`.
fn runs_code(program: &str) -> bool {
    is_shell(program)
        || matches!(
            program,
            "source" | "." | "eval" | "python" | "python3" | "node" | "perl" | "ruby" | "php" | "deno" | "bun"
        )
}

pub(crate) fn is_shell(program: &str) -> bool {
    matches!(program, "sh" | "bash" | "zsh" | "dash" | "ksh" | "fish" | "ash")
}

/// Analyses one simple command (after unwrapping) into `out`.
pub(crate) fn simple_into(simple: &Simple, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis, depth: usize) -> Facts {
    if depth > MAX_WRAPPED {
        out.op(OpKind::DynamicCode, None, Evidence::Unresolved);
        out.unresolved("commands nested too deeply to analyse");
        return Facts::default();
    }
    if let Some((inner, dir)) = wrap::unwrap(simple, ctx, cwd, out) {
        let cwd = dir.as_deref().unwrap_or(cwd);
        if inner.argv.is_empty() {
            // `exec > file`, `exec 3<> file`: the redirections stay open for the rest
            // of the shell, so each is judged as the write or read it enables.
            let mut facts = Facts::default();
            fs::redirects(&inner, ctx, cwd, out, &mut facts);
            return facts;
        }
        return simple_into(&inner, ctx, cwd, out, depth + 1);
    }
    inject::environment(simple, ctx, cwd, out, depth);
    let mut facts = Facts::default();
    let Some(program_word) = simple.argv.first() else {
        fs::redirects(simple, ctx, cwd, out, &mut facts);
        return facts;
    };
    if wrap::holds_command(program_word, ctx, cwd) {
        return wrap::command_word(simple, ctx, cwd, out, depth);
    }
    if program_word.dynamic {
        out.op(
            OpKind::DynamicCode,
            Some(program_word.text.clone()),
            Evidence::Unresolved,
        );
        out.unresolved(format!("the program `{}` is only known at run time", program_word.text));
        return facts;
    }
    let program = simple.program().unwrap_or_default().to_string();
    fs::redirects(simple, ctx, cwd, out, &mut facts);
    runs::analyze(&program, simple, ctx, cwd, out, depth, &mut facts);
    if is_shell(&program) {
        return interp::shell(simple, ctx, cwd, out, depth, facts);
    }
    if admin::command(simple, &program, ctx, out) {
        return facts;
    }
    control::analyze(&program, simple, ctx, cwd, out);
    clients::analyze(&program, simple, ctx, cwd, out, &mut facts);
    launched::text(&program, simple, ctx, cwd, out, depth, &mut facts);
    match program.as_str() {
        "git" => git::analyze(simple, ctx, cwd, out, &mut facts, depth),
        "curl" | "wget" | "http" | "https" | "xh" | "nc" | "ncat" | "netcat" | "socat" | "telnet" | "scp" | "sftp"
        | "rsync" | "ssh" | "ftp" | "mosh" => net::analyze(&program, simple, ctx, cwd, out, &mut facts),
        "kubectl" | "helm" | "terraform" | "tofu" | "terragrunt" | "aws" | "gcloud" | "gsutil" | "az" | "pulumi"
        | "docker" | "podman" | "npm" | "pnpm" | "yarn" | "cargo" | "twine" | "gem" | "poetry" | "mvn" | "gradle"
        | "gh" | "fly" | "flyctl" | "vercel" | "netlify" | "firebase" | "serverless" | "sls" | "heroku" => {
            cloud::analyze(&program, simple, ctx, cwd, out, &mut facts);
            if simple
                .argv
                .get(1)
                .is_some_and(|w| matches!(w.text.as_str(), "exec" | "x" | "dlx" | "run"))
                && matches!(program.as_str(), "npm" | "pnpm" | "yarn" | "poetry")
            {
                launched::arguments(&program, simple, ctx, cwd, out, depth);
            }
        }
        "python" | "python3" | "node" | "perl" | "ruby" | "php" | "deno" | "bun" | "osascript" | "Rscript" => {
            if program == "perl" {
                fs::perl_in_place(simple, ctx, cwd, out);
            }
            interp::interpreter(&program, simple, ctx, cwd, out, &mut facts, depth);
        }
        "openssl" if simple.argv.get(1).is_some_and(|w| w.text == "s_client") => {
            net::tls_client(simple, ctx, out, &mut facts);
        }
        "su" | "runuser" => return interp::su(simple, ctx, cwd, out, depth),
        // An alias runs its text wherever its name is used later.
        "alias" => interp::aliases(simple, ctx, cwd, out, depth),
        "eval" => {
            out.op(OpKind::DynamicCode, Some("eval".into()), Evidence::Unresolved);
            out.unresolved("`eval` builds its command at run time");
        }
        "source" | "." => {
            if let Some(word) = simple.argv.get(1) {
                let Some(word) = words::known(word, ctx, cwd) else {
                    out.op(OpKind::DynamicCode, Some(word.text.clone()), Evidence::Unresolved);
                    out.unresolved(format!("`{program}` runs `{}`, known only at run time", word.text));
                    return facts;
                };
                let path = resolve(&word.text, cwd, ctx.home.as_deref());
                if stdin::descriptor(&path) {
                    stdin::stdin_script(simple, &path, ctx, cwd, out, depth, &mut facts);
                } else if ctx.catalog.sensitive(&path.canonical) || ctx.catalog.sensitive(&path.lexical) {
                    out.op(OpKind::ReadSensitive, Some(display(&path)), Evidence::Declared);
                } else {
                    out.op(OpKind::OpaqueScript, Some(word.text.clone()), Evidence::Declared);
                    admin::script(&word.text, ctx, cwd, out);
                }
            }
        }
        "make" | "gmake" | "just" | "task" | "rake" | "ant" | "bazel" | "go" | "npx" | "bunx" | "pnpx" => {
            out.op(OpKind::OpaqueScript, Some(program.clone()), Evidence::Declared);
            launched::arguments(&program, simple, ctx, cwd, out, depth);
        }
        _ if program_word.text.contains('/') => {
            out.op(
                OpKind::OpaqueScript,
                Some(program_word.text.clone()),
                Evidence::Declared,
            );
            admin::script(&program_word.text, ctx, cwd, out);
        }
        _ => {
            outputs::analyze(&program, simple, ctx, cwd, out);
            if let Some(inner) = launched::arguments(&program, simple, ctx, cwd, out, depth) {
                return inner;
            }
            if matches!(program.as_str(), "find" | "gfind") {
                find::analyze(simple, ctx, cwd, out, depth, &mut facts);
                return facts;
            }
            fs::analyze(&program, simple, ctx, cwd, out, &mut facts);
        }
    }
    facts
}

pub(crate) fn display(path: &Resolved) -> String {
    path.canonical.to_string_lossy().into_owned()
}

/// Records a write to `word` (a path argument), with what the policy needs.
pub(crate) fn write_target(word: &Word, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis) {
    if matches!(
        word.text.as_str(),
        "/dev/null" | "/dev/stdout" | "/dev/stderr" | "/dev/tty" | "-"
    ) {
        return;
    }
    let Some(word) = words::known(word, ctx, cwd).filter(|w| !w.glob) else {
        out.op(OpKind::WriteFile, Some(word.text.clone()), Evidence::Unresolved);
        out.unresolved(format!("write target `{}` is only known at run time", word.text));
        return;
    };
    let path = resolve(&word.text, cwd, ctx.home.as_deref());
    let target = display(&path);
    out.op(OpKind::WriteFile, Some(target.clone()), Evidence::Declared);
    path_resource(&path, out);
    if ctx.catalog.protected(&path.canonical) || ctx.catalog.protected(&path.lexical) {
        out.op(OpKind::WriteProtected, Some(target.clone()), Evidence::Declared);
    }
    if !within(&path.canonical, &ctx.roots) {
        out.op(OpKind::WriteOutsideRoots, Some(target), Evidence::Declared);
    }
}

pub fn path_resource(path: &Resolved, out: &mut Analysis) {
    out.resource(Resource {
        kind: ResourceKind::Path,
        value: path.lexical.to_string_lossy().into_owned(),
        canonical: Some(path.canonical.to_string_lossy().into_owned()),
        environment: None,
        evidence: Evidence::Observed,
    });
}

/// If `word` names a sensitive file, records the read and returns its path.
pub(crate) fn sensitive_read(word: &Word, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis) -> Option<String> {
    if word.text.starts_with('-') && word.text.len() > 1 {
        return None;
    }
    let Some(word) = &words::known(word, ctx, cwd) else {
        // Only known at run time: it may name a credential file, so it is a source
        // whose printing and egress the policy judges.
        if word.text == "<stdin>" {
            return None;
        }
        out.op(OpKind::ReadSensitive, Some(word.text.clone()), Evidence::Unresolved);
        out.unresolved(format!("reads `{}`, known only at run time", word.text));
        return Some(format!("`{}`", word.text));
    };
    let text = word.text.trim_start_matches('@');
    if text.is_empty() || text.contains("://") {
        return None;
    }
    let path = resolve(text, cwd, ctx.home.as_deref());
    let hit = if word.glob {
        // `cat .env*`: judge the pattern by its file name.
        path.lexical.file_name().is_some_and(|n| {
            ctx.catalog
                .sensitive(&path.lexical.with_file_name(n.to_string_lossy().replace('*', "x")))
        })
    } else {
        ctx.catalog.sensitive(&path.canonical) || ctx.catalog.sensitive(&path.lexical)
    };
    if !hit {
        return None;
    }
    let target = display(&path);
    out.op(OpKind::ReadSensitive, Some(target.clone()), Evidence::Declared);
    path_resource(&path, out);
    Some(target)
}

/// The environment of a resolved identity, from the policy or, failing that, a name
/// containing `prod` (an inferred hint only).
pub(crate) fn environment_of(ctx: &Context<'_>, kind: ResourceKind, value: &str) -> (Option<String>, bool) {
    if let Some(name) = (ctx.environments)(kind, value) {
        return (Some(name), false);
    }
    let lower = value.to_ascii_lowercase();
    if lower.contains("prod") && !lower.contains("preprod") && !lower.contains("nonprod") {
        return (Some("production".into()), true);
    }
    (None, false)
}

/// Records an identity resource with its environment.
pub(crate) fn identity(ctx: &Context<'_>, kind: ResourceKind, value: &str, evidence: Evidence, out: &mut Analysis) {
    let (environment, inferred) = environment_of(ctx, kind, value);
    out.resource(Resource {
        kind,
        value: value.into(),
        canonical: None,
        environment,
        evidence,
    });
    if inferred {
        out.unresolved(format!(
            "{value}: environment inferred from its name; map it in [[environments]]"
        ));
    }
}

/// The value of `name` for a command: its own prefix assignment, else the agent's
/// environment.
pub(crate) fn env_value(simple: &Simple, ctx: &Context<'_>, name: &str) -> Option<(String, Evidence)> {
    if let Some((_, word)) = simple.env.iter().rev().find(|(k, _)| k == name) {
        return Some((
            word.text.clone(),
            if word.dynamic {
                Evidence::Unresolved
            } else {
                Evidence::Declared
            },
        ));
    }
    (ctx.env)(name).map(|v| (v, Evidence::Observed))
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
