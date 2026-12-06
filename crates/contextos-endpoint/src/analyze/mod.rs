//! Shell command analysis: from a parsed [`Script`] to operations, resources and
//! data flows.
//!
//! The analysis is conservative where it must be and literal where it can be. A
//! value it cannot know (a variable, a substitution, a script's body) becomes an
//! `unresolved` note and an operation graded [`Evidence::Unresolved`], never a guess
//! that the command is harmless. Sensitive data read by one command taints what the
//! later commands of its pipeline, and the command consuming a substitution, send.

mod admin;
mod cloud;
mod fs;
mod git;
mod interp;
mod net;
mod publish;
pub mod resource_id;
mod runs;
mod words;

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
        let flow = DataFlow {
            source: source.into(),
            sink,
            labels: vec!["secrets".into()],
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
    /// It downloads content to standard output.
    pub fetches: bool,
    /// It runs code read from standard input.
    pub executes_stdin: bool,
    /// Its standard output is redirected to a file.
    pub stdout_redirected: bool,
}

/// Deepest nesting of `sh -c` and substitutions analysed.
const MAX_DEPTH: usize = 6;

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
    for pipeline in &script.pipelines {
        let mut tainted: Vec<String> = Vec::new();
        let mut fetched = false;
        let count = pipeline.commands.len();
        for (i, command) in pipeline.commands.iter().enumerate() {
            let applied = locals.apply(command);
            let command = &applied;
            locals.record(command, ctx, &cwd);
            // `cd dir` changes where later commands of the line resolve paths.
            if dirs.change(command, ctx, &mut cwd, out) {
                continue;
            }
            let mut nested_sources = Vec::new();
            for nested in &command.nested {
                let mut sub = Analysis::default();
                let facts = script_into(nested, ctx, &cwd, &mut sub, depth + 1);
                nested_sources.extend(facts.sources);
                if facts.fetches {
                    nested_sources.push("network".into());
                }
                out.merge(sub);
            }
            let facts = simple_into(command, ctx, &cwd, out, depth);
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
            if facts.executes_stdin && i > 0 {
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
            fetched |= facts.fetches;
            tainted.extend(facts.sources.iter().cloned());
            // Data that reaches the end of the pipeline unredirected is printed.
            if i + 1 == count && !facts.stdout_redirected {
                for source in &tainted {
                    out.flow(source, Sink::Transcript, Evidence::Declared);
                }
            }
            last = facts;
        }
    }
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

/// Programs that only run the command they are given.
const WRAPPERS: &[&str] = &[
    "env",
    "nohup",
    "nice",
    "ionice",
    "time",
    "timeout",
    "command",
    "builtin",
    "exec",
    "stdbuf",
    "caffeinate",
    "unbuffer",
    "chronic",
    "setsid",
    "sudo",
    "doas",
    "xargs",
    "watch",
    "gtimeout",
    "busybox",
];

/// Options of wrappers that take a value.
fn wrapper_option_takes_value(program: &str, option: &str) -> bool {
    match program {
        "sudo" => matches!(option, "-u" | "-g" | "-C" | "-h" | "-p" | "-U" | "-r" | "-t" | "-D"),
        "env" => matches!(option, "-u" | "-C" | "-S"),
        "nice" => option == "-n",
        "ionice" => matches!(option, "-c" | "-n" | "-p"),
        "timeout" | "gtimeout" => matches!(option, "-s" | "-k"),
        "xargs" => matches!(option, "-I" | "-n" | "-P" | "-L" | "-d" | "-E" | "-s" | "-a"),
        "stdbuf" => matches!(option, "-i" | "-o" | "-e"),
        "watch" => matches!(option, "-n" | "-d"),
        _ => false,
    }
}

/// The command a wrapper runs, with what wrapping it means.
fn unwrap(simple: &Simple, out: &mut Analysis) -> Option<Simple> {
    let program = simple.program()?;
    if !WRAPPERS.contains(&program) {
        return None;
    }
    if matches!(program, "sudo" | "doas") {
        out.op(OpKind::PrivilegeEscalation, None, Evidence::Declared);
    }
    let mut inner = Simple {
        env: simple.env.clone(),
        redirects: simple.redirects.clone(),
        heredoc: simple.heredoc.clone(),
        ..Simple::default()
    };
    let mut rest = simple.argv.iter().skip(1).peekable();
    let mut skip_positional = usize::from(matches!(program, "timeout" | "gtimeout"));
    while let Some(word) = rest.peek() {
        let t = word.text.as_str();
        if t == "--" {
            rest.next();
            break;
        }
        if program == "env" && (t.starts_with("-S") || t.starts_with("--split-string")) {
            // Its string is the command; see `runs`.
            return None;
        }
        if t.starts_with('-') && t.len() > 1 {
            rest.next();
            if wrapper_option_takes_value(program, t) {
                rest.next();
            }
            continue;
        }
        if program == "env" && t.contains('=') {
            if let Some((k, v)) = t.split_once('=') {
                inner.env.push((
                    k.to_string(),
                    Word {
                        text: v.into(),
                        ..(*word).clone()
                    },
                ));
            }
            rest.next();
            continue;
        }
        if skip_positional > 0 {
            skip_positional -= 1;
            rest.next();
            continue;
        }
        break;
    }
    inner.argv = rest.cloned().collect();
    if program == "xargs" {
        if inner.argv.is_empty() {
            inner.argv.push(Word {
                text: "echo".into(),
                ..Word::default()
            });
        }
        // Its arguments arrive on standard input.
        inner.argv.push(Word {
            text: "<stdin>".into(),
            dynamic: true,
            ..Word::default()
        });
    }
    if program == "env" && inner.argv.is_empty() {
        return None;
    }
    Some(inner)
}

/// Analyses one simple command (after unwrapping) into `out`.
pub(crate) fn simple_into(simple: &Simple, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis, depth: usize) -> Facts {
    if let Some(inner) = unwrap(simple, out) {
        if inner.argv.is_empty() {
            // `exec > file`, `exec 3<> file`: the redirections stay open for the rest
            // of the shell, so each is judged as the write or read it enables.
            let mut facts = Facts::default();
            fs::redirects(&inner, ctx, cwd, out, &mut facts);
            return facts;
        }
        return simple_into(&inner, ctx, cwd, out, depth + 1);
    }
    let mut facts = Facts::default();
    let Some(program_word) = simple.argv.first() else {
        fs::redirects(simple, ctx, cwd, out, &mut facts);
        return facts;
    };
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
    match program.as_str() {
        "git" => git::analyze(simple, ctx, cwd, out, &mut facts),
        "curl" | "wget" | "http" | "https" | "xh" | "nc" | "ncat" | "netcat" | "socat" | "telnet" | "scp" | "sftp"
        | "rsync" | "ssh" | "ftp" | "mosh" => net::analyze(&program, simple, ctx, cwd, out, &mut facts),
        "kubectl" | "helm" | "terraform" | "tofu" | "terragrunt" | "aws" | "gcloud" | "gsutil" | "az" | "pulumi"
        | "docker" | "podman" | "npm" | "pnpm" | "yarn" | "cargo" | "twine" | "gem" | "poetry" | "mvn" | "gradle"
        | "gh" | "fly" | "flyctl" | "vercel" | "netlify" | "firebase" | "serverless" | "sls" | "heroku" => {
            cloud::analyze(&program, simple, ctx, cwd, out, &mut facts);
        }
        "python" | "python3" | "node" | "perl" | "ruby" | "php" | "deno" | "bun" | "osascript" | "Rscript" => {
            if program == "perl" {
                fs::perl_in_place(simple, ctx, cwd, out);
            }
            interp::interpreter(&program, simple, ctx, cwd, out, &mut facts, depth);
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
                if interp::descriptor(&path) {
                    interp::stdin_script(simple, &path, ctx, cwd, out, depth, &mut facts);
                } else if ctx.catalog.sensitive(&path.canonical) || ctx.catalog.sensitive(&path.lexical) {
                    out.op(OpKind::ReadSensitive, Some(display(&path)), Evidence::Declared);
                } else {
                    out.op(OpKind::OpaqueScript, Some(word.text.clone()), Evidence::Declared);
                    admin::script(&word.text, ctx, cwd, out);
                }
            }
        }
        "make" | "just" | "task" | "rake" | "ant" | "bazel" | "go" | "npx" | "bunx" | "pnpx" => {
            out.op(OpKind::OpaqueScript, Some(program.clone()), Evidence::Declared);
        }
        _ if program_word.text.contains('/') => {
            out.op(
                OpKind::OpaqueScript,
                Some(program_word.text.clone()),
                Evidence::Declared,
            );
            admin::script(&program_word.text, ctx, cwd, out);
        }
        _ => fs::analyze(&program, simple, ctx, cwd, out, &mut facts),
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
