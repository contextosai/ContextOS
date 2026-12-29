//! The boundary's own state: commands, code and scripts that reach `ctx endpoint`'s
//! administrative subcommands or its state directory by another route than the
//! `ctx` program name (a renamed copy, a subprocess call, a script file).
//!
//! What is found in code or in a script's text is inferred: the analysis reads it
//! for these references, it does not run it.

use std::path::Path;
use std::sync::OnceLock;

use regex::Regex;

use super::{Analysis, Context};
use crate::observation::{Evidence, OpKind};
use crate::paths::resolve;
use crate::shell::Simple;

/// Subcommands that read or decide and change nothing.
const READ_ONLY: &[&str] = &["status", "check", "hook", "exec", "holds", "journal", "help", "report"];
/// Largest script file read for references.
const MAX_SCRIPT: u64 = 256 * 1024;

fn pattern() -> &'static Regex {
    static P: OnceLock<Regex> = OnceLock::new();
    P.get_or_init(|| Regex::new(r#"\bendpoint\b["',\s\]\[]{1,8}([a-z][a-z-]*)"#).expect("admin pattern"))
}

/// Whether `sub` changes the endpoint's state.
pub(crate) fn changes_state(sub: &str) -> bool {
    !READ_ONLY.contains(&sub)
}

/// The administrative subcommands `text` names after `endpoint`.
fn references(text: &str) -> Vec<String> {
    pattern()
        .captures_iter(text)
        .map(|c| c[1].to_string())
        .filter(|s| changes_state(s))
        .collect()
}

/// Programs that only print or search their arguments.
const INERT: &[&str] = &[
    "echo", "printf", "grep", "egrep", "rg", "ag", "git", "man", "less", "cat",
];

/// `ctx endpoint …` under its own name, including a subcommand known only at run
/// time (`ctx $X approve`, `ctx endpoint $SUB`), then under any other name. True
/// when the command was judged here.
pub(crate) fn command(simple: &Simple, program: &str, ctx: &Context<'_>, out: &mut Analysis) -> bool {
    if ctx.admin_programs.iter().any(|p| p == program) {
        let args = &simple.argv;
        match args.get(1) {
            Some(w) if w.text == "endpoint" => {
                let sub = args.get(2);
                if sub.is_some_and(|s| s.dynamic || changes_state(&s.text)) {
                    let text = sub.map(|s| s.text.clone()).unwrap_or_default();
                    out.op(OpKind::EndpointAdmin, Some(text), Evidence::Declared);
                }
                return true;
            }
            Some(w) if w.dynamic => {
                if let Some(sub) = args.iter().skip(2).find(|a| !a.dynamic && changes_state(&a.text)) {
                    out.op(OpKind::EndpointAdmin, Some(sub.text.clone()), Evidence::Declared);
                } else {
                    out.op(OpKind::DynamicCode, Some(w.text.clone()), Evidence::Unresolved);
                    out.unresolved(format!("`{program}` runs a subcommand known only at run time"));
                }
                return true;
            }
            _ => {}
        }
    }
    argv(simple, program, out)
}

/// `anything endpoint approve …`: the command line of `ctx` under any name.
pub(crate) fn argv(simple: &Simple, program: &str, out: &mut Analysis) -> bool {
    if INERT.contains(&program) {
        return false;
    }
    let Some(pair) = simple
        .argv
        .windows(2)
        .skip(1)
        .find(|w| w[0].text == "endpoint" && changes_state(&w[1].text))
    else {
        return false;
    };
    out.op(
        OpKind::EndpointAdmin,
        Some(format!("{} endpoint {}", simple.argv[0].text, pair[1].text)),
        Evidence::Declared,
    );
    true
}

/// References in code or a script's text: an administrative subcommand, or a path
/// in the state directory.
pub(crate) fn text(code: &str, ctx: &Context<'_>, out: &mut Analysis) {
    for sub in references(code) {
        out.op(OpKind::EndpointAdmin, Some(sub), Evidence::Inferred);
    }
    let home = ctx.home.as_deref();
    for dir in &ctx.catalog.protected {
        let mut forms = vec![dir.to_string_lossy().into_owned()];
        if let Some(rest) = home.and_then(|h| dir.strip_prefix(h).ok()) {
            forms.push(format!("~/{}", rest.to_string_lossy()));
            forms.push(rest.to_string_lossy().into_owned());
        }
        if forms.iter().any(|f| f.len() > 3 && code.contains(f.as_str())) {
            out.op(
                OpKind::EndpointAdmin,
                Some(dir.to_string_lossy().into_owned()),
                Evidence::Inferred,
            );
        }
    }
}

/// A script file the agent runs: read for references when it is small and exists.
/// One the same command line writes is not on disk yet to be read: it is code known
/// only at run time (`echo … > a.sh; sh a.sh`).
pub(crate) fn script(path: &str, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis) {
    let file = resolve(path, cwd, ctx.home.as_deref()).canonical;
    let target = file.to_string_lossy();
    let written = out
        .operations
        .iter()
        .any(|o| o.kind == OpKind::WriteFile && o.target.as_deref() == Some(&*target));
    if written {
        out.op(OpKind::DynamicCode, Some(path.into()), Evidence::Unresolved);
        out.unresolved(format!("runs `{path}`, which this command writes"));
    } else {
        out.runs_file(file.clone(), cwd);
    }
    let readable = std::fs::metadata(&file).is_ok_and(|m| m.is_file() && m.len() <= MAX_SCRIPT);
    if let Some(code) = readable.then(|| crate::paths::read_config(&file)).flatten() {
        text(&code, ctx, out);
    }
}
