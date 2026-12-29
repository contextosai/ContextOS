//! The files that tell a build tool what to run, when the command line names none.
//! They are recorded for the evaluator; no decision of the rules depends on them.

use std::path::{Path, PathBuf};

use super::runs::valued;
use super::{Analysis, Context};
use crate::paths::resolve;
use crate::shell::Simple;

/// Package manager subcommands that run none of the project's own scripts.
const NO_SCRIPTS: &[&str] = &[
    "view",
    "info",
    "show",
    "why",
    "explain",
    "ls",
    "list",
    "outdated",
    "config",
    "help",
    "audit",
    "search",
    "login",
    "logout",
    "whoami",
    "licenses",
    "--version",
    "-v",
    "--help",
    "-h",
];

/// The names a tool looks for, in order, and whether it looks in parent directories too.
fn names(program: &str) -> Option<(&'static [&'static str], bool)> {
    Some(match program {
        "make" | "gmake" => (&["GNUmakefile", "makefile", "Makefile"], false),
        "just" => (&["justfile", "Justfile", ".justfile"], true),
        "task" => (&["Taskfile.yml", "Taskfile.yaml"], true),
        "rake" => (&["Rakefile", "rakefile"], true),
        "ant" => (&["build.xml"], false),
        "npm" | "pnpm" | "yarn" | "bun" => (&["package.json"], true),
        _ => return None,
    })
}

/// Records the build file `program` reads when it starts in `cwd`.
pub(super) fn record(program: &str, simple: &Simple, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis) {
    let Some((names, parents)) = names(program) else { return };
    let package_manager = names == ["package.json"];
    if package_manager
        && simple
            .argv
            .get(1)
            .is_some_and(|w| NO_SCRIPTS.contains(&w.text.as_str()))
    {
        return;
    }
    // Files named with `-f` are recorded where the command line is read.
    if !package_manager && !valued(simple, Some("f"), "file").is_empty() {
        return;
    }
    let dir = ["directory", "prefix", "cwd", "dir"]
        .into_iter()
        .find_map(|long| valued(simple, Some("C"), long).into_iter().next())
        .filter(|w| !w.dynamic)
        .map_or_else(
            || cwd.to_path_buf(),
            |w| resolve(&w.text, cwd, ctx.home.as_deref()).canonical,
        );
    let found: Option<PathBuf> = dir
        .ancestors()
        .take(if parents { 8 } else { 1 })
        .find_map(|d| names.iter().map(|n| d.join(n)).find(|p| p.is_file()));
    if let Some(path) = found {
        out.runs_file(crate::paths::canonicalize_lenient(&path), &dir);
    }
}

/// `python -m app.tool` runs `app/tool.py` or `app/tool/__main__.py`, if the project has it.
pub(super) fn module(name: &str, cwd: &Path, out: &mut Analysis) {
    let base = cwd.join(name.replace('.', "/"));
    let found = [base.with_extension("py"), base.join("__main__.py")]
        .into_iter()
        .find(|p| p.is_file());
    if let Some(path) = found {
        out.runs_file(crate::paths::canonicalize_lenient(&path), cwd);
    }
}
