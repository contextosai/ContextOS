//! What the analyzers can know about a word before it runs: stable variables
//! expanded, and the working directory that `cd`, `pushd` and `popd` leave.

use std::path::{Path, PathBuf};

use super::{Analysis, Context};
use crate::paths::resolve;
use crate::shell::{Simple, Word};

/// Variables whose value the analysis may take from the agent's environment: they
/// name the user and their directories, and no command on the line reassigns them
/// (see [`reassigns_stable`]).
const STABLE: &[&str] = &["HOME", "USER", "LOGNAME", "TMPDIR", "XDG_CONFIG_HOME", "PWD"];

/// Where a `cd` the analysis cannot follow leaves relative paths: outside every root,
/// so a relative write or deletion after it is judged as one outside the roots.
pub(crate) const UNKNOWN_CWD: &str = "/<unknown working directory>";

/// Whether `command` assigns a stable variable, which makes the agent's value of it
/// wrong for the rest of the line.
pub(crate) fn reassigns_stable(command: &str) -> bool {
    STABLE.iter().any(|name| {
        command.match_indices(&format!("{name}=")).any(|(i, _)| {
            command[..i]
                .chars()
                .next_back()
                .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'))
        })
    })
}

/// `word` with its stable variables (`$HOME`, `${USER}`) expanded, or `None` when
/// another part of it is only known at run time.
pub(crate) fn known(word: &Word, ctx: &Context<'_>, cwd: &Path) -> Option<Word> {
    if !word.dynamic {
        return Some(word.clone());
    }
    // Dynamic without a variable: a substitution or a value from standard input.
    if !ctx.stable_env || !word.text.contains('$') {
        return None;
    }
    let mut out = String::new();
    let mut rest = word.text.as_str();
    while let Some(i) = rest.find('$') {
        out.push_str(&rest[..i]);
        rest = &rest[i + 1..];
        let (name, after) = if let Some(inner) = rest.strip_prefix('{') {
            let end = inner.find('}')?;
            (&inner[..end], &inner[end + 1..])
        } else {
            let end = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(rest.len());
            (&rest[..end], &rest[end..])
        };
        if !STABLE.contains(&name) {
            return None;
        }
        let value = match name {
            "HOME" => ctx
                .home
                .as_ref()
                .map(|h| h.to_string_lossy().into_owned())
                .or_else(|| (ctx.env)("HOME"))?,
            "PWD" => cwd.to_string_lossy().into_owned(),
            _ => (ctx.env)(name)?,
        };
        out.push_str(&value);
        rest = after;
    }
    out.push_str(rest);
    if out.contains('`') || out.contains("<(") || out.contains(">(") {
        return None;
    }
    Some(Word {
        text: out,
        dynamic: false,
        ..word.clone()
    })
}

/// The directory stack a line's `cd`, `pushd` and `popd` move along.
#[derive(Debug, Default)]
pub(crate) struct Dirs {
    previous: Option<PathBuf>,
    stack: Vec<PathBuf>,
}

impl Dirs {
    /// Applies a `cd`, `pushd` or `popd` to `cwd`; returns `false` for other commands.
    pub(crate) fn change(
        &mut self,
        command: &Simple,
        ctx: &Context<'_>,
        cwd: &mut PathBuf,
        out: &mut Analysis,
    ) -> bool {
        let Some(program) = command.program() else {
            return false;
        };
        if !matches!(program, "cd" | "pushd" | "popd" | "chdir") {
            return false;
        }
        let operand = command
            .argv
            .iter()
            .skip(1)
            .find(|w| !(w.text.starts_with('-') && w.text.len() > 1));
        let next = match (program, operand.map(|w| w.text.as_str())) {
            ("popd", None) => self.stack.pop(),
            ("pushd", None) => self.stack.pop().inspect(|_| self.stack.push(cwd.clone())),
            ("popd" | "pushd", Some(t)) if t.starts_with(['+', '-']) => None,
            ("cd" | "chdir", None) => ctx.home.clone(),
            ("cd" | "chdir", Some("-")) => self.previous.clone(),
            (_, Some(_)) => operand
                .and_then(|w| known(w, ctx, cwd))
                .map(|w| resolve(&w.text, cwd, ctx.home.as_deref()).lexical),
            (_, None) => None,
        };
        if program == "pushd" && operand.is_some() {
            self.stack.push(cwd.clone());
        }
        let next = next.unwrap_or_else(|| {
            out.unresolved(format!(
                "`{}` leaves a working directory known only at run time",
                command
                    .argv
                    .iter()
                    .map(|w| w.text.as_str())
                    .collect::<Vec<_>>()
                    .join(" ")
            ));
            PathBuf::from(UNKNOWN_CWD)
        });
        self.previous = Some(std::mem::replace(cwd, next));
        true
    }
}
