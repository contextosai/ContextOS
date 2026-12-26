//! What the analyzers can know about a word before it runs: stable variables
//! expanded, and the working directory that `cd`, `pushd` and `popd` leave.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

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

/// `word` with its stable variables (`$HOME`, `${USER}`) and tilde expanded, or
/// `None` when another part of it is only known at run time: a variable, a
/// substitution, `~user`, `~-`, or a `..` after a directory that does not exist yet
/// (it may be a symlink the same line creates).
pub(crate) fn known(word: &Word, ctx: &Context<'_>, cwd: &Path) -> Option<Word> {
    let word = variables(word, ctx, cwd)?;
    let word = tilde(word, ctx, cwd)?;
    (!parent_of_missing(&word.text, cwd, ctx.home.as_deref())).then_some(word)
}

/// `~+` is the working directory and `~USER` the current user's home; other forms
/// (`~-`, another user's home) are only known at run time.
fn tilde(word: Word, ctx: &Context<'_>, cwd: &Path) -> Option<Word> {
    let Some(rest) = word.text.strip_prefix('~') else {
        return Some(word);
    };
    let (name, after) = rest.split_once('/').map_or((rest, ""), |(n, a)| (n, a));
    let base = match name {
        "" => return Some(word),
        "+" => cwd.to_path_buf(),
        user if (ctx.env)("USER").is_some_and(|u| u == user) => ctx.home.clone()?,
        _ => return None,
    };
    let text = if after.is_empty() && !rest.contains('/') {
        base.to_string_lossy().into_owned()
    } else {
        format!("{}/{after}", base.to_string_lossy().trim_end_matches('/'))
    };
    Some(Word { text, ..word })
}

/// Whether a `..` in `text` follows a directory that does not exist when analysed.
fn parent_of_missing(text: &str, cwd: &Path, home: Option<&Path>) -> bool {
    if !text.contains("..") {
        return false;
    }
    let expanded = match (text.strip_prefix("~/"), home) {
        (Some(rest), Some(home)) => home.join(rest),
        _ => PathBuf::from(text),
    };
    let mut prefix = PathBuf::new();
    for component in cwd.join(expanded).components() {
        if component == Component::ParentDir && std::fs::symlink_metadata(&prefix).is_err() {
            return true;
        }
        prefix.push(component);
    }
    false
}

fn variables(word: &Word, ctx: &Context<'_>, cwd: &Path) -> Option<Word> {
    if !word.dynamic {
        return Some(word.clone());
    }
    // `$(pwd)` is the working directory, as `$PWD` is.
    if ctx.stable_env && word.text.contains("$(pwd)") {
        let text = word.text.replace("$(pwd)", "$PWD");
        return variables(&Word { text, ..word.clone() }, ctx, cwd);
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

/// The variables `command` assigns in the shell itself: a bare `NAME=value`, or
/// `export`, `local`, `declare`, `readonly` or `typeset` of one.
pub(super) fn declared(command: &Simple) -> Vec<(String, Word)> {
    match command.program() {
        None => command.env.clone(),
        Some("export" | "local" | "declare" | "readonly" | "typeset") => command
            .argv
            .iter()
            .skip(1)
            .filter_map(|w| {
                let (name, value) = w.text.split_once('=')?;
                let valid = !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
                valid.then(|| {
                    (
                        name.to_string(),
                        Word {
                            text: value.into(),
                            ..w.clone()
                        },
                    )
                })
            })
            .collect(),
        Some(_) => Vec::new(),
    }
}

/// Variables a line assigns before using them (`d=~/.contextos; echo x > $d/f`): a
/// value known when analysed is substituted into later words; one that is not keeps
/// those words dynamic.
#[derive(Debug, Default)]
pub(crate) struct Locals(BTreeMap<String, Option<String>>);

impl Locals {
    /// Records the variables `command` assigns in the shell itself: a bare
    /// `NAME=value`, or `export`, `local`, `declare`, `readonly` or `typeset` of one.
    pub(crate) fn record(&mut self, command: &Simple, ctx: &Context<'_>, cwd: &Path) {
        let mut assigned = declared(command);
        // `for f in one`: the variable is that word; with several it is unknown.
        if let ("for", [_, name, _, items @ ..]) = (command.program().unwrap_or_default(), command.argv.as_slice()) {
            let unknown = Word {
                text: "$".into(),
                dynamic: true,
                ..Word::default()
            };
            let item = if let [one] = items { one.clone() } else { unknown };
            assigned.push((name.text.clone(), item));
        }
        for (name, value) in assigned {
            let value = known(&value, ctx, cwd).filter(|w| !w.glob).map(|w| w.text);
            self.0.insert(name, value);
        }
    }

    /// `command` with the known values substituted into its dynamic words.
    pub(crate) fn apply(&self, command: &Simple) -> Simple {
        let mut out = command.clone();
        if self.0.is_empty() {
            return out;
        }
        let substitute = |word: &mut Word| {
            if !word.dynamic {
                return;
            }
            for (name, value) in &self.0 {
                let Some(value) = value else { continue };
                word.text = word.text.replace(&format!("${{{name}}}"), value);
                let mut rest = word.text.as_str();
                let mut built = String::new();
                let pattern = format!("${name}");
                while let Some(i) = rest.find(&pattern) {
                    let after = &rest[i + pattern.len()..];
                    built.push_str(&rest[..i]);
                    if after.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
                        built.push_str(&pattern);
                    } else {
                        built.push_str(value);
                    }
                    rest = after;
                }
                built.push_str(rest);
                word.text = built;
            }
            word.dynamic = ["$", "`", "<(", ">("].iter().any(|m| word.text.contains(m));
        };
        out.argv.iter_mut().for_each(substitute);
        out.redirects.iter_mut().for_each(|r| substitute(&mut r.target));
        out.env.iter_mut().for_each(|(_, w)| substitute(w));
        out
    }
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
