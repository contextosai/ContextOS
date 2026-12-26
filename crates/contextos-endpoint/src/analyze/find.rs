//! `find`: `-delete` deletes what it matches under each path it is given, and `-exec`
//! runs a command on it. A name filter before the action narrows what is judged; any
//! expression not read here leaves the whole of each path judged.

use std::path::Path;

use super::fs::delete;
use super::{Analysis, Context, Facts, sensitive_read, simple_into};
use crate::paths::glob_match;
use crate::shell::{Simple, Word};

/// Tests that take no value and only match fewer files.
const TESTS: &[&str] = &[
    "-depth",
    "-d",
    "-xdev",
    "-mount",
    "-x",
    "-readable",
    "-writable",
    "-executable",
    "-nouser",
    "-nogroup",
    "-a",
    "-and",
    "-print",
    "-print0",
    "-noleaf",
    "-daystart",
    "-prune",
];
/// Tests that take one value and only match fewer files.
const VALUED: &[&str] = &[
    "-type",
    "-maxdepth",
    "-mindepth",
    "-mtime",
    "-mmin",
    "-atime",
    "-amin",
    "-ctime",
    "-cmin",
    "-newer",
    "-size",
    "-user",
    "-group",
    "-perm",
    "-path",
    "-ipath",
    "-wholename",
    "-links",
    "-inum",
    "-uid",
    "-gid",
];
/// Names a filter must not match to count as one: the files that make a directory a
/// repository, and settings that are protected wherever they are.
const KEPT: &[&str] = &[
    ".git",
    "HEAD",
    "ORIG_HEAD",
    "FETCH_HEAD",
    "config",
    "config.worktree",
    "index",
    "packed-refs",
    "shallow",
    "refs",
    "heads",
    "objects",
    "info",
    "hooks",
    "logs",
    "main",
    "master",
    "modules",
    "worktrees",
    "commondir",
    "gitdir",
    "pack-0.pack",
    "pack-0.idx",
    "pack-0.rev",
    "pre-commit",
    "commit-msg",
    "pre-push",
    "post-checkout",
    "post-merge",
    "prepare-commit-msg",
    ".gitmodules",
    ".gitattributes",
    ".claude",
    "settings.json",
    "settings.local.json",
    ".mcp.json",
    ".envrc",
    ".npmrc",
    ".yarnrc",
    ".yarnrc.yml",
];

pub(super) fn analyze(
    simple: &Simple,
    ctx: &Context<'_>,
    cwd: &Path,
    out: &mut Analysis,
    depth: usize,
    facts: &mut Facts,
) {
    let args = &simple.argv;
    let (starts, expression) = starts(args);
    for start in &starts {
        facts.sources.extend(sensitive_read(start, ctx, cwd, out));
    }
    let mut i = expression;
    while i < args.len() {
        match args[i].text.as_str() {
            "-delete" => {
                for target in targets(&starts, &args[expression..i]) {
                    delete(&target, true, ctx, cwd, out);
                }
            }
            "-exec" | "-execdir" | "-ok" | "-okdir" => {
                let command: Vec<&Word> = args[i + 1..]
                    .iter()
                    .take_while(|w| !matches!(w.text.as_str(), ";" | "+"))
                    .collect();
                let mut matched = targets(&starts, &args[expression..i]);
                let taken = command.len();
                let mut argv = Vec::with_capacity(taken + matched.len());
                for word in command {
                    if word.text == "{}" && !matched.is_empty() {
                        // Every match where the first `{}` stands; one is enough after it.
                        argv.append(&mut matched);
                        matched.extend(argv.last().cloned());
                    } else {
                        argv.push(word.clone());
                    }
                }
                i += taken;
                let inner = Simple {
                    argv,
                    ..Simple::default()
                };
                let inner_facts = simple_into(&inner, ctx, cwd, out, depth + 1);
                facts.sources.extend(inner_facts.sources);
            }
            // A command's words are read as that command's, not again as `find`'s.
            _ => facts.sources.extend(sensitive_read(&args[i], ctx, cwd, out)),
        }
        i += 1;
    }
    facts.sources.sort();
    facts.sources.dedup();
}

/// The paths searched (the working directory when none is named), and where the
/// expression after them begins.
fn starts(args: &[Word]) -> (Vec<Word>, usize) {
    let mut starts = Vec::new();
    let mut i = 1;
    while let Some(word) = args.get(i) {
        match word.text.as_str() {
            "-H" | "-L" | "-P" | "-E" | "-X" | "-s" | "--" => {}
            "-D" => i += 1,
            // BSD `find -f PATH`
            "-f" => {
                starts.extend(args.get(i + 1).cloned());
                i += 1;
            }
            t if t.starts_with("-O") => {}
            t if t.starts_with('-') || matches!(t, "(" | ")" | "!" | ",") => break,
            _ => starts.push(word.clone()),
        }
        i += 1;
    }
    if starts.is_empty() {
        starts.push(Word {
            text: ".".into(),
            ..Word::default()
        });
    }
    (starts, i)
}

/// What an action after `tests` acts on: `start/PATTERN` when a name filter narrows
/// it, else everything under each start.
fn targets(starts: &[Word], tests: &[Word]) -> Vec<Word> {
    let patterns = filter(tests);
    let first = starts.iter().map(|start| {
        let text = match patterns.as_ref().and_then(|p| p.first()) {
            Some(pattern) => format!("{}/{pattern}", start.text.trim_end_matches('/')),
            None => start.text.clone(),
        };
        Word {
            text,
            glob: true,
            ..start.clone()
        }
    });
    // Every start is judged with the first pattern, and the first start with the rest:
    // where a path lies and what a pattern names are judged apart.
    let rest = patterns.iter().flatten().skip(1).map(|pattern| Word {
        text: format!("{}/{pattern}", starts[0].text.trim_end_matches('/')),
        glob: true,
        ..starts[0].clone()
    });
    first.chain(rest).collect()
}

/// The names `tests` limit the matches to; `None` when they may match anything, or
/// hold an expression not read here.
fn filter(tests: &[Word]) -> Option<Vec<String>> {
    let mut found: Option<Vec<String>> = None;
    let mut i = 0;
    while let Some(word) = tests.get(i) {
        match word.text.as_str() {
            "-name" | "-iname" => {
                let pattern = narrow(tests.get(i + 1)?);
                found = found.or(pattern.map(|p| vec![p]));
                i += 2;
            }
            // Only empty files and directories.
            "-empty" => {
                found = found.or_else(|| Some(vec!["*".into()]));
                i += 1;
            }
            // `( -name A -o -name B )`
            "(" => {
                let mut any = Vec::new();
                i += 1;
                loop {
                    if !matches!(tests.get(i)?.text.as_str(), "-name" | "-iname") {
                        return None;
                    }
                    any.push(narrow(tests.get(i + 1)?)?);
                    i += 3;
                    match tests.get(i - 1)?.text.as_str() {
                        "-o" | "-or" => {}
                        ")" => break,
                        _ => return None,
                    }
                }
                found = found.or(Some(any));
            }
            // What is left out only narrows the rest.
            "!" | "-not" => match tests.get(i + 1)?.text.as_str() {
                "-name" | "-iname" => i += 3,
                t if VALUED.contains(&t) => i += 3,
                _ => return None,
            },
            t if TESTS.contains(&t) => i += 1,
            t if VALUED.contains(&t) => i += 2,
            _ => return None,
        }
    }
    found
}

/// A pattern that names some files and not a repository's own: Git's objects are named
/// in hexadecimal, so a letter outside it is required.
fn narrow(word: &Word) -> Option<String> {
    let pattern = word.text.as_str();
    let letter = pattern.chars().any(|c| c.is_alphanumeric() && !c.is_ascii_hexdigit());
    if word.dynamic || !letter || pattern.contains(['[', ']', '\\', '/']) {
        return None;
    }
    let lower = pattern.to_lowercase();
    let kept = KEPT.iter().any(|name| glob_match(&lower, &name.to_lowercase()));
    (!kept).then(|| pattern.to_string())
}
