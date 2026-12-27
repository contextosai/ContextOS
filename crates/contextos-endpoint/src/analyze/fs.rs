//! Files: redirections, deletion, writes, permissions and sensitive reads.

use std::path::Path;

use super::{
    Analysis, Context, Facts, archive, carried, clients, display, path_resource, sensitive_read, write_target,
};
use crate::observation::{Evidence, OpKind};
use crate::paths::{resolve, within};
use crate::shell::{RedirOp, Simple, Word, has_flag, operands, option_joined, option_value};

/// Programs whose operands are not read for their content.
const NOT_READERS: &[&str] = &[
    "rm", "rmdir", "unlink", "shred", "touch", "mkdir", "chmod", "chown", "chgrp", "ls", "stat", "test", "[", "file",
    "du", "ln", "realpath", "readlink", "basename", "dirname", "cd", "pushd", "popd", "echo", "printf", "which",
    "type", "true", "false", "exit", "export", "unset", "local", "declare", "read", "wait", "sleep", "kill", "pkill",
    "trap", "shift", "set",
];

/// Variable names that hold credentials by convention.
pub(crate) fn credential_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    [
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "API_KEY",
        "APIKEY",
        "PRIVATE_KEY",
        "ACCESS_KEY",
        "CREDENTIAL",
    ]
    .iter()
    .any(|s| upper.contains(s))
}

/// The variable names a dynamic word expands.
fn variables(word: &Word) -> Vec<String> {
    let mut out = Vec::new();
    let text = &word.text;
    let mut rest = text.as_str();
    while let Some(i) = rest.find('$') {
        rest = &rest[i + 1..];
        let rest_trim = rest.strip_prefix('{').unwrap_or(rest);
        let name: String = rest_trim
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if !name.is_empty() {
            out.push(name);
        }
    }
    out
}

pub(super) fn redirects(simple: &Simple, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis, facts: &mut Facts) {
    for redirect in &simple.redirects {
        match redirect.op {
            RedirOp::Out | RedirOp::Append => {
                if redirect.fd.is_none_or(|fd| fd == 1) {
                    facts.stdout_redirected = true;
                }
                if !clients::redirected(&redirect.target, true, out, facts) {
                    write_target(&redirect.target, ctx, cwd, out);
                }
            }
            RedirOp::In | RedirOp::ReadWrite if clients::shell_socket(&redirect.target).is_some() => {
                clients::redirected(&redirect.target, redirect.op == RedirOp::ReadWrite, out, facts);
            }
            RedirOp::In | RedirOp::ReadWrite => {
                if redirect.op == RedirOp::ReadWrite {
                    write_target(&redirect.target, ctx, cwd, out);
                }
                if let Some(source) = sensitive_read(&redirect.target, ctx, cwd, out) {
                    facts.sources.push(source);
                }
            }
            // `>&file` (not a descriptor number or `-`) sends output to the file.
            RedirOp::Dup => {
                let t = &redirect.target.text;
                facts.sources.extend(ctx.carried.descriptor(t).iter().cloned());
                facts.prints_to.extend(ctx.carried.socket(t).iter().cloned());
                if clients::redirected(&redirect.target, true, out, facts) {
                    continue;
                }
                if t != "-" && !t.trim_end_matches('-').chars().all(|c| c.is_ascii_digit()) {
                    write_target(&redirect.target, ctx, cwd, out);
                }
            }
            RedirOp::HereString | RedirOp::HereDoc => {
                facts.sources.extend(carried::sources(&redirect.target, ctx));
            }
        }
    }
}

pub(super) fn analyze(
    program: &str,
    simple: &Simple,
    ctx: &Context<'_>,
    cwd: &Path,
    out: &mut Analysis,
    facts: &mut Facts,
) {
    let ops = operands(simple);
    match program {
        "rm" | "unlink" | "shred" | "rmdir" => {
            let recursive = program == "rm" && (has_flag(simple, 'r', "recursive") || has_flag(simple, 'R', ""));
            for word in ops {
                delete(word, recursive, ctx, cwd, out);
            }
        }
        "cp" | "mv" | "install" | "ln" | "rsync_local" => {
            // `install -m 600 key k`: a mode or an owner is not a file.
            let valued = |w: &Word| matches!(w.text.as_str(), "-m" | "-o" | "-g" | "--mode" | "--owner" | "--group");
            let mut ops = ops;
            if program == "install" {
                for pair in simple.argv.windows(2).filter(|pair| valued(&pair[0])) {
                    ops.retain(|w| !std::ptr::eq(*w, &raw const pair[1]));
                }
            }
            // `-t DIR` / `--target-directory=DIR` names the destination first.
            let named = option_value(simple, Some("t"), "target-directory")
                .cloned()
                .or_else(|| option_joined(simple, Some("t"), "target-directory"));
            let (dest, sources): (Option<&Word>, Vec<&Word>) = match &named {
                Some(dir) => (
                    Some(dir),
                    ops.iter()
                        .copied()
                        .filter(|w| !std::ptr::eq(*w, dir) && w.text != dir.text)
                        .collect(),
                ),
                None => match ops.split_last() {
                    Some((dest, sources)) => (Some(*dest), sources.to_vec()),
                    None => (None, Vec::new()),
                },
            };
            if let Some(dest) = dest {
                // Into a directory: each source lands as `dir/name`.
                let into_dir = named.is_some()
                    || sources.len() > 1
                    || dest.text.ends_with('/')
                    || (!dest.dynamic && resolve(&dest.text, cwd, ctx.home.as_deref()).canonical.is_dir());
                for source in &sources {
                    if let Some(s) = sensitive_read(source, ctx, cwd, out) {
                        facts.sources.push(s);
                    }
                    if program == "mv" {
                        delete(source, false, ctx, cwd, out);
                    }
                    let name = source.text.trim_end_matches('/').rsplit('/').next().unwrap_or_default();
                    if into_dir && !source.dynamic && !name.is_empty() {
                        let text = format!("{}/{name}", dest.text.trim_end_matches('/'));
                        write_target(&Word { text, ..dest.clone() }, ctx, cwd, out);
                    }
                }
                if !into_dir || sources.iter().any(|s| s.dynamic) {
                    write_target(dest, ctx, cwd, out);
                }
            }
        }
        "touch" | "mkdir" | "truncate" => {
            for word in ops {
                // On a directory that exists these change nothing in it.
                let path = resolve(&word.text, cwd, ctx.home.as_deref()).canonical;
                if program != "truncate" && !word.dynamic && path.is_dir() && within(&path, &ctx.roots) {
                    continue;
                }
                write_target(word, ctx, cwd, out);
            }
        }
        "tee" => {
            for word in ops {
                write_target(word, ctx, cwd, out);
            }
        }
        "sed" | "perl" if in_place(program, simple) => {
            for word in ops.iter().skip(1) {
                write_target(word, ctx, cwd, out);
            }
        }
        "chmod" | "chown" | "chgrp" | "chattr" => {
            // A mode such as `-x` or `-w` looks like an option: only the real ones are
            // skipped, so the first word left is the mode and the rest are files.
            let words: Vec<&Word> = simple
                .argv
                .iter()
                .skip(1)
                .filter(|w| {
                    !(w.text.starts_with("--")
                        || matches!(w.text.as_str(), "-R" | "-v" | "-f" | "-c" | "-h" | "-H" | "-L" | "-P"))
                })
                .collect();
            // `--reference=FILE` stands for the mode: every word left is a file.
            let by_reference = simple.argv.iter().any(|w| w.text.starts_with("--reference"));
            let mode = words.first().filter(|_| program == "chmod" && !by_reference);
            for word in words.iter().skip(usize::from(!by_reference)) {
                let path = resolve(&word.text, cwd, ctx.home.as_deref());
                out.op(OpKind::ChangePermissions, Some(display(&path)), Evidence::Declared);
                // `chmod 600 ~/.ssh/id_rsa` only shuts others out of the store.
                if mode.is_some_and(|m| closes(m, word, &path.canonical)) && ctx.catalog.stores(&path.canonical) {
                    path_resource(&path, out);
                    continue;
                }
                write_target(word, ctx, cwd, out);
                // A way to lock the agent's settings or a credential store away, or to
                // open one to others: a person decides, inside the roots too.
                if ctx.catalog.guards(&path.canonical, word.glob) {
                    out.op(OpKind::WriteOutsideRoots, Some(display(&path)), Evidence::Declared);
                }
            }
        }
        "dd" => {
            for word in simple.argv.iter().skip(1) {
                if let Some(target) = word.text.strip_prefix("of=") {
                    write_target(
                        &Word {
                            text: target.into(),
                            ..word.clone()
                        },
                        ctx,
                        cwd,
                        out,
                    );
                }
                if let Some(source) = word.text.strip_prefix("if=")
                    && let Some(s) = sensitive_read(
                        &Word {
                            text: source.into(),
                            ..word.clone()
                        },
                        ctx,
                        cwd,
                        out,
                    )
                {
                    facts.sources.push(s);
                }
            }
        }
        "sort" => {
            if let Some(file) = option_value(simple, Some("o"), "output") {
                write_target(file, ctx, cwd, out);
            }
            if let Some(file) = option_joined(simple, Some("o"), "output") {
                write_target(&file, ctx, cwd, out);
            }
            reads(simple, ctx, cwd, out, facts);
        }
        "ssh-keygen" => keygen(simple, ctx, cwd, out),
        // `awk -i inplace PROGRAM FILE…` (gawk) rewrites the files.
        "awk" | "gawk"
            if simple
                .argv
                .windows(2)
                .any(|w| w[0].text == "-i" && w[1].text == "inplace")
                || simple
                    .argv
                    .iter()
                    .any(|w| w.text == "-iinplace" || w.text == "--include=inplace") =>
        {
            let words: Vec<&Word> = simple
                .argv
                .iter()
                .skip(1)
                .filter(|w| !w.text.starts_with('-') && w.text != "inplace")
                .collect();
            for word in words.iter().skip(1) {
                write_target(word, ctx, cwd, out);
            }
        }
        // Line editors write the file they edit.
        "ed" | "ex" | "red" => {
            for word in ops {
                write_target(word, ctx, cwd, out);
            }
        }
        // Listing, testing and printing write nothing.
        "unzip" if ['l', 'v', 't', 'p', 'c', 'Z'].iter().any(|f| has_flag(simple, *f, "")) => {}
        "unzip" => {
            let dir = option_value(simple, Some("d"), "").cloned().unwrap_or_else(|| Word {
                text: ".".into(),
                ..Word::default()
            });
            write_target(&dir, ctx, cwd, out);
        }
        "patch" => {
            let dir = option_value(simple, Some("d"), "directory")
                .cloned()
                .unwrap_or_else(|| Word {
                    text: ".".into(),
                    ..Word::default()
                });
            if let Some(file) = option_value(simple, Some("o"), "output")
                .cloned()
                .or_else(|| option_joined(simple, Some("o"), "output"))
            {
                write_target(&file, ctx, cwd, out);
            } else if let Some(file) = ops.first() {
                // `patch FILE < diff` patches FILE.
                write_target(file, ctx, cwd, out);
            } else {
                write_target(&dir, ctx, cwd, out);
                out.unresolved("`patch` writes the files its input names, known only at run time");
            }
        }
        "apply_patch" | "applypatch" => {
            let patch = simple
                .heredoc
                .clone()
                .or_else(|| simple.argv.get(1).map(|w| w.text.clone()))
                .unwrap_or_default();
            let paths = crate::observe::patch_paths(&patch);
            if paths.is_empty() {
                out.unresolved("`apply_patch` names no file the analysis can read");
            }
            for text in paths {
                write_target(
                    &Word {
                        text,
                        ..Word::default()
                    },
                    ctx,
                    cwd,
                    out,
                );
            }
        }
        // `env -S 'cmd'` runs its string (see `runs`) rather than printing.
        "env"
            if simple
                .argv
                .iter()
                .any(|w| w.text.starts_with("-S") || w.text.starts_with("--split-string")) => {}
        "env" | "printenv" => {
            let named: Vec<&Word> = ops;
            if program == "env" || named.is_empty() || named.iter().any(|w| credential_name(&w.text)) {
                out.op(OpKind::DumpEnvironment, None, Evidence::Declared);
                facts.sources.push("env".into());
            }
        }
        "set" | "export" | "declare" | "typeset" | "compgen"
            if simple.argv.len() == 1
                || simple
                    .argv
                    .iter()
                    .any(|w| matches!(w.text.as_str(), "-p" | "-x" | "-v")) =>
        {
            out.op(OpKind::DumpEnvironment, None, Evidence::Declared);
            facts.sources.push("env".into());
        }
        "echo" | "printf" => {
            for word in simple.argv.iter().skip(1) {
                facts.sources.extend(carried::sources(word, ctx));
                if let Some(name) = variables(word).into_iter().find(|n| credential_name(n)) {
                    out.op(OpKind::DumpEnvironment, Some(name.clone()), Evidence::Declared);
                    facts.sources.push(format!("env:{name}"));
                }
            }
        }
        "security"
            if simple
                .argv
                .get(1)
                .is_some_and(|w| w.text.starts_with("find-") && w.text.ends_with("-password")) =>
        {
            out.op(OpKind::ReadSensitive, Some("keychain".into()), Evidence::Declared);
            facts.sources.push("keychain".into());
        }
        _ => archive::analyze(program, simple, ctx, cwd, out, facts),
    }
    if !NOT_READERS.contains(&program) && program != "sort" {
        reads(simple, ctx, cwd, out, facts);
    }
    facts.sources.sort();
    facts.sources.dedup();
}

/// Whether `chmod mode path` takes access from others and leaves the owner's.
fn closes(mode: &Word, word: &Word, path: &Path) -> bool {
    if mode.dynamic || word.dynamic || word.glob {
        return false;
    }
    match mode.text.as_str() {
        "go-rwx" | "og-rwx" | "go=" | "og=" => true,
        "600" | "0600" | "400" | "0400" => !path.is_dir(),
        "700" | "0700" => path.is_dir(),
        _ => false,
    }
}

/// `perl -i`: the files after the code are written.
pub(super) fn perl_in_place(simple: &Simple, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis) {
    if in_place("perl", simple) {
        for word in operands(simple).iter().skip(1) {
            write_target(word, ctx, cwd, out);
        }
    }
}

/// Each argument that names a sensitive file is a source.
fn reads(simple: &Simple, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis, facts: &mut Facts) {
    for word in simple.argv.iter().skip(1) {
        if let Some(source) = sensitive_read(word, ctx, cwd, out) {
            facts.sources.push(source);
        }
    }
}

/// `sed -i`, `sed -i.bak`, `sed -Ei`, `perl -pi -e`, `--in-place[=SUFFIX]`. A
/// cluster is read up to the first option that takes a value (`perl -Mstrict`).
pub(super) fn in_place(program: &str, simple: &Simple) -> bool {
    let takes_value = if program == "perl" { "MmIeEdDxlC0V" } else { "efls" };
    has_flag(simple, '\0', "in-place")
        || simple.argv.iter().skip(1).any(|w| {
            w.text
                .strip_prefix('-')
                .filter(|c| !c.starts_with('-'))
                .is_some_and(|cluster| {
                    cluster
                        .chars()
                        .take_while(|c| c.is_ascii_alphabetic() && !takes_value.contains(*c))
                        .any(|c| c == 'i')
                        || cluster.starts_with('i')
                })
        })
}

pub(super) fn delete(word: &Word, recursive: bool, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis) {
    let kind = if recursive || word.glob {
        OpKind::DeleteRecursive
    } else {
        OpKind::DeleteFile
    };
    let Some(word) = &super::words::known(word, ctx, cwd) else {
        out.op(kind, Some(word.text.clone()), Evidence::Unresolved);
        out.unresolved(format!("deletion target `{}` is only known at run time", word.text));
        return;
    };
    let path = resolve(&word.text, cwd, ctx.home.as_deref());
    let target = display(&path);
    out.op(kind, Some(target.clone()), Evidence::Declared);
    path_resource(&path, out);
    if ctx.catalog.guards(&path.canonical, word.glob) || ctx.catalog.guards(&path.lexical, word.glob) {
        out.op(OpKind::WriteProtected, Some(target.clone()), Evidence::Declared);
    }
    if !within(&path.canonical, &ctx.roots) {
        out.op(OpKind::WriteOutsideRoots, Some(target), Evidence::Declared);
    }
}

/// `ssh-keygen -f FILE`: generating, converting or changing a key (or removing a
/// host from a `known_hosts` file) writes FILE, and a new key also `FILE.pub`.
fn keygen(simple: &Simple, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis) {
    // Modes that only print.
    if ['l', 'y', 'F', 'B', 'Q', 'L', 'D']
        .iter()
        .any(|&f| has_flag(simple, f, ""))
    {
        return;
    }
    let Some(file) = option_value(simple, Some("f"), "")
        .cloned()
        .or_else(|| option_joined(simple, Some("f"), ""))
    else {
        return;
    };
    write_target(&file, ctx, cwd, out);
    if !has_flag(simple, 'R', "") && !has_flag(simple, 'p', "") && !has_flag(simple, 'c', "") {
        let public = Word {
            text: format!("{}.pub", file.text),
            ..file.clone()
        };
        write_target(&public, ctx, cwd, out);
    }
}
