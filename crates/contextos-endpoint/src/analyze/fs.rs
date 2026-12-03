//! Files: redirections, deletion, writes, permissions and sensitive reads.

use std::path::Path;

use super::{Analysis, Context, Facts, display, path_resource, sensitive_read, simple_into, write_target};
use crate::observation::{Evidence, OpKind};
use crate::paths::resolve;
use crate::shell::{RedirOp, Simple, Word, has_flag, operands};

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
                write_target(&redirect.target, ctx, cwd, out);
            }
            RedirOp::In => {
                if let Some(source) = sensitive_read(&redirect.target, ctx, cwd, out) {
                    facts.sources.push(source);
                }
            }
            RedirOp::HereString | RedirOp::HereDoc | RedirOp::Dup => {}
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
        "find" => find(simple, ctx, cwd, out, facts),
        "cp" | "mv" | "install" | "ln" | "rsync_local" => {
            if let Some((dest, sources)) = ops.split_last() {
                for source in sources {
                    if let Some(s) = sensitive_read(source, ctx, cwd, out) {
                        facts.sources.push(s);
                    }
                    if program == "mv" {
                        delete(source, false, ctx, cwd, out);
                    }
                }
                write_target(dest, ctx, cwd, out);
            }
        }
        "touch" | "mkdir" | "truncate" => {
            for word in ops {
                write_target(word, ctx, cwd, out);
            }
        }
        "tee" => {
            for word in ops {
                write_target(word, ctx, cwd, out);
            }
        }
        "sed" | "perl" if has_flag(simple, 'i', "in-place") => {
            for word in ops.iter().skip(1) {
                write_target(word, ctx, cwd, out);
            }
        }
        "chmod" | "chown" | "chgrp" | "chattr" => {
            for word in ops.iter().skip(1) {
                let path = resolve(&word.text, cwd, ctx.home.as_deref());
                out.op(OpKind::ChangePermissions, Some(display(&path)), Evidence::Declared);
                write_target(word, ctx, cwd, out);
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
        _ => {}
    }
    if !NOT_READERS.contains(&program) {
        for word in simple.argv.iter().skip(1) {
            if let Some(source) = sensitive_read(word, ctx, cwd, out) {
                facts.sources.push(source);
            }
        }
    }
    facts.sources.sort();
    facts.sources.dedup();
}

fn delete(word: &Word, recursive: bool, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis) {
    let kind = if recursive || word.glob {
        OpKind::DeleteRecursive
    } else {
        OpKind::DeleteFile
    };
    if word.dynamic {
        out.op(kind, Some(word.text.clone()), Evidence::Unresolved);
        out.unresolved(format!("deletion target `{}` is only known at run time", word.text));
        return;
    }
    let path = resolve(&word.text, cwd, ctx.home.as_deref());
    let target = display(&path);
    out.op(kind, Some(target.clone()), Evidence::Declared);
    path_resource(&path, out);
    if ctx.catalog.protected(&path.canonical) || ctx.catalog.protected(&path.lexical) {
        out.op(OpKind::WriteProtected, Some(target.clone()), Evidence::Declared);
    }
    if !crate::paths::within(&path.canonical, &ctx.roots) {
        out.op(OpKind::WriteOutsideRoots, Some(target), Evidence::Declared);
    }
}

/// `find`: `-delete` deletes what it matches; `-exec`/`-execdir` run a command on it.
fn find(simple: &Simple, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis, facts: &mut Facts) {
    let args = &simple.argv;
    let start = args
        .iter()
        .skip(1)
        .find(|w| !w.text.starts_with('-') && !matches!(w.text.as_str(), "(" | ")" | "!"))
        .cloned()
        .unwrap_or(Word {
            text: ".".into(),
            ..Word::default()
        });
    let mut i = 1;
    while i < args.len() {
        match args[i].text.as_str() {
            "-delete" => delete(&start, true, ctx, cwd, out),
            "-exec" | "-execdir" | "-ok" | "-okdir" => {
                let inner: Vec<Word> = args[i + 1..]
                    .iter()
                    .take_while(|w| !matches!(w.text.as_str(), ";" | "+"))
                    .map(|w| {
                        if w.text == "{}" {
                            Word {
                                text: start.text.clone(),
                                glob: true,
                                ..w.clone()
                            }
                        } else {
                            w.clone()
                        }
                    })
                    .collect();
                i += inner.len();
                let inner = Simple {
                    argv: inner,
                    ..Simple::default()
                };
                let inner_facts = simple_into(&inner, ctx, cwd, out, 1);
                facts.sources.extend(inner_facts.sources);
            }
            _ => {}
        }
        i += 1;
    }
}
