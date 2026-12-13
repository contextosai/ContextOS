//! Code a program reads from standard input or a file it is given: a here-document
//! or here-string on the line is read, a file is opaque, and anything else is code
//! known only at run time.

use std::path::Path;

use super::interp::run_script;
use super::{Analysis, Context, Facts, display};
use crate::observation::{Evidence, OpKind};
use crate::paths::{Resolved, resolve};
use crate::shell::{RedirOp, Simple, Word};

/// What a command reads on standard input.
pub(super) enum Stdin {
    /// Text on its own line: a here-document body or a literal here-string.
    Code(String),
    /// A here-string known only at run time.
    Dynamic,
    /// A file redirected to it: `bash < script.sh`.
    File(Word),
    /// Whatever the pipeline or terminal gives it.
    Other,
}

pub(super) fn stdin_code(simple: &Simple) -> Stdin {
    if let Some(body) = &simple.heredoc {
        return Stdin::Code(body.clone());
    }
    let on_stdin = |r: &&crate::shell::Redirect| r.fd.is_none_or(|fd| fd == 0);
    match simple
        .redirects
        .iter()
        .rev()
        .filter(on_stdin)
        .find(|r| r.op != RedirOp::HereDoc)
    {
        Some(r) if r.op == RedirOp::HereString && r.target.dynamic => Stdin::Dynamic,
        Some(r) if r.op == RedirOp::HereString => Stdin::Code(r.target.text.clone()),
        Some(r) if matches!(r.op, RedirOp::In | RedirOp::ReadWrite) => Stdin::File(r.target.clone()),
        _ => Stdin::Other,
    }
}

/// `/dev/stdin`, `/dev/fd/N`, `/proc/self/fd/N`: a file that is an open descriptor.
pub(super) fn descriptor(path: &Resolved) -> bool {
    [&path.lexical, &path.canonical].iter().any(|p| {
        p.as_path() == Path::new("/dev/stdin")
            || p.starts_with("/dev/fd")
            || (p.starts_with("/proc") && p.components().any(|c| c.as_os_str() == "fd"))
    })
}

/// A shell or `source` reading its script from a descriptor: standard input is read
/// like `bash` reading it; another descriptor is only known at run time.
pub(super) fn stdin_script(
    simple: &Simple,
    path: &Resolved,
    ctx: &Context<'_>,
    cwd: &Path,
    out: &mut Analysis,
    depth: usize,
    facts: &mut Facts,
) {
    if let Some(text) = descriptor_code(simple, path, ctx, cwd, out, facts) {
        run_script(&text, ctx, cwd, out, depth, facts);
    }
}

/// The code a program reads from descriptor `path`: a here-document or literal
/// here-string on standard input is returned to be read. A file redirected there is
/// opaque, a pipeline's input marks the command as running its input, and anything
/// else is code known only at run time.
fn descriptor_code(
    simple: &Simple,
    path: &Resolved,
    ctx: &Context<'_>,
    cwd: &Path,
    out: &mut Analysis,
    facts: &mut Facts,
) -> Option<String> {
    let stdin = [&path.lexical, &path.canonical]
        .iter()
        .any(|p| p.as_path() == Path::new("/dev/stdin") || p.ends_with("fd/0"));
    if !stdin {
        out.op(OpKind::DynamicCode, Some(display(path)), Evidence::Unresolved);
        out.unresolved("a script is read from an open file descriptor");
        return None;
    }
    match stdin_code(simple) {
        Stdin::Code(text) => return Some(text),
        Stdin::Dynamic => {
            out.op(OpKind::DynamicCode, Some("here-string".into()), Evidence::Unresolved);
            out.unresolved("a shell runs a here-string built at run time");
        }
        Stdin::File(word) => opaque_file(&word, ctx, cwd, out),
        Stdin::Other => facts.executes_stdin = true,
    }
    None
}

/// A file a program reads as its code (`awk -f`, `sed -f`, `at -f`, `make -f`):
/// standard input (`-`, `/dev/stdin`) is read as [`descriptor_code`] reads it and
/// returned; any other file is opaque, and one known only at run time is dynamic.
pub(super) fn code_file(
    simple: &Simple,
    word: &Word,
    ctx: &Context<'_>,
    cwd: &Path,
    out: &mut Analysis,
    facts: &mut Facts,
) -> Option<Word> {
    if !word.dynamic {
        let path = if word.text == "-" {
            stdin_path()
        } else {
            resolve(&word.text, cwd, ctx.home.as_deref())
        };
        if descriptor(&path) {
            let text = descriptor_code(simple, &path, ctx, cwd, out, facts)?;
            return Some(Word { text, ..word.clone() });
        }
    }
    opaque_file(word, ctx, cwd, out);
    None
}

/// A script file whose content the hook does not read.
pub(super) fn opaque_file(word: &Word, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis) {
    if word.dynamic {
        out.op(OpKind::DynamicCode, Some(word.text.clone()), Evidence::Unresolved);
        out.unresolved("a shell runs a script known only at run time");
        return;
    }
    out.op(OpKind::OpaqueScript, Some(word.text.clone()), Evidence::Declared);
    super::admin::script(&word.text, ctx, cwd, out);
}

/// `/dev/stdin`, for a program reading its script from standard input.
pub(super) fn stdin_path() -> Resolved {
    Resolved {
        lexical: "/dev/stdin".into(),
        canonical: "/dev/stdin".into(),
    }
}
