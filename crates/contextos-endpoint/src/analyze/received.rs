//! Files that received a credential: `cp ~/.ssh/id_rsa k` makes `k` one, so what reads
//! `k` later on the line, or in a later call of the session, reads the credential.

use std::path::Path;

use super::{Analysis, Context, Facts, carried};
use crate::observation::{Evidence, Sink};
use crate::paths::{Resolved, reaches};
use crate::shell::Simple;

/// Programs whose output is an answer or a public half, not what they read.
fn answers(command: &Simple) -> bool {
    match command.program().unwrap_or_default() {
        "curl" | "wget" | "http" | "https" | "xh" | "ssh" | "ssh-keygen" => true,
        "openssl" => command
            .argv
            .iter()
            .any(|w| matches!(w.text.as_str(), "req" | "x509" | "dgst" | "-pubout")),
        _ => false,
    }
}

/// Records the files `command` wrote (those after the first `before`) as holding what it
/// read: its own sources, or `upstream`, what the pipeline gave it.
pub(super) fn record(
    command: &Simple,
    facts: &Facts,
    upstream: &[String],
    before: usize,
    ctx: &Context<'_>,
    out: &mut Analysis,
) {
    if out.written.len() == before || answers(command) {
        return;
    }
    // A file known only at run time may be anything: it counts when the line filled the
    // variable that names it from a credential (`for f in ~/.ssh/*; do cp "$f" k`).
    let unresolved = |s: &&String| s.starts_with('`');
    let read = || upstream.iter().chain(&facts.sources).filter(|s| *s != "network");
    let source = read().find(|s| !unresolved(s)).cloned().or_else(|| {
        read().find(unresolved)?;
        command
            .argv
            .iter()
            .find_map(|w| carried::sources(w, ctx).into_iter().next())
    });
    let Some(source) = source else {
        return;
    };
    for path in out.written.split_off(before) {
        if !ctx.catalog.sensitive(path.as_ref()) {
            out.flow(&source, Sink::File(path.clone()), Evidence::Declared);
        }
        out.written.push(path);
    }
}

/// An analysis of a part of the line that knows the files `out` found so far.
pub(super) fn known_to(out: &Analysis) -> Analysis {
    let flows = out.flows.iter().filter(|f| matches!(f.sink, Sink::File(_)));
    Analysis {
        flows: flows.cloned().collect(),
        ..Analysis::default()
    }
}

/// Whether `path` (a pattern when `glob`) is, or lies in, a file that received a
/// credential. A directory above one is not: `grep -r x .` is not about the copy.
pub(super) fn holds(path: &Resolved, glob: bool, ctx: &Context<'_>, out: &Analysis) -> bool {
    let named = |copy: &Path| {
        [&path.canonical, &path.lexical].into_iter().any(|p| {
            p.starts_with(copy) || glob && p.components().count() == copy.components().count() && reaches(p, true, copy)
        })
    };
    out.flows
        .iter()
        .any(|f| matches!(&f.sink, Sink::File(copy) if named(copy.as_ref())))
        || ctx.catalog.copies.iter().any(|copy| named(copy))
}
