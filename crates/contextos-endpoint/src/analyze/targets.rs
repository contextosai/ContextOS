//! The files a command names: what is written to one, and whether reading one reads a
//! credential.

use std::path::Path;

use super::{Analysis, Context, words};
use crate::observation::{Evidence, OpKind, Resource, ResourceKind};
use crate::paths::{Resolved, resolve, within};
use crate::shell::Word;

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
    out.written.push(target.clone());
    path_resource(&path, out);
    if ctx.catalog.protected(&path.canonical) || ctx.catalog.protected(&path.lexical) {
        out.op(OpKind::WriteProtected, Some(target.clone()), Evidence::Declared);
    }
    if outside(&path, ctx) {
        out.op(OpKind::WriteOutsideRoots, Some(target), Evidence::Declared);
    }
}

/// Whether a person decides a write to `path`: it lies outside the permitted roots, or
/// may replace a file of a credential store, which may be the only copy of a key. What is
/// unpacked into a directory has names the command does not give, so a directory that is
/// in a store, or holds one or the agent's settings, counts.
pub(crate) fn outside(path: &Resolved, ctx: &Context<'_>) -> bool {
    let path = &path.canonical;
    !within(path, &ctx.roots)
        || path.is_file() && ctx.catalog.stores(path)
        || path.is_dir() && ctx.catalog.guards(path, false)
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
    } || super::received::holds(&path, word.glob, ctx, out);
    if !hit {
        return None;
    }
    let target = display(&path);
    out.op(OpKind::ReadSensitive, Some(target.clone()), Evidence::Declared);
    path_resource(&path, out);
    Some(target)
}
