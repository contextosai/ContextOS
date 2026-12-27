//! Archives and compressed files: what one is made of, and the file it is written to, so
//! an archive of a credential store is judged as the store is.

use std::path::Path;

use super::{Analysis, Context, Facts, display, sensitive_read, words, write_target};
use crate::observation::{Evidence, OpKind};
use crate::paths::resolve;
use crate::shell::{Simple, Word, has_flag, operands, option_clustered, option_joined, option_value};

/// Compressors that write beside what they read: the program, the suffix it adds,
/// whether it always restores, and whether it removes the original.
const COMPRESSORS: &[(&str, &str, bool, bool)] = &[
    ("gzip", "gz", false, true),
    ("pigz", "gz", false, true),
    ("gunzip", "gz", true, true),
    ("bzip2", "bz2", false, true),
    ("pbzip2", "bz2", false, true),
    ("bunzip2", "bz2", true, true),
    ("xz", "xz", false, true),
    ("unxz", "xz", true, true),
    ("lzma", "lzma", false, true),
    ("compress", "Z", false, true),
    ("uncompress", "Z", true, true),
    ("zstd", "zst", false, false),
    ("unzstd", "zst", true, false),
    ("lz4", "lz4", false, false),
    ("brotli", "br", false, false),
];

/// Options of old-style `tar` (`tar czfC out.tgz dir`) that take a following word.
const TAR_VALUES: &str = "bCfFgHIKLNTVX";

fn word(text: impl Into<String>) -> Word {
    Word {
        text: text.into(),
        ..Word::default()
    }
}

/// An option's value however it is spelled: `-f v`, `-fv`, `-czf v`, `--file[=]v`.
fn value(simple: &Simple, short: char, long: &str) -> Option<Word> {
    let name = short.to_string();
    option_value(simple, Some(&name), long)
        .cloned()
        .or_else(|| option_joined(simple, Some(&name), long))
        .or_else(|| option_clustered(simple, short))
}

/// `file`, with `suffix` when its name has none.
fn named(file: &Word, suffix: &str) -> Word {
    let name = file.text.rsplit('/').next().unwrap_or_default();
    if file.dynamic || name.contains('.') || file.text == "-" {
        return file.clone();
    }
    Word {
        text: format!("{}.{suffix}", file.text),
        ..file.clone()
    }
}

/// Records what `program` writes, and what it reads where only it knows the directory.
pub(super) fn analyze(
    program: &str,
    simple: &Simple,
    ctx: &Context<'_>,
    cwd: &Path,
    out: &mut Analysis,
    facts: &mut Facts,
) {
    match program {
        "tar" | "bsdtar" | "gtar" => tar(simple, ctx, cwd, out, facts),
        "zip" => zip(simple, ctx, cwd, out),
        "7z" | "7za" | "7zz" | "7zr" | "rar" => {
            let ops = operands(simple);
            match ops.first().map(|w| w.text.as_str()) {
                Some("a" | "u" | "d" | "rn" | "m" | "f") => {
                    if let Some(file) = ops.get(1) {
                        let suffix = if program == "rar" { "rar" } else { "7z" };
                        write_target(&named(file, suffix), ctx, cwd, out);
                    }
                }
                Some("l" | "t" | "h" | "b" | "i") => {}
                _ => {
                    let dir = option_joined(simple, Some("o"), "").unwrap_or_else(|| word("."));
                    write_target(&dir, ctx, cwd, out);
                }
            }
        }
        "cpio" | "pax" => {
            let file = value(simple, 'O', "file").or_else(|| value(simple, 'F', "file"));
            let writes = has_flag(simple, 'o', "create") || program == "pax" && has_flag(simple, 'w', "");
            if writes {
                let file = file.or_else(|| value(simple, 'f', "").filter(|_| program == "pax"));
                if let Some(file) = file {
                    write_target(&file, ctx, cwd, out);
                }
            } else if has_flag(simple, 'p', "pass-through") {
                if let Some(dir) = operands(simple).last() {
                    write_target(dir, ctx, cwd, out);
                }
            } else if has_flag(simple, 'i', "extract") || program == "pax" && has_flag(simple, 'r', "") {
                write_target(&word("."), ctx, cwd, out);
            }
        }
        "ditto" => {
            if let Some((dest, _)) = operands(simple).split_last() {
                write_target(dest, ctx, cwd, out);
            }
        }
        // Without `-o`, `gpg -c k` writes `k.gpg`.
        "gpg" | "gpg2"
            if value(simple, 'o', "output").is_none()
                && (has_flag(simple, 'c', "symmetric") || has_flag(simple, 'e', "encrypt")) =>
        {
            let suffix = if has_flag(simple, 'a', "armor") { "asc" } else { "gpg" };
            if let Some(file) = operands(simple).last().filter(|w| !w.dynamic && !w.glob) {
                write_target(&word(format!("{}.{suffix}", file.text)), ctx, cwd, out);
            }
        }
        _ => {
            if let Some(&(name, suffix, restores, removes)) = COMPRESSORS.iter().find(|c| c.0 == program) {
                let restores = restores || has_flag(simple, 'd', "decompress") || has_flag(simple, 'd', "uncompress");
                compressed(name, suffix, restores, removes, simple, ctx, cwd, out);
            }
        }
    }
}

/// `tar`: extraction writes into `-C DIR` (or the working directory), creation writes the
/// archive `-f` names, of members found in the last `-C DIR` before each.
fn tar(simple: &Simple, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis, facts: &mut Facts) {
    // `tar czfC out.tgz dir member`: each letter takes the next word in turn.
    let first = simple.argv.get(1).map(|w| w.text.as_str()).unwrap_or_default();
    let bundle = if !first.is_empty() && first.chars().all(|c| c.is_ascii_alphabetic()) {
        first
    } else {
        ""
    };
    let taking: Vec<char> = bundle.chars().filter(|c| TAR_VALUES.contains(*c)).collect();
    let bundled = |letter: char| {
        let at = taking.iter().position(|c| *c == letter)?;
        simple.argv.get(2 + at).cloned()
    };
    let mode = |m: char, long: &str| has_flag(simple, m, long) || bundle.contains(m);
    if mode('x', "extract") || mode('x', "get") {
        let dir = bundled('C')
            .or_else(|| value(simple, 'C', "directory"))
            .unwrap_or_else(|| word("."));
        write_target(&dir, ctx, cwd, out);
    }
    if !(mode('c', "create") || mode('r', "append") || mode('u', "update")) {
        return;
    }
    if let Some(file) = bundled('f').or_else(|| value(simple, 'f', "file")) {
        write_target(&file, ctx, cwd, out);
    }
    let mut dir = cwd.to_path_buf();
    let enter = |dir: &mut std::path::PathBuf, to: &Word| {
        // One known only at run time is a source of its own, as any such word is.
        if let Some(to) = words::known(to, ctx, dir) {
            *dir = resolve(&to.text, dir, ctx.home.as_deref()).canonical;
        }
    };
    if let Some(to) = bundled('C') {
        enter(&mut dir, &to);
    }
    let start = if bundle.is_empty() { 1 } else { 2 + taking.len() };
    let mut members = simple.argv.iter().skip(start);
    while let Some(member) = members.next() {
        let text = member.text.as_str();
        let joined = text.strip_prefix("--directory=").or_else(|| text.strip_prefix("-C"));
        if text == "-C" || text == "--directory" || joined == Some("") {
            if let Some(to) = members.next() {
                enter(&mut dir, to);
            }
        } else if let Some(to) = joined {
            let to = Word {
                text: to.into(),
                ..member.clone()
            };
            enter(&mut dir, &to);
        } else if dir != cwd
            && !member.dynamic
            && let Some(source) = sensitive_read(member, ctx, &dir, out)
        {
            facts.sources.push(source);
        }
    }
}

/// `zip [options] ARCHIVE FILE…`, which adds `.zip` to a name without a suffix.
fn zip(simple: &Simple, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis) {
    let mut words = simple.argv.iter().skip(1);
    let mut archive = None;
    while let Some(w) = words.next() {
        match w.text.as_str() {
            "-P" | "--password" | "-b" | "--temp-path" | "-t" | "-tt" | "-n" | "--suffixes" | "-O" | "--out"
            | "--output-file" => {
                words.next();
            }
            t if t.starts_with('-') && t.len() > 1 => {}
            _ => {
                archive = Some(w);
                break;
            }
        }
    }
    let output = option_value(simple, Some("O"), "out")
        .or_else(|| option_value(simple, None, "output-file"))
        .cloned()
        .or_else(|| option_joined(simple, None, "out"))
        .or_else(|| option_joined(simple, None, "output-file"));
    if let Some(file) = output.as_ref().or(archive) {
        write_target(&named(file, "zip"), ctx, cwd, out);
    }
    if has_flag(simple, 'm', "move") {
        for w in words {
            replaced(w, ctx, cwd, out);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn compressed(
    program: &str,
    suffix: &str,
    restores: bool,
    removes: bool,
    simple: &Simple,
    ctx: &Context<'_>,
    cwd: &Path,
    out: &mut Analysis,
) {
    let to_stdout = has_flag(simple, 'c', "stdout") || has_flag(simple, 'c', "to-stdout");
    if to_stdout || has_flag(simple, 't', "test") || has_flag(simple, 'l', "list") {
        return;
    }
    let mut files = operands(simple);
    let mut output = None;
    if matches!(program, "zstd" | "unzstd" | "brotli") {
        output = option_value(simple, Some("o"), "output").cloned();
        files.retain(|w| output.as_ref().is_none_or(|o| o.text != w.text));
        output = output.or_else(|| option_joined(simple, None, "output"));
    } else if program == "lz4" && files.len() == 2 {
        output = files.pop().cloned();
    }
    let removes = if removes {
        !has_flag(simple, 'k', "keep")
    } else {
        has_flag(simple, '\0', "rm") || program == "brotli" && has_flag(simple, 'j', "")
    };
    if let Some(output) = &output {
        write_target(output, ctx, cwd, out);
    }
    for file in files {
        if removes {
            replaced(file, ctx, cwd, out);
        }
        // A pattern or a run-time name is written beside itself: not a new place.
        if output.is_some() || file.dynamic || file.glob || file.text == "-" {
            continue;
        }
        let text = if has_flag(simple, 'r', "recursive") {
            file.text.clone()
        } else if restores {
            let end = format!(".{suffix}");
            file.text.strip_suffix(&end).unwrap_or(&file.text).to_string()
        } else {
            format!("{}.{suffix}", file.text)
        };
        write_target(&Word { text, ..file.clone() }, ctx, cwd, out);
    }
}

/// A file its program removes once it is packed: a credential store loses it, as to `mv`.
fn replaced(file: &Word, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis) {
    let Some(file) = words::known(file, ctx, cwd) else {
        return;
    };
    let path = resolve(&file.text, cwd, ctx.home.as_deref());
    if ctx.catalog.guards(&path.canonical, file.glob) || ctx.catalog.guards(&path.lexical, file.glob) {
        out.op(OpKind::WriteProtected, Some(display(&path)), Evidence::Declared);
    }
}
