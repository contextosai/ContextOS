//! Files written by programs whose own analysis does not cover it: options that name an
//! output file, and any mention of a protected file by a program not known to only
//! read.

use std::path::Path;

use super::{Analysis, Context, display, write_target};
use crate::observation::{Evidence, OpKind};
use crate::paths::resolve;
use crate::shell::{Simple, Word, operands, option_joined, option_value};

/// Programs that read or list what they are given, and those analysed elsewhere.
const READERS: &[&str] = &[
    "cat",
    "bat",
    "less",
    "more",
    "most",
    "head",
    "tail",
    "grep",
    "egrep",
    "fgrep",
    "rg",
    "ag",
    "ack",
    "wc",
    "diff",
    "cmp",
    "comm",
    "ls",
    "eza",
    "exa",
    "tree",
    "stat",
    "file",
    "jq",
    "yq",
    "awk",
    "gawk",
    "mawk",
    "nawk",
    "sed",
    "gsed",
    "sort",
    "uniq",
    "cut",
    "tr",
    "nl",
    "tac",
    "rev",
    "od",
    "hexdump",
    "strings",
    "md5",
    "md5sum",
    "shasum",
    "sha1sum",
    "sha256sum",
    "cksum",
    "test",
    "[",
    "[[",
    "echo",
    "printf",
    "du",
    "df",
    "realpath",
    "readlink",
    "basename",
    "dirname",
    "column",
    "fold",
    "paste",
    "join",
    "shellcheck",
    "find",
    "fd",
    "which",
    "type",
    "man",
    "for",
    "select",
    "case",
    "export",
    "local",
    "declare",
    "typeset",
    "readonly",
    "set",
    "unset",
    "read",
    "true",
    "false",
    ":",
    "exit",
    "return",
    "cd",
    "pushd",
    "popd",
    "kill",
    "pkill",
    "killall",
    "pgrep",
    "ps",
    "lsof",
    "open",
    "xdg-open",
    "code",
    "cursor",
    "subl",
    "chmod",
    "tar",
    "gtar",
    "bsdtar",
    "zip",
    "ssh-add",
    "ssh-keygen",
    "security",
    "plutil",
    "defaults",
    "date",
    "env",
    "printenv",
    "xattr",
    "mdls",
    "getfacl",
    "visudo",
    "sum",
    "b2sum",
    "chezmoi",
    "stow",
    "direnv",
];

pub(super) fn analyze(program: &str, simple: &Simple, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis) {
    let ops = operands(simple);
    let value = |short: &str, long: &str| {
        option_value(simple, Some(short), long)
            .cloned()
            .or_else(|| option_joined(simple, Some(short), long))
    };
    let written: Vec<Word> = match program {
        "openssl" => value("out", "out").into_iter().collect(),
        "base64" | "gpg" | "gpg2" | "age" | "sops" | "uudecode" | "gcc" | "cc" | "clang" | "rustc" | "ld" => {
            value("o", "output").into_iter().collect()
        }
        "xxd" | "split" | "uniq" => ops.get(1).map(|w| (*w).clone()).into_iter().collect(),
        "script" => ops.first().map(|w| (*w).clone()).into_iter().collect(),
        "mkfifo" | "mknod" | "chflags" | "setfacl" | "sponge" => ops.last().map(|w| (*w).clone()).into_iter().collect(),
        "find" | "gfind" => simple
            .argv
            .windows(2)
            .filter(|w| matches!(w[0].text.as_str(), "-fprint" | "-fprint0" | "-fprintf" | "-fls"))
            .map(|w| w[1].clone())
            .collect(),
        _ => Vec::new(),
    };
    for word in &written {
        write_target(word, ctx, cwd, out);
    }
    if READERS.contains(&program) {
        return;
    }
    for word in simple.argv.iter().skip(1) {
        // `--output=file` names the file after its `=`.
        let text = match word.text.split_once('=') {
            Some((name, value)) if name.starts_with('-') => value,
            _ => &word.text,
        };
        let word = Word {
            text: text.into(),
            ..word.clone()
        };
        let Some(word) = super::words::known(&word, ctx, cwd).filter(|w| !w.glob && w.text.contains(['/', '.'])) else {
            continue;
        };
        if word.text.contains(char::is_whitespace) || word.text.contains("://") {
            continue;
        }
        let path = resolve(&word.text, cwd, ctx.home.as_deref());
        if ctx.catalog.protected(&path.canonical) || ctx.catalog.protected(&path.lexical) {
            out.op(OpKind::WriteProtected, Some(display(&path)), Evidence::Declared);
        }
    }
}
