//! Commands inside the arguments of programs with no analysis of their own
//! (`uv run sh -c …`, `aws-vault exec p -- curl …`, `tmux new 'cmd'`), read like the
//! command line, and `trap`, whose text runs later.

use std::path::Path;

use super::runs::{command, valued};
use super::{Analysis, Context, Facts, is_shell, simple_into};
use crate::shell::{Simple, Word, operands};

/// Programs that start a command wherever they stand in another's arguments.
const STARTS: &[&str] = &[
    "rm",
    "curl",
    "wget",
    "nc",
    "ncat",
    "netcat",
    "socat",
    "python",
    "python3",
    "node",
    "perl",
    "ruby",
    "sudo",
    "doas",
    "dd",
    "ssh",
    "scp",
    "rsync",
    "kubectl",
    "terraform",
    "tofu",
    "aws",
    "gcloud",
    "gh",
    "git",
    "find",
    "tee",
    "cp",
    "mv",
    "chmod",
    "chown",
    "shred",
    "env",
    "xargs",
    "eval",
    "docker",
    "helm",
    "psql",
    "crontab",
    "launchctl",
    "systemctl",
    "ctx",
];
/// Programs whose arguments name programs without starting them.
const NAMES_ONLY: &[&str] = &[
    "brew", "apt", "apt-get", "dnf", "yum", "apk", "pacman", "port", "snap", "nix-env", "man", "which", "type", "tldr",
    "whatis", "whereis", "hash", "echo", "printf", "grep", "egrep", "fgrep", "rg", "ag", "ack", "for", "select",
    "case", "test", "[", "[[", "export", "local", "declare", "typeset", "readonly", "set", "unset", "alias", "unalias",
    "read", "pgrep", "pkill", "killall", "pidof", "ls", "cat", "touch", "mkdir", "cp", "mv", "ln", "rm", "find",
    "chmod", "chown", "chgrp", "tee", "kill", "sort", "head", "tail", "wc", "diff", "jq", "yq", "sed", "awk", "asdf",
    "pipx", "script", "flock", "at", "batch", "parallel", "gdb", "vim", "vi", "nvim", "ex", "trap", "dirname",
    "basename", "pytest", "jj", "hg", "svn", "ctags", "say", "logger", "help", "info", "apropos", "gem", "pip", "pip3",
    "stat", "file", "code", "open", "less", "more",
];

/// Reads the first command in `simple`'s arguments; `None` when there is none.
pub(super) fn arguments(
    program: &str,
    simple: &Simple,
    ctx: &Context<'_>,
    cwd: &Path,
    out: &mut Analysis,
    depth: usize,
) -> Option<Facts> {
    if NAMES_ONLY.contains(&program) {
        return None;
    }
    let args = &simple.argv;
    let at = (1..args.len().saturating_sub(1)).find(|&i| {
        let word = &args[i];
        let name = word.text.rsplit('/').next().unwrap_or_default();
        !word.dynamic && (is_shell(name) || STARTS.contains(&name))
    })?;
    let inner = Simple {
        argv: args[at..].to_vec(),
        ..simple.clone()
    };
    Some(simple_into(&inner, ctx, cwd, out, depth + 1))
}

/// Commands given as text: `tmux new 'cmd'`, `npx -c 'cmd'`, `trap 'cmd' EXIT`.
pub(super) fn text(
    program: &str,
    simple: &Simple,
    ctx: &Context<'_>,
    cwd: &Path,
    out: &mut Analysis,
    depth: usize,
    facts: &mut Facts,
) {
    let spaced = |w: &&Word| w.text.contains(char::is_whitespace);
    let ops = operands(simple);
    let texts: Vec<Word> = match program {
        "trap" => {
            let first = ops
                .first()
                .filter(|w| !matches!(w.text.as_str(), "" | "-") && ops.len() > 1);
            first.map(|w| (*w).clone()).into_iter().collect()
        }
        "tmux" | "screen" | "zellij" | "hyperfine" | "watchexec" | "concurrently" | "entr" | "nodemon" => {
            ops.into_iter().filter(spaced).cloned().collect()
        }
        "npx" | "npm" | "pnpm" | "pnpx" | "bunx" => valued(simple, Some("c"), "call"),
        "nix-shell" => valued(simple, None, "run"),
        "nix" => valued(simple, Some("c"), "command"),
        "less" | "more" | "man" => simple
            .argv
            .iter()
            .filter_map(|w| {
                let text = w.text.strip_prefix('+')?.trim_start_matches('+').strip_prefix('!')?;
                Some(Word {
                    text: text.into(),
                    ..w.clone()
                })
            })
            .collect(),
        // AppleScript: `do shell script "cmd"`.
        "osascript" => simple
            .argv
            .iter()
            .skip(1)
            .flat_map(|w| {
                w.text.split("do shell script").skip(1).map(|rest| {
                    let literal = rest.trim_start().strip_prefix('"').and_then(|r| r.split('"').next());
                    Word {
                        text: literal.unwrap_or(rest).into(),
                        dynamic: w.dynamic || literal.is_none(),
                        ..w.clone()
                    }
                })
            })
            .collect(),
        "expect" => valued(simple, Some("c"), "")
            .iter()
            .flat_map(|w| {
                w.text
                    .split([';', '\n'])
                    .filter_map(|part| {
                        let part = part.trim();
                        let rest = part
                            .strip_prefix("spawn ")
                            .or_else(|| part.strip_prefix("exec "))
                            .or_else(|| part.strip_prefix("system "))?;
                        Some(Word {
                            text: rest.into(),
                            ..w.clone()
                        })
                    })
                    .collect::<Vec<_>>()
            })
            .collect(),
        _ => Vec::new(),
    };
    for word in &texts {
        command(program, word, ctx, cwd, out, depth, facts);
    }
}
