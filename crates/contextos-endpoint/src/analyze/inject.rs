//! Commands named where a program looks them up rather than on its command line:
//! environment variables (`GIT_PAGER`, `EDITOR`, `GIT_SSH_COMMAND`, `LESSOPEN` …),
//! libraries a loader injects (`LD_PRELOAD`), files a shell sources (`BASH_ENV`),
//! Git configuration given with `git -c` or `GIT_CONFIG_KEY_n`, and Git's transport
//! programs (`--upload-pack`, `--receive-pack`). A literal command is read like the
//! command line; one known only at run time is dynamic code.

use std::path::Path;

use super::runs::command;
use super::stdin::opaque_file;
use super::{Analysis, Context, Facts};
use crate::observation::{Evidence, OpKind};
use crate::shell::{Simple, Word};

/// Variables whose value a program runs as a shell command or program.
const COMMAND_VARS: &[&str] = &[
    "GIT_PAGER",
    "PAGER",
    "MANPAGER",
    "SYSTEMD_PAGER",
    "GIT_EDITOR",
    "GIT_SEQUENCE_EDITOR",
    "EDITOR",
    "VISUAL",
    "FCEDIT",
    "GIT_SSH_COMMAND",
    "GIT_SSH",
    "GIT_EXTERNAL_DIFF",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
    "SUDO_ASKPASS",
    "GIT_PROXY_COMMAND",
    "RSYNC_RSH",
    "CVS_RSH",
    "BROWSER",
    "PROMPT_COMMAND",
    "LESSOPEN",
    "LESSCLOSE",
];

/// Variables naming a library the dynamic loader injects into every program.
const LIBRARY_VARS: &[&str] = &["LD_PRELOAD", "LD_AUDIT", "DYLD_INSERT_LIBRARIES"];

/// Variables naming a file a shell sources before its script.
const SCRIPT_VARS: &[&str] = &["BASH_ENV", "ENV"];

/// The assignments of a command, and those made by `export`, `declare`, `typeset`,
/// `readonly` and `local`, judged for the commands they name.
pub(super) fn environment(simple: &Simple, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis, depth: usize) {
    let mut assigned: Vec<(String, Word)> = simple.env.clone();
    if matches!(
        simple.program(),
        Some("export" | "declare" | "typeset" | "readonly" | "local")
    ) {
        for word in simple.argv.iter().skip(1) {
            if let Some((name, value)) = word.text.split_once('=') {
                assigned.push((
                    name.to_string(),
                    Word {
                        text: value.into(),
                        ..word.clone()
                    },
                ));
            }
        }
    }
    for (name, value) in &assigned {
        if skips_hooks(name, &value.text) {
            // `HUSKY=0 git commit`, or `export HUSKY=0` before it: the hook managers'
            // own switch does what `--no-verify` does.
            out.op(
                OpKind::GitSkipHooks,
                Some(format!("{name}={}", value.text)),
                Evidence::Declared,
            );
        }
        variable(name, value, &assigned, ctx, cwd, out, depth);
    }
}

/// Variables git hook managers read to skip their hooks, and the values that do:
/// husky (`HUSKY=0`, and `HUSKY_SKIP_HOOKS` before v5), simple-git-hooks and
/// lefthook.
pub(super) const HOOK_SWITCHES: [&str; 4] = ["HUSKY", "HUSKY_SKIP_HOOKS", "SKIP_SIMPLE_GIT_HOOKS", "LEFTHOOK"];

pub(super) fn skips_hooks(name: &str, value: &str) -> bool {
    let v = value.trim().to_ascii_lowercase();
    match name {
        "HUSKY" | "LEFTHOOK" => matches!(v.as_str(), "0" | "false" | "off"),
        "HUSKY_SKIP_HOOKS" | "SKIP_SIMPLE_GIT_HOOKS" => matches!(v.as_str(), "1" | "true" | "yes" | "on"),
        _ => false,
    }
}

fn variable(
    name: &str,
    value: &Word,
    all: &[(String, Word)],
    ctx: &Context<'_>,
    cwd: &Path,
    out: &mut Analysis,
    depth: usize,
) {
    if value.text.is_empty() && !value.dynamic {
        return;
    }
    let mut facts = Facts::default();
    if COMMAND_VARS.contains(&name) {
        let text = if name.starts_with("LESS") {
            value.text.trim_start_matches('|')
        } else {
            value.text.as_str()
        };
        let word = Word {
            text: text.into(),
            ..value.clone()
        };
        command(name, &word, ctx, cwd, out, depth, &mut facts);
    } else if LIBRARY_VARS.contains(&name) {
        out.op(
            OpKind::DynamicCode,
            Some(format!("{name}={}", value.text)),
            Evidence::Unresolved,
        );
        out.unresolved(format!(
            "`{name}` loads a library into the programs this command starts"
        ));
    } else if SCRIPT_VARS.contains(&name) {
        opaque_file(value, ctx, cwd, out);
    } else if loads_code(name, &value.text) || value.dynamic && matches!(name, "NODE_OPTIONS" | "PERL5OPT" | "RUBYOPT")
    {
        out.op(
            OpKind::DynamicCode,
            Some(format!("{name}={}", value.text)),
            Evidence::Unresolved,
        );
        out.unresolved(format!("`{name}` makes the interpreter load code before the program"));
    } else if name == "GIT_CONFIG_PARAMETERS" {
        out.op(OpKind::DynamicCode, Some(name.into()), Evidence::Unresolved);
        out.unresolved("`GIT_CONFIG_PARAMETERS` sets Git configuration that may name commands");
    } else if let Some(n) = name.strip_prefix("GIT_CONFIG_KEY_") {
        let paired = all.iter().rev().find(|(k, _)| k == &format!("GIT_CONFIG_VALUE_{n}"));
        if let Some((_, v)) = paired {
            let setting = Word {
                text: format!("{}={}", value.text, v.text),
                dynamic: value.dynamic || v.dynamic,
                ..v.clone()
            };
            git_config(&setting, ctx, cwd, out, depth);
        }
    }
}

/// `NODE_OPTIONS=--require …`, `PERL5OPT=-M…`, `RUBYOPT=-r…`.
fn loads_code(name: &str, value: &str) -> bool {
    match name {
        "NODE_OPTIONS" => ["-r", "--require", "--import", "--loader", "--experimental-loader"]
            .iter()
            .any(|f| {
                value
                    .split_whitespace()
                    .any(|w| w == *f || w.starts_with(&format!("{f}=")))
            }),
        "PERL5OPT" => !value.trim().is_empty(),
        "RUBYOPT" => value.split_whitespace().any(|w| w.starts_with("-r")),
        _ => false,
    }
}

/// What a Git configuration value names, by its key.
enum Setting {
    /// A shell command or program.
    Command,
    /// A command unless the value is a boolean (`pager.log=false`).
    CommandOrBool,
    /// `!command`, else a Git command line (`alias.*`).
    Alias,
    /// `!command` or a program path, else a `git-credential-*` helper.
    Helper,
    HooksPath,
    Other,
}

fn setting(key: &str) -> Setting {
    let key = key.to_ascii_lowercase();
    let parts: Vec<&str> = key.split('.').collect();
    let (first, last) = (parts[0], *parts.last().unwrap_or(&""));
    match (first, last, parts.len()) {
        ("core", "hookspath", 2) => Setting::HooksPath,
        ("core", "pager" | "editor" | "sshcommand" | "askpass" | "gitproxy", 2)
        | ("sequence", "editor", 2)
        | ("diff", "external", 2)
        | ("gpg", "program", _)
        | ("uploadpack", "packobjectshook", 2)
        | ("remote", "uploadpack" | "receivepack", 3)
        | ("diff", "command" | "textconv", 3)
        | ("merge", "driver", 3)
        | ("filter", "clean" | "smudge" | "process", 3)
        | ("mergetool" | "difftool" | "browser", "cmd", 3) => Setting::Command,
        ("core", "fsmonitor", 2) | ("pager", _, 2) => Setting::CommandOrBool,
        ("alias", _, 2) => Setting::Alias,
        ("credential", "helper", _) => Setting::Helper,
        _ => Setting::Other,
    }
}

/// Whether setting `key` to `value` makes later Git commands run a program, or read
/// configuration from another file. A plain program name (`vim`, `osxkeychain`) is an
/// ordinary preference.
fn persists_command(key: &str, value: &Word) -> bool {
    let text = value.text.as_str();
    let plain = !value.dynamic
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    match setting(key) {
        Setting::Command | Setting::CommandOrBool | Setting::Helper => !plain,
        Setting::Alias => text.starts_with('!') || value.dynamic,
        Setting::HooksPath => false,
        Setting::Other => {
            let key = key.to_ascii_lowercase();
            key == "include.path" || key.starts_with("includeif.")
        }
    }
}

/// `git config KEY VALUE`, which later Git commands obey.
pub(super) fn stored_config(rest: &[&Word], ctx: &Context<'_>, cwd: &Path, out: &mut Analysis, depth: usize) {
    let words: Vec<&Word> = rest.iter().copied().filter(|w| !w.text.starts_with("--")).collect();
    let Some(at) = words.iter().position(|w| w.text.contains('.') && !w.text.contains('/')) else {
        return;
    };
    let (key, Some(value)) = (words[at], words.get(at + 1)) else {
        return;
    };
    if persists_command(&key.text, value) {
        out.op(
            OpKind::WriteProtected,
            Some(format!("git config {}", key.text)),
            Evidence::Declared,
        );
        let word = Word {
            text: format!("{}={}", key.text, value.text),
            ..(*value).clone()
        };
        git_config(&word, ctx, cwd, out, depth);
    }
}

/// `git -c key=value`: a value that names a command is read as one.
pub(super) fn git_config(setting_word: &Word, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis, depth: usize) {
    let Some((key, value)) = setting_word.text.split_once('=') else {
        return;
    };
    let value_word = Word {
        text: value.into(),
        ..setting_word.clone()
    };
    let program = format!("git -c {key}");
    let mut facts = Facts::default();
    let mut run = |text: &str, out: &mut Analysis| {
        let word = Word {
            text: text.into(),
            ..value_word.clone()
        };
        command(&program, &word, ctx, cwd, out, depth, &mut facts);
    };
    match setting(key) {
        Setting::HooksPath => out.op(
            OpKind::GitSkipHooks,
            Some(setting_word.text.clone()),
            Evidence::Declared,
        ),
        Setting::Command => run(value, out),
        Setting::CommandOrBool => {
            let boolean = matches!(
                value.to_ascii_lowercase().as_str(),
                "" | "true" | "false" | "yes" | "no" | "on" | "off" | "1" | "0"
            );
            if !boolean || value_word.dynamic {
                run(value, out);
            }
        }
        Setting::Alias => match value.strip_prefix('!') {
            Some(shell) => run(shell, out),
            None => run(&format!("git {value}"), out),
        },
        Setting::Helper => match value.strip_prefix('!') {
            Some(shell) => run(shell, out),
            None if value.contains('/') || value_word.dynamic => run(value, out),
            None => {}
        },
        Setting::Other => {}
    }
}

/// `--upload-pack`, `-u` (`clone`, `ls-remote`), `--receive-pack` and `--exec`
/// (`push`, `archive`): the program Git starts for the transport.
pub(super) fn git_transport(
    sub: &str,
    rest: &[&Word],
    ctx: &Context<'_>,
    cwd: &Path,
    out: &mut Analysis,
    depth: usize,
) {
    let longs: &[&str] = match sub {
        "fetch" | "pull" | "clone" | "ls-remote" => &["--upload-pack"],
        "push" | "send-pack" => &["--receive-pack", "--exec"],
        "archive" => &["--exec"],
        _ => return,
    };
    let short = matches!(sub, "clone" | "ls-remote").then_some("-u");
    let mut facts = Facts::default();
    for (i, word) in rest.iter().enumerate() {
        let t = word.text.as_str();
        let value = if longs.contains(&t) || short == Some(t) {
            rest.get(i + 1).map(|w| (*w).clone())
        } else {
            longs.iter().find_map(|l| {
                t.strip_prefix(&format!("{l}=")).map(|v| Word {
                    text: v.into(),
                    ..(*word).clone()
                })
            })
        };
        if let Some(value) = value {
            command(&format!("git {sub} {t}"), &value, ctx, cwd, out, depth, &mut facts);
        }
    }
}
