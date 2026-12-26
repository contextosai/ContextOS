//! Programs that only run the command they are given (`nohup`, `timeout`, `sudo`,
//! `xargs`, `strace` …), and program words that hold a whole command line.

use std::path::{Path, PathBuf};

use super::{Analysis, Context, Facts, interp::run_script, words};
use crate::observation::{Evidence, OpKind};
use crate::paths::resolve;
use crate::shell::{Simple, Word};

/// Programs that only run the command they are given.
const WRAPPERS: &[&str] = &[
    "env",
    "nohup",
    "nice",
    "ionice",
    "time",
    "timeout",
    "command",
    "builtin",
    "exec",
    "stdbuf",
    "caffeinate",
    "unbuffer",
    "chronic",
    "setsid",
    "sudo",
    "doas",
    "xargs",
    "watch",
    "gtimeout",
    "busybox",
    "strace",
    "ltrace",
    "valgrind",
    "torsocks",
    "proxychains",
    "proxychains4",
    "taskset",
    "chrt",
    "arch",
    "setarch",
    "xcrun",
    "chroot",
    "unshare",
    "systemd-run",
    "fakeroot",
    "prlimit",
    "sshpass",
    "entr",
];

/// Options of wrappers that take a value.
fn option_takes_value(program: &str, option: &str) -> bool {
    match program {
        "taskset" => option == "-p",
        "xcrun" => matches!(option, "--sdk" | "-sdk" | "--toolchain" | "-toolchain"),
        "systemd-run" => matches!(
            option,
            "-p" | "-u" | "-t" | "-H" | "-M" | "--unit" | "--property" | "--slice"
        ),
        "sshpass" => matches!(option, "-p" | "-f" | "-d" | "-P"),
        "arch" => matches!(option, "-arch" | "-e" | "-d"),
        "sudo" => matches!(option, "-u" | "-g" | "-C" | "-h" | "-p" | "-U" | "-r" | "-t" | "-D"),
        "env" => matches!(option, "-u" | "-C" | "-S"),
        "nice" => option == "-n",
        "ionice" => matches!(option, "-c" | "-n" | "-p"),
        "timeout" | "gtimeout" => matches!(option, "-s" | "-k"),
        "xargs" => matches!(option, "-I" | "-n" | "-P" | "-L" | "-d" | "-E" | "-s" | "-a"),
        "stdbuf" => matches!(option, "-i" | "-o" | "-e"),
        "watch" => matches!(option, "-n" | "--interval"),
        "strace" => matches!(
            option,
            "-e" | "-o" | "-p" | "-s" | "-a" | "-b" | "-E" | "-I" | "-O" | "-P" | "-S" | "-u" | "-X" | "-U"
        ),
        "ltrace" => matches!(
            option,
            "-e" | "-o" | "-p" | "-s" | "-a" | "-A" | "-D" | "-F" | "-l" | "-n" | "-u" | "-w" | "-x"
        ),
        "torsocks" => matches!(option, "-u" | "-p" | "-a" | "-P"),
        "proxychains" | "proxychains4" => option == "-f",
        _ => false,
    }
}

/// The command a wrapper runs and the directory it runs in when the wrapper changes it
/// (`env -C`, `sudo -D`), with what wrapping it means.
pub(super) fn unwrap(
    simple: &Simple,
    ctx: &Context<'_>,
    cwd: &Path,
    out: &mut Analysis,
) -> Option<(Simple, Option<PathBuf>)> {
    let program = simple.program()?;
    if !WRAPPERS.contains(&program) {
        return None;
    }
    if matches!(program, "sudo" | "doas") {
        out.op(OpKind::PrivilegeEscalation, None, Evidence::Declared);
    }
    let mut inner = Simple {
        env: simple.env.clone(),
        redirects: simple.redirects.clone(),
        heredoc: simple.heredoc.clone(),
        ..Simple::default()
    };
    let mut rest = simple.argv.iter().skip(1).peekable();
    let mut skip_positional = usize::from(matches!(
        program,
        "timeout" | "gtimeout" | "taskset" | "chrt" | "chroot"
    ));
    let mut dir = None;
    let moved = |word: &Word| {
        words::known(word, ctx, cwd).map_or_else(
            || PathBuf::from(words::UNKNOWN_CWD),
            |w| resolve(&w.text, cwd, ctx.home.as_deref()).lexical,
        )
    };
    let mut replace: Option<String> = None;
    let mut exec = false;
    while let Some(word) = rest.peek().copied() {
        let t = word.text.as_str();
        if t == "--" {
            rest.next();
            break;
        }
        if program == "env" && (t.starts_with("-S") || t.starts_with("--split-string")) {
            // Its string is the command; see `runs`.
            return None;
        }
        if t.starts_with('-') && t.len() > 1 {
            rest.next();
            if program == "xargs" {
                replace = replace.or_else(|| xargs_replace(t, rest.peek().map(|w| w.text.as_str())));
            }
            exec |= program == "watch" && matches!(t, "-x" | "--exec");
            let chdir = matches!((program, t), ("env", "-C") | ("sudo", "-D")) || t == "--chdir";
            if let Some(inline) = t.strip_prefix("--chdir=") {
                dir = Some(moved(&Word {
                    text: inline.into(),
                    ..word.clone()
                }));
            } else if chdir || option_takes_value(program, t) {
                let value = rest.next();
                if chdir {
                    dir = value.map(moved);
                }
            }
            continue;
        }
        if program == "env" && t.contains('=') {
            if let Some((k, v)) = t.split_once('=') {
                inner.env.push((
                    k.to_string(),
                    Word {
                        text: v.into(),
                        ..word.clone()
                    },
                ));
            }
            rest.next();
            continue;
        }
        if skip_positional > 0 {
            skip_positional -= 1;
            rest.next();
            continue;
        }
        break;
    }
    inner.argv = rest.cloned().collect();
    if program == "watch" && !exec && !inner.argv.is_empty() {
        // `watch` joins its arguments and runs them with `sh -c`.
        inner.argv = vec![literal("sh"), literal("-c"), joined(&inner.argv)];
    }
    if program == "xargs" {
        xargs(&mut inner, replace.as_deref());
    }
    if program == "env" && inner.argv.is_empty() {
        return None;
    }
    Some((inner, dir))
}

/// The replacement string of `xargs -I R`, `-IR`, `-i[R]`, `--replace[=R]`.
fn xargs_replace(option: &str, next: Option<&str>) -> Option<String> {
    match option {
        "-I" => next.map(String::from),
        "-i" | "--replace" => Some("{}".into()),
        _ => option
            .strip_prefix("--replace=")
            .or_else(|| option.strip_prefix("-I"))
            .or_else(|| option.strip_prefix("-i"))
            .map(String::from),
    }
}

/// The command `xargs` runs: its arguments arrive on standard input, and with a
/// replacement string they become part of the words that hold it, which are then
/// known only at run time (`xargs -I{} sh -c '{}'`).
fn xargs(inner: &mut Simple, replace: Option<&str>) {
    if inner.argv.is_empty() {
        inner.argv.push(literal("echo"));
    }
    match replace.filter(|r| !r.is_empty()) {
        Some(r) => {
            for word in &mut inner.argv {
                if word.text.contains(r) {
                    word.dynamic = true;
                }
            }
        }
        None => inner.argv.push(Word {
            text: "<stdin>".into(),
            dynamic: true,
            ..Word::default()
        }),
    }
}

fn literal(text: &str) -> Word {
    Word {
        text: text.into(),
        ..Word::default()
    }
}

/// Words joined with spaces, as `watch` and `parallel` join them for the shell.
pub(super) fn joined(words: &[Word]) -> Word {
    Word {
        text: words.iter().map(|w| w.text.as_str()).collect::<Vec<_>>().join(" "),
        dynamic: words.iter().any(|w| w.dynamic),
        quoted: true,
        glob: false,
    }
}

/// A program word that holds a whole command line (`nohup 'rm -rf ~/'`): shell
/// syntax, or words separated by spaces that name no file. A shell given it as a
/// program fails to find it, but `sudo -s`, `watch` and shells that run their
/// arguments read it as a command, so it is read as one.
pub(super) fn holds_command(word: &Word, ctx: &Context<'_>, cwd: &Path) -> bool {
    let t = word.text.as_str();
    if word.dynamic || !t.contains(char::is_whitespace) && !t.contains(['|', ';', '&', '<', '>', '(', ')', '`', '$']) {
        return false;
    }
    !resolve(t, cwd, ctx.home.as_deref()).canonical.exists()
}

/// Reads a program word that holds a command line, with the arguments after it.
pub(super) fn command_word(simple: &Simple, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis, depth: usize) -> Facts {
    let mut text = simple.argv[0].text.clone();
    for word in &simple.argv[1..] {
        text.push_str(" '");
        text.push_str(&word.text.replace('\'', "'\\''"));
        text.push('\'');
    }
    out.unresolved(format!(
        "`{}` is a whole command given as one word; read as a command line",
        simple.argv[0].text
    ));
    let mut facts = Facts::default();
    run_script(&text, ctx, cwd, out, depth, &mut facts);
    facts
}
