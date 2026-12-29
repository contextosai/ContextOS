//! Programs that start commands named in their own arguments: `awk` `system()` and
//! pipes, the `sed` `e` command, `vim -c '!…'`, `tar --to-command`, `rsync -e`,
//! `ssh -o ProxyCommand`, `env -S`, `script -c` and `flock`. A literal command is
//! read like the command line; one built at run time is judged as dynamic code. The
//! files `awk` and `sed` write with their own redirections are judged as writes.

use std::path::Path;
use std::sync::OnceLock;

use regex::Regex;

use super::interp::run_script;
use super::stdin::code_file;
use super::{Analysis, Context, Facts, sensitive_read, simple_into, write_target};
use crate::observation::{Evidence, OpKind};
use crate::shell::{Simple, Word, option_clustered, option_joined, option_value};

mod db;
mod launch;
mod sed;

/// Records what `program` runs from its arguments; its other effects are left to the
/// analyzer of the program.
pub(super) fn analyze(
    program: &str,
    simple: &Simple,
    ctx: &Context<'_>,
    cwd: &Path,
    out: &mut Analysis,
    depth: usize,
    facts: &mut Facts,
) {
    match program {
        "awk" | "gawk" | "mawk" | "nawk" | "busybox-awk" => {
            let (mut codes, files) = awk_programs(simple);
            codes.extend(program_files(simple, &files, ctx, cwd, out, facts));
            let mut run = |word: &Word, out: &mut Analysis| command(program, word, ctx, cwd, out, depth, facts);
            for code in codes {
                awk(&code, ctx, cwd, out, &mut run);
            }
            return;
        }
        "sed" | "gsed" => {
            let files = sed_files(simple);
            let mut codes = sed_scripts(simple, !files.is_empty());
            codes.extend(program_files(simple, &files, ctx, cwd, out, facts));
            let mut run = |word: &Word, out: &mut Analysis| command(program, word, ctx, cwd, out, depth, facts);
            for code in codes {
                sed::script(&code, ctx, cwd, out, &mut run);
            }
            return;
        }
        "at" | "batch" => return launch::at(simple, ctx, cwd, out, depth, facts),
        "parallel" => return launch::parallel(simple, ctx, cwd, out, depth, facts),
        "gdb" => return launch::gdb(simple, ctx, cwd, out, depth, facts),
        "make" | "gmake" => return launch::make(simple, ctx, cwd, out, depth, facts),
        "psql" | "mysql" | "mariadb" | "sqlite3" | "redis-cli" => {
            return db::client(program, simple, ctx, cwd, out, depth, facts);
        }
        _ => {}
    }
    let mut run = |word: &Word, out: &mut Analysis| command(program, word, ctx, cwd, out, depth, facts);
    match program {
        "vim" | "vi" | "nvim" | "ex" | "view" | "gvim" | "vimdiff" => vim(simple, ctx, cwd, out, &mut run),
        "tar" | "gtar" | "bsdtar" => {
            for long in [
                "to-command",
                "use-compress-program",
                "rsh-command",
                "info-script",
                "new-volume-script",
            ] {
                let short = match long {
                    "use-compress-program" => Some("I"),
                    "info-script" => Some("F"),
                    _ => None,
                };
                for w in valued(simple, short, long) {
                    run(&w, out);
                }
            }
            // `--checkpoint-action=exec=cmd` and `--checkpoint-action exec=cmd`.
            let args = &simple.argv;
            let actions = args.iter().enumerate().skip(1).filter_map(|(i, w)| {
                if w.text == "--checkpoint-action" {
                    args.get(i + 1).cloned()
                } else {
                    w.text.strip_prefix("--checkpoint-action=").map(|v| with_text(w, v))
                }
            });
            for action in actions {
                if let Some(cmd) = action.text.strip_prefix("exec=") {
                    run(&with_text(&action, cmd), out);
                } else if action.dynamic {
                    run(&action, out);
                }
            }
        }
        "zip" | "rsync" => {
            let (short, long) = if program == "zip" {
                ("TT", "unzip-command")
            } else {
                ("e", "rsh")
            };
            for w in valued(simple, Some(short), long) {
                run(&w, out);
            }
        }
        "ssh" | "scp" | "sftp" => {
            for (i, word) in simple.argv.iter().enumerate().skip(1) {
                let option = if word.text == "-o" {
                    simple.argv.get(i + 1).cloned()
                } else {
                    word.text.strip_prefix("-o").map(|v| with_text(word, v))
                };
                let Some(option) = option else { continue };
                let (key, value) = option.text.split_once(['=', ' ']).unwrap_or((&option.text, ""));
                if matches!(key.to_ascii_lowercase().as_str(), "proxycommand" | "localcommand") {
                    run(&with_text(&option, value.trim()), out);
                }
            }
        }
        // `env -S 'cmd args'` splits its string into the command it runs.
        "env" => {
            if let Some(split) = valued(simple, Some("S"), "split-string").into_iter().next() {
                let rest = after(simple, &split.text);
                run(&with_text(&split, &format!("{} {rest}", split.text)), out);
            }
        }
        "script" => match valued(simple, Some("c"), "command").into_iter().next() {
            Some(cmd) => run(&cmd, out),
            // BSD `script [file [command …]]`.
            None => positional_command(simple, 1, ctx, cwd, out, depth, facts),
        },
        "flock" => match valued(simple, Some("c"), "command").into_iter().next() {
            Some(cmd) => run(&cmd, out),
            None => positional_command(simple, 1, ctx, cwd, out, depth, facts),
        },
        _ => {}
    }
}

/// Reads a command the program runs: literal text as a script, anything else as
/// code known only at run time.
pub(super) fn command(
    program: &str,
    word: &Word,
    ctx: &Context<'_>,
    cwd: &Path,
    out: &mut Analysis,
    depth: usize,
    facts: &mut Facts,
) {
    if word.dynamic {
        out.op(
            OpKind::DynamicCode,
            Some(format!("{program}: {}", word.text)),
            Evidence::Unresolved,
        );
        out.unresolved(format!("`{program}` runs a command built at run time"));
        return;
    }
    let mut inner = Facts::default();
    run_script(&word.text, ctx, cwd, out, depth, &mut inner);
    // `print | "sh"`: a shell or interpreter running the program's own output.
    if inner.executes_stdin {
        out.op(
            OpKind::DynamicCode,
            Some(format!("{program}: {}", word.text)),
            Evidence::Unresolved,
        );
        out.unresolved(format!("`{program}` feeds its output to `{}` as code", word.text));
    }
    facts.sources.extend(inner.sources);
    facts.sinks.extend(inner.sinks);
}

fn with_text(word: &Word, text: &str) -> Word {
    Word {
        text: text.into(),
        ..word.clone()
    }
}

/// Every value given to `--long VALUE`, `--long=VALUE`, `-S VALUE`, `-SVALUE`, or
/// a one-letter `-S` behind other flags (`-qec VALUE`).
pub(super) fn valued(simple: &Simple, short: Option<&str>, long: &str) -> Vec<Word> {
    let clustered = short
        .filter(|s| s.chars().count() == 1)
        .and_then(|s| option_clustered(simple, s.chars().next()?));
    let mut values: Vec<Word> = option_value(simple, short, long)
        .cloned()
        .into_iter()
        .chain(option_joined(simple, short, long))
        .collect();
    values.extend(clustered.filter(|w| !values.contains(w)));
    values
}

/// The words after the one whose text is `value`, shell-quoted, for `env -S`.
fn after(simple: &Simple, value: &str) -> String {
    let words: Vec<String> = simple
        .argv
        .iter()
        .skip_while(|w| !w.text.ends_with(value))
        .skip(1)
        .map(|w| format!("'{}'", w.text.replace('\'', "'\\''")))
        .collect();
    words.join(" ")
}

/// `script file cmd …`, `flock file cmd …`: the command after `skip` operands.
fn positional_command(
    simple: &Simple,
    skip: usize,
    ctx: &Context<'_>,
    cwd: &Path,
    out: &mut Analysis,
    depth: usize,
    facts: &mut Facts,
) {
    let mut operands = simple.argv.iter().skip(1).skip_while(|w| w.text.starts_with('-'));
    let argv: Vec<Word> = operands.by_ref().skip(skip).cloned().collect();
    if argv.is_empty() {
        return;
    }
    let inner = Simple {
        argv,
        ..Simple::default()
    };
    let inner_facts = simple_into(&inner, ctx, cwd, out, depth + 1);
    facts.sources.extend(inner_facts.sources);
    facts.sinks.extend(inner_facts.sinks);
}

/// The `awk` program texts (`-e`/`--source` values, else the first operand) and
/// the program files (`-f`, `--file`).
fn awk_programs(simple: &Simple) -> (Vec<Word>, Vec<Word>) {
    let mut sources = valued(simple, Some("e"), "source");
    let mut files = Vec::new();
    let args = &simple.argv;
    let mut i = 1;
    while i < args.len() {
        let t = args[i].text.as_str();
        if matches!(
            t,
            "-F" | "-v" | "-e" | "--source" | "-i" | "--include" | "-l" | "--load"
        ) {
            i += 2;
            continue;
        }
        if matches!(t, "-f" | "--file") {
            files.extend(args.get(i + 1).cloned());
            i += 2;
            continue;
        }
        if let Some(file) = t
            .strip_prefix("--file=")
            .or_else(|| t.strip_prefix("-f").filter(|f| !f.is_empty()))
        {
            files.push(with_text(&args[i], file));
            i += 1;
            continue;
        }
        if t == "--" {
            i += 1;
            break;
        }
        if t.starts_with('-') && t.len() > 1 {
            i += 1;
            continue;
        }
        break;
    }
    if sources.is_empty() && files.is_empty() {
        sources.extend(args.get(i).cloned());
    }
    (sources, files)
}

/// The code in each program file: what standard input holds is returned to be
/// read; other files are recorded as opaque.
fn program_files(
    simple: &Simple,
    files: &[Word],
    ctx: &Context<'_>,
    cwd: &Path,
    out: &mut Analysis,
    facts: &mut Facts,
) -> Vec<Word> {
    files
        .iter()
        .filter_map(|file| code_file(simple, file, ctx, cwd, out, facts))
        .collect()
}

struct AwkPatterns {
    system: Regex,
    to_pipe: Regex,
    from_pipe: Regex,
    redirect: Regex,
}

fn awk_patterns() -> &'static AwkPatterns {
    static P: OnceLock<AwkPatterns> = OnceLock::new();
    P.get_or_init(|| AwkPatterns {
        system: Regex::new(r#"\bsystem\s*\(\s*(?:"((?:[^"\\]|\\.)*)"\s*\))?"#).unwrap(),
        to_pipe: Regex::new(r#"\|&?\s*(?:"((?:[^"\\]|\\.)*)")?"#).unwrap(),
        from_pipe: Regex::new(r#""((?:[^"\\]|\\.)*)"\s*\|&?\s*getline"#).unwrap(),
        redirect: Regex::new(r#"\bprintf?\b[^;{}\n]*?[^>]>>?\s*("((?:[^"\\]|\\.)*)"|[^\s;}]+)"#).unwrap(),
    })
}

/// `system("cmd")`, `print | "cmd"`, `"cmd" | getline` and `print > "file"`.
fn awk(code: &Word, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis, run: &mut impl FnMut(&Word, &mut Analysis)) {
    let p = awk_patterns();
    let unescape = |s: &str| s.replace("\\\"", "\"").replace("\\\\", "\\");
    let mut dynamic = false;
    let mut literal = Vec::new();
    for c in p.system.captures_iter(&code.text) {
        match c.get(1) {
            Some(m) => literal.push(unescape(m.as_str())),
            None => dynamic = true,
        }
    }
    let from: Vec<_> = p
        .from_pipe
        .captures_iter(&code.text)
        .map(|c| c.get(0).unwrap().range())
        .collect();
    for c in p.from_pipe.captures_iter(&code.text) {
        literal.push(unescape(&c[1]));
    }
    for c in p.to_pipe.captures_iter(&code.text) {
        let at = c.get(0).unwrap().start();
        if from.iter().any(|r| r.contains(&at)) || code.text[at..].starts_with("||") || code.text[..at].ends_with('|') {
            continue;
        }
        match c.get(1) {
            Some(m) => literal.push(unescape(m.as_str())),
            None => dynamic = true,
        }
    }
    for text in literal {
        run(&with_text(code, &text), out);
    }
    if dynamic || code.dynamic && (code.text.contains("system") || code.text.contains('|')) {
        run(
            &Word {
                dynamic: true,
                ..with_text(code, "awk program")
            },
            out,
        );
    }
    for c in p.redirect.captures_iter(&code.text) {
        if let Some(path) = c.get(2) {
            write_target(&with_text(code, &unescape(path.as_str())), ctx, cwd, out);
        } else {
            out.op(OpKind::WriteFile, Some(c[1].to_string()), Evidence::Unresolved);
            out.unresolved(format!("awk writes to `{}`, known only at run time", &c[1]));
        }
    }
}

/// `sed` scripts: `-e`/`--expression` values, else the first operand unless a
/// script file is given.
fn sed_scripts(simple: &Simple, from_file: bool) -> Vec<Word> {
    let mut scripts = valued(simple, Some("e"), "expression");
    if scripts.is_empty() && !from_file {
        let first = simple
            .argv
            .iter()
            .skip(1)
            .find(|w| !w.text.starts_with('-') || w.text == "-");
        scripts.extend(first.cloned());
    }
    scripts
}

/// `sed -f FILE`, `--file FILE`, `--file=FILE`, `-fFILE`, `-nf FILE`.
fn sed_files(simple: &Simple) -> Vec<Word> {
    let mut files = valued(simple, Some("f"), "file");
    files.dedup();
    files
}

/// `vim -c CMD`, `vim +CMD`, `vim --cmd CMD`: `!cmd` runs a shell command and
/// `:w file` writes; other uses of the shell or a script interface are dynamic.
fn vim(simple: &Simple, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis, run: &mut impl FnMut(&Word, &mut Analysis)) {
    static WRITE: OnceLock<Regex> = OnceLock::new();
    let args = &simple.argv;
    let mut commands = Vec::new();
    for (i, word) in args.iter().enumerate().skip(1) {
        match word.text.as_str() {
            "-c" | "--cmd" => commands.extend(args.get(i + 1).cloned()),
            "-S" | "-s" | "-u" => {
                if let Some(file) = args.get(i + 1) {
                    out.op(OpKind::OpaqueScript, Some(file.text.clone()), Evidence::Declared);
                    if !file.dynamic {
                        out.runs_file(
                            crate::paths::resolve(&file.text, cwd, ctx.home.as_deref()).canonical,
                            cwd,
                        );
                    }
                }
            }
            t if t.starts_with('+') && t.len() > 1 => commands.push(with_text(word, &t[1..])),
            _ => {}
        }
    }
    let write = WRITE
        .get_or_init(|| Regex::new(r"^[%0-9,.$]*(?:w|write|sav|saveas|wq|x|up|update)!?\s+(?:>>\s*)?(\S+)").unwrap());
    for cmd in commands {
        for part in cmd.text.split('|') {
            let part = part.trim().trim_start_matches(':').trim_start();
            let unranged = part.trim_start_matches(|c: char| "%0-9,.$'<>".contains(c) || c.is_ascii_digit());
            if let Some(shell) = unranged.strip_prefix('!').or_else(|| unranged.strip_prefix("r !")) {
                run(&with_text(&cmd, shell), out);
            } else if let Some(c) = write.captures(part) {
                if let Some(shell) = c[1].strip_prefix('!') {
                    run(&with_text(&cmd, shell), out);
                } else {
                    write_target(&with_text(&cmd, &c[1]), ctx, cwd, out);
                }
            } else if [
                "system(",
                "systemlist(",
                "terminal",
                "py",
                "lua",
                "perl",
                "ruby",
                "source",
                "so ",
                "exe",
                "call",
            ]
            .iter()
            .any(|k| part.starts_with(k) || part.contains("system("))
                || cmd.dynamic
            {
                run(
                    &Word {
                        dynamic: true,
                        ..with_text(&cmd, part)
                    },
                    out,
                );
            }
        }
    }
}

/// `sed`/`awk` reading a file named in its script (`r file`).
pub(super) fn reads(word: &Word, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis) {
    let _ = sensitive_read(word, ctx, cwd, out);
}

#[cfg(test)]
#[path = "runs_tests.rs"]
mod tests;
