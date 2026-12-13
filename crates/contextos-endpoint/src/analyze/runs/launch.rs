//! Programs that run commands later or many times over: `at` and `batch` (a script
//! on standard input or in a file), GNU `parallel` (a command template and its
//! arguments) and `gdb` (`--args`, and `shell`/`!` in `-ex` and command files).

use std::path::Path;
use std::sync::OnceLock;

use regex::Regex;

use super::{command, with_text};
use crate::analyze::interp::run_script;
use crate::analyze::stdin::{code_file, stdin_path, stdin_script};
use crate::analyze::{Analysis, Context, Facts, simple_into, wrap};
use crate::observation::{Evidence, OpKind};
use crate::shell::{Simple, Word};

/// Most argument values of one `parallel` run read.
const MAX_VALUES: usize = 8;

/// `at TIME`, `batch`: the job's script is standard input or `-f FILE`.
pub(super) fn at(simple: &Simple, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis, depth: usize, facts: &mut Facts) {
    let args = &simple.argv;
    // Listing, removing and printing jobs reads no script.
    if args
        .iter()
        .skip(1)
        .any(|w| matches!(w.text.as_str(), "-l" | "-r" | "-d" | "-c"))
    {
        return;
    }
    let file = args
        .iter()
        .enumerate()
        .skip(1)
        .find_map(|(i, w)| match w.text.as_str() {
            "-f" => args.get(i + 1).cloned(),
            t => t
                .strip_prefix("-f")
                .filter(|f| !f.is_empty() && !t.starts_with("--"))
                .map(|f| with_text(w, f)),
        });
    match file {
        Some(file) => {
            if let Some(code) = code_file(simple, &file, ctx, cwd, out, facts) {
                run_script(&code.text, ctx, cwd, out, depth, facts);
            }
        }
        None => stdin_script(simple, &stdin_path(), ctx, cwd, out, depth, facts),
    }
}

/// Options of GNU `parallel` that take the next word as their value.
fn parallel_valued(option: &str) -> bool {
    matches!(
        option,
        "-j" | "--jobs"
            | "-P"
            | "-S"
            | "--sshlogin"
            | "-a"
            | "--arg-file"
            | "-d"
            | "--delimiter"
            | "-E"
            | "--eof"
            | "-I"
            | "-n"
            | "--max-args"
            | "-N"
            | "-L"
            | "--max-lines"
            | "-s"
            | "--max-chars"
            | "-C"
            | "--colsep"
            | "--tmpdir"
            | "--joblog"
            | "--results"
            | "--res"
            | "--workdir"
            | "--wd"
            | "--basefile"
            | "--return"
            | "--env"
            | "--timeout"
            | "--delay"
            | "--retries"
            | "--halt"
            | "--memfree"
            | "--load"
            | "--nice"
            | "--tagstring"
            | "--header"
            | "--block"
    )
}

/// GNU `parallel`: the command template, with each argument put in place of its
/// replacement string (or appended), runs through the shell. Arguments read from
/// standard input or argument files are known only at run time; with no template,
/// each argument is itself a command.
pub(super) fn parallel(
    simple: &Simple,
    ctx: &Context<'_>,
    cwd: &Path,
    out: &mut Analysis,
    depth: usize,
    facts: &mut Facts,
) {
    let args = &simple.argv;
    let mut replace: Option<String> = None;
    let mut i = 1;
    while let Some(word) = args.get(i) {
        let t = word.text.as_str();
        if t == "--" {
            i += 1;
            break;
        }
        if !t.starts_with('-') || t.len() < 2 || t.starts_with(":::") {
            break;
        }
        if t == "-I" {
            replace = args.get(i + 1).map(|w| w.text.clone());
        }
        i += if parallel_valued(t) { 2 } else { 1 };
    }
    let rest = &args[i.min(args.len())..];
    let separator = rest.iter().position(|w| w.text.starts_with(":::"));
    let template: Vec<Word> = rest[..separator.unwrap_or(rest.len())].to_vec();
    // Literal values after `:::`; `::::` names argument files, read at run time.
    let mut values: Vec<Word> = Vec::new();
    let mut unknown = separator.is_none();
    if let Some(at) = separator {
        let mut literal = true;
        for word in &rest[at..] {
            if word.text.starts_with(":::") {
                literal = !word.text.starts_with("::::");
                unknown |= !literal;
                continue;
            }
            if literal {
                values.push(word.clone());
            }
        }
    }
    let run_text = |text: &str, dynamic: bool, out: &mut Analysis, facts: &mut Facts| {
        let word = Word {
            text: text.into(),
            dynamic,
            ..Word::default()
        };
        command("parallel", &word, ctx, cwd, out, depth, facts);
    };
    if template.is_empty() {
        for value in values.iter().take(MAX_VALUES) {
            run_text(&value.text, value.dynamic, out, facts);
        }
        if unknown {
            run_text("arguments read at run time", true, out, facts);
        }
        return;
    }
    let template = wrap::joined(&template);
    let placeholder = placeholder();
    let fill = |value: &str| {
        let quoted = format!("'{}'", value.replace('\'', "'\\''"));
        match &replace {
            Some(r) if template.text.contains(r.as_str()) => template.text.replace(r.as_str(), &quoted),
            Some(_) => format!("{} {quoted}", template.text),
            None if placeholder.is_match(&template.text) => {
                placeholder.replace_all(&template.text, quoted.as_str()).into_owned()
            }
            None => format!("{} {quoted}", template.text),
        }
    };
    for value in values.iter().take(MAX_VALUES) {
        run_text(&fill(&value.text), template.dynamic || value.dynamic, out, facts);
    }
    if unknown || values.is_empty() {
        // The arguments are a variable: words that hold them are known only at run
        // time, the rest of the template is read.
        run_text(
            &fill_unknown(&template.text, replace.as_deref()),
            template.dynamic,
            out,
            facts,
        );
    }
}

/// `{}`, `{.}`, `{/}`, `{#}`, `{1}` …: where `parallel` puts an argument.
fn placeholder() -> &'static Regex {
    static P: OnceLock<Regex> = OnceLock::new();
    P.get_or_init(|| Regex::new(r"\{[^{}\s]*\}").unwrap())
}

/// The template with each replacement string, or an appended argument, standing for
/// a value known only at run time.
fn fill_unknown(template: &str, replace: Option<&str>) -> String {
    let value = "\"$PARALLEL_ARGUMENT\"";
    match replace {
        Some(r) if template.contains(r) => template.replace(r, value),
        None if placeholder().is_match(template) => placeholder().replace_all(template, value).into_owned(),
        _ => format!("{template} {value}"),
    }
}

/// `gdb --args prog …` runs `prog`; `-ex 'shell cmd'`, `-ex '!cmd'` and the same in
/// command files (`-x`) run shell commands; Python, Guile and `pipe` are dynamic.
pub(super) fn gdb(simple: &Simple, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis, depth: usize, facts: &mut Facts) {
    let args = &simple.argv;
    let mut commands: Vec<Word> = Vec::new();
    let mut i = 1;
    while let Some(word) = args.get(i) {
        let t = word.text.as_str();
        let name = t.trim_start_matches('-');
        match name {
            "args" if t.starts_with('-') => {
                let inner = Simple {
                    argv: args[i + 1..].to_vec(),
                    ..Simple::default()
                };
                if !inner.argv.is_empty() {
                    let inner_facts = simple_into(&inner, ctx, cwd, out, depth + 1);
                    facts.sources.extend(inner_facts.sources);
                    facts.sinks.extend(inner_facts.sinks);
                }
                break;
            }
            "ex" | "eval-command" | "iex" | "init-eval-command" if t.starts_with('-') => {
                commands.extend(args.get(i + 1).cloned());
                i += 2;
                continue;
            }
            "x" | "command" | "ix" | "init-command" if t.starts_with('-') => {
                if let Some(file) = args.get(i + 1) {
                    commands.extend(code_file(simple, file, ctx, cwd, out, facts));
                }
                i += 2;
                continue;
            }
            _ => {}
        }
        if let Some(v) = t
            .strip_prefix("--eval-command=")
            .or_else(|| t.strip_prefix("-eval-command="))
        {
            commands.push(with_text(word, v));
        }
        i += 1;
    }
    for code in commands {
        for line in code.text.lines() {
            let line = line.trim();
            let shell = line
                .strip_prefix('!')
                .or_else(|| line.strip_prefix("shell "))
                .or_else(|| line.strip_prefix("she "));
            let dynamic = [
                "python", "py ", "pi ", "guile", "gu ", "pipe ", "| ", "compile", "source ",
            ]
            .iter()
            .any(|k| line.starts_with(k));
            if let Some(shell) = shell {
                command("gdb", &with_text(&code, shell.trim()), ctx, cwd, out, depth, facts);
            } else if dynamic || code.dynamic {
                out.op(OpKind::DynamicCode, Some(format!("gdb: {line}")), Evidence::Unresolved);
                out.unresolved("`gdb` runs script or shell code it builds itself");
            }
        }
    }
}

/// `make -f /dev/stdin <<< 'all:; cmd'`: a makefile on the line has its recipes
/// read as commands (`$(shell …)` included); a makefile in a file is opaque.
pub(super) fn make(
    simple: &Simple,
    ctx: &Context<'_>,
    cwd: &Path,
    out: &mut Analysis,
    depth: usize,
    facts: &mut Facts,
) {
    static INLINE: OnceLock<Regex> = OnceLock::new();
    static SHELL: OnceLock<Regex> = OnceLock::new();
    let inline = INLINE.get_or_init(|| Regex::new(r"^[^\t#=:][^=:]*::?[^=;]*;(.*)$").unwrap());
    let shell = SHELL.get_or_init(|| Regex::new(r"\$\(shell\s+([^)]*)\)").unwrap());
    let mut files = super::valued(simple, Some("f"), "file");
    files.extend(super::valued(simple, None, "makefile"));
    for file in files {
        let Some(code) = code_file(simple, &file, ctx, cwd, out, facts) else {
            continue;
        };
        let mut recipes: Vec<String> = shell.captures_iter(&code.text).map(|c| c[1].to_string()).collect();
        for line in code.text.lines() {
            if let Some(recipe) = line.strip_prefix('\t') {
                recipes.push(recipe.to_string());
            } else if let Some(c) = inline.captures(line) {
                recipes.push(c[1].to_string());
            }
        }
        for recipe in recipes {
            let recipe = recipe.trim().trim_start_matches(['@', '-', '+']);
            command("make", &with_text(&code, recipe), ctx, cwd, out, depth, facts);
        }
    }
}
