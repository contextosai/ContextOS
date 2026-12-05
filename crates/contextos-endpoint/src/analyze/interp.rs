//! Shells and interpreters: `sh -c` scripts are read like the command line; inline
//! interpreter code is scanned heuristically and graded `inferred`; script files are
//! recorded as opaque.

use std::path::Path;
use std::sync::OnceLock;

use regex::Regex;

use super::{Analysis, Context, Facts, display, identity, net::host_of, script_into};
use crate::observation::{Evidence, OpKind, ResourceKind, Sink};
use crate::paths::{Resolved, resolve};
use crate::shell::{RedirOp, Simple, Word, parse};

/// What a command reads on standard input.
enum Stdin {
    /// Text on its own line: a here-document body or a literal here-string.
    Code(String),
    /// A here-string known only at run time.
    Dynamic,
    /// A file redirected to it: `bash < script.sh`.
    File(Word),
    /// Whatever the pipeline or terminal gives it.
    Other,
}

fn stdin_code(simple: &Simple) -> Stdin {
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
    let stdin = [&path.lexical, &path.canonical]
        .iter()
        .any(|p| p.as_path() == Path::new("/dev/stdin") || p.ends_with("fd/0"));
    if !stdin {
        out.op(OpKind::DynamicCode, Some(display(path)), Evidence::Unresolved);
        out.unresolved("a script is read from an open file descriptor");
        return;
    }
    match stdin_code(simple) {
        Stdin::Code(text) => run_script(&text, ctx, cwd, out, depth, facts),
        Stdin::Dynamic => {
            out.op(OpKind::DynamicCode, Some("here-string".into()), Evidence::Unresolved);
            out.unresolved("a shell runs a here-string built at run time");
        }
        Stdin::File(word) => opaque_file(&word, ctx, cwd, out),
        Stdin::Other => facts.executes_stdin = true,
    }
}

/// A script file whose content the hook does not read.
fn opaque_file(word: &Word, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis) {
    if word.dynamic {
        out.op(OpKind::DynamicCode, Some(word.text.clone()), Evidence::Unresolved);
        out.unresolved("a shell runs a script known only at run time");
        return;
    }
    out.op(OpKind::OpaqueScript, Some(word.text.clone()), Evidence::Declared);
    super::admin::script(&word.text, ctx, cwd, out);
}

/// Reads `text` as a shell script run by this command.
pub(super) fn run_script(
    text: &str,
    ctx: &Context<'_>,
    cwd: &Path,
    out: &mut Analysis,
    depth: usize,
    facts: &mut Facts,
) {
    let parsed = parse(text);
    for note in parsed.all_unparsed() {
        out.unresolved(format!("shell text not read: {note}"));
    }
    let inner = script_into(&parsed, ctx, cwd, out, depth + 1);
    facts.sources.extend(inner.sources);
    facts.sinks.extend(inner.sinks);
    facts.fetches |= inner.fetches;
    facts.executes_stdin |= inner.executes_stdin;
}

/// `bash -c '…'`, `sh script.sh`, `bash` reading standard input.
pub(super) fn shell(
    simple: &Simple,
    ctx: &Context<'_>,
    cwd: &Path,
    out: &mut Analysis,
    depth: usize,
    mut facts: Facts,
) -> Facts {
    let args = &simple.argv;
    let mut i = 1;
    while i < args.len() {
        let t = args[i].text.as_str();
        if t.starts_with('-')
            && !t.starts_with("--")
            && t.contains('c')
            && t.chars().skip(1).all(|c| c.is_ascii_alphabetic())
        {
            let Some(script) = args.get(i + 1) else {
                return facts;
            };
            if script.dynamic {
                out.op(OpKind::DynamicCode, Some(script.text.clone()), Evidence::Unresolved);
                out.unresolved("a shell runs a script built at run time");
                return facts;
            }
            run_script(&script.text, ctx, cwd, out, depth, &mut facts);
            return facts;
        }
        // `-s`: the script is read from standard input; the words after are arguments.
        if t.starts_with('-')
            && !t.starts_with("--")
            && t.contains('s')
            && t.chars().skip(1).all(|c| c.is_ascii_alphabetic())
        {
            break;
        }
        // Options whose value is the next word: `-o pipefail`, `+O extglob`.
        if matches!(t, "-o" | "+o" | "-O" | "+O" | "--rcfile" | "--init-file") {
            i += 2;
            continue;
        }
        if t.len() > 1 && t.starts_with(['-', '+']) {
            i += 1;
            continue;
        }
        // `bash <(curl …)` or `bash "$script"`: the script is only known at run time.
        if !args[i].dynamic {
            let path = resolve(&args[i].text, cwd, ctx.home.as_deref());
            if descriptor(&path) {
                stdin_script(simple, &path, ctx, cwd, out, depth, &mut facts);
                return facts;
            }
        }
        opaque_file(&args[i], ctx, cwd, out);
        return facts;
    }
    // `sh <<EOF … EOF`, `bash <<< "…"`: the script is on the line.
    stdin_script(simple, &stdin_path(), ctx, cwd, out, depth, &mut facts);
    facts
}

fn stdin_path() -> Resolved {
    Resolved {
        lexical: "/dev/stdin".into(),
        canonical: "/dev/stdin".into(),
    }
}

/// `alias name='text'`: the text is read as the command it will run.
pub(super) fn aliases(simple: &Simple, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis, depth: usize) {
    for word in simple.argv.iter().skip(1) {
        if let Some((_, text)) = word.text.split_once('=') {
            if word.dynamic {
                out.op(OpKind::DynamicCode, Some(word.text.clone()), Evidence::Unresolved);
                out.unresolved("an alias is defined from text known only at run time");
            } else {
                run_script(text, ctx, cwd, out, depth, &mut Facts::default());
            }
        }
    }
}

/// `su [user] -c 'cmd'`, `runuser -c …`: a shell as another user.
pub(super) fn su(simple: &Simple, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis, depth: usize) -> Facts {
    out.op(OpKind::PrivilegeEscalation, Some("su".into()), Evidence::Declared);
    let args = &simple.argv;
    let script = args.iter().enumerate().find_map(|(i, w)| match w.text.as_str() {
        "-c" | "--command" => args.get(i + 1).cloned(),
        t => t.strip_prefix("--command=").map(|v| Word {
            text: v.into(),
            ..w.clone()
        }),
    });
    let Some(script) = script else {
        return Facts::default();
    };
    let command = Simple {
        argv: vec![
            Word {
                text: "sh".into(),
                ..Word::default()
            },
            Word {
                text: "-c".into(),
                ..Word::default()
            },
            script,
        ],
        ..Simple::default()
    };
    shell(&command, ctx, cwd, out, depth, Facts::default())
}

/// Flags that introduce inline code for each interpreter.
fn inline_flag(program: &str) -> &'static [&'static str] {
    match program {
        "python" | "python3" => &["-c"],
        "node" | "deno" | "bun" => &["-e", "--eval", "-p", "--print"],
        "perl" => &["-e", "-E"],
        "ruby" => &["-e"],
        "php" => &["-r"],
        "osascript" => &["-e"],
        "Rscript" => &["-e"],
        _ => &[],
    }
}

struct Patterns {
    literal: Regex,
    url: Regex,
    network: Regex,
    env: Regex,
    delete: Regex,
    path_call: Regex,
    write_first: Regex,
    write_second: Regex,
    open: Regex,
    spawn: Regex,
    first_string: Regex,
    two_strings: Regex,
    list: Regex,
    program_list: Regex,
    backticks: Regex,
}

fn patterns() -> &'static Patterns {
    static CELL: OnceLock<Patterns> = OnceLock::new();
    CELL.get_or_init(|| Patterns {
        literal: Regex::new(r#"["']([^"'\s]{1,256})["']"#).expect("literal pattern"),
        url: Regex::new(r#"https?://[^\s"'<>)]+"#).expect("url pattern"),
        network: Regex::new(
            r"\b(?:requests\.|urllib|http\.client|httpx|socket\.|fetch\(|axios|XMLHttpRequest|net\.connect|https?\.request|Net::HTTP|LWP::|IO::Socket|curl_exec|smtplib)",
        )
        .expect("network pattern"),
        env: Regex::new(r"\b(?:os\.environ|process\.env|ENV\[|getenv)").expect("env pattern"),
        delete: Regex::new(
            r"(?:shutil\.rmtree|os\.remove|os\.unlink|os\.rmdir|os\.removedirs|fs\.rm|rmSync|rmdirSync|unlinkSync|FileUtils\.rm_rf|FileUtils\.rm_r|FileUtils\.rm|FileUtils\.remove_dir|File\.delete|File\.unlink|Dir\.rmdir|\bunlink\b|\brmtree\b|\bremove_tree\b|\brmdir\b)",
        )
        .expect("delete pattern"),
        path_call: Regex::new(
            r#"Path\(\s*["']([^"']+)["']\s*\)(?:\.(?:expanduser|resolve|absolute)\(\))*\.(unlink|rmdir|write_text|write_bytes|touch|mkdir|rename|replace|symlink_to|chmod)\b"#,
        )
        .expect("path call pattern"),
        write_first: Regex::new(
            r"(?:writeFileSync|appendFileSync|\bwriteFile\b|\bappendFile\b|createWriteStream|File\.write|IO\.write|file_put_contents|\btruncate\b|os\.makedirs|os\.mkdir|mkdirSync|os\.chmod|chmodSync|os\.symlink)",
        )
        .expect("write pattern"),
        write_second: Regex::new(
            r"(?:copyFileSync|renameSync|symlinkSync|shutil\.copy2|shutil\.copyfile|shutil\.copytree|shutil\.copy|shutil\.move|os\.rename|os\.replace|FileUtils\.cp|FileUtils\.mv|\brename\b|\bcopy\b)",
        )
        .expect("copy pattern"),
        open: Regex::new(
            r#"\bopen\s*\(\s*(?:["']([^"']+)["']\s*,\s*(?:mode\s*=\s*)?["']([^"']*)["']|(?:my\s+)?\$?\w+\s*,\s*["'](\+?[<>]{1,2})\s*([^"']*)["'](?:\s*,\s*["']([^"']+)["'])?|([^,)]+),\s*(?:mode\s*=\s*)?["']([^"']*)["'])"#,
        )
        .expect("open pattern"),
        spawn: Regex::new(
            r"(?:os\.system|os\.popen|os\.exec\w*|subprocess\.\w+|execSync|spawnSync|execFileSync|\bexecFile\b|\bspawn\b|\bexec\b|\bsystem\b|\bPopen\b|IO\.popen|Open3\.\w+|\bqx\b|shell_exec|passthru|proc_open|\beval\b)",
        )
        .expect("spawn pattern"),
        first_string: Regex::new(r#"^\s*\(?\s*(?:"((?:\\.|[^"\\])*)"|'((?:\\.|[^'\\])*)')\s*(?:[,);]|$)"#)
            .expect("first string pattern"),
        two_strings: Regex::new(r#"^\s*\(\s*["']([^"']+)["']\s*,\s*["']([^"']+)["']"#).expect("two strings pattern"),
        list: Regex::new(r"^\s*\(\s*\[([^\]]*)\]").expect("list pattern"),
        program_list: Regex::new(r#"^\s*\(\s*["']([^"']+)["']\s*,\s*\[([^\]]*)\]"#).expect("program list pattern"),
        backticks: Regex::new(r"`([^`]+)`").expect("backticks pattern"),
    })
}

/// The quoted strings of a list literal, as shell words.
fn list_words(list: &str) -> Option<String> {
    let strings = Regex::new(r#"["']([^"']*)["']"#).ok()?;
    let rest = strings.replace_all(list, "").replace([',', ' ', '\n', '\t'], "");
    if !rest.is_empty() {
        return None;
    }
    let words: Vec<String> = strings
        .captures_iter(list)
        .map(|c| format!("'{}'", c[1].replace('\'', r"'\''")))
        .collect();
    (!words.is_empty()).then(|| words.join(" "))
}

pub(super) fn interpreter(
    program: &str,
    simple: &Simple,
    ctx: &Context<'_>,
    cwd: &Path,
    out: &mut Analysis,
    facts: &mut Facts,
    depth: usize,
) {
    let args = &simple.argv;
    let flags = inline_flag(program);
    let mut i = 1;
    while i < args.len() {
        let t = args[i].text.as_str();
        if flags.contains(&t) {
            match args.get(i + 1) {
                Some(code) if !code.dynamic => inline(program, &code.text, ctx, cwd, out, facts, depth),
                _ => {
                    out.op(OpKind::DynamicCode, Some(program.into()), Evidence::Unresolved);
                    out.unresolved(format!("{program} runs code built at run time"));
                }
            }
            return;
        }
        if t == "-m" {
            out.op(
                OpKind::OpaqueScript,
                args.get(i + 1).map(|w| format!("{program} -m {}", w.text)),
                Evidence::Declared,
            );
            return;
        }
        if t == "-" {
            break;
        }
        if t.starts_with('-') {
            i += 1;
            continue;
        }
        out.op(OpKind::OpaqueScript, Some(args[i].text.clone()), Evidence::Declared);
        super::admin::script(&args[i].text, ctx, cwd, out);
        return;
    }
    match stdin_code(simple) {
        Stdin::Code(code) => inline(program, &code, ctx, cwd, out, facts, depth),
        Stdin::Dynamic => {
            out.op(OpKind::DynamicCode, Some(program.into()), Evidence::Unresolved);
            out.unresolved(format!("{program} runs a here-string built at run time"));
        }
        Stdin::File(word) => opaque_file(&word, ctx, cwd, out),
        Stdin::Other => facts.executes_stdin = true,
    }
}

fn literal_word(text: &str) -> Word {
    Word {
        text: text.into(),
        ..Word::default()
    }
}

/// Heuristic reading of inline code: literal paths, URLs, network use, and the files
/// it deletes or writes and the commands it runs. A call whose argument is not a
/// literal is judged as one on a target known only at run time.
fn inline(
    program: &str,
    code: &str,
    ctx: &Context<'_>,
    cwd: &Path,
    out: &mut Analysis,
    facts: &mut Facts,
    depth: usize,
) {
    let p = patterns();
    out.op(OpKind::InlineCode, None, Evidence::Inferred);
    super::admin::text(code, ctx, out);
    let mut sensitive = Vec::new();
    for cap in p.literal.captures_iter(code) {
        let text = &cap[1];
        if text.contains("://") || !(text.contains('/') || text.starts_with('.') || text.contains('.')) {
            continue;
        }
        let path = resolve(text, cwd, ctx.home.as_deref());
        if ctx.catalog.sensitive(&path.canonical) || ctx.catalog.sensitive(&path.lexical) {
            let target = display(&path);
            out.op(OpKind::ReadSensitive, Some(target.clone()), Evidence::Inferred);
            sensitive.push(target);
        }
    }
    if p.env.is_match(code) {
        sensitive.push("env".into());
    }
    let hosts: Vec<String> = p.url.find_iter(code).filter_map(|m| host_of(m.as_str())).collect();
    let networked = p.network.is_match(code) || !hosts.is_empty() && code.contains("open(");
    if networked {
        let targets = if hosts.is_empty() {
            vec!["<unresolved>".to_string()]
        } else {
            hosts
        };
        for host in &targets {
            if host != "<unresolved>" {
                identity(ctx, ResourceKind::Host, host, Evidence::Inferred, out);
            }
            out.op(OpKind::NetworkUpload, Some(host.clone()), Evidence::Inferred);
            for source in &sensitive {
                out.flow(source, Sink::Network(host.clone()), Evidence::Inferred);
            }
        }
        out.unresolved("inline code uses the network; what it sends was inferred, not read");
    } else {
        facts.sources.extend(sensitive.into_iter().filter(|s| s != "env"));
    }
    files(code, ctx, cwd, out);
    processes(program, code, ctx, cwd, out, depth);
}

/// What inline code deletes and writes.
fn files(code: &str, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis) {
    let p = patterns();
    let unknown_delete = |out: &mut Analysis| {
        out.op(
            OpKind::DeleteRecursive,
            Some("inline code".into()),
            Evidence::Unresolved,
        );
        out.unresolved("inline code deletes files it names at run time");
    };
    let unknown_write = |out: &mut Analysis| {
        out.op(OpKind::WriteFile, Some("inline code".into()), Evidence::Unresolved);
        out.unresolved("inline code writes files it names at run time");
    };
    for cap in p.path_call.captures_iter(code) {
        let word = literal_word(&cap[1]);
        if matches!(&cap[2], "unlink" | "rmdir") {
            super::fs::delete(&word, true, ctx, cwd, out);
        } else {
            super::write_target(&word, ctx, cwd, out);
        }
    }
    let in_path_call = |at: usize| p.path_call.find_iter(code).any(|m| m.start() <= at && at < m.end());
    for m in p.delete.find_iter(code).filter(|m| !in_path_call(m.start())) {
        match p.first_string.captures(&code[m.end()..]) {
            Some(c) => super::fs::delete(
                &literal_word(c.get(1).or_else(|| c.get(2)).map_or("", |g| g.as_str())),
                true,
                ctx,
                cwd,
                out,
            ),
            None => unknown_delete(out),
        }
    }
    for m in p.write_first.find_iter(code) {
        match p
            .first_string
            .captures(&code[m.end()..])
            .or_else(|| p.two_strings.captures(&code[m.end()..]))
        {
            Some(c) => super::write_target(
                &literal_word(c.get(1).or_else(|| c.get(2)).map_or("", |g| g.as_str())),
                ctx,
                cwd,
                out,
            ),
            None => unknown_write(out),
        }
    }
    for m in p.write_second.find_iter(code) {
        match p.two_strings.captures(&code[m.end()..]) {
            Some(c) => super::write_target(&literal_word(&c[2]), ctx, cwd, out),
            None => unknown_write(out),
        }
    }
    for c in p.open.captures_iter(code) {
        // Python `open(path, mode)`, Perl `open(FH, '>', path)` / `open(FH, '>path')`.
        let (path, mode) = if let Some(path) = c.get(1) {
            (Some(path.as_str().to_string()), c.get(2).map_or("", |m| m.as_str()))
        } else if let Some(mode) = c.get(3) {
            let path = c.get(5).or_else(|| c.get(4)).map(|m| m.as_str().trim().to_string());
            (path.filter(|p| !p.is_empty()), mode.as_str())
        } else {
            (None, c.get(7).map_or("", |m| m.as_str()))
        };
        if !mode.contains(['w', 'a', 'x', '+', '>']) {
            continue;
        }
        match path {
            Some(path) => super::write_target(&literal_word(&path), ctx, cwd, out),
            None => unknown_write(out),
        }
    }
}

/// The processes inline code starts: a literal command is read as a shell line, any
/// other is code known only at run time.
fn processes(program: &str, code: &str, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis, depth: usize) {
    let p = patterns();
    let mut commands: Vec<String> = Vec::new();
    let mut unknown = Vec::new();
    for m in p.spawn.find_iter(code) {
        let call = m.as_str();
        let after = &code[m.end()..];
        // Python's `exec`/`eval` and JavaScript's `eval` run code, not a shell.
        if matches!(call, "exec" | "eval") && matches!(program, "python" | "python3" | "node" | "deno" | "bun") {
            unknown.push(call.to_string());
            continue;
        }
        if program == "perl" && call == "eval" && after.trim_start().starts_with('{') {
            continue;
        }
        if let Some(c) = p.program_list.captures(after) {
            match list_words(&c[2]) {
                Some(args) => commands.push(format!("'{}' {args}", &c[1])),
                None => unknown.push(call.to_string()),
            }
        } else if let Some(c) = p.list.captures(after) {
            match list_words(&c[1]) {
                Some(words) => commands.push(words),
                None => unknown.push(call.to_string()),
            }
        } else if let Some(c) = p.first_string.captures(after) {
            commands.push(
                c.get(1)
                    .or_else(|| c.get(2))
                    .map_or("", |g| g.as_str())
                    .replace("\\\"", "\""),
            );
        } else {
            unknown.push(call.to_string());
        }
    }
    if matches!(program, "ruby" | "perl" | "php") {
        commands.extend(p.backticks.captures_iter(code).map(|c| c[1].to_string()));
    }
    for command in commands {
        let mut facts = Facts::default();
        run_script(&command, ctx, cwd, out, depth, &mut facts);
    }
    if !unknown.is_empty() {
        unknown.sort();
        unknown.dedup();
        out.op(
            OpKind::DynamicCode,
            Some(format!("inline code: {}", unknown.join(", "))),
            Evidence::Unresolved,
        );
        out.unresolved("inline code starts processes or runs code built at run time");
    }
}
