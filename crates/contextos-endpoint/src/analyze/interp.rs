//! Shells and interpreters: `sh -c` scripts are read like the command line; inline
//! interpreter code is scanned heuristically and graded `inferred`; script files are
//! recorded as opaque.

use std::path::Path;
use std::sync::OnceLock;

use regex::Regex;

use super::{Analysis, Context, Facts, display, identity, net::host_of, script_into};
use crate::observation::{Evidence, OpKind, ResourceKind, Sink};
use crate::paths::resolve;
use crate::shell::{Simple, parse};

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
            let parsed = parse(&script.text);
            for note in parsed.all_unparsed() {
                out.unresolved(format!("shell text not read: {note}"));
            }
            let inner = script_into(&parsed, ctx, cwd, out, depth + 1);
            facts.sources.extend(inner.sources);
            facts.sinks.extend(inner.sinks);
            facts.fetches |= inner.fetches;
            return facts;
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
        if args[i].dynamic {
            // `bash <(curl …)` or `bash "$script"`: the script is only known at run time.
            out.op(OpKind::DynamicCode, Some(args[i].text.clone()), Evidence::Unresolved);
            out.unresolved("a shell runs a script known only at run time");
            return facts;
        }
        out.op(OpKind::OpaqueScript, Some(args[i].text.clone()), Evidence::Declared);
        super::admin::script(&args[i].text, ctx, cwd, out);
        return facts;
    }
    facts.executes_stdin = true;
    facts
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
    delete: Regex,
    spawn: Regex,
    env: Regex,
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
        delete: Regex::new(r"\b(?:shutil\.rmtree|os\.remove|os\.unlink|os\.rmdir|rmSync|rmdirSync|unlinkSync|FileUtils\.rm|unlink\(|rmtree)").expect("delete pattern"),
        spawn: Regex::new(r"\b(?:subprocess|os\.system|os\.popen|child_process|execSync|spawnSync|exec\(|system\(|Popen|`[^`]+`)").expect("spawn pattern"),
        env: Regex::new(r"\b(?:os\.environ|process\.env|ENV\[|getenv)").expect("env pattern"),
    })
}

pub(super) fn interpreter(
    program: &str,
    simple: &Simple,
    ctx: &Context<'_>,
    cwd: &Path,
    out: &mut Analysis,
    facts: &mut Facts,
) {
    let args = &simple.argv;
    let flags = inline_flag(program);
    let mut i = 1;
    while i < args.len() {
        let t = args[i].text.as_str();
        if flags.contains(&t) {
            match args.get(i + 1) {
                Some(code) if !code.dynamic => inline(&code.text, ctx, cwd, out, facts),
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
            facts.executes_stdin = true;
            return;
        }
        if t.starts_with('-') {
            i += 1;
            continue;
        }
        out.op(OpKind::OpaqueScript, Some(args[i].text.clone()), Evidence::Declared);
        super::admin::script(&args[i].text, ctx, cwd, out);
        return;
    }
    if simple.heredoc.is_some() {
        let code = simple.heredoc.clone().unwrap_or_default();
        inline(&code, ctx, cwd, out, facts);
        return;
    }
    facts.executes_stdin = true;
}

/// Heuristic reading of inline code: literal paths, URLs, network and deletion calls.
fn inline(code: &str, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis, facts: &mut Facts) {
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
    if p.delete.is_match(code) {
        out.op(OpKind::DeleteFile, None, Evidence::Inferred);
        out.unresolved("inline code deletes files it names at run time");
    }
    if p.spawn.is_match(code) {
        out.op(
            OpKind::DynamicCode,
            Some("inline code starts processes".into()),
            Evidence::Inferred,
        );
        out.unresolved("inline code starts processes that were not analysed");
    }
}
