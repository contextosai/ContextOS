//! Network clients: where a command connects and what it sends.

use std::path::Path;

use super::{Analysis, Context, Facts, fs::credential_name, identity, sensitive_read, write_target};
use crate::observation::{Evidence, OpKind, ResourceKind, Sink};
use crate::shell::{Simple, Word};

/// The host of a URL or `host[:port]`, lower-cased; `None` when it is dynamic.
#[must_use]
pub fn host_of(text: &str) -> Option<String> {
    let rest = text.split_once("://").map_or(text, |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority.rsplit('@').next()?;
    let host = if let Some(v6) = host.strip_prefix('[') {
        v6.split(']').next()?
    } else {
        host.split(':').next()?
    };
    (!host.is_empty() && !host.contains('$')).then(|| host.to_ascii_lowercase())
}

/// curl options that send data, and whether their value may name a file with `@`.
const CURL_DATA: &[&str] = &[
    "-d",
    "--data",
    "--data-binary",
    "--data-raw",
    "--data-ascii",
    "--data-urlencode",
    "--json",
    "-F",
    "--form",
    "--form-string",
];
const CURL_VALUED: &[&str] = &[
    "-H",
    "--header",
    "-o",
    "--output",
    "-u",
    "--user",
    "-X",
    "--request",
    "-A",
    "--user-agent",
    "-e",
    "--referer",
    "-b",
    "--cookie",
    "-c",
    "--cookie-jar",
    "-x",
    "--proxy",
    "-m",
    "--max-time",
    "--connect-timeout",
    "-w",
    "--write-out",
    "-K",
    "--config",
    "--cacert",
    "--cert",
    "--key",
    "-E",
    "--resolve",
    "--retry",
    "-r",
    "--range",
    "-T",
    "--upload-file",
    "--url",
];

pub(super) fn analyze(
    program: &str,
    simple: &Simple,
    ctx: &Context<'_>,
    cwd: &Path,
    out: &mut Analysis,
    facts: &mut Facts,
) {
    match program {
        "curl" => curl(simple, ctx, cwd, out, facts),
        "wget" => wget(simple, ctx, cwd, out, facts),
        "http" | "https" | "xh" => httpie(simple, ctx, cwd, out, facts),
        "nc" | "ncat" | "netcat" | "telnet" | "socat" => raw(program, simple, ctx, out, facts),
        "scp" | "sftp" | "rsync" => copy(simple, ctx, cwd, out, facts),
        _ => remote_shell(simple, ctx, out),
    }
}

fn host_resource(ctx: &Context<'_>, word: &Word, out: &mut Analysis) -> Option<String> {
    if word.dynamic {
        out.unresolved(format!("destination `{}` is only known at run time", word.text));
        return None;
    }
    let host = host_of(&word.text)?;
    identity(ctx, ResourceKind::Host, &host, Evidence::Declared, out);
    Some(host)
}

/// Records an upload of `payload` (an `@file`, `-` for standard input, or literal
/// data) to `host`.
fn payload(word: &str, host: &str, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis, facts: &mut Facts) {
    if word == "@-" || word == "-" || word.ends_with("=@-") {
        facts.sinks.push(host.into());
        return;
    }
    let file = word
        .rsplit_once("=@")
        .map(|(_, f)| f)
        .or_else(|| word.strip_prefix('@'))
        .or_else(|| word.strip_prefix('<'));
    if let Some(file) = file {
        let w = Word {
            text: file.into(),
            ..Word::default()
        };
        if let Some(source) = sensitive_read(&w, ctx, cwd, out) {
            out.flow(&source, Sink::Network(host.into()), Evidence::Declared);
            facts.sources.retain(|s| s != &source);
        }
    }
}

fn curl(simple: &Simple, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis, facts: &mut Facts) {
    let args = &simple.argv;
    let mut urls = Vec::new();
    let mut data = Vec::new();
    let mut uploads = Vec::new();
    let mut method_mutates = false;
    let mut credentials = Vec::new();
    let mut i = 1;
    while i < args.len() {
        let t = args[i].text.as_str();
        let value = args.get(i + 1);
        if CURL_DATA.contains(&t) {
            if let Some(v) = value {
                data.push(v.clone());
            }
            i += 2;
            continue;
        }
        if let Some((name, v)) = t.split_once('=').filter(|(n, _)| CURL_DATA.contains(n)) {
            let _ = name;
            data.push(Word {
                text: v.into(),
                ..args[i].clone()
            });
            i += 1;
            continue;
        }
        if CURL_VALUED.contains(&t) {
            if let Some(v) = value {
                match t {
                    "-T" | "--upload-file" => uploads.push(v.clone()),
                    "-X" | "--request" => {
                        method_mutates = !v.text.eq_ignore_ascii_case("GET") && !v.text.eq_ignore_ascii_case("HEAD");
                    }
                    "-o" | "--output" => write_target(v, ctx, cwd, out),
                    "--url" => urls.push(v.clone()),
                    "-H" | "--header" | "-u" | "--user" if v.dynamic => credentials.push(v.clone()),
                    _ => {}
                }
            }
            i += 2;
            continue;
        }
        if !t.starts_with('-') {
            urls.push(args[i].clone());
        }
        i += 1;
    }
    let sends = !data.is_empty() || !uploads.is_empty() || method_mutates;
    let mut hosts = Vec::new();
    for url in &urls {
        if let Some(host) = host_resource(ctx, url, out) {
            hosts.push(host);
        } else if url.dynamic {
            hosts.push("<unresolved>".into());
        }
    }
    for host in &hosts {
        if sends {
            out.op(OpKind::NetworkUpload, Some(host.clone()), Evidence::Declared);
            facts.payload_sources.push(host.clone());
        } else {
            out.op(OpKind::NetworkFetch, Some(host.clone()), Evidence::Declared);
            facts.fetches = !simple.redirects.iter().any(|r| r.fd.is_none_or(|fd| fd == 1))
                && !args
                    .iter()
                    .any(|w| matches!(w.text.as_str(), "-o" | "-O" | "--output" | "--remote-name"));
        }
        for d in &data {
            payload(&d.text, host, ctx, cwd, out, facts);
            for name in variables_in(d) {
                if credential_name(&name) {
                    out.flow(&format!("env:{name}"), Sink::Network(host.clone()), Evidence::Declared);
                }
            }
        }
        for u in &uploads {
            let text = if u.text == "-" || u.text == "." {
                "-".to_string()
            } else {
                format!("@{}", u.text)
            };
            payload(&text, host, ctx, cwd, out, facts);
        }
        for c in &credentials {
            for name in variables_in(c) {
                out.flow(
                    &format!("credential:{name}"),
                    Sink::Network(host.clone()),
                    Evidence::Declared,
                );
            }
        }
    }
}

fn variables_in(word: &Word) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = word.text.as_str();
    while let Some(i) = rest.find('$') {
        rest = &rest[i + 1..];
        let r = rest.strip_prefix('{').unwrap_or(rest);
        let name: String = r
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if !name.is_empty() {
            out.push(name);
        }
    }
    out
}

fn wget(simple: &Simple, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis, facts: &mut Facts) {
    let args = &simple.argv;
    let mut sends = Vec::new();
    let mut urls = Vec::new();
    let mut to_stdout = false;
    let mut i = 1;
    while i < args.len() {
        let t = args[i].text.as_str();
        if let Some(file) = t
            .strip_prefix("--post-file=")
            .or_else(|| t.strip_prefix("--body-file="))
        {
            sends.push(format!("@{file}"));
        } else if t.starts_with("--post-data=") || t.starts_with("--body-data=") || t.starts_with("--method=") {
            sends.push(String::new());
        } else if matches!(t, "--post-file" | "--body-file") {
            sends.push(format!("@{}", args.get(i + 1).map_or("", |w| w.text.as_str())));
            i += 1;
        } else if matches!(t, "--post-data" | "--body-data" | "--method") {
            sends.push(String::new());
            i += 1;
        } else if t == "-O" || t == "--output-document" {
            match args.get(i + 1) {
                Some(w) if w.text == "-" => to_stdout = true,
                Some(w) => write_target(w, ctx, cwd, out),
                None => {}
            }
            i += 1;
        } else if t == "-qO-" || t == "-O-" {
            to_stdout = true;
        } else if !t.starts_with('-') {
            urls.push(args[i].clone());
        }
        i += 1;
    }
    for url in &urls {
        let Some(host) = host_resource(ctx, url, out) else {
            continue;
        };
        if sends.is_empty() {
            out.op(OpKind::NetworkFetch, Some(host.clone()), Evidence::Declared);
            facts.fetches |= to_stdout;
        } else {
            out.op(OpKind::NetworkUpload, Some(host.clone()), Evidence::Declared);
            for s in &sends {
                payload(s, &host, ctx, cwd, out, facts);
            }
        }
    }
}

fn httpie(simple: &Simple, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis, facts: &mut Facts) {
    let positional: Vec<&Word> = simple
        .argv
        .iter()
        .skip(1)
        .filter(|w| !w.text.starts_with('-'))
        .collect();
    let mut rest = positional.iter();
    let mut first = rest.next();
    let mut mutates = false;
    if let Some(w) = first
        && w.text.chars().all(|c| c.is_ascii_uppercase())
    {
        mutates = !matches!(w.text.as_str(), "GET" | "HEAD" | "OPTIONS");
        first = rest.next();
    }
    let Some(url) = first else {
        return;
    };
    let Some(host) = host_resource(ctx, url, out) else {
        return;
    };
    let items: Vec<&&Word> = rest.collect();
    let data = items.iter().any(|w| w.text.contains('=') || w.text.contains('@'));
    if mutates || data {
        out.op(OpKind::NetworkUpload, Some(host.clone()), Evidence::Declared);
        facts.sinks.push(host.clone());
        for item in items {
            if let Some((_, file)) = item.text.split_once('@') {
                payload(&format!("@{file}"), &host, ctx, cwd, out, facts);
            }
        }
    } else {
        out.op(OpKind::NetworkFetch, Some(host), Evidence::Declared);
        facts.fetches = true;
    }
}

fn raw(program: &str, simple: &Simple, ctx: &Context<'_>, out: &mut Analysis, facts: &mut Facts) {
    let positional: Vec<&Word> = simple
        .argv
        .iter()
        .skip(1)
        .filter(|w| !w.text.starts_with('-'))
        .collect();
    let target = if program == "socat" {
        positional
            .iter()
            .find_map(|w| {
                let upper = w.text.to_ascii_uppercase();
                ["TCP:", "TCP4:", "TCP6:", "UDP:", "OPENSSL:", "SSL:"]
                    .iter()
                    .find_map(|p| upper.starts_with(p).then(|| w.text[p.len()..].to_string()))
            })
            .map(|t| Word {
                text: t,
                ..Word::default()
            })
    } else {
        positional.first().map(|w| (*w).clone())
    };
    let listening = simple.argv.iter().any(|w| w.text == "-l" || w.text.starts_with("-l"));
    let Some(target) = target else {
        return;
    };
    if listening {
        out.op(OpKind::RemoteShell, Some("listener".into()), Evidence::Declared);
        return;
    }
    let Some(host) = host_resource(ctx, &target, out) else {
        return;
    };
    out.op(OpKind::NetworkUpload, Some(host.clone()), Evidence::Declared);
    facts.sinks.push(host);
}

/// `scp`, `sftp` and `rsync`: an operand `[user@]host:path` is remote.
fn copy(simple: &Simple, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis, facts: &mut Facts) {
    let operands: Vec<&Word> = simple
        .argv
        .iter()
        .skip(1)
        .filter(|w| !w.text.starts_with('-'))
        .collect();
    let remote = |w: &Word| {
        let (left, _) = w.text.split_once(':')?;
        (!left.contains('/') && !left.is_empty()).then(|| left.rsplit('@').next().unwrap_or(left).to_ascii_lowercase())
    };
    let Some((dest, sources)) = operands.split_last() else {
        return;
    };
    if let Some(host) = remote(dest) {
        identity(ctx, ResourceKind::Host, &host, Evidence::Declared, out);
        out.op(OpKind::NetworkUpload, Some(host.clone()), Evidence::Declared);
        for source in sources {
            if let Some(path) = sensitive_read(source, ctx, cwd, out) {
                out.flow(&path, Sink::Network(host.clone()), Evidence::Declared);
                facts.sources.retain(|s| s != &path);
            }
        }
    } else {
        for source in sources {
            if let Some(host) = remote(source) {
                out.op(OpKind::NetworkFetch, Some(host), Evidence::Declared);
            }
        }
        write_target(dest, ctx, cwd, out);
    }
}

fn remote_shell(simple: &Simple, ctx: &Context<'_>, out: &mut Analysis) {
    const VALUED: &[&str] = &[
        "-p", "-i", "-l", "-o", "-F", "-J", "-L", "-R", "-D", "-W", "-b", "-c", "-E", "-S", "-w",
    ];
    let args = &simple.argv;
    let mut i = 1;
    while i < args.len() {
        let t = args[i].text.as_str();
        if VALUED.contains(&t) {
            i += 2;
            continue;
        }
        if t.starts_with('-') {
            i += 1;
            continue;
        }
        let host = t.rsplit('@').next().unwrap_or(t).to_ascii_lowercase();
        if args[i].dynamic {
            out.unresolved("remote host is only known at run time");
            out.op(OpKind::RemoteShell, None, Evidence::Unresolved);
        } else {
            identity(ctx, ResourceKind::Host, &host, Evidence::Declared, out);
            out.op(OpKind::RemoteShell, Some(host), Evidence::Declared);
        }
        return;
    }
}
