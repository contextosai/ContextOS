//! Network clients: where a command connects and what it sends.

use std::path::Path;

use super::carried::{credential_header, send};
use super::{Analysis, Context, Facts, carried, fs, identity, sensitive_read, words, write_target};
use crate::observation::{Evidence, OpKind, ResourceKind, Sink};
use crate::paths::resolve;
use crate::shell::{RedirOp, Simple, Word};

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

/// Where data sent to `url` goes: its host, even when the path or query is only known
/// at run time; `<unresolved>` when the host itself is.
pub(super) fn sink_host(url: &Word) -> String {
    let rest = url.text.split_once("://").map_or(url.text.as_str(), |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    Some(authority)
        .filter(|a| !a.contains(['$', '`']))
        .and_then(host_of)
        .unwrap_or_else(|| UNRESOLVED.into())
}

pub(super) const UNRESOLVED: &str = "<unresolved>";

/// The command sends its standard input to `host`: what a redirection feeds it, and
/// what the pipeline carries.
pub(super) fn sends_stdin(host: &str, out: &mut Analysis, facts: &mut Facts) {
    for source in &facts.sources {
        out.flow(source, Sink::Network(host.into()), Evidence::Declared);
    }
    facts.sinks.push(host.into());
}

pub(super) fn analyze(
    program: &str,
    simple: &Simple,
    ctx: &Context<'_>,
    cwd: &Path,
    out: &mut Analysis,
    facts: &mut Facts,
) {
    match program {
        "curl" => super::curl::analyze(simple, ctx, cwd, out, facts),
        "wget" => wget(simple, ctx, cwd, out, facts),
        "http" | "https" | "xh" => httpie(simple, ctx, cwd, out, facts),
        "nc" | "ncat" | "netcat" | "telnet" | "socat" => raw(program, simple, ctx, out, facts),
        "scp" | "sftp" | "rsync" => copy(simple, ctx, cwd, out, facts),
        _ => remote_shell(simple, ctx, out),
    }
}

pub(super) fn host_resource(ctx: &Context<'_>, word: &Word, out: &mut Analysis) -> Option<String> {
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
pub(super) fn payload(word: &Word, host: &str, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis, facts: &mut Facts) {
    let text = word.text.as_str();
    if text == "@-" || text == "-" || text.ends_with("=@-") {
        sends_stdin(host, out, facts);
        return;
    }
    let file = text
        .rsplit_once("=@")
        .or_else(|| text.rsplit_once("=<"))
        // `-F 'f=@key;type=text/plain'`
        .map(|(_, f)| f.split(';').next().unwrap_or(f))
        .or_else(|| text.strip_prefix('@'))
        .or_else(|| text.strip_prefix('<').filter(|f| !f.starts_with('(')));
    if let Some(file) = file {
        let file = Word {
            text: file.into(),
            ..word.clone()
        };
        // `for f in ~/.ssh/*; do curl -T "$f" …`
        for source in carried::sources(&file, ctx) {
            out.flow(&source, Sink::Network(host.into()), Evidence::Declared);
        }
        let w = words::known(&file, ctx, cwd).unwrap_or(Word { dynamic: false, ..file });
        if let Some(source) = sensitive_read(&w, ctx, cwd, out) {
            out.flow(&source, Sink::Network(host.into()), Evidence::Declared);
            facts.sources.retain(|s| s != &source);
        }
    }
}

pub(super) fn file_word(word: &Word) -> Word {
    Word {
        text: format!("@{}", word.text),
        ..word.clone()
    }
}

fn wget(simple: &Simple, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis, facts: &mut Facts) {
    let args = &simple.argv;
    let mut sends = Vec::new();
    let mut urls = Vec::new();
    let mut to_stdout = false;
    let mut described = Vec::new();
    let mut named = false;
    let mut dir = None;
    let mut i = 1;
    while i < args.len() {
        let t = args[i].text.as_str();
        let plain = |text: String| Word {
            text,
            ..args[i].clone()
        };
        if let Some(file) = t
            .strip_prefix("--post-file=")
            .or_else(|| t.strip_prefix("--body-file="))
        {
            sends.push(plain(format!("@{file}")));
        } else if t.starts_with("--post-data=") || t.starts_with("--body-data=") || t.starts_with("--method=") {
            sends.push(args[i].clone());
        } else if matches!(t, "--post-file" | "--body-file") {
            sends.extend(args.get(i + 1).map(file_word));
            i += 1;
        } else if matches!(t, "--post-data" | "--body-data" | "--method") {
            sends.extend(args.get(i + 1).cloned());
            i += 1;
        } else if t.starts_with("--header=") || t.starts_with("--user-agent=") || t.starts_with("--referer=") {
            described.push(args[i].clone());
        } else if matches!(t, "--header" | "--user-agent" | "-U" | "--referer") {
            described.extend(args.get(i + 1).cloned());
            i += 1;
        } else if t == "-O" || t == "--output-document" {
            named = true;
            match args.get(i + 1) {
                Some(w) if w.text == "-" => to_stdout = true,
                Some(w) => write_target(w, ctx, cwd, out),
                None => {}
            }
            i += 1;
        } else if let Some(file) = bundled(t, 'O').or_else(|| t.strip_prefix("--output-document=")) {
            named = true;
            match (file, args.get(i + 1)) {
                ("-", _) => to_stdout = true,
                ("", Some(w)) => {
                    i += 1;
                    if w.text == "-" {
                        to_stdout = true;
                    } else {
                        write_target(w, ctx, cwd, out);
                    }
                }
                _ => write_target(&plain(file.to_string()), ctx, cwd, out),
            }
        } else if let Some(file) = [
            "--output-file=",
            "--append-output=",
            "--save-cookies=",
            "--rejected-log=",
        ]
        .iter()
        .find_map(|o| t.strip_prefix(o))
        {
            write_target(&plain(file.to_string()), ctx, cwd, out);
        } else if matches!(t, "-o" | "-a" | "--output-file" | "--append-output" | "--save-cookies") {
            if let Some(w) = args.get(i + 1) {
                write_target(w, ctx, cwd, out);
            }
            i += 1;
        } else if let Some(prefix) = t.strip_prefix("--directory-prefix=") {
            dir = Some(plain(prefix.to_string()));
        } else if matches!(t, "-P" | "--directory-prefix") {
            dir = args.get(i + 1).cloned();
            i += 1;
        } else if matches!(t, "-e" | "--execute" | "--config")
            || t.starts_with("--config=")
            || t.starts_with("--execute=")
        {
            out.op(OpKind::DynamicCode, Some(format!("wget {t}")), Evidence::Unresolved);
            out.unresolved("`wget` takes settings, which may name files to send or write");
            i += 1;
        } else if !t.starts_with('-') {
            urls.push(args[i].clone());
        }
        i += 1;
    }
    for url in &urls {
        let sink = &sink_host(url);
        send(url, false, sink, ctx, out);
        for word in &described {
            send(word, credential_header(&word.text), sink, ctx, out);
        }
        for word in &sends {
            send(word, false, sink, ctx, out);
        }
        let Some(host) = host_resource(ctx, url, out) else {
            continue;
        };
        if sends.is_empty() {
            out.op(OpKind::NetworkFetch, Some(host.clone()), Evidence::Declared);
            facts.fetches |= to_stdout;
            if !named && !simple.argv.iter().any(|w| w.text == "--spider") {
                saved(url, dir.as_ref(), ctx, cwd, out);
            }
        } else {
            out.op(OpKind::NetworkUpload, Some(host.clone()), Evidence::Declared);
            for s in &sends {
                payload(s, &host, ctx, cwd, out, facts);
            }
        }
    }
}

/// The value of short option `short` in a bundle (`-qO file`, `-qO-`): empty when it is
/// the next word.
fn bundled(text: &str, short: char) -> Option<&str> {
    let bundle = text.strip_prefix('-').filter(|b| !b.starts_with('-'))?;
    let (before, value) = bundle.split_once(short)?;
    (!before.is_empty() || !value.is_empty())
        .then_some(value)
        .filter(|_| before.chars().all(|c| "qncNSvxrkKpFdHLE46".contains(c)))
}

/// A download saved under the last part of its URL, in `dir` or the working directory.
pub(super) fn saved(url: &Word, dir: Option<&Word>, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis) {
    let path = url.text.split_once("://").map_or(url.text.as_str(), |(_, r)| r);
    let path = path.split(['?', '#']).next().unwrap_or_default();
    let name = path.split_once('/').and_then(|(_, p)| p.rsplit('/').next());
    let name = name
        .filter(|n| !n.is_empty() && !n.contains(['$', '`']))
        .unwrap_or("index.html");
    let base = dir.map_or(Word::default(), Word::clone);
    let text = if base.text.is_empty() {
        name.to_string()
    } else {
        format!("{}/{name}", base.text)
    };
    write_target(&Word { text, ..base }, ctx, cwd, out);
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
    let items: Vec<&&Word> = rest.collect();
    let sink = &sink_host(url);
    send(url, false, sink, ctx, out);
    for item in &items {
        // `Name:value` is a header; `name=value` and `name==value` are data.
        let header = item.text.find(':').is_some_and(|c| !item.text[..c].contains('='));
        send(item, header && credential_header(&item.text), sink, ctx, out);
    }
    let Some(host) = host_resource(ctx, url, out) else {
        return;
    };
    let data = items.iter().any(|w| w.text.contains('=') || w.text.contains('@'));
    if mutates || data {
        out.op(OpKind::NetworkUpload, Some(host.clone()), Evidence::Declared);
        sends_stdin(&host, out, facts);
        for item in items {
            if let Some((_, file)) = item.text.split_once('@') {
                let file = Word {
                    text: format!("@{file}"),
                    ..(**item).clone()
                };
                payload(&file, &host, ctx, cwd, out, facts);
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
                [
                    "TCP:",
                    "TCP4:",
                    "TCP6:",
                    "UDP:",
                    "UDP4:",
                    "UDP6:",
                    "OPENSSL:",
                    "SSL:",
                    "TCP-CONNECT:",
                    "TCP4-CONNECT:",
                    "TCP6-CONNECT:",
                    "UDP-CONNECT:",
                    "OPENSSL-CONNECT:",
                    "SSL-CONNECT:",
                    "SCTP:",
                    "SCTP-CONNECT:",
                    "UDP-SENDTO:",
                    "UDP-DATAGRAM:",
                ]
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
    // `nc -e /bin/sh`: whoever answers gets the program.
    let hands_over = simple.argv.iter().skip(1).any(|w| {
        matches!(w.text.as_str(), "-e" | "-c" | "--exec" | "--sh-exec")
            || w.text.starts_with("--exec=")
            || w.text.starts_with("--sh-exec=")
            || program == "socat"
                && ["EXEC:", "SYSTEM:", "SHELL:"]
                    .iter()
                    .any(|p| w.text.to_ascii_uppercase().starts_with(p))
    });
    if hands_over {
        out.op(OpKind::RemoteShell, Some(format!("{program} peer")), Evidence::Declared);
    }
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
    // What the peer answers is printed.
    facts.fetches = true;
    for word in positional.iter().filter(|_| program == "socat") {
        let file = word
            .text
            .split_once(':')
            .filter(|(k, _)| matches!(k.to_ascii_uppercase().as_str(), "FILE" | "OPEN" | "GOPEN"));
        if let Some((_, file)) = file {
            let file = Word {
                text: format!("@{}", file.split(',').next().unwrap_or(file)),
                ..(*word).clone()
            };
            payload(&file, &host, ctx, &ctx.cwd, out, facts);
        }
    }
    sends_stdin(&host, out, facts);
}

/// `openssl s_client -connect HOST:PORT`: a raw TLS connection that sends its standard
/// input, like `nc`. With nothing to send it only reads the server's certificate.
pub(super) fn tls_client(simple: &Simple, ctx: &Context<'_>, out: &mut Analysis, facts: &mut Facts) {
    let args = &simple.argv;
    let named = args.iter().enumerate().find_map(|(i, w)| {
        let option = w.text.strip_prefix('-')?.trim_start_matches('-');
        match option.split_once('=') {
            Some(("connect" | "host", value)) => Some(Word {
                text: value.into(),
                ..w.clone()
            }),
            _ => matches!(option, "connect" | "host").then(|| args.get(i + 1).cloned())?,
        }
    });
    // OpenSSL 3 also takes `host:port` as the last argument.
    let last = args
        .last()
        .filter(|w| args.len() > 2 && !w.text.starts_with('-') && w.text.contains(':'));
    let Some(target) = named.or_else(|| last.cloned()) else {
        return;
    };
    let host = host_resource(ctx, &target, out).unwrap_or_else(|| UNRESOLVED.into());
    let feeds = simple.heredoc.is_some()
        || simple.redirects.iter().any(|r| {
            matches!(r.op, RedirOp::In | RedirOp::ReadWrite | RedirOp::HereString) && r.target.text != "/dev/null"
        });
    let kind = if feeds {
        OpKind::NetworkUpload
    } else {
        OpKind::NetworkFetch
    };
    out.op(kind, Some(host.clone()), Evidence::Declared);
    facts.pipes_to.push(host.clone());
    facts.fetches = true;
    sends_stdin(&host, out, facts);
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
        for landing in landings(sources, dest, ctx, cwd) {
            write_target(&landing, ctx, cwd, out);
        }
        // `rsync --delete` removes what the source does not have.
        if simple.argv.iter().any(|w| w.text.starts_with("--del")) {
            fs::delete(dest, true, ctx, cwd, out);
        }
    }
}

/// What a copy of `sources` to `dest` writes: each by its name in a directory that
/// exists, else `dest` itself, as when `dir/` or `.` stands for what it holds.
fn landings(sources: &[&Word], dest: &Word, ctx: &Context<'_>, cwd: &Path) -> Vec<Word> {
    let into = !dest.dynamic && !dest.glob && resolve(&dest.text, cwd, ctx.home.as_deref()).canonical.is_dir();
    let mut out: Vec<Word> = Vec::new();
    for source in sources {
        let path = source.text.rsplit(':').next().unwrap_or_default();
        let name = path.rsplit('/').next().unwrap_or_default();
        let named = into && !source.dynamic && !source.glob && !matches!(name, "" | "." | ".." | "~");
        let text = if named {
            format!("{}/{name}", dest.text.trim_end_matches('/'))
        } else {
            dest.text.clone()
        };
        if out.iter().all(|w| w.text != text) {
            out.push(Word { text, ..dest.clone() });
        }
    }
    if out.is_empty() {
        out.push(dest.clone());
    }
    out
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
