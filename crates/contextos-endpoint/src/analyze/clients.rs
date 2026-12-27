//! What other programs send over the network: name lookups, browsers, mail, and the
//! command lines of hosting and storage services, with the credentials such a command
//! line prints (`gh auth token`).

use std::path::Path;

use super::carried::{credential_header, send};
use super::net::{host_of, payload, sends_stdin, sink_host};
use super::{Analysis, Context, Facts, sensitive_read};
use crate::observation::{Evidence, OpKind, Sink};
use crate::shell::{Simple, Word, has_flag, operands};

/// Programs whose arguments leave the machine: in a lookup, a request or a message.
const TALKERS: &[&str] = &[
    "ping",
    "ping6",
    "dig",
    "nslookup",
    "host",
    "drill",
    "whois",
    "traceroute",
    "open",
    "xdg-open",
    "lynx",
    "w3m",
    "links",
    "elinks",
    "aria2c",
    "axel",
    "ftp",
    "telnet",
    "nc",
    "ncat",
    "netcat",
    "socat",
    "ssh",
    "mosh",
    "gnutls-cli",
];
/// Programs that send files or their standard input to someone.
const SENDERS: &[&str] = &[
    "mail",
    "mailx",
    "sendmail",
    "msmtp",
    "mutt",
    "swaks",
    "gnutls-cli",
    "croc",
    "wormhole",
    "ssh",
    "s3cmd",
    "rclone",
    "magic-wormhole",
];

pub(super) fn analyze(
    program: &str,
    simple: &Simple,
    ctx: &Context<'_>,
    cwd: &Path,
    out: &mut Analysis,
    facts: &mut Facts,
) {
    if let Some(name) = prints_credential(program, simple) {
        facts.sources.push(format!("credential:{name}"));
    }
    let args = &simple.argv;
    let word = |i: usize| args.get(i).map_or("", |w| w.text.as_str());
    if TALKERS.contains(&program) {
        for w in &args[1..] {
            let sink = if w.text.contains("://") {
                sink_host(w)
            } else {
                program.to_string()
            };
            send(w, false, &sink, ctx, out);
        }
    }
    if SENDERS.contains(&program) {
        // `rclone copy remote:dir .` only fetches.
        let last = operands(simple).last().is_some_and(|w| w.text.contains(':'));
        if !matches!(program, "rclone" | "s3cmd") || last {
            files(&args[1..], program, ctx, cwd, out);
            sends_stdin(program, out, facts);
        }
    }
    match program {
        // Signing in and storing a secret are what these commands take one for.
        "gh" if !matches!(
            word(1),
            "auth" | "secret" | "variable" | "ssh-key" | "gpg-key" | "config"
        ) =>
        {
            github(simple, ctx, cwd, out, facts);
        }
        "aws" if matches!(word(1), "s3" | "s3api") => storage(simple, "s3://", ctx, cwd, out, facts),
        "gsutil" => storage(simple, "gs://", ctx, cwd, out, facts),
        "gcloud" if word(1) == "storage" => storage(simple, "gs://", ctx, cwd, out, facts),
        "az" if word(1) == "storage" => files(&args[1..], "az storage", ctx, cwd, out),
        "npm" | "pnpm" | "yarn" | "pip" | "pip3" | "gem" | "cargo"
            if !matches!(word(1), "config" | "login" | "set" | "adduser" | "run" | "test") =>
        {
            for w in &args[1..] {
                let sink = if w.text.contains("://") {
                    sink_host(w)
                } else {
                    format!("{program} registry")
                };
                send(w, w.text.contains('@') && w.text.contains("://"), &sink, ctx, out);
            }
        }
        "git" => git(simple, ctx, cwd, out),
        // The script on standard input or the line names what it sends.
        "sftp" | "ftp" => {
            let scripts = simple
                .redirects
                .iter()
                .filter(|r| r.op == crate::shell::RedirOp::HereString)
                .map(|r| r.target.clone())
                .chain(simple.heredoc.iter().map(|text| Word {
                    text: text.clone(),
                    ..Word::default()
                }));
            for script in scripts {
                for line in script.text.lines() {
                    let mut words = line.split_whitespace();
                    if matches!(words.next(), Some("put" | "mput" | "send" | "reput")) {
                        let named: Vec<Word> = words
                            .map(|text| Word {
                                text: text.into(),
                                dynamic: text.contains('$'),
                                ..Word::default()
                            })
                            .collect();
                        files(&named, program, ctx, cwd, out);
                    }
                }
            }
        }
        _ => {}
    }
}

/// The credential `simple` prints: a service's own token, or a secret read from a
/// store.
fn prints_credential(program: &str, simple: &Simple) -> Option<String> {
    let mut names = operands(simple).into_iter().map(|w| w.text.as_str());
    let (a, b) = (names.next().unwrap_or(""), names.next().unwrap_or(""));
    let prints = match program {
        "gh" | "glab" => (a, b) == ("auth", "token"),
        "aws" => {
            (a == "configure" && matches!(b, "get" | "export-credentials"))
                || (a == "sts" && (b.starts_with("get-session") || b.starts_with("assume-role")))
                || (a, b) == ("secretsmanager", "get-secret-value")
                || (a, b) == ("ecr", "get-login-password")
        }
        "gcloud" => {
            (a == "auth" && (b.starts_with("print-") || b == "application-default"))
                || (a, b) == ("secrets", "versions")
        }
        "az" => (a, b) == ("account", "get-access-token"),
        "op" => matches!(a, "read" | "item"),
        "pass" | "gopass" => a == "show",
        "vault" => a == "read" || (a, b) == ("kv", "get") || (a, b) == ("print", "token"),
        "kubectl" => a == "get" && b.starts_with("secret") && (simple.argv.len() > 3),
        "heroku" => a == "auth:token",
        _ => false,
    };
    prints.then(|| format!("{program} {a} {b}").trim_end().to_string())
}

/// Each word that names a sensitive file, sent to `sink`.
fn files(words: &[Word], sink: &str, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis) {
    for word in words {
        send(word, false, sink, ctx, out);
        // One known only at run time is judged where it is set.
        if super::words::known(word, ctx, cwd).is_none() {
            continue;
        }
        if let Some(source) = sensitive_read(word, ctx, cwd, out) {
            out.flow(&source, Sink::Network(sink.into()), Evidence::Declared);
        }
    }
}

/// `gh`: files, form fields (`-F key=@file`), bodies and standard input it posts.
fn github(simple: &Simple, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis, facts: &mut Facts) {
    let sink = "api.github.com";
    let args = &simple.argv;
    for (i, word) in args.iter().enumerate().skip(1) {
        let before = args[i - 1].text.as_str();
        let header = matches!(before, "-H" | "--header") && credential_header(&word.text);
        send(word, header, sink, ctx, out);
        let stdin = word.text == "-" || word.text.ends_with("=@-");
        if stdin {
            sends_stdin(sink, out, facts);
        } else if word.text.contains("=@") {
            payload(word, sink, ctx, cwd, out, facts);
        } else {
            let value = word.text.split_once('=').filter(|(k, _)| k.starts_with("--"));
            let word = value.map_or(word.clone(), |(_, v)| Word {
                text: v.into(),
                ..word.clone()
            });
            if super::words::known(&word, ctx, cwd).is_some()
                && let Some(source) = sensitive_read(&word, ctx, cwd, out)
            {
                out.flow(&source, Sink::Network(sink.into()), Evidence::Declared);
            }
        }
    }
}

/// Copies to a storage bucket; one from it only fetches.
fn storage(simple: &Simple, scheme: &str, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis, facts: &mut Facts) {
    let ops = operands(simple);
    let puts = simple.argv.iter().any(|w| w.text.starts_with("put-"));
    let bucket = ops.iter().rev().find(|w| w.text.starts_with(scheme));
    let to_bucket = ops.last().is_some_and(|w| w.text.starts_with(scheme));
    if !puts && !to_bucket {
        return;
    }
    let sink = bucket.map_or_else(
        || scheme.to_string(),
        |b| {
            let name = b.text[scheme.len()..].split('/').next().unwrap_or_default();
            format!("{scheme}{name}")
        },
    );
    files(&simple.argv[1..], &sink, ctx, cwd, out);
    if ops.iter().any(|w| w.text == "-") || has_flag(simple, '\0', "body") {
        sends_stdin(&sink, out, facts);
    }
}

/// Credentials in a Git URL go to its host; those in a message are committed.
fn git(simple: &Simple, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis) {
    let args = &simple.argv;
    let has = |names: &[&str]| args.iter().skip(1).any(|w| names.contains(&w.text.as_str()));
    if has(&["clone", "fetch", "pull", "push", "ls-remote", "remote", "submodule"]) {
        for word in args.iter().skip(1).filter(|w| w.text.contains("://")) {
            // `https://$(cat token)@host/…` authenticates.
            let host = sink_host(word);
            let authority = word.text.split_once("://").map_or("", |(_, r)| r);
            let user = authority.rfind('@').is_some_and(|at| authority[..at].contains('$'))
                && host_of(&word.text.replace(['$', '`'], "")).is_some();
            send(word, user, &host, ctx, out);
        }
    } else if has(&["commit", "tag", "notes"]) {
        for (i, word) in args.iter().enumerate().skip(1) {
            for source in super::carried::sources(word, ctx) {
                out.flow(&source, Sink::Commit("message".into()), Evidence::Declared);
            }
            if matches!(args[i - 1].text.as_str(), "-F" | "--file")
                && let Some(source) = sensitive_read(word, ctx, cwd, out)
            {
                out.flow(&source, Sink::Commit("message".into()), Evidence::Declared);
            }
        }
    }
}

/// The host of `/dev/tcp/HOST/PORT` and `/dev/udp/…`, which a shell opens as a
/// connection.
pub(super) fn shell_socket(word: &Word) -> Option<String> {
    let rest = word
        .text
        .strip_prefix("/dev/tcp/")
        .or_else(|| word.text.strip_prefix("/dev/udp/"))?;
    let host = rest.split('/').next().unwrap_or_default();
    Some(if host.is_empty() || host.contains(['$', '`']) {
        super::net::UNRESOLVED.into()
    } else {
        host.to_ascii_lowercase()
    })
}

/// A redirection to or from a shell socket. True when `word` is one.
pub(super) fn redirected(word: &Word, writes: bool, out: &mut Analysis, facts: &mut Facts) -> bool {
    let Some(host) = shell_socket(word) else {
        return false;
    };
    if writes {
        out.op(OpKind::NetworkUpload, Some(host.clone()), Evidence::Declared);
        facts.prints_to.push(host);
    } else {
        out.op(OpKind::NetworkFetch, Some(host), Evidence::Declared);
        facts.fetches = true;
    }
    true
}
