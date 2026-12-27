//! `curl`: where it connects, and what its body, files, headers and URL send there.

use std::path::Path;

use super::carried::{credential_header, send, variables_in};
use super::fs::credential_name;
use super::net::{UNRESOLVED, file_word, host_resource, payload, saved, sends_stdin, sink_host};
use super::{Analysis, Context, Facts, write_target};
use crate::observation::{Evidence, OpKind, Sink};
use crate::shell::{Simple, Word};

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
    "--url-query",
    "--oauth2-bearer",
    "--proxy-header",
    "--proxy-user",
    "-U",
    "-C",
    "-D",
    "-P",
    "-Q",
    "-t",
    "-y",
    "-Y",
    "-z",
    "-h",
    "--output-dir",
    "--dump-header",
    "--trace",
    "--trace-ascii",
    "--stderr",
    "--etag-save",
    "--etag-compare",
    "--hsts",
    "--alt-svc",
    "--libcurl",
    "--unix-socket",
    "--abstract-unix-socket",
    "--variable",
    "--preproxy",
    "--socks4",
    "--socks4a",
    "--socks5",
    "--socks5-hostname",
    "--interface",
    "--limit-rate",
    "--max-filesize",
    "--max-redirs",
    "--retry-delay",
    "--retry-max-time",
    "--connect-to",
    "--dns-servers",
    "--doh-url",
    "--aws-sigv4",
    "--proto",
    "--proto-default",
    "--quote",
    "--pass",
    "--capath",
    "--cert-type",
    "--key-type",
    "--ciphers",
    "--pinnedpubkey",
    "--netrc-file",
];
/// curl options naming a file it writes.
const CURL_WRITES: &[&str] = &[
    "-o",
    "--output",
    "-c",
    "--cookie-jar",
    "-D",
    "--dump-header",
    "--trace",
    "--trace-ascii",
    "--stderr",
    "--etag-save",
    "--hsts",
    "--alt-svc",
    "--libcurl",
];
/// curl options naming a proxy, which sees where requests go.
const CURL_PROXIES: &[&str] = &[
    "-x",
    "--proxy",
    "--preproxy",
    "--socks4",
    "--socks4a",
    "--socks5",
    "--socks5-hostname",
    "--doh-url",
];
/// curl options whose value authenticates or describes the request.
const CURL_HEADERS: &[&str] = &[
    "-H",
    "--header",
    "-u",
    "--user",
    "-A",
    "--user-agent",
    "-e",
    "--referer",
    "-b",
    "--cookie",
    "--oauth2-bearer",
    "--proxy-header",
    "-U",
    "--proxy-user",
];

/// curl's arguments with bundled short options taken apart, as curl reads them:
/// `-sT key` is `-s -T key`, and `-d@key` is `-d @key`.
fn curl_args(argv: &[Word]) -> Vec<Word> {
    let mut out = Vec::with_capacity(argv.len());
    let mut value = false;
    for word in argv {
        let bundle = word
            .text
            .strip_prefix('-')
            .filter(|r| !r.starts_with('-') && r.len() > 1);
        let Some(bundle) = bundle.filter(|_| !value) else {
            let mut word = word.clone();
            if !value {
                word.text = long_name(&word.text);
            }
            value = !value && takes_value(&word.text);
            out.push(word);
            continue;
        };
        for (i, c) in bundle.char_indices() {
            let option = format!("-{c}");
            let valued = takes_value(&option);
            out.push(Word {
                text: option,
                ..Word::default()
            });
            if valued {
                let rest = &bundle[i + c.len_utf8()..];
                value = rest.is_empty();
                if !value {
                    out.push(Word {
                        text: rest.into(),
                        ..word.clone()
                    });
                }
                break;
            }
        }
    }
    out
}

/// A long option by its full name: curl takes any prefix that names one option
/// (`--upload-fil`), and `--expand-NAME` is NAME with variables filled in.
fn long_name(text: &str) -> String {
    let text = text
        .strip_prefix("--expand-")
        .map_or_else(|| text.to_string(), |name| format!("--{name}"));
    if !text.starts_with("--") || text.len() < 6 || text == "--head" || takes_value(&text) {
        return text;
    }
    CURL_DATA
        .iter()
        .chain(CURL_VALUED)
        .find(|o| o.starts_with(&text))
        .map_or(text, ToString::to_string)
}

fn takes_value(option: &str) -> bool {
    CURL_DATA.contains(&option) || CURL_VALUED.contains(&option)
}

pub(super) fn analyze(simple: &Simple, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis, facts: &mut Facts) {
    let args = &curl_args(&simple.argv);
    let mut urls = Vec::new();
    let mut data = Vec::new();
    let mut uploads = Vec::new();
    let mut method_mutates = false;
    let mut credentials = Vec::new();
    let mut headers = Vec::new();
    let mut files = Vec::new();
    let mut proxies = Vec::new();
    let mut dir = None;
    let mut i = 1;
    while i < args.len() {
        let t = args[i].text.as_str();
        let value = args.get(i + 1);
        if CURL_DATA.contains(&t) {
            if let Some(v) = value {
                match v.text.split_once('@') {
                    // `--data-urlencode name@file`
                    Some((name, file)) if t == "--data-urlencode" && !name.contains('=') => data.push(Word {
                        text: format!("@{file}"),
                        ..v.clone()
                    }),
                    _ => data.push(v.clone()),
                }
            }
            i += 2;
            continue;
        }
        if let Some((_, v)) = t.split_once('=').filter(|(n, _)| CURL_DATA.contains(n)) {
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
                    "--output-dir" => dir = Some(v.clone()),
                    // `--variable name@file`
                    "--variable" => {
                        if let Some((_, file)) = v.text.split_once('@').filter(|(n, _)| !n.contains('=')) {
                            files.push(Word {
                                text: format!("@{file}"),
                                ..v.clone()
                            });
                        }
                    }
                    "-K" | "--config" => {
                        out.op(
                            OpKind::DynamicCode,
                            Some(format!("curl -K {}", v.text)),
                            Evidence::Unresolved,
                        );
                        out.unresolved("`curl` reads options from a file, which may name files to send or write");
                    }
                    // Without a `=` it is a file of cookies.
                    "-b" | "--cookie" if !v.text.contains('=') && !v.text.is_empty() => files.push(file_word(v)),
                    _ if CURL_PROXIES.contains(&t) => proxies.push(v.clone()),
                    _ if CURL_WRITES.contains(&t) => write_target(v, ctx, cwd, out),
                    "--url" => urls.push(v.clone()),
                    "-H" | "--header" | "-u" | "--user" if v.dynamic => credentials.push(v.clone()),
                    _ => {}
                }
                if CURL_HEADERS.contains(&t) {
                    let authenticates = match t {
                        "-H" | "--header" | "--proxy-header" => credential_header(&v.text),
                        "-A" | "--user-agent" | "-e" | "--referer" => false,
                        _ => true,
                    };
                    headers.push((v.clone(), authenticates));
                } else if t == "--url-query" {
                    data.push(v.clone());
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
            hosts.push((host, url));
        } else if url.dynamic {
            hosts.push((UNRESOLVED.into(), url));
        }
    }
    for proxy in &proxies {
        send(proxy, false, &sink_host(proxy), ctx, out);
    }
    let remote_name = args
        .iter()
        .any(|w| matches!(w.text.as_str(), "-O" | "--remote-name" | "--remote-name-all"));
    for (host, url) in &hosts {
        if remote_name && !url.dynamic {
            saved(url, dir.as_ref(), ctx, cwd, out);
        }
        for file in &files {
            payload(file, &sink_host(url), ctx, cwd, out, facts);
        }
        let sink = &sink_host(url);
        // Unquoted, a value known only at run time may split into further URLs.
        let named = if url.quoted { sink } else { host };
        send(url, false, sink, ctx, out);
        for (h, authenticates) in &headers {
            send(h, *authenticates, sink, ctx, out);
            // `-H @file` reads headers from the file.
            if h.text.starts_with('@') {
                payload(h, sink, ctx, cwd, out, facts);
            }
        }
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
            send(d, false, sink, ctx, out);
            payload(d, host, ctx, cwd, out, facts);
            for name in variables_in(d) {
                if credential_name(&name) {
                    out.flow(&format!("env:{name}"), Sink::Network(host.clone()), Evidence::Declared);
                }
            }
        }
        for u in &uploads {
            if u.text == "-" || u.text == "." {
                sends_stdin(host, out, facts);
            } else {
                payload(&file_word(u), host, ctx, cwd, out, facts);
            }
        }
        for c in &credentials {
            for name in variables_in(c) {
                // A variable the line filled from a file is judged by that file.
                if !ctx.carried.taints(&name) {
                    out.flow(
                        &format!("credential:{name}"),
                        Sink::Network(named.clone()),
                        Evidence::Declared,
                    );
                }
            }
        }
    }
}
