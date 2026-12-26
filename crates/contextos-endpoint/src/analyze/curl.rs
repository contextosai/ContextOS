//! `curl`: where it connects, and what its body, files, headers and URL send there.

use std::path::Path;

use super::carried::{send, variables_in};
use super::fs::credential_name;
use super::net::{UNRESOLVED, file_word, host_resource, payload, sends_stdin, sink_host};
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
            value = !value && takes_value(&word.text);
            out.push(word.clone());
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
                    "-o" | "--output" => write_target(v, ctx, cwd, out),
                    "--url" => urls.push(v.clone()),
                    "-H" | "--header" | "-u" | "--user" if v.dynamic => credentials.push(v.clone()),
                    _ => {}
                }
                if CURL_HEADERS.contains(&t) {
                    headers.push(v.clone());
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
    for (host, url) in &hosts {
        let sink = &sink_host(url);
        // Unquoted, a value known only at run time may split into further URLs.
        let named = if url.quoted { sink } else { host };
        send(url, false, sink, ctx, cwd, out);
        for h in &headers {
            send(h, true, sink, ctx, cwd, out);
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
            send(d, false, sink, ctx, cwd, out);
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
                if ctx.tainted.get(&name).is_none_or(Vec::is_empty) {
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
