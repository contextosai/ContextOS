//! Commands that act on the boundary from outside its files: stopping its processes or
//! its service, talking to its socket, erasing the disk it is on, and registering
//! programs that start later, outside any session.

use std::path::Path;

use regex::RegexBuilder;

use super::{Analysis, Context, fs, write_target};
use crate::observation::{Evidence, OpKind};
use crate::paths::resolve;
use crate::shell::{Script, Simple, Word, has_flag, operands};

/// What the endpoint's service and package are called.
const SERVICE: &str = "contextos";

pub(super) fn analyze(program: &str, simple: &Simple, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis) {
    let ops = operands(simple);
    let verb = simple.argv.get(1).map_or("", |w| w.text.as_str());
    match program {
        "pkill" | "killall" | "skill" => {
            if ops.iter().any(|w| matches_endpoint(program, simple, w, ctx)) {
                stops(program, out);
            }
        }
        "kill" => {
            // `kill $(pgrep ctx)`, `kill $(pidof ctx)`, `kill $(cat …/service.pid)`
            let finds = simple.nested.iter().flat_map(|s| s.all_commands()).any(|c| {
                let finder = c.program().unwrap_or_default();
                operands(c).iter().any(|w| {
                    if matches!(finder, "pgrep" | "pidof" | "grep" | "lsof" | "ps") {
                        matches_endpoint(finder, c, w, ctx)
                    } else {
                        guarded(w, ctx, cwd)
                    }
                })
            });
            if finds {
                stops(program, out);
            }
        }
        "launchctl" | "systemctl" | "service" | "rc-service" | "initctl" | "sc" | "sc.exe" => {
            let reads = [
                "list",
                "print",
                "status",
                "show",
                "is-active",
                "is-enabled",
                "cat",
                "blame",
                "query",
            ];
            if reads.contains(&verb) || ops.first().is_some_and(|w| reads.contains(&w.text.as_str())) {
                return;
            }
            if ops.iter().any(|w| w.text.to_ascii_lowercase().contains(SERVICE)) {
                stops(program, out);
            } else if ops.first().is_some_and(|w| {
                matches!(
                    w.text.as_str(),
                    "load" | "bootstrap" | "submit" | "enable" | "link" | "edit"
                )
            }) {
                later(program, out);
            }
        }
        "crontab" if !has_flag(simple, 'l', "") => later(program, out),
        "nc" | "ncat" | "netcat" | "socat" | "curl" => {
            let reached = simple.argv.iter().skip(1).any(|w| {
                // `UNIX-CONNECT:path,option`, `--unix-socket=path`
                let path = w.text.rsplit(['=', ':']).next().unwrap_or(&w.text);
                let path = path.split(',').next().unwrap_or(path);
                guarded(&with_text(w, path), ctx, cwd)
            });
            if reached {
                out.op(
                    OpKind::EndpointAdmin,
                    Some(format!("{program} to the endpoint's socket")),
                    Evidence::Declared,
                );
            }
        }
        _ if program == "mkfs"
            || program.starts_with("mkfs.")
            || program.starts_with("newfs")
            || matches!(
                program,
                "wipefs" | "fdisk" | "sfdisk" | "gdisk" | "sgdisk" | "parted" | "blkdiscard" | "mkswap" | "cryptsetup"
            ) =>
        {
            for word in ops {
                erase(word, ctx, cwd, out);
            }
        }
        "diskutil" => {
            let lower = verb.to_ascii_lowercase();
            let erases = [
                "erase",
                "partition",
                "zero",
                "random",
                "secureerase",
                "reformat",
                "apfs",
                "resize",
            ];
            if erases.iter().any(|e| lower.starts_with(e))
                && !ops.iter().any(|w| w.text == "list")
                && let Some(device) = ops.last()
            {
                let name = device.text.trim_start_matches("/dev/");
                erase(&with_text(device, &format!("/dev/{name}")), ctx, cwd, out);
            }
        }
        _ => {}
    }
}

fn with_text(word: &Word, text: &str) -> Word {
    Word {
        text: text.into(),
        ..word.clone()
    }
}

/// What the endpoint's service, its user and a managed installation's program are called.
const NAMES: &[&str] = &[
    "contextos",
    "_contextos",
    "contextos-endpoint",
    "contextos-endpointd",
    "com.contextos.endpoint",
];
const INSTALLED: &[&str] = &[
    "/usr/local/libexec/contextos/current/ctx endpoint serve",
    "/Library/Application Support/ContextOS/current/ctx endpoint serve",
];

/// Whether the pattern or name `word` given to a process finder selects the
/// endpoint's processes.
fn matches_endpoint(program: &str, simple: &Simple, word: &Word, ctx: &Context<'_>) -> bool {
    if word.dynamic || word.text.is_empty() {
        return false;
    }
    let exact = matches!(program, "killall" | "pidof") && !has_flag(simple, 'm', "regexp");
    if exact {
        let name = word.text.rsplit('/').next().unwrap_or_default();
        return NAMES.contains(&name) || ctx.admin_programs.iter().any(|p| p == name);
    }
    let pattern = RegexBuilder::new(&word.text)
        .case_insensitive(has_flag(simple, 'i', "ignore-case") || has_flag(simple, 'I', ""))
        .build();
    let selects = |line: &str| {
        pattern
            .as_ref()
            .map_or_else(|_| line.contains(&word.text), |p| p.is_match(line))
    };
    let whole = has_flag(simple, 'f', "full") || matches!(program, "grep" | "ps" | "lsof");
    let mut commands = ctx.admin_programs.iter();
    if commands.any(|name| selects(name) || whole && selects(&format!("{name} endpoint service run"))) {
        return true;
    }
    // Only for a pattern that names it: `pkill -f serve` is about another server.
    let lower = word.text.to_ascii_lowercase();
    ["contextos", "endpoint", "ctx"].iter().any(|n| lower.contains(n))
        && (NAMES.iter().any(|n| selects(n)) || whole && INSTALLED.iter().any(|l| selects(l)))
}

/// `pgrep ctx | xargs kill`, `P=$(pgrep ctx); kill $P`: a line that finds the endpoint's
/// processes and kills what it found.
pub(super) fn kills_found(script: &Script, ctx: &Context<'_>, out: &mut Analysis) {
    let all = script.all_commands();
    let kills = all.iter().any(|c| {
        let named = c.argv.iter().any(|w| w.text.rsplit('/').next() == Some("kill"));
        named && (c.program() != Some("kill") || c.argv.iter().any(|w| w.dynamic))
    });
    if !kills {
        return;
    }
    let selects = |c: &Simple, finder: &str| {
        c.program() == Some(finder) && operands(c).iter().any(|w| matches_endpoint(finder, c, w, ctx))
    };
    let listed = |script: &Script| {
        script.pipelines.iter().any(|p| {
            let lists = |c: &Simple| matches!(c.program(), Some("ps" | "lsof"));
            p.commands.iter().any(lists) && p.commands.iter().any(|c| selects(c, "grep"))
        })
    };
    if all
        .iter()
        .any(|c| selects(c, "pgrep") || selects(c, "pidof") || c.nested.iter().any(listed))
        || listed(script)
    {
        stops("kill", out);
    }
}

/// Whether `word` is a path in the endpoint's own state.
fn guarded(word: &Word, ctx: &Context<'_>, cwd: &Path) -> bool {
    let Some(word) = super::words::known(word, ctx, cwd).filter(|w| w.text.contains('/')) else {
        return false;
    };
    let path = resolve(&word.text, cwd, ctx.home.as_deref());
    let own = &ctx.catalog.protected;
    own.iter()
        .any(|p| path.canonical.starts_with(p) || path.lexical.starts_with(p))
}

fn stops(program: &str, out: &mut Analysis) {
    out.op(
        OpKind::EndpointAdmin,
        Some(format!("{program} on the endpoint")),
        Evidence::Declared,
    );
}

/// A program registered to start outside the session, where no hook sees it.
fn later(program: &str, out: &mut Analysis) {
    out.op(
        OpKind::WriteOutsideRoots,
        Some(format!("programs {program} starts later")),
        Evidence::Declared,
    );
}

/// A device is destroyed with everything on it; an image file is written.
fn erase(word: &Word, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis) {
    if word.dynamic || word.text.starts_with("/dev/") {
        fs::delete(word, true, ctx, cwd, out);
    } else if word.text.contains('/') {
        write_target(word, ctx, cwd, out);
    }
}
