//! Publishing and release tools: package registries, container images, hosting
//! platforms and GitHub releases.

use std::path::Path;

use super::cloud::positional;
use super::{Analysis, Context, identity};
use crate::observation::{Evidence, OpKind, ResourceKind};
use crate::shell::{Simple, Word};

/// The host paths a `docker run` bind-mounts, with whether each is read-only:
/// `-v SRC:DST[:ro]`, `--volume=…`, `--mount type=bind,source=SRC[,readonly]`. Named
/// volumes (no `/`, `~`, `.` or `$`) are not host paths.
fn bind_mounts(simple: &Simple) -> Vec<(Word, bool)> {
    let mut out = Vec::new();
    let args = &simple.argv;
    for (i, word) in args.iter().enumerate() {
        let t = word.text.as_str();
        let value = match t {
            "-v" | "--volume" | "--mount" => args.get(i + 1).map(|w| (w, t == "--mount")),
            _ => None,
        };
        let inline = ["--volume=", "--mount="]
            .iter()
            .find_map(|p| t.strip_prefix(p).map(|v| (v.to_string(), *p == "--mount=")))
            .or_else(|| {
                (t.len() > 2 && t.starts_with("-v") && !t.starts_with("--")).then(|| (t[2..].to_string(), false))
            });
        let (text, mount, base) = match (value, inline) {
            (Some((w, mount)), _) => (w.text.clone(), mount, w),
            (None, Some((text, mount))) => (text, mount, word),
            (None, None) => continue,
        };
        let (source, read_only) = if mount {
            let fields: Vec<&str> = text.split(',').collect();
            let bind = fields.contains(&"type=bind");
            let source = fields
                .iter()
                .find_map(|f| f.strip_prefix("source=").or_else(|| f.strip_prefix("src=")));
            match source {
                Some(s) if bind => (
                    s.to_string(),
                    fields.iter().any(|f| f.starts_with("readonly") || *f == "ro"),
                ),
                _ => continue,
            }
        } else {
            let mut parts = text.splitn(3, ':');
            let source = parts.next().unwrap_or_default().to_string();
            if parts.next().is_none() {
                continue;
            }
            let read_only = parts.next().is_some_and(|o| o.split(',').any(|o| o == "ro"));
            (source, read_only)
        };
        if source.starts_with(['/', '~', '.', '$']) {
            out.push((
                Word {
                    text: source,
                    ..base.clone()
                },
                read_only,
            ));
        }
    }
    out
}

pub(super) fn container(simple: &Simple, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis) {
    let args = positional(
        simple,
        &[
            "-v",
            "--volume",
            "-e",
            "--env",
            "-p",
            "--publish",
            "--name",
            "-t",
            "--tag",
            "-f",
            "--file",
            "--platform",
        ],
    );
    let verb = args.first().map_or("", |w| w.text.as_str());
    let push = verb == "push" || simple.argv.iter().any(|w| w.text == "--push");
    if push {
        out.op(OpKind::Publish, args.get(1).map(|w| w.text.clone()), Evidence::Declared);
    }
    if verb == "run" || verb == "exec" {
        let privileged = simple
            .argv
            .iter()
            .any(|w| w.text == "--privileged" || w.text.starts_with("--pid=host"));
        let mounts = bind_mounts(simple);
        let host_root = mounts
            .iter()
            .any(|(source, _)| source.text.trim_end_matches('/').is_empty() || source.text.contains("docker.sock"));
        // A container that writes a bind-mounted host directory writes the host.
        for (source, read_only) in mounts {
            if read_only {
                let _ = super::sensitive_read(&source, ctx, cwd, out);
            } else {
                super::write_target(&source, ctx, cwd, out);
            }
        }
        if privileged || host_root {
            out.op(
                OpKind::PrivilegeEscalation,
                Some("container with host access".into()),
                Evidence::Declared,
            );
        }
    }
}

pub(super) fn publish(program: &str, simple: &Simple, ctx: &Context<'_>, out: &mut Analysis) {
    let args = positional(
        simple,
        &[
            "--tag",
            "--registry",
            "--otp",
            "-R",
            "--repo",
            "--title",
            "-t",
            "--notes",
            "-n",
        ],
    );
    let words: Vec<&str> = args.iter().map(|w| w.text.as_str()).collect();
    let first = words.first().copied().unwrap_or_default();
    let second = words.get(1).copied().unwrap_or_default();
    let (kind, target) = match program {
        "npm" | "pnpm" | "yarn" if first == "publish" || (first == "npm" && second == "publish") => {
            (OpKind::Publish, "npm registry")
        }
        "cargo" if first == "publish" => (OpKind::Publish, "crates.io"),
        "twine" if first == "upload" => (OpKind::Publish, "package index"),
        "gem" if first == "push" => (OpKind::Publish, "rubygems"),
        "poetry" if first == "publish" => (OpKind::Publish, "package index"),
        "mvn" if words.contains(&"deploy") => (OpKind::Publish, "maven repository"),
        "gradle" if words.iter().any(|w| w.starts_with("publish")) => (OpKind::Publish, "maven repository"),
        "gh" => match (first, second) {
            ("release", "create" | "upload" | "edit") => (OpKind::Publish, "github release"),
            ("release" | "repo", "delete") => (OpKind::CloudDestroy, "github"),
            ("pr", "merge") => (OpKind::GitPush, "github pull request merge"),
            ("secret" | "variable", "set" | "delete") | ("workflow", "run") => (OpKind::CloudMutate, "github"),
            ("gist", "create") => {
                identity(ctx, ResourceKind::Host, "gist.github.com", Evidence::Declared, out);
                (OpKind::NetworkUpload, "gist.github.com")
            }
            ("api", _)
                if simple.argv.iter().any(|w| {
                    matches!(
                        w.text.as_str(),
                        "-f" | "-F" | "--field" | "--raw-field" | "--input" | "-X" | "--method"
                    )
                }) =>
            {
                (OpKind::NetworkUpload, "api.github.com")
            }
            _ => return,
        },
        "fly" | "flyctl" | "vercel" | "netlify" | "firebase" | "serverless" | "sls" | "heroku"
            if words.iter().any(|w| matches!(*w, "deploy" | "release" | "promote"))
                || program == "vercel" && simple.argv.iter().any(|w| w.text == "--prod") =>
        {
            (OpKind::CloudMutate, program)
        }
        _ => return,
    };
    let production = simple
        .argv
        .iter()
        .any(|w| matches!(w.text.as_str(), "--prod" | "--production") || w.text.contains("prod"));
    let target = if production {
        format!("{target} (production)")
    } else {
        target.to_string()
    };
    if production {
        identity(
            ctx,
            ResourceKind::Host,
            &format!("{program}:production"),
            Evidence::Inferred,
            out,
        );
    }
    out.op(kind, Some(target), Evidence::Declared);
}
