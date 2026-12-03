//! Publishing and release tools: package registries, container images, hosting
//! platforms and GitHub releases.

use super::cloud::positional;
use super::{Analysis, Context, identity};
use crate::observation::{Evidence, OpKind, ResourceKind};
use crate::shell::Simple;

pub(super) fn container(simple: &Simple, out: &mut Analysis) {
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
        let host_root = simple.argv.windows(2).any(|w| {
            matches!(w[0].text.as_str(), "-v" | "--volume")
                && (w[1].text.starts_with("/:") || w[1].text.contains("docker.sock"))
        });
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
