//! Cloud, cluster, infrastructure and publishing tools: which account, context or
//! workspace a command acts on, resolved the way the tool itself would resolve it,
//! and whether it changes or destroys anything.

use std::path::{Path, PathBuf};

use super::{Analysis, Context, Facts, env_value, identity};
use crate::observation::{Evidence, OpKind, Resource, ResourceKind};
use crate::paths::resolve;
use crate::shell::{Simple, Word, option_inline, option_value};

pub(super) fn analyze(
    program: &str,
    simple: &Simple,
    ctx: &Context<'_>,
    cwd: &Path,
    out: &mut Analysis,
    facts: &mut Facts,
) {
    let _ = facts;
    match program {
        "kubectl" | "helm" => kube(program, simple, ctx, cwd, out),
        "terraform" | "tofu" | "terragrunt" => terraform(simple, ctx, cwd, out),
        "aws" => aws(simple, ctx, out),
        "gcloud" | "gsutil" => gcloud(program, simple, ctx, out),
        "az" => az(simple, out),
        "pulumi" => pulumi(simple, out),
        "docker" | "podman" => super::publish::container(simple, ctx, cwd, out),
        _ => super::publish::publish(program, simple, ctx, out),
    }
}

/// Positional arguments, skipping options and the values of `valued` options.
pub(super) fn positional<'a>(simple: &'a Simple, valued: &[&str]) -> Vec<&'a Word> {
    let mut out = Vec::new();
    let mut i = 1;
    let args = &simple.argv;
    while i < args.len() {
        let t = args[i].text.as_str();
        if valued.contains(&t) {
            i += 2;
            continue;
        }
        if !t.starts_with('-') {
            out.push(&args[i]);
        }
        i += 1;
    }
    out
}

/// The first kubeconfig file in `--kubeconfig`, `KUBECONFIG` or `~/.kube/config`,
/// with its text.
fn kubeconfig(simple: &Simple, ctx: &Context<'_>, cwd: &Path) -> Option<(PathBuf, String)> {
    let declared = option_value(simple, None, "kubeconfig")
        .map(|w| (w.text.clone(), w.dynamic))
        .or_else(|| option_inline(simple, "kubeconfig").map(|v| (v, false)));
    let file = if let Some((path, dynamic)) = declared {
        if dynamic {
            return None;
        }
        resolve(&path, cwd, ctx.home.as_deref()).lexical
    } else {
        match env_value(simple, ctx, "KUBECONFIG") {
            Some((_, Evidence::Unresolved)) => return None,
            Some((v, _)) => resolve(v.split(':').next().unwrap_or_default(), cwd, ctx.home.as_deref()).lexical,
            None => ctx.home.as_ref()?.join(".kube/config"),
        }
    };
    let text = std::fs::read_to_string(&file).ok()?;
    Some((file, text))
}

/// The `current-context` of the kubeconfig.
fn current_context(simple: &Simple, ctx: &Context<'_>, cwd: &Path) -> Option<(String, Evidence)> {
    let (_, text) = kubeconfig(simple, ctx, cwd)?;
    text.lines().find_map(|l| {
        l.strip_prefix("current-context:")
            .map(|v| (v.trim().trim_matches('"').to_string(), Evidence::Observed))
    })
}

fn kube(program: &str, simple: &Simple, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis) {
    let flag = if program == "helm" { "kube-context" } else { "context" };
    let declared = option_value(simple, None, flag)
        .map(|w| {
            (
                w.text.clone(),
                if w.dynamic {
                    Evidence::Unresolved
                } else {
                    Evidence::Declared
                },
            )
        })
        .or_else(|| option_inline(simple, flag).map(|v| (v, Evidence::Declared)));
    let valued = [
        "--context",
        "--kube-context",
        "-n",
        "--namespace",
        "--kubeconfig",
        "-s",
        "--server",
        "--cluster",
        "--user",
        "-f",
        "--filename",
        "-l",
        "--selector",
        "-o",
        "--output",
        "-c",
        "--container",
        "--token",
        "--values",
        "--set",
        "--version",
        "--repo",
    ];
    let args = positional(simple, &valued);
    let verb = args.first().map_or("", |w| w.text.as_str());
    let mutate = if program == "helm" {
        matches!(verb, "install" | "upgrade" | "uninstall" | "delete" | "rollback")
    } else {
        matches!(
            verb,
            "apply"
                | "create"
                | "delete"
                | "patch"
                | "replace"
                | "scale"
                | "rollout"
                | "edit"
                | "set"
                | "label"
                | "annotate"
                | "drain"
                | "cordon"
                | "uncordon"
                | "taint"
                | "exec"
                | "cp"
                | "run"
                | "expose"
                | "autoscale"
                | "debug"
        )
    };
    let destroy = matches!(verb, "delete" | "uninstall" | "drain");
    if verb == "config"
        && args
            .get(1)
            .is_some_and(|w| matches!(w.text.as_str(), "use-context" | "set-context" | "set-credentials"))
    {
        out.op(OpKind::WriteOutsideRoots, Some("kubeconfig".into()), Evidence::Declared);
        return;
    }
    if !mutate {
        return;
    }
    let context = declared.or_else(|| current_context(simple, ctx, cwd));
    let target = if let Some((name, evidence)) = &context {
        identity(ctx, ResourceKind::KubeContext, name, *evidence, out);
        Some(name.clone())
    } else {
        out.unresolved("the Kubernetes context could not be read");
        None
    };
    // The cluster the context reaches: contexts of one cluster share claims.
    // `--server` and `--cluster` override the context's cluster.
    let config = kubeconfig(simple, ctx, cwd);
    let config = config.as_ref().map(|(p, t)| (p.as_path(), t.as_str()));
    let flag = |short: Option<&str>, long: &str| {
        option_value(simple, short, long)
            .map(|w| (w.text.clone(), w.dynamic))
            .or_else(|| option_inline(simple, long).map(|v| (v, false)))
    };
    let cluster = match (flag(Some("s"), "server"), flag(None, "cluster")) {
        (Some((_, true)), _) | (None, Some((_, true))) => Some("k8s-unresolved:--server".to_string()),
        (Some((server, false)), _) => Some(format!("k8s:{}", super::resource_id::kube_server_url(&server))),
        (None, Some((cluster, false))) => Some(super::resource_id::kube_named_cluster(config, &cluster)),
        (None, None) => target
            .as_deref()
            .map(|name| super::resource_id::kube_cluster(config, name)),
    };
    if let (Some(name), Some(cluster)) = (&target, &cluster) {
        out.resource(Resource {
            kind: ResourceKind::KubeCluster,
            value: name.clone(),
            canonical: Some(cluster.clone()),
            environment: None,
            evidence: context.as_ref().map_or(Evidence::Unresolved, |(_, e)| *e),
        });
    }
    let evidence = context.as_ref().map_or(Evidence::Unresolved, |(_, e)| *e);
    out.op_on(
        if destroy {
            OpKind::CloudDestroy
        } else {
            OpKind::CloudMutate
        },
        target.clone(),
        cluster.clone(),
        evidence,
    );
    if verb == "exec" {
        out.op_on(OpKind::RemoteShell, target, cluster, evidence);
    }
}

fn terraform(simple: &Simple, ctx: &Context<'_>, cwd: &Path, out: &mut Analysis) {
    let mut dir = cwd.to_path_buf();
    if let Some(chdir) = simple.argv.iter().find_map(|w| w.text.strip_prefix("-chdir=")) {
        dir = resolve(chdir, cwd, ctx.home.as_deref()).lexical;
    }
    let args = positional(
        simple,
        &["-var", "-var-file", "-target", "-replace", "-state", "-backend-config"],
    );
    let verb = args.first().map_or("", |w| w.text.as_str());
    let second = args.get(1).map_or("", |w| w.text.as_str());
    let destroy = verb == "destroy"
        || verb == "apply" && simple.argv.iter().any(|w| w.text == "-destroy")
        || verb == "state" && second == "rm";
    let mutate = destroy
        || matches!(
            verb,
            "apply" | "import" | "taint" | "untaint" | "force-unlock" | "run-all"
        )
        || verb == "state" && matches!(second, "mv" | "push" | "replace-provider")
        || verb == "workspace" && matches!(second, "delete");
    if !mutate {
        return;
    }
    let workspace = match env_value(simple, ctx, "TF_WORKSPACE") {
        Some(v) => Some(v),
        None => match std::fs::read_to_string(dir.join(".terraform/environment")) {
            Ok(text) => Some((text.trim().to_string(), Evidence::Observed)),
            Err(_) if dir.join(".terraform").is_dir() => Some(("default".into(), Evidence::Observed)),
            Err(_) => None,
        },
    };
    let evidence = workspace.as_ref().map_or(Evidence::Unresolved, |(_, e)| *e);
    let target = workspace.as_ref().map(|(w, _)| w.clone());
    match &workspace {
        Some((name, e)) => identity(ctx, ResourceKind::TerraformWorkspace, name, *e, out),
        None => out.unresolved("the Terraform workspace could not be read"),
    }
    out.op(
        if destroy {
            OpKind::CloudDestroy
        } else {
            OpKind::CloudMutate
        },
        target,
        evidence,
    );
}

const AWS_MUTATING: &[&str] = &[
    "create",
    "delete",
    "put",
    "update",
    "terminate",
    "run",
    "start",
    "stop",
    "reboot",
    "modify",
    "attach",
    "detach",
    "associate",
    "disassociate",
    "authorize",
    "revoke",
    "deregister",
    "register",
    "remove",
    "add",
    "set",
    "tag",
    "untag",
    "invoke",
    "publish",
    "send",
    "deploy",
    "restore",
    "reset",
    "import",
    "enable",
    "disable",
    "cancel",
    "copy",
    "upload",
    "execute",
    "replace",
    "rotate",
];
const AWS_DESTROY: &[&str] = &["delete", "terminate", "remove", "deregister", "destroy"];

fn aws(simple: &Simple, ctx: &Context<'_>, out: &mut Analysis) {
    let args = positional(
        simple,
        &[
            "--profile",
            "--region",
            "--output",
            "--query",
            "--endpoint-url",
            "--cli-input-json",
            "--bucket",
            "--key",
        ],
    );
    let service = args.first().map_or("", |w| w.text.as_str());
    let verb = args.get(1).map_or("", |w| w.text.as_str());
    let reads_secret = matches!(
        (service, verb),
        ("secretsmanager", "get-secret-value") | ("ssm", "get-parameter" | "get-parameters")
    ) || (service, verb) == ("sts", "get-session-token")
        || verb.starts_with("get-") && verb.contains("password");
    let (mutate, destroy) = if service == "s3" {
        let to_cloud = args.iter().skip(2).last().is_some_and(|w| w.text.starts_with("s3://"));
        (
            matches!(verb, "rm" | "rb" | "mb" | "mv") || matches!(verb, "cp" | "sync") && to_cloud,
            matches!(verb, "rm" | "rb"),
        )
    } else {
        let first = verb.split('-').next().unwrap_or_default();
        (
            AWS_MUTATING.contains(&first) || service == "cloudformation" && verb == "deploy",
            AWS_DESTROY.contains(&first),
        )
    };
    if !mutate && !reads_secret {
        return;
    }
    let profile = option_value(simple, None, "profile")
        .map(|w| {
            (
                w.text.clone(),
                if w.dynamic {
                    Evidence::Unresolved
                } else {
                    Evidence::Declared
                },
            )
        })
        // Access keys in the environment take precedence over `AWS_PROFILE`, as in
        // the AWS CLI; `--profile` over both.
        .or_else(|| {
            env_value(simple, ctx, "AWS_ACCESS_KEY_ID").map(|(_, e)| ("environment-credentials".to_string(), e))
        })
        .or_else(|| env_value(simple, ctx, "AWS_PROFILE"))
        .unwrap_or_else(|| ("default".into(), Evidence::Observed));
    identity(ctx, ResourceKind::AwsProfile, &profile.0, profile.1, out);
    if reads_secret {
        out.op(
            OpKind::ReadSensitive,
            Some(format!("aws {service} {verb}")),
            Evidence::Declared,
        );
    }
    if mutate {
        let target = format!("{}:{service}", profile.0);
        // The account and region the profile reaches: profiles of one account share
        // claims; credentials from the environment name no account and stay unresolved.
        let config_file = env_value(simple, ctx, "AWS_CONFIG_FILE")
            .filter(|(_, e)| *e != Evidence::Unresolved)
            .map(|(v, _)| PathBuf::from(v))
            .or_else(|| ctx.home.as_ref().map(|h| h.join(".aws/config")));
        let config = config_file.and_then(|p| std::fs::read_to_string(&p).ok().map(|t| (p, t)));
        let region = option_value(simple, None, "region")
            .filter(|w| !w.dynamic)
            .map(|w| w.text.clone())
            .or_else(|| {
                env_value(simple, ctx, "AWS_REGION")
                    .filter(|(_, e)| *e != Evidence::Unresolved)
                    .map(|(v, _)| v)
            })
            .or_else(|| {
                env_value(simple, ctx, "AWS_DEFAULT_REGION")
                    .filter(|(_, e)| *e != Evidence::Unresolved)
                    .map(|(v, _)| v)
            });
        let account = super::resource_id::aws_service(
            config.as_ref().map(|(p, t)| (p.as_path(), t.as_str())),
            &profile.0,
            region.as_deref(),
            service,
        );
        out.op_on(
            if destroy {
                OpKind::CloudDestroy
            } else {
                OpKind::CloudMutate
            },
            Some(target.clone()),
            Some(account.clone()),
            profile.1,
        );
        if service == "s3" && matches!(verb, "cp" | "sync" | "mv") {
            out.op_on(OpKind::NetworkUpload, Some(target), Some(account), profile.1);
        }
    }
}

fn gcloud_project(simple: &Simple, ctx: &Context<'_>) -> Option<(String, Evidence)> {
    if let Some(w) = option_value(simple, None, "project") {
        return Some((w.text.clone(), Evidence::Declared));
    }
    if let Some(v) = option_inline(simple, "project") {
        return Some((v, Evidence::Declared));
    }
    if let Some(v) = env_value(simple, ctx, "CLOUDSDK_CORE_PROJECT") {
        return Some(v);
    }
    let base = ctx.home.as_ref()?.join(".config/gcloud");
    let active = std::fs::read_to_string(base.join("active_config")).unwrap_or_else(|_| "default".into());
    let text = std::fs::read_to_string(base.join(format!("configurations/config_{}", active.trim()))).ok()?;
    text.lines().find_map(|l| {
        let (k, v) = l.split_once('=')?;
        (k.trim() == "project").then(|| (v.trim().to_string(), Evidence::Observed))
    })
}

fn gcloud(program: &str, simple: &Simple, ctx: &Context<'_>, out: &mut Analysis) {
    let args = positional(
        simple,
        &[
            "--project",
            "--region",
            "--zone",
            "--format",
            "--configuration",
            "--account",
        ],
    );
    let words: Vec<&str> = args.iter().map(|w| w.text.as_str()).collect();
    let reads_secret = words.windows(2).any(|w| w == ["versions", "access"]) || words.contains(&"print-access-token");
    let destroy = words.iter().any(|w| matches!(*w, "delete" | "rm" | "rb"));
    let mutate = destroy
        || words.iter().any(|w| {
            matches!(
                *w,
                "create"
                    | "deploy"
                    | "update"
                    | "set"
                    | "add-iam-policy-binding"
                    | "remove-iam-policy-binding"
                    | "start"
                    | "stop"
                    | "reset"
                    | "resize"
                    | "patch"
                    | "import"
                    | "enable"
                    | "disable"
                    | "mb"
            )
        })
        || program == "gsutil"
            && matches!(words.first(), Some(&("cp" | "rsync" | "mv")))
            && words.last().is_some_and(|w| w.starts_with("gs://"));
    if !mutate && !reads_secret {
        return;
    }
    let project = gcloud_project(simple, ctx);
    let evidence = project.as_ref().map_or(Evidence::Unresolved, |(_, e)| *e);
    match &project {
        Some((name, e)) => identity(ctx, ResourceKind::GcpProject, name, *e, out),
        None => out.unresolved("the Google Cloud project could not be read"),
    }
    let target = project.map(|(p, _)| p);
    if reads_secret {
        out.op(OpKind::ReadSensitive, Some("gcloud secret".into()), Evidence::Declared);
    }
    if mutate {
        out.op(
            if destroy {
                OpKind::CloudDestroy
            } else {
                OpKind::CloudMutate
            },
            target,
            evidence,
        );
    }
}

fn az(simple: &Simple, out: &mut Analysis) {
    let args = positional(
        simple,
        &[
            "--subscription",
            "-g",
            "--resource-group",
            "-n",
            "--name",
            "-o",
            "--output",
        ],
    );
    let words: Vec<&str> = args.iter().map(|w| w.text.as_str()).collect();
    let destroy = words.contains(&"delete");
    if destroy
        || words.iter().any(|w| {
            matches!(
                *w,
                "create" | "update" | "set" | "start" | "stop" | "restart" | "deploy"
            )
        })
    {
        let target = option_value(simple, None, "subscription").map(|w| w.text.clone());
        let evidence = if target.is_some() {
            Evidence::Declared
        } else {
            Evidence::Unresolved
        };
        if target.is_none() {
            out.unresolved("the Azure subscription is not named");
        }
        out.op(
            if destroy {
                OpKind::CloudDestroy
            } else {
                OpKind::CloudMutate
            },
            target,
            evidence,
        );
    }
}

fn pulumi(simple: &Simple, out: &mut Analysis) {
    let args = positional(simple, &["-s", "--stack", "-C", "--cwd"]);
    let verb = args.first().map_or("", |w| w.text.as_str());
    if matches!(verb, "up" | "update" | "destroy" | "import" | "refresh") {
        let stack = option_value(simple, Some("s"), "stack").map(|w| w.text.clone());
        if stack.is_none() {
            out.unresolved("the Pulumi stack is not named");
        }
        let evidence = if stack.is_some() {
            Evidence::Declared
        } else {
            Evidence::Unresolved
        };
        let kind = if verb == "destroy" {
            OpKind::CloudDestroy
        } else {
            OpKind::CloudMutate
        };
        out.op(kind, stack.map(|s| format!("pulumi:{s}")), evidence);
    }
}
