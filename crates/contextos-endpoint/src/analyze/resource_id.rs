//! Canonical resource identities: one name per resource, whatever alias reaches it.
//!
//! An operation's `target` is the label policy matches (`origin/main`, a context
//! name); its `identity` names the resource itself, for conflicts and holds in the
//! operation ledger. Two Git remotes that reach one repository, or two Kubernetes
//! contexts of one cluster, share an identity; two repositories whose remotes are
//! both called `origin` do not. An identity that cannot be resolved says so
//! (`…-unresolved:` with the repository or context it came from) rather than
//! falling back to a name another resource could share.
//!
//! | Resource | Identity |
//! | --- | --- |
//! | Git branch | `git:<host>/<path>#refs/heads/<branch>`, `git:file:<path>#…` for a local remote |
//! | Kubernetes cluster | `k8s:<server URL>` |
//! | AWS service | `aws:<account>:<region>:<service>` (account from the profile's `sso_account_id` or `role_arn`) |
//!
//! File operations are not claimed in the ledger; their paths are already resolved
//! through symlinks for policy.

use std::path::Path;

/// The canonical form of a Git remote URL: `host/path` with the scheme, user,
/// default port, trailing `/` and `.git` removed and the host lowercased
/// (`git@github.com:acme/app.git`, `https://GitHub.com/acme/app/` and
/// `ssh://git@github.com:22/acme/app` are all `github.com/acme/app`). Paths on
/// hosts known to compare them without case are lowercased too. A local path (or
/// `file://` URL) is `file:` and the path resolved against `root`.
#[must_use]
pub fn git_repository(url: &str, root: Option<&Path>) -> Option<String> {
    let url = url.trim();
    let url = url.strip_prefix("git+").unwrap_or(url);
    if url.is_empty() {
        return None;
    }
    // Schemes are case-insensitive.
    let lowered;
    let url = match url.split_once("://") {
        Some((scheme, rest)) if scheme.chars().any(|c| c.is_ascii_uppercase()) => {
            lowered = format!("{}://{rest}", scheme.to_ascii_lowercase());
            lowered.as_str()
        }
        _ => url,
    };
    let (host, path) = if let Some(path) = url.strip_prefix("file://") {
        return Some(local(path, root));
    } else if let Some((scheme, rest)) = url.split_once("://") {
        let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
        let host_port = authority.rsplit('@').next()?;
        let (host, port) = match host_port.rsplit_once(':') {
            Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => (h, Some(p)),
            _ => (host_port, None),
        };
        let default = matches!(
            (scheme, port),
            ("ssh", Some("22")) | ("https", Some("443")) | ("http", Some("80")) | ("git", Some("9418"))
        );
        let host = match port {
            Some(p) if !default => format!("{host}:{p}"),
            _ => host.to_string(),
        };
        (host, path.to_string())
    } else if let Some((left, path)) = url.split_once(':')
        && !left.contains('/')
        && !left.is_empty()
        && !url.starts_with('/')
    {
        // scp-like `user@host:path`.
        (left.rsplit('@').next()?.to_string(), path.to_string())
    } else {
        return Some(local(url, root));
    };
    let mut host = host.to_ascii_lowercase();
    // GitHub's SSH over port 443 reaches the same repositories.
    if host == "ssh.github.com:443" || host == "ssh.github.com" {
        host = "github.com".into();
    }
    let mut path = path
        .trim_matches('/')
        .trim_end_matches(".git")
        .trim_matches('/')
        .to_string();
    if matches!(host.as_str(), "github.com" | "gitlab.com" | "bitbucket.org") {
        path = path.to_ascii_lowercase();
    }
    (!host.is_empty() && !path.is_empty()).then(|| format!("{host}/{path}"))
}

fn local(path: &str, root: Option<&Path>) -> String {
    let path = Path::new(path);
    let joined = match root {
        Some(root) if path.is_relative() => root.join(path),
        _ => path.to_path_buf(),
    };
    let resolved = crate::paths::canonicalize_lenient(&joined);
    let text = resolved.to_string_lossy();
    format!(
        "file:{}",
        text.trim_end_matches('/')
            .trim_end_matches(".git")
            .trim_end_matches('/')
    )
}

/// The ledger identity of a push to `branch` of the remote `remote_name` with
/// `url`, in the repository at `root`.
#[must_use]
pub fn git_branch(url: Option<&str>, remote_name: &str, branch: &str, root: Option<&Path>) -> String {
    let branch = branch.trim_start_matches("refs/heads/");
    match url.and_then(|u| git_repository(u, root)) {
        Some(repo) => format!("git:{repo}#refs/heads/{branch}"),
        None => format!(
            "git-unresolved:{}/{remote_name}#refs/heads/{branch}",
            root.map_or_else(|| "?".into(), |r| r.to_string_lossy().into_owned())
        ),
    }
}

/// The API server of the cluster `context` uses, read from kubeconfig `text`
/// (the layout `kubectl config` writes). `None` when the context, its cluster or
/// the cluster's server is not there.
#[must_use]
pub fn kube_server(text: &str, context: &str) -> Option<String> {
    let cluster = entries(text, "contexts", "context")
        .into_iter()
        .find(|(name, _)| name == context)
        .and_then(|(_, fields)| field(&fields, "cluster"))?;
    let server = entries(text, "clusters", "cluster")
        .into_iter()
        .find(|(name, _)| *name == cluster)
        .and_then(|(_, fields)| field(&fields, "server"))?;
    Some(kube_server_url(&server))
}

/// A server URL in canonical form: scheme and host lowercased, `:443` dropped from
/// `https`, no trailing `/`.
#[must_use]
pub fn kube_server_url(server: &str) -> String {
    let server = server.trim().trim_end_matches('/');
    match server.split_once("://") {
        Some((scheme, rest)) => {
            let scheme = scheme.to_ascii_lowercase();
            let (host, path) = rest.split_once('/').map_or((rest, None), |(h, p)| (h, Some(p)));
            let host = host.to_ascii_lowercase();
            let host = host.strip_suffix(":443").filter(|_| scheme == "https").unwrap_or(&host);
            match path {
                Some(path) => format!("{scheme}://{host}/{path}"),
                None => format!("{scheme}://{host}"),
            }
        }
        None => server.to_ascii_lowercase(),
    }
}

/// The ledger identity of the kubeconfig cluster entry `cluster` (`--cluster`).
#[must_use]
pub fn kube_named_cluster(kubeconfig: Option<(&Path, &str)>, cluster: &str) -> String {
    let server = kubeconfig.and_then(|(_, text)| {
        entries(text, "clusters", "cluster")
            .into_iter()
            .find(|(name, _)| name == cluster)
            .and_then(|(_, fields)| field(&fields, "server"))
    });
    match server {
        Some(server) => format!("k8s:{}", kube_server_url(&server)),
        None => format!(
            "k8s-unresolved:{}#cluster:{cluster}",
            kubeconfig.map_or_else(|| "?".into(), |(p, _)| p.to_string_lossy().into_owned())
        ),
    }
}

/// The ledger identity of a change through Kubernetes `context`: its cluster's
/// server when the kubeconfig names it, else the context in that kubeconfig.
#[must_use]
pub fn kube_cluster(kubeconfig: Option<(&Path, &str)>, context: &str) -> String {
    match kubeconfig.and_then(|(_, text)| kube_server(text, context)) {
        Some(server) => format!("k8s:{server}"),
        None => format!(
            "k8s-unresolved:{}#{context}",
            kubeconfig.map_or_else(|| "?".into(), |(p, _)| p.to_string_lossy().into_owned())
        ),
    }
}

/// The account and region of AWS `profile` in config `text` (`~/.aws/config`):
/// the account from `sso_account_id` or the account field of `role_arn`.
#[must_use]
pub fn aws_account(text: &str, profile: &str) -> Option<(String, Option<String>)> {
    let header = if profile == "default" {
        "default".to_string()
    } else {
        format!("profile {profile}")
    };
    let mut inside = false;
    let (mut account, mut region) = (None, None);
    for line in text.lines() {
        let line = line.trim();
        if let Some(section) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            inside = section.trim() == header || (profile == "default" && section.trim() == "profile default");
            continue;
        }
        let Some((key, value)) = line.split_once('=').filter(|_| inside) else {
            continue;
        };
        let value = value.trim();
        match key.trim() {
            "sso_account_id" => account = Some(value.to_string()),
            "role_arn" if account.is_none() => account = value.split(':').nth(4).map(String::from),
            "region" => region = Some(value.to_string()),
            _ => {}
        }
    }
    let account = account.filter(|a| a.len() == 12 && a.chars().all(|c| c.is_ascii_digit()))?;
    Some((account, region))
}

/// The ledger identity of an AWS `service` change through `profile` in `region`.
#[must_use]
pub fn aws_service(config: Option<(&Path, &str)>, profile: &str, region: Option<&str>, service: &str) -> String {
    match config.and_then(|(_, text)| aws_account(text, profile)) {
        Some((account, configured)) => format!(
            "aws:{account}:{}:{service}",
            region.map(String::from).or(configured).unwrap_or_else(|| "?".into())
        ),
        None => format!(
            "aws-unresolved:{}#{profile}:{service}",
            config.map_or_else(|| "?".into(), |(p, _)| p.to_string_lossy().into_owned())
        ),
    }
}

/// `(name, fields)` of each item of the top-level list `list`, whose items are
/// `- <inner>:` mappings with a sibling `name:`.
fn entries(text: &str, list: &str, inner: &str) -> Vec<(String, Vec<(String, String)>)> {
    let mut out = Vec::new();
    let mut in_list = false;
    // The indentation of the list's own items; a `- ` deeper than that is a list
    // nested inside an item (minikube's `extensions:`), not a new item.
    let mut item_indent: Option<usize> = None;
    let mut current: Option<(String, Vec<(String, String)>)> = None;
    for line in text.lines() {
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        let trimmed = line.trim();
        if indent == 0 && !trimmed.starts_with('-') {
            if let Some(c) = current.take() {
                out.push(c);
            }
            in_list = trimmed.strip_suffix(':') == Some(list);
            item_indent = None;
            continue;
        }
        if !in_list {
            continue;
        }
        let item = trimmed
            .strip_prefix("- ")
            .map(str::trim)
            .filter(|_| *item_indent.get_or_insert(indent) == indent);
        if trimmed.starts_with("- ") && item.is_none() {
            continue;
        }
        if let Some(item) = item {
            if let Some(c) = current.take() {
                out.push(c);
            }
            current = Some((String::new(), Vec::new()));
            if let Some(name) = item.strip_prefix("name:") {
                current.as_mut().unwrap().0 = unquote(name);
            }
            continue;
        }
        let Some(c) = current.as_mut() else { continue };
        if let Some((key, value)) = trimmed.split_once(':') {
            let (key, value) = (key.trim(), value.trim());
            if key == "name" && value.is_empty() {
                continue;
            }
            if key == "name" && indent <= 2 {
                c.0 = unquote(value);
            } else if key != inner && !value.is_empty() {
                c.1.push((key.to_string(), unquote(value)));
            }
        }
    }
    if let Some(c) = current {
        out.push(c);
    }
    out
}

fn field(fields: &[(String, String)], key: &str) -> Option<String> {
    fields.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone())
}

fn unquote(value: &str) -> String {
    value.trim().trim_matches('"').trim_matches('\'').to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn git_aliases_of_one_repository_share_a_name() {
        let forms = [
            "git@github.com:acme/app.git",
            "https://GitHub.com/acme/app/",
            "ssh://git@github.com:22/acme/app",
            "git+https://github.com/Acme/App.git",
            "https://user@github.com:443/acme/app.git",
        ];
        for form in forms {
            assert_eq!(
                git_repository(form, None).as_deref(),
                Some("github.com/acme/app"),
                "{form}"
            );
        }
        assert_eq!(
            git_repository("ssh://git@git.corp.example:2222/Team/App.git", None).as_deref(),
            Some("git.corp.example:2222/Team/App"),
            "case kept on other hosts, port kept when not the default"
        );
        for form in [
            "HTTPS://github.com:443/acme/app",
            "ssh://git@ssh.github.com:443/acme/app.git",
        ] {
            assert_eq!(
                git_repository(form, None).as_deref(),
                Some("github.com/acme/app"),
                "{form}"
            );
        }
        assert_ne!(
            git_repository("git@github.com:acme/other.git", None),
            git_repository("git@github.com:acme/app.git", None)
        );
    }

    #[test]
    fn local_remotes_resolve_against_the_repository() {
        let root = std::env::temp_dir().join(format!("contextos-identity-{}", std::process::id()));
        let bare = root.join("bare.git");
        std::fs::create_dir_all(&bare).unwrap();
        let a = git_repository("../bare.git", Some(&root.join("work"))).unwrap();
        let b = git_repository(&format!("file://{}", bare.display()), None).unwrap();
        assert_eq!(a, b);
        assert!(a.starts_with("file:"));
    }

    #[test]
    fn an_unresolved_remote_names_its_repository() {
        let a = git_branch(None, "origin", "main", Some(Path::new("/r/a")));
        let b = git_branch(None, "origin", "main", Some(Path::new("/r/b")));
        assert_ne!(a, b);
        assert!(a.starts_with("git-unresolved:"));
        assert_eq!(
            git_branch(Some("git@github.com:acme/app.git"), "origin", "refs/heads/main", None),
            "git:github.com/acme/app#refs/heads/main"
        );
    }

    #[test]
    fn aws_profiles_of_one_account_share_a_name() {
        let config = "[default]\nregion = eu-west-1\nsso_account_id = 111122223333\n\n[profile deploy]\nrole_arn = arn:aws:iam::111122223333:role/deploy\nsource_profile = default\nregion = eu-west-1\n\n[profile other]\nsso_account_id = 444455556666\nregion = eu-west-1\n\n[profile bare]\nregion = us-east-1\n";
        let at = |p: &str, r: Option<&str>| aws_service(Some((Path::new("/c"), config)), p, r, "ecs");
        assert_eq!(at("default", None), "aws:111122223333:eu-west-1:ecs");
        assert_eq!(at("deploy", None), at("default", None));
        assert_ne!(at("other", None), at("default", None));
        assert_ne!(at("deploy", Some("us-east-1")), at("deploy", None), "another region");
        assert!(at("bare", None).starts_with("aws-unresolved:/c#bare"));
    }

    #[test]
    fn nested_lists_in_a_kubeconfig_do_not_split_an_entry() {
        let config = "apiVersion: v1\nclusters:\n- cluster:\n    certificate-authority: /home/dev/.minikube/ca.crt\n    extensions:\n    - extension:\n        last-update: Mon, 01 Dec 2026\n        provider: minikube.sigs.k8s.io\n      name: cluster_info\n    server: https://192.168.49.2:8443\n  name: minikube\ncontexts:\n- context:\n    cluster: minikube\n    extensions:\n    - extension:\n        provider: minikube.sigs.k8s.io\n      name: context_info\n    namespace: default\n    user: minikube\n  name: minikube\ncurrent-context: minikube\n";
        assert_eq!(
            kube_server(config, "minikube").as_deref(),
            Some("https://192.168.49.2:8443")
        );
    }

    #[test]
    fn kube_contexts_resolve_to_their_cluster() {
        let config = "apiVersion: v1\nclusters:\n- cluster:\n    certificate-authority-data: AAA\n    server: https://K8S.example:443/\n  name: one\n- name: two\n  cluster:\n    server: \"https://other.example:6443\"\ncontexts:\n- context:\n    cluster: one\n    namespace: web\n    user: a\n  name: ctx-a\n- name: ctx-b\n  context:\n    cluster: one\n    user: b\n- context:\n    cluster: two\n  name: ctx-c\ncurrent-context: ctx-a\n";
        assert_eq!(kube_server(config, "ctx-a").as_deref(), Some("https://k8s.example"));
        assert_eq!(kube_server(config, "ctx-b"), kube_server(config, "ctx-a"));
        assert_eq!(
            kube_server(config, "ctx-c").as_deref(),
            Some("https://other.example:6443")
        );
        assert_eq!(kube_server(config, "missing"), None);
        assert_eq!(kube_server("current-context: x\n", "x"), None);
    }
}
