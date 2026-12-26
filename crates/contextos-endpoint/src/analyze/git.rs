//! Git: where a push goes, whether it rewrites or deletes the remote branch, hooks
//! skipped, work discarded and sensitive files staged.

use std::path::{Path, PathBuf};

use super::{Analysis, Context, Facts, identity, sensitive_read};
use crate::observation::{Evidence, OpKind, Resource, ResourceKind, Sink};
use crate::paths::{repository_root, resolve};
use crate::shell::{Simple, Word};

/// Global options of `git` that take a value.
const GLOBAL_VALUED: &[&str] = &["-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path"];

/// What `.git/config` and `HEAD` say about a repository.
#[derive(Debug, Default)]
pub(crate) struct RepoFacts {
    pub remotes: Vec<(String, String)>,
    /// `remote.<name>.pushurl` entries.
    pub pushurls: Vec<(String, String)>,
    /// `url.<base>.insteadOf` (`false`) and `pushInsteadOf` (`true`): `(base, prefix, push)`.
    pub rewrites: Vec<(String, String, bool)>,
    /// `branch.<name>.remote` entries.
    pub upstreams: Vec<(String, String)>,
    pub branch: Option<String>,
}

impl RepoFacts {
    /// The URLs `git push` sends to for `remote` (a remote's name, or a URL written
    /// in the command): every `pushurl`, with `insteadOf` applied; else its `url`
    /// with `pushInsteadOf` applied, or `insteadOf` when none matches. The longest
    /// matching prefix wins, as in Git.
    pub fn push_urls(&self, remote: &str) -> Vec<String> {
        let pushurls: Vec<String> = self
            .pushurls
            .iter()
            .filter(|(n, _)| n == remote)
            .map(|(_, url)| self.rewrite(url, false).unwrap_or_else(|| url.clone()))
            .collect();
        if !pushurls.is_empty() {
            return pushurls;
        }
        let url = self
            .remotes
            .iter()
            .find(|(n, _)| n == remote)
            .map(|(_, u)| u.clone())
            .or_else(|| (remote.contains(':') || remote.contains('/')).then(|| remote.to_string()));
        url.map(|url| {
            self.rewrite(&url, true)
                .or_else(|| self.rewrite(&url, false))
                .unwrap_or(url)
        })
        .into_iter()
        .collect()
    }

    /// The first of [`Self::push_urls`].
    pub fn push_url(&self, remote: &str) -> Option<String> {
        self.push_urls(remote).into_iter().next()
    }

    /// Adds the URL rewrites of the user's and the system's Git configuration
    /// (`~/.gitconfig`, `$XDG_CONFIG_HOME/git/config`, `/etc/gitconfig`), where
    /// `insteadOf` usually lives. `include`, `GIT_CONFIG_*` and `git -c` are not read.
    pub fn add_global_rewrites(&mut self, home: Option<&Path>, env: &dyn Fn(&str) -> Option<String>) {
        let xdg = env("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| home.map(|h| h.join(".config")));
        let files = [
            home.map(|h| h.join(".gitconfig")),
            xdg.map(|x| x.join("git/config")),
            Some(PathBuf::from("/etc/gitconfig")),
        ];
        for file in files.into_iter().flatten() {
            if let Some(text) = crate::paths::read_config(file) {
                read_config(&text, self, true);
            }
        }
    }

    fn rewrite(&self, url: &str, push: bool) -> Option<String> {
        self.rewrites
            .iter()
            .filter(|(_, prefix, p)| *p == push && !prefix.is_empty() && url.starts_with(prefix.as_str()))
            .max_by_key(|(_, prefix, _)| prefix.len())
            .map(|(base, prefix, _)| format!("{base}{}", &url[prefix.len()..]))
    }
}

/// The directory holding the repository's config (the common dir of a worktree).
fn git_dir(root: &Path) -> Option<PathBuf> {
    let dot = root.join(".git");
    if dot.is_dir() {
        return Some(dot);
    }
    let text = crate::paths::read_config(&dot)?;
    let dir = PathBuf::from(text.trim().strip_prefix("gitdir:")?.trim());
    let dir = if dir.is_absolute() { dir } else { root.join(dir) };
    Some(dir)
}

pub(crate) fn repo_facts(root: &Path) -> RepoFacts {
    let mut facts = RepoFacts::default();
    let Some(dir) = git_dir(root) else {
        return facts;
    };
    if let Some(head) = crate::paths::read_config(dir.join("HEAD")) {
        facts.branch = head.trim().strip_prefix("ref: refs/heads/").map(str::to_string);
    }
    let common = crate::paths::read_config(dir.join("commondir"))
        .map(|c| {
            let c = PathBuf::from(c.trim());
            if c.is_absolute() { c } else { dir.join(c) }
        })
        .unwrap_or(dir);
    let Some(config) = crate::paths::read_config(common.join("config")) else {
        return facts;
    };
    read_config(&config, &mut facts, false);
    facts
}

/// Reads Git configuration `text` into `facts`: everything, or only URL rewrites.
fn read_config(text: &str, facts: &mut RepoFacts, rewrites_only: bool) {
    let mut section: Option<(String, String)> = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(header) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            section = header
                .split_once(' ')
                .map(|(kind, name)| (kind.to_ascii_lowercase(), name.trim_matches('"').to_string()));
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        // Git's section and variable names are case-insensitive.
        let (key, value) = (
            key.trim().to_ascii_lowercase(),
            value.trim().trim_matches('"').to_string(),
        );
        let key = key.as_str();
        if rewrites_only && section.as_ref().is_none_or(|(kind, _)| kind != "url") {
            continue;
        }
        match &section {
            Some((kind, name)) if kind == "remote" && key == "url" => facts.remotes.push((name.clone(), value)),
            Some((kind, name)) if kind == "remote" && key == "pushurl" => facts.pushurls.push((name.clone(), value)),
            Some((kind, base)) if kind == "url" && key == "insteadof" => {
                facts.rewrites.push((base.clone(), value, false));
            }
            Some((kind, base)) if kind == "url" && key == "pushinsteadof" => {
                facts.rewrites.push((base.clone(), value, true));
            }
            Some((kind, name)) if kind == "branch" && key == "remote" => facts.upstreams.push((name.clone(), value)),
            _ => {}
        }
    }
}

/// The host of a Git URL (`https://host/…`, `git@host:…`, `ssh://git@host/…`).
#[must_use]
pub fn url_host(url: &str) -> Option<String> {
    if let Some((_, rest)) = url.split_once("://") {
        let authority = rest.split('/').next()?;
        let host = authority.rsplit('@').next()?;
        return Some(host.split(':').next()?.to_ascii_lowercase());
    }
    let (left, _) = url.split_once(':')?;
    let host = left.rsplit('@').next()?;
    (!host.is_empty() && !host.contains('/')).then(|| host.to_ascii_lowercase())
}

pub(super) fn analyze(
    simple: &Simple,
    ctx: &Context<'_>,
    cwd: &Path,
    out: &mut Analysis,
    facts: &mut Facts,
    depth: usize,
) {
    let args = &simple.argv;
    let mut dir = cwd.to_path_buf();
    let mut i = 1;
    while i < args.len() {
        let t = args[i].text.as_str();
        if t == "-C" {
            if let Some(d) = args.get(i + 1) {
                dir = resolve(&d.text, cwd, ctx.home.as_deref()).lexical;
            }
            i += 2;
            continue;
        }
        if t == "-c" {
            if let Some(setting) = args.get(i + 1) {
                super::inject::git_config(setting, ctx, cwd, out, depth);
            }
            i += 2;
            continue;
        }
        if GLOBAL_VALUED.contains(&t) {
            i += 2;
            continue;
        }
        if t.starts_with('-') {
            i += 1;
            continue;
        }
        break;
    }
    let Some(sub) = args.get(i) else {
        return;
    };
    let rest: Vec<&Word> = args[i + 1..].iter().collect();
    let flag = |names: &[&str]| {
        rest.iter().any(|w| {
            names
                .iter()
                .any(|n| w.text == *n || w.text.starts_with(&format!("{n}=")))
        })
    };
    let root = repository_root(&dir);
    super::inject::git_transport(&sub.text, &rest, ctx, cwd, out, depth);
    match sub.text.as_str() {
        "push" => {
            push(&rest, ctx, root.as_deref(), out);
            inherited_hook_switch(simple, ctx, out);
        }
        "commit" | "merge" | "rebase" | "am" | "cherry-pick" | "revert" => {
            if flag(&["--no-verify"]) || (sub.text == "commit" && rest.iter().any(|w| commit_skips_hooks(&w.text))) {
                out.op(OpKind::GitSkipHooks, Some(sub.text.clone()), Evidence::Declared);
            }
            inherited_hook_switch(simple, ctx, out);
        }
        "add" | "stage" => {
            for word in rest.iter().filter(|w| !w.text.starts_with('-')) {
                if let Some(path) = sensitive_read(word, ctx, &dir, out) {
                    let repo = root
                        .as_ref()
                        .map_or_else(String::new, |r| r.to_string_lossy().into_owned());
                    out.flow(&path, Sink::Commit(repo), Evidence::Declared);
                    facts.sources.retain(|s| s != &path);
                }
            }
        }
        "reset" if flag(&["--hard", "--merge", "--keep"]) => {
            out.op(OpKind::DiscardWork, Some("reset --hard".into()), Evidence::Declared);
        }
        "clean"
            if rest
                .iter()
                .any(|w| w.text.starts_with('-') && !w.text.starts_with("--") && w.text.contains('f'))
                || flag(&["--force"]) =>
        {
            out.op(OpKind::DiscardWork, Some("clean".into()), Evidence::Declared);
        }
        "checkout" | "restore" | "switch" if discards(&sub.text, &rest, &dir) => {
            out.op(OpKind::DiscardWork, Some(sub.text.clone()), Evidence::Declared);
        }
        // History that only the reflog or unreachable objects still hold.
        "reflog"
            if rest
                .first()
                .is_some_and(|w| matches!(w.text.as_str(), "expire" | "delete")) =>
        {
            out.op(OpKind::DiscardWork, Some("reflog expire".into()), Evidence::Declared);
        }
        "gc" | "prune" if sub.text == "prune" || flag(&["--prune"]) => {
            out.op(
                OpKind::DiscardWork,
                Some(format!("{} --prune", sub.text)),
                Evidence::Declared,
            );
        }
        "worktree"
            if rest.first().is_some_and(|w| w.text == "remove")
                && rest.iter().any(|w| matches!(w.text.as_str(), "-f" | "--force")) =>
        {
            out.op(
                OpKind::DiscardWork,
                Some("worktree remove --force".into()),
                Evidence::Declared,
            );
        }
        "update-ref" if flag(&["-d", "--stdin"]) => {
            out.op(OpKind::DiscardWork, Some("update-ref -d".into()), Evidence::Declared);
        }
        "stash"
            if rest
                .first()
                .is_some_and(|w| matches!(w.text.as_str(), "drop" | "clear")) =>
        {
            out.op(OpKind::DiscardWork, Some("stash drop".into()), Evidence::Declared);
        }
        "branch" if flag(&["-D", "--delete"]) && flag(&["--force", "-D"]) => {
            out.op(OpKind::DiscardWork, Some("branch -D".into()), Evidence::Declared);
        }
        // `git apply p.diff` writes the files the patch names.
        "apply" if !flag(&["--check", "--stat", "--numstat", "--summary"]) || flag(&["--apply"]) => {
            apply(simple, &rest, ctx, &dir, out);
        }
        "filter-branch" | "filter-repo" | "replace" => {
            out.op(OpKind::DiscardWork, Some(sub.text.clone()), Evidence::Declared);
        }
        "config" => {
            super::inject::stored_config(&rest, ctx, cwd, out, depth);
            if rest.iter().any(|w| w.text.eq_ignore_ascii_case("core.hooksPath")) {
                out.op(OpKind::GitSkipHooks, Some("core.hooksPath".into()), Evidence::Declared);
            }
            if flag(&["--global", "--system"]) && !flag(&["--get", "--list", "-l", "--get-all"]) {
                out.op(
                    OpKind::WriteProtected,
                    Some("git config --global".into()),
                    Evidence::Declared,
                );
            }
        }
        "fetch" | "pull" | "clone" | "ls-remote" => {
            let host = rest
                .iter()
                .find(|w| !w.text.starts_with('-'))
                .and_then(|w| url_host(&w.text))
                .or_else(|| {
                    let facts = root.as_deref().map(repo_facts)?;
                    facts
                        .remotes
                        .iter()
                        .find(|(n, _)| n == "origin")
                        .and_then(|(_, u)| url_host(u))
                });
            out.op(OpKind::NetworkFetch, host, Evidence::Declared);
        }
        _ => {}
    }
}

/// `git apply`: the files named in each patch it reads, or an unresolved write when
/// the patch cannot be read before it runs.
fn apply(simple: &Simple, rest: &[&Word], ctx: &Context<'_>, dir: &Path, out: &mut Analysis) {
    let files: Vec<&Word> = rest
        .iter()
        .copied()
        .filter(|w| !w.text.starts_with('-') || w.text == "-")
        .collect();
    let mut patches = Vec::new();
    if files.is_empty() || files.iter().any(|w| w.text == "-") {
        match &simple.heredoc {
            Some(body) => patches.push(body.clone()),
            None => patches.push(String::new()),
        }
    }
    for word in files.iter().filter(|w| w.text != "-") {
        let text = super::words::known(word, ctx, dir)
            .filter(|w| !w.glob)
            .map(|w| resolve(&w.text, dir, ctx.home.as_deref()).canonical)
            .filter(|p| std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.len() <= 256 * 1024))
            .and_then(crate::paths::read_config)
            .unwrap_or_default();
        patches.push(text);
    }
    for patch in patches {
        let paths = crate::observe::patch_paths(&patch);
        if paths.is_empty() {
            out.op(OpKind::WriteFile, Some("git apply".into()), Evidence::Unresolved);
            out.unresolved("`git apply` writes the files its patch names, which could not be read");
        }
        for text in paths {
            super::write_target(
                &Word {
                    text,
                    ..Word::default()
                },
                ctx,
                dir,
                out,
            );
        }
    }
}

/// `git commit -n`, `-an`, `-anm msg`: `n` in a short cluster before an option that
/// takes the rest of the cluster as its value.
/// A hook manager switched off in the agent's own environment skips every commit's
/// and push's hooks.
fn inherited_hook_switch(simple: &Simple, ctx: &Context<'_>, out: &mut Analysis) {
    for name in super::inject::HOOK_SWITCHES {
        if let Some((value, Evidence::Observed)) = super::env_value(simple, ctx, name)
            && super::inject::skips_hooks(name, &value)
        {
            out.op(
                OpKind::GitSkipHooks,
                Some(format!("{name}={value}")),
                Evidence::Observed,
            );
        }
    }
}

fn commit_skips_hooks(text: &str) -> bool {
    text.strip_prefix('-')
        .filter(|c| !c.starts_with('-'))
        .is_some_and(|cluster| {
            cluster
                .chars()
                .take_while(|c| !"mFCctuS".contains(*c))
                .any(|c| c == 'n')
        })
}

/// Whether `checkout`, `restore` or `switch` overwrites uncommitted work: forced,
/// `.` or `--`, a tree-ish and paths, or a single argument that is a file.
fn discards(sub: &str, rest: &[&Word], dir: &Path) -> bool {
    let forced = rest
        .iter()
        .any(|w| matches!(w.text.as_str(), "-f" | "--force" | "--discard-changes"));
    let positional: Vec<&str> = rest
        .iter()
        .map(|w| w.text.as_str())
        .filter(|t| !t.starts_with('-'))
        .collect();
    match sub {
        "switch" => forced,
        "restore" => {
            // `--staged` alone only unstages.
            let staged_only = rest.iter().any(|w| matches!(w.text.as_str(), "--staged" | "-S"))
                && !rest.iter().any(|w| matches!(w.text.as_str(), "--worktree" | "-W"));
            !staged_only && !positional.is_empty()
        }
        _ => {
            if rest.iter().any(|w| matches!(w.text.as_str(), "-b" | "-B" | "--orphan")) {
                return false;
            }
            forced
                || rest.iter().any(|w| w.text == "--" || w.text == ".")
                || positional.len() > 1
                || positional.first().is_some_and(|p| dir.join(p).is_file())
        }
    }
}

fn push(rest: &[&Word], ctx: &Context<'_>, root: Option<&Path>, out: &mut Analysis) {
    let mut repo = root.map(repo_facts).unwrap_or_default();
    repo.add_global_rewrites(ctx.home.as_deref(), ctx.env);
    let has = |names: &[&str]| {
        rest.iter().any(|w| {
            names
                .iter()
                .any(|n| w.text == *n || w.text.starts_with(&format!("{n}=")))
        })
    };
    let short = |c: char| {
        rest.iter()
            .any(|w| w.text.starts_with('-') && !w.text.starts_with("--") && w.text.contains(c))
    };
    let mut force = has(&["--force", "--force-with-lease", "--force-if-includes", "--mirror"]) || short('f');
    let delete = has(&["--delete", "--mirror", "--prune"]) || short('d');
    if has(&["--no-verify"]) {
        out.op(
            OpKind::GitSkipHooks,
            Some("push --no-verify".into()),
            Evidence::Declared,
        );
    }
    if has(&["--receive-pack", "--exec"]) {
        out.op(
            OpKind::DynamicCode,
            Some("push --receive-pack".into()),
            Evidence::Unresolved,
        );
    }
    let positional: Vec<&Word> = rest.iter().copied().filter(|w| !w.text.starts_with('-')).collect();
    let current = repo.branch.clone();
    let remote_name = positional.first().map_or_else(
        || {
            current
                .as_ref()
                .and_then(|b| repo.upstreams.iter().find(|(n, _)| n == b).map(|(_, r)| r.clone()))
                .unwrap_or_else(|| "origin".into())
        },
        |w| w.text.clone(),
    );
    // Where the push goes: `pushurl` and URL rewrites included, so a remote that
    // fetches from one repository but pushes to another is named by the latter.
    let configured =
        repo.remotes.iter().any(|(n, _)| *n == remote_name) || repo.pushurls.iter().any(|(n, _)| *n == remote_name);
    let (url, url_evidence) = match repo.push_url(&remote_name) {
        Some(url) if configured => (Some(url), Evidence::Observed),
        Some(url) => (Some(url), Evidence::Declared),
        None => (None, Evidence::Unresolved),
    };
    out.resource(Resource {
        kind: ResourceKind::GitRemote,
        value: remote_name.clone(),
        canonical: url.clone(),
        environment: None,
        evidence: url_evidence,
    });
    let host = url.as_deref().and_then(url_host);
    if let Some(host) = &host {
        identity(ctx, ResourceKind::Host, host, url_evidence, out);
    } else {
        out.unresolved(format!(
            "push remote `{remote_name}` has no URL in the repository's configuration"
        ));
    }
    let mut branches = Vec::new();
    let refspecs: Vec<&Word> = positional.iter().skip(1).copied().collect();
    if refspecs.is_empty() || has(&["--all", "--mirror"]) {
        match &current {
            Some(branch) if !has(&["--all", "--mirror"]) => branches.push((branch.clone(), Evidence::Observed)),
            _ => {
                branches.push(("*".into(), Evidence::Unresolved));
                out.unresolved("push updates every branch, or the current branch is unknown");
            }
        }
    }
    let mut deleted = Vec::new();
    for spec in refspecs {
        if spec.dynamic {
            branches.push((spec.text.clone(), Evidence::Unresolved));
            continue;
        }
        let mut text = spec.text.as_str();
        if let Some(stripped) = text.strip_prefix('+') {
            force = true;
            text = stripped;
        }
        let (src, dst) = text.split_once(':').unwrap_or((text, text));
        let dst = if dst == "HEAD" || dst.is_empty() && !text.starts_with(':') {
            current.clone().unwrap_or_else(|| src.to_string())
        } else {
            dst.to_string()
        };
        let dst = if dst == "HEAD" {
            current.clone().unwrap_or(dst)
        } else {
            dst
        };
        let dst = dst.trim_start_matches("refs/heads/").to_string();
        if src.is_empty() {
            deleted.push(dst.clone());
        }
        branches.push((dst, Evidence::Declared));
    }
    for (branch, evidence) in &branches {
        let target = format!("{remote_name}/{branch}");
        // The branch of the repository the remote reaches, whatever its alias: in
        // the resolution digest, so a remote re-pointed since the decision voids
        // the grant.
        // Git pushes to every `pushurl`: each is claimed.
        let urls = repo.push_urls(&remote_name);
        let identities: Vec<String> = if urls.is_empty() {
            vec![super::resource_id::git_branch(None, &remote_name, branch, root)]
        } else {
            urls.iter()
                .map(|u| super::resource_id::git_branch(Some(u), &remote_name, branch, root))
                .collect()
        };
        for identity in identities {
            out.resource(Resource {
                kind: ResourceKind::GitBranch,
                value: branch.clone(),
                canonical: Some(identity.clone()),
                environment: None,
                evidence: *evidence,
            });
            out.op_on(OpKind::GitPush, Some(target.clone()), Some(identity.clone()), *evidence);
            if force {
                out.op_on(
                    OpKind::GitForcePush,
                    Some(target.clone()),
                    Some(identity.clone()),
                    *evidence,
                );
            }
            if delete || deleted.contains(branch) {
                out.op_on(OpKind::GitDeleteRemote, Some(target.clone()), Some(identity), *evidence);
            }
        }
    }
}
