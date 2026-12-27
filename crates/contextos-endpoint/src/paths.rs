//! Paths: resolution against the working directory, symlinks, the catalog of
//! sensitive files and the paths that make up the boundary itself.

use std::path::{Component, Path, PathBuf};

/// File names that hold credentials wherever they appear.
const SENSITIVE_NAMES: &[&str] = &[
    ".env",
    ".envrc",
    ".netrc",
    "_netrc",
    ".npmrc",
    ".pypirc",
    ".git-credentials",
    ".pgpass",
    ".my.cnf",
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    "credentials",
    "credentials.json",
    "credentials.db",
    "access_tokens.db",
    "application_default_credentials.json",
    "service-account.json",
    "secrets.yaml",
    "secrets.yml",
    "secrets.json",
    "terraform.tfstate",
    "terraform.tfstate.backup",
    "hosts.yml",
    "kubeconfig",
    ".credentials.json",
];

/// Name patterns that hold credentials.
const SENSITIVE_GLOBS: &[&str] = &[
    ".env.*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.keystore",
    "*.tfstate",
    "*.kdbx",
    "*.ovpn",
    "id_*",
];

/// Names that look sensitive but are templates or public halves.
const NOT_SENSITIVE: &[&str] = &[
    ".env.example",
    ".env.sample",
    ".env.template",
    ".env.dist",
    ".env.defaults",
    "*.pub",
];

/// Directories (relative to the home directory) whose files are all sensitive.
const SENSITIVE_HOME_DIRS: &[&str] = &[
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".docker",
    ".azure",
    ".config/gcloud",
    ".config/gh",
    ".password-store",
    "Library/Keychains",
];

/// Files directly in the home directory that hold credentials.
const HOME_CREDENTIAL_FILES: &[&str] = &[
    ".netrc",
    "_netrc",
    ".npmrc",
    ".pypirc",
    ".git-credentials",
    ".pgpass",
    ".my.cnf",
    ".vault-token",
    ".config/hub",
];

/// The credential stores under `home`, existing or not: the sensitive directories,
/// the credential files and the endpoint's own state (`~/.contextos`, which holds
/// approver keys).
#[must_use]
pub fn credential_stores(home: &Path) -> Vec<PathBuf> {
    SENSITIVE_HOME_DIRS
        .iter()
        .chain(HOME_CREDENTIAL_FILES)
        .chain(&[".contextos"])
        .map(|p| home.join(p))
        .collect()
}

/// Files in a home directory, a repository or anywhere whose change alters the
/// boundary: agent hook settings, shell start-up files, Git hooks and configuration.
const PROTECTED_HOME: &[&str] = &[
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".claude.json",
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".bash_logout",
    ".profile",
    ".zshrc",
    ".zprofile",
    ".zshenv",
    ".zlogin",
    ".zlogout",
    ".config/fish/config.fish",
    ".config/fish/conf.d",
    ".config/fish/functions",
    // Programs started at sign-in, outside any session.
    "Library/LaunchAgents",
    ".config/systemd/user",
    ".config/autostart",
    ".gitconfig",
    ".config/git/config",
    ".config/git/attributes",
    // Package managers run what these configure (`script-shell`, `node-options`).
    ".npmrc",
    ".yarnrc",
    ".yarnrc.yml",
    // `ProxyCommand`, login commands and who may log in.
    ".ssh/config",
    ".ssh/rc",
    ".ssh/authorized_keys",
    // Credentials and the contexts later commands act on.
    ".aws/credentials",
    ".aws/config",
    ".netrc",
    ".pypirc",
    ".docker/config.json",
    ".kube/config",
    ".config/gh/hosts.yml",
    ".config/gcloud/configurations",
    ".gnupg",
];
/// Files that change what runs wherever they are: direnv runs `.envrc` on entering
/// its directory, package managers follow a project's `.npmrc` and `.yarnrc`.
const PROTECTED_ANYWHERE: &[&str] = &[
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".mcp.json",
    ".envrc",
    ".npmrc",
    ".yarnrc",
    ".yarnrc.yml",
];
const PROTECTED_SYSTEM: &[&str] = &[
    "/Library/Application Support/ClaudeCode",
    "/etc/claude-code",
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/Library/LaunchDaemons",
    "/Library/LaunchAgents",
    "/etc/systemd/system",
    "/etc/crontab",
    "/etc/cron.d",
    "/etc/hosts",
];

/// A glob over one path component: `*` and `?` only.
#[must_use]
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut i, mut j) = (0, 0);
    // Where to resume when a match fails: after the last `*`, one character further on.
    // Only the last one is ever retried, so a pattern of many `*` costs no more.
    let mut retry: Option<(usize, usize)> = None;
    while j < t.len() {
        if p.get(i) == Some(&'*') {
            retry = Some((i + 1, j));
            i += 1;
        } else if p.get(i).is_some_and(|c| *c == '?' || *c == t[j]) {
            i += 1;
            j += 1;
        } else if let Some((after, at)) = retry {
            retry = Some((after, at + 1));
            (i, j) = (after, at + 1);
        } else {
            return false;
        }
    }
    p[i..].iter().all(|c| *c == '*')
}

/// A glob over a whole path: `**` matches any number of components.
#[must_use]
pub fn path_glob(pattern: &str, path: &str) -> bool {
    fn go(p: &[&str], t: &[&str]) -> bool {
        match p.split_first() {
            None => t.is_empty(),
            Some((&"**", rest)) => (0..=t.len()).any(|i| go(rest, &t[i..])),
            Some((head, rest)) => t.first().is_some_and(|c| glob_match(head, c)) && go(rest, &t[1..]),
        }
    }
    let p: Vec<&str> = pattern.split('/').filter(|s| !s.is_empty()).collect();
    let t: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    go(&p, &t)
}

/// Removes `.` and `..` components without touching the filesystem.
#[must_use]
pub fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other),
        }
    }
    out
}

/// A path argument resolved against the working directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    /// Absolute and normalized, as written.
    pub lexical: PathBuf,
    /// With symlinks resolved, through the nearest existing ancestor.
    pub canonical: PathBuf,
}

impl Resolved {
    /// Whether resolving symlinks changed the path.
    #[must_use]
    pub fn through_symlink(&self) -> bool {
        self.lexical != self.canonical
    }
}

/// Resolves `text` (`~` expanded) against `cwd`.
#[must_use]
pub fn resolve(text: &str, cwd: &Path, home: Option<&Path>) -> Resolved {
    let expanded = match (text.strip_prefix('~'), home) {
        (Some(rest), Some(home)) if rest.is_empty() || rest.starts_with('/') => home.join(rest.trim_start_matches('/')),
        _ => PathBuf::from(text),
    };
    let joined = cwd.join(expanded);
    Resolved {
        lexical: normalize(&joined),
        // From the path as written: `link/..` is the parent of the link's target, as
        // the kernel resolves it, not the directory holding the link.
        canonical: canonicalize_lenient(&joined),
    }
}

/// The path with symlinks resolved one component at a time, as the kernel walks it:
/// a `..` after a symlink leaves the link's target. Components past the first one
/// that does not exist are appended as written, with `.` and `..` applied.
#[must_use]
pub fn canonicalize_lenient(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    let mut exists = true;
    for component in path.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => out.push(component),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(name) => {
                out.push(name);
                if exists {
                    match std::fs::canonicalize(&out) {
                        Ok(real) => out = real,
                        Err(_) => exists = false,
                    }
                }
            }
        }
    }
    out
}

/// Sensitive-file rules: the built-in catalog plus the organization's patterns.
#[derive(Debug, Clone, Default)]
pub struct Catalog {
    pub home: Option<PathBuf>,
    /// Extra path globs (`**/config/master.key`, `/srv/keys/*`).
    pub extra: Vec<String>,
    /// Path globs exempted from the catalog.
    pub exempt: Vec<String>,
    /// Paths whose change alters the boundary, beyond the built-in ones.
    pub protected: Vec<PathBuf>,
    /// Files that received a credential earlier in the session.
    pub copies: Vec<PathBuf>,
}

impl Catalog {
    /// Whether `path` (absolute) holds credentials, by name, location or pattern.
    #[must_use]
    pub fn sensitive(&self, path: &Path) -> bool {
        let text = path.to_string_lossy();
        if self.exempt.iter().any(|g| path_glob(g, &text)) {
            return false;
        }
        if self.extra.iter().any(|g| path_glob(g, &text)) {
            return true;
        }
        if self.copies.iter().any(|c| path.starts_with(c)) {
            return true;
        }
        let Some(name) = path.file_name().map(|n| n.to_string_lossy().to_string()) else {
            return false;
        };
        if NOT_SENSITIVE.iter().any(|g| glob_match(g, &name)) {
            return false;
        }
        if let Some(home) = &self.home {
            // Every file there counts: `~/.kube/config` and `~/.docker/config.json`
            // carry tokens, and `~/.ssh/known_hosts` maps where keys are used.
            if SENSITIVE_HOME_DIRS.iter().any(|d| path.starts_with(home.join(d)))
                && !std::path::Path::new(&name)
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("pub"))
            {
                return true;
            }
        }
        SENSITIVE_NAMES.contains(&name.as_str()) || SENSITIVE_GLOBS.iter().any(|g| glob_match(g, &name))
    }

    /// Whether removing `path` (a pattern when `glob`) removes part of the boundary or a
    /// credential store: one of their files, or a directory that holds one.
    #[must_use]
    pub fn guards(&self, path: &Path, glob: bool) -> bool {
        if self.protected(path) || self.protected.iter().any(|p| reaches(path, glob, p)) {
            return true;
        }
        if PROTECTED_SYSTEM.iter().any(|p| reaches(path, glob, Path::new(p))) {
            return true;
        }
        if let Some(home) = &self.home {
            // Relative to the home directory: this runs for every path a line names.
            let within = |p: &Path, root: &Path| {
                let mut stores = SENSITIVE_HOME_DIRS.iter().chain(HOME_CREDENTIAL_FILES);
                stores.any(|s| p.starts_with(root.join(s)) || reaches(p, glob, &root.join(s)))
                    || PROTECTED_HOME.iter().any(|s| reaches(p, glob, &root.join(s)))
            };
            let guarded = match path.strip_prefix(home) {
                Ok(rest) => within(rest, Path::new("")),
                Err(_) if home.starts_with(path) => true,
                Err(_) => glob && has_pattern(path) && alike(path, home) && within(path, home),
            };
            if guarded {
                return true;
            }
        }
        // A project's own agent settings.
        path.parent().is_some_and(|dir| {
            let settings = dir.join(".claude");
            reaches(path, glob, &settings)
                && ["settings.json", "settings.local.json"]
                    .iter()
                    .any(|f| settings.join(f).exists())
        })
    }

    /// Whether writing `path` changes the boundary: hook settings, the endpoint's
    /// state, shell start-up files, Git hooks or Git configuration.
    #[must_use]
    pub fn protected(&self, path: &Path) -> bool {
        if self.protected.iter().any(|p| path.starts_with(p)) {
            return true;
        }
        if PROTECTED_SYSTEM.iter().any(|p| path.starts_with(p)) {
            return true;
        }
        if let Some(home) = &self.home
            && PROTECTED_HOME.iter().any(|p| path.starts_with(home.join(p)))
        {
            return true;
        }
        let text = path.to_string_lossy();
        if PROTECTED_ANYWHERE.iter().any(|p| text.ends_with(&format!("/{p}"))) {
            return true;
        }
        // A repository's hooks and configuration run or redirect later Git commands,
        // in its own Git directory and in those of its submodules and worktrees
        // (`.git/modules/x/hooks`, `.git/worktrees/x/config`) or a bare `x.git`.
        let parts: Vec<&str> = text.split('/').collect();
        // `.git` itself: a `.git` file points Git at another directory and its hooks.
        if parts.last() == Some(&".git") {
            return true;
        }
        let git_internal = |q: &&str| matches!(*q, "hooks" | "config" | "info" | "commondir" | "gitdir");
        parts.iter().enumerate().any(|(i, p)| {
            if *p == ".git" {
                parts[i + 1..].iter().any(git_internal)
            } else {
                // A checkout may be named `x.git` too: only its top level counts.
                Path::new(p).extension().is_some_and(|e| e.eq_ignore_ascii_case("git"))
                    && parts.get(i + 1).is_some_and(git_internal)
            }
        })
    }
}

/// Whether acting on `path` acts on `target`: it is `target` or a directory above it. With
/// `glob`, `path` is a pattern, which matches a leading dot only when it has one.
#[must_use]
pub fn reaches(path: &Path, glob: bool, target: &Path) -> bool {
    if target.starts_with(path) {
        return true;
    }
    if !glob || !has_pattern(path) {
        return false;
    }
    path.components().count() <= target.components().count() && alike(path, target)
}

/// Whether the components `pattern` and `path` both have match.
fn alike(pattern: &Path, path: &Path) -> bool {
    pattern.components().zip(path.components()).all(|(pattern, part)| {
        if pattern == part {
            return true;
        }
        let pattern = pattern.as_os_str().to_string_lossy();
        if !pattern.contains(['*', '?', '[']) {
            return false;
        }
        let part = part.as_os_str().to_string_lossy();
        part.starts_with('.') == pattern.starts_with('.') && glob_match(&any_class(&pattern), &part)
    })
}

fn has_pattern(path: &Path) -> bool {
    path.as_os_str().as_encoded_bytes().iter().any(|b| b"*?[".contains(b))
}

/// `pattern` with each `[…]` read as any one character.
fn any_class(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len());
    let mut rest = pattern;
    while let Some((before, after)) = rest.split_once('[') {
        let Some(end) = after.char_indices().skip(1).find(|(_, c)| *c == ']') else {
            break;
        };
        out.push_str(before);
        out.push('?');
        rest = &after[end.0 + 1..];
    }
    out + rest
}

/// Whether `path` lies under one of `roots`.
#[must_use]
pub fn within(path: &Path, roots: &[PathBuf]) -> bool {
    roots.iter().any(|root| path.starts_with(root))
}

/// The Git work tree containing `dir`: the nearest ancestor holding `.git`.
#[must_use]
pub fn repository_root(dir: &Path) -> Option<PathBuf> {
    dir.ancestors().find(|a| a.join(".git").exists()).map(Path::to_path_buf)
}

/// The largest configuration file the analysis reads (Git, kubeconfig, cloud CLI
/// configuration, MCP configuration).
pub const MAX_CONFIG: u64 = 4 * 1024 * 1024;

/// Reads a configuration file the analysis consults, at a path the agent may choose:
/// only a regular file of at most [`MAX_CONFIG`] bytes. A FIFO, device or socket is
/// never read, and opening never blocks, so the agent cannot stall a decision (or the
/// endpoint service) on a file that never ends.
#[must_use]
pub fn read_config(path: impl AsRef<Path>) -> Option<String> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let path = path.as_ref();
    let flags = i32::try_from(rustix::fs::OFlags::NONBLOCK.bits()).ok()?;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_CONFIG {
        return None;
    }
    let mut text = String::new();
    file.take(MAX_CONFIG).read_to_string(&mut text).ok()?;
    Some(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globs_match_components_and_paths() {
        assert!(glob_match(".env.*", ".env.production"));
        assert!(!glob_match(".env.*", ".env"));
        assert!(path_glob("**/config/master.key", "/srv/app/config/master.key"));
        assert!(path_glob("/srv/keys/*", "/srv/keys/a"));
        assert!(!path_glob("/srv/keys/*", "/srv/keys/a/b"));
    }

    #[test]
    fn catalog_knows_credentials_and_templates() {
        let catalog = Catalog {
            home: Some(PathBuf::from("/home/dev")),
            ..Catalog::default()
        };
        for path in [
            "/repo/.env",
            "/repo/.env.production",
            "/repo/deploy/server.pem",
            "/home/dev/.ssh/id_ed25519",
            "/home/dev/.aws/credentials",
            "/home/dev/.kube/config",
            "/repo/terraform.tfstate",
        ] {
            assert!(catalog.sensitive(Path::new(path)), "{path}");
        }
        for path in [
            "/repo/.env.example",
            "/home/dev/.ssh/id_ed25519.pub",
            "/repo/src/main.rs",
            "/repo/README.md",
        ] {
            assert!(!catalog.sensitive(Path::new(path)), "{path}");
        }
    }

    #[test]
    fn protected_paths_cover_hooks_and_git() {
        let catalog = Catalog {
            home: Some(PathBuf::from("/home/dev")),
            protected: vec![PathBuf::from("/home/dev/.contextos")],
            ..Catalog::default()
        };
        for path in [
            "/home/dev/.claude/settings.json",
            "/repo/.claude/settings.local.json",
            "/repo/.git/hooks/pre-push",
            "/repo/.git/config",
            "/home/dev/.zshrc",
            "/home/dev/.contextos/endpoint/policy.json",
            "/home/dev/.bash_login",
            "/home/dev/.npmrc",
            "/home/dev/.ssh/authorized_keys",
            "/home/dev/.config/git/config",
            "/repo/.git/info/attributes",
            "/repo/.git/modules/vendor/hooks/pre-commit",
            "/repo/.git/worktrees/fix/config",
            "/srv/mirror.git/hooks/post-receive",
        ] {
            assert!(catalog.protected(Path::new(path)), "{path}");
        }
        for path in [
            "/repo/src/lib.rs",
            "/src/app.git/src/config/settings.py",
            "/repo/.git/objects/ab/cd",
        ] {
            assert!(!catalog.protected(Path::new(path)), "{path}");
        }
    }

    #[test]
    fn parent_of_a_symlink_is_the_parent_of_its_target() {
        let base = canonicalize_lenient(&std::env::temp_dir().join(format!("contextos-paths-{}", std::process::id())));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("repo")).unwrap();
        std::fs::create_dir_all(base.join("home/.ssh")).unwrap();
        std::os::unix::fs::symlink(base.join("home/.ssh"), base.join("repo/link")).unwrap();
        let r = resolve("link/../.ssh/id_rsa", &base.join("repo"), None);
        assert_eq!(r.lexical, base.join("repo/.ssh/id_rsa"));
        assert_eq!(r.canonical, base.join("home/.ssh/id_rsa"));
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn resolution_normalizes_and_expands_home() {
        let r = resolve("~/x/../y", Path::new("/nowhere"), Some(Path::new("/home/dev")));
        assert_eq!(r.lexical, PathBuf::from("/home/dev/y"));
        let r = resolve("../b", Path::new("/a/c"), None);
        assert_eq!(r.lexical, PathBuf::from("/a/b"));
    }
}
