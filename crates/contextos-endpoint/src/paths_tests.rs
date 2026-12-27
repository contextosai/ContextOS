//! Path resolution, the sensitive-file catalog and the patterns that reach a store.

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

/// A pattern reaches what a shell would expand it to, and what lies below that.
#[test]
fn patterns_reach_what_the_shell_expands_them_to() {
    let store = Path::new("/home/dev/.ssh");
    for pattern in [
        "/home/dev/.ssh",
        "/home/dev",
        "/",
        "/home/dev/.s*",
        "/home/dev/.ss?",
        "/home/dev/.[s]sh",
        "/home/dev/.[!a]sh",
        "/home/*/.ssh",
        "/h*/d?v/.*",
        "/*",
    ] {
        assert!(reaches(Path::new(pattern), true, store), "{pattern}");
    }
    for pattern in [
        // A shell matches a leading dot only when it is written.
        "/home/dev/*",
        "/home/dev/?ssh",
        "/home/dev/[.]ssh",
        "/home/dev/.sshx*",
        "/home/dev/.s?",
        "/home/dev/.ssh/*",
        "/srv/*/.ssh",
    ] {
        assert!(!reaches(Path::new(pattern), true, store), "{pattern}");
    }
    // Not a pattern unless the word was one.
    assert!(!reaches(Path::new("/home/dev/.s*"), false, store));
}
