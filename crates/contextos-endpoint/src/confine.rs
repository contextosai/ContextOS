//! Confinements the executor runs commands under: the macOS sandbox profile and the
//! bubblewrap arguments. Both limit writes to the permitted roots, deny the network
//! to commands that were not decided to use it, and hide the user's credential
//! stores (`~/.ssh`, `~/.aws`, `~/.netrc`, the endpoint's own state and the rest of
//! [`crate::paths::credential_stores`]): a confined command that may use the
//! network must not be able to read a key and send it.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::executor::{ExecutorConfig, Ticket};
use crate::observation::OpKind;

/// Where `bwrap` is taken from: system locations only, never the agent's `PATH`.
pub const BWRAP: &[&str] = &["/usr/bin/bwrap", "/usr/local/bin/bwrap"];

/// The installed `bwrap`, if any.
#[must_use]
pub fn bwrap() -> Option<&'static str> {
    BWRAP.iter().copied().find(|p| Path::new(p).is_file())
}

/// Whether bubblewrap is installed and can create the namespaces the executor
/// uses: a trial run of `/bin/true` under the same isolation, once per process.
/// Some kernels and security modules refuse unprivileged user namespaces, and a
/// container usually does; there `auto` confinement is none, as `ctx endpoint
/// status` reports.
#[must_use]
pub fn bubblewrap_works() -> bool {
    static WORKS: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *WORKS.get_or_init(|| {
        bwrap().is_some_and(|bwrap| {
            std::process::Command::new(bwrap)
                .args(["--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc"])
                .args(["--unshare-pid", "--unshare-net", "--die-with-parent", "--new-session"])
                .args(["--", "/bin/true"])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        })
    })
}

/// The credential stores hidden from confined commands: those under `home` that
/// exist, both as written and with symlinks resolved, less the ones the operator
/// made readable (`[executor] readable`, such as `~/.ssh` for Git over SSH).
#[must_use]
pub fn hidden(config: &ExecutorConfig, home: Option<&Path>) -> Vec<PathBuf> {
    let Some(home) = home else {
        return Vec::new();
    };
    let readable: Vec<PathBuf> = config
        .readable
        .iter()
        .map(|p| crate::paths::canonicalize_lenient(&crate::paths::resolve(p, home, Some(home)).lexical))
        .collect();
    let mut out: Vec<PathBuf> = Vec::new();
    for path in crate::paths::credential_stores(home) {
        if std::fs::symlink_metadata(&path).is_err() {
            continue;
        }
        let canonical = crate::paths::canonicalize_lenient(&path);
        if readable
            .iter()
            .any(|r| canonical.starts_with(r) || r.starts_with(&canonical))
        {
            continue;
        }
        for p in [path, canonical] {
            if !out.contains(&p) {
                out.push(p);
            }
        }
    }
    out
}

/// Where a confined command may write: the permitted roots, and each file the decided
/// action writes outside them (`echo x > /tmp/out` that a person approved), that file
/// only. A ticket runs only when its action is allowed at dispatch, so this opens
/// what was decided, never a place only opaque code chose. Protected paths (the
/// endpoint's state, hook settings) and deletions outside the roots are not opened.
#[must_use]
pub fn writable(ticket: &Ticket) -> Vec<String> {
    let mut out: Vec<String> = ticket.roots.clone();
    for target in decided_files(ticket) {
        if !out.contains(&target) {
            out.push(target);
        }
    }
    out
}

/// The files outside the roots the decided action writes.
fn decided_files(ticket: &Ticket) -> Vec<String> {
    ticket
        .operations
        .iter()
        .filter(|(kind, target)| {
            matches!(kind, OpKind::WriteFile | OpKind::WriteOutsideRoots)
                && Path::new(target).is_absolute()
                && !ticket.roots.iter().any(|r| Path::new(target).starts_with(r))
        })
        .map(|(_, target)| target.clone())
        .collect()
}

/// Bubblewrap binds only what exists: a decided file not there yet is created empty
/// first, so the command writes that file and not its directory.
pub fn create_decided_files(ticket: &Ticket) {
    for target in decided_files(ticket) {
        let _ = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(&target);
    }
}

/// The macOS sandbox profile for a ticket: writes only under the roots (and the
/// usual device files), no network unless the decided action uses it, and no access
/// to the `hidden` paths.
#[must_use]
pub fn sandbox_profile(ticket: &Ticket, hidden: &[PathBuf]) -> String {
    let quote = |p: &str| p.replace('\\', "\\\\").replace('"', "\\\"");
    let mut profile = String::from("(version 1)\n(allow default)\n(deny file-write*)\n");
    profile.push_str("(allow file-write* (literal \"/dev/null\") (literal \"/dev/tty\") (regex #\"^/dev/fd/\") (regex #\"^/dev/ttys\"))\n");
    for root in &writable(ticket) {
        let _ = writeln!(profile, "(allow file-write* (subpath \"{}\"))", quote(root));
    }
    // Last, so a root that contains a credential store does not open it.
    for path in hidden {
        let _ = writeln!(
            profile,
            "(deny file-read* file-write* (subpath \"{}\"))",
            quote(&path.to_string_lossy())
        );
    }
    if !ticket.network {
        profile.push_str("(deny network-outbound (remote ip \"*:*\"))\n");
    }
    profile
}

/// The bubblewrap arguments that confine a ticket's command: the filesystem mounted
/// read-only with the permitted roots writable (the temporary directory only if it is
/// one), a fresh `/dev` and `/proc`, and the `hidden` paths covered (an empty
/// directory over a directory, `/dev/null` over a file). The command runs in its own
/// PID namespace and session, dies with the executor, and has no network unless the
/// ticket was decided to use it.
#[must_use]
pub fn bubblewrap_args(bwrap: &str, ticket: &Ticket, hidden: &[PathBuf]) -> Vec<String> {
    let mut args: Vec<String> = [bwrap, "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc"]
        .map(String::from)
        .to_vec();
    for root in &writable(ticket) {
        let root = crate::paths::canonicalize_lenient(Path::new(root))
            .to_string_lossy()
            .into_owned();
        args.extend(["--bind-try".into(), root.clone(), root]);
    }
    // After the roots: later mounts cover earlier ones.
    for path in hidden {
        let text = path.to_string_lossy().into_owned();
        if path.is_dir() {
            args.extend(["--tmpfs".into(), text]);
        } else if path.exists() {
            args.extend(["--ro-bind".into(), "/dev/null".into(), text]);
        }
    }
    args.extend(["--unshare-pid", "--die-with-parent", "--new-session"].map(String::from));
    if !ticket.network {
        args.push("--unshare-net".into());
    }
    args.extend(["--chdir".into(), ticket.cwd.clone(), "--".into()]);
    args
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::executor::tests::{ticket, unconfined};
    use crate::executor::{Confinement, Outcome, run, run_in};

    #[test]
    fn credential_stores_are_hidden_unless_made_readable() {
        let home = std::env::temp_dir().join(format!("contextos-confine-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        std::fs::create_dir_all(home.join(".aws")).unwrap();
        std::fs::write(home.join(".netrc"), "machine x").unwrap();
        let home = crate::paths::canonicalize_lenient(&home);
        let config = ExecutorConfig::default();
        let hidden = hidden(&config, Some(&home));
        for name in [".ssh", ".aws", ".netrc"] {
            assert!(hidden.contains(&home.join(name)), "{name}: {hidden:?}");
        }
        // Stores that do not exist are not mounted over.
        assert!(!hidden.contains(&home.join(".kube")));
        let config = ExecutorConfig {
            readable: vec!["~/.ssh".into()],
            ..ExecutorConfig::default()
        };
        let hidden = super::hidden(&config, Some(&home));
        assert!(!hidden.contains(&home.join(".ssh")));
        assert!(hidden.contains(&home.join(".aws")));

        let ticket = Ticket {
            id: "t".into(),
            session_id: "s".into(),
            tool_call_id: None,
            command: "make".into(),
            cwd: home.to_string_lossy().into_owned(),
            action_digest: String::new(),
            resolution_digest: String::new(),
            targets: Vec::new(),
            operations: Vec::new(),
            network: true,
            roots: vec![home.to_string_lossy().into_owned()],
            expires_at: u64::MAX,
            policy_digest: String::new(),
            review: false,
            approved: false,
            grant: None,
            attempt: None,
        };
        let args = bubblewrap_args("/usr/bin/bwrap", &ticket, &hidden).join(" ");
        let aws = home.join(".aws");
        let netrc = home.join(".netrc");
        // The covers come after the root that contains them.
        let root_at = args.find("--bind-try").unwrap();
        let aws_at = args.find(&format!("--tmpfs {}", aws.display())).expect(&args);
        assert!(root_at < aws_at, "{args}");
        assert!(
            args.contains(&format!("--ro-bind /dev/null {}", netrc.display())),
            "{args}"
        );
        let profile = sandbox_profile(&ticket, &hidden);
        let allow_at = profile.find("(allow file-write* (subpath").unwrap();
        let deny_at = profile
            .find(&format!(
                "(deny file-read* file-write* (subpath \"{}\"))",
                aws.display()
            ))
            .unwrap();
        assert!(allow_at < deny_at, "{profile}");
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn auto_confinement_is_bubblewrap_where_it_works() {
        let auto = ExecutorConfig::default();
        assert_eq!(auto.confinement, Confinement::Auto);
        let expected = if cfg!(target_os = "linux") && bubblewrap_works() {
            Confinement::LinuxBubblewrap
        } else {
            Confinement::None
        };
        assert_eq!(auto.effective_confinement(), expected);
        if std::env::var_os("CONTEXTOS_REQUIRE_BWRAP").is_some() {
            assert_eq!(auto.effective_confinement(), Confinement::LinuxBubblewrap);
        }
        // Only `route = "shell"` sends opaque code through the executor.
        assert!(!auto.confines_opaque_code());
        let shell = ExecutorConfig {
            route: crate::executor::Route::Shell,
            ..ExecutorConfig::default()
        };
        assert_eq!(shell.confines_opaque_code(), expected != Confinement::None);
        // A choice made explicitly is kept.
        assert_eq!(unconfined().effective_confinement(), Confinement::None);
        let chosen = ExecutorConfig {
            confinement: Confinement::LinuxBubblewrap,
            ..ExecutorConfig::default()
        };
        assert_eq!(chosen.effective_confinement(), Confinement::LinuxBubblewrap);
        let parsed: ExecutorConfig = toml::from_str("confinement = \"auto\"").unwrap();
        assert_eq!(parsed.confinement, Confinement::Auto);
    }

    #[test]
    fn bubblewrap_arguments() {
        let mut t = ticket("make", Path::new("/work/app"));
        t.roots = vec!["/work/app".into()];
        let args = bubblewrap_args("/usr/bin/bwrap", &t, &[]);
        let line = args.join(" ");
        assert!(
            line.starts_with("/usr/bin/bwrap --ro-bind / / --dev /dev --proc /proc"),
            "{line}"
        );
        assert!(line.contains("--bind-try /work/app /work/app"), "{line}");
        assert!(line.contains("--unshare-net"), "{line}");
        assert!(line.ends_with("--chdir /work/app --"), "{line}");
        t.network = true;
        assert!(!bubblewrap_args("/usr/bin/bwrap", &t, &[]).contains(&"--unshare-net".to_string()));
        // A decided write outside the roots opens that file only; deletions there and
        // protected paths stay closed.
        t.operations = vec![
            (OpKind::WriteOutsideRoots, "/elsewhere/out.txt".into()),
            (OpKind::DeleteRecursive, "/elsewhere/dir".into()),
            (OpKind::WriteProtected, "/home/dev/.bashrc".into()),
            (OpKind::WriteFile, "/work/app/in.txt".into()),
        ];
        assert_eq!(writable(&t), ["/work/app", "/elsewhere/out.txt"]);
        assert!(sandbox_profile(&t, &[]).contains("(allow file-write* (subpath \"/elsewhere/out.txt\"))"));
        let invalid = ExecutorConfig {
            confinement: Confinement::LinuxBubblewrap,
            ..ExecutorConfig::default()
        };
        assert_eq!(invalid.validate().is_ok(), cfg!(target_os = "linux"));
    }

    /// Runs where bubblewrap is installed and may create namespaces; elsewhere it
    /// checks that the command is refused rather than run unconfined.
    #[cfg(target_os = "linux")]
    #[test]
    fn bubblewrap_confines_writes_and_network() {
        let base = std::env::temp_dir().join(format!("contextos-bwrap-{}", std::process::id()));
        let root = base.join("root");
        std::fs::create_dir_all(&root).unwrap();
        let root = crate::paths::canonicalize_lenient(&root);
        let config = ExecutorConfig {
            confinement: Confinement::LinuxBubblewrap,
            ..ExecutorConfig::default()
        };
        let mut t = ticket("echo ok > inside.txt", &root);
        t.roots = vec![root.to_string_lossy().into_owned()];
        let outcome = run(&config, &t).0;
        let required = std::env::var_os("CONTEXTOS_REQUIRE_BWRAP").is_some();
        if !required && bwrap().is_none() {
            assert!(matches!(outcome, Outcome::Refused { .. }), "{outcome:?}");
            return;
        }
        if !required && outcome != (Outcome::Completed { code: 0 }) {
            eprintln!("bubblewrap cannot create namespaces here: {outcome:?}");
            return;
        }
        assert_eq!(outcome, Outcome::Completed { code: 0 });
        assert!(root.join("inside.txt").exists());
        let outside = crate::paths::canonicalize_lenient(&base).join("outside.txt");
        t.command = format!("echo escape > '{}'", outside.display());
        assert!(matches!(run(&config, &t).0, Outcome::Failed { .. }));
        assert!(!outside.exists());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        t.command = format!("bash -c 'echo > /dev/tcp/127.0.0.1/{port}'");
        assert_eq!(
            run(&unconfined(), &t).0,
            Outcome::Completed { code: 0 },
            "control: unconfined"
        );
        assert!(matches!(run(&config, &t).0, Outcome::Failed { .. }), "network denied");
        t.network = true;
        assert_eq!(run(&config, &t).0, Outcome::Completed { code: 0 }, "network decided");
        hides_credential_stores(&config, &base);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_sandbox_confines_writes_and_network() {
        let base = std::env::temp_dir().join(format!("contextos-exec-{}", std::process::id()));
        let root = base.join("root");
        std::fs::create_dir_all(&root).unwrap();
        let root = crate::paths::canonicalize_lenient(&root);
        let config = ExecutorConfig {
            confinement: Confinement::MacosSandbox,
            ..ExecutorConfig::default()
        };
        let mut t = ticket("echo ok > inside.txt", &root);
        t.roots = vec![root.to_string_lossy().into_owned()];
        assert_eq!(run(&config, &t).0, Outcome::Completed { code: 0 });
        let outside = crate::paths::canonicalize_lenient(&base).join("outside.txt");
        t.command = format!("echo escape > '{}'", outside.display());
        assert!(matches!(run(&config, &t).0, Outcome::Failed { .. }));
        assert!(!outside.exists());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        t.command = format!("/usr/bin/nc -z -w 2 127.0.0.1 {port}");
        assert_eq!(
            run(&unconfined(), &t).0,
            Outcome::Completed { code: 0 },
            "control: no sandbox"
        );
        assert!(matches!(run(&config, &t).0, Outcome::Failed { .. }), "network denied");
        t.network = true;
        assert_eq!(run(&config, &t).0, Outcome::Completed { code: 0 }, "network decided");
        hides_credential_stores(&config, &base);
    }

    /// A confined command that may use the network still cannot read `~/.ssh`.
    fn hides_credential_stores(config: &ExecutorConfig, base: &Path) {
        let home = crate::paths::canonicalize_lenient(&base.join("home"));
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        std::fs::write(home.join(".ssh/id_rsa"), "not a key").unwrap();
        let mut t = ticket(&format!("cat '{}'", home.join(".ssh/id_rsa").display()), &home);
        t.network = true;
        let (outcome, out, _) = run_in(config, &t, Some(&home));
        assert!(matches!(outcome, Outcome::Failed { .. }), "{outcome:?}");
        assert!(!String::from_utf8_lossy(&out).contains("not a key"));
        let readable = ExecutorConfig {
            readable: vec!["~/.ssh".into()],
            ..config.clone()
        };
        assert_eq!(run_in(&readable, &t, Some(&home)).0, Outcome::Completed { code: 0 });
    }
}
