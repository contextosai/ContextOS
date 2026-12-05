//! Confinements the executor runs commands under: the macOS sandbox profile and the
//! bubblewrap arguments. Both limit writes to the permitted roots, deny the network
//! to commands that were not decided to use it, and hide the user's credential
//! stores (`~/.ssh`, `~/.aws`, `~/.netrc`, the endpoint's own state and the rest of
//! [`crate::paths::credential_stores`]): a confined command that may use the
//! network must not be able to read a key and send it.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::executor::{ExecutorConfig, Ticket};

/// Where `bwrap` is taken from: system locations only, never the agent's `PATH`.
pub const BWRAP: &[&str] = &["/usr/bin/bwrap", "/usr/local/bin/bwrap"];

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

/// The macOS sandbox profile for a ticket: writes only under the roots (and the
/// usual device files), no network unless the decided action uses it, and no access
/// to the `hidden` paths.
#[must_use]
pub fn sandbox_profile(ticket: &Ticket, hidden: &[PathBuf]) -> String {
    let quote = |p: &str| p.replace('\\', "\\\\").replace('"', "\\\"");
    let mut profile = String::from("(version 1)\n(allow default)\n(deny file-write*)\n");
    profile.push_str("(allow file-write* (literal \"/dev/null\") (literal \"/dev/tty\") (regex #\"^/dev/fd/\") (regex #\"^/dev/ttys\"))\n");
    for root in &ticket.roots {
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
    for root in &ticket.roots {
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
}
