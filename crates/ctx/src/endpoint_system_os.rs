//! What `ctx endpoint system` changes on the machine: users and groups, files with
//! their owner and mode, the version link and the service manager.

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use contextos_endpoint::system_files::{LAUNCHD_LABEL, Layout, Platform, SERVICE_NAME};

/// Whether this process can give files away (it runs as root).
pub(crate) fn is_root() -> bool {
    contextos_endpoint::service::client::euid() == 0
}

fn run(program: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| format!("{program}: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        Err(format!(
            "{program} {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// The uid of `user`, when it exists.
pub(crate) fn uid_of(user: &str) -> Option<u32> {
    run("id", &["-u", "--", user]).ok()?.parse().ok()
}

/// The gid of `group`, when it exists.
pub(crate) fn gid_of(platform: Platform, group: &str) -> Option<u32> {
    match platform {
        Platform::Linux => run("getent", &["group", group]).ok()?.split(':').nth(2)?.parse().ok(),
        Platform::Macos => run("dscl", &[".", "-read", &format!("/Groups/{group}"), "PrimaryGroupID"])
            .ok()?
            .split_whitespace()
            .last()?
            .parse()
            .ok(),
    }
}

/// The service's user: found, or (Linux) created as a system user without a login.
/// Returns its uid and whether it was created.
pub(crate) fn service_user(platform: Platform, user: &str) -> Result<(u32, bool), String> {
    if let Some(uid) = uid_of(user) {
        return Ok((uid, false));
    }
    match platform {
        Platform::Linux => {
            let shell = if Path::new("/usr/sbin/nologin").exists() {
                "/usr/sbin/nologin"
            } else {
                "/bin/false"
            };
            run(
                "useradd",
                &["--system", "--no-create-home", "--shell", shell, "--", user],
            )?;
            uid_of(user)
                .map(|uid| (uid, true))
                .ok_or_else(|| format!("{user} was not created"))
        }
        Platform::Macos => Err(format!(
            "user {user} does not exist: create a hidden service account first \
             (see the managed installation guide) and run install again"
        )),
    }
}

/// The agents' group, found or created. Returns its gid and whether it was created.
pub(crate) fn agents_group(platform: Platform, group: &str) -> Result<(u32, bool), String> {
    if let Some(gid) = gid_of(platform, group) {
        return Ok((gid, false));
    }
    match platform {
        Platform::Linux => run("groupadd", &["--system", "--", group])?,
        Platform::Macos => run("dseditgroup", &["-o", "create", "-r", "ContextOS agents", group])?,
    };
    gid_of(platform, group)
        .map(|gid| (gid, true))
        .ok_or_else(|| format!("group {group} was not created"))
}

/// Adds `user` to `group`, so its agents can reach the socket.
pub(crate) fn join_group(platform: Platform, user: &str, group: &str) -> Result<(), String> {
    match platform {
        Platform::Linux => run("usermod", &["-a", "-G", group, "--", user]).map(drop),
        Platform::Macos => run("dseditgroup", &["-o", "edit", "-a", user, "-t", "user", group]).map(drop),
    }
}

fn chown(path: &Path, owner: Option<(u32, u32)>) -> Result<(), String> {
    match owner {
        Some((uid, gid)) if is_root() => {
            std::os::unix::fs::lchown(path, Some(uid), Some(gid)).map_err(|e| format!("{}: {e}", path.display()))
        }
        _ => Ok(()),
    }
}

/// Makes `dir` (and its parents, root's `0755`) with `mode` and `owner`.
pub(crate) fn dir(dir: &Path, mode: u32, owner: Option<(u32, u32)>) -> Result<(), String> {
    if let Some(parent) = dir.parent().filter(|p| !p.exists()) {
        std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    match std::fs::create_dir(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    }
    chown(dir, owner)?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).map_err(|e| format!("{}: {e}", dir.display()))
}

/// Replaces `path` with `bytes` in one step: written beside it, flushed, given its
/// owner and mode, then renamed over it.
pub(crate) fn file(path: &Path, bytes: &[u8], mode: u32, owner: Option<(u32, u32)>) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("{}: no directory", path.display()))?;
    if !parent.exists() {
        dir(parent, 0o755, Some((0, 0)))?;
    }
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = parent.join(format!(".{name}.{}.tmp", std::process::id()));
    let fail = |e: std::io::Error| format!("{}: {e}", tmp.display());
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(fail)?;
    f.write_all(bytes).and_then(|()| f.sync_all()).map_err(fail)?;
    drop(f);
    chown(&tmp, owner)?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode)).map_err(fail)?;
    std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))?;
    contextos_endpoint::store::sync_dir(parent)
}

/// Points the link `link` at `target` in one step.
pub(crate) fn link(link: &Path, target: &Path) -> Result<(), String> {
    let parent = link
        .parent()
        .ok_or_else(|| format!("{}: no directory", link.display()))?;
    let tmp = parent.join(format!(".current.{}.tmp", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    std::os::unix::fs::symlink(target, &tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
    chown(&tmp, Some((0, 0)))?;
    std::fs::rename(&tmp, link).map_err(|e| format!("{}: {e}", link.display()))?;
    contextos_endpoint::store::sync_dir(parent)
}

/// Removes `path` if present.
pub(crate) fn remove(path: &Path) -> Result<bool, String> {
    let removed = match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("{}: {e}", path.display())),
        Ok(m) if m.is_dir() => std::fs::remove_dir_all(path),
        Ok(_) => std::fs::remove_file(path),
    };
    removed.map(|()| true).map_err(|e| format!("{}: {e}", path.display()))
}

/// What the service manager is asked to do.
#[derive(Clone, Copy)]
pub(crate) enum Manage {
    Start,
    Restart,
    Stop,
}

/// Starts, restarts or stops (and disables) the service.
pub(crate) fn manage(layout: &Layout, what: Manage) -> Result<(), String> {
    let unit = layout.unit.to_string_lossy();
    let target = format!("system/{LAUNCHD_LABEL}");
    match (layout.platform, what) {
        // A version that kept failing (an upgrade being rolled back) can leave the unit
        // at its start limit, which refuses even an explicit restart: clear it first.
        (Platform::Linux, Manage::Start) => {
            run("systemctl", &["daemon-reload"])?;
            let _ = run("systemctl", &["reset-failed", SERVICE_NAME]);
            run("systemctl", &["enable", "--now", SERVICE_NAME]).map(drop)
        }
        (Platform::Linux, Manage::Restart) => {
            let _ = run("systemctl", &["reset-failed", SERVICE_NAME]);
            run("systemctl", &["restart", SERVICE_NAME]).map(drop)
        }
        (Platform::Linux, Manage::Stop) => {
            run("systemctl", &["disable", "--now", SERVICE_NAME])?;
            run("systemctl", &["daemon-reload"]).map(drop)
        }
        (Platform::Macos, Manage::Start) => run("launchctl", &["bootstrap", "system", &unit]).map(drop),
        (Platform::Macos, Manage::Restart) => run("launchctl", &["kickstart", "-k", &target]).map(drop),
        (Platform::Macos, Manage::Stop) => run("launchctl", &["bootout", &target]).map(drop),
    }
}
