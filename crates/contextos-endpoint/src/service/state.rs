//! Whether the endpoint's state is protected from the users whose agents it
//! governs: owned by the service's identity, unreachable for writing by anyone else
//! but root, along the whole path to it.
//!
//! Under `managed` and `high_assurance` the service refuses to start on state that
//! is not protected, and fails closed (every action but reads denied) when it finds
//! the protection gone while running. Under `individual` the state belongs to the
//! developer, as before the service existed, and health reports it as unprotected.
//!
//! What this establishes: an ordinary process of an agent's user cannot alter the
//! policy, trust anchors, grants, redemption markers, the ledger or the journal, and
//! cannot replace the directory that holds them. What it does not: protection
//! against root or anyone able to act as the service's user.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::policy::Profile;

/// Files whose content decides what is allowed, or holds the device's key: each must
/// be the service's own.
pub const TRUSTED_FILES: [&str; 6] = [
    "policy.bundle.json",
    "policy.toml",
    "trust.json",
    "approvers.required",
    "device.json",
    "mcp-pins.json",
];

/// Whether a directory on the way to the state lets someone other than root or the
/// service replace what it holds: writable by group or others, unless sticky (where
/// only an entry's owner may rename or remove it).
fn replaceable(meta: &std::fs::Metadata) -> bool {
    meta.mode() & 0o022 != 0 && meta.mode() & 0o1000 == 0
}

fn owned_by(meta: &std::fs::Metadata, uid: u32) -> bool {
    meta.uid() == uid || meta.uid() == 0
}

/// Refuses an access control list on `path`: it grants access the mode bits do not
/// show. Linux POSIX ACLs are read here; macOS ACLs are not visible this way, and
/// are a documented limitation.
#[cfg(target_os = "linux")]
fn acl_free(path: &Path) -> Result<(), String> {
    let mut names = vec![0u8; 64 * 1024];
    match rustix::fs::listxattr(path, &mut names[..]) {
        Ok(len) => {
            let acl = names[..len]
                .split(|b| *b == 0)
                .any(|n| n == b"system.posix_acl_access" || n == b"system.posix_acl_default");
            if acl {
                Err(format!(
                    "{} carries an access control list: remove it (setfacl -b)",
                    path.display()
                ))
            } else {
                Ok(())
            }
        }
        Err(rustix::io::Errno::NOTSUP) => Ok(()),
        Err(e) => Err(format!(
            "{}: its access control list cannot be checked: {e}",
            path.display()
        )),
    }
}

#[cfg(not(target_os = "linux"))]
#[allow(clippy::unnecessary_wraps)]
fn acl_free(_path: &Path) -> Result<(), String> {
    Ok(())
}

/// Why the state in `dir` is not protected for a service running as `uid`, or
/// `Ok(())` when it is.
pub fn unprotected(dir: &Path, uid: u32) -> Result<(), String> {
    let meta = std::fs::symlink_metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("{} is a symbolic link", dir.display()));
    }
    if !meta.is_dir() {
        return Err(format!("{} is not a directory", dir.display()));
    }
    if meta.uid() != uid {
        return Err(format!(
            "{} is owned by user {}, not the service's user {uid}",
            dir.display(),
            meta.uid()
        ));
    }
    if meta.mode() & 0o027 != 0 {
        return Err(format!(
            "{} has mode {:o}: others than the service's user could reach or change it (use 0700)",
            dir.display(),
            meta.mode() & 0o7777
        ));
    }
    // The path as given must be the resolved one: a symbolic link anywhere on it
    // could be repointed by whoever can write the directory holding it. The service
    // resolves its state directory once at start and uses only that path.
    let resolved = dir.canonicalize().map_err(|e| format!("{}: {e}", dir.display()))?;
    if resolved != dir {
        return Err(format!(
            "{} goes through a symbolic link (it is {}): give the service the resolved path",
            dir.display(),
            resolved.display()
        ));
    }
    acl_free(dir)?;
    let mut ancestor: Option<PathBuf> = dir.parent().map(Path::to_path_buf);
    while let Some(a) = ancestor {
        let m = std::fs::metadata(&a).map_err(|e| format!("{}: {e}", a.display()))?;
        if !owned_by(&m, uid) || replaceable(&m) {
            return Err(format!(
                "{} (owner {}, mode {:o}) would let another user replace the state directory",
                a.display(),
                m.uid(),
                m.mode() & 0o7777
            ));
        }
        ancestor = a.parent().map(Path::to_path_buf);
    }
    for name in TRUSTED_FILES {
        let path = dir.join(name);
        let m = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        acl_free(&path)?;
        // A link of either kind could make the file another user's to change.
        if !m.is_file() || m.nlink() != 1 || !owned_by(&m, uid) || m.mode() & 0o022 != 0 {
            return Err(format!(
                "{} (owner {}, mode {:o}, {} links) must be a regular file of the service's user, with one link, writable by no one else",
                path.display(),
                m.uid(),
                m.mode() & 0o7777,
                m.nlink()
            ));
        }
    }
    Ok(())
}

/// What the service may do with the state in `dir`, given its profile and the
/// users whose agents it serves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Protection {
    /// Protected from every agent user.
    Protected,
    /// Not protected; acceptable under `individual`, where the developer owns it.
    Individual(String),
    /// Required and missing: refuse to start, or fail closed while running.
    Violated(String),
}

impl Protection {
    #[must_use]
    pub fn check(dir: &Path, uid: u32, profile: Profile, agents: &[u32]) -> Self {
        let problem = if agents.contains(&uid) {
            Err(format!(
                "the service runs as user {uid}, whose agents it serves: they could write its state"
            ))
        } else {
            unprotected(dir, uid)
        };
        match (problem, profile.is_individual()) {
            (Ok(()), _) => Self::Protected,
            (Err(reason), true) => Self::Individual(reason),
            (Err(reason), false) => Self::Violated(reason),
        }
    }

    #[must_use]
    pub fn as_json(&self) -> serde_json::Value {
        match self {
            Self::Protected => serde_json::json!({"protected": true}),
            Self::Individual(reason) => {
                serde_json::json!({"protected": false, "required": false, "reason": reason})
            }
            Self::Violated(reason) => {
                serde_json::json!({"protected": false, "required": true, "reason": reason})
            }
        }
    }
}
