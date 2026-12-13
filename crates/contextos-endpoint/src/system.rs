//! The system pin: a root-owned file, written by `ctx endpoint system install`, that
//! fixes where a managed endpoint's state and socket are and which user the service
//! runs as.
//!
//! Hooks run with the agent's environment, so anything a hook reads from it the
//! agent chooses. Once the pin exists every `ctx endpoint` process takes the state
//! directory, the socket and the service's user from it and ignores
//! `CONTEXTOS_ENDPOINT_HOME`, `CONTEXTOS_ENDPOINT_SOCKET`,
//! `CONTEXTOS_ENDPOINT_SERVICE_UID` and `HOME`; a socket is trusted only when root or
//! the pinned service user owns it, never because the caller does; and a hook that
//! gets no answer from the service refuses the call instead of deciding itself. A
//! pin that exists but cannot be trusted or read refuses every call.
//!
//! The pin and every directory on the way to it must belong to root and be writable
//! by no one else. That keeps it out of reach of the agents' users; it does not
//! protect against root.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use base64::Engine as _;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::bundle::TrustedKey;

pub const SYSTEM_SCHEMA: &str = "contextos.endpoint.system.v1";
pub const PACKAGE_SCHEMA: &str = "contextos.endpoint.package-signature.v1";
/// Used only when no pin exists at [`system_path`]: for tests and sandboxed installs.
/// It cannot replace or weaken a real pin.
pub const OVERRIDE_ENV: &str = "CONTEXTOS_ENDPOINT_SYSTEM_CONFIG";

/// Where the pin lives on this platform.
#[must_use]
pub fn system_path() -> PathBuf {
    if cfg!(target_os = "macos") {
        PathBuf::from("/Library/Application Support/ContextOS/endpoint.json")
    } else {
        PathBuf::from("/etc/contextos/endpoint.json")
    }
}

/// The pinned deployment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct System {
    pub schema: String,
    /// The service's state directory.
    pub state_dir: PathBuf,
    /// The service's socket.
    pub socket: PathBuf,
    /// The user the service runs as.
    pub service_uid: u32,
    #[serde(default)]
    pub service_user: String,
    /// The installed `ctx` the hooks and the service run.
    pub executable: PathBuf,
    /// Keys a package must be signed with to be installed as an upgrade.
    #[serde(default)]
    pub package_keys: Vec<TrustedKey>,
}

/// This process's effective group.
#[must_use]
pub fn egid() -> u32 {
    rustix::process::getegid().as_raw()
}

/// What the pin says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pin {
    /// No pin: an unmanaged endpoint, configured by the environment as before.
    Unpinned,
    Pinned(System),
    /// A pin exists but cannot be trusted or read: refuse every call.
    Broken(String),
}

impl Pin {
    #[must_use]
    pub fn system(&self) -> Option<&System> {
        match self {
            Self::Pinned(s) => Some(s),
            _ => None,
        }
    }

    /// Whether a hook may decide without the service: only without a pin.
    #[must_use]
    pub fn unpinned(&self) -> bool {
        matches!(self, Self::Unpinned)
    }
}

/// This process's pin, read once.
pub fn current() -> &'static Pin {
    static PIN: OnceLock<Pin> = OnceLock::new();
    PIN.get_or_init(|| {
        let path = system_path();
        match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => match std::env::var_os(OVERRIDE_ENV) {
                // A stand-in pin may belong to this user too; it gives no more than
                // the environment already could.
                Some(alt) => load(Path::new(&alt), &[0, rustix::process::geteuid().as_raw()]),
                None => Pin::Unpinned,
            },
            Err(e) => Pin::Broken(format!("{}: {e}", path.display())),
            Ok(_) => load(&path, &[0]),
        }
    })
}

/// Why `meta` (of `path`) could be replaced or changed by someone not in `owners`.
fn untrusted(path: &Path, meta: &std::fs::Metadata, owners: &[u32]) -> Option<String> {
    if !owners.contains(&meta.uid()) {
        return Some(format!("{} belongs to user {}", path.display(), meta.uid()));
    }
    // Group- or world-writable, unless a sticky directory (/tmp), where only an
    // entry's owner may rename or remove it.
    if meta.mode() & 0o022 != 0 && !(meta.is_dir() && meta.mode() & 0o1000 != 0) {
        return Some(format!(
            "{} has mode {:o}: others could change it",
            path.display(),
            meta.mode() & 0o7777
        ));
    }
    None
}

/// Reads the pin at `path`, owned by one of `owners`, along a path no one else
/// can change.
#[must_use]
pub fn load(path: &Path, owners: &[u32]) -> Pin {
    let broken = |why: String| Pin::Broken(format!("the system configuration is not trusted: {why}"));
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) => return broken(format!("{}: {e}", path.display())),
    };
    if !meta.file_type().is_file() {
        return broken(format!("{} is not a regular file", path.display()));
    }
    if meta.nlink() != 1 {
        return broken(format!("{} has {} links", path.display(), meta.nlink()));
    }
    if let Some(why) = untrusted(path, &meta, owners) {
        return broken(why);
    }
    let resolved = match path.canonicalize() {
        Ok(p) => p,
        Err(e) => return broken(format!("{}: {e}", path.display())),
    };
    let mut ancestor = resolved.parent();
    while let Some(dir) = ancestor {
        match std::fs::metadata(dir) {
            Ok(m) => {
                if let Some(why) = untrusted(dir, &m, owners) {
                    return broken(why);
                }
            }
            Err(e) => return broken(format!("{}: {e}", dir.display())),
        }
        ancestor = dir.parent();
    }
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) => return broken(format!("{}: {e}", path.display())),
    };
    match serde_json::from_str::<System>(&text) {
        Ok(s) if s.schema != SYSTEM_SCHEMA => broken(format!("unknown schema {}", s.schema)),
        Ok(s) if !s.state_dir.is_absolute() || !s.socket.is_absolute() || !s.executable.is_absolute() => {
            broken("state_dir, socket and executable must be absolute paths".into())
        }
        Ok(s) => Pin::Pinned(s),
        Err(e) => broken(format!("{}: {e}", path.display())),
    }
}

/// A signature over a package: the `ctx` executable an administrator distributes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageSignature {
    pub schema: String,
    pub kid: String,
    /// The version the signer gives the package; upgrades and rollbacks name it.
    pub version: String,
    /// `sha256:` of the package's bytes.
    pub sha256: String,
    pub signature: String,
}

impl PackageSignature {
    fn signing_digest(&self) -> Result<String, String> {
        let body = serde_json::json!({"kid": self.kid, "version": self.version, "sha256": self.sha256});
        contextos_contract::canonical::domain_digest(PACKAGE_SCHEMA, &body).map_err(|e| e.to_string())
    }

    /// Signs `bytes` as `version` with `seed`.
    pub fn sign(bytes: &[u8], version: &str, kid: &str, seed: &[u8; 32]) -> Result<Self, String> {
        valid_version(version)?;
        let mut s = Self {
            schema: PACKAGE_SCHEMA.into(),
            kid: kid.into(),
            version: version.into(),
            sha256: sha256(bytes),
            signature: String::new(),
        };
        let sig = SigningKey::from_bytes(seed).sign(s.signing_digest()?.as_bytes());
        s.signature = base64::engine::general_purpose::STANDARD.encode(sig.to_bytes());
        Ok(s)
    }

    /// Checks that `bytes` are the package this signature names, signed by a key in
    /// `trusted`.
    pub fn verify(&self, bytes: &[u8], trusted: &[TrustedKey]) -> Result<(), String> {
        if self.schema != PACKAGE_SCHEMA {
            return Err(format!("package signature: unknown schema {}", self.schema));
        }
        valid_version(&self.version)?;
        if sha256(bytes) != self.sha256 {
            return Err("package signature: the package's digest does not match".into());
        }
        let key = trusted
            .iter()
            .find(|k| k.kid == self.kid)
            .ok_or_else(|| format!("package signature: key {} is not trusted", self.kid))?;
        let b64 = base64::engine::general_purpose::STANDARD;
        let key: [u8; 32] = b64
            .decode(&key.public_key)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or("package signature: trusted key is not 32 bytes")?;
        let sig: [u8; 64] = b64
            .decode(&self.signature)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or("package signature: signature is not 64 bytes")?;
        VerifyingKey::from_bytes(&key)
            .map_err(|e| format!("package signature: {e}"))?
            .verify_strict(
                self.signing_digest()?.as_bytes(),
                &ed25519_dalek::Signature::from_bytes(&sig),
            )
            .map_err(|_| "package signature: signature does not verify".to_string())
    }
}

/// A version is a directory name: letters, digits, `.`, `-`, `+`, `_`.
pub fn valid_version(version: &str) -> Result<(), String> {
    let ok = !version.is_empty()
        && version.len() <= 64
        && !version.starts_with('.')
        && version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+' | '_'));
    if ok {
        Ok(())
    } else {
        Err(format!(
            "package version {version:?}: use letters, digits, '.', '-', '+' or '_'"
        ))
    }
}

#[must_use]
pub fn sha256(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    format!("sha256:{}", hex::encode(sha2::Sha256::digest(bytes)))
}

#[cfg(test)]
#[path = "system_tests.rs"]
mod tests;
