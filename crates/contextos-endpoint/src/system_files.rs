//! What `ctx endpoint system install` puts where, and the files it writes: the
//! service definition (systemd or launchd), the pinned hook command, the default
//! managed policy and the install record. Pure: nothing here touches the system.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::system::System;

pub const RECORD_SCHEMA: &str = "contextos.endpoint.install.v1";
pub const SERVICE_NAME: &str = "contextos-endpoint";
pub const LAUNCHD_LABEL: &str = "com.contextos.endpoint";
pub const AGENTS_GROUP: &str = "contextos-agents";

/// The operating system an installation is laid out for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
    Linux,
    Macos,
}

impl Platform {
    #[must_use]
    pub fn current() -> Self {
        if cfg!(target_os = "macos") {
            Self::Macos
        } else {
            Self::Linux
        }
    }
}

/// Where everything goes, as seen by the running system (`/` as root). `root`
/// prefixes every path for a staged install into a directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    pub platform: Platform,
    pub root: PathBuf,
    /// The pin ([`crate::system`]).
    pub pin: PathBuf,
    /// Which versions are installed, which is current and what install changed.
    pub record: PathBuf,
    pub state_dir: PathBuf,
    /// The socket's directory: the service's, readable by the agents' group.
    pub socket_dir: PathBuf,
    /// One directory per installed version, each holding `ctx`.
    pub versions: PathBuf,
    /// A link to the current version's directory.
    pub current: PathBuf,
    /// The systemd unit or launchd property list.
    pub unit: PathBuf,
    /// Claude Code's managed settings.
    pub managed_settings: PathBuf,
    /// The service's log (launchd; systemd logs to the journal).
    pub log: Option<PathBuf>,
}

impl Layout {
    #[must_use]
    pub fn new(platform: Platform, root: &Path) -> Self {
        let p = PathBuf::from;
        let (pin, record, state, socket_dir, versions, current, unit, settings, log) = match platform {
            Platform::Linux => (
                p("/etc/contextos/endpoint.json"),
                p("/etc/contextos/installed.json"),
                p("/var/lib/contextos/endpoint"),
                p("/run/contextos"),
                p("/usr/local/libexec/contextos/versions"),
                p("/usr/local/libexec/contextos/current"),
                p("/etc/systemd/system/contextos-endpoint.service"),
                p("/etc/claude-code/managed-settings.json"),
                None,
            ),
            Platform::Macos => {
                let base = Path::new("/Library/Application Support/ContextOS");
                (
                    base.join("endpoint.json"),
                    base.join("installed.json"),
                    base.join("endpoint"),
                    base.join("run"),
                    base.join("versions"),
                    base.join("current"),
                    p("/Library/LaunchDaemons/com.contextos.endpoint.plist"),
                    p("/Library/Application Support/ClaudeCode/managed-settings.json"),
                    Some(p("/Library/Logs/ContextOS/endpoint.log")),
                )
            }
        };
        Self {
            platform,
            root: root.to_path_buf(),
            pin,
            record,
            state_dir: state,
            socket_dir,
            versions,
            current,
            unit,
            managed_settings: settings,
            log,
        }
    }

    /// `path` (as the running system sees it) inside the staging root.
    #[must_use]
    pub fn at(&self, path: &Path) -> PathBuf {
        if self.root == Path::new("/") {
            return path.to_path_buf();
        }
        self.root.join(path.strip_prefix("/").unwrap_or(path))
    }

    #[must_use]
    pub fn socket(&self) -> PathBuf {
        self.socket_dir.join("endpointd.sock")
    }

    #[must_use]
    pub fn executable(&self) -> PathBuf {
        self.current.join("ctx")
    }

    #[must_use]
    pub fn version_dir(&self, version: &str) -> PathBuf {
        self.versions.join(version)
    }

    /// The pin for a service running as `uid`.
    #[must_use]
    pub fn system(&self, uid: u32, user: &str, keys: Vec<crate::bundle::TrustedKey>) -> System {
        System {
            schema: crate::system::SYSTEM_SCHEMA.into(),
            state_dir: self.state_dir.clone(),
            socket: self.socket(),
            service_uid: uid,
            service_user: user.into(),
            executable: self.executable(),
            package_keys: keys,
        }
    }
}

/// The hook command for managed settings: the state, socket and service user are
/// given inline, so the agent's environment cannot point the hook elsewhere even
/// before the pin is read.
#[must_use]
pub fn hook_command(system: &System, wait_secs: u64) -> String {
    let q = |p: &Path| crate::observe::shell_quote(&p.to_string_lossy());
    format!(
        "CONTEXTOS_ENDPOINT_HOME={} CONTEXTOS_ENDPOINT_SOCKET={} CONTEXTOS_ENDPOINT_SERVICE_UID={} {} endpoint hook claude-code --wait {wait_secs}",
        q(&system.state_dir),
        q(&system.socket),
        system.service_uid,
        q(&system.executable),
    )
}

/// How long the hook waits for the service, below the agent's own `timeout`, so its
/// refusal is the answer that counts.
#[must_use]
pub fn hook_wait(timeout_secs: u64) -> u64 {
    timeout_secs.saturating_sub(timeout_secs / 4 + 2).max(1)
}

/// `existing` managed settings with the integration's hooks, pinned, and every
/// other setting kept.
pub fn managed_settings(existing: Option<Value>, system: &System, timeout_secs: u64) -> Result<Value, String> {
    let mut settings = existing.unwrap_or_else(|| serde_json::json!({}));
    crate::hook::install_into(
        &mut settings,
        &hook_command(system, hook_wait(timeout_secs)),
        timeout_secs,
    )?;
    settings["allowManagedHooksOnly"] = Value::Bool(true);
    Ok(settings)
}

/// `settings` with the integration's hooks removed and every other setting kept;
/// `allowManagedHooksOnly` is removed only when install added it.
#[must_use]
pub fn without_ours(mut settings: Value, added_managed_only: bool) -> Value {
    if let Some(hooks) = settings.get_mut("hooks").and_then(Value::as_object_mut) {
        crate::hook::remove_ours(hooks);
        if hooks.is_empty() {
            settings.as_object_mut().map(|o| o.remove("hooks"));
        }
    }
    if added_managed_only {
        settings.as_object_mut().map(|o| o.remove("allowManagedHooksOnly"));
    }
    settings
}

/// The policy a new managed installation starts with, when none is given.
#[must_use]
pub fn default_policy(agent_uids: &[u32], admin_uids: &[u32]) -> String {
    let list = |uids: &[u32]| uids.iter().map(u32::to_string).collect::<Vec<_>>().join(", ");
    format!(
        "# Written by `ctx endpoint system install`. Replace it with your organization's\n\
         # policy, or install a signed bundle.\n\
         profile = \"managed\"\nmode = \"enforce\"\n\n[service]\nsocket_mode = \"0660\"\n\
         agent_uids = [{}]\nadmin_uids = [{}]\n",
        list(agent_uids),
        list(admin_uids)
    )
}

/// A systemd unit running the service as `system`'s user.
#[must_use]
pub fn systemd_unit(system: &System, layout: &Layout) -> String {
    let user = if system.service_user.is_empty() {
        system.service_uid.to_string()
    } else {
        system.service_user.clone()
    };
    format!(
        "# Written by `ctx endpoint system install`; `ctx endpoint system uninstall` removes it.\n\
         [Unit]\nDescription=ContextOS endpoint service\nAfter=local-fs.target\n\n\
         [Service]\nType=simple\nUser={user}\nGroup={AGENTS_GROUP}\n\
         Environment=CONTEXTOS_ENDPOINT_HOME={state}\nEnvironment=CONTEXTOS_ENDPOINT_SOCKET={socket}\n\
         ExecStart={exe} endpoint serve\nRestart=on-failure\nRestartSec=2\n\
         RuntimeDirectory={rundir}\nRuntimeDirectoryMode=2750\nRuntimeDirectoryPreserve=no\n\
         UMask=0077\nNoNewPrivileges=yes\nProtectSystem=strict\nReadWritePaths={state}\n\
         ProtectHome=read-only\nPrivateTmp=yes\n\n[Install]\nWantedBy=multi-user.target\n",
        state = system.state_dir.display(),
        socket = system.socket.display(),
        exe = system.executable.display(),
        rundir = layout
            .socket_dir
            .file_name()
            .map_or_else(|| "contextos".into(), |n| n.to_string_lossy()),
    )
}

fn xml(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// A launchd daemon running the service as `system`'s user.
#[must_use]
pub fn launchd_plist(system: &System, layout: &Layout) -> String {
    let log = layout.log.clone().unwrap_or_else(|| PathBuf::from("/dev/null"));
    let user = if system.service_user.is_empty() {
        system.service_uid.to_string()
    } else {
        system.service_user.clone()
    };
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{LAUNCHD_LABEL}</string>
  <key>ProgramArguments</key>
  <array><string>{exe}</string><string>endpoint</string><string>serve</string></array>
  <key>UserName</key><string>{user}</string>
  <key>GroupName</key><string>{AGENTS_GROUP}</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>CONTEXTOS_ENDPOINT_HOME</key><string>{state}</string>
    <key>CONTEXTOS_ENDPOINT_SOCKET</key><string>{socket}</string>
  </dict>
  <key>Umask</key><integer>63</integer>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
  <key>StandardErrorPath</key><string>{log}</string>
</dict>
</plist>
"#,
        exe = xml(&system.executable.to_string_lossy()),
        user = xml(&user),
        state = xml(&system.state_dir.to_string_lossy()),
        socket = xml(&system.socket.to_string_lossy()),
        log = xml(&log.to_string_lossy()),
    )
}

/// The service definition for the layout's platform.
#[must_use]
pub fn unit(system: &System, layout: &Layout) -> String {
    match layout.platform {
        Platform::Linux => systemd_unit(system, layout),
        Platform::Macos => launchd_plist(system, layout),
    }
}

/// What install did, so upgrade, rollback and uninstall undo only that.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct InstallRecord {
    pub schema: String,
    pub current: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<String>,
    /// `sha256:` of each installed version's `ctx`, as its signature named it.
    #[serde(default)]
    pub digests: std::collections::BTreeMap<String, String>,
    /// Install set `allowManagedHooksOnly` (it was not set before).
    #[serde(default)]
    pub added_managed_hooks_only: bool,
    /// Install wrote the default policy (none existed).
    #[serde(default)]
    pub wrote_default_policy: bool,
    pub installed_at: u64,
    #[serde(default)]
    pub updated_at: u64,
}

#[cfg(test)]
#[path = "system_files_tests.rs"]
mod tests;
