//! `ctx endpoint system check`: whether the installation is what install left.

use std::os::unix::fs::MetadataExt;
use std::time::Duration;

use contextos_endpoint::store::read_json;
use contextos_endpoint::system::sha256;
use contextos_endpoint::system_files::{Layout, hook_command, unit};
use serde_json::{Value, json};

use super::{healthy, live, pin, pin_owners, record, starts};
use crate::Failure;
use crate::endpoint_args::Target;

struct Checks(Vec<Value>);

impl Checks {
    fn add(&mut self, name: &str, result: Result<String, String>) {
        self.0.push(match result {
            Ok(detail) => json!({"check": name, "status": "ok", "detail": detail}),
            Err(detail) => json!({"check": name, "status": "failed", "detail": detail}),
        });
    }
    fn skip(&mut self, name: &str, why: &str) {
        self.0.push(json!({"check": name, "status": "skipped", "detail": why}));
    }
    fn failed(&self) -> Vec<&str> {
        self.0
            .iter()
            .filter(|c| c["status"] == "failed")
            .filter_map(|c| c["check"].as_str())
            .collect()
    }
}

pub(super) fn check(layout: &Layout, target: &Target) -> Result<Value, Failure> {
    let mut checks = Checks(Vec::new());
    let system = match pin(layout, target) {
        Ok(system) => {
            checks.add("pin", Ok(layout.pin.display().to_string()));
            system
        }
        Err(Failure::Usage(why)) => {
            checks.add("pin", Err(why));
            return Err(Failure::Rejected(json!({"healthy": false, "checks": checks.0})));
        }
        Err(other) => return Err(other),
    };
    let record = match record(layout) {
        Ok(Some(r)) => r,
        Ok(None) => {
            checks.add("install record", Err("missing".into()));
            return Err(Failure::Rejected(json!({"healthy": false, "checks": checks.0})));
        }
        Err(Failure::Usage(why)) => {
            checks.add("install record", Err(why));
            return Err(Failure::Rejected(json!({"healthy": false, "checks": checks.0})));
        }
        Err(other) => return Err(other),
    };

    // The executable the hooks and the service run: the signed bytes, writable by
    // root only, reached through the link install made.
    let link = std::fs::read_link(layout.at(&layout.current));
    checks.add(
        "current version",
        match link {
            Ok(to) if to == layout.version_dir(&record.current) => Ok(record.current.clone()),
            Ok(to) => Err(format!("{} points at {}", layout.current.display(), to.display())),
            Err(e) => Err(format!("{}: {e}", layout.current.display())),
        },
    );
    let exe = layout.at(&layout.version_dir(&record.current)).join("ctx");
    checks.add(
        "executable",
        match (std::fs::symlink_metadata(&exe), std::fs::read(&exe)) {
            (Ok(m), _) if !pin_owners(target).contains(&m.uid()) => {
                Err(format!("{} belongs to user {}", exe.display(), m.uid()))
            }
            (Ok(m), _) if m.mode() & 0o022 != 0 => Err(format!("{} can be changed by others", exe.display())),
            (Ok(_), Ok(bytes)) if record.digests.get(&record.current) == Some(&sha256(&bytes)) => {
                Ok(format!("{} matches its signed digest", exe.display()))
            }
            (Ok(_), Ok(_)) => Err(format!("{} changed since it was installed", exe.display())),
            (Err(e), _) | (_, Err(e)) => Err(format!("{}: {e}", exe.display())),
        },
    );

    checks.add(
        "service definition",
        match std::fs::read_to_string(layout.at(&layout.unit)) {
            Ok(text) if text == unit(&system, layout) => Ok(layout.unit.display().to_string()),
            Ok(_) => Err(format!("{} was changed after install", layout.unit.display())),
            Err(e) => Err(format!("{}: {e}", layout.unit.display())),
        },
    );

    // The managed hooks name the pinned state, socket and user, and only managed
    // hooks run.
    let full = hook_command(&system, 0);
    let prefix = full.strip_suffix('0').unwrap_or(&full);
    checks.add(
        "managed hooks",
        match read_json::<Value>(&layout.at(&layout.managed_settings)) {
            Ok(Some(settings)) => {
                let pinned = settings["hooks"]["PreToolUse"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|g| g["hooks"].as_array())
                    .flatten()
                    .filter(|h| contextos_endpoint::hook::is_ours(h))
                    .all(|h| h["command"].as_str().is_some_and(|c| c.starts_with(prefix)));
                let present = settings["hooks"]["PreToolUse"]
                    .to_string()
                    .contains("endpoint hook claude-code");
                if !present {
                    Err("no ContextOS hook in the managed settings".into())
                } else if !pinned {
                    Err("a ContextOS hook does not pin the state, socket and service user".into())
                } else if settings["allowManagedHooksOnly"] != Value::Bool(true) {
                    Err("allowManagedHooksOnly is not set: user hooks also run".into())
                } else {
                    Ok(layout.managed_settings.display().to_string())
                }
            }
            Ok(None) => Err(format!("{} is missing", layout.managed_settings.display())),
            Err(e) => Err(e),
        },
    );

    if live(target) {
        checks.add(
            "state protection",
            contextos_endpoint::service::state::unprotected(&system.state_dir, system.service_uid)
                .map(|()| system.state_dir.display().to_string()),
        );
    } else {
        checks.skip("state protection", "staged install");
    }
    if starts(target) {
        checks.add(
            "service",
            healthy(&system, Duration::from_secs(5)).map(|_| "running and healthy".to_string()),
        );
    } else {
        checks.skip("service", "not asked (--no-start or staged)");
    }

    let failed = checks.failed().into_iter().map(String::from).collect::<Vec<_>>();
    let report = json!({"healthy": failed.is_empty(), "version": record.current, "previous": record.previous,
        "failed": failed, "checks": checks.0});
    if failed.is_empty() {
        Ok(report)
    } else {
        Err(Failure::Rejected(report))
    }
}
