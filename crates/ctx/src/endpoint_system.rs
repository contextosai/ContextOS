//! `ctx endpoint system`: a managed endpoint, installed system-wide from a signed
//! package. The service runs as its own user from the service manager (systemd or
//! launchd), the pin ([`contextos_endpoint::system`]) fixes its state, socket and
//! user for every `ctx` process, and the agents' managed hooks name all three.
//!
//! Install, upgrade and rollback switch one link between versioned directories;
//! the state directory (policy, trust, ledger, journal) is never touched by an
//! upgrade or rollback and survives uninstall unless `--purge` is given.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use base64::Engine as _;
use contextos_endpoint::bundle::TrustedKey;
use contextos_endpoint::engine::now;
use contextos_endpoint::service::client;
use contextos_endpoint::service::wire::{Request, Verb};
use contextos_endpoint::store::read_json;
use contextos_endpoint::system::{PackageSignature, Pin, System, load, sha256};
use contextos_endpoint::system_files::{
    AGENTS_GROUP, InstallRecord, Layout, Platform, RECORD_SCHEMA, default_policy, hook_command, managed_settings, unit,
    without_ours,
};
use serde_json::{Value, json};

use crate::Failure;
use crate::endpoint_args::{SystemAction, Target};

#[path = "endpoint_system_check.rs"]
mod check;
#[path = "endpoint_system_os.rs"]
mod os;

fn usage(e: impl std::fmt::Display) -> Failure {
    Failure::Usage(e.to_string())
}

/// What each step did, for the report.
#[derive(Default)]
struct Steps(Vec<Value>);

impl Steps {
    fn done(&mut self, step: &str, detail: impl Into<Value>) {
        self.0
            .push(json!({"step": step, "status": "done", "detail": detail.into()}));
    }
    fn skipped(&mut self, step: &str, why: &str) {
        self.0.push(json!({"step": step, "status": "skipped", "detail": why}));
    }
}

fn layout(target: &Target) -> Layout {
    Layout::new(Platform::current(), &target.root)
}

/// The running system, not a staging directory.
fn live(target: &Target) -> bool {
    target.root == Path::new("/")
}

fn starts(target: &Target) -> bool {
    live(target) && !target.no_start
}

/// The users a staged pin may belong to: a staging directory is this user's.
fn pin_owners(target: &Target) -> Vec<u32> {
    if live(target) { vec![0] } else { vec![0, client::euid()] }
}

/// `KID=BASE64` → a trusted key.
fn parse_keys(list: &[String]) -> Result<Vec<TrustedKey>, Failure> {
    list.iter()
        .map(|item| {
            let (kid, key) = item
                .split_once('=')
                .ok_or_else(|| usage(format!("--package-key {item}: use KID=BASE64")))?;
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(key)
                .unwrap_or_default();
            if kid.is_empty() || bytes.len() != 32 {
                return Err(usage(format!(
                    "--package-key {item}: a kid and a 32-byte base64 Ed25519 key"
                )));
            }
            Ok(TrustedKey {
                kid: kid.into(),
                public_key: key.into(),
            })
        })
        .collect()
}

/// The package and its signature, verified under `keys`.
fn signed(package: &Path, signature: &Path, keys: &[TrustedKey]) -> Result<(Vec<u8>, PackageSignature), Failure> {
    let bytes = std::fs::read(package).map_err(|e| usage(format!("{}: {e}", package.display())))?;
    let sig: PackageSignature = read_json(signature)
        .map_err(usage)?
        .ok_or_else(|| usage(format!("{}: no signature", signature.display())))?;
    sig.verify(&bytes, keys)
        .map_err(|e| Failure::Rejected(json!({"installed": false, "error": e})))?;
    Ok((bytes, sig))
}

fn record(layout: &Layout) -> Result<Option<InstallRecord>, Failure> {
    read_json(&layout.at(&layout.record)).map_err(usage)
}

fn save_record(layout: &Layout, record: &InstallRecord) -> Result<(), Failure> {
    let text = serde_json::to_vec_pretty(record).map_err(usage)?;
    os::file(&layout.at(&layout.record), &text, 0o644, Some((0, 0))).map_err(usage)
}

fn pin(layout: &Layout, target: &Target) -> Result<System, Failure> {
    match load(&layout.at(&layout.pin), &pin_owners(target)) {
        Pin::Pinned(system) => Ok(system),
        Pin::Broken(why) => Err(usage(why)),
        Pin::Unpinned => Err(usage("not installed")),
    }
}

/// Puts `bytes` in the version's directory, read-only for everyone but root.
fn place(layout: &Layout, bytes: &[u8], sig: &PackageSignature) -> Result<(), Failure> {
    let dir = layout.at(&layout.version_dir(&sig.version));
    let exe = dir.join("ctx");
    if std::fs::read(&exe).is_ok_and(|existing| sha256(&existing) != sig.sha256) {
        return Err(usage(format!(
            "{} holds another build of version {}: remove it or sign this one with another version",
            exe.display(),
            sig.version
        )));
    }
    os::dir(&layout.at(&layout.versions), 0o755, Some((0, 0))).map_err(usage)?;
    os::dir(&dir, 0o755, Some((0, 0))).map_err(usage)?;
    os::file(&exe, bytes, 0o755, Some((0, 0))).map_err(usage)
}

fn switch(layout: &Layout, version: &str) -> Result<(), Failure> {
    os::link(&layout.at(&layout.current), &layout.version_dir(version)).map_err(usage)
}

/// Waits for the service to answer and report itself healthy.
fn healthy(system: &System, within: Duration) -> Result<Value, String> {
    let deadline = Instant::now() + within;
    let mut last = String::from("no answer");
    while Instant::now() < deadline {
        match client::call_service(
            &system.socket,
            system.service_uid,
            &Request::new(Verb::Health, Value::Null, now()),
            Duration::from_secs(2),
        ) {
            Ok(health) if health.get("healthy") == Some(&Value::Bool(true)) => return Ok(health),
            Ok(health) => last = format!("unhealthy: {health}"),
            Err(e) => last = e.to_string(),
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    Err(last)
}

pub(crate) fn command(action: SystemAction) -> Result<Value, Failure> {
    match action {
        SystemAction::Install {
            package,
            signature,
            package_keys,
            service_user,
            agent_users,
            policy,
            timeout,
            tower,
            token_env,
            service_uid,
            target,
        } => install(
            &Install {
                package,
                signature,
                package_keys,
                service_user,
                agent_users,
                policy,
                timeout,
                tower,
                token_env,
                service_uid,
            },
            &target,
        ),
        SystemAction::Upgrade {
            package,
            signature,
            target,
        } => upgrade(&package, &signature, &target),
        SystemAction::Rollback { target } => rollback(&target),
        SystemAction::Check { target } => check::check(&layout(&target), &target),
        SystemAction::Uninstall { purge, target } => uninstall(purge, &target),
        SystemAction::SignPackage {
            package,
            version,
            kid,
            seed_env,
        } => {
            let bytes = std::fs::read(&package).map_err(|e| usage(format!("{}: {e}", package.display())))?;
            let seed = crate::pack_sign::seed(&seed_env)?;
            let sig = PackageSignature::sign(&bytes, &version, &kid, &seed).map_err(usage)?;
            serde_json::to_value(sig).map_err(usage)
        }
    }
}

struct Install {
    package: PathBuf,
    signature: PathBuf,
    package_keys: Vec<String>,
    service_user: String,
    agent_users: Vec<String>,
    policy: Option<PathBuf>,
    timeout: u64,
    tower: Option<String>,
    token_env: String,
    service_uid: Option<u32>,
}

/// The uid of each agent user; numbers are taken as uids in a staged install.
fn agent_uids(users: &[String], live: bool) -> Result<Vec<u32>, Failure> {
    users
        .iter()
        .map(|u| {
            os::uid_of(u)
                .or_else(|| if live { None } else { u.parse().ok() })
                .ok_or_else(|| usage(format!("agent user {u} does not exist")))
        })
        .collect()
}

fn install(args: &Install, target: &Target) -> Result<Value, Failure> {
    let live = live(target);
    if live && !os::is_root() {
        return Err(usage(
            "installing a managed endpoint needs root (or --root to stage it)",
        ));
    }
    let layout = layout(target);
    if let Some(existing) = record(&layout)? {
        return Err(usage(format!(
            "version {} is installed: use `ctx endpoint system upgrade`, or uninstall first",
            existing.current
        )));
    }
    let mut steps = Steps::default();
    let keys = parse_keys(&args.package_keys)?;
    let (bytes, sig) = signed(&args.package, &args.signature, &keys)?;
    steps.done(
        "verify package",
        json!({"version": sig.version, "kid": sig.kid, "sha256": sig.sha256}),
    );

    // Users: the service's own, and the agents' group that may reach its socket.
    let agents = agent_uids(&args.agent_users, live)?;
    let (uid, gid) = if live {
        let (uid, created) = os::service_user(layout.platform, &args.service_user).map_err(usage)?;
        steps.done(
            "service user",
            json!({"user": args.service_user, "uid": uid, "created": created}),
        );
        let (gid, created) = os::agents_group(layout.platform, AGENTS_GROUP).map_err(usage)?;
        steps.done(
            "agents group",
            json!({"group": AGENTS_GROUP, "gid": gid, "created": created}),
        );
        for user in &args.agent_users {
            os::join_group(layout.platform, user, AGENTS_GROUP).map_err(usage)?;
        }
        steps.done("agent users", json!({"users": args.agent_users, "uids": agents}));
        (uid, gid)
    } else {
        steps.skipped("users and groups", "staged install");
        (
            args.service_uid.unwrap_or_else(client::euid),
            contextos_endpoint::system::egid(),
        )
    };
    if agents.contains(&uid) {
        return Err(usage("the service's user must not be one whose agents it governs"));
    }

    place(&layout, &bytes, &sig)?;
    switch(&layout, &sig.version)?;
    steps.done("executable", layout.executable().display().to_string());

    // The state: the service's own, kept as it is when it already exists.
    let state = layout.at(&layout.state_dir);
    if let Some(parent) = state.parent() {
        os::dir(parent, 0o755, Some((0, 0))).map_err(usage)?;
    }
    os::dir(&state, 0o700, Some((uid, 0))).map_err(usage)?;
    let has_policy = state.join("policy.toml").exists() || state.join("policy.bundle.json").exists();
    let wrote_default = match (&args.policy, has_policy) {
        (Some(_), true) => {
            return Err(usage(format!(
                "{} already holds a policy, kept from an earlier installation: install without --policy \
                 and replace it with `ctx endpoint policy install` as the service's user",
                layout.state_dir.display()
            )));
        }
        (Some(path), false) => {
            let text = std::fs::read_to_string(path).map_err(|e| usage(format!("{}: {e}", path.display())))?;
            contextos_endpoint::policy::Policy::parse(&text).map_err(usage)?;
            os::file(&state.join("policy.toml"), text.as_bytes(), 0o600, Some((uid, 0))).map_err(usage)?;
            steps.done("policy", path.display().to_string());
            false
        }
        (None, true) => {
            steps.done("policy", "kept the installed policy");
            false
        }
        (None, false) => {
            let text = default_policy(&agents, &[0]);
            os::file(&state.join("policy.toml"), text.as_bytes(), 0o600, Some((uid, 0))).map_err(usage)?;
            steps.done("policy", "wrote the default managed policy");
            true
        }
    };
    os::dir(&layout.at(&layout.socket_dir), 0o2750, Some((uid, gid))).map_err(usage)?;
    if let Some(dir) = layout.log.as_deref().and_then(Path::parent) {
        os::dir(&layout.at(dir), 0o750, Some((uid, 0))).map_err(usage)?;
    }

    // The pin, the service definition and the managed hooks.
    let system = layout.system(uid, &args.service_user, keys);
    let pin_text = serde_json::to_vec_pretty(&system).map_err(usage)?;
    os::file(&layout.at(&layout.pin), &pin_text, 0o644, Some((0, 0))).map_err(usage)?;
    steps.done("pin", layout.pin.display().to_string());
    os::file(
        &layout.at(&layout.unit),
        unit(&system, &layout).as_bytes(),
        0o644,
        Some((0, 0)),
    )
    .map_err(usage)?;
    steps.done("service definition", layout.unit.display().to_string());
    let settings_path = layout.at(&layout.managed_settings);
    let existing: Option<Value> = read_json(&settings_path).map_err(usage)?;
    let added_flag = existing.as_ref().and_then(|s| s.get("allowManagedHooksOnly")) != Some(&Value::Bool(true));
    let settings = managed_settings(existing, &system, args.timeout).map_err(usage)?;
    let text = serde_json::to_vec_pretty(&settings).map_err(usage)?;
    os::file(&settings_path, &text, 0o644, Some((0, 0))).map_err(usage)?;
    steps.done("managed hooks", json!({"file": layout.managed_settings, "command": hook_command(&system, contextos_endpoint::system_files::hook_wait(args.timeout))}));

    let mut digests = std::collections::BTreeMap::new();
    digests.insert(sig.version.clone(), sig.sha256.clone());
    save_record(
        &layout,
        &InstallRecord {
            schema: RECORD_SCHEMA.into(),
            current: sig.version.clone(),
            previous: None,
            digests,
            added_managed_hooks_only: added_flag,
            wrote_default_policy: wrote_default,
            installed_at: now(),
            updated_at: now(),
        },
    )?;

    if let Some(tower) = &args.tower {
        let enrolled = crate::endpoint_fleet::enroll(&state, tower, &args.token_env)?;
        give_state_to(&state, uid)?;
        steps.done("enroll", enrolled);
    }

    let service = if starts(target) {
        os::manage(&layout, os::Manage::Start).map_err(usage)?;
        match healthy(&system, Duration::from_secs(20)) {
            Ok(h) => json!({"running": true, "healthy": true, "state": h.get("state")}),
            Err(why) => {
                return Err(Failure::Rejected(
                    json!({"installed": sig.version, "steps": steps.0, "service": {"healthy": false, "error": why}}),
                ));
            }
        }
    } else {
        json!({"running": false, "reason": if live { "--no-start" } else { "staged install" }})
    };
    Ok(
        json!({"installed": sig.version, "platform": layout.platform, "root": target.root,
        "steps": steps.0, "service": service,
        "kept": "the service's user and the agents' group are kept by uninstall"}),
    )
}

/// Files enrollment wrote as root become the service's.
fn give_state_to(state: &Path, uid: u32) -> Result<(), Failure> {
    if !os::is_root() {
        return Ok(());
    }
    for entry in std::fs::read_dir(state).map_err(usage)?.flatten() {
        std::os::unix::fs::lchown(entry.path(), Some(uid), Some(0)).map_err(usage)?;
    }
    Ok(())
}

/// Restarts the service on the current link and waits for it; `Err` when it does
/// not come up healthy.
fn restart(layout: &Layout, system: &System, target: &Target) -> Result<Value, String> {
    if !starts(target) {
        return Ok(json!({"restarted": false}));
    }
    os::manage(layout, os::Manage::Restart)?;
    healthy(system, Duration::from_secs(20)).map(|_| json!({"restarted": true, "healthy": true}))
}

fn upgrade(package: &Path, signature: &Path, target: &Target) -> Result<Value, Failure> {
    if live(target) && !os::is_root() {
        return Err(usage("upgrading a managed endpoint needs root"));
    }
    let layout = layout(target);
    let mut record = record(&layout)?.ok_or_else(|| usage("not installed"))?;
    let system = pin(&layout, target)?;
    // Only the keys pinned at install: an upgrade cannot bring its own.
    let (bytes, sig) = signed(package, signature, &system.package_keys)?;
    if sig.version == record.current {
        return Err(usage(format!("version {} is already current", sig.version)));
    }
    place(&layout, &bytes, &sig)?;
    let old = record.current.clone();
    switch(&layout, &sig.version)?;
    if let Err(why) = restart(&layout, &system, target) {
        switch(&layout, &old)?;
        let back = restart(&layout, &system, target);
        return Err(Failure::Rejected(
            json!({"upgraded": false, "error": why, "rolled_back_to": old,
            "after_rollback": back.unwrap_or_else(|e| json!({"healthy": false, "error": e}))}),
        ));
    }
    record.digests.insert(sig.version.clone(), sig.sha256.clone());
    record.previous = Some(old.clone());
    record.current.clone_from(&sig.version);
    record.updated_at = now();
    // Keep the current and previous versions only.
    let keep = [record.current.clone(), old.clone()];
    let pruned: Vec<String> = record.digests.keys().filter(|v| !keep.contains(v)).cloned().collect();
    for v in &pruned {
        os::remove(&layout.at(&layout.version_dir(v))).map_err(usage)?;
        record.digests.remove(v);
    }
    save_record(&layout, &record)?;
    Ok(
        json!({"upgraded": true, "from": old, "to": sig.version, "removed": pruned,
        "preserved": "policy, trust, ledger and journal in the state directory are unchanged"}),
    )
}

fn rollback(target: &Target) -> Result<Value, Failure> {
    if live(target) && !os::is_root() {
        return Err(usage("rolling back a managed endpoint needs root"));
    }
    let layout = layout(target);
    let mut record = record(&layout)?.ok_or_else(|| usage("not installed"))?;
    let system = pin(&layout, target)?;
    let previous = record
        .previous
        .clone()
        .ok_or_else(|| usage("no previous version to roll back to"))?;
    let exe = layout.at(&layout.version_dir(&previous)).join("ctx");
    let bytes = std::fs::read(&exe).map_err(|e| usage(format!("{}: {e}", exe.display())))?;
    if record.digests.get(&previous) != Some(&sha256(&bytes)) {
        return Err(usage(format!("{} changed since it was installed", exe.display())));
    }
    let current = record.current.clone();
    switch(&layout, &previous)?;
    if let Err(why) = restart(&layout, &system, target) {
        switch(&layout, &current)?;
        let _ = restart(&layout, &system, target);
        return Err(Failure::Rejected(
            json!({"rolled_back": false, "error": why, "current": current}),
        ));
    }
    record.previous = Some(current.clone());
    record.current.clone_from(&previous);
    record.updated_at = now();
    save_record(&layout, &record)?;
    Ok(json!({"rolled_back": true, "from": current, "to": previous}))
}

fn uninstall(purge: bool, target: &Target) -> Result<Value, Failure> {
    if live(target) && !os::is_root() {
        return Err(usage("removing a managed endpoint needs root"));
    }
    let layout = layout(target);
    let record = record(&layout)?;
    if record.is_none() && !layout.at(&layout.pin).exists() {
        return Err(usage("not installed"));
    }
    let mut steps = Steps::default();
    if starts(target) {
        match os::manage(&layout, os::Manage::Stop) {
            Ok(()) => steps.done("service", "stopped and disabled"),
            Err(e) => steps.done("service", format!("not stopped: {e}")),
        }
    } else {
        steps.skipped("service", "not stopped (--no-start or staged)");
    }
    os::remove(&layout.at(&layout.unit)).map_err(usage)?;
    steps.done("service definition", "removed");
    let settings_path = layout.at(&layout.managed_settings);
    if let Some(settings) = read_json::<Value>(&settings_path).map_err(usage)? {
        let added = record.as_ref().is_some_and(|r| r.added_managed_hooks_only);
        let left = without_ours(settings, added);
        if left == json!({}) {
            os::remove(&settings_path).map_err(usage)?;
        } else {
            let text = serde_json::to_vec_pretty(&left).map_err(usage)?;
            os::file(&settings_path, &text, 0o644, Some((0, 0))).map_err(usage)?;
        }
        steps.done("managed hooks", "removed ours; other managed settings kept");
    }
    for path in [
        &layout.pin,
        &layout.record,
        &layout.current,
        &layout.versions,
        &layout.socket_dir,
    ] {
        os::remove(&layout.at(path)).map_err(usage)?;
    }
    steps.done("pin, versions and socket directory", "removed");
    if purge {
        os::remove(&layout.at(&layout.state_dir)).map_err(usage)?;
        steps.done("state", "purged");
    } else {
        steps.skipped(
            "state",
            "kept: policy, trust, ledger and journal survive for a reinstall (--purge removes them)",
        );
    }
    Ok(json!({"uninstalled": true, "steps": steps.0,
        "kept": "the service's user and the agents' group (remove them with your platform's tools)"}))
}
