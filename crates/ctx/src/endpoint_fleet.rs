//! `ctx endpoint enroll` and `ctx endpoint report`: this device in Tower's fleet
//! (see `contextos_endpoint::fleet`).
//!
//! Enrollment generates the device key, registers it with an operator's token, and,
//! when the trust file is still empty, adopts the policy keys Tower names. A trust
//! file provisioned beforehand (by MDM, say) is never changed by Tower. Reports are
//! meant to run on a schedule (launchd, systemd timer, cron); each one installs the
//! assigned bundle when it verifies under the trust file.

use std::path::Path;
use std::time::Duration;

use contextos_endpoint::coverage::Status;
use contextos_endpoint::drift::{self, RepairReport};
use contextos_endpoint::engine::{Endpoint, PolicySource, Trust, now};
use contextos_endpoint::fleet::{
    self, Answer, Device, DeviceKey, ENROLL_SCHEMA, Enrollment, IntegrationReport, PolicyReport, REPORT_SCHEMA, Report,
};
use contextos_endpoint::store::{Store, read_json, write_json};
use serde_json::{Value, json};

use crate::Failure;
use crate::endpoint::{install_bundle, policy_state};

const TIMEOUT: Duration = Duration::from_secs(20);

fn tower_url(text: &str) -> Result<String, Failure> {
    let url = text.trim_end_matches('/');
    let local = ["http://localhost", "http://127.0.0.1", "http://[::1]"]
        .iter()
        .any(|p| url == *p || url.starts_with(&format!("{p}:")) || url.starts_with(&format!("{p}/")));
    if url.starts_with("https://") || local {
        Ok(url.to_owned())
    } else {
        Err(Failure::Usage(
            "--tower must be an https:// URL (http:// only to localhost)".into(),
        ))
    }
}

fn hostname() -> String {
    std::process::Command::new("hostname")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".into())
}

fn answer(value: Value) -> Result<Answer, Failure> {
    serde_json::from_value(value).map_err(|e| Failure::Usage(format!("tower answer: {e}")))
}

/// Adopts Tower's keys into an empty trust file, then installs an assigned bundle.
fn apply(dir: &Path, answer: &Answer) -> Result<Value, Failure> {
    let path = dir.join("trust.json");
    let mut trust: Trust = read_json(&path).map_err(Failure::Usage)?.unwrap_or_default();
    let adopted = trust.keys.is_empty() && !answer.policy_keys.is_empty();
    if adopted {
        trust.keys.clone_from(&answer.policy_keys);
        write_json(&path, &trust).map_err(Failure::Usage)?;
    }
    let installed = match &answer.policy {
        None => Value::Null,
        // A bundle that does not verify is reported, and the policy in force stays.
        Some(bundle) => install_bundle(dir, bundle).unwrap_or_else(|f| match f {
            Failure::Rejected(v) => v,
            Failure::Usage(e) => json!({"installed": false, "error": e}),
        }),
    };
    Ok(json!({"trust_adopted": adopted, "policy": installed}))
}

pub(crate) fn enroll(dir: &Path, tower: &str, token_env: &str) -> Result<Value, Failure> {
    let tower = tower_url(tower)?;
    let token = std::env::var(token_env).map_err(|_| Failure::Usage(format!("{token_env} is not set")))?;
    if fleet::load_device(dir).map_err(Failure::Usage)?.is_some() {
        return Err(Failure::Usage(
            "this device is already enrolled; remove device.json from the state directory to enroll again".into(),
        ));
    }
    let key = DeviceKey::generate().map_err(Failure::Usage)?;
    let body = Enrollment {
        token,
        public_key: key.public_key(),
        hostname: hostname(),
        user: std::env::var("USER")
            .or_else(|_| std::env::var("USERNAME"))
            .ok()
            .filter(|u| !u.is_empty()),
        os: std::env::consts::OS.into(),
        version: env!("CARGO_PKG_VERSION").into(),
        sent_at: now(),
    };
    let signed = key.sign(ENROLL_SCHEMA, body).map_err(Failure::Usage)?;
    let value = serde_json::to_value(&signed).unwrap_or(Value::Null);
    let reply = fleet::post(&format!("{tower}/api/endpoints/enroll"), &value, TIMEOUT).map_err(Failure::Usage)?;
    let answer = answer(reply)?;
    let device = Device {
        device_id: key.device_id(),
        tower,
        key: key.seed_hex(),
        sequence: 0,
    };
    std::fs::create_dir_all(dir).map_err(|e| Failure::Usage(e.to_string()))?;
    fleet::save_device(dir, &device).map_err(Failure::Usage)?;
    let applied = apply(dir, &answer)?;
    Ok(json!({"enrolled": true, "device_id": device.device_id, "tower": device.tower, "applied": applied}))
}

fn policy_report(endpoint: &Endpoint, now: u64) -> PolicyReport {
    let (bundle_digest, valid_until, error) = match &endpoint.source {
        PolicySource::Signed {
            bundle_digest,
            valid_until,
            ..
        } => (Some(bundle_digest.clone()), Some(*valid_until), None),
        PolicySource::Invalid { reason } => (None, None, Some(reason.clone())),
        _ => (None, None, None),
    };
    PolicyReport {
        state: policy_state(&endpoint.source, now).into(),
        mode: endpoint.policy.mode,
        policy_digest: endpoint.policy.digest(),
        bundle_digest,
        valid_until,
        error,
    }
}

/// The integrations as they stand, after reinstalling any user-scope hooks that
/// disappeared since the last report when the policy asks for it.
fn repair_drift(
    dir: &Path,
    endpoint: &Endpoint,
    service: &Value,
) -> (Vec<contextos_endpoint::coverage::Integration>, Vec<RepairReport>) {
    let assess = || crate::endpoint_posture::integrations(None, endpoint, service);
    let integrations = assess();
    if !endpoint.policy.fleet.repair_hooks {
        return (integrations, Vec::new());
    }
    let previous = drift::load(dir);
    let reports = as_reports(&integrations);
    let lost = drift::lost(&previous, &reports);
    if lost.is_empty() {
        return (integrations, Vec::new());
    }
    let exe = std::env::current_exe().unwrap_or_else(|_| "ctx".into());
    for agent in &lost {
        // The same command a developer runs: user scope, this user's files only.
        let _ = std::process::Command::new(&exe)
            .args(["endpoint", "install", agent])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
    let integrations = assess();
    let after = as_reports(&integrations);
    let repairs = lost
        .into_iter()
        .map(|agent| RepairReport {
            from: previous[&agent],
            to: after
                .iter()
                .find(|i| i.agent == agent)
                .map_or(Status::NotInstalled, |i| i.status),
            agent,
        })
        .collect();
    (integrations, repairs)
}

fn as_reports(integrations: &[contextos_endpoint::coverage::Integration]) -> Vec<IntegrationReport> {
    integrations
        .iter()
        .map(|i| IntegrationReport {
            agent: i.agent.clone(),
            status: i.status,
        })
        .collect()
}

pub(crate) fn report(store: &Store, endpoint: &Endpoint) -> Result<Value, Failure> {
    let dir = &store.dir;
    let mut device = fleet::load_device(dir)
        .map_err(Failure::Usage)?
        .ok_or_else(|| Failure::Usage("not enrolled: run ctx endpoint enroll first".into()))?;
    let key = DeviceKey::from_hex(&device.key).map_err(Failure::Usage)?;
    let now = now();
    // The sequence is saved before sending, so a crash never reuses it.
    device.sequence += 1;
    fleet::save_device(dir, &device).map_err(Failure::Usage)?;
    let service = crate::endpoint_service::status(&endpoint.policy);
    let (integrations, repairs) = repair_drift(dir, endpoint, &service);
    let guarantees = crate::endpoint_posture::guarantees(endpoint, &integrations, &service, now);
    let health = crate::endpoint_posture::health(endpoint, &integrations, &service, now);
    let codex_home = (endpoint.machine.env)("CODEX_HOME").map(std::path::PathBuf::from);
    let (plugins, skills) = endpoint.machine.home.as_deref().map_or_else(Default::default, |home| {
        contextos_endpoint::inventory_extensions::extensions(home, codex_home.clone())
    });
    let body = Report {
        device_id: device.device_id.clone(),
        sequence: device.sequence,
        sent_at: now,
        version: env!("CARGO_PKG_VERSION").into(),
        policy: policy_report(endpoint, now),
        integrations: integrations
            .into_iter()
            .map(|i| IntegrationReport {
                agent: i.agent,
                status: i.status,
            })
            .collect(),
        holds: store.holds().len() as u64,
        authorizations: store.authorizations().iter().filter(|a| a.expires_at > now).count() as u64,
        profile: guarantees.profile,
        degraded: guarantees.degraded,
        unverified: guarantees.unverified,
        health_failed: health.failed,
        repairs,
        mcp_servers: endpoint.machine.home.as_deref().map_or_else(Vec::new, |home| {
            contextos_endpoint::inventory::mcp_servers(home, codex_home, &contextos_endpoint::mcp::pins(dir))
        }),
        resources: contextos_endpoint::resources::collect(dir, now),
        paused: contextos_endpoint::pause::active(dir, &endpoint.policy, &endpoint.source, now)
            .map(contextos_endpoint::pause::Pause::reported),
        plugins,
        skills,
    };
    let summary = json!({"sequence": body.sequence, "policy": body.policy, "integrations": body.integrations,
        "profile": body.profile, "degraded": body.degraded, "unverified": body.unverified,
        "health_failed": body.health_failed, "repairs": body.repairs, "mcp_servers": body.mcp_servers.len(),
        "resources": body.resources,
        "paused": body.paused,
        "plugins": body.plugins.len(), "skills": body.skills.len()});
    // Best effort: the next report compares against what this one saw.
    let _ = drift::save(dir, &body.integrations);
    let signed = key.sign(REPORT_SCHEMA, body).map_err(Failure::Usage)?;
    let value = serde_json::to_value(&signed).unwrap_or(Value::Null);
    let sent = fleet::post(&format!("{}/api/endpoints/report", device.tower), &value, TIMEOUT);
    // Best effort: where this user cannot write the state, `connectivity` says so.
    let _ = contextos_endpoint::health::record_report(
        dir,
        contextos_endpoint::engine::now(),
        sent.as_ref().map(|_| ()).map_err(Clone::clone),
    );
    let reply = sent.map_err(Failure::Usage)?;
    let applied = apply(dir, &answer(reply)?)?;
    let activity = crate::endpoint_activity::push(dir, &device, &key, endpoint.policy.telemetry.activity, TIMEOUT);
    Ok(json!({"reported": summary, "applied": applied, "activity": activity}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_travel_only_over_https_or_to_localhost() {
        assert!(tower_url("https://tower.example.com/").is_ok());
        assert!(tower_url("http://127.0.0.1:8080").is_ok());
        assert!(tower_url("http://localhost").is_ok());
        assert!(tower_url("http://tower.example.com").is_err());
        assert!(tower_url("http://localhost.example.com").is_err());
    }
}
