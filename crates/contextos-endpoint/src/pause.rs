//! Pausing protection: a developer stops enforcement for a while, if the
//! organization allows it.
//!
//! ```toml
//! [pause]
//! allowed = true      # off by default
//! max_minutes = 60    # the longest one pause may last (at most 1440)
//! ```
//!
//! `ctx endpoint pause --minutes 30 --reason "…"` (through the endpoint service when
//! it runs) writes `pause.json` in the state directory; `ctx endpoint resume` removes
//! it. While a pause is in force the endpoint runs its policy in `shadow` mode: every
//! decision is still made and journaled, nothing is enforced. A pause has no effect
//! when the policy does not allow one, when it would last longer than the policy's
//! maximum, or while Tower has suspended coding agents on the device or the policy
//! is invalid. Each report tells Tower about a pause in force, so the fleet sees who
//! paused, until when and why.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::engine::PolicySource;
use crate::policy::{Mode, Policy};

const FILE: &str = "pause.json";
const MAX_MINUTES: u32 = 24 * 60;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PauseConfig {
    #[serde(default)]
    pub allowed: bool,
    #[serde(default = "sixty")]
    pub max_minutes: u32,
}

fn sixty() -> u32 {
    60
}

impl Default for PauseConfig {
    fn default() -> Self {
        Self {
            allowed: false,
            max_minutes: sixty(),
        }
    }
}

impl PauseConfig {
    #[must_use]
    pub fn is_default(&self) -> bool {
        self == &Self::default()
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.max_minutes == 0 || self.max_minutes > MAX_MINUTES {
            return Err(format!("pause: max_minutes must be 1 to {MAX_MINUTES}"));
        }
        Ok(())
    }
}

/// A pause, as `pause.json` and the fleet report carry it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pause {
    /// Seconds since the Unix epoch.
    pub at: u64,
    pub until: u64,
    pub reason: String,
    /// The operating-system user who paused.
    pub by: String,
}

/// Starts a pause of `minutes`, if the policy allows one that long.
pub fn start(dir: &Path, policy: &Policy, minutes: u32, reason: &str, by: &str, now: u64) -> Result<Pause, String> {
    if !policy.pause.allowed {
        return Err("the organization's policy does not allow pausing protection".into());
    }
    if minutes == 0 || minutes > policy.pause.max_minutes {
        return Err(format!(
            "a pause lasts 1 to {} minutes under this policy",
            policy.pause.max_minutes
        ));
    }
    let reason = reason.trim();
    if reason.len() < 5 || reason.len() > 500 {
        return Err("give a reason of 5 to 500 characters".into());
    }
    let pause = Pause {
        at: now,
        until: now + u64::from(minutes) * 60,
        reason: reason.to_owned(),
        by: by.chars().take(128).collect(),
    };
    let text = serde_json::to_vec_pretty(&pause).map_err(|e| e.to_string())?;
    let tmp = dir.join(format!("{FILE}.{}", std::process::id()));
    std::fs::write(&tmp, text)
        .and_then(|()| std::fs::rename(&tmp, dir.join(FILE)))
        .map_err(|e| format!("could not record the pause: {e}"))?;
    Ok(pause)
}

/// Ends a pause; whether one was in force.
pub fn end(dir: &Path, policy: &Policy, now: u64) -> Result<bool, String> {
    let was = recorded(dir).is_some_and(|p| valid(&p, policy, now));
    match std::fs::remove_file(dir.join(FILE)) {
        Ok(()) => Ok(was),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("could not remove the pause: {e}")),
    }
}

fn recorded(dir: &Path) -> Option<Pause> {
    let text = std::fs::read(dir.join(FILE)).ok()?;
    serde_json::from_slice(&text).ok()
}

fn valid(p: &Pause, policy: &Policy, now: u64) -> bool {
    policy.pause.allowed && p.at <= now && now < p.until && p.until - p.at <= u64::from(policy.pause.max_minutes) * 60
}

/// The pause in force under `policy` and `source`, if any.
#[must_use]
pub fn active(dir: &Path, policy: &Policy, source: &PolicySource, now: u64) -> Option<Pause> {
    let blocked = matches!(
        source,
        PolicySource::Invalid { .. } | PolicySource::Signed { suspended: true, .. }
    );
    if blocked || !policy.pause.allowed {
        return None;
    }
    recorded(dir).filter(|p| valid(p, policy, now))
}

/// The policy to decide with: in `shadow` mode while a pause is in force.
#[must_use]
pub fn apply(dir: &Path, mut policy: Policy, source: &PolicySource) -> Policy {
    if active(dir, &policy, source, crate::engine::now()).is_some() {
        policy.mode = Mode::Shadow;
    }
    policy
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::engine::tests::Harness;

    const ALLOWED: &str = "[pause]\nallowed = true\nmax_minutes = 30\n";

    #[test]
    fn a_pause_needs_the_policy_a_reason_and_a_short_enough_time() {
        let dir = std::env::temp_dir().join(format!("ctx-pause-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let none = Policy::default();
        assert!(start(&dir, &none, 10, "debugging the build", "ana", 100).is_err());
        let policy = Policy::parse(ALLOWED).unwrap();
        assert!(start(&dir, &policy, 31, "debugging the build", "ana", 100).is_err());
        assert!(start(&dir, &policy, 10, "x", "ana", 100).is_err());
        let pause = start(&dir, &policy, 10, "debugging the build", "ana", 100).unwrap();
        assert_eq!(pause.until, 700);
        assert!(active(&dir, &policy, &PolicySource::Default, 699).is_some());
        assert!(active(&dir, &policy, &PolicySource::Default, 700).is_none());
        assert!(active(&dir, &none, &PolicySource::Default, 200).is_none());
        let invalid = PolicySource::Invalid { reason: "x".into() };
        assert!(active(&dir, &policy, &invalid, 200).is_none());
        assert!(end(&dir, &policy, 200).unwrap());
        assert!(!end(&dir, &policy, 200).unwrap());
        assert!(Policy::parse("[pause]\nmax_minutes = 2000").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn while_paused_decisions_are_journaled_and_not_enforced() {
        let h = Harness::new("pause-shadow", ALLOWED);
        let command = json!({"command": "env"});
        assert_eq!(h.pre("Bash", command.clone()).0, "deny");
        let policy = Policy::parse(ALLOWED).unwrap();
        start(&h.state, &policy, 5, "debugging the build", "ana", crate::engine::now()).unwrap();
        let (verdict, out) = h.pre("Bash", command);
        assert_ne!(verdict, "deny", "{out}");
    }
}
