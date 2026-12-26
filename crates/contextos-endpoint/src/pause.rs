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
//!
//! A pause lifts every rule at once, so it needs at least what one approval needs. An
//! agent runs as the developer and could write `pause.json`, or ask the service for a
//! pause, through code the hook does not read. Outside the `individual` profile, and
//! wherever approvers are listed or the policy requires signatures, a pause therefore
//! counts only when an approver the trust file lists signed it.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::bundle::TrustedKey;
use crate::engine::PolicySource;
use crate::fleet::{DeviceKey, Signed, verify};
use crate::policy::{Mode, Policy};
use crate::store::Store;

pub const PAUSE_SCHEMA: &str = "contextos.endpoint.pause.v1";
/// How old a signed pause may be when it is recorded: one kept from before cannot be
/// recorded again after `resume`.
const FRESH_SECS: u64 = 120;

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
    /// The approver who signed it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

impl Pause {
    /// Signs with `key` as approver `kid`.
    pub fn sign(&mut self, kid: &str, key: &DeviceKey) -> Result<(), String> {
        self.kid = Some(kid.into());
        self.signature = None;
        self.signature = Some(key.sign(PAUSE_SCHEMA, self.clone())?.signature);
        Ok(())
    }

    /// The pause as a fleet report carries it, which has its own signature.
    #[must_use]
    pub fn reported(self) -> Self {
        Self {
            kid: None,
            signature: None,
            ..self
        }
    }

    fn signed_by(&self, approvers: &[TrustedKey]) -> bool {
        let body = Self {
            signature: None,
            ..self.clone()
        };
        let key = approvers.iter().find(|k| Some(&k.kid) == self.kid.as_ref());
        key.zip(self.signature.clone())
            .is_some_and(|(k, signature)| verify(&k.public_key, PAUSE_SCHEMA, &Signed { body, signature }).is_ok())
    }
}

/// Whether `pause` has the signature this policy and trust file ask for.
fn authorized(pause: &Pause, dir: &Path, policy: &Policy) -> bool {
    let approvers = Store::new(dir.to_path_buf())
        .requiring_signed(policy.approvals.require_signed)
        .approvers();
    (policy.profile.is_individual() && approvers.is_empty()) || pause.signed_by(&approvers)
}

fn reasoned(reason: &str) -> Result<(), String> {
    if (5..=500).contains(&reason.len()) {
        Ok(())
    } else {
        Err("give a reason of 5 to 500 characters".into())
    }
}

/// A pause of `minutes` from `now`, if the policy allows one that long; not recorded.
pub fn propose(policy: &Policy, minutes: u32, reason: &str, by: &str, now: u64) -> Result<Pause, String> {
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
    reasoned(reason)?;
    Ok(Pause {
        at: now,
        until: now + u64::from(minutes) * 60,
        reason: reason.to_owned(),
        by: by.chars().take(128).collect(),
        kid: None,
        signature: None,
    })
}

/// Records `pause`, which then is in force.
pub fn record(dir: &Path, policy: &Policy, pause: &Pause, now: u64) -> Result<(), String> {
    if !valid(pause, policy, now) || now - pause.at > FRESH_SECS {
        return Err("the pause is not one this policy allows from now".into());
    }
    reasoned(&pause.reason)?;
    if !authorized(pause, dir, policy) {
        return Err("a pause must be signed by an approver listed in trust.json, as an approval must".into());
    }
    let text = serde_json::to_vec_pretty(pause).map_err(|e| e.to_string())?;
    let tmp = dir.join(format!("{FILE}.{}", std::process::id()));
    std::fs::write(&tmp, text)
        .and_then(|()| std::fs::rename(&tmp, dir.join(FILE)))
        .map_err(|e| format!("could not record the pause: {e}"))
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
    recorded(dir).filter(|p| valid(p, policy, now) && authorized(p, dir, policy))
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

    fn start(dir: &Path, policy: &Policy, minutes: u32, reason: &str, by: &str, now: u64) -> Result<Pause, String> {
        let pause = propose(policy, minutes, reason, by, now)?;
        record(dir, policy, &pause, now).map(|()| pause)
    }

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

    /// Where an approval needs an approver's signature, so does a pause: one the agent
    /// writes itself, or keeps and records again later, changes nothing.
    #[test]
    fn a_pause_an_agent_could_write_does_not_count() {
        let h = Harness::new("pause-forged", &format!("profile = \"managed\"\n{ALLOWED}"));
        let policy = Policy::parse(&format!("profile = \"managed\"\n{ALLOWED}")).unwrap();
        let now = crate::engine::now();
        let paused = || active(&h.state, &policy, &PolicySource::Default, now).is_some();
        let forge = |p: &Pause| std::fs::write(h.state.join(FILE), serde_json::to_vec(p).unwrap()).unwrap();
        let mut pause = propose(&policy, 10, "debugging the build", "ana", now).unwrap();

        assert!(record(&h.state, &policy, &pause, now).is_err(), "unsigned");
        forge(&pause);
        assert!(!paused());
        assert_eq!(h.pre("Bash", json!({"command": "env"})).0, "deny");

        let key = DeviceKey::from_seed([3; 32]);
        let trust = crate::engine::Trust {
            approvers: vec![TrustedKey {
                kid: "maria".into(),
                public_key: key.public_key(),
            }],
            ..Default::default()
        };
        Store::new(h.state.clone()).write_trust(&trust).unwrap();
        pause.sign("maria", &DeviceKey::from_seed([4; 32])).unwrap();
        forge(&pause);
        assert!(!paused(), "another key");
        pause.sign("maria", &key).unwrap();
        record(&h.state, &policy, &pause, now).unwrap();
        assert!(paused());
        forge(&Pause {
            until: pause.until + 60,
            ..pause.clone()
        });
        assert!(!paused(), "changed after signing");
        assert!(end(&h.state, &policy, now).is_ok());
        assert!(record(&h.state, &policy, &pause, now + FRESH_SECS + 1).is_err(), "kept");
        // Listed approvers bind an individual's pause too.
        let individual = Policy::parse(ALLOWED).unwrap();
        let unsigned = propose(&individual, 10, "debugging the build", "ana", now).unwrap();
        assert!(record(&h.state, &individual, &unsigned, now).is_err());
    }
}
