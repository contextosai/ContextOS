//! Protection posture: whether an integration's enforcement is in place, with every
//! prerequisite named, its state and why.
//!
//! Installation is not enforcement. A hook that fails open, misses tools, can be
//! removed by the user, runs on an agent version that ignores its failure setting, or
//! enforces a policy that is invalid or expired is not counted as protection. A
//! prerequisite that could not be checked is `unverified`, never `passed`; `protected`
//! needs every one of them `passed`, including a recent enforcement probe (a
//! synthetic call the installed hook must deny).

use serde::{Deserialize, Serialize};

use crate::coverage::Status;

pub const POSTURE_SCHEMA: &str = "contextos.endpoint.posture.v1";
/// The first Claude Code version that honours `"onFailure": "block"`.
pub const MIN_CLAUDE_CODE: (u32, u32, u32) = (2, 1, 295);
/// An enforcement probe older than this no longer counts.
pub const PROBE_MAX_AGE_SECS: u64 = 7 * 24 * 3600;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckState {
    Passed,
    Failed,
    Unverified,
    NotApplicable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Check {
    pub name: String,
    pub state: CheckState,
    pub detail: String,
}

/// The policy in force, as posture sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyHealth {
    /// Loaded and, when signed, within its validity.
    #[default]
    Valid,
    Stale,
    Invalid,
    Suspended,
}

/// The last enforcement probe (`ctx endpoint verify`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Probe {
    pub at: u64,
    pub passed: bool,
    pub detail: String,
}

/// What the endpoint knows beyond the agent's settings. The default has nothing
/// verified: no version, policy not enforcing, service not checked, no probe.
#[derive(Debug, Clone)]
pub struct Environment {
    /// The agent's version; `None` when it could not be determined.
    pub agent_version: Option<String>,
    pub policy: PolicyHealth,
    /// The policy's mode is `enforce` (not `shadow`).
    pub enforce: bool,
    /// The state directory can be written: `Err` says why not.
    pub service: Result<(), String>,
    pub probe: Option<Probe>,
    /// Every shell command runs through the executor under a confinement that was
    /// tried on this machine: `Some(true)`; configured but not working: `Some(false)`;
    /// not configured: `None`.
    pub confinement: Option<bool>,
    pub now: u64,
}

impl Default for Environment {
    fn default() -> Self {
        Self {
            agent_version: None,
            policy: PolicyHealth::Valid,
            enforce: false,
            service: Err("the endpoint service was not checked".into()),
            probe: None,
            confinement: None,
            now: 0,
        }
    }
}

/// `major.minor.patch` at the start of a version string (`2.1.337 (Claude Code)`).
#[must_use]
pub fn parse_version(text: &str) -> Option<(u32, u32, u32)> {
    let word = text.split_whitespace().next()?;
    let mut parts = word.trim_start_matches('v').split('.').map(|p| p.parse::<u32>().ok());
    Some((parts.next()??, parts.next()??, parts.next()??))
}

fn check(name: &str, state: CheckState, detail: impl Into<String>) -> Check {
    Check {
        name: name.into(),
        state,
        detail: detail.into(),
    }
}

fn passed_if(ok: bool) -> CheckState {
    if ok { CheckState::Passed } else { CheckState::Failed }
}

/// What the agent's settings show about the hooks.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy, Default)]
pub struct Hooks {
    pub installed: bool,
    pub enabled: bool,
    pub managed: bool,
    pub all_tools: bool,
    pub fail_closed: bool,
    pub outcome_events: bool,
}

/// The checks and the status they add up to.
#[must_use]
pub fn assess(hooks: Hooks, env: &Environment) -> (Status, Vec<Check>) {
    use CheckState::{Failed, NotApplicable, Passed, Unverified};
    let version = env.agent_version.as_deref().and_then(parse_version);
    let (a, b, c) = MIN_CLAUDE_CODE;
    // A probe from the future (a clock moved back) does not count.
    let probe_fresh = env
        .probe
        .as_ref()
        .filter(|p| p.at <= env.now && env.now - p.at <= PROBE_MAX_AGE_SECS);
    let checks = vec![
        check(
            "agent_detected",
            if env.agent_version.is_some() {
                Passed
            } else {
                Unverified
            },
            env.agent_version
                .clone()
                .unwrap_or_else(|| "the agent's version could not be read".into()),
        ),
        check(
            "hooks_installed",
            passed_if(hooks.installed),
            "a PreToolUse hook runs ContextOS",
        ),
        check(
            "hooks_enabled",
            passed_if(hooks.enabled),
            "no settings scope sets disableAllHooks",
        ),
        check(
            "hooks_managed",
            passed_if(hooks.managed),
            "every hook is in managed settings and allowManagedHooksOnly is set",
        ),
        check(
            "tool_matchers",
            passed_if(hooks.all_tools),
            "tool-use hooks match every tool",
        ),
        check(
            "fail_closed",
            passed_if(hooks.fail_closed),
            "every ContextOS PreToolUse handler has \"onFailure\": \"block\"",
        ),
        check(
            "outcome_events",
            passed_if(hooks.outcome_events),
            "PostToolUse and PostToolUseFailure are hooked",
        ),
        check(
            "agent_version_supported",
            match version {
                Some(v) if v >= (a, b, c) => Passed,
                Some(_) => Failed,
                None => Unverified,
            },
            format!("Claude Code {a}.{b}.{c} or later honours the failure setting"),
        ),
        check(
            "policy_valid",
            passed_if(env.policy == PolicyHealth::Valid),
            format!("policy is {:?}", env.policy).to_lowercase(),
        ),
        check("enforce_mode", passed_if(env.enforce), "the policy's mode is enforce"),
        check(
            "endpoint_service",
            passed_if(env.service.is_ok()),
            env.service
                .clone()
                .err()
                .unwrap_or_else(|| "the state directory is writable".into()),
        ),
        check(
            "enforcement_probe",
            match probe_fresh {
                Some(p) if p.passed => Passed,
                Some(_) => Failed,
                None => Unverified,
            },
            probe_fresh.map_or_else(
                || "no enforcement probe in the last 7 days: run `ctx endpoint verify`".into(),
                |p| p.detail.clone(),
            ),
        ),
        check(
            "confined_execution",
            match env.confinement {
                Some(true) => Passed,
                Some(false) => Failed,
                None => NotApplicable,
            },
            "every shell command runs through the executor under a working confinement",
        ),
    ];
    let state = |name: &str| checks.iter().find(|c| c.name == name).map_or(Unverified, |c| c.state);
    let required = [
        "hooks_managed",
        "tool_matchers",
        "fail_closed",
        "outcome_events",
        "agent_version_supported",
        "enforcement_probe",
    ];
    let failed = |names: &[&str]| names.iter().any(|n| state(n) == Failed);
    let status = if !hooks.installed {
        Status::NotInstalled
    } else if failed(&[
        "hooks_enabled",
        "policy_valid",
        "endpoint_service",
        "confined_execution",
    ]) {
        Status::Degraded
    } else if !env.enforce {
        // A shadow policy answers the probe without denying: that is observation,
        // not a broken hook.
        Status::ObservationOnly
    } else if failed(&["enforcement_probe"]) {
        Status::Degraded
    } else if required.iter().any(|n| state(n) != Passed) {
        Status::PartiallyProtected
    } else if env.confinement == Some(true) {
        Status::ConfinedExecutionVerified
    } else {
        Status::Protected
    };
    (status, checks)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn full() -> (Hooks, Environment) {
        let hooks = Hooks {
            installed: true,
            enabled: true,
            managed: true,
            all_tools: true,
            fail_closed: true,
            outcome_events: true,
        };
        let env = Environment {
            agent_version: Some("2.1.337 (Claude Code)".into()),
            policy: PolicyHealth::Valid,
            enforce: true,
            service: Ok(()),
            probe: Some(Probe {
                at: 1_000,
                passed: true,
                detail: "denied".into(),
            }),
            confinement: None,
            now: 2_000,
        };
        (hooks, env)
    }

    fn status(f: impl FnOnce(&mut Hooks, &mut Environment)) -> Status {
        let (mut hooks, mut env) = full();
        f(&mut hooks, &mut env);
        assess(hooks, &env).0
    }

    #[test]
    fn protected_needs_every_prerequisite_passed() {
        assert_eq!(status(|_, _| {}), Status::Protected);
        assert_eq!(
            status(|_, e| e.confinement = Some(true)),
            Status::ConfinedExecutionVerified
        );
        assert_eq!(status(|h, _| h.installed = false), Status::NotInstalled);
        assert_eq!(
            status(|h, _| h.all_tools = false),
            Status::PartiallyProtected,
            "partial matchers"
        );
        assert_eq!(
            status(|h, _| h.fail_closed = false),
            Status::PartiallyProtected,
            "fail-open"
        );
        assert_eq!(
            status(|h, _| h.outcome_events = false),
            Status::PartiallyProtected,
            "no post events"
        );
        assert_eq!(status(|h, _| h.managed = false), Status::PartiallyProtected);
        assert_eq!(
            status(|_, e| e.agent_version = Some("2.1.200".into())),
            Status::PartiallyProtected,
            "outdated agent"
        );
        assert_eq!(
            status(|_, e| e.agent_version = None),
            Status::PartiallyProtected,
            "unverified version"
        );
        assert_eq!(
            status(|_, e| e.probe = None),
            Status::PartiallyProtected,
            "never probed"
        );
        assert_eq!(
            status(|_, e| e.now = 1_000 + PROBE_MAX_AGE_SECS + 1),
            Status::PartiallyProtected,
            "old probe"
        );
    }

    #[test]
    fn broken_prerequisites_degrade() {
        assert_eq!(status(|h, _| h.enabled = false), Status::Degraded);
        assert_eq!(
            status(|_, e| e.policy = PolicyHealth::Stale),
            Status::Degraded,
            "expired policy"
        );
        assert_eq!(status(|_, e| e.policy = PolicyHealth::Invalid), Status::Degraded);
        assert_eq!(
            status(|_, e| e.service = Err("read-only".into())),
            Status::Degraded,
            "unhealthy service"
        );
        assert_eq!(
            status(|_, e| e.probe.as_mut().unwrap().passed = false),
            Status::Degraded,
            "failed probe"
        );
        assert_eq!(
            status(|_, e| e.confinement = Some(false)),
            Status::Degraded,
            "unavailable confinement"
        );
        assert_eq!(status(|_, e| e.enforce = false), Status::ObservationOnly);
        assert_eq!(
            status(|_, e| {
                e.enforce = false;
                e.probe.as_mut().unwrap().passed = false;
            }),
            Status::ObservationOnly,
            "a shadow policy fails the probe by design"
        );
        assert_eq!(
            status(|_, e| e.probe.as_mut().unwrap().at = e.now + 60),
            Status::PartiallyProtected,
            "future probe"
        );
    }

    #[test]
    fn versions_parse() {
        assert_eq!(parse_version("2.1.337 (Claude Code)"), Some((2, 1, 337)));
        assert_eq!(parse_version("v10.0.1"), Some((10, 0, 1)));
        assert_eq!(parse_version("unknown"), None);
    }
}
