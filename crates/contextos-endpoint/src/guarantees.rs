//! What each deployment profile guarantees, and which of those guarantees this
//! endpoint keeps right now.
//!
//! A profile is a set of requirements, not a label. Each requirement is evaluated
//! from what can be observed where the evaluation runs (the service, `ctx endpoint
//! status`, a fleet report): `passed`, `failed`, or `unverified` when it could not
//! be checked there. Nothing unverified is reported as kept.
//!
//! Some failures are enforced: the endpoint fails closed (every action but reads is
//! denied) rather than run with a weaker guarantee than its profile names. The
//! others are reported, in status, health and to Tower. The profile in force is
//! never lowered silently: a high-assurance endpoint that cannot confine commands
//! refuses them instead of running them unconfined.

use serde::{Deserialize, Serialize};

use crate::coverage::Status;
use crate::engine::PolicySource;
use crate::executor::{Confinement, Route};
use crate::policy::{Policy, Profile, Verdict};
use crate::posture::CheckState;

pub const GUARANTEES_SCHEMA: &str = "contextos.endpoint.guarantees.v1";

/// What happens when a required guarantee is not kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnFailure {
    /// Every action but reads is denied until it is kept again.
    FailClosed,
    /// Reported in status, health and to Tower; decisions continue.
    Reported,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Guarantee {
    pub name: String,
    /// The least profile that requires it.
    pub from: Profile,
    pub required: bool,
    pub state: CheckState,
    pub on_failure: OnFailure,
    pub detail: String,
}

/// The guarantees of the profile in force.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Guarantees {
    pub schema: String,
    pub profile: Profile,
    /// Required guarantees that failed.
    pub degraded: Vec<String>,
    /// Required guarantees that could not be checked where this ran.
    pub unverified: Vec<String>,
    /// Every required guarantee passed.
    pub kept: bool,
    pub guarantees: Vec<Guarantee>,
}

/// What the evaluation knows. `None` is "not checked here", which is unverified.
#[derive(Debug, Clone, Default)]
pub struct Facts {
    /// The endpoint service answered (or this is the service).
    pub service_running: Option<bool>,
    /// The state directory is protected from the agents' users.
    pub protected_state: Option<Result<(), String>>,
    /// The device is enrolled with Tower.
    pub enrolled: Option<bool>,
    /// The weakest posture among the agent integrations ContextOS covers.
    pub integration: Option<Status>,
    /// Credential files the executor is given are the service's alone.
    pub credentials_private: Option<Result<(), String>>,
    /// The live agent verification, assessed against what is in force.
    pub live: Option<(CheckState, String)>,
}

/// Why a high-assurance policy cannot be enforced as written, if it cannot: its
/// commands could only run unconfined, which the profile does not allow.
#[must_use]
pub fn refusal(policy: &Policy) -> Option<String> {
    (policy.profile == Profile::HighAssurance && !policy.executor.confines_opaque_code()).then(|| {
        "high_assurance: shell commands must go through the executor ([executor] route = \"shell\") under a \
         working confinement or wrapper; refusing rather than running them unconfined"
            .to_string()
    })
}

fn known(fact: Option<Result<(), String>>, ok: &str) -> (CheckState, String) {
    match fact {
        Some(Ok(())) => (CheckState::Passed, ok.into()),
        Some(Err(reason)) => (CheckState::Failed, reason),
        None => (CheckState::Unverified, "not checked here".into()),
    }
}

fn flag(fact: Option<bool>, ok: &str, failed: &str) -> (CheckState, String) {
    known(fact.map(|f| if f { Ok(()) } else { Err(failed.into()) }), ok)
}

/// Evaluates the guarantees of the profile `policy` names.
#[must_use]
pub fn evaluate(policy: &Policy, source: &PolicySource, now: u64, facts: &Facts) -> Guarantees {
    use CheckState::{Failed, Passed};
    use OnFailure::{FailClosed, Reported};
    use Profile::{HighAssurance, Individual, Managed};
    let exec = &policy.executor;
    let confinement = exec.effective_confinement();
    let confines = exec.confines_opaque_code();
    let sandboxed = exec.route == Route::Shell && confinement != Confinement::None;
    let mut out = Vec::new();
    let mut add = |name: &str, from: Profile, on_failure, (state, detail): (CheckState, String)| {
        out.push(Guarantee {
            name: name.into(),
            from,
            required: policy.profile >= from,
            state,
            on_failure,
            detail,
        });
    };
    let policy_state = match source {
        PolicySource::Invalid { reason } => (Failed, reason.clone()),
        PolicySource::Signed { suspended: true, .. } => (Failed, "the fleet suspended this endpoint".into()),
        PolicySource::Signed { valid_until, .. } if now > *valid_until => {
            (Failed, "the signed policy expired; its offline verdict applies".into())
        }
        _ => (Passed, "a policy is loaded".into()),
    };
    add("policy_valid", Individual, FailClosed, policy_state);
    let enforcing = match facts.integration {
        None => (CheckState::Unverified, "agent settings are not read here".into()),
        Some(Status::ConfinedExecutionVerified | Status::Protected | Status::PartiallyProtected) => {
            (Passed, "a covered agent's calls are decided before they run".into())
        }
        Some(s) => (Failed, format!("no covered agent integration is enforcing ({s:?})")),
    };
    add("hooks_enforcing", Individual, Reported, enforcing);
    let signed = match source {
        PolicySource::Signed { issuer, .. } => (Passed, format!("signed by {issuer}")),
        PolicySource::Local { .. } => (Failed, "an unsigned policy.toml: install a signed bundle".into()),
        PolicySource::Default => (Failed, "no policy installed".into()),
        PolicySource::Invalid { reason } => (Failed, reason.clone()),
    };
    add("signed_policy", Managed, Reported, signed);
    add(
        "protected_state",
        Managed,
        FailClosed,
        known(facts.protected_state.clone(), "the state is the service's alone"),
    );
    add(
        "service",
        Managed,
        FailClosed,
        flag(
            facts.service_running,
            "the endpoint service decides; without it calls are refused",
            "the endpoint service is not running: calls are refused",
        ),
    );
    add(
        "enrollment",
        Managed,
        Reported,
        flag(
            facts.enrolled,
            "enrolled with Tower",
            "not enrolled: no central reporting",
        ),
    );
    // The synthetic probe shows the hook decides; only the agent's own call shows the
    // agent runs it and honours its answer.
    let verified = match (facts.integration, &facts.live) {
        (None, _) => (CheckState::Unverified, "agent settings are not read here".into()),
        (Some(Status::ConfinedExecutionVerified | Status::Protected), Some((Passed, _))) => (
            Passed,
            "managed hooks, fail-closed, probed, and verified live with the agent".into(),
        ),
        (Some(Status::ConfinedExecutionVerified | Status::Protected), Some((Failed, why))) => {
            (Failed, format!("live agent verification failed: {why}"))
        }
        (Some(Status::ConfinedExecutionVerified | Status::Protected), live) => (
            CheckState::Unverified,
            format!(
                "the hook passed a synthetic probe; the agent itself is not verified ({}): run `ctx endpoint verify --live`",
                live.as_ref().map_or("not checked here", |l| l.1.as_str())
            ),
        ),
        (Some(s), _) => (
            Failed,
            format!("the integration is not verified ({s:?}): see status integrations"),
        ),
    };
    add("verified_integration", Managed, Reported, verified);
    add(
        "controlled_upgrades",
        Managed,
        Reported,
        (
            CheckState::Unverified,
            "service packages with signed, controlled upgrades are not provided yet".into(),
        ),
    );
    let claims = if policy.profile.holds_ambiguous_asks() && exec.route == Route::Shell {
        (
            Passed,
            "every shell command is claimed durably before it runs; unknown outcomes are held".into(),
        )
    } else if policy.profile.holds_ambiguous_asks() {
        (
            Failed,
            "unknown outcomes are held, but shell commands are not claimed by the executor".into(),
        )
    } else {
        (
            Failed,
            "an unanswered permission prompt is dropped at its deadline".into(),
        )
    };
    add("durable_claims", HighAssurance, Reported, claims);
    let confined = if confines {
        (
            Passed,
            format!("shell commands run through the executor ({confinement:?})"),
        )
    } else if policy.profile == HighAssurance {
        (Failed, "shell commands are not confined: they are refused".into())
    } else {
        let code = match policy.opaque_script() {
            Verdict::Allow => "run unread, with the user's full rights",
            Verdict::Ask => "ask, and run with the user's full rights once approved",
            Verdict::Deny => "are refused",
        };
        (
            Failed,
            format!("shell commands are not confined: scripts and build tools {code} ([rules] opaque_script)"),
        )
    };
    add("confined_execution", HighAssurance, FailClosed, confined);
    let restricted = if sandboxed {
        (
            Passed,
            format!("writes outside the roots and undecided network use are denied ({confinement:?})"),
        )
    } else if confines {
        (
            CheckState::Unverified,
            "the wrapper's own limits are not checked".into(),
        )
    } else {
        (Failed, "no confinement".into())
    };
    add("restricted_filesystem_and_network", HighAssurance, Reported, restricted);
    let brokered = match (facts.service_running, facts.credentials_private.clone()) {
        (Some(true), Some(Ok(()))) if exec.route == Route::Shell => (
            Passed,
            "credentials are released by the service, only for a claimed ticket".into(),
        ),
        (Some(false), _) => (Failed, "the endpoint service is not running".into()),
        (_, Some(Err(reason))) => (Failed, reason),
        (Some(true), Some(Ok(()))) => (Failed, "commands are not routed through the executor".into()),
        _ => (CheckState::Unverified, "checked by the endpoint service".into()),
    };
    add("brokered_credentials", HighAssurance, Reported, brokered);
    let boundary = match facts.integration {
        None => (CheckState::Unverified, "agent settings are not read here".into()),
        Some(Status::ConfinedExecutionVerified) => (Passed, "confined execution was verified on this machine".into()),
        Some(s) => (Failed, format!("confined execution is not verified ({s:?})")),
    };
    add("verified_boundary", HighAssurance, Reported, boundary);
    let named = |state| {
        out.iter()
            .filter(|g| g.required && g.state == state)
            .map(|g| g.name.clone())
            .collect::<Vec<_>>()
    };
    let (degraded, unverified) = (named(Failed), named(CheckState::Unverified));
    Guarantees {
        schema: GUARANTEES_SCHEMA.into(),
        profile: policy.profile,
        kept: degraded.is_empty() && unverified.is_empty(),
        degraded,
        unverified,
        guarantees: out,
    }
}

impl Guarantees {
    /// This evaluation, with what it could not check taken from `other`, made where
    /// it could be (the service, for the state it owns).
    #[must_use]
    pub fn completed_by(mut self, other: &Self) -> Self {
        for g in &mut self.guarantees {
            if g.state == CheckState::Unverified
                && let Some(o) = other.guarantees.iter().find(|o| o.name == g.name)
                && o.state != CheckState::Unverified
            {
                g.state = o.state;
                g.detail.clone_from(&o.detail);
            }
        }
        let named = |state| {
            self.guarantees
                .iter()
                .filter(|g| g.required && g.state == state)
                .map(|g| g.name.clone())
                .collect::<Vec<_>>()
        };
        self.degraded = named(CheckState::Failed);
        self.unverified = named(CheckState::Unverified);
        self.kept = self.degraded.is_empty() && self.unverified.is_empty();
        self
    }
}

/// The weakest posture among the integrations ContextOS covers, `NotInstalled` when
/// there is none.
#[must_use]
pub fn weakest(statuses: impl IntoIterator<Item = Status>) -> Status {
    statuses
        .into_iter()
        .filter(|s| *s != Status::Unsupported)
        .max()
        .unwrap_or(Status::NotInstalled)
}

/// Whether credential files the executor is given can be read by anyone but `uid`.
pub fn credentials_private(policy: &Policy, uid: u32) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    for c in &policy.executor.credentials {
        if let Some(path) = &c.from_file {
            let m = std::fs::metadata(path).map_err(|e| format!("credential {}: {e}", c.name))?;
            if m.uid() != uid || m.mode() & 0o077 != 0 {
                return Err(format!(
                    "credential {}: {} (owner {}, mode {:o}) is readable by others than the service",
                    c.name,
                    path.display(),
                    m.uid(),
                    m.mode() & 0o7777
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "guarantees_tests.rs"]
mod tests;
