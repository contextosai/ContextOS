//! The endpoint's health, checked continuously rather than when an agent happens
//! to act: the endpoint service runs these on its timer (see
//! [`crate::service::server::Service::tick`]) and `ctx endpoint status` runs them
//! when no service does.
//!
//! Each check is `ok`, `warning` (needs a person's attention; nothing is unsafe
//! yet), `failed` (a guarantee is not being kept), `unverified` (could not be
//! checked where this ran) or `not_applicable`. Nothing unchecked is reported ok.
//!
//! - `recovery`: the recovery sweep ran when due and could write what it found.
//! - `abandoned_claims`: claims whose executor is gone are held at once, not at
//!   their deadline; none is left past its deadline unheld.
//! - `leases_and_fencing`: every claim in flight carries its attempt id (the token
//!   that settles it), a lease when the executor holds it and a sane deadline.
//! - `pending_holds`: unknown outcomes waiting for reconciliation, and their age.
//! - `policy_freshness`: a signed policy's expiry, suspension or invalidity, and
//!   policy files changed but not yet loaded.
//! - `integration`: the latest synthetic and live verification evidence, and
//!   whether it is still bound to what is in force (see [`crate::verification`]).
//! - `state_integrity`: the trusted files and the ledger read, and session
//!   journals verify and agree with their session's recorded head.
//! - `connectivity`: when the device last reported to Tower, if enrolled.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::engine::PolicySource;
use crate::ledger::{Operation, OperationState, Via};
use crate::store::{SessionState, Store, read_json, verify_journal, write_json};

pub const HEALTH_SCHEMA: &str = "contextos.endpoint.health.v1";
/// A claim younger than this is not judged abandoned: its executor may still be
/// starting, between the claim and taking hold of it.
pub const LEASE_GRACE_SECS: u64 = 60;
/// A signed policy expiring within this is a warning.
pub const EXPIRY_WARNING_SECS: u64 = 24 * 3600;
/// A hold older than this is a warning of its own.
pub const OLD_HOLD_SECS: u64 = 24 * 3600;
/// A device whose last report succeeded longer ago than this is a warning.
pub const REPORT_STALE_SECS: u64 = 24 * 3600;
/// Session journals verified per integrity check, most recently changed first.
pub const MAX_JOURNALS: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Ok,
    NotApplicable,
    Warning,
    Unverified,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Check {
    pub name: String,
    pub level: Level,
    pub detail: String,
}

#[must_use]
pub fn check(name: &str, level: Level, detail: impl Into<String>) -> Check {
    Check {
        name: name.into(),
        level,
        detail: detail.into(),
    }
}

/// Every check, and what they add up to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Health {
    pub schema: String,
    pub at: u64,
    /// No check failed.
    pub healthy: bool,
    pub failed: Vec<String>,
    pub warnings: Vec<String>,
    pub unverified: Vec<String>,
    pub checks: Vec<Check>,
}

impl Health {
    #[must_use]
    pub fn of(at: u64, checks: Vec<Check>) -> Self {
        let named = |level| {
            checks
                .iter()
                .filter(|c| c.level == level)
                .map(|c| c.name.clone())
                .collect::<Vec<_>>()
        };
        let failed = named(Level::Failed);
        Self {
            schema: HEALTH_SCHEMA.into(),
            at,
            healthy: failed.is_empty(),
            warnings: named(Level::Warning),
            unverified: named(Level::Unverified),
            failed,
            checks,
        }
    }

    /// These checks with `check` in place of the one of the same name (or added).
    #[must_use]
    pub fn with(mut self, check: Check) -> Self {
        self.checks.retain(|c| c.name != check.name);
        self.checks.push(check);
        Self::of(self.at, self.checks)
    }
}

/// Whether process `pid` exists. A process of another user counts as existing.
#[must_use]
pub fn process_alive(pid: u32) -> bool {
    let Some(pid) = i32::try_from(pid).ok().and_then(rustix::process::Pid::from_raw) else {
        return false;
    };
    match rustix::process::test_kill_process(pid) {
        Ok(()) => true,
        Err(e) => e != rustix::io::Errno::SRCH,
    }
}

/// Whether `op`'s lease is still held: the executor process it names exists. A
/// reused process id makes a gone executor look alive: the claim is then held at
/// its deadline, as before.
#[must_use]
pub fn lease_held(op: &Operation) -> bool {
    op.lease.is_some_and(process_alive)
}

/// Why `op` is abandoned, if it is: its executor no longer holds its lease
/// (`held` says whether it does), so its outcome can never be reported.
#[must_use]
pub fn abandoned(op: &Operation, now: u64, held: &dyn Fn(&Operation) -> bool) -> Option<String> {
    let pid = op.lease?;
    if op.via != Via::Executor
        || op.state != OperationState::Dispatching
        || now.saturating_sub(op.claimed_at) < LEASE_GRACE_SECS
        || held(op)
    {
        return None;
    }
    Some(format!(
        "the executor that claimed it (process {pid}) no longer holds it: its outcome can no longer be reported"
    ))
}

/// Holds abandoned claims, then runs the deadline sweep; the holds made.
pub fn recover(store: &Store, now: u64, held: &dyn Fn(&Operation) -> bool) -> Result<usize, String> {
    let early = store.hold_abandoned(now, |op| abandoned(op, now, held))?;
    Ok(early.len() + store.recover(now)?.len())
}

/// `abandoned_claims` and `leases_and_fencing`, read after a sweep.
#[must_use]
pub fn ledger(store: &Store, now: u64, held: &dyn Fn(&Operation) -> bool) -> Vec<Check> {
    let (ops, holds) = match (store.operations_checked(), store.holds_checked()) {
        (Ok(ops), Ok(holds)) => (ops, holds),
        (Err(e), _) | (_, Err(e)) => {
            return vec![
                check(
                    "abandoned_claims",
                    Level::Failed,
                    format!("the ledger cannot be read: {e}"),
                ),
                check(
                    "leases_and_fencing",
                    Level::Failed,
                    format!("the ledger cannot be read: {e}"),
                ),
            ];
        }
    };
    let overdue: Vec<&str> = ops.iter().filter(|o| now > o.deadline).map(|o| o.id.as_str()).collect();
    let gone: Vec<&str> = ops
        .iter()
        .filter(|o| abandoned(o, now, held).is_some())
        .map(|o| o.id.as_str())
        .collect();
    let abandoned_check = if overdue.is_empty() && gone.is_empty() {
        check(
            "abandoned_claims",
            Level::Ok,
            format!(
                "{} in flight, none past its deadline or without its executor",
                ops.len()
            ),
        )
    } else {
        check(
            "abandoned_claims",
            Level::Failed,
            format!(
                "not held yet: past their deadline {overdue:?}, executor gone {gone:?}; the state may not be writable"
            ),
        )
    };
    let mut broken = Vec::new();
    let mut settling = Vec::new();
    for op in &ops {
        if op.attempt.is_empty() {
            broken.push(format!("{} has no attempt id", op.id));
        }
        if op.deadline < op.claimed_at {
            broken.push(format!("{} has a deadline before its claim", op.id));
        }
        if op.via == Via::Executor && op.lease.is_none() {
            broken.push(format!("{} is dispatched without a lease", op.id));
        }
        match store.terminal_checked(&op.id) {
            Ok(Some(t)) if t.attempt == op.attempt => settling.push(format!("{} ended as {}", op.id, t.outcome)),
            Ok(Some(_)) => broken.push(format!("{} ended under another attempt and is claimed again", op.id)),
            Ok(None) => {}
            Err(e) => broken.push(format!("{}: {e}", op.id)),
        }
        if holds.iter().any(|h| h.operation.as_deref() == Some(op.id.as_str())) {
            settling.push(format!("{} is held", op.id));
        }
    }
    let fencing = if !broken.is_empty() {
        check("leases_and_fencing", Level::Failed, broken.join("; "))
    } else if !settling.is_empty() {
        check(
            "leases_and_fencing",
            Level::Warning,
            format!(
                "ended but still claimed (the next sweep removes them): {}",
                settling.join("; ")
            ),
        )
    } else {
        check(
            "leases_and_fencing",
            Level::Ok,
            "every claim carries its attempt, and its lease when dispatched",
        )
    };
    vec![abandoned_check, fencing]
}

/// `pending_holds`.
#[must_use]
pub fn holds(store: &Store, now: u64) -> Check {
    match store.holds_checked() {
        Err(e) => check("pending_holds", Level::Failed, format!("holds cannot be read: {e}")),
        Ok(holds) if holds.is_empty() => check("pending_holds", Level::Ok, "no holds"),
        Ok(holds) => {
            let oldest = holds.iter().map(|h| now.saturating_sub(h.at)).max().unwrap_or(0);
            let old = holds
                .iter()
                .filter(|h| now.saturating_sub(h.at) > OLD_HOLD_SECS)
                .count();
            check(
                "pending_holds",
                Level::Warning,
                format!(
                    "{} awaiting reconciliation (oldest {}h, {old} older than a day): ctx endpoint holds",
                    holds.len(),
                    oldest / 3600
                ),
            )
        }
    }
}

/// `policy_freshness`. `current`: the policy files are the ones loaded (`None`
/// where nothing is kept loaded).
#[must_use]
pub fn policy_freshness(source: &PolicySource, current: Option<bool>, now: u64) -> Check {
    let name = "policy_freshness";
    if current == Some(false) {
        return check(name, Level::Warning, "the policy files changed and are not loaded yet");
    }
    match source {
        PolicySource::Invalid { reason } => check(name, Level::Failed, reason.clone()),
        PolicySource::Signed { suspended: true, .. } => check(name, Level::Failed, "the fleet suspended this endpoint"),
        PolicySource::Signed { valid_until, .. } if now > *valid_until => check(
            name,
            Level::Failed,
            format!("the signed policy expired {}h ago", (now - valid_until) / 3600),
        ),
        PolicySource::Signed { valid_until, .. } if valid_until - now <= EXPIRY_WARNING_SECS => check(
            name,
            Level::Warning,
            format!("the signed policy expires in {}h", (valid_until - now) / 3600),
        ),
        PolicySource::Signed { valid_until, .. } => check(
            name,
            Level::Ok,
            format!("signed, valid for {}h more", (valid_until - now) / 3600),
        ),
        PolicySource::Local { .. } | PolicySource::Default => {
            check(name, Level::NotApplicable, "an unsigned policy does not expire")
        }
    }
}

/// `state_integrity`: trusted files parse, the ledger reads, and the most recently
/// changed session journals verify and are not behind their session's head.
#[must_use]
pub fn integrity(dir: &Path) -> Check {
    let name = "state_integrity";
    let mut problems = Vec::new();
    for file in crate::service::state::TRUSTED_FILES {
        let path = dir.join(file);
        match std::fs::read(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => problems.push(format!("{file}: {e}")),
            Ok(bytes) if Path::new(file).extension().is_some_and(|e| e == "json") => {
                if let Err(e) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                    problems.push(format!("{file}: {e}"));
                }
            }
            Ok(_) => {}
        }
    }
    let store = Store::new(dir.to_path_buf());
    if let Err(e) = store.operations_checked().and_then(|_| store.holds_checked()) {
        problems.push(format!("ledger: {e}"));
    }
    let mut sessions: Vec<(std::time::SystemTime, std::path::PathBuf)> = std::fs::read_dir(dir.join("sessions"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| Some((e.metadata().ok()?.modified().ok()?, e.path())))
        .collect();
    let total = sessions.len();
    sessions.sort_by_key(|s| std::cmp::Reverse(s.0));
    let mut checked = 0;
    for (_, session) in sessions.into_iter().take(MAX_JOURNALS) {
        let journal = session.join("journal.jsonl");
        if !journal.exists() {
            continue;
        }
        checked += 1;
        let label = session
            .file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
        let state: Option<SessionState> = match read_json(&session.join("state.json")) {
            Ok(s) => s,
            Err(e) => {
                problems.push(format!("session {label}: {e}"));
                continue;
            }
        };
        match verify_journal(&journal) {
            Err(e) => problems.push(format!("session {label}: {e}")),
            // The journal is appended before the state is saved: a longer journal is
            // a write in progress; a shorter one, or another head, was rewritten.
            Ok((seq, head)) => {
                if let Some(s) = state
                    && (seq < s.journal_seq || (seq == s.journal_seq && head != s.journal_head))
                {
                    problems.push(format!(
                        "session {label}: the journal ({seq} entries) does not match its state ({} entries)",
                        s.journal_seq
                    ));
                }
            }
        }
    }
    if problems.is_empty() {
        check(
            name,
            Level::Ok,
            format!("trusted files and ledger read; {checked} journals verified ({total} sessions)"),
        )
    } else {
        check(name, Level::Failed, problems.join("; "))
    }
}

/// The last attempt to report to Tower.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportAttempt {
    pub at: u64,
    /// When the last successful report was sent.
    pub last_ok: Option<u64>,
    pub error: Option<String>,
}

fn report_path(dir: &Path) -> std::path::PathBuf {
    dir.join("fleet").join("last-report.json")
}

/// Records a report attempt for `connectivity`.
pub fn record_report(dir: &Path, at: u64, result: Result<(), String>) -> Result<(), String> {
    let last_ok = match &result {
        Ok(()) => Some(at),
        Err(_) => read_json::<ReportAttempt>(&report_path(dir))
            .ok()
            .flatten()
            .and_then(|r| r.last_ok),
    };
    write_json(
        &report_path(dir),
        &ReportAttempt {
            at,
            last_ok,
            error: result.err(),
        },
    )
}

/// `connectivity`: whether an enrolled device reports to Tower.
#[must_use]
pub fn connectivity(dir: &Path, now: u64) -> Check {
    let name = "connectivity";
    match crate::fleet::load_device(dir) {
        Err(e) => return check(name, Level::Unverified, format!("the enrollment cannot be read: {e}")),
        Ok(None) => return check(name, Level::NotApplicable, "not enrolled with Tower"),
        Ok(Some(_)) => {}
    }
    match read_json::<ReportAttempt>(&report_path(dir)) {
        Err(e) => check(name, Level::Unverified, e),
        Ok(None) => check(name, Level::Warning, "enrolled, but no report has been sent"),
        Ok(Some(r)) => match (&r.error, r.last_ok) {
            (Some(e), last) => check(
                name,
                Level::Warning,
                format!(
                    "the last report failed: {e}; last delivered {}",
                    last.map_or_else(
                        || "never".into(),
                        |at| format!("{}h ago", now.saturating_sub(at) / 3600)
                    )
                ),
            ),
            (None, Some(at)) if now.saturating_sub(at) > REPORT_STALE_SECS => check(
                name,
                Level::Warning,
                format!("the last report was delivered {}h ago", now.saturating_sub(at) / 3600),
            ),
            (None, _) => check(name, Level::Ok, "reporting to Tower"),
        },
    }
}

/// `integration`: the synthetic and live verification evidence in `dir`, against
/// `current` (what is in force, from `ctx`), or where the agent's side cannot be
/// read (the service) against the decider `decider` alone.
#[must_use]
pub fn integration(dir: &Path, current: Option<&crate::verification::Binding>, decider: &str, now: u64) -> Check {
    use crate::verification::{Binding, Kind, assess, load};
    let assessed = |kind| {
        let rec = load(dir, kind);
        let against = current.cloned().unwrap_or_else(|| Binding {
            policy: crate::service::server::fingerprint(dir),
            service_version: crate::ANALYZER_VERSION.into(),
            decider: decider.into(),
            ..rec.as_ref().map(|r| r.binding.clone()).unwrap_or_default()
        });
        assess(rec.as_ref(), &against, now)
    };
    let mut found = integration_of(&assessed(Kind::SyntheticHook), &assessed(Kind::LiveAgent));
    if current.is_none() {
        found
            .detail
            .push_str(" (agent version and hook settings are compared by ctx endpoint status)");
    }
    found
}

/// `integration` from the synthetic and live verifications, as assessed.
#[must_use]
pub fn integration_of(
    synthetic: &(crate::posture::CheckState, String),
    live: &(crate::posture::CheckState, String),
) -> Check {
    use crate::posture::CheckState;
    let level = match (synthetic.0, live.0) {
        (CheckState::Failed, _) | (_, CheckState::Failed) => Level::Failed,
        (CheckState::Passed, CheckState::Passed) => Level::Ok,
        _ => Level::Unverified,
    };
    check(
        "integration",
        level,
        format!("synthetic hook: {}; live agent: {}", synthetic.1, live.1),
    )
}

/// `recovery`, from the last sweep: when it ran, every how many seconds it is due,
/// and its error.
#[must_use]
pub fn recovery(last_at: Option<u64>, every: u64, error: Option<&str>, now: u64) -> Check {
    let name = "recovery";
    match (last_at, error) {
        (_, Some(e)) => check(name, Level::Failed, format!("the last sweep failed: {e}")),
        (None, None) => check(name, Level::Unverified, "no sweep has run yet"),
        (Some(at), None) if now.saturating_sub(at) > every.saturating_mul(2).max(5) => check(
            name,
            Level::Failed,
            format!("overdue: the last sweep ran {}s ago", now.saturating_sub(at)),
        ),
        (Some(at), None) => check(
            name,
            Level::Ok,
            format!("swept {}s ago, every {every}s", now.saturating_sub(at)),
        ),
    }
}

#[cfg(test)]
#[path = "health_tests.rs"]
mod tests;
