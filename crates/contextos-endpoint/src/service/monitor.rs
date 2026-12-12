//! The service's continuous health checks (see [`crate::health`]): run with every
//! sweep and on every `health` request, so recovery, leases, holds, policy
//! freshness, integration evidence, state integrity and connectivity are known
//! without waiting for an agent to act.

use super::{Service, fingerprint, lock};
use crate::health::{self, Check, Health, Level};
use crate::service::state::Protection;

/// How often the state integrity check (journals, trusted files) runs again.
pub const INTEGRITY_SECS: u64 = 600;

#[derive(Debug, Default)]
pub(super) struct Monitor {
    integrity: Option<(u64, Check)>,
}

impl Service {
    /// Runs every check now; the integrity check at most every [`INTEGRITY_SECS`].
    /// The timer runs them with each sweep, so a failure is found without a
    /// request; [`Service::health`] runs them for each request.
    pub(super) fn check_health(&self, now: u64) -> Health {
        let store = crate::store::Store::new(self.dir.clone());
        let counters = lock(&self.counters).clone();
        let (every, source, current) = {
            let loaded = self.read();
            (
                loaded.policy.service.sweep_secs,
                loaded.source.clone(),
                loaded.fingerprint == fingerprint(&self.dir),
            )
        };
        let mut checks = vec![health::recovery(
            counters.last_sweep_at,
            every,
            counters.last_sweep_error.as_deref(),
            now,
        )];
        checks.extend(health::ledger(&store, now, &|op| self.lease_held(op)));
        checks.push(health::holds(&store, now));
        checks.push(health::policy_freshness(&source, Some(current), now));
        checks.push(health::integration(&self.dir, None, "service", now));
        checks.push(self.integrity(now));
        checks.push(health::connectivity(&self.dir, now));
        Health::of(now, checks)
    }

    /// `state_integrity`, with the state's protection checked on every call.
    fn integrity(&self, now: u64) -> Check {
        let cached = lock(&self.monitor)
            .integrity
            .clone()
            .filter(|(at, _)| *at <= now && now - at < INTEGRITY_SECS);
        let found = cached.map_or_else(
            || {
                let found = health::integrity(&self.dir);
                lock(&self.monitor).integrity = Some((now, found.clone()));
                found
            },
            |(_, c)| c,
        );
        match self.protection() {
            Protection::Violated(reason) => Check {
                level: Level::Failed,
                detail: format!("the state is not protected: {reason}; {}", found.detail),
                ..found
            },
            _ => found,
        }
    }
}
