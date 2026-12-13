//! Project only confirmed intervals. The dashboard reevaluates them against
//! the clock at read time, even if an idle workload emits no further entries.
use super::{BTreeMap, Fleet, Value, json, s};
use contextos_audit::workload_window::Window;
use contextos_contract::validation::{ContractTime, add_contract_seconds, compare_contract_times, elapsed_millis};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Measurement {
    measured_at: String,
    expires_at: String,
    deadline: Option<String>,
    revision: u64,
    authorized: u64,
}

impl Measurement {
    pub(super) fn admitted(p: &Value) -> Option<Self> {
        let w = &p["release_gate"]["workload"];
        Some(Self {
            measured_at: s(&w["measured_at"])?.into(),
            expires_at: s(&w["expires_at"])?.into(),
            deadline: s(&p["deadline"]).map(str::to_owned),
            revision: 0,
            authorized: 0,
        })
    }

    pub(super) fn observe(&mut self, kind: &str, p: &Value) {
        if !matches!(kind, "workload_renewal_authorized" | "workload_renewed") {
            return;
        }
        let Some(revision) = p["current"]["revision"].as_u64() else {
            return;
        };
        self.authorized = self.authorized.max(revision);
        // A delayed confirmation can arrive after a later revision.
        if kind == "workload_renewed"
            && revision > self.revision
            && let (Some(start), Some(end)) = (s(&p["measured_at"]), s(&p["expires_at"]))
        {
            self.revision = revision;
            self.measured_at = start.into();
            self.expires_at = end.into();
        }
    }

    fn expiry(&self, max_age: Option<u64>) -> String {
        // A shorter live age limit can cut the last verified interval short.
        // A longer one cannot prove a later *signed* expiry.
        max_age
            .and_then(|age| add_contract_seconds(&self.measured_at, age))
            .filter(|end| compare_contract_times(end, &self.expires_at).is_some_and(std::cmp::Ordering::is_lt))
            .unwrap_or_else(|| self.expires_at.clone())
    }
}

/// The map identifies configured sources and whether their collectors are active.
pub(crate) fn alerts(fleet: &Fleet, sources: &BTreeMap<String, bool>, now: &str, stale_seconds: u64) -> Value {
    let mut stale = std::collections::BTreeSet::new();
    let mut admissions = 0u64;
    let mut enabled = 0usize;
    for (id, active) in sources {
        let Some(state) = fleet.sources.get(id) else {
            stale.insert(id);
            continue;
        };
        admissions += state.event_counts.get("run_admitted").copied().unwrap_or_default();
        let age = state.last_sync.as_deref().and_then(|at| elapsed_millis(at, now));
        if !active
            || state.broken.is_some()
            || state.last_error.is_some()
            || state.verified_to < state.head
            || age.is_none_or(|ms| ms / 1000 > stale_seconds)
        {
            stale.insert(id);
        }
        if state.deployment["guards"]["release_evaluations"]["workload_max_age_seconds"].is_number() {
            enabled += 1;
        }
    }
    let mut counts = BTreeMap::from([("expiring", 0usize), ("expired", 0), ("unconfirmed", 0), ("unknown", 0)]);
    let mut rows = Vec::new();
    let mut monitored = 0usize;
    let mut retained = 0u64;
    for run in fleet.runs.values().filter(|r| sources.contains_key(&r.source)) {
        retained += 1;
        let Some(w) = &run.measurement else { continue };
        if run.status != "running" {
            continue;
        }
        let Some(source) = fleet.sources.get(&run.source) else {
            continue;
        };
        let limit = source.deployment["guards"]["release_evaluations"]["workload_max_age_seconds"].as_u64();
        let expiry = w.expiry(limit);
        let window = Window::at(&w.measured_at, &expiry, w.deadline.as_deref(), now);
        if window == Some(Window::Ended) {
            continue;
        }
        monitored += 1;
        let risk = match window {
            _ if w.authorized > w.revision => "unconfirmed",
            _ if limit.is_none() => "unknown",
            Some(Window::Expired) => "expired",
            Some(win) if win.warning() => "expiring",
            None => "unknown",
            _ => continue,
        };
        *counts.entry(risk).or_default() += 1;
        rows.push((run, w, risk, expiry));
    }
    rows.sort_by(|(a, _, _, x), (b, _, _, y)| {
        ContractTime::parse(x)
            .cmp(&ContractTime::parse(y))
            .then_with(|| a.source.cmp(&b.source))
            .then_with(|| a.run_id.cmp(&b.run_id))
    });
    let total = rows.len();
    let first: Vec<_> = rows
        .into_iter()
        .take(crate::dashboard::TOP)
        .map(|(run, w, risk, expiry)| {
            json!({
                "source":run.source,"agent":run.agent,"run_id":run.run_id,"revision":w.revision,
                "state":risk,"expires_at":expiry,"stale":stale.contains(&run.source),
            })
        })
        .collect();
    json!({"generated_at":now,"monitored":monitored,"enabled_sources":enabled,"stale_sources":stale,
        "window_limited":admissions>retained,"total":total,"counts":counts,"alerts":first})
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fleet::tests::entry;

    fn fixture() -> Fleet {
        let mut fleet = Fleet::new(10, 48);
        fleet.apply(
            "eu",
            &entry(
                1,
                "run_admitted",
                json!({
                    "agent_id":"agt", "run_id":"r", "deadline":"2026-10-21T10:20:00Z",
                    "release_gate":{"workload":{"measured_at":"2026-10-21T10:00:00Z",
                    "expires_at":"2026-10-21T10:03:00Z","signature":"private"}}
                }),
            ),
        );
        fleet.apply(
            "eu",
            &entry(2, "run_lifecycle", json!({"run_id":"r","status":"running"})),
        );
        fleet.source("eu").deployment = json!({"guards":{"release_evaluations":{"workload_max_age_seconds":300}}});
        fleet.source("eu").last_sync = Some("2026-10-21T10:01:30Z".into());
        fleet
    }

    fn snapshot(f: &Fleet, now: &str) -> Value {
        alerts(f, &BTreeMap::from([("eu".into(), true)]), now, 60)
    }

    #[test]
    fn the_clock_raises_alerts_and_only_confirmation_or_completion_clears_them() {
        let mut fleet = fixture();
        let due = "2026-10-21T10:02:00Z";
        let expiry = "2026-10-21T10:03:00Z";
        assert_eq!(snapshot(&fleet, "2026-10-21T10:01:59Z")["total"], 0);
        let first = snapshot(&fleet, due);
        assert_eq!(first["counts"]["expiring"], 1);
        assert_eq!(first["alerts"][0]["stale"], false);
        assert!(!first.to_string().contains("private"));
        let later = snapshot(&fleet, expiry);
        assert_eq!(later["counts"]["expired"], 1);
        assert_eq!(later["alerts"][0]["stale"], true);
        let update =
            json!({"run_id":"r","current":{"revision":1},"measured_at":due,"expires_at":"2026-10-21T10:06:00Z"});
        fleet.apply("eu", &entry(3, "workload_renewal_authorized", update.clone()));
        assert_eq!(snapshot(&fleet, expiry)["counts"]["unconfirmed"], 1);
        fleet.apply("eu", &entry(4, "workload_renewed", update));
        assert_eq!(snapshot(&fleet, expiry)["total"], 0);
        assert_eq!(snapshot(&fleet, "2026-10-21T10:20:00Z")["monitored"], 0);
        fleet.apply(
            "eu",
            &entry(5, "run_lifecycle", json!({"run_id":"r","status":"completed"})),
        );
        assert_eq!(snapshot(&fleet, expiry)["monitored"], 0);
    }

    #[test]
    fn the_fleet_discloses_missing_sources_and_evicted_runs() {
        let mut f = fixture();
        f.recent_runs = 1;
        f.apply("eu", &entry(3, "run_admitted", json!({"run_id":"y","agent_id":"b"})));
        let view = alerts(
            &f,
            &BTreeMap::from([("eu".into(), false), ("us".into(), true)]),
            "2026-10-21T10:02:10Z",
            60,
        );
        assert_eq!(view["stale_sources"], json!(["eu", "us"]));
        assert_eq!(view["window_limited"], true);
        assert_eq!(view["monitored"], 0);
    }

    #[test]
    fn a_late_confirmation_never_rolls_the_measurement_back() {
        let mut f = fixture();
        for revision in [2, 1] {
            f.apply(
                "eu",
                &entry(
                    revision + 2,
                    "workload_renewed",
                    json!({"run_id":"r",
                "current":{"revision":revision},"measured_at":"2026-10-21T10:02:00Z",
                "expires_at":"2026-10-21T10:06:00Z"}),
                ),
            );
        }
        let w = f.run("eu", "r").unwrap().measurement.as_ref().unwrap();
        assert_eq!(w.revision, 2);
        assert_eq!(w.expiry(Some(120)), "2026-10-21T10:04:00Z");
        assert_eq!(w.expiry(Some(600)), "2026-10-21T10:06:00Z");
    }
}
