//! Remediation targets use elapsed UTC hours from first detection. A change of
//! owner, escalation or temporary waiver never resets the original clock.

use contextos_contract::validation::{elapsed_millis, format_unix_micros};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Targets {
    pub critical: u32,
    pub high: u32,
    pub medium: u32,
    pub low: u32,
}

impl Default for Targets {
    fn default() -> Self {
        Self {
            critical: 24,
            high: 72,
            medium: 336,
            low: 720,
        }
    }
}

impl Targets {
    pub(crate) fn validate(&self) -> Result<(), String> {
        let hours = [self.critical, self.high, self.medium, self.low];
        if self.critical == 0 || self.low > 8760 || !hours.is_sorted() {
            return Err("finding_target_hours must be 1 to 8760 hours in ascending order from critical to low".into());
        }
        Ok(())
    }

    pub(crate) fn deadline(&self, severity: &str, tracked: &Value, now: &str) -> Option<Deadline> {
        let hours = match severity {
            "critical" => self.critical,
            "high" => self.high,
            "medium" => self.medium,
            "low" => self.low,
            _ => return None,
        };
        if tracked["status"] != "open" {
            return None;
        }
        let first = tracked["first_seen"].as_str()?;
        let age = elapsed_millis(first, now)?;
        let start = elapsed_millis("1970-01-01T00:00:00Z", first)?;
        let interval = u64::from(hours) * 3_600_000;
        let due = i64::try_from(start.checked_add(interval)?.checked_mul(1000)?).ok()?;
        Some(Deadline {
            due_at: format_unix_micros(due),
            overdue: age >= interval,
        })
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct Deadline {
    pub due_at: String,
    pub overdue: bool,
}

pub(crate) fn teams(views: &[crate::governance::AgentView]) -> std::collections::BTreeMap<&str, &str> {
    views
        .iter()
        .filter_map(|v| Some((v.key.as_str(), v.declaration.as_ref()?["team"].as_str()?)))
        .collect()
}

#[derive(Default, Serialize)]
pub(crate) struct Summary {
    pub open: usize,
    pub unassigned: usize,
    pub overdue: usize,
    pub untracked: usize,
    pub critical: usize,
    pub high: usize,
}

impl Summary {
    pub(crate) fn count(&mut self, severity: &str, owner: Option<&str>, deadline: Option<&Deadline>) {
        self.open += 1;
        self.unassigned += usize::from(owner.is_none());
        self.overdue += usize::from(deadline.is_some_and(|d| d.overdue));
        self.untracked += usize::from(deadline.is_none());
        self.critical += usize::from(severity == "critical");
        self.high += usize::from(severity == "high");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn deadlines_follow_first_detection_and_escalation_across_months() {
        let targets = Targets::default();
        let row = json!({"status":"open","first_seen":"2028-02-28T23:47:00.123000Z","owner":"maya"});
        let now = "2028-02-29T23:47:00.123000Z";
        let high = targets.deadline("high", &row, now).unwrap();
        assert_eq!(high.due_at, "2028-03-02T23:47:00.123000Z");
        assert!(!high.overdue);
        assert!(targets.deadline("critical", &row, now).unwrap().overdue);
        assert!(targets.deadline("critical", &row, "2026-01-01T00:00:00Z").is_none());
        assert!(targets.deadline("critical", &Value::Null, now).is_none());
        for invalid in ["critical=0", "medium=900", "low=8761"] {
            assert!(toml::from_str::<Targets>(invalid).unwrap().validate().is_err());
        }
    }
}
