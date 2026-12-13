//! Interpret the *effective* interval in a verified workload statement.
//! These times guide monitoring and scheduling only. They grant no authority.
use contextos_contract::validation::{ContractTime, elapsed_millis};

#[derive(Debug, PartialEq, Eq)]
pub enum Window {
    Ended,
    CoversDeadline,
    Expired,
    Active { lifetime_ms: u64, remaining_ms: u64 },
}

impl Window {
    /// Older audit records may predate the admission deadline field.
    pub fn at(measured: &str, expires: &str, deadline: Option<&str>, now: &str) -> Option<Self> {
        let time = ContractTime::parse(now)?;
        let end = ContractTime::parse(expires)?;
        let start = ContractTime::parse(measured)?;
        if start > time || start >= end {
            return None;
        }
        if let Some(deadline) = deadline {
            let limit = ContractTime::parse(deadline)?;
            if limit <= time {
                return Some(Self::Ended);
            }
            if end >= limit {
                return Some(Self::CoversDeadline);
            }
        }
        if time >= end {
            return Some(Self::Expired);
        }
        Some(Self::Active {
            lifetime_ms: elapsed_millis(measured, expires)?,
            remaining_ms: elapsed_millis(now, expires)?,
        })
    }

    /// Alert in the final third of the measurement, up to five minutes ahead.
    pub fn warning(&self) -> bool {
        matches!(self, Self::Active { lifetime_ms, remaining_ms } if *remaining_ms <= (lifetime_ms / 3).min(300_000))
    }

    /// Aim for 55–65% through the interval, spread consistently by the
    /// verified statement digest. Poll at least every 30s for policy changes.
    pub fn delay_ms(&self, digest: &str) -> Option<u64> {
        match self {
            Self::Expired => Some(0),
            Self::Active {
                lifetime_ms,
                remaining_ms,
            } => {
                let byte = u64::from(u8::from_str_radix(digest.strip_prefix("sha256:")?.get(..2)?, 16).ok()?);
                let lead = lifetime_ms.saturating_mul(350 + byte * 100 / 255) / 1000;
                Some(remaining_ms.saturating_sub(lead).min(30_000))
            }
            Self::CoversDeadline => Some(30_000),
            Self::Ended => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warnings_follow_effective_time_and_never_outlive_the_run() {
        let at = |now, deadline| Window::at("2026-01-01T00:00:00Z", "2026-01-01T00:00:30Z", deadline, now).unwrap();
        let early = at("2026-01-01T00:00:15Z", None);
        assert!(!early.warning());
        assert_eq!(early.delay_ms("sha256:00"), Some(4500));
        assert_eq!(early.delay_ms("sha256:ff"), Some(1500));
        let due = at("2026-01-01T00:00:20Z", None);
        assert!(due.warning());
        assert_eq!(due.delay_ms("sha256:00"), Some(0));
        let expiry = "2026-01-01T00:00:30Z";
        assert_eq!(at(expiry, None), Window::Expired);
        assert_eq!(at(expiry, Some(expiry)), Window::Ended);
        assert_eq!(at("2026-01-01T00:00:25Z", Some(expiry)), Window::CoversDeadline);
        assert_eq!(at("2026-01-01T00:00:29.999999Z", None).delay_ms("sha256:00"), Some(0));
    }
}
