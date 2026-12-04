//! `ctx scan-findings gate`: whether a commit can ship, given what the scanners found
//! and what was decided about it, and the release evidence that says why.
//!
//! The gate fails when:
//!
//! - a scanner has no scan of the commit being released (`scan_of_other_commit`), or
//!   there is no scan at all (`no_scan`);
//! - a finding at or above the blocking severity is open (`open`), or silenced by an
//!   inline suppression no one reviewed (`suppressed_in_source`): an agent can add a
//!   suppression comment as easily as a fix;
//! - a finding recorded as fixed is still reported (`fix_not_effective`), or a
//!   blocking one was fixed without test evidence (`fix_untested`) or without a
//!   reviewer other than its author (`fix_unreviewed`, `self_reviewed`);
//! - a risk acceptance still in use has expired (`acceptance_expired`), runs longer
//!   than the policy allows (`acceptance_too_long`) or was approved by who asked
//!   (`self_approved`).

use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::Failure;
use crate::scan_findings::{Disposition, Finding, Ledger, days, load, now, summary};
use crate::scan_sarif::rank;

pub(crate) const EVIDENCE_SCHEMA: &str = "contextos.release_evidence.scan_findings.v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Policy {
    /// Findings at or above this severity block a release.
    pub block_severity: String,
    /// A fix of a blocking finding needs test evidence.
    pub require_tests: bool,
    /// A fix of a blocking finding needs a reviewer other than its author.
    pub require_review: bool,
    /// The longest a risk acceptance may run, from when it was recorded.
    pub max_accept_days: i64,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            block_severity: "high".into(),
            require_tests: true,
            require_review: true,
            max_accept_days: 90,
        }
    }
}

fn failure(finding: Option<&Finding>, reason: &str, detail: String) -> Value {
    match finding {
        Some(f) => json!({
            "finding": f.observed.id, "rule": f.observed.rule, "scanner": f.observed.scanner,
            "severity": f.observed.severity, "location": f.observed.location,
            "reason": reason, "detail": detail,
        }),
        None => json!({"reason": reason, "detail": detail}),
    }
}

fn check_finding(f: &Finding, block: usize, policy: &Policy, today: i64, failures: &mut Vec<Value>) {
    let blocking = rank(&f.observed.severity).unwrap_or(0) >= block;
    match &f.disposition {
        None if f.present && blocking => {
            let (reason, detail) = if f.observed.suppressed {
                (
                    "suppressed_in_source",
                    "silenced by an inline suppression; record it as a false positive or an accepted risk",
                )
            } else {
                ("open", "open at or above the blocking severity")
            };
            failures.push(failure(Some(f), reason, detail.into()));
        }
        None => {}
        Some(Disposition::Fixed {
            commit,
            tests,
            author,
            reviewed_by,
            ..
        }) => {
            if f.present {
                failures.push(failure(
                    Some(f),
                    "fix_not_effective",
                    format!("recorded as fixed by {commit}, still reported by the latest scan"),
                ));
            }
            if blocking && policy.require_tests && tests.as_deref().is_none_or(str::is_empty) {
                failures.push(failure(Some(f), "fix_untested", "no test evidence for the fix".into()));
            }
            match reviewed_by {
                Some(r) if r == author => {
                    failures.push(failure(
                        Some(f),
                        "self_reviewed",
                        format!("{author} reviewed their own fix"),
                    ));
                }
                None if blocking && policy.require_review => {
                    failures.push(failure(
                        Some(f),
                        "fix_unreviewed",
                        "no independent review of the fix".into(),
                    ));
                }
                _ => {}
            }
        }
        Some(Disposition::Accepted {
            requested_by,
            approved_by,
            until,
            at,
            ..
        }) if f.present => {
            if approved_by == requested_by {
                failures.push(failure(
                    Some(f),
                    "self_approved",
                    format!("{approved_by} approved their own request"),
                ));
            }
            match (days(until), days(at)) {
                (Some(end), _) if end <= today => {
                    failures.push(failure(
                        Some(f),
                        "acceptance_expired",
                        format!("accepted until {until}"),
                    ));
                }
                (Some(end), Some(start)) if end - start > policy.max_accept_days => {
                    failures.push(failure(
                        Some(f),
                        "acceptance_too_long",
                        format!(
                            "accepted for {} days; the policy allows {}",
                            end - start,
                            policy.max_accept_days
                        ),
                    ));
                }
                (None, _) => failures.push(failure(
                    Some(f),
                    "acceptance_expired",
                    format!("unreadable date {until}"),
                )),
                _ => {}
            }
        }
        Some(_) => {}
    }
}

/// The gate's verdict and the release evidence for `commit`, on `today` (days since
/// 1970-01-01).
pub(crate) fn evaluate(ledger: &Ledger, commit: &str, policy: &Policy, today: i64) -> Result<Value, String> {
    let block =
        rank(&policy.block_severity).ok_or_else(|| format!("unknown block_severity `{}`", policy.block_severity))?;
    let latest = ledger.latest_scans();
    let mut failures = Vec::new();
    if latest.is_empty() {
        failures.push(failure(None, "no_scan", "the ledger holds no scan".into()));
    }
    for scan in latest.values().filter(|s| s.commit != commit) {
        failures.push(failure(
            None,
            "scan_of_other_commit",
            format!("{} last scanned {}, not {commit}", scan.scanner, scan.commit),
        ));
    }
    for finding in ledger.findings.values() {
        check_finding(finding, block, policy, today, &mut failures);
    }
    let decided = |state: &str| -> Vec<Value> {
        ledger
            .findings
            .values()
            .filter(|f| f.disposition.as_ref().is_some_and(|d| d.state() == state))
            .map(|f| {
                json!({"finding": f.observed.id, "rule": f.observed.rule, "scanner": f.observed.scanner,
                    "severity": f.observed.severity, "present": f.present, "decision": f.disposition})
            })
            .collect()
    };
    Ok(json!({
        "schema": EVIDENCE_SCHEMA,
        "commit": commit,
        "passed": failures.is_empty(),
        "policy": policy,
        "scans": latest,
        "summary": summary(ledger),
        "failures": failures,
        "fixed": decided("fixed"),
        "accepted": decided("accepted"),
        "false_positives": decided("false_positive"),
    }))
}

pub(crate) fn gate(
    ledger_path: &Path,
    commit: &str,
    policy: Option<&Path>,
    out: Option<&Path>,
) -> Result<Value, Failure> {
    let ledger = load(ledger_path, false)?;
    let policy: Policy = match policy {
        Some(path) => {
            let bytes = std::fs::read(path).map_err(|e| Failure::Usage(format!("{}: {e}", path.display())))?;
            serde_json::from_slice(&bytes).map_err(|e| Failure::Usage(format!("{}: {e}", path.display())))?
        }
        None => Policy::default(),
    };
    let at = now();
    let mut evidence = evaluate(&ledger, commit, &policy, days(&at).unwrap_or_default()).map_err(Failure::Usage)?;
    let ledger_bytes = std::fs::read(ledger_path).unwrap_or_default();
    evidence["evaluated_at"] = json!(at);
    evidence["ledger_sha256"] = json!(format!("sha256:{}", hex::encode(Sha256::digest(&ledger_bytes))));
    if let Some(out) = out {
        let text = serde_json::to_string_pretty(&evidence).unwrap_or_default() + "\n";
        std::fs::write(out, text).map_err(|e| Failure::Usage(format!("{}: {e}", out.display())))?;
    }
    if evidence["passed"] == true {
        Ok(evidence)
    } else {
        Err(Failure::Rejected(evidence))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan_findings::ScanRecord;
    use crate::scan_sarif::{Observed, Scan};

    const TODAY: &str = "2026-12-04";

    fn observed(id: &str, severity: &str) -> Observed {
        Observed {
            id: id.into(),
            scanner: "semgrep".into(),
            rule: "rule".into(),
            severity: severity.into(),
            message: String::new(),
            location: None,
            suppressed: false,
        }
    }

    fn scanned(ledger: &mut Ledger, commit: &str, results: Vec<Observed>) {
        let record = ScanRecord {
            scanner: "semgrep".into(),
            commit: commit.into(),
            at: format!("{TODAY}T00:00:00.000000Z"),
            report_sha256: String::new(),
            results: results.len(),
        };
        ledger.fold(
            Scan {
                scanner: "semgrep".into(),
                results,
            },
            record,
        );
    }

    fn reasons(ledger: &Ledger, commit: &str) -> Vec<String> {
        let evidence = evaluate(ledger, commit, &Policy::default(), days(TODAY).unwrap()).unwrap();
        let mut r: Vec<String> = evidence["failures"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["reason"].as_str().unwrap().to_string())
            .collect();
        r.sort();
        r
    }

    fn fixed(tests: Option<&str>, reviewed_by: Option<&str>) -> Disposition {
        Disposition::Fixed {
            commit: "c2".into(),
            change: Some("#12".into()),
            tests: tests.map(Into::into),
            author: "agent".into(),
            reviewed_by: reviewed_by.map(Into::into),
            agent_session: None,
            at: format!("{TODAY}T00:00:00Z"),
        }
    }

    #[test]
    fn open_blocking_findings_and_stale_scans_fail() {
        let mut ledger = Ledger::default();
        assert_eq!(reasons(&ledger, "c1"), ["no_scan"]);
        scanned(&mut ledger, "c1", vec![observed("a", "high"), observed("b", "medium")]);
        assert_eq!(reasons(&ledger, "c1"), ["open"], "medium is below the default block");
        assert_eq!(reasons(&ledger, "c2"), ["open", "scan_of_other_commit"]);
        let mut silenced = observed("a", "high");
        silenced.suppressed = true;
        scanned(&mut ledger, "c1", vec![silenced]);
        assert_eq!(reasons(&ledger, "c1"), ["suppressed_in_source"]);
    }

    #[test]
    fn fixes_need_tests_an_independent_review_and_to_work() {
        let mut ledger = Ledger::default();
        scanned(&mut ledger, "c1", vec![observed("a", "critical")]);
        ledger.findings.get_mut("a").unwrap().disposition = Some(fixed(None, None));
        assert_eq!(
            reasons(&ledger, "c1"),
            ["fix_not_effective", "fix_unreviewed", "fix_untested"]
        );
        scanned(&mut ledger, "c2", vec![]);
        assert_eq!(reasons(&ledger, "c2"), ["fix_unreviewed", "fix_untested"]);
        ledger.findings.get_mut("a").unwrap().disposition = Some(fixed(Some("ci/run/1"), Some("agent")));
        assert_eq!(reasons(&ledger, "c2"), ["self_reviewed"]);
        ledger.findings.get_mut("a").unwrap().disposition = Some(fixed(Some("ci/run/1"), Some("reviewer")));
        assert_eq!(reasons(&ledger, "c2"), Vec::<String>::new());
    }

    #[test]
    fn acceptances_expire_and_are_bounded() {
        let mut ledger = Ledger::default();
        scanned(&mut ledger, "c1", vec![observed("a", "high")]);
        let accept = |until: &str, at: &str, by: &str| Disposition::Accepted {
            reason: "vendor patch pending".into(),
            requested_by: "dev".into(),
            approved_by: by.into(),
            until: until.into(),
            at: at.into(),
        };
        let f = ledger.findings.get_mut("a").unwrap();
        f.disposition = Some(accept("2027-01-31", "2026-12-01", "lead"));
        assert_eq!(reasons(&ledger, "c1"), Vec::<String>::new());
        let f = ledger.findings.get_mut("a").unwrap();
        f.disposition = Some(accept("2026-12-04", "2026-11-01", "lead"));
        assert_eq!(reasons(&ledger, "c1"), ["acceptance_expired"]);
        let f = ledger.findings.get_mut("a").unwrap();
        f.disposition = Some(accept("2027-12-01", "2026-12-01", "dev"));
        assert_eq!(reasons(&ledger, "c1"), ["acceptance_too_long", "self_approved"]);
        // Gone from the scan: the acceptance no longer matters.
        scanned(&mut ledger, "c1", vec![]);
        assert_eq!(reasons(&ledger, "c1"), Vec::<String>::new());
    }
}
