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
//!   (`self_approved`);
//! - with `scan_keys`, a scanner's latest scan is not signed by one of them
//!   (`scan_unsigned`), or the ledger no longer says what the signed scan reported
//!   (`ledger_mismatch`); with `decision_keys`, a decision is not signed by the person
//!   it names as deciding it (`decision_unsigned`);
//! - with `require_links`, a blocking fix's change or test evidence is not a link
//!   (`fix_unlinked`);
//! - the commit asked for is not the one checked out (`not_head`).
//!
//! Names are compared without case or spacing (`Agent` reviewing `agent` is
//! self-review).

use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use contextos_endpoint::bundle::TrustedKey;

use crate::Failure;
use crate::scan_findings::{Disposition, Finding, Ledger, days, load, now, summary};
use crate::scan_sarif::rank;
use crate::scan_sign::{decision_valid, same_person, scan_valid};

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
    /// A blocking fix's change and test evidence must be links (`https://…`).
    pub require_links: bool,
    /// Keys whose signature a scanner's latest scan must carry (the CI run's).
    pub scan_keys: Vec<TrustedKey>,
    /// Keys of the people who may decide findings; each decision must be signed by
    /// the one it names.
    pub decision_keys: Vec<TrustedKey>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            block_severity: "high".into(),
            require_tests: true,
            require_review: true,
            max_accept_days: 90,
            require_links: false,
            scan_keys: Vec::new(),
            decision_keys: Vec::new(),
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
            change,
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
            if blocking && policy.require_links {
                let link = |v: &Option<String>| v.as_deref().is_some_and(|v| v.starts_with("https://"));
                if !link(tests) || !link(change) {
                    failures.push(failure(
                        Some(f),
                        "fix_unlinked",
                        "the change and its test evidence must be links".into(),
                    ));
                }
            }
            if blocking && policy.require_tests && tests.as_deref().is_none_or(str::is_empty) {
                failures.push(failure(Some(f), "fix_untested", "no test evidence for the fix".into()));
            }
            match reviewed_by {
                Some(r) if same_person(r, author) => {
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
            if same_person(approved_by, requested_by) {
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

/// What the policy's keys require of the ledger.
fn signatures(ledger: &Ledger, policy: &Policy, failures: &mut Vec<Value>) {
    if !policy.scan_keys.is_empty() {
        for scan in ledger.latest_scans().values() {
            if !scan_valid(scan, &policy.scan_keys) {
                failures.push(failure(
                    None,
                    "scan_unsigned",
                    format!("{}'s latest scan is not signed by a trusted key", scan.scanner),
                ));
                continue;
            }
            let mut signed: Vec<&str> = scan.findings.iter().map(String::as_str).collect();
            let mut present: Vec<&str> = ledger
                .findings
                .values()
                .filter(|f| f.present && f.observed.scanner == scan.scanner)
                .map(|f| f.observed.id.as_str())
                .collect();
            signed.sort_unstable();
            signed.dedup();
            present.sort_unstable();
            if signed != present {
                failures.push(failure(
                    None,
                    "ledger_mismatch",
                    format!(
                        "the ledger's open findings for {} differ from what its signed scan reported",
                        scan.scanner
                    ),
                ));
            }
        }
    }
    if !policy.decision_keys.is_empty() {
        for f in ledger.findings.values() {
            if let Some(d) = &f.disposition
                && !decision_valid(&f.observed.id, d, f.decision_signature.as_ref(), &policy.decision_keys)
            {
                failures.push(failure(
                    Some(f),
                    "decision_unsigned",
                    format!(
                        "the {} decision is not signed by {}",
                        d.state(),
                        d.decider().unwrap_or("a reviewer")
                    ),
                ));
            }
        }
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
    signatures(ledger, policy, &mut failures);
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

pub(crate) struct GateArgs<'a> {
    pub ledger: &'a Path,
    pub commit: Option<&'a str>,
    pub policy: Option<&'a Path>,
    pub out: Option<&'a Path>,
    /// (environment variable holding the seed, key id)
    pub signing: Option<(&'a str, &'a str)>,
}

/// The checked-out commit, when the working directory is a Git repository.
fn head() -> Option<String> {
    let out = std::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
        .filter(|h| !h.is_empty())
}

pub(crate) fn gate(args: &GateArgs<'_>) -> Result<Value, Failure> {
    let usage = |path: &Path, e: &dyn std::fmt::Display| Failure::Usage(format!("{}: {e}", path.display()));
    let ledger = load(args.ledger, false)?;
    let policy: Policy = match args.policy {
        Some(path) => {
            let bytes = std::fs::read(path).map_err(|e| usage(path, &e))?;
            serde_json::from_slice(&bytes).map_err(|e| usage(path, &e))?
        }
        None => Policy::default(),
    };
    let key = args
        .signing
        .map(|(env, kid)| crate::scan_sign::seed_key(env).map(|k| (kid, k)))
        .transpose()
        .map_err(Failure::Usage)?;
    let head = head();
    let commit = match (args.commit, &head) {
        (Some(c), _) => c.to_string(),
        (None, Some(h)) => h.clone(),
        (None, None) => return Err(Failure::Usage("--commit is needed outside a Git checkout".into())),
    };
    let at = now();
    let mut evidence = evaluate(&ledger, &commit, &policy, days(&at).unwrap_or_default()).map_err(Failure::Usage)?;
    if let Some(head) = head.filter(|h| !h.starts_with(&commit) && !commit.starts_with(h.as_str())) {
        if let Some(failures) = evidence["failures"].as_array_mut() {
            failures.push(failure(
                None,
                "not_head",
                format!("{commit} is not the checked-out commit {head}"),
            ));
        }
        evidence["passed"] = json!(false);
    }
    let ledger_bytes = std::fs::read(args.ledger).unwrap_or_default();
    evidence["evaluated_at"] = json!(at);
    evidence["ledger_sha256"] = json!(format!("sha256:{}", hex::encode(Sha256::digest(&ledger_bytes))));
    if let Some((kid, key)) = &key {
        crate::scan_sign::sign_evidence(&mut evidence, kid, key).map_err(Failure::Usage)?;
    }
    if let Some(out) = args.out {
        let text = serde_json::to_string_pretty(&evidence).unwrap_or_default() + "\n";
        std::fs::write(out, text).map_err(|e| usage(out, &e))?;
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
            findings: results.iter().map(|o| o.id.clone()).collect(),
            signature: None,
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
        reasons_with(ledger, commit, &Policy::default())
    }

    fn reasons_with(ledger: &Ledger, commit: &str, policy: &Policy) -> Vec<String> {
        let evidence = evaluate(ledger, commit, policy, days(TODAY).unwrap()).unwrap();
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
        ledger.findings.get_mut("a").unwrap().disposition = Some(fixed(Some("ci/run/1"), Some(" Agent ")));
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

    #[test]
    fn trusted_keys_bind_scans_and_decisions() {
        use contextos_endpoint::fleet::DeviceKey;
        let ci = DeviceKey::from_seed([2; 32]);
        let lead = DeviceKey::from_seed([3; 32]);
        let trust = |kid: &str, key: &DeviceKey| TrustedKey {
            kid: kid.into(),
            public_key: key.public_key(),
        };
        let policy = Policy {
            scan_keys: vec![trust("ci", &ci)],
            decision_keys: vec![trust("lead", &lead)],
            ..Policy::default()
        };
        let mut ledger = Ledger::default();
        scanned(&mut ledger, "c1", vec![observed("a", "high")]);
        assert_eq!(reasons_with(&ledger, "c1", &policy), ["open", "scan_unsigned"]);
        let last = ledger.scans.last_mut().unwrap();
        crate::scan_sign::sign_scan(last, "ci", &ci).unwrap();
        assert_eq!(reasons_with(&ledger, "c1", &policy), ["open"]);
        // Edited by hand after the signed scan: no longer what the scanner said.
        ledger.findings.get_mut("a").unwrap().present = false;
        assert_eq!(reasons_with(&ledger, "c1", &policy), ["ledger_mismatch"]);
        ledger.findings.get_mut("a").unwrap().present = true;
        let decision = Disposition::FalsePositive {
            reason: "constant input".into(),
            reviewed_by: "Lead".into(),
            at: format!("{TODAY}T00:00:00Z"),
        };
        ledger.findings.get_mut("a").unwrap().disposition = Some(decision.clone());
        assert_eq!(reasons_with(&ledger, "c1", &policy), ["decision_unsigned"]);
        let signature = crate::scan_sign::sign_decision("a", &decision, "lead", &lead).unwrap();
        ledger.findings.get_mut("a").unwrap().decision_signature = Some(signature);
        assert_eq!(reasons_with(&ledger, "c1", &policy), Vec::<String>::new());
    }
}
