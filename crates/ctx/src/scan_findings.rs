//! `ctx scan-findings`: a ledger of what security scanners found in a repository and
//! what was decided about each finding, and a release gate over it.
//!
//! Scanners write SARIF; `import` folds each report into the ledger, a JSON file
//! kept with the repository so its changes are reviewed like code. A finding keeps
//! its id across scans (see [`crate::scan_sarif`]) and is either open, fixed (by a
//! commit, with test evidence, an independent reviewer and, when a coding agent made
//! the fix, its verified endpoint journal), accepted as a risk (approved by someone
//! other than who asked, until a date), or a false positive (with a reviewer). The
//! gate ([`crate::scan_gate`]) decides whether a commit can ship and writes the
//! release evidence.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::Failure;
use crate::scan_args::{Disposition as Decided, ScanFindingsCommand};
use crate::scan_sarif::{Observed, SEVERITIES, rank};
use crate::scan_sign::{Signature, same_person};

pub(crate) const LEDGER_SCHEMA: &str = "contextos.scan_findings.v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ScanRecord {
    pub scanner: String,
    pub commit: String,
    pub at: String,
    pub report_sha256: String,
    pub results: usize,
    /// The ids of the findings the scan reported.
    #[serde(default)]
    pub findings: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<Signature>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Seen {
    pub commit: String,
    pub at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct AgentSession {
    pub session: String,
    pub entries: u64,
    pub head: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Disposition {
    Fixed {
        commit: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        change: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tests: Option<String>,
        author: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reviewed_by: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        agent_session: Option<AgentSession>,
        at: String,
    },
    Accepted {
        reason: String,
        requested_by: String,
        approved_by: String,
        until: String,
        at: String,
    },
    FalsePositive {
        reason: String,
        reviewed_by: String,
        at: String,
    },
}

impl Disposition {
    /// Who the decision names as deciding it: the reviewer of a fix or of a false
    /// positive, the approver of a risk.
    pub(crate) fn decider(&self) -> Option<&str> {
        match self {
            Self::Fixed { reviewed_by, .. } => reviewed_by.as_deref(),
            Self::Accepted { approved_by, .. } => Some(approved_by),
            Self::FalsePositive { reviewed_by, .. } => Some(reviewed_by),
        }
    }

    pub(crate) fn state(&self) -> &'static str {
        match self {
            Self::Fixed { .. } => "fixed",
            Self::Accepted { .. } => "accepted",
            Self::FalsePositive { .. } => "false_positive",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Finding {
    #[serde(flatten)]
    pub observed: Observed,
    pub first_seen: Seen,
    pub last_seen: Seen,
    /// Reported by the scanner's latest scan.
    pub present: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disposition: Option<Disposition>,
    /// The decider's signature over the finding and its disposition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision_signature: Option<Signature>,
    /// Every disposition recorded or withdrawn, oldest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history: Vec<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Ledger {
    pub schema: String,
    #[serde(default)]
    pub scans: Vec<ScanRecord>,
    #[serde(default)]
    pub findings: BTreeMap<String, Finding>,
}

impl Default for Ledger {
    fn default() -> Self {
        Self {
            schema: LEDGER_SCHEMA.into(),
            scans: Vec::new(),
            findings: BTreeMap::new(),
        }
    }
}

impl Ledger {
    /// Each scanner's latest scan.
    pub(crate) fn latest_scans(&self) -> BTreeMap<&str, &ScanRecord> {
        let mut latest = BTreeMap::new();
        for scan in &self.scans {
            latest.insert(scan.scanner.as_str(), scan);
        }
        latest
    }

    /// Folds one scanner's scan of `commit` into the ledger.
    pub(crate) fn fold(&mut self, scan: crate::scan_sarif::Scan, record: ScanRecord) {
        let seen = Seen {
            commit: record.commit.clone(),
            at: record.at.clone(),
        };
        for finding in self
            .findings
            .values_mut()
            .filter(|f| f.observed.scanner == scan.scanner)
        {
            finding.present = false;
        }
        for observed in scan.results {
            if let Some(finding) = self.findings.get_mut(&observed.id) {
                finding.observed = observed;
                finding.last_seen = seen.clone();
                finding.present = true;
            } else {
                let id = observed.id.clone();
                let finding = Finding {
                    observed,
                    first_seen: seen.clone(),
                    last_seen: seen.clone(),
                    present: true,
                    disposition: None,
                    decision_signature: None,
                    history: Vec::new(),
                };
                self.findings.insert(id, finding);
            }
        }
        self.scans.push(record);
    }
}

fn usage(message: impl Into<String>) -> Failure {
    Failure::Usage(message.into())
}

pub(crate) fn now() -> String {
    let micros = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_micros()).unwrap_or(i64::MAX));
    contextos_contract::validation::format_unix_micros(micros)
}

/// Days since 1970-01-01 of a `YYYY-MM-DD` date (or the date part of a timestamp).
pub(crate) fn days(date: &str) -> Option<i64> {
    let date = date.get(..10)?;
    let mut parts = date.split('-');
    let (y, m, d): (i64, i64, i64) = (
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
    );
    if date.as_bytes()[4] != b'-' || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    // Days from civil, proleptic Gregorian.
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

pub(crate) fn load(path: &Path, missing_ok: bool) -> Result<Ledger, Failure> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && missing_ok => return Ok(Ledger::default()),
        Err(e) => return Err(usage(format!("{}: {e}", path.display()))),
    };
    let ledger: Ledger = serde_json::from_slice(&bytes).map_err(|e| usage(format!("{}: {e}", path.display())))?;
    if ledger.schema != LEDGER_SCHEMA {
        return Err(usage(format!("{}: not a {LEDGER_SCHEMA} ledger", path.display())));
    }
    Ok(ledger)
}

fn save(path: &Path, ledger: &Ledger) -> Result<(), Failure> {
    let mut text = serde_json::to_string_pretty(ledger).map_err(|e| usage(e.to_string()))?;
    text.push('\n');
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, text)
        .and_then(|()| std::fs::rename(&tmp, path))
        .map_err(|e| usage(format!("{}: {e}", path.display())))
}

fn import(
    sarif: &[PathBuf],
    ledger_path: &Path,
    commit: &str,
    signing: Option<(&str, &str)>,
) -> Result<Value, Failure> {
    let key = signing
        .map(|(env, kid)| crate::scan_sign::seed_key(env).map(|k| (kid, k)))
        .transpose()
        .map_err(usage)?;
    let mut ledger = load(ledger_path, true)?;
    let at = now();
    let mut imported = Vec::new();
    for path in sarif {
        let bytes = std::fs::read(path).map_err(|e| usage(format!("{}: {e}", path.display())))?;
        let report: Value = serde_json::from_slice(&bytes).map_err(|e| usage(format!("{}: {e}", path.display())))?;
        let digest = format!("sha256:{}", hex::encode(Sha256::digest(&bytes)));
        for scan in crate::scan_sarif::read(&report).map_err(|e| usage(format!("{}: {e}", path.display())))? {
            let mut record = ScanRecord {
                scanner: scan.scanner.clone(),
                commit: commit.into(),
                at: at.clone(),
                report_sha256: digest.clone(),
                results: scan.results.len(),
                findings: scan.results.iter().map(|o| o.id.clone()).collect(),
                signature: None,
            };
            if let Some((kid, key)) = &key {
                crate::scan_sign::sign_scan(&mut record, kid, key).map_err(usage)?;
            }
            imported.push(json!({"scanner": record.scanner, "results": record.results}));
            ledger.fold(scan, record);
        }
    }
    let new = ledger
        .findings
        .values()
        .filter(|f| f.present && f.first_seen.at == at)
        .count();
    save(ledger_path, &ledger)?;
    let mut result = json!({"imported": imported, "new_findings": new, "summary": summary(&ledger)});
    if let Some((kid, key)) = &key {
        result["signed_by"] = json!({"kid": kid, "public_key": key.public_key()});
    }
    Ok(result)
}

fn verify_session(session: &str) -> Result<AgentSession, Failure> {
    let store = contextos_endpoint::store::Store::new(crate::endpoint::state_dir());
    let path = store.session_dir(session).join("journal.jsonl");
    let (entries, head) =
        contextos_endpoint::store::verify_journal(&path).map_err(|e| usage(format!("agent session {session}: {e}")))?;
    if entries == 0 {
        return Err(usage(format!("agent session {session}: the journal is empty")));
    }
    Ok(AgentSession {
        session: session.into(),
        entries,
        head,
    })
}

fn decide(decided: Decided, at: String) -> Result<Disposition, Failure> {
    let today = days(&at).unwrap_or_default();
    Ok(match decided {
        Decided::Fixed {
            commit,
            change,
            tests,
            author,
            reviewed_by,
            agent_session,
        } => {
            if reviewed_by.as_deref().is_some_and(|r| same_person(r, &author)) {
                return Err(usage("the reviewer must not be the author of the fix"));
            }
            let agent_session = agent_session.as_deref().map(verify_session).transpose()?;
            Disposition::Fixed {
                commit,
                change,
                tests,
                author,
                reviewed_by,
                agent_session,
                at,
            }
        }
        Decided::Accepted {
            reason,
            requested_by,
            approved_by,
            until,
        } => {
            if same_person(&approved_by, &requested_by) {
                return Err(usage(
                    "a risk acceptance must be approved by someone other than who asked",
                ));
            }
            match days(&until) {
                Some(d) if until.len() == 10 && d > today => {}
                Some(_) if until.len() == 10 => return Err(usage("--until must be a future date")),
                _ => return Err(usage("--until must be a date, YYYY-MM-DD")),
            }
            Disposition::Accepted {
                reason,
                requested_by,
                approved_by,
                until,
                at,
            }
        }
        Decided::FalsePositive { reason, reviewed_by } => Disposition::FalsePositive {
            reason,
            reviewed_by,
            at,
        },
        Decided::Reopen { .. } => unreachable!("handled by the caller"),
    })
}

fn resolve(
    id: &str,
    ledger_path: &Path,
    signer: &crate::endpoint_args::Signer,
    decided: Decided,
) -> Result<Value, Failure> {
    let mut ledger = load(ledger_path, false)?;
    let finding = ledger
        .findings
        .get_mut(id)
        .ok_or_else(|| usage(format!("no finding {id} in the ledger")))?;
    let at = now();
    if let Decided::Reopen { reason } = decided {
        if finding.disposition.take().is_none() {
            return Err(usage(format!("finding {id} is already open")));
        }
        finding.decision_signature = None;
        finding
            .history
            .push(json!({"state": "reopened", "reason": reason, "at": at}));
    } else {
        let disposition = decide(decided, at)?;
        let signature = match &signer.approver {
            Some(kid) => {
                if !disposition.decider().is_some_and(|d| same_person(d, kid)) {
                    return Err(usage(format!(
                        "approver {kid} is not who the decision names as deciding it (the reviewer or approver)"
                    )));
                }
                let key = crate::endpoint_approver::open_key(kid, signer)?;
                Some(crate::scan_sign::sign_decision(id, &disposition, kid, &key).map_err(usage)?)
            }
            None => None,
        };
        let mut entry = serde_json::to_value(&disposition).unwrap_or_default();
        if let Some(s) = &signature {
            entry["signed_by"] = json!(s.kid);
        }
        finding.history.push(entry);
        finding.disposition = Some(disposition);
        finding.decision_signature = signature;
    }
    let result = json!({"finding": finding});
    save(ledger_path, &ledger)?;
    Ok(result)
}

/// Present findings by state and severity.
pub(crate) fn summary(ledger: &Ledger) -> Value {
    let mut table: BTreeMap<&str, BTreeMap<&str, usize>> = BTreeMap::new();
    for finding in ledger.findings.values() {
        let state = match (&finding.disposition, finding.present) {
            (Some(d), _) => d.state(),
            (None, true) => "open",
            (None, false) => "gone",
        };
        let severity = SEVERITIES[rank(&finding.observed.severity).unwrap_or(0)];
        *table.entry(state).or_default().entry(severity).or_default() += 1;
    }
    json!(table)
}

fn status(ledger_path: &Path) -> Result<Value, Failure> {
    let ledger = load(ledger_path, false)?;
    let mut open: Vec<&Finding> = ledger
        .findings
        .values()
        .filter(|f| f.present && f.disposition.is_none())
        .collect();
    open.sort_by_key(|f| std::cmp::Reverse(rank(&f.observed.severity)));
    Ok(json!({
        "scans": ledger.latest_scans(),
        "summary": summary(&ledger),
        "open": open.iter().map(|f| json!({
            "id": f.observed.id, "severity": f.observed.severity, "rule": f.observed.rule,
            "scanner": f.observed.scanner, "location": f.observed.location,
            "suppressed_in_source": f.observed.suppressed, "message": f.observed.message,
        })).collect::<Vec<_>>(),
    }))
}

fn run(command: ScanFindingsCommand) -> Result<Value, Failure> {
    match command {
        ScanFindingsCommand::Import {
            sarif,
            ledger,
            commit,
            signing_key_env,
            kid,
        } => import(
            &sarif,
            &ledger,
            &commit,
            signing_key_env.as_deref().map(|e| (e, kid.as_str())),
        ),
        ScanFindingsCommand::Resolve {
            id,
            ledger,
            signer,
            disposition,
        } => resolve(&id, &ledger, &signer, disposition),
        ScanFindingsCommand::Status { ledger } => status(&ledger),
        ScanFindingsCommand::Gate {
            ledger,
            commit,
            policy,
            out,
            signing_key_env,
            kid,
        } => crate::scan_gate::gate(&crate::scan_gate::GateArgs {
            ledger: &ledger,
            commit: commit.as_deref(),
            policy: policy.as_deref(),
            out: out.as_deref(),
            signing: signing_key_env.as_deref().map(|e| (e, kid.as_str())),
        }),
        ScanFindingsCommand::VerifyEvidence { evidence, public_key } => {
            let bytes = std::fs::read(&evidence).map_err(|e| usage(format!("{}: {e}", evidence.display())))?;
            let value: Value =
                serde_json::from_slice(&bytes).map_err(|e| usage(format!("{}: {e}", evidence.display())))?;
            match crate::scan_sign::verify_evidence(&value, &public_key) {
                Ok(()) => Ok(json!({"verified": true, "commit": value["commit"], "passed": value["passed"]})),
                Err(e) => Err(Failure::Rejected(json!({"verified": false, "error": e}))),
            }
        }
    }
}

pub(crate) fn main(command: ScanFindingsCommand) -> ExitCode {
    match run(command) {
        Ok(value) => {
            println!("{}", serde_json::to_string_pretty(&value).unwrap_or_default());
            ExitCode::SUCCESS
        }
        Err(Failure::Rejected(value)) => {
            println!("{}", serde_json::to_string_pretty(&value).unwrap_or_default());
            ExitCode::from(1)
        }
        Err(Failure::Usage(message)) => {
            eprintln!("ctx scan-findings: {message}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(days("1970-01-01"), Some(0));
        assert_eq!(days("2026-12-04T10:00:00.000000Z"), Some(20_791));
        assert_eq!(days("2024-03-01").unwrap() - days("2024-02-28").unwrap(), 2);
        assert_eq!(days("2026-13-01"), None);
        assert_eq!(days("soon"), None);
    }
}
