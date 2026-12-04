//! Signatures on the findings ledger, so the gate does not rest on whoever can edit
//! a file in the repository.
//!
//! - A scan import can be signed by the scanner's run (CI holds the key): the record
//!   carries the ids it reported, so a ledger edited by hand, or a scan replaced by
//!   an empty one, no longer matches a trusted signature.
//! - A decision can be signed by the person it names (the reviewer of a fix, the
//!   approver of a risk, the reviewer of a false positive) with their approver key
//!   from `ctx endpoint approver init`: the key id is the identity.
//! - The gate's evidence can be signed by the run that produced it.
//!
//! The gate policy lists the keys it trusts for each (`scan_keys`, `decision_keys`);
//! with none listed, signatures are recorded but not required.

use contextos_endpoint::bundle::TrustedKey;
use contextos_endpoint::fleet::{DeviceKey, Signed, verify};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::scan_findings::{Disposition, ScanRecord};

pub(crate) const SCAN_SCHEMA: &str = "contextos.scan_findings.scan.v1";
pub(crate) const DECISION_SCHEMA: &str = "contextos.scan_findings.decision.v1";
pub(crate) const EVIDENCE_SCHEMA: &str = "contextos.release_evidence.scan_findings.signature.v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Signature {
    pub kid: String,
    pub signature: String,
}

/// A signing key from a 32-byte seed, hex encoded, in the environment variable `name`.
pub(crate) fn seed_key(name: &str) -> Result<DeviceKey, String> {
    let value = std::env::var(name).map_err(|_| format!("{name} is not set"))?;
    let seed: [u8; 32] = hex::decode(value.trim())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| format!("{name} must hold a 32-byte seed, hex encoded"))?;
    Ok(DeviceKey::from_seed(seed))
}

/// A name as compared: case, surrounding space and repeated spaces do not matter.
pub(crate) fn normalize(name: &str) -> String {
    name.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase()
}

/// Whether two names are the same person.
pub(crate) fn same_person(a: &str, b: &str) -> bool {
    normalize(a) == normalize(b)
}

fn signed<T>(body: T, signature: &Signature) -> Signed<T> {
    Signed {
        body,
        signature: signature.signature.clone(),
    }
}

fn trusted<'a>(keys: &'a [TrustedKey], kid: &str) -> Option<&'a TrustedKey> {
    keys.iter().find(|k| k.kid == kid)
}

/// What a scan signature covers.
#[derive(Serialize)]
struct ScanBody<'a> {
    scanner: &'a str,
    commit: &'a str,
    at: &'a str,
    report_sha256: &'a str,
    results: usize,
    findings: &'a [String],
}

fn scan_body(record: &ScanRecord) -> ScanBody<'_> {
    ScanBody {
        scanner: &record.scanner,
        commit: &record.commit,
        at: &record.at,
        report_sha256: &record.report_sha256,
        results: record.results,
        findings: &record.findings,
    }
}

pub(crate) fn sign_scan(record: &mut ScanRecord, kid: &str, key: &DeviceKey) -> Result<(), String> {
    let signature = key.sign(SCAN_SCHEMA, scan_body(record))?.signature;
    record.signature = Some(Signature {
        kid: kid.into(),
        signature,
    });
    Ok(())
}

/// Whether a trusted key signed `record` as it stands.
pub(crate) fn scan_valid(record: &ScanRecord, keys: &[TrustedKey]) -> bool {
    record.signature.as_ref().is_some_and(|s| {
        trusted(keys, &s.kid).is_some_and(|k| verify(&k.public_key, SCAN_SCHEMA, &signed(scan_body(record), s)).is_ok())
    })
}

/// What a decision signature covers: the finding and the whole decision.
#[derive(Serialize)]
struct DecisionBody<'a> {
    finding: &'a str,
    decision: &'a Disposition,
}

pub(crate) fn sign_decision(
    finding: &str,
    decision: &Disposition,
    kid: &str,
    key: &DeviceKey,
) -> Result<Signature, String> {
    let signature = key.sign(DECISION_SCHEMA, DecisionBody { finding, decision })?.signature;
    Ok(Signature {
        kid: kid.into(),
        signature,
    })
}

/// Whether the person `decision` names as deciding it signed it with a trusted key.
pub(crate) fn decision_valid(
    finding: &str,
    decision: &Disposition,
    signature: Option<&Signature>,
    keys: &[TrustedKey],
) -> bool {
    let Some(signature) = signature else {
        return false;
    };
    decision.decider().is_some_and(|d| same_person(d, &signature.kid))
        && trusted(keys, &signature.kid).is_some_and(|k| {
            verify(
                &k.public_key,
                DECISION_SCHEMA,
                &signed(DecisionBody { finding, decision }, signature),
            )
            .is_ok()
        })
}

/// Signs the gate's evidence: `signature` over everything else in it.
pub(crate) fn sign_evidence(evidence: &mut Value, kid: &str, key: &DeviceKey) -> Result<(), String> {
    if let Some(map) = evidence.as_object_mut() {
        map.remove("signature");
    }
    let signature = key.sign(EVIDENCE_SCHEMA, evidence.clone())?.signature;
    evidence["signature"] = serde_json::json!({"kid": kid, "signature": signature, "public_key": key.public_key()});
    Ok(())
}

/// Checks evidence signed by `public_key`.
pub(crate) fn verify_evidence(evidence: &Value, public_key: &str) -> Result<(), String> {
    let signature: Signature =
        serde_json::from_value(evidence["signature"].clone()).map_err(|_| "the evidence is not signed".to_string())?;
    let mut body = evidence.clone();
    if let Some(map) = body.as_object_mut() {
        map.remove("signature");
    }
    verify(public_key, EVIDENCE_SCHEMA, &signed(body, &signature))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> ScanRecord {
        ScanRecord {
            scanner: "semgrep".into(),
            commit: "c1".into(),
            at: "2026-12-04T00:00:00.000000Z".into(),
            report_sha256: "sha256:00".into(),
            results: 1,
            findings: vec!["f_1".into()],
            signature: None,
        }
    }

    #[test]
    fn scans_decisions_and_evidence() {
        let key = DeviceKey::from_seed([9; 32]);
        let keys = [TrustedKey {
            kid: "ci".into(),
            public_key: key.public_key(),
        }];
        let mut scan = record();
        assert!(!scan_valid(&scan, &keys));
        sign_scan(&mut scan, "ci", &key).unwrap();
        assert!(scan_valid(&scan, &keys));
        scan.findings.clear();
        assert!(!scan_valid(&scan, &keys), "findings dropped after signing");

        let decision = Disposition::FalsePositive {
            reason: "constant".into(),
            reviewed_by: "CI".into(),
            at: "2026-12-04T00:00:00Z".into(),
        };
        let signature = sign_decision("f_1", &decision, "ci", &key).unwrap();
        assert!(decision_valid("f_1", &decision, Some(&signature), &keys));
        assert!(
            !decision_valid("f_2", &decision, Some(&signature), &keys),
            "another finding"
        );
        let other = Disposition::FalsePositive {
            reason: "constant".into(),
            reviewed_by: "lead".into(),
            at: "2026-12-04T00:00:00Z".into(),
        };
        let theirs = sign_decision("f_1", &other, "ci", &key).unwrap();
        assert!(
            !decision_valid("f_1", &other, Some(&theirs), &keys),
            "signed by someone it does not name"
        );

        let mut evidence = serde_json::json!({"passed": true, "commit": "c1"});
        sign_evidence(&mut evidence, "ci", &key).unwrap();
        assert!(verify_evidence(&evidence, &key.public_key()).is_ok());
        evidence["passed"] = serde_json::json!(false);
        assert!(verify_evidence(&evidence, &key.public_key()).is_err());
    }

    #[test]
    fn names_compare_without_case_or_spacing() {
        assert!(same_person("Agent", " agent "));
        assert!(same_person("Maria  Lopez", "maria lopez"));
        assert!(!same_person("maria", "mario"));
    }
}
