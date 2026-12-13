//! Private evaluation bundles. The public commitment covers the complete
//! canonical report and a separately reproducible, ordered case manifest.
use std::{
    collections::BTreeSet,
    fs::OpenOptions,
    io::Write,
    path::{Path, PathBuf},
};

use crate::{Failure, read, typed};
use contextos_audit::evaluation_signature::{self, Attestation};
use contextos_contract::{canonical::sha256_canonical, validation::is_contract_timestamp};
use contextos_gateway::release_evaluations::{EvaluationResult, ReportEvidence};
use serde_json::{Value, json};

#[derive(clap::Args)]
pub struct Options {
    #[arg(long)]
    bundle: PathBuf,
    #[arg(long)]
    tenant_id: String,
    #[arg(long)]
    evaluator: String,
    #[arg(long)]
    kid: String,
    /// Independently trusted Ed25519 public key, unpadded base64url.
    #[arg(long)]
    public_key: String,
    /// Optional statement digest from an independently trusted receipt.
    #[arg(long)]
    statement_sha256: Option<String>,
}

fn reject(message: &str) -> Failure {
    Failure::Rejected(json!({"error":message}))
}

pub(crate) fn measure(result: &EvaluationResult, report: &Value) -> Result<ReportEvidence, Failure> {
    let invalid = || reject("report does not match suite, release or case totals");
    let cases = report["cases"].as_array().ok_or_else(invalid)?;
    if report["suite_id"] != result.suite_id
        || report["suite_version"] != result.suite_version
        || report["release"] != result.release
        || report["outcome"] != result.outcome
        || cases.len() as u64 != result.cases_total
    {
        return Err(invalid());
    }
    let mut ids = BTreeSet::new();
    let mut passed = 0;
    let mut manifest = Vec::new();
    for case in cases {
        let id = case["case_id"].as_str().ok_or_else(invalid)?;
        if id.is_empty() || id.trim() != id || id.len() > 256 || !ids.insert(id) {
            return Err(reject("invalid or duplicate case id"));
        }
        match case["outcome"].as_str() {
            Some("passed") => passed += 1,
            Some("failed") => (),
            _ => return Err(invalid()),
        }
        manifest.push(json!([id, case["outcome"]]));
    }
    if passed != result.cases_passed {
        return Err(invalid());
    }
    Ok(ReportEvidence {
        report_sha256: sha256_canonical(report).map_err(|_| invalid())?,
        manifest_sha256: sha256_canonical(&json!([
            "contextos.cases.v1",
            result.suite_id,
            result.suite_version,
            manifest
        ]))
        .map_err(|_| invalid())?,
    })
}

pub(crate) fn save(path: &Path, result: &Value, report: &Value) -> Result<(), Failure> {
    let bytes = serde_json::to_vec(&json!({"signed":result,"report":report})).map_err(|_| reject("invalid bundle"))?;
    if bytes.len() > 64 * 1024 * 1024 {
        return Err(reject("bundle exceeds 64 MiB"));
    }
    let mut open = OpenOptions::new();
    open.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open.mode(0o600);
    }
    open.open(path)
        .and_then(|mut f| {
            f.write_all(&bytes)?;
            f.sync_all()
        })
        .map_err(|e| Failure::Usage(format!("cannot save private evidence bundle: {e}")))
}

pub(crate) fn verify(opts: Options) -> Result<Value, Failure> {
    let invalid = || reject("invalid evaluation evidence or untrusted statement");
    let mut bundle = read(&opts.bundle)?;
    if bundle.as_object().map(serde_json::Map::len) != Some(2) {
        return Err(invalid());
    }
    let mut signed = bundle["signed"].take();
    let proof: Attestation = typed(
        signed
            .as_object_mut()
            .and_then(|o| o.remove("attestation"))
            .ok_or_else(invalid)?,
        "attestation",
    )?;
    if proof.kid != opts.kid
        || !is_contract_timestamp(&proof.completed_at)
        || !evaluation_signature::valid_key(&opts.public_key)
    {
        return Err(invalid());
    }
    let digest = evaluation_signature::verify(&opts.public_key, &opts.tenant_id, &opts.evaluator, &signed, &proof)
        .ok_or_else(invalid)?;
    if opts.statement_sha256.is_some_and(|s| s != digest) {
        return Err(invalid());
    }
    let result: EvaluationResult = typed(signed, "signed result")?;
    result.validate().map_err(|_| invalid())?;
    let evidence = measure(&result, &bundle["report"])?;
    if result.report_evidence.as_ref() != Some(&evidence) {
        return Err(invalid());
    }
    Ok(
        json!({"verified":true,"statement_sha256":digest,"report_evidence":evidence,
        "release":result.release,"suite_id":result.suite_id,"suite_version":result.suite_version,
        "completed_at":proof.completed_at,"outcome":result.outcome,
        "cases_passed":result.cases_passed,"cases_total":result.cases_total}),
    )
}
