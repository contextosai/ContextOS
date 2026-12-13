//! Selectively disclose one closed workload recovery and verify it offline.
use std::path::PathBuf;

use clap::Args;
use contextos_audit::{
    AuditEntry, KeyRing,
    incident::{self, provenance},
};
use serde_json::{Value, json};

use crate::{Failure, audit_verify, read};

#[derive(Args)]
struct Trust {
    /// Independently obtained runtime audit keys, including retired keys.
    #[arg(long)]
    keys: PathBuf,
    /// Expected runtime tenant.
    #[arg(long)]
    tenant_id: String,
    /// Expected workload quarantine ID (wq_...) from the incident record.
    #[arg(long)]
    escalation_id: String,
    /// Require a combined proof and check the journal against these separate Tower keys.
    #[arg(long, requires = "source")]
    tower_keys: Option<PathBuf>,
    /// Expected Tower source ID for the runtime.
    #[arg(long, requires = "tower_keys")]
    source: Option<String>,
}

impl Trust {
    fn combined<'a>(&'a self, runtime: &'a KeyRing, journal: &'a KeyRing) -> provenance::Trust<'a> {
        provenance::Trust {
            runtime,
            journal,
            tenant: &self.tenant_id,
            id: &self.escalation_id,
            source: self.source.as_deref().unwrap_or_default(),
        }
    }
}

#[derive(Args)]
pub struct Export {
    /// Ordered unmasked audit export through closure.
    #[arg(long)]
    entries: PathBuf,
    /// Last trusted entry of a previously verified prefix. Defaults to genesis.
    #[arg(long)]
    continues: Option<PathBuf>,
    /// Ordered Tower journal including the request and successful result.
    #[arg(long, requires = "tower_keys")]
    journal: Option<PathBuf>,
    /// Last trusted entry before this Tower journal segment.
    #[arg(long, requires = "journal")]
    journal_continues: Option<PathBuf>,
    #[command(flatten)]
    trust: Trust,
}

#[derive(Args)]
pub struct Verify {
    /// Incident JSON from Tower or ctx incident-export.
    #[arg(long)]
    bundle: PathBuf,
    /// Optional canonical bundle digest pinned in a trusted Tower journal.
    #[arg(long)]
    expected_sha256: Option<String>,
    /// Require runtime enforcement of a signed Tower approval, including its freshness window.
    #[arg(long, requires = "tower_keys")]
    require_tower_approval: bool,
    /// Also require proof that Tower approval and this key were mandatory at quarantine.
    #[arg(long, requires = "tower_keys")]
    require_pinned_approval: bool,
    #[command(flatten)]
    trust: Trust,
}

fn rejected(error: incident::Error) -> Failure {
    Failure::Rejected(json!({"verified":false,"error":error.to_string()}))
}

fn unmasked(file: &PathBuf, keys: &KeyRing, anchor: Option<&PathBuf>) -> Result<Vec<AuditEntry>, Failure> {
    let (report, entries) = audit_verify::verify_with_ring(file, keys, anchor)?;
    if report["payload_unverified_sequences"] != json!([]) {
        return Err(Failure::Rejected(
            json!({"verified":false,"error":"Use an unmasked audit export."}),
        ));
    }
    Ok(entries)
}

pub fn export(options: &Export) -> Result<Value, Failure> {
    let trust = &options.trust;
    if options.journal.is_some() != trust.tower_keys.is_some() {
        return Err(Failure::Usage(
            "Supply --journal, --tower-keys and --source together.".into(),
        ));
    }
    let ring = audit_verify::trusted_keys(&trust.keys)?;
    let entries = unmasked(&options.entries, &ring, options.continues.as_ref())?;
    let runtime = incident::export(&entries, &ring, &trust.tenant_id, &trust.escalation_id).map_err(rejected)?;
    if let (Some(file), Some(keys)) = (&options.journal, &trust.tower_keys) {
        let tower = audit_verify::trusted_keys(keys)?;
        let journal = unmasked(file, &tower, options.journal_continues.as_ref())?;
        return provenance::export(&runtime, &journal, &trust.combined(&ring, &tower)).map_err(rejected);
    }
    Ok(runtime)
}

pub fn verify(options: &Verify) -> Result<Value, Failure> {
    let trust = &options.trust;
    let ring = audit_verify::trusted_keys(&trust.keys)?;
    let bundle = read(&options.bundle)?;
    let report = if let Some(keys) = &trust.tower_keys {
        let tower = audit_verify::trusted_keys(keys)?;
        provenance::verify(&bundle, &trust.combined(&ring, &tower))
    } else if bundle["incident_version"] == provenance::VERSION {
        return Err(Failure::Usage(
            "Combined incidents require --tower-keys and --source.".into(),
        ));
    } else {
        incident::verify(&bundle, &ring, &trust.tenant_id, &trust.escalation_id)
    }
    .map_err(rejected)?;
    if options.require_pinned_approval && report["tower_approval_pinned"] != true {
        return Err(Failure::Rejected(
            json!({"verified":false,"error":"Tower approval was not pinned at quarantine."}),
        ));
    }
    if options.require_tower_approval && report["tower_approval_enforced"] != true {
        return Err(Failure::Rejected(
            json!({"verified":false,"error":"Signed Tower approval was not enforced."}),
        ));
    }
    if options
        .expected_sha256
        .as_deref()
        .is_some_and(|digest| report["bundle_sha256"] != digest)
    {
        return Err(Failure::Rejected(
            json!({"verified":false,"error":"The pinned bundle digest does not match."}),
        ));
    }
    Ok(report)
}
