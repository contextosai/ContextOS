//! Tower signs a request, the runtime signs its hash into the winning
//! recovery, then Tower signs the hash of the committed release. Sequence
//! numbers are local to each chain. Enforced approvals also require synchronized clocks.
use super::{Error, Incomplete, Invalid, bundle_digest, field, verify_segment};
use crate::{AuditEntry, KeyRing};
use contextos_contract::canonical::is_sha256_digest;
use contextos_contract::validation::{age_within_limit, is_within_contract_interval};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashSet;

pub const VERSION: &str = "contextos.workload_incident.v2";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordRef {
    pub sequence: u64,
    pub record_hash: String,
}

impl From<&AuditEntry> for RecordRef {
    fn from(entry: &AuditEntry) -> Self {
        Self {
            sequence: entry.sequence,
            record_hash: entry.record_hash.clone(),
        }
    }
}

impl RecordRef {
    pub fn valid(&self) -> bool {
        self.sequence > 0 && is_sha256_digest(&self.record_hash)
    }
}

/// Runtime requirements disclosed to the operator and signed by Tower.
/// The public keys themselves must come from independent configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalPolicy {
    pub source: String,
    pub audience: String,
    pub control_principal: String,
    pub max_age_seconds: u64,
}

impl ApprovalPolicy {
    /// Called both before authorization and immediately before the guarded write.
    pub fn fresh(&self, entry: &AuditEntry, now: &str) -> bool {
        (1..=300).contains(&self.max_age_seconds) && age_within_limit(now, &entry.emitted_at, self.max_age_seconds)
    }

    /// Verify a single signed request against the runtime's live facts. A
    /// complete journal interval is only available after the release commits.
    pub fn authorize(
        &self,
        entry: &AuditEntry,
        link: &RecordRef,
        keys: &KeyRing,
        facts: &Value,
        now: &str,
    ) -> Result<Value, Error> {
        if entry.kind != "escalation_resolution_requested"
            || entry.tenant_id != "tower"
            || RecordRef::from(entry) != *link
        {
            return Err(Invalid("expected signed Tower recovery request"));
        }
        verify_segment(std::slice::from_ref(entry), keys)?;
        check_request(&entry.payload, facts, &self.source)?;
        self.check_policy(entry, facts, now)
    }

    fn check_policy(&self, entry: &AuditEntry, facts: &Value, now: &str) -> Result<Value, Error> {
        let request = &entry.payload;
        let reviewer = field(request, "by")?;
        if [&self.source, &self.audience, &self.control_principal]
            .iter()
            .any(|s| s.trim().is_empty() || s.as_str() == "*")
            || request["workload_review"]["tower_policy"] != json!(self)
            || request["source"] != self.source
            || facts["reviewer"] != self.control_principal
            || reviewer == self.control_principal
            || facts["agent_id"] == reviewer
            || facts["admitted_by"] == reviewer
            || !is_within_contract_interval(
                &entry.emitted_at,
                field(facts, "measured_at")?,
                field(facts, "expires_at")?,
            )
            || !self.fresh(entry, now)
        {
            return Err(Invalid("Tower approval policy, independence or freshness"));
        }
        Ok(json!({"kid":entry.signature.kid,"policy":self}))
    }
}

/// All expected identities and trust anchors come from outside the bundle.
#[derive(Debug)]
pub struct Trust<'a> {
    pub runtime: &'a KeyRing,
    pub journal: &'a KeyRing,
    pub tenant: &'a str,
    pub id: &'a str,
    pub source: &'a str,
}

impl Trust<'_> {
    fn check(&self) -> Result<(), Error> {
        let keys: HashSet<_> = self.runtime.public_keys().into_iter().map(|(_, k, _)| k).collect();
        if self.source.trim().is_empty() || self.journal.public_keys().iter().any(|(_, k, _)| keys.contains(k)) {
            return Err(Invalid("expected a source and independent Tower and runtime keys"));
        }
        Ok(())
    }
}

fn release(bundle: &Value) -> Result<&Value, Error> {
    bundle["entries"]
        .as_array()
        .ok_or(Incomplete)?
        .iter()
        .find(|e| e["kind"] == "workload_quarantine_released" && !e["payload"].is_null())
        .ok_or(Incomplete)
}

/// Locate the exact Tower request in a verified runtime bundle. A reference
/// alone is not evidence of the reviewer's identity or authority.
pub fn request_ref(runtime: &Value) -> Result<RecordRef, Error> {
    let link: RecordRef =
        serde_json::from_value(release(runtime)?["payload"]["tower_review"].clone()).map_err(|_| Incomplete)?;
    if !link.valid() {
        return Err(Invalid("Tower request reference"));
    }
    Ok(link)
}

/// Return a combined bundle only after verifying both signed intervals.
pub fn export(runtime: &Value, journal: &[AuditEntry], trust: &Trust<'_>) -> Result<Value, Error> {
    if runtime["incident_version"] != super::VERSION
        || runtime.get("journal_entries").is_some()
        || runtime.get("source").is_some()
    {
        return Err(Invalid("expected a runtime bundle"));
    }
    let link = request_ref(runtime)?;
    let start = journal
        .iter()
        .position(|e| e.sequence == link.sequence)
        .ok_or(Incomplete)?;
    let rest = &journal[start..];
    let end = rest
        .iter()
        .position(|e| e.kind == "escalation_resolution_result" && e.payload["tower_review"] == json!(link))
        .ok_or(Incomplete)?;
    let mut selected = Vec::with_capacity(end + 1);
    for (index, entry) in rest[..=end].iter().enumerate() {
        let mut e = entry.clone();
        if index != 0 && index != end {
            e.payload = Value::Null;
        }
        selected.push(e);
    }
    let mut bundle = runtime.clone();
    bundle["incident_version"] = json!(VERSION);
    bundle["source"] = json!(trust.source);
    bundle["journal_entries"] = json!(selected);
    verify(&bundle, trust)?;
    Ok(bundle)
}

fn check_request(request: &Value, report: &Value, source: &str) -> Result<(), Error> {
    let reviewer = field(request, "by")?;
    let reason = field(request, "reason")?;
    let proof = &request["workload_review"];
    field(request, "agent")?;
    if request["source"] != source
        || request["resolution"] != "recover_workload"
        || request["capability_id"] != "workload.identity"
        || ["tenant_id", "run_id", "escalation_id", "agent_id"]
            .iter()
            .any(|k| request[*k] != report[*k])
        || !matches!(field(request, "reviewer_role")?, "operator" | "admin")
        || request.get("ok").is_some()
        || request.get("error").is_some()
        || request.get("tower_review").is_some()
        || request.get("release_record").is_some()
        || report["reason"] != format!("{} (via Tower, {reviewer})", reason.trim())
    {
        return Err(Invalid("Tower review does not match the runtime recovery"));
    }
    for key in ["owner", "declared_by"] {
        match request.get(key) {
            Some(Value::Null) => (),
            Some(Value::String(principal)) if principal != reviewer => (),
            _ => return Err(Invalid("Tower reviewer independence")),
        }
    }
    if proof["state"] != "review_required"
        || [
            "revision",
            "executor_generation",
            "statement_sha256",
            "verified_kid",
            "measured_at",
            "expires_at",
        ]
        .iter()
        .any(|k| proof[*k] != report[*k])
    {
        return Err(Invalid("Tower reviewed a different proof"));
    }
    Ok(())
}

pub fn verify(bundle: &Value, trust: &Trust<'_>) -> Result<Value, Error> {
    trust.check()?;
    if bundle["incident_version"] != VERSION || bundle["source"] != trust.source {
        return Err(Invalid("expected a combined bundle for this Tower source"));
    }
    let mut runtime = bundle.clone();
    let fields = runtime.as_object_mut().ok_or(Incomplete)?;
    fields.remove("source");
    let raw = fields.remove("journal_entries").ok_or(Incomplete)?;
    fields.insert("incident_version".into(), json!(super::VERSION));
    let mut report = super::verify(&runtime, trust.runtime, trust.tenant, trust.id)?;
    let journal: Vec<AuditEntry> = serde_json::from_value(raw.clone()).map_err(|_| Invalid("Tower journal"))?;
    if journal.len() < 2 || json!(journal) != raw || journal[1..journal.len() - 1].iter().any(|e| !e.payload.is_null())
    {
        return Err(Invalid("unexpected Tower payload or unsigned fields"));
    }
    let first = &journal[0];
    let last = journal.last().ok_or(Incomplete)?;
    let link = request_ref(&runtime)?;
    if first.tenant_id != "tower"
        || first.kind != "escalation_resolution_requested"
        || last.kind != "escalation_resolution_result"
        || RecordRef::from(first) != link
    {
        return Err(Invalid("Tower request and result boundaries"));
    }
    verify_segment(&journal, trust.journal)?;
    check_request(&first.payload, &report, trust.source)?;
    let committed = release(&runtime)?;
    let authority = committed["payload"].get("tower_authorization");
    report["tower_approval_enforced"] = json!(authority.is_some());
    // Runtime verification has already matched the release to the opening.
    // Only a combined proof can check the actual journal key against it.
    let pinned = super::requirements::verify(trust.id, &report["quarantine"], &committed["payload"])?
        .and_then(|requirements| requirements.tower);
    if let Some(pin) = &pinned
        && !trust
            .journal
            .public_keys()
            .iter()
            .any(|(kid, key, _)| kid == &first.signature.kid && pin.permits_key(trust.id, kid, key))
    {
        return Err(Invalid("Tower journal key was not trusted at quarantine"));
    }
    report["tower_approval_pinned"] = json!(pinned.is_some());
    if let Some(authority) = authority {
        let policy: ApprovalPolicy =
            serde_json::from_value(authority["policy"].clone()).map_err(|_| Invalid("Tower approval policy"))?;
        let entry_at = |sequence: &Value| {
            runtime["entries"]
                .as_array()
                .ok_or(Incomplete)?
                .iter()
                .find(|e| e["sequence"] == *sequence)
                .ok_or(Incomplete)
        };
        let auth = entry_at(&report["authorization_sequence"])?;
        let measurement = entry_at(&report["measurement_sequence"])?;
        let mut facts = report.clone();
        facts["admitted_by"] = measurement["payload"]["principal_id"].clone();
        if policy.check_policy(first, &facts, field(auth, "emitted_at")?)? != *authority
            || !policy.fresh(first, field(committed, "emitted_at")?)
        {
            return Err(Invalid("runtime did not confirm this Tower approval"));
        }
        report["tower_authorization"] = authority.clone();
    } else if !first.payload["workload_review"]["tower_policy"].is_null() {
        return Err(Invalid("missing runtime approval confirmation"));
    }
    let mut expected = first.payload.clone();
    expected["ok"] = json!(true);
    expected["tower_review"] = json!(link);
    expected["release_record"] = json!({"sequence":report["release_sequence"],"record_hash":committed["record_hash"]});
    if last.payload != expected {
        return Err(Invalid("Tower result does not confirm this release"));
    }
    report["scope"] = json!("runtime_and_tower");
    report["incident_version"] = json!(VERSION);
    report["source"] = json!(trust.source);
    report["tower_reviewer"] = first.payload["by"].clone();
    report["tower_role"] = first.payload["reviewer_role"].clone();
    report["tower_request_sequence"] = json!(first.sequence);
    report["tower_result_sequence"] = json!(last.sequence);
    report["tower_withheld_payloads"] = json!(journal.len() - 2);
    report["bundle_sha256"] = json!(bundle_digest(bundle)?);
    Ok(report)
}
