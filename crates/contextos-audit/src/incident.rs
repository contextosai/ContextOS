//! A narrow, independently verifiable record of one completed workload recovery.
//! The signed sequence references select the winning writes even when other
//! authorizations raced them. All intervening entries retain only their spines.
pub mod provenance;
pub mod requirements;

use crate::workload_signature::BindingRef;
use crate::{AuditEntry, ChainError, KeyRing, verify_chain_withheld, verify_entry};
use contextos_contract::canonical::{canonicalize, is_sha256_digest, sha256_canonical, sha256_text};
use contextos_contract::validation::compare_contract_times;
use serde_json::{Value, json};

const VERSION: &str = "contextos.workload_incident.v1";

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("incomplete evidence for a confirmed and closed workload recovery")]
    Incomplete,
    #[error("invalid workload incident: {0}")]
    Invalid(&'static str),
    #[error(transparent)]
    Chain(#[from] ChainError),
}

use Error::{Incomplete, Invalid};

struct Evidence<'a> {
    opened: &'a AuditEntry,
    renewal: &'a AuditEntry,
    measured: &'a AuditEntry,
    review: &'a AuditEntry,
    released: &'a AuditEntry,
    closed: &'a AuditEntry,
}

fn authorization<'a>(
    entries: &'a [AuditEntry],
    confirmation: &AuditEntry,
    kind: &str,
) -> Result<&'a AuditEntry, Error> {
    let mut expected = confirmation.payload.clone();
    let seq = expected
        .as_object_mut()
        .and_then(|p| p.remove("authorization_sequence"))
        .and_then(|n| n.as_u64())
        .ok_or(Invalid("missing authorization reference"))?;
    let entry = entries.iter().find(|e| e.sequence == seq).ok_or(Incomplete)?;
    if entry.kind != kind || entry.sequence >= confirmation.sequence || entry.payload != expected {
        return Err(Invalid("authorization does not match its confirmation"));
    }
    Ok(entry)
}

impl<'a> Evidence<'a> {
    fn select(entries: &'a [AuditEntry], id: &str) -> Result<Self, Error> {
        let event = |kind: &str| {
            entries
                .iter()
                .rev()
                .find(|e| e.kind == kind && e.payload["escalation_id"] == id)
                .ok_or(Incomplete)
        };
        let opened = event("escalation_opened")?;
        let released = event("workload_quarantine_released")?;
        let closed = event("escalation_resolved")?;
        let review = authorization(entries, released, "workload_recovery_authorized")?;
        let proof = &released.payload["current"];
        let measured = entries
            .iter()
            .rev()
            .find(|e| {
                let p = &e.payload;
                e.kind == "workload_renewed"
                    && p["run_id"] == released.payload["run_id"]
                    && p["current"]["revision"] == proof["revision"]
                    && p["current"]["statement_sha256"] == proof["statement_sha256"]
            })
            .ok_or(Incomplete)?;
        let renewal = authorization(entries, measured, "workload_renewal_authorized")?;
        Ok(Self {
            opened,
            renewal,
            measured,
            review,
            released,
            closed,
        })
    }

    fn sequences(&self) -> [u64; 6] {
        let mut seq = [
            self.opened.sequence,
            self.renewal.sequence,
            self.measured.sequence,
            self.review.sequence,
            self.released.sequence,
            self.closed.sequence,
        ];
        seq.sort_unstable();
        seq
    }
}

fn field<'a>(value: &'a Value, key: &'static str) -> Result<&'a str, Error> {
    value[key].as_str().filter(|s| !s.trim().is_empty()).ok_or(Invalid(key))
}

fn binding(value: &Value) -> Result<BindingRef, Error> {
    let proof: BindingRef = serde_json::from_value(value.clone()).map_err(|_| Invalid("binding reference"))?;
    if proof.executor_generation == 0 || !is_sha256_digest(&proof.statement_sha256) {
        return Err(Invalid("binding reference"));
    }
    Ok(proof)
}

impl Evidence<'_> {
    fn check(&self, tenant: &str, id: &str) -> Result<(), Error> {
        let open = &self.opened.payload;
        let hold = &open["quarantine"];
        let run = field(open, "run_id")?;
        let agent = field(open, "agent_id")?;
        let revision = hold["revision"].as_u64().ok_or(Invalid("affected revision"))?;
        let hash = sha256_canonical(&json!([tenant, run, revision])).map_err(|_| Invalid("incident id"))?;
        let trigger = field(hold, "reason")?;
        if id != format!("wq_{}", &hash[7..39])
            || open["tenant_id"] != tenant
            || open["capability_id"] != "workload.identity"
            || hold["escalation_id"] != id
            || open["reason_codes"] != json!(["workload_quarantined", trigger])
            || !matches!(
                trigger,
                "release_unevaluated"
                    | "workload_attestation_expired"
                    | "workload_verifier_untrusted"
                    | "workload_signature_invalid"
            )
        {
            return Err(Invalid("incident identity or trigger"));
        }
        let measurement = &self.measured.payload;
        let release = &self.released.payload;
        let close = &self.closed.payload;
        let reviewer = field(release, "by")?;
        field(release, "reason")?;
        requirements::verify(id, hold, release)?;
        field(measurement, "verified_kid")?;
        if measurement["run_id"] != run
            || measurement["agent_id"] != agent
            || release["run_id"] != run
            || release["agent_id"] != agent
            || close["run_id"] != run
            || !matches!(field(close, "outcome")?, "handled" | "dismissed")
            || reviewer == agent
            || reviewer == field(measurement, "principal_id")?
        {
            return Err(Invalid("run, agent, reviewer or resolution"));
        }
        // A takeover can advance the generation between measurement and review.
        let previous = binding(&measurement["previous"])?;
        let fresh = binding(&measurement["current"])?;
        let approved = binding(&release["current"])?;
        if previous.revision.checked_add(1) != Some(fresh.revision)
            || previous.executor_generation != fresh.executor_generation
            || fresh.revision <= revision
            || fresh.revision != approved.revision
            || fresh.statement_sha256 != approved.statement_sha256
            || fresh.executor_generation > approved.executor_generation
        {
            return Err(Invalid("reviewed proof does not replace the affected revision"));
        }
        let since = field(hold, "since")?;
        let measured_at = field(measurement, "measured_at")?;
        let expires_at = field(measurement, "expires_at")?;
        // The late-renewal authorization may precede opening. A confirmation
        // may be logged late. Both authorizations must precede their commits.
        if self.opened.sequence >= self.review.sequence
            || self.renewal.sequence >= self.review.sequence
            || self.closed.sequence <= self.review.sequence
            || !compare_contract_times(measured_at, since).is_some_and(std::cmp::Ordering::is_ge)
            || !compare_contract_times(measured_at, expires_at).is_some_and(std::cmp::Ordering::is_lt)
        {
            return Err(Invalid("event order or measurement window"));
        }
        Ok(())
    }
}

/// Create the minimum contiguous segment. Only the six selected payloads are
/// disclosed. A signed authorization with no matching commit is insufficient.
pub fn export(entries: &[AuditEntry], keys: &KeyRing, tenant: &str, id: &str) -> Result<Value, Error> {
    let events = Evidence::select(entries, id)?;
    let seq = events.sequences();
    let mut segment = Vec::new();
    for entry in entries.iter().filter(|e| (seq[0]..=seq[5]).contains(&e.sequence)) {
        let mut redacted = entry.clone();
        if !seq.contains(&entry.sequence) {
            redacted.payload = Value::Null;
        }
        segment.push(redacted);
    }
    check_segment(&segment, keys, tenant, id)?;
    Ok(envelope(&segment, tenant, id))
}

fn envelope(entries: &[AuditEntry], tenant: &str, id: &str) -> Value {
    json!({"incident_version":VERSION, "tenant_id":tenant, "escalation_id":id, "entries":entries})
}

fn check_segment<'a>(entries: &'a [AuditEntry], keys: &KeyRing, tenant: &str, id: &str) -> Result<Evidence<'a>, Error> {
    let first = entries.first().ok_or(Incomplete)?;
    let events = Evidence::select(entries, id)?;
    let sequences = events.sequences();
    if tenant.trim().is_empty()
        || first.tenant_id != tenant
        || first.sequence != sequences[0]
        || entries.last().map(|e| e.sequence) != Some(sequences[5])
        || entries
            .iter()
            .any(|e| e.payload.is_null() == sequences.contains(&e.sequence))
    {
        return Err(Invalid("unexpected tenant, payload or segment boundary"));
    }
    verify_segment(entries, keys)?;
    events.check(tenant, id)?;
    Ok(events)
}

fn verify_segment(entries: &[AuditEntry], keys: &KeyRing) -> Result<(), Error> {
    let (first, rest) = entries.split_first().ok_or(Incomplete)?;
    if first.sequence == 0
        || (first.sequence == 1 && first.prev_hash.is_some())
        || (first.sequence > 1 && !first.prev_hash.as_deref().is_some_and(is_sha256_digest))
    {
        return Err(Invalid("malformed first entry"));
    }
    // The ordinary continuation API assumes its anchor. Check this first
    // signed entry ourselves, including its payload, before using it.
    verify_entry(first, keys, 0)?;
    let withheld: Vec<_> = rest.iter().map(|e| e.payload.is_null()).collect();
    verify_chain_withheld(rest, Some(first), keys, &withheld)?;
    Ok(())
}

/// Compute the canonical envelope one entry at a time. The ordinary JCS
/// value limit applies per event and would reject even a modest chain.
pub fn bundle_digest(bundle: &Value) -> Result<String, Error> {
    let encode = |value: &Value| canonicalize(value).map_err(|_| Invalid("bundle encoding"));
    let object = bundle.as_object().ok_or(Invalid("envelope"))?;
    let mut fields: Vec<_> = object.keys().collect();
    // Both versions use ASCII field names. Serialize arrays one record at
    // a time to preserve JCS ordering without a single-event size ceiling.
    fields.sort_unstable();
    let mut text = String::from("{");
    for (i, field) in fields.into_iter().enumerate() {
        if i > 0 {
            text.push(',');
        }
        text.push_str(&encode(&json!(field))?);
        text.push(':');
        if let Some(entries) = bundle[field].as_array() {
            text.push('[');
            for (index, entry) in entries.iter().enumerate() {
                if index > 0 {
                    text.push(',');
                }
                text.push_str(&encode(entry)?);
            }
            text.push(']');
        } else {
            text.push_str(&encode(&bundle[field])?);
        }
    }
    text.push('}');
    Ok(sha256_text(&text))
}

/// Verify against caller-supplied identity and trusted keys. Derive every
/// reported fact from signed entries and reject extra unsigned annotations.
pub fn verify(bundle: &Value, keys: &KeyRing, tenant: &str, id: &str) -> Result<Value, Error> {
    let entries: Vec<AuditEntry> =
        serde_json::from_value(bundle["entries"].clone()).map_err(|_| Invalid("malformed entries"))?;
    if &envelope(&entries, tenant, id) != bundle {
        return Err(Invalid("unexpected format, identity or unsigned fields"));
    }
    let e = check_segment(&entries, keys, tenant, id)?;
    let release = &e.released.payload;
    let measured = &e.measured.payload;
    let digest = bundle_digest(bundle)?;
    Ok(json!({
        "verified":true, "scope":"runtime", "incident_version":VERSION, "bundle_sha256":digest, "tenant_id":tenant,
        "escalation_id":id, "run_id":release["run_id"], "agent_id":release["agent_id"],
        "quarantine":e.opened.payload["quarantine"], "opening_sequence":e.opened.sequence,
        "recovery_requirements_sha256":release["recovery_requirements_sha256"],
        "renewal_authorization_sequence":e.renewal.sequence, "measurement_sequence":e.measured.sequence,
        "verified_kid":measured["verified_kid"],"measured_at":measured["measured_at"],"expires_at":measured["expires_at"],
        "revision":release["current"]["revision"], "statement_sha256":release["current"]["statement_sha256"],
        "executor_generation":release["current"]["executor_generation"],
        "reviewer":release["by"], "reason":release["reason"], "authorization_sequence":e.review.sequence,
        "release_sequence":e.released.sequence, "resolution_sequence":e.closed.sequence,
        "resolution":e.closed.payload["outcome"], "withheld_payloads":entries.len()-6,
        "first_sequence":entries[0].sequence,"last_sequence":entries.last().map(|entry| entry.sequence)
    }))
}
