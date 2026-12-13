//! Reconcile an independent observation feed against verified claims and outcomes.
//! A matching claim alone never proves that a particular provider call happened.
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use contextos_audit::AuditEntry;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{Failure, audit_verify, read, typed};

#[derive(clap::Args)]
pub struct Options {
    #[arg(long)]
    entries: PathBuf,
    #[arg(long)]
    keys: PathBuf,
    /// Trusted tenant, supplied independently of the observations.
    #[arg(long)]
    tenant_id: String,
    /// Last audit record hash obtained independently of the export.
    #[arg(long)]
    head: String,
    /// JSON array from the provider, tool proxy or model gateway.
    #[arg(long)]
    observations: PathBuf,
    /// Fail on empty, unmatched, duplicate or inconclusive observations.
    #[arg(long)]
    fail_on_gap: bool,
    /// Also write a Markdown executive summary.
    #[arg(long)]
    report: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    event_id: String,
    tenant_id: String,
    kind: String,
    target: String,
    agent_id: Option<String>,
    run_id: Option<String>,
    attempt_id: Option<String>,
    operation_id: Option<String>,
    action_digest: Option<String>,
    reservation_id: Option<String>,
}

#[derive(Default)]
struct Evidence<'a> {
    admissions: BTreeMap<&'a str, &'a str>,
    claims: BTreeMap<(&'a str, &'a str, &'a str), &'a AuditEntry>,
    outcomes: BTreeMap<(&'a str, &'a str, &'a str), Vec<&'a AuditEntry>>,
    refusals: usize,
}

fn invalid(s: &str) -> Failure {
    Failure::Rejected(json!({"error":s}))
}

impl<'a> Evidence<'a> {
    fn index(chain: &'a [AuditEntry]) -> Result<Self, Failure> {
        let mut index = Self::default();
        for entry in chain {
            let p = &entry.payload;
            let Some(run) = p["run_id"].as_str() else { continue };
            let (kind, field, claim) = match entry.kind.as_str() {
                "run_admitted" => {
                    let agent = p["agent_id"]
                        .as_str()
                        .ok_or_else(|| invalid("missing admitted agent"))?;
                    if index.admissions.insert(run, agent).is_some_and(|a| a != agent) {
                        return Err(invalid("ambiguous run identity"));
                    }
                    continue;
                }
                "operation_claim" => ("tool", "attempt_id", true),
                "effect_observation" => ("tool", "attempt_id", false),
                "usage_claimed" => ("model", "reservation_id", true),
                "usage_settled" => ("model", "reservation_id", false),
                "release_evaluation_refusal" => {
                    index.refusals += 1;
                    continue;
                }
                _ => continue,
            };
            let Some(id) = p[field].as_str() else { continue };
            let key = (kind, run, id);
            if claim {
                if index.claims.insert(key, entry).is_some() {
                    return Err(invalid("ambiguous claim identity"));
                }
            } else {
                index.outcomes.entry(key).or_default().push(entry);
            }
        }
        Ok(index)
    }

    fn correlate(&self, o: &Observation) -> (&'static str, Option<u64>) {
        let tool = o.kind == "tool";
        let token = if tool { &o.attempt_id } else { &o.reservation_id };
        let (Some(run), Some(id), Some(agent)) = (&o.run_id, token, &o.agent_id) else {
            return ("unattributed", None);
        };
        if self.admissions.get(run.as_str()).copied() != Some(agent.as_str()) {
            return ("unknown_agent_or_run", None);
        }
        let key = (o.kind.as_str(), run.as_str(), id.as_str());
        let Some(claim) = self.claims.get(&key) else {
            return ("claim_missing", None);
        };
        let p = &claim.payload;
        if tool {
            let (Some(operation), Some(action)) = (&o.operation_id, &o.action_digest) else {
                return ("unattributed", None);
            };
            if p["operation_id"] != *operation || p["action_digest"] != *action || p["capability_id"] != o.target {
                return ("binding_mismatch", None);
            }
        } else if p["model"] != o.target {
            return ("binding_mismatch", None);
        }
        let confirmed = self.outcomes.get(&key).is_some_and(|rows| {
            rows.iter().any(|e| {
                let outcome = &e.payload;
                e.sequence > claim.sequence
                    && if tool {
                        outcome["operation_id"] == p["operation_id"]
                            && outcome["action_digest"] == p["action_digest"]
                            && outcome["finality"] == "definitive"
                            && outcome["verification_status"] == "verified"
                    } else {
                        outcome["verified"] == true
                            && outcome["model"] == p["model"]
                            && outcome["reporter"] == p["reporter"]
                    }
            })
        });
        (if confirmed { "matched" } else { "unconfirmed" }, Some(claim.sequence))
    }
}

pub(crate) fn run(options: Options) -> Result<Value, Failure> {
    let (proof, chain) = audit_verify::verify(&options.entries, &options.keys, None)?;
    if proof["tenant_id"] != options.tenant_id
        || proof["last_record_hash"] != options.head
        || proof["payload_unverified_sequences"] != json!([])
        || chain.iter().any(|e| e.tenant_id != options.tenant_id)
    {
        return Err(invalid(
            "expected a complete, unmasked tenant chain ending at the trusted head",
        ));
    }
    let index = Evidence::index(&chain)?;
    let events: Vec<Observation> = typed(read(&options.observations)?, "observations")?;
    let mut ids = BTreeSet::new();
    let mut counts = BTreeMap::new();
    let mut used = BTreeSet::new();
    let mut gaps = Vec::new();
    for event in &events {
        if event.tenant_id != options.tenant_id
            || !matches!(event.kind.as_str(), "tool" | "model")
            || event.event_id.trim().is_empty()
            || event.target.trim().is_empty()
            || !ids.insert(&event.event_id)
        {
            return Err(invalid(
                "expected distinct event ids, a target, tool or model, and the named tenant",
            ));
        }
        let (mut state, sequence) = index.correlate(event);
        if sequence.is_some_and(|s| !used.insert(s)) {
            state = "claim_reused";
        }
        *counts.entry(state).or_insert(0_usize) += 1;
        if state != "matched" {
            gaps.push(
                json!({"event_id":event.event_id,"agent_id":event.agent_id,"run_id":event.run_id,
                "kind":event.kind,"target":event.target,"reason":state,"claim_sequence":sequence}),
            );
        }
    }
    let observed = events.len();
    let matched = counts.get("matched").copied().unwrap_or_default();
    let complete = observed > 0 && gaps.is_empty();
    let report = json!({"audit":proof,"observed":observed,"matched":matched,"counts":counts,
        "release_refusals_on_runs":index.refusals,"all_observations_matched":complete,"gaps":gaps});
    if let Some(path) = options.report {
        let summary = format!(
            "# Governance coverage\n\n{matched} of {observed} supplied provider calls matched a verified claim and outcome.\n\n{} calls need investigation. The audit export contains {} release refusals on active runs.\n\nThis comparison covers only the supplied feed. Missing telemetry can hide other calls.\n",
            gaps.len(),
            index.refusals
        );
        std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(path)
            .and_then(|mut file| std::io::Write::write_all(&mut file, summary.as_bytes()))
            .map_err(|e| Failure::Usage(e.to_string()))?;
    }
    if !complete && options.fail_on_gap {
        Err(Failure::Rejected(report))
    } else {
        Ok(report)
    }
}
