//! Two-phase acceptance of signed results. A durable pending marker fences
//! older submissions before the audit append. Recovery can finish the same
//! statement or replace it with a newer one. Only committed rows qualify.
use contextos_audit::evaluation_signature::Attestation;
use contextos_contract::canonical::is_sha256_digest;
use contextos_contract::validation::{add_contract_seconds, compare_contract_times, is_contract_timestamp};
use contextos_store::{AppendLog, DocKey, DocumentStore, StoreError, Versioned};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{cmp::Ordering, collections::BTreeMap};

use super::{
    EvaluationResult, MAX_RESULTS, ReleaseEvaluationError as Refusal, history, order_results, release_key, signing,
};
use crate::{Gateway, GatewayError};

#[derive(Debug)]
pub struct Submission {
    pub record: Value,
    pub duplicate: bool,
}

// This fence survives bounded history eviction and key rotation. It is scoped by
// the document's tenant and exact artifact, plus suite id (including version changes).
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Head {
    completed_at: String,
    statement_sha256: String,
    audit_sequence: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pending: Option<Writer>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Writer {
    id: String,
    until: String,
}

#[derive(Serialize)]
struct Journal {
    results: Vec<Value>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    signed_heads: BTreeMap<String, Head>,
}

impl Journal {
    fn load(doc: Option<&Versioned>, release: &Value) -> Result<Self, GatewayError> {
        let results = history(doc, release)?;
        let signed_heads: BTreeMap<String, Head> = doc
            .and_then(|d| d.body.get("signed_heads"))
            .map(|v| serde_json::from_value(v.clone()))
            .transpose()
            .map_err(|_| StoreError::Integrity)?
            .unwrap_or_default();
        if signed_heads.len() > MAX_RESULTS
            || results.iter().any(|row| {
                row.get("attestation").is_some()
                    && !signed_heads.contains_key(row["suite_id"].as_str().unwrap_or_default())
            })
        {
            return Err(StoreError::Integrity.into());
        }
        for (suite, head) in &signed_heads {
            if !is_contract_timestamp(&head.completed_at) || !is_sha256_digest(&head.statement_sha256) {
                return Err(StoreError::Integrity.into());
            }
            if head.audit_sequence.is_some() == head.pending.is_some()
                || head
                    .pending
                    .as_ref()
                    .is_some_and(|w| w.id.is_empty() || !is_contract_timestamp(&w.until))
            {
                return Err(StoreError::Integrity.into());
            }
            if let Some(seq) = head.audit_sequence {
                let latest = results.iter().rev().find(|row| row["suite_id"] == *suite);
                let consistent = match latest {
                    Some(row) => {
                        row["audit_sequence"] == seq
                            && row["attestation"]["completed_at"] == head.completed_at
                            && row["statement_sha256"] == head.statement_sha256
                    }
                    None => {
                        results.len() == MAX_RESULTS && results[0]["audit_sequence"].as_u64().is_some_and(|s| s > seq)
                    }
                };
                if !consistent {
                    return Err(StoreError::Integrity.into());
                }
            }
        }
        Ok(Self { results, signed_heads })
    }

    fn claim(&mut self, suite: &str, proof: &Attestation, hash: &str, writer: Writer) -> Result<(), Refusal> {
        if self.signed_heads.len() >= MAX_RESULTS && !self.signed_heads.contains_key(suite) {
            return Err(Refusal::Invalid(
                "signed suite capacity exhausted for this artifact".into(),
            ));
        }
        self.signed_heads.insert(
            suite.into(),
            Head {
                completed_at: proof.completed_at.clone(),
                statement_sha256: hash.into(),
                audit_sequence: None,
                pending: Some(writer),
            },
        );
        Ok(())
    }

    fn ready(self) -> Result<Vec<Value>, GatewayError> {
        if self.signed_heads.values().any(|h| h.audit_sequence.is_none()) {
            // The old pass must never be visible between a failure's claim and audit.
            return Err(StoreError::Conflict {
                expected: None,
                actual: None,
            }
            .into());
        }
        Ok(self.results)
    }

    /// Returns a receipt for a completed retry, or None to continue the write.
    fn check(
        &self,
        suite: &str,
        proof: Option<&Attestation>,
        digest: Option<&str>,
    ) -> Result<Option<Submission>, Refusal> {
        let Some(head) = self.signed_heads.get(suite) else {
            return Ok(None);
        };
        let proof = proof.ok_or(Refusal::Signature("signature_required"))?;
        match compare_contract_times(&proof.completed_at, &head.completed_at) {
            Some(Ordering::Greater) => Ok(None),
            Some(Ordering::Equal) if digest == Some(&head.statement_sha256) => {
                let Some(sequence) = head.audit_sequence else {
                    return Ok(None);
                };
                let record = self
                    .results
                    .iter()
                    .find(|row| row["audit_sequence"] == sequence)
                    .ok_or(Refusal::Stale)?;
                Ok(Some(Submission {
                    record: record.clone(),
                    duplicate: true,
                }))
            }
            _ => Err(Refusal::Stale),
        }
    }
}

impl<S: DocumentStore + 'static, L: AppendLog + 'static> Gateway<S, L> {
    /// Compatibility entry point for unsigned suites.
    pub async fn record_release_evaluation(
        &self,
        tenant: &str,
        result: &EvaluationResult,
        evaluator: &str,
    ) -> Result<Value, Refusal> {
        self.submit_release_evaluation(tenant, result, evaluator, None)
            .await
            .map(|s| s.record)
    }

    async fn save_evaluations(
        &self,
        key: &DocKey,
        current: Option<&Versioned>,
        journal: &Journal,
    ) -> Result<bool, GatewayError> {
        let body = json!(journal);
        let written = match current {
            None => self.store.create(key, &body).await.map(|_| ()),
            Some(c) => self.store.compare_and_swap(key, c.revision, &body).await.map(|_| ()),
        };
        match written {
            Ok(()) => Ok(true),
            Err(e) if e.is_conflict() => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    pub async fn submit_release_evaluation(
        &self,
        tenant: &str,
        result: &EvaluationResult,
        evaluator: &str,
        proof: Option<&Attestation>,
    ) -> Result<Submission, Refusal> {
        result.validate()?;
        if !self.policy_matches(tenant).await.map_err(GatewayError::from)? {
            return Err(Refusal::Signature(super::cluster::MISMATCH));
        }
        if evaluator.trim().is_empty() {
            return Err(Refusal::Invalid("an evaluator principal is required".into()));
        }
        let now = self.now();
        let digest = signing::authenticate(
            self.release_evaluations.as_ref(),
            tenant,
            evaluator,
            result,
            proof,
            &now,
        )?;
        let key = release_key(tenant, &result.release).ok_or_else(|| Refusal::Invalid("release".into()))?;
        let suite = &result.suite_id;
        let mut record = json!(result);
        record["evaluator"] = json!(evaluator);
        record["recorded_at"] = json!(now);
        if let Some(proof) = proof {
            record["attestation"] = json!(proof);
            record["statement_sha256"] = json!(digest);
        }

        let writer = proof.map(|_| self.ports.ids.new_id("evaluation"));
        let mut sequence = None;
        for _ in 0..32 {
            let current = self.store.get(&key).await.map_err(GatewayError::from)?;
            let mut journal = Journal::load(current.as_ref(), &result.release)?;
            if let Some(receipt) = journal.check(suite, proof, digest.as_deref())? {
                // Never return a tampered cached receipt as an accepted retry.
                if record.as_object().is_none_or(|fields| {
                    fields
                        .iter()
                        .any(|(k, v)| k != "recorded_at" && receipt.record[k] != *v)
                }) {
                    return Err(GatewayError::from(StoreError::Integrity).into());
                }
                return Ok(receipt);
            }
            if let (Some(proof), Some(hash), Some(writer)) = (proof, &digest, &writer) {
                let pending = journal
                    .signed_heads
                    .get(suite)
                    .filter(|head| head.statement_sha256 == *hash)
                    .and_then(|head| head.pending.as_ref());
                if pending.is_none_or(|w| w.id != *writer) {
                    if sequence.is_some() {
                        return Err(Refusal::Stale);
                    }
                    let at = self.now();
                    // An identical request follows the writer to its committed receipt.
                    // A lost writer can be replaced after the short lease. A newer
                    // signed completion supersedes a pending report immediately.
                    if pending.is_some_and(|w| compare_contract_times(&at, &w.until) == Some(Ordering::Less)) {
                        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                        continue;
                    }
                    let until = add_contract_seconds(&at, 5).ok_or(GatewayError::from(StoreError::Integrity))?;
                    journal.claim(
                        suite,
                        proof,
                        hash,
                        Writer {
                            id: writer.clone(),
                            until,
                        },
                    )?;
                    self.save_evaluations(&key, current.as_ref(), &journal).await?;
                    continue;
                }
            }
            let seq = if let Some(seq) = sequence {
                seq
            } else {
                let entry = self
                    .audit
                    .append(tenant, "release_evaluation_recorded", record.clone(), &now)
                    .await
                    .map_err(GatewayError::from)?;
                sequence = Some(entry.sequence);
                entry.sequence
            };
            if let Some(head) = journal.signed_heads.get_mut(suite) {
                head.audit_sequence = Some(seq);
                head.pending = None;
            }
            let mut stored = record.clone();
            stored["audit_sequence"] = json!(seq);
            journal.results.push(stored.clone());
            order_results(&mut journal.results);
            if self.save_evaluations(&key, current.as_ref(), &journal).await? {
                return Ok(Submission {
                    record: if proof.is_some() { stored } else { record },
                    duplicate: false,
                });
            }
        }
        Err(GatewayError::from(StoreError::Conflict {
            expected: None,
            actual: None,
        })
        .into())
    }

    /// Results in audit order, oldest first. Unfinished signed writes fail closed.
    pub async fn release_evaluations(&self, tenant: &str, release: &Value) -> Result<Vec<Value>, GatewayError> {
        let key = release_key(tenant, release).ok_or(StoreError::Integrity)?;
        Journal::load(self.store.get(&key).await?.as_ref(), release)?.ready()
    }
}
