//! Persisted collector checkpoints: stores a checksummed snapshot of Tower's verified
//! fleet model and each source's verified audit anchor so restarts resume from the last
//! verified entry instead of re-reading and re-verifying every chain from genesis.
//!
//! Safety invariants:
//! - Every saved checkpoint carries a SHA-256 digest over its serialized snapshot;
//!   any corrupt, truncated, or schema-mismatched checkpoint is discarded and rebuilt
//!   from genesis against the pinned anchors in [`crate::pins`]. The digest is not
//!   keyed: it detects corruption, not an editor with write access to Tower's store,
//!   which is trusted for the checkpoint's aggregates as it is for pins and records.
//! - Each source's checkpointed anchor must sit at or behind its pin in [`crate::pins`]
//!   (and match it when on it), or the whole checkpoint is refused. The collector then
//!   re-links the anchor to the pinned chain entry by signed entry, so an anchor that is
//!   not a real entry of that chain breaks the source instead of skipping verification.
//! - On resumption, [`crate::collector::sync_pinned`] verifies every new page directly
//!   against the restored anchor (`prev_hash`, `sequence`, Ed25519 signature) and marks
//!   the source `history_truncated` if the runtime's head is behind the anchor.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use contextos_audit::AuditEntry;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::approvals::Approvals;
use crate::fleet::{AgentActivity, AgentKey, Change, Counts, Fleet, Hour, Open, Revoked, RunSummary, SourceState};
use crate::inventory::SeenMap;
use crate::spend::AgentSpend;

pub use crate::checkpoint_store::{MAX_CHECKPOINT_BYTES, StoreCheckpoints};

/// Snapshot schema version. Incompatible versions are ignored and rebuilt from genesis.
/// Version 3 stores the snapshot as chunked text ([`crate::checkpoint_store`]).
pub const SCHEMA_VERSION: u32 = 3;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PersistedSource {
    id: String,
    tenant_id: Option<String>,
    verified_to: u64,
    head: u64,
    broken: Option<Value>,
    last_error: Option<String>,
    last_sync: Option<String>,
    unattributed: u64,
    revoked: BTreeMap<String, String>,
    revocations: BTreeMap<String, Revoked>,
    conformance: Vec<Value>,
    break_glass: Vec<Value>,
    event_counts: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "VecDeque::is_empty")]
    release_refusals: VecDeque<Value>,
    #[serde(default, skip_serializing_if = "VecDeque::is_empty")]
    workload_renewals: VecDeque<Value>,
    #[serde(default, skip_serializing_if = "VecDeque::is_empty")]
    recoveries: VecDeque<crate::fleet::recoveries::Recovery>,
    anchor: Option<AuditEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedAgent {
    key: AgentKey,
    agent_id: String,
    agent_urn: Option<String>,
    sources: BTreeSet<String>,
    tenants: BTreeSet<String>,
    packs: BTreeSet<String>,
    source_packs: BTreeSet<(String, String)>,
    intents: BTreeSet<String>,
    models: BTreeSet<String>,
    evaluators: BTreeSet<String>,
    admitted_profiles: BTreeSet<String>,
    admitted_controls: BTreeSet<String>,
    admitted_by: BTreeSet<String>,
    surfaced: BTreeSet<String>,
    first_seen: String,
    last_seen: String,
    runs: u64,
    runs_by_status: BTreeMap<String, u64>,
    child_runs: u64,
    delegates_to: BTreeSet<AgentKey>,
    capabilities: BTreeMap<String, Counts>,
    refusals: BTreeMap<String, u64>,
    approvals_required: u64,
    approvals_redeemed: u64,
    escalations: u64,
    decisions: u64,
    scores: u64,
    low_scores: u64,
    loops: u64,
    repeated_effects: u64,
    output_schema_violations: u64,
    memory_operations: u64,
    checkpoints: u64,
    unresolved: BTreeSet<String>,
    unresolved_untracked: u64,
    hours: BTreeMap<i64, Hour>,
    seen: SeenMap,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct FleetSnapshot {
    schema_version: u32,
    pub(crate) revision: u64,
    sources: Vec<PersistedSource>,
    agents: Vec<PersistedAgent>,
    spend: BTreeMap<AgentKey, AgentSpend>,
    approvals: Approvals,
    runs: Vec<((String, String), RunSummary)>,
    order: VecDeque<(String, String)>,
    traces: Vec<((String, String), String)>,
    attempts: Vec<((String, String), Open)>,
    attempt_order: VecDeque<(String, String)>,
    changes: VecDeque<Change>,
    agents_per_tenant: Vec<((String, String), usize)>,
    #[serde(default)]
    escalated: crate::escalated::EscalatedRuns,
}

impl PersistedSource {
    pub(crate) fn id(&self) -> &str {
        &self.id
    }

    pub(crate) fn anchor(&self) -> Option<&AuditEntry> {
        self.anchor.as_ref()
    }
}

impl FleetSnapshot {
    pub(crate) fn sources(&self) -> &[PersistedSource] {
        &self.sources
    }
}

impl From<&SourceState> for PersistedSource {
    fn from(s: &SourceState) -> Self {
        Self {
            id: s.id.clone(),
            tenant_id: s.tenant_id.clone(),
            verified_to: s.verified_to,
            head: s.head,
            broken: s.broken.clone(),
            last_error: s.last_error.clone(),
            last_sync: s.last_sync.clone(),
            unattributed: s.unattributed,
            revoked: s.revoked.clone(),
            revocations: s.revocations.clone(),
            conformance: s.conformance.clone(),
            break_glass: s.break_glass.clone(),
            event_counts: s.event_counts.clone(),
            release_refusals: s.release_refusals.clone(),
            workload_renewals: s.workload_renewals.clone(),
            recoveries: s.recoveries.clone(),
            anchor: s.anchor.clone(),
        }
    }
}

impl From<PersistedSource> for SourceState {
    fn from(s: PersistedSource) -> Self {
        Self {
            id: s.id,
            tenant_id: s.tenant_id,
            verified_to: s.verified_to,
            head: s.head,
            broken: s.broken,
            last_error: s.last_error,
            last_sync: s.last_sync,
            unattributed: s.unattributed,
            revoked: s.revoked,
            revocations: s.revocations,
            conformance: s.conformance,
            break_glass: s.break_glass,
            event_counts: s.event_counts,
            release_refusals: s.release_refusals,
            workload_renewals: s.workload_renewals,
            recoveries: s.recoveries,
            deployment: Value::Null,
            packs: Value::Null,
            anchor: s.anchor,
        }
    }
}

impl From<&AgentActivity> for PersistedAgent {
    fn from(a: &AgentActivity) -> Self {
        Self {
            key: a.key.clone(),
            agent_id: a.agent_id.clone(),
            agent_urn: a.agent_urn.clone(),
            sources: a.sources.clone(),
            tenants: a.tenants.clone(),
            packs: a.packs.clone(),
            source_packs: a.source_packs.clone(),
            intents: a.intents.clone(),
            models: a.models.clone(),
            evaluators: a.evaluators.clone(),
            admitted_profiles: a.admitted_profiles.clone(),
            admitted_controls: a.admitted_controls.clone(),
            admitted_by: a.admitted_by.clone(),
            surfaced: a.surfaced.clone(),
            first_seen: a.first_seen.clone(),
            last_seen: a.last_seen.clone(),
            runs: a.runs,
            runs_by_status: a.runs_by_status.clone(),
            child_runs: a.child_runs,
            delegates_to: a.delegates_to.clone(),
            capabilities: a.capabilities.clone(),
            refusals: a.refusals.clone(),
            approvals_required: a.approvals_required,
            approvals_redeemed: a.approvals_redeemed,
            escalations: a.escalations,
            decisions: a.decisions,
            scores: a.scores,
            low_scores: a.low_scores,
            loops: a.loops,
            repeated_effects: a.repeated_effects,
            output_schema_violations: a.output_schema_violations,
            memory_operations: a.memory_operations,
            checkpoints: a.checkpoints,
            unresolved: a.unresolved.clone(),
            unresolved_untracked: a.unresolved_untracked,
            hours: a.hours.clone(),
            seen: a.seen.clone(),
        }
    }
}

impl From<PersistedAgent> for AgentActivity {
    fn from(a: PersistedAgent) -> Self {
        Self {
            key: a.key,
            agent_id: a.agent_id,
            agent_urn: a.agent_urn,
            sources: a.sources,
            tenants: a.tenants,
            packs: a.packs,
            source_packs: a.source_packs,
            intents: a.intents,
            models: a.models,
            evaluators: a.evaluators,
            admitted_profiles: a.admitted_profiles,
            admitted_controls: a.admitted_controls,
            admitted_by: a.admitted_by,
            surfaced: a.surfaced,
            first_seen: a.first_seen,
            last_seen: a.last_seen,
            runs: a.runs,
            runs_by_status: a.runs_by_status,
            child_runs: a.child_runs,
            delegates_to: a.delegates_to,
            capabilities: a.capabilities,
            refusals: a.refusals,
            approvals_required: a.approvals_required,
            approvals_redeemed: a.approvals_redeemed,
            escalations: a.escalations,
            decisions: a.decisions,
            scores: a.scores,
            low_scores: a.low_scores,
            loops: a.loops,
            repeated_effects: a.repeated_effects,
            output_schema_violations: a.output_schema_violations,
            memory_operations: a.memory_operations,
            checkpoints: a.checkpoints,
            unresolved: a.unresolved,
            unresolved_untracked: a.unresolved_untracked,
            hours: a.hours,
            seen: a.seen,
        }
    }
}

pub(crate) fn capture(fleet: &Fleet) -> FleetSnapshot {
    FleetSnapshot {
        schema_version: SCHEMA_VERSION,
        revision: fleet.revision,
        sources: fleet.sources.values().map(PersistedSource::from).collect(),
        agents: fleet.agents.values().map(PersistedAgent::from).collect(),
        spend: fleet.spend.clone(),
        approvals: fleet.approvals.clone(),
        runs: fleet.runs.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
        order: fleet.order.clone(),
        traces: fleet.traces.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
        attempts: fleet.attempts.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
        attempt_order: fleet.attempt_order.clone(),
        changes: fleet.changes.clone(),
        agents_per_tenant: fleet.agents_per_tenant.iter().map(|(k, v)| (k.clone(), *v)).collect(),
        escalated: fleet.escalated.clone(),
    }
}

pub(crate) fn apply_snapshot(fleet: &mut Fleet, snap: FleetSnapshot) {
    fleet.revision = snap.revision;
    fleet.sources = snap
        .sources
        .into_iter()
        .map(|s| (s.id.clone(), SourceState::from(s)))
        .collect();
    fleet.agents = snap
        .agents
        .into_iter()
        .map(|a| (a.key.clone(), AgentActivity::from(a)))
        .collect();
    fleet.spend = snap.spend;
    fleet.approvals = snap.approvals;
    fleet.runs = snap.runs.into_iter().collect();
    fleet.order = snap.order;
    fleet.traces = snap.traces.into_iter().collect();
    fleet.attempts = snap.attempts.into_iter().collect();
    fleet.attempt_order = snap.attempt_order;
    fleet.changes = snap.changes;
    fleet.agents_per_tenant = snap.agents_per_tenant.into_iter().collect();
    fleet.escalated = snap.escalated;
}

/// Whether a checkpointed `anchor` may be resumed from: it must sit at or behind the
/// source's pin, and match it when it sits on it. An anchor behind the pin is then
/// re-linked by the collector, entry by signed entry, until the pin is reached, so an
/// anchor that is not a real entry of the pinned chain breaks the source instead of
/// being trusted. An anchor past its pin (or with no pin) cannot be checked that way.
pub(crate) fn anchor_is_pinned(anchor: &AuditEntry, pin: Option<&crate::pins::Pin>) -> bool {
    pin.is_some_and(|p| {
        anchor.sequence < p.sequence || (anchor.sequence == p.sequence && anchor.record_hash == p.record_hash)
    })
}
