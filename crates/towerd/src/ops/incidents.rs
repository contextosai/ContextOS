//! Export a completed recovery against the last incident record Tower
//! already verified. This reads the runtime with the audit credential only.
use std::{sync::Arc, time::Duration};

use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::post;
use contextos_audit::{
    AuditEntry, KeyRing,
    incident::{self, provenance},
};
use contextos_store::{AppendLog, DocumentStore};
use serde_json::{Value, json};

use crate::api::{ApiError, ApiResult, Shared, caller_any};
use crate::collector::wall_clock;
use crate::fleet::{Fleet, recoveries::Recovery};
use crate::inbox::Filter;
use crate::source::Source;

const PAGE: usize = 128;
const MAX_PAGES: usize = 32;

pub(super) fn routes<S, L>() -> Router<Shared<S, L>>
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    Router::new()
        .route(
            "/api/inbox/{source}/{escalation_id}/incident-export",
            post(export_runtime::<S, L>),
        )
        .route(
            "/api/inbox/{source}/{escalation_id}/incident-export/with-review",
            post(export_with_review::<S, L>),
        )
}

pub(super) fn recent(fleet: &Fleet, source: &str, declarations: &Value, filter: &Filter) -> Vec<Value> {
    let Some(state) = fleet.sources.get(source) else {
        return Vec::new();
    };
    state
        .recoveries
        .iter()
        .filter_map(|r| {
            let at = r.released_at.as_ref()?;
            let agent = crate::escalated::agent_of(fleet, source, &r.run);
            let team = agent.as_deref().and_then(|a| declarations[a]["team"].as_str());
            let row = json!({"source":source,"tenant_id":state.tenant_id,"escalation_id":r.id,"run_id":r.run,
            "agent":agent,"team":team,"released_at":at,"closed":r.closed,"tower_linked":r.tower_linked,"chain_broken":state.broken.is_some()});
            filter.keeps(&row).then_some(row)
        })
        .collect()
}

fn incomplete() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "incident_incomplete",
        "A complete recovery was not found in the export window. Check the audit chain and use ctx incident-export for older evidence.",
    )
}

fn unavailable() -> ApiError {
    ApiError::new(
        StatusCode::BAD_GATEWAY,
        "incident_unavailable",
        "Could not read the signed incident evidence.",
    )
}

/// The evidence reaches into entries archived and trimmed from the store.
fn trimmed(through: u64) -> ApiError {
    ApiError::new(
        StatusCode::GONE,
        "incident_trimmed",
        format!(
            "The incident evidence reaches into entries archived and trimmed from the store (through {through}). \
             Export it with ctx incident-export from the archive and the store together."
        ),
    )
}

fn mismatch() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "incident_mismatch",
        "The incident evidence could not be verified against the collected chain.",
    )
}

async fn collect(source: &Source, tenant: String, recovery: Recovery) -> Result<(Value, Arc<KeyRing>), ApiError> {
    let keys = Arc::new(source.keys().await.map_err(|_| unavailable())?);
    let mut entries = Vec::new();
    let mut end = recovery.through;
    for _ in 0..MAX_PAGES {
        if end == 0 {
            break;
        }
        let limit = usize::try_from(end).unwrap_or(PAGE).min(PAGE);
        let start = end - limit as u64 + 1;
        let mut page = match source.entries(start, limit).await {
            Ok(page) => page.entries,
            Err(crate::source::SourceError::Trimmed { anchor }) => return Err(trimmed(anchor.sequence)),
            Err(_) => return Err(unavailable()),
        };
        if page.len() != limit
            || page
                .iter()
                .enumerate()
                .any(|(i, e)| e.sequence != start + i as u64 || e.tenant_id != tenant)
        {
            return Err(mismatch());
        }
        // Keep only possible evidence while paging backwards. The exporter
        // strips even other renewals and competing reviews of this run.
        for entry in &mut page {
            let p = &entry.payload;
            let needed = match entry.kind.as_str() {
                "workload_renewal_authorized" | "workload_renewed" => p["run_id"] == recovery.run,
                "workload_recovery_authorized"
                | "workload_quarantine_released"
                | "escalation_opened"
                | "escalation_resolved" => p["escalation_id"] == recovery.id,
                _ => false,
            };
            if !needed {
                entry.payload = Value::Null;
            }
        }
        page.append(&mut entries);
        let ring = keys.clone();
        let id = recovery.id.clone();
        let expected = tenant.clone();
        // Signature verification can be expensive on a busy tenant.
        let (rows, result) = tokio::task::spawn_blocking(move || {
            let result = incident::export(&page, &ring, &expected, &id);
            (page, result)
        })
        .await
        .map_err(|_| unavailable())?;
        match result {
            Ok(bundle) => {
                let last = bundle["entries"]
                    .as_array()
                    .and_then(|a| a.last())
                    .ok_or_else(mismatch)?;
                if last["sequence"] != recovery.through || last["record_hash"] != recovery.hash {
                    return Err(mismatch());
                }
                return Ok((bundle, keys));
            }
            Err(incident::Error::Incomplete) => {
                entries = rows;
                end = start - 1;
            }
            Err(_) => return Err(mismatch()),
        }
    }
    Err(incomplete())
}

/// Read forward from the signed request pointer. Never search the journal
/// by a name, reason or timestamp. Keep only the two matching payloads.
async fn review_entries<L: AppendLog>(log: &L, link: &provenance::RecordRef) -> Result<Vec<AuditEntry>, ApiError> {
    if let Some(anchor) = log
        .anchor(crate::records::NAMESPACE)
        .await
        .map_err(|_| unavailable())?
        .filter(|a| a.row.sequence >= link.sequence)
    {
        return Err(trimmed(anchor.row.sequence));
    }
    let mut from = link.sequence;
    let mut entries = Vec::new();
    let reference = json!(link);
    for _ in 0..MAX_PAGES {
        let rows = log
            .range(crate::records::NAMESPACE, from, PAGE)
            .await
            .map_err(|_| unavailable())?;
        if rows.is_empty() {
            break;
        }
        for row in rows {
            let mut entry: AuditEntry = serde_json::from_value(row.body).map_err(|_| mismatch())?;
            if entry.sequence != from || row.sequence != from || entry.record_hash != row.record_hash {
                return Err(mismatch());
            }
            if entries.is_empty() {
                if entry.record_hash != link.record_hash || entry.kind != "escalation_resolution_requested" {
                    return Err(mismatch());
                }
            } else if entry.kind == "escalation_resolution_result" && entry.payload["tower_review"] == reference {
                entries.push(entry);
                return Ok(entries);
            } else {
                entry.payload = Value::Null;
            }
            entries.push(entry);
            from = from.checked_add(1).ok_or_else(mismatch)?;
        }
    }
    Err(incomplete())
}

async fn export_runtime<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    Path(ids): Path<(String, String)>,
) -> ApiResult {
    export(t, headers, ids, false).await
}

async fn export_with_review<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    Path(ids): Path<(String, String)>,
) -> ApiResult {
    export(t, headers, ids, true).await
}

async fn export<S: DocumentStore, L: AppendLog>(
    t: Shared<S, L>,
    headers: HeaderMap,
    (source_id, id): (String, String),
    with_review: bool,
) -> ApiResult {
    let c = caller_any(&t, &headers, &["risk", "operator"])?;
    crate::tenant_scope::require_source(&t, &c, &source_id)?;
    let source = t
        .sources
        .active()
        .into_iter()
        .find(|s| s.id() == source_id)
        .ok_or_else(|| ApiError::not_found("active source"))?;
    let (tenant, recovery) = {
        let fleet = t.fleet.read().await;
        let state = fleet.sources.get(&source_id).ok_or_else(incomplete)?;
        if state.broken.is_some() {
            return Err(mismatch());
        }
        let row = state
            .recoveries
            .iter()
            .find(|r| r.id == id && r.closed && r.released_at.is_some())
            .ok_or_else(incomplete)?;
        (state.tenant_id.clone().ok_or_else(incomplete)?, row.clone())
    };
    let build = async {
        let (runtime, keys) = collect(&source, tenant.clone(), recovery).await?;
        if !with_review {
            return Ok(runtime);
        }
        let link = provenance::request_ref(&runtime).map_err(|_| incomplete())?;
        let entries = review_entries(t.records.journal().log(), &link).await?;
        let tower = crate::source::key_ring(&t.journal_keys).map_err(|_| unavailable())?;
        let name = source_id.clone();
        let incident_id = id.clone();
        tokio::task::spawn_blocking(move || {
            let trust = provenance::Trust {
                runtime: &keys,
                journal: &tower,
                tenant: &tenant,
                id: &incident_id,
                source: &name,
            };
            provenance::export(&runtime, &entries, &trust).map_err(|_| mismatch())
        })
        .await
        .map_err(|_| unavailable())?
    };
    let bundle = tokio::time::timeout(Duration::from_secs(20), build)
        .await
        .map_err(|_| unavailable())??;
    let digest = incident::bundle_digest(&bundle).map_err(|_| mismatch())?;
    t.records
        .note(
            "workload_incident_exported",
            json!({"source":source_id,"tenant_id":bundle["tenant_id"],"escalation_id":id,
            "bundle_sha256":digest,"by":c.principal_id,"incident_version":bundle["incident_version"]}),
            &wall_clock(),
        )
        .await?;
    Ok(([(header::CACHE_CONTROL, "no-store")], axum::Json(bundle)).into_response())
}
