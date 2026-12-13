//! Evaluation results on agent releases (see
//! [`contextos_gateway::release_evaluations`]).
//!
//! | Route | Scope |
//! |---|---|
//! | `POST /v1/agent-releases/evaluations` | `evaluate` (an independent evaluator) |
//! | `POST /v1/agent-releases/evaluations/query` | `audit:read` (`{"release": …}`: its results) |

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use contextos_gateway::release_evaluations::{EvaluationResult, ReleaseEvaluationError};
use contextos_store::{AppendLog, DocumentStore};
use serde_json::{Value, json};

use crate::app::{ApiError, ApiResult, AppState, authorize, dispatch_gateway, parse_body};

fn invalid(e: impl std::fmt::Display) -> ApiError {
    ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "request_invalid", e.to_string())
}

fn unavailable() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "store_unavailable",
        "The store or audit log is unavailable.",
    )
}

pub(crate) async fn record<S, L>(
    State(state): State<Arc<AppState<S, L>>>,
    headers: HeaderMap,
    bytes: Bytes,
) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let caller = authorize(&state, &headers, Some("evaluate"))?;
    if caller.has("dispatch") || caller.has("admit") {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "evaluator_not_independent",
            "Whoever runs agents cannot record release evaluations for them.",
        ));
    }
    let gateway = dispatch_gateway(&state)?;
    let mut body: Value = parse_body(&state, &bytes)?;
    let proof = body
        .as_object_mut()
        .and_then(|o| o.remove("attestation"))
        .map(serde_json::from_value)
        .transpose()
        .map_err(invalid)?;
    let result: EvaluationResult = serde_json::from_value(body).map_err(invalid)?;
    match gateway
        .submit_release_evaluation(&caller.tenant_id, &result, &caller.principal_id, proof.as_ref())
        .await
    {
        Ok(receipt) => {
            let status = if receipt.duplicate {
                StatusCode::OK
            } else {
                StatusCode::CREATED
            };
            Ok((status, axum::Json(receipt.record)).into_response())
        }
        Err(ReleaseEvaluationError::Signature(code)) => Err(ApiError::new(
            StatusCode::FORBIDDEN,
            code,
            "A trusted evaluation signature is required for this suite.",
        )),
        Err(ReleaseEvaluationError::Stale) => Err(ApiError::new(
            StatusCode::CONFLICT,
            "evaluation_stale",
            "A newer or conflicting signed evaluation already exists.",
        )),
        Err(ReleaseEvaluationError::Invalid(m)) => Err(invalid(m)),
        Err(ReleaseEvaluationError::Gateway(_)) => Err(unavailable()),
    }
}

pub(crate) async fn query<S, L>(State(state): State<Arc<AppState<S, L>>>, headers: HeaderMap, bytes: Bytes) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let caller = authorize(&state, &headers, Some("audit:read"))?;
    let gateway = dispatch_gateway(&state)?;
    let body: Value = parse_body(&state, &bytes)?;
    let release = body
        .get("release")
        .cloned()
        .ok_or_else(|| invalid("a release ref is required"))?;
    if !contextos_gateway::release_evaluations::valid_release(&release) {
        return Err(invalid("expected an agent_release artifact ref"));
    }
    let identity = |field: &str| match body.get(field) {
        None => Ok(None),
        Some(value) => value
            .as_str()
            .filter(|id| !id.trim().is_empty() && id.len() <= 256)
            .map(Some)
            .ok_or_else(|| invalid(format!("invalid {field}"))),
    };
    let agent = identity("agent_id")?;
    let by = identity("admitted_by")?;
    if agent.is_none() && by.is_some() {
        return Err(invalid("admitted_by requires agent_id"));
    }
    let results = gateway
        .release_evaluations(&caller.tenant_id, &release)
        .await
        .map_err(|_| unavailable())?;
    let mut response = json!({"release":release,"results":results});
    if let Some(agent) = agent {
        if !gateway
            .policy_matches(&caller.tenant_id)
            .await
            .map_err(|_| unavailable())?
        {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "release_policy_mismatch",
                "Use a replica running the active policy.",
            ));
        }
        response["gate"] =
            json!(gateway.assess_release(&caller.tenant_id, agent, by.unwrap_or_default(), &release, &results));
    }
    Ok(axum::Json(response).into_response())
}

/// A configuration reader alone cannot write, and an on-call controller alone
/// cannot change the policy under which that controller can release holds.
pub(crate) async fn activate<S, L>(
    State(state): State<Arc<AppState<S, L>>>,
    headers: HeaderMap,
    bytes: Bytes,
) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    use contextos_gateway::release_evaluations::cluster::ActivationError;
    let caller = authorize(&state, &headers, Some("config"))?;
    if !caller.has("control") || caller.has("dispatch") || caller.has("admit") || caller.has("evaluate") {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "policy_admin_required",
            "Use an independent configuration and control principal.",
        ));
    }
    let request = serde_json::from_value(parse_body(&state, &bytes)?).map_err(invalid)?;
    match dispatch_gateway(&state)?
        .activate_release_policy(&caller.tenant_id, &caller.principal_id, request)
        .await
    {
        Ok(body) => Ok(axum::Json(body).into_response()),
        Err(e @ ActivationError::Invalid) => Err(invalid(e)),
        Err(e @ ActivationError::Conflict) => Err(ApiError::new(
            StatusCode::CONFLICT,
            "release_policy_conflict",
            e.to_string(),
        )),
        Err(ActivationError::Unavailable(_)) => Err(unavailable()),
    }
}
