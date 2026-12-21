//! `/v1/mcp/{profile}`: stable MCP endpoints whose sessions are runs (see
//! [`crate::mcp_profiles`]).

use std::sync::Arc;
use std::time::SystemTime;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use contextos_store::{AppendLog, DocumentStore};

use super::{ApiError, ApiResult, AppState, EXECUTOR_GENERATION_HEADER};

pub const SESSION_HEADER: &str = "mcp-session-id";

fn profile_not_found() -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, "profile_not_found", "No such MCP profile.")
}

/// The run a request's session names, if it names one.
fn session(headers: &HeaderMap) -> Result<Option<String>, ApiError> {
    let Some(value) = headers.get(SESSION_HEADER) else {
        return Ok(None);
    };
    value
        .to_str()
        .ok()
        .filter(|v| contextos_contract::validation::is_contract_identifier(v))
        .map(|v| Some(v.to_owned()))
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "session_not_found", "No such session."))
}

/// The session itself executes its run: its requests carry the run's generation
/// unless the host states one.
fn with_generation(mut headers: HeaderMap, generation: u64) -> HeaderMap {
    if !headers.contains_key(EXECUTOR_GENERATION_HEADER)
        && let Ok(value) = HeaderValue::from_str(&generation.to_string())
    {
        headers.insert(EXECUTOR_GENERATION_HEADER, value);
    }
    headers
}

/// The live session's executor generation. `None` when the caller's credentials do not
/// check out (the run's endpoint then answers as it would); 404 when the caller has no
/// such session or its run has ended, which tells the host to open a new one.
async fn live_session<S, L>(state: &AppState<S, L>, headers: &HeaderMap, run_id: &str) -> Result<Option<u64>, ApiError>
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let header = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let Some(caller) = state.auth.authenticate(header) else {
        return Ok(None);
    };
    let gone = || ApiError::new(StatusCode::NOT_FOUND, "session_not_found", "No such session.");
    let admission = super::load_owned_admission(state, &caller, run_id)
        .await
        .map_err(|_| gone())?;
    let gateway = super::dispatch_gateway(state)?;
    let run = gateway.run_state(&admission).await.ok().flatten().unwrap_or_default();
    if !matches!(run["status"].as_str(), Some("created" | "running")) {
        return Err(gone());
    }
    Ok(Some(run["executor_generation"].as_u64().unwrap_or(1)))
}

/// `POST /v1/mcp/{profile}`.
pub(super) async fn profile_endpoint<S, L>(
    State(state): State<Arc<AppState<S, L>>>,
    Path(profile_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let Some(profile) = state.mcp_profiles.get(&profile_id).cloned() else {
        return Err(profile_not_found());
    };
    if let Some(run_id) = session(&headers)? {
        // The run's endpoint does the rest: authorization, ownership and governance.
        let generation = live_session(&state, &headers, &run_id).await?.unwrap_or(1);
        return super::execution::mcp_endpoint(State(state), Path(run_id), with_generation(headers, generation), body)
            .await;
    }
    crate::mcp_transport::check(&headers, &state.mcp_origins)?;
    let resource = format!("/v1/mcp/{profile_id}");
    let caller = crate::http::authorize_resource(&state, &headers, Some("admit"), &resource)?;
    if !caller.has("dispatch") {
        return Err(
            ApiError::forbidden().with_challenge(crate::protected_resource::challenge(
                state.public_url.as_deref(),
                &resource,
                Some("dispatch"),
            )),
        );
    }
    if profile.tenant_id.as_ref().is_some_and(|t| *t != caller.tenant_id) {
        return Err(profile_not_found());
    }
    let Ok(request) = crate::http::parse_body(&state, &body) else {
        return Ok(crate::mcp::parse_error());
    };
    if request["method"] != "initialize" {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "session_required",
            "Open a session with initialize, then send its Mcp-Session-Id with every request.",
        ));
    }
    let (run_id, run) = crate::mcp_profiles::session_run(&profile, &caller.tenant_id, SystemTime::now());
    let admitted = super::admission::admit(State(state.clone()), headers.clone(), Bytes::from(run.to_string())).await?;
    if admitted.status() != StatusCode::CREATED {
        return Ok(admitted);
    }
    tracing::info!(profile = %profile_id, run_id, principal = %caller.principal_id, "MCP session opened");
    let mut response =
        super::execution::mcp_endpoint(State(state), Path(run_id.clone()), with_generation(headers, 1), body).await?;
    if let Ok(value) = HeaderValue::from_str(&run_id) {
        response.headers_mut().insert(SESSION_HEADER, value);
    }
    Ok(response)
}

/// `DELETE /v1/mcp/{profile}`: ends the session by completing its run.
pub(super) async fn end_session<S, L>(
    State(state): State<Arc<AppState<S, L>>>,
    Path(profile_id): Path<String>,
    headers: HeaderMap,
) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    if !state.mcp_profiles.contains_key(&profile_id) {
        return Err(profile_not_found());
    }
    let Some(run_id) = session(&headers)? else {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "session_required",
            "Name the session to end in Mcp-Session-Id.",
        ));
    };
    let generation = live_session(&state, &headers, &run_id).await?.unwrap_or(1);
    let headers = with_generation(headers, generation);
    super::lifecycle::lifecycle(State(state), Path((run_id, "complete".to_owned())), headers).await
}
