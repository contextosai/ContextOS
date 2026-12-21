//! Stable MCP endpoints for agent hosts: `/v1/mcp/{profile}`.
//!
//! A run's own endpoint (`/v1/runs/{run_id}/mcp`) changes with every run, so a host
//! needs an orchestrator to admit the run and hand it the URL first. Hosts configured
//! once (an IDE, a desktop assistant, a hosted agent platform) instead connect to one
//! profile URL, and each MCP session becomes a run:
//!
//! - `initialize` without a session admits a run from the profile's template, filling
//!   in fresh ids, the caller's tenant and a deadline `session_minutes` away. Admission
//!   runs exactly as for `POST /v1/runs`: the same checks, facts and refusals. The
//!   answer carries `Mcp-Session-Id`, the run id.
//! - Every later request carries that header and is handled by the run's endpoint, as
//!   if sent there: the same tools, governance and audit. A session belongs to the
//!   caller who opened it; for anyone else, and once the run has ended, it does not
//!   exist (404), and the host opens a new one.
//! - `DELETE` with the header ends the session by completing the run.
//!
//! The caller needs both the `admit` and `dispatch` scopes. A profile does not widen
//! what a caller may do: a caller with `admit` can already admit any run body, and a
//! profile fixes the body the operator reviewed. The template is the operator's
//! statement of what such sessions are for: its pack, purpose, agent identity, user
//! claims and limits.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use contextos_contract::ingress::parse_strict;
use serde_json::{Value, json};

use crate::config::McpProfileConfig;

/// A loaded profile.
#[derive(Debug, Clone)]
pub struct McpProfile {
    pub template: Value,
    pub tenant_id: Option<String>,
    pub session: Duration,
}

/// The parts of a run admission a template must have.
const TEMPLATE_PARTS: [&str; 5] = ["pack_ref", "request", "run_context", "contract", "limits"];

/// Reads and checks the configured profiles.
pub fn load(configs: &[McpProfileConfig]) -> Result<BTreeMap<String, McpProfile>, String> {
    let mut profiles = BTreeMap::new();
    for config in configs {
        let id = &config.id;
        let segment = |c: char| c.is_ascii_alphanumeric() || "_.-".contains(c);
        if id.is_empty() || id.len() > 64 || !id.chars().all(segment) || id.starts_with('.') {
            return Err(format!("mcp_profiles: {id:?} is not a valid id"));
        }
        if !(1..=10_080).contains(&config.session_minutes) {
            return Err(format!("mcp_profiles.{id}: session_minutes must be 1 to 10080"));
        }
        let path = &config.run_template;
        let text = std::fs::read_to_string(path).map_err(|e| format!("mcp_profiles.{id}: {}: {e}", path.display()))?;
        let template = parse_strict(text.as_bytes(), 1 << 20)
            .map_err(|e| format!("mcp_profiles.{id}: {}: {e}", path.display()))?;
        if let Some(missing) = TEMPLATE_PARTS
            .iter()
            .find(|part| !template[**part].is_object() && !template[**part].is_string())
        {
            return Err(format!("mcp_profiles.{id}: the run template has no {missing}"));
        }
        if ["request", "run_context", "contract"]
            .iter()
            .any(|part| !template[*part].is_object())
        {
            return Err(format!(
                "mcp_profiles.{id}: request, run_context and contract must be objects"
            ));
        }
        let profile = McpProfile {
            template,
            tenant_id: config.tenant_id.clone(),
            session: Duration::from_secs(config.session_minutes * 60),
        };
        if profiles.insert(id.clone(), profile).is_some() {
            return Err(format!("mcp_profiles: {id} is listed twice"));
        }
    }
    Ok(profiles)
}

fn hex(len: usize) -> String {
    let mut out = String::new();
    while out.len() < len {
        out.push_str(&uuid::Uuid::new_v4().simple().to_string());
    }
    out.truncate(len);
    out
}

/// A session's run: its id and admission body.
#[must_use]
pub fn session_run(profile: &McpProfile, tenant_id: &str, now: SystemTime) -> (String, Value) {
    let run_id = format!("run_{}", hex(16));
    let trace_id = hex(32);
    let session_id = format!("sess_{}", hex(16));
    let mut body = profile.template.clone();
    for part in ["request", "run_context", "contract"] {
        body[part]["tenant_id"] = json!(tenant_id);
    }
    body["request"]["request_id"] = json!(format!("req_{}", hex(16)));
    body["request"]["session_id"] = json!(session_id);
    body["request"]["trace"] = json!({"trace_id": trace_id, "span_id": hex(16), "trace_flags": "01"});
    body["run_context"]["run_id"] = json!(run_id);
    body["run_context"]["trace_id"] = json!(trace_id);
    body["run_context"]["session_id"] = json!(session_id);
    body["contract"]["run_id"] = json!(run_id);
    body["contract"]["trace_id"] = json!(trace_id);
    body["contract"]["contract_id"] = json!(format!("contract_{run_id}"));
    let deadline = (now + profile.session).duration_since(UNIX_EPOCH).unwrap_or_default();
    body["deadline"] = json!(contextos_contract::validation::format_unix_micros(
        i64::try_from(deadline.as_micros()).unwrap_or(i64::MAX)
    ));
    (run_id, body)
}
