//! Builds the configured upstream adapters and checks their settings.

use std::sync::Arc;

use contextos_adapters::mcp_process::ProcessCommand;
use contextos_adapters::{HttpAdapter, McpAdapter, ResultProjection, TransportPolicy};
use contextos_gateway::Adapter;

use crate::config::{AdapterConfig, AdapterKind, McpProtocolConfig, McpStdioConfig, ResultProjectionConfig};

/// The adapter `adapter` configures.
pub fn build(adapter: &AdapterConfig, policy: &TransportPolicy) -> Result<Arc<dyn Adapter>, String> {
    let id = &adapter.id;
    let projection = match adapter.result_projection {
        None | Some(ResultProjectionConfig::Flat) => ResultProjection::Flat,
        Some(ResultProjectionConfig::McpResultV1) => ResultProjection::McpResultV1,
    };
    if adapter.kind != AdapterKind::Http && !adapter.routes.is_empty() {
        return Err(format!("{id}: routes apply only to http adapters"));
    }
    if adapter.kind != AdapterKind::Mcp && adapter.result_projection.is_some() {
        return Err(format!("{id}: result_projection applies only to mcp adapters"));
    }
    if adapter.kind != AdapterKind::Mcp && adapter.mcp_protocol.is_some() {
        return Err(format!("{id}: mcp_protocol applies only to mcp adapters"));
    }
    let protocol = adapter.mcp_protocol.unwrap_or(McpProtocolConfig::Stateless);
    match (protocol, &adapter.stdio) {
        (McpProtocolConfig::Stdio, None) => return Err(format!("{id}: mcp_protocol \"stdio\" needs [adapters.stdio]")),
        (McpProtocolConfig::Stdio, Some(stdio)) => {
            let process = process_command(adapter, stdio)?;
            return Ok(Arc::new(
                McpAdapter::process(process, policy.clone(), "contextosd").with_projection(projection),
            ));
        }
        (_, Some(_)) => return Err(format!("{id}: [adapters.stdio] needs mcp_protocol = \"stdio\"")),
        (_, None) => {}
    }
    if adapter.endpoint.is_empty() {
        return Err(format!("{id}: endpoint is required"));
    }
    if protocol == McpProtocolConfig::Session && !adapter.fallback_endpoints.is_empty() {
        return Err(format!(
            "{id}: a session is bound to one server; use one endpoint (behind a load balancer with session affinity)"
        ));
    }
    let broker = crate::credentials::broker(adapter, policy)?;
    Ok(match adapter.kind {
        AdapterKind::Mcp => {
            let mcp = McpAdapter::new(&adapter.endpoint, policy.clone(), broker, "contextosd")
                .and_then(|a| a.with_fallback_endpoints(&adapter.fallback_endpoints))
                .map_err(|e| format!("{id}: {e}"))?
                .with_projection(projection);
            Arc::new(if protocol == McpProtocolConfig::Session {
                mcp.with_sessions()
            } else {
                mcp
            })
        }
        AdapterKind::Http => Arc::new(
            HttpAdapter::new(&adapter.endpoint, policy.clone(), broker)
                .and_then(|a| a.with_fallback_endpoints(&adapter.fallback_endpoints))
                .map_err(|e| format!("{id}: {e}"))?
                .with_routes(adapter.http_routes()?),
        ),
    })
}

/// How to start a stdio server. Its secrets come through its environment, so the
/// adapter's own credential settings and endpoints do not apply.
fn process_command(adapter: &AdapterConfig, stdio: &McpStdioConfig) -> Result<ProcessCommand, String> {
    process_command_with(adapter, stdio, &|name| std::env::var(name).ok())
}

/// [`process_command`] with the gateway environment given.
pub fn process_command_with(
    adapter: &AdapterConfig,
    stdio: &McpStdioConfig,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<ProcessCommand, String> {
    let id = &adapter.id;
    let unused = [
        (!adapter.endpoint.is_empty(), "endpoint"),
        (!adapter.fallback_endpoints.is_empty(), "fallback_endpoints"),
        (adapter.token_env.is_some(), "token_env"),
        (adapter.oauth.is_some(), "oauth"),
        (adapter.credential.is_some(), "credential"),
        (!adapter.capability_credentials.is_empty(), "capability_credentials"),
    ];
    if let Some((_, setting)) = unused.iter().find(|(set, _)| *set) {
        return Err(format!(
            "{id}: {setting} does not apply to a stdio server; pass its secrets with stdio.pass_env"
        ));
    }
    let program = std::path::PathBuf::from(&stdio.command);
    if !program.is_absolute() {
        return Err(format!("{id}: stdio.command must be an absolute path"));
    }
    let valid = |name: &str| !name.is_empty() && !name.contains(['=', '\0']);
    let mut vars = Vec::new();
    for (name, value) in &stdio.env {
        if !valid(name) || value.contains('\0') {
            return Err(format!("{id}: stdio.env has an invalid variable {name:?}"));
        }
        vars.push((name.clone(), value.clone()));
    }
    for name in &stdio.pass_env {
        if !valid(name) || stdio.env.contains_key(name) {
            return Err(format!("{id}: stdio.pass_env names {name:?} invalidly or twice"));
        }
        let value = env(name).ok_or_else(|| format!("{id}: {name} is not set (stdio.pass_env)"))?;
        vars.push((name.clone(), value));
    }
    let cwd = stdio.cwd.as_ref().map(std::path::PathBuf::from);
    if cwd.as_ref().is_some_and(|c| !c.is_absolute()) {
        return Err(format!("{id}: stdio.cwd must be an absolute path"));
    }
    Ok(ProcessCommand {
        program,
        args: stdio.args.clone(),
        env: vars,
        cwd,
    })
}
