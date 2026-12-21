//! MCP resources and prompts on a run's endpoint.
//!
//! A run surfaces resource and prompt capabilities as it surfaces tools (see
//! [`contextos_gateway::mcp_uri`]), and every read goes through the same governed
//! pipeline as a tool call: surface, argument schema, authorization, budget, audit.
//!
//! - `resources/list` lists resource capabilities whose URI has no placeholders, and
//!   `resources/templates/list` those that have some. `resources/read` finds the one
//!   capability whose template the URI matches, takes its arguments from the URI and
//!   answers with the contents the server returned.
//! - `prompts/list` lists prompt capabilities, with the arguments their reviewed input
//!   schema declares. `prompts/get` names one by its listed name or capability id.
//! - A read the gateway refuses (or whose outcome is not a result) is the JSON-RPC
//!   error [`REFUSED`], whose `data` carries the status, reason codes and obligations.
//!   An unknown URI is `-32002`, as MCP specifies.

use axum::response::Response;
use contextos_gateway::mcp_uri::UriTemplate;
use contextos_gateway::{CapabilityManifest, McpPrimitive};
use contextos_store::{AppendLog, DocumentStore};
use serde_json::{Value, json};

use crate::mcp::{Call, call_outcome, govern, rpc_error, rpc_result, tool_names};

/// The JSON-RPC error code of a read the gateway refused.
pub const REFUSED: i64 = -32010;
const RESOURCE_NOT_FOUND: i64 = -32002;
const INVALID_PARAMS: i64 = -32602;

/// The run's surfaced capabilities of `primitive`, by listed name.
fn surfaced<'a, S, L>(call: &'a Call<'_, S, L>, primitive: McpPrimitive) -> Vec<(String, &'a CapabilityManifest)>
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    tool_names(&call.admission.surfaced_capabilities)
        .into_iter()
        .filter_map(|(name, capability)| {
            call.gateway
                .manifest(&capability)
                .filter(|m| m.mcp_primitive == primitive)
                .map(|m| (name, m))
        })
        .collect()
}

fn description(manifest: &CapabilityManifest) -> String {
    manifest
        .description
        .clone()
        .unwrap_or_else(|| format!("{} (governed by ContextOS).", manifest.capability_id))
}

fn listed_resource(name: &str, manifest: &CapabilityManifest, key: &str) -> Value {
    json!({key: manifest.protocol_tool, "name": name, "title": manifest.capability_id,
        "description": description(manifest), "_meta": {"io.contextos/capabilityId": manifest.capability_id}})
}

/// A prompt's arguments, from its reviewed input schema.
fn prompt_arguments(manifest: &CapabilityManifest) -> Vec<Value> {
    let Some(schema) = &manifest.input_schema else {
        return Vec::new();
    };
    let required: Vec<&str> = schema["required"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    schema["properties"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(name, property)| {
            let mut argument = json!({"name": name, "required": required.contains(&name.as_str())});
            if let Some(text) = property["description"].as_str() {
                argument["description"] = json!(text);
            }
            argument
        })
        .collect()
}

/// The answer to a governed read: the result, or [`REFUSED`] with the refusal.
fn answer(id: &Value, governed: &crate::mcp::Governed, primitive: McpPrimitive) -> Response {
    let status = governed.outcome.result["status"].as_str().unwrap_or_default();
    let meta = json!({"io.contextos/toolCallId": governed.tool_call_id, "io.contextos/operationId": governed.key});
    if status == "ok" || status == "completed" {
        let output = &governed.outcome.result["output"];
        let result = if primitive == McpPrimitive::Resource {
            json!({"contents": output["contents"], "_meta": meta})
        } else {
            let mut result = json!({"messages": output["messages"], "_meta": meta});
            if let Some(text) = output.get("description") {
                result["description"] = text.clone();
            }
            result
        };
        return rpc_result(id, result);
    }
    let refused = call_outcome(&governed.outcome);
    let message = refused["content"][0]["text"].as_str().unwrap_or("refused by ContextOS");
    let mut response = json!({"jsonrpc": "2.0", "id": id,
        "error": {"code": REFUSED, "message": message, "data": refused["structuredContent"]}});
    response["error"]["data"]["_meta"] = meta;
    axum::response::IntoResponse::into_response(axum::Json(response))
}

/// Handles `resources/*` and `prompts/*` for a run.
pub(crate) async fn handle<S, L>(call: &Call<'_, S, L>, method: &str) -> Response
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let id = &call.request["id"];
    let params = &call.request["params"];
    match method {
        "resources/list" | "resources/templates/list" => {
            let templated = method == "resources/templates/list";
            let listed: Vec<Value> = surfaced(call, McpPrimitive::Resource)
                .iter()
                .filter(|(_, m)| {
                    UriTemplate::parse(&m.protocol_tool).is_ok_and(|t| t.variables().next().is_some() == templated)
                })
                .map(|(name, m)| listed_resource(name, m, if templated { "uriTemplate" } else { "uri" }))
                .collect();
            let key = if templated { "resourceTemplates" } else { "resources" };
            rpc_result(id, json!({key: listed}))
        }
        "resources/read" => {
            let Some(uri) = params["uri"].as_str() else {
                return rpc_error(id, INVALID_PARAMS, "params.uri is required");
            };
            let matches: Vec<(&CapabilityManifest, Value)> = surfaced(call, McpPrimitive::Resource)
                .into_iter()
                .filter_map(|(_, m)| Some((m, UriTemplate::parse(&m.protocol_tool).ok()?.matches(uri)?)))
                .collect();
            let [(manifest, arguments)] = matches.as_slice() else {
                if matches.is_empty() {
                    return rpc_error(id, RESOURCE_NOT_FOUND, "Resource not found");
                }
                return rpc_error(
                    id,
                    INVALID_PARAMS,
                    "the URI matches more than one resource; it is ambiguous",
                );
            };
            match govern(call, manifest, arguments.clone()).await {
                Ok(governed) => answer(id, &governed, McpPrimitive::Resource),
                Err(response) => response,
            }
        }
        "prompts/list" => {
            let prompts: Vec<Value> = surfaced(call, McpPrimitive::Prompt)
                .iter()
                .map(|(name, m)| {
                    json!({"name": name, "title": m.capability_id, "description": description(m),
                        "arguments": prompt_arguments(m), "_meta": {"io.contextos/capabilityId": m.capability_id}})
                })
                .collect();
            rpc_result(id, json!({"prompts": prompts}))
        }
        _ => {
            let Some(name) = params["name"].as_str() else {
                return rpc_error(id, INVALID_PARAMS, "params.name is required");
            };
            let prompts = surfaced(call, McpPrimitive::Prompt);
            let Some((_, manifest)) = prompts
                .iter()
                .find(|(listed, m)| listed == name || m.capability_id == name)
            else {
                return rpc_error(id, INVALID_PARAMS, "unknown prompt");
            };
            let arguments = if params["arguments"].is_null() {
                json!({})
            } else {
                params["arguments"].clone()
            };
            match govern(call, manifest, arguments).await {
                Ok(governed) => answer(id, &governed, McpPrimitive::Prompt),
                Err(response) => response,
            }
        }
    }
}
