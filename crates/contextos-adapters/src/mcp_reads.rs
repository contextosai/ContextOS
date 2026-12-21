//! Capabilities that read an MCP resource or fetch a prompt (see
//! [`contextos_gateway::mcp_uri`]).
//!
//! A resource capability sends `resources/read` for its URI template filled from the
//! call's arguments; its output is `{"contents": [...]}`. A prompt capability sends
//! `prompts/get` with the arguments; its output is `{"description", "messages"}`. Both
//! only read, so an error from the server means nothing happened: not applied
//! (definitive). A lost or malformed response is unknown, as for any call.

use contextos_gateway::mcp_uri::UriTemplate;
use contextos_gateway::{AdapterCall, AdapterResponse, CapabilityManifest, EffectOutcome, McpPrimitive};
use serde_json::{Map, Value, json};

use crate::mcp::McpAdapter;

fn not_applied(output: Map<String, Value>) -> AdapterResponse {
    AdapterResponse {
        outcome: EffectOutcome::NotApplied,
        definitive: true,
        output,
        external_ref: None,
        cost_units: None,
    }
}

fn confirmed(output: Map<String, Value>) -> AdapterResponse {
    AdapterResponse {
        outcome: EffectOutcome::Confirmed,
        definitive: true,
        output,
        external_ref: None,
        cost_units: None,
    }
}

/// Reads the resource or fetches the prompt `manifest` names.
pub(crate) async fn invoke(adapter: &McpAdapter, manifest: &CapabilityManifest, call: &AdapterCall) -> AdapterResponse {
    let params = match manifest.mcp_primitive {
        McpPrimitive::Resource => {
            let uri = UriTemplate::parse(&manifest.protocol_tool).and_then(|t| t.expand(&call.arguments));
            match uri {
                Ok(uri) => json!({"uri": uri}),
                Err(reason) => {
                    let mut output = Map::new();
                    output.insert("error".into(), json!({"message": reason}));
                    return not_applied(output);
                }
            }
        }
        McpPrimitive::Prompt | McpPrimitive::Tool => {
            json!({"name": manifest.protocol_tool, "arguments": call.arguments})
        }
    };
    let method = if manifest.mcp_primitive == McpPrimitive::Resource {
        "resources/read"
    } else {
        "prompts/get"
    };
    let mut params = params;
    params["_meta"] = adapter.meta(call);
    let body = json!({"jsonrpc": "2.0", "id": call.attempt_id, "method": method, "params": params});
    let response = match adapter.exchange(manifest, call, &body).await {
        Ok(response) => response,
        // The server answered with an error: a read that failed changed nothing.
        Err(failed) if failed.output.contains_key("error") => return not_applied(failed.output),
        Err(failed) => return failed,
    };
    let result = &response["result"];
    let mut output = Map::new();
    if manifest.mcp_primitive == McpPrimitive::Resource {
        let Some(contents) = result["contents"].as_array() else {
            return AdapterResponse::unknown();
        };
        output.insert("contents".into(), json!(contents));
    } else {
        let Some(messages) = result["messages"].as_array() else {
            return AdapterResponse::unknown();
        };
        if let Some(description) = result.get("description") {
            output.insert("description".into(), description.clone());
        }
        output.insert("messages".into(), json!(messages));
    }
    confirmed(output)
}
