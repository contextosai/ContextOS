//! `ctx init-tool --openapi`: draft a capability manifest and an HTTP adapter route
//! for one operation of an OpenAPI 3 document.
//!
//! The operation becomes a tool the way an MCP server would list it: its
//! `operationId` is the tool name, its path and query parameters and its JSON request
//! body's properties are the input schema, and its JSON success response is the
//! output schema. The manifest is then drafted exactly as for an MCP tool, every
//! authority decision left `REVIEW:`. The route (`[[adapters.routes]]`) places each
//! argument where the operation expects it. The document's own words are untrusted:
//! the HTTP method is offered as a hint, never applied.
//!
//! Only what a route can express is accepted: `operationId`s that are path segments,
//! path and query parameters (header and cookie parameters are refused), a JSON
//! object request body on `POST`, `PUT` or `PATCH`, and local `$ref`s.

use serde_json::{Map, Value, json};

use crate::init_tool;

const METHODS: [&str; 5] = ["get", "post", "put", "patch", "delete"];
/// Deepest `$ref` chain resolved; deeper (or cyclic) references are refused.
const MAX_REF_DEPTH: usize = 32;

/// Resolves local `$ref`s (`#/components/...`) throughout `value`.
fn resolve(spec: &Value, value: &Value, depth: usize) -> Result<Value, String> {
    if depth > MAX_REF_DEPTH {
        return Err("a $ref chain is cyclic or deeper than 32".into());
    }
    Ok(match value {
        Value::Object(map) => {
            if let Some(reference) = map.get("$ref").and_then(Value::as_str) {
                let pointer = reference
                    .strip_prefix('#')
                    .ok_or_else(|| format!("$ref {reference:?} is not local to the document"))?;
                let target = spec
                    .pointer(pointer)
                    .ok_or_else(|| format!("$ref {reference:?} points nowhere"))?;
                return resolve(spec, target, depth + 1);
            }
            let mut out = Map::new();
            for (key, inner) in map {
                out.insert(key.clone(), resolve(spec, inner, depth + 1)?);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| resolve(spec, item, depth + 1))
                .collect::<Result<_, _>>()?,
        ),
        other => other.clone(),
    })
}

/// Finds the operation: `(path, method, operation, path-level parameters)`.
fn find<'a>(spec: &'a Value, operation_id: &str) -> Result<(&'a str, &'static str, &'a Value, &'a Value), String> {
    let paths = spec["paths"]
        .as_object()
        .ok_or("expected an OpenAPI 3 document with paths")?;
    let mut known = Vec::new();
    for (path, item) in paths {
        for method in METHODS {
            let Some(operation) = item.get(method) else {
                continue;
            };
            match operation["operationId"].as_str() {
                Some(id) if id == operation_id => return Ok((path, method, operation, &item["parameters"])),
                Some(id) => known.push(id.to_owned()),
                None => {}
            }
        }
    }
    known.sort();
    Err(format!(
        "no operation with operationId {operation_id:?}; the document has: {}",
        known.join(", ")
    ))
}

/// The tool an operation stands for, and the route that calls it.
pub fn tool_and_route(spec: &Value, operation_id: &str) -> Result<(Value, Value), String> {
    if !spec["openapi"].as_str().is_some_and(|v| v.starts_with("3.")) {
        return Err("expected an OpenAPI 3.x document (\"openapi\": \"3...\")".into());
    }
    if !contextos_gateway::is_path_segment(operation_id) {
        return Err(format!(
            "operationId {operation_id:?} must be letters, digits and ._- to be a tool name"
        ));
    }
    let (path, method, operation, shared) = find(spec, operation_id)?;
    let mut properties = Map::new();
    let mut required: Vec<Value> = Vec::new();
    let mut query = Vec::new();
    let parameters = [shared, &operation["parameters"]];
    for parameter in parameters.iter().filter_map(|p| p.as_array()).flatten() {
        let parameter = resolve(spec, parameter, 0)?;
        let name = parameter["name"].as_str().ok_or("a parameter has no name")?;
        match parameter["in"].as_str() {
            Some("path") => {}
            Some("query") => query.push(Value::String(name.to_owned())),
            Some(other) => {
                return Err(format!(
                    "parameter {name:?} is sent in the {other}; routes place only path and query parameters"
                ));
            }
            None => return Err(format!("parameter {name:?} does not say where it is sent")),
        }
        if properties
            .insert(name.to_owned(), parameter.get("schema").cloned().unwrap_or(json!({})))
            .is_some()
        {
            return Err(format!("parameter {name:?} is declared twice"));
        }
        if parameter["in"] == "path" || parameter["required"] == true {
            required.push(Value::String(name.to_owned()));
        }
    }
    if let Some(body) = operation.get("requestBody") {
        let body = resolve(spec, body, 0)?;
        if !matches!(method, "post" | "put" | "patch") {
            return Err(format!(
                "a {method} request body cannot be sent: routes send it only on POST, PUT and PATCH"
            ));
        }
        let schema = &body["content"]["application/json"]["schema"];
        let fields = schema["properties"]
            .as_object()
            .ok_or("the request body must be a JSON object schema with properties")?;
        for (name, field) in fields {
            if properties.insert(name.clone(), field.clone()).is_some() {
                return Err(format!("body field {name:?} has the same name as a parameter"));
            }
        }
        if body["required"] == true {
            required.extend(schema["required"].as_array().cloned().unwrap_or_default());
        }
    }
    let mut input = json!({"type": "object", "properties": properties, "additionalProperties": false});
    if !required.is_empty() {
        input["required"] = Value::Array(required);
    }
    let mut tool = json!({
        "name": operation_id,
        "description": operation["description"].as_str().or(operation["summary"].as_str()).unwrap_or("(no description)"),
        "inputSchema": input,
        // The method's meaning under HTTP, quoted for the reviewer as an untrusted hint.
        "annotations": {"readOnlyHint": method == "get"},
    });
    let responses = operation["responses"].as_object();
    if let Some(success) = responses.and_then(|r| ["200", "201"].iter().find_map(|s| r.get(*s))) {
        let success = resolve(spec, success, 0)?;
        if let Some(schema) = success["content"]["application/json"].get("schema") {
            tool["outputSchema"] = schema.clone();
        }
    }
    let route = json!({
        "tool": operation_id,
        "method": method.to_ascii_uppercase(),
        "path": path.trim_start_matches('/'),
        "query": query,
    });
    Ok((tool, route))
}

/// The draft manifest and the route for `operation_id`, served by `adapter_id`.
pub fn draft(spec: &Value, operation_id: &str, adapter_id: &str, capability: Option<&str>) -> Result<Value, String> {
    let (tool, route) = tool_and_route(spec, operation_id)?;
    let path = route["path"].as_str().unwrap_or_default();
    let routable = path.split('/').all(|segment| {
        segment
            .strip_prefix('{')
            .and_then(|s| s.strip_suffix('}'))
            .map_or_else(|| contextos_gateway::is_path_segment(segment), |name| !name.is_empty())
    });
    if path.is_empty() || !routable {
        return Err(format!(
            "the operation's path {path:?} cannot be a route: use one segment per placeholder and letters, digits and ._- elsewhere"
        ));
    }
    let mut manifest = init_tool::draft(&json!([tool]), operation_id, adapter_id, capability)?;
    // Upstream pins are for MCP tool listings; an HTTP capability cannot carry them.
    if let Some(fields) = manifest.as_object_mut() {
        fields.remove("upstream_tool_digest");
        fields.remove("upstream_description_digest");
    }
    Ok(json!({"manifest": manifest, "adapter_route": route}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> Value {
        json!({
            "openapi": "3.1.0",
            "paths": {
                "/customers/{customer_id}": {
                    "parameters": [{"$ref": "#/components/parameters/CustomerId"}],
                    "get": {
                        "operationId": "getCustomer",
                        "summary": "Read a customer",
                        "parameters": [{"name": "expand", "in": "query", "schema": {"type": "string"}}],
                        "responses": {"200": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/Customer"}}}}}
                    }
                },
                "/customers/{customer_id}/refunds": {
                    "post": {
                        "operationId": "createRefund",
                        "parameters": [
                            {"name": "customer_id", "in": "path", "required": true, "schema": {"type": "string"}},
                            {"name": "notify", "in": "query", "schema": {"type": "boolean"}}
                        ],
                        "requestBody": {"required": true, "content": {"application/json": {"schema": {
                            "type": "object", "required": ["amount_minor"],
                            "properties": {"amount_minor": {"type": "integer"}, "reason": {"type": "string"}}
                        }}}},
                        "responses": {"201": {"description": "created"}}
                    }
                },
                "/sessions": {
                    "delete": {"operationId": "endSessions", "parameters": [{"name": "X-User", "in": "header"}]}
                }
            },
            "components": {
                "parameters": {"CustomerId": {"name": "customer_id", "in": "path", "required": true, "schema": {"type": "string"}}},
                "schemas": {"Customer": {"type": "object", "properties": {"id": {"type": "string"}}}}
            }
        })
    }

    #[test]
    fn an_operation_becomes_a_tool_and_a_route() {
        let (tool, route) = tool_and_route(&spec(), "createRefund").unwrap();
        assert_eq!(
            route,
            json!({"tool": "createRefund", "method": "POST", "path": "customers/{customer_id}/refunds", "query": ["notify"]})
        );
        assert_eq!(
            tool["inputSchema"],
            json!({"type": "object", "additionalProperties": false,
                "required": ["customer_id", "amount_minor"],
                "properties": {"customer_id": {"type": "string"}, "notify": {"type": "boolean"},
                    "amount_minor": {"type": "integer"}, "reason": {"type": "string"}}})
        );
        assert_eq!(tool["annotations"]["readOnlyHint"], false);

        let (tool, route) = tool_and_route(&spec(), "getCustomer").unwrap();
        assert_eq!(route["method"], "GET");
        assert_eq!(tool["inputSchema"]["required"], json!(["customer_id"]));
        assert_eq!(tool["outputSchema"]["properties"]["id"]["type"], "string");
        assert_eq!(tool["description"], "Read a customer");
    }

    #[test]
    fn the_draft_leaves_decisions_to_review_and_carries_no_mcp_pins() {
        let drafted = draft(&spec(), "createRefund", "adp_payments", Some("refund")).unwrap();
        let manifest = &drafted["manifest"];
        assert_eq!(manifest["capability_id"], "adp_payments.refund");
        assert_eq!(manifest["protocol_tool"], "createRefund");
        assert!(manifest.get("upstream_tool_digest").is_none());
        assert!(manifest["approval_mode"].as_str().unwrap().starts_with("REVIEW:"));
        assert!(manifest["amount"].as_str().unwrap().contains("/amount_minor"));
        assert_eq!(drafted["adapter_route"]["tool"], "createRefund");
    }

    #[test]
    fn what_a_route_cannot_express_is_refused() {
        let header = tool_and_route(&spec(), "endSessions").unwrap_err();
        assert!(header.contains("sent in the header"), "{header}");
        let missing = tool_and_route(&spec(), "nope").unwrap_err();
        assert!(missing.contains("createRefund, endSessions, getCustomer"), "{missing}");
        assert!(tool_and_route(&json!({"swagger": "2.0", "paths": {}}), "x").is_err());

        let mut cyclic = spec();
        cyclic["components"]["schemas"]["Customer"] = json!({"$ref": "#/components/schemas/Customer"});
        assert!(tool_and_route(&cyclic, "getCustomer").unwrap_err().contains("cyclic"));

        let mut remote = spec();
        remote["components"]["schemas"]["Customer"] = json!({"$ref": "https://elsewhere/schema.json"});
        assert!(
            tool_and_route(&remote, "getCustomer")
                .unwrap_err()
                .contains("not local")
        );

        let mut get_body = spec();
        get_body["paths"]["/customers/{customer_id}"]["get"]["requestBody"] =
            json!({"content": {"application/json": {"schema": {"type": "object", "properties": {}}}}});
        assert!(
            tool_and_route(&get_body, "getCustomer")
                .unwrap_err()
                .contains("request body")
        );
    }
}
