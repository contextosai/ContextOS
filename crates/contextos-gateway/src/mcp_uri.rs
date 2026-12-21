//! URI templates for capabilities that read an MCP resource: literal text with
//! `{name}` placeholders (RFC 6570 simple expansion), each filled from the call's
//! argument of that name.
//!
//! Expansion percent-encodes everything but unreserved characters, so an argument
//! cannot add path segments, a query or a fragment. Matching a URI against a template
//! succeeds only when expanding the template with the matched arguments gives the
//! same URI back, so every URI maps to at most one set of arguments.

use std::fmt::Write as _;

use serde_json::{Map, Value};

#[derive(Debug, Clone, PartialEq, Eq)]
enum Part {
    Literal(String),
    Variable(String),
}

/// A parsed template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UriTemplate {
    parts: Vec<Part>,
}

impl UriTemplate {
    /// Parses `template`; placeholders are `{name}` with `name` in `[A-Za-z0-9_]`, and
    /// two placeholders may not be adjacent.
    pub fn parse(template: &str) -> Result<Self, String> {
        let mut parts = Vec::new();
        let mut rest = template;
        while !rest.is_empty() {
            if let Some(open) = rest.find('{') {
                let literal = &rest[..open];
                if literal.contains('}') {
                    return Err(format!("unbalanced braces in {template:?}"));
                }
                if !literal.is_empty() {
                    parts.push(Part::Literal(literal.to_owned()));
                }
                let close = rest[open..]
                    .find('}')
                    .ok_or_else(|| format!("unbalanced braces in {template:?}"))?
                    + open;
                let name = &rest[open + 1..close];
                if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                    return Err(format!("placeholder {{{name}}} in {template:?} is not a simple name"));
                }
                if matches!(parts.last(), Some(Part::Variable(_))) {
                    return Err(format!("adjacent placeholders in {template:?} cannot be told apart"));
                }
                parts.push(Part::Variable(name.to_owned()));
                rest = &rest[close + 1..];
            } else {
                if rest.contains('}') {
                    return Err(format!("unbalanced braces in {template:?}"));
                }
                parts.push(Part::Literal(rest.to_owned()));
                rest = "";
            }
        }
        if !matches!(parts.first(), Some(Part::Literal(l)) if l.contains(':')) {
            return Err(format!("{template:?} must start with a scheme"));
        }
        Ok(Self { parts })
    }

    /// The placeholder names, in order.
    pub fn variables(&self) -> impl Iterator<Item = &str> {
        self.parts.iter().filter_map(|p| match p {
            Part::Variable(name) => Some(name.as_str()),
            Part::Literal(_) => None,
        })
    }

    /// Fills the placeholders from `arguments`: each a non-empty string or a number.
    pub fn expand(&self, arguments: &Value) -> Result<String, String> {
        let mut uri = String::new();
        for part in &self.parts {
            match part {
                Part::Literal(text) => uri.push_str(text),
                Part::Variable(name) => {
                    let value = match &arguments[name] {
                        Value::String(s) if !s.is_empty() => s.clone(),
                        Value::Number(n) => n.to_string(),
                        _ => return Err(format!("argument {name} must be a non-empty string or a number")),
                    };
                    encode(&value, &mut uri);
                }
            }
        }
        Ok(uri)
    }

    /// The arguments `uri` was expanded from, if it was expanded from this template.
    #[must_use]
    pub fn matches(&self, uri: &str) -> Option<Value> {
        let mut arguments = Map::new();
        let mut rest = uri;
        for (i, part) in self.parts.iter().enumerate() {
            match part {
                Part::Literal(text) => rest = rest.strip_prefix(text.as_str())?,
                Part::Variable(name) => {
                    let end = match self.parts.get(i + 1) {
                        Some(Part::Literal(next)) => rest.find(next.as_str())?,
                        _ => rest.len(),
                    };
                    let value = decode(&rest[..end])?;
                    if value.is_empty() {
                        return None;
                    }
                    arguments.insert(name.clone(), Value::String(value));
                    rest = &rest[end..];
                }
            }
        }
        let arguments = Value::Object(arguments);
        (rest.is_empty() && self.expand(&arguments).ok()? == uri).then_some(arguments)
    }
}

/// A resource or prompt capability only reads: no effect, and nothing that presumes
/// one. Upstream pins describe tools, so they do not apply either.
pub(crate) fn check_primitive(manifest: &crate::CapabilityManifest) -> Result<(), String> {
    use crate::manifest::McpPrimitive;
    if manifest.mcp_primitive == McpPrimitive::Tool {
        return Ok(());
    }
    if manifest.action_risk.effect != contextos_contract::types::ActionEffect::None {
        return Err("a resource or prompt is a read: its effect must be none".into());
    }
    if manifest.upstream_tool_digest.is_some() || manifest.upstream_description_digest.is_some() {
        return Err("upstream pins apply to tools only".into());
    }
    if manifest.compensation.is_some() || manifest.recovery.completion.is_some() {
        return Err("a read has nothing to compensate or complete".into());
    }
    if manifest.mcp_primitive == McpPrimitive::Resource {
        let template = UriTemplate::parse(&manifest.protocol_tool)?;
        // Every placeholder must be an argument the reviewed schema requires.
        if let Some(schema) = &manifest.input_schema {
            let required: Vec<&str> = schema["required"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            if let Some(missing) = template.variables().find(|v| !required.contains(v)) {
                return Err(format!("input_schema must require the URI argument {missing}"));
            }
        }
    } else if manifest.protocol_tool.is_empty() {
        return Err("protocol_tool must name the prompt".into());
    }
    Ok(())
}

fn encode(value: &str, out: &mut String) {
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
}

fn decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = text.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn templates_expand_and_match_both_ways() {
        let t = UriTemplate::parse("tickets://queue/{queue}/ticket/{id}").unwrap();
        assert_eq!(t.variables().collect::<Vec<_>>(), ["queue", "id"]);
        let uri = t.expand(&json!({"queue": "billing ops", "id": 42})).unwrap();
        assert_eq!(uri, "tickets://queue/billing%20ops/ticket/42");
        assert_eq!(t.matches(&uri), Some(json!({"queue": "billing ops", "id": "42"})));
        // An argument cannot reach outside its segment.
        assert_eq!(
            t.expand(&json!({"queue": "../admin", "id": "1?x=#"})).unwrap(),
            "tickets://queue/..%2Fadmin/ticket/1%3Fx%3D%23"
        );
        for other in [
            "tickets://queue/billing/ticket/",
            "tickets://queue/billing/ticket/1/extra",
            "tickets://queue/a/b/ticket/1",
            "tickets://queue/billing/ticket/%zz",
            "files://queue/billing/ticket/1",
        ] {
            assert_eq!(t.matches(other), None, "{other}");
        }
        assert!(t.expand(&json!({"queue": "", "id": 1})).is_err());
        assert!(t.expand(&json!({"queue": ["x"], "id": 1})).is_err());
        let fixed = UriTemplate::parse("config://app/settings").unwrap();
        assert_eq!(fixed.matches("config://app/settings"), Some(json!({})));
    }

    fn manifest(primitive: &str, tool: &str, effect: &str, extra: &Value) -> crate::CapabilityManifest {
        let mut m = json!({
            "capability_id": "adp_t.read", "capability_version": "1", "adapter_id": "adp_t", "protocol_tool": tool,
            "mcp_primitive": primitive, "purpose_id": "p", "desired_effect": "read",
            "action_risk": {"effect": effect, "authority": "service", "reversibility": "read_only", "interaction": "api", "data_scope": "INTERNAL"},
            "approval_mode": "destructive",
            "recovery": {"strategy": "manual_reconcile", "max_attempts": 1, "retry_delays_seconds": []},
            "timeout_ms": 1000, "reservation": {"tokens": 0, "tool_calls": 1, "replans": 0, "cost_units": 1},
            "adapter_ref": {}, "capability_ref": {},
        });
        for (k, v) in extra.as_object().unwrap() {
            m[k] = v.clone();
        }
        serde_json::from_value(m).unwrap()
    }

    #[test]
    fn resource_and_prompt_capabilities_only_read() {
        let none = json!({});
        assert!(check_primitive(&manifest("resource", "t://{id}", "none", &none)).is_ok());
        assert!(check_primitive(&manifest("prompt", "summary", "none", &none)).is_ok());
        assert!(check_primitive(&manifest("tool", "anything", "external_state", &none)).is_ok());
        let refused = [
            manifest("resource", "t://{id}", "external_state", &none),
            manifest("prompt", "summary", "external_state", &none),
            manifest("resource", "no-scheme", "none", &none),
            manifest("prompt", "", "none", &none),
            manifest(
                "resource",
                "t://{id}",
                "none",
                &json!({"upstream_tool_digest": "sha256:00"}),
            ),
            // The URI's arguments must be ones the reviewed schema requires.
            manifest(
                "resource",
                "t://{id}",
                "none",
                &json!({"input_schema": {"type": "object", "properties": {"id": {"type": "string"}}}}),
            ),
        ];
        for m in refused {
            assert!(check_primitive(&m).is_err(), "{m:?}");
        }
    }

    #[test]
    fn malformed_templates_are_refused() {
        for bad in [
            "noscheme/{x}",
            "a://{x}{y}",
            "a://{x",
            "a://x}",
            "a://{x-y}",
            "a://{}",
            "{x}://y",
        ] {
            assert!(UriTemplate::parse(bad).is_err(), "{bad}");
        }
    }
}
