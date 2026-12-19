//! How a capability's call becomes a request to an existing REST API.
//!
//! Without a route an HTTP adapter sends `POST {endpoint}/{protocol_tool}` with the
//! arguments as the JSON body. A route names the method and a path template under the
//! endpoint instead, so a service that was not written for agents can be governed as
//! it is:
//!
//! ```toml
//! [[adapters.routes]]
//! tool = "issue_refund"
//! method = "POST"
//! path = "orders/{order_id}/refunds"
//! query = ["notify"]
//! ```
//!
//! - `{name}` takes the top-level argument `name`, a non-empty string or an integer,
//!   percent-encoded as one path segment: it cannot add segments, climb out of the
//!   endpoint's path or reach another origin.
//! - `query` arguments are sent in the query string; each must be a string, number or
//!   boolean.
//! - `GET` and `DELETE` send every other argument in the query string too, and no
//!   body; `POST`, `PUT` and `PATCH` send the other arguments as the JSON body.
//! - `headers` maps request headers to arguments (`{"X-Customer-Id" = "customer_id"}`);
//!   each value must be a string, number or boolean that is a valid header value.
//!   Headers that carry credentials or that the gateway sets itself (`Authorization`,
//!   `Cookie`, `Host`, `Content-Type`, `Idempotency-Key`, `traceparent`,
//!   `X-ContextOS-*`, ...) cannot be mapped, and a call whose mapped header the
//!   adapter's credential already sets is not sent, so arguments never choose
//!   credentials.
//! - An argument the route cannot place (missing path argument, an object where a
//!   query value is needed) means the call is not sent (definitive).
//!
//! Routes are checked when the adapter is built: a template that is absolute, climbs
//! (`..`), carries a query or fragment, or names an argument twice is refused.

use std::collections::BTreeSet;

use contextos_gateway::is_path_segment;
use serde_json::{Map, Value};
use url::Url;

/// HTTP methods a route can use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Get,
    Post,
    Put,
    Patch,
    Delete,
}

impl Method {
    pub fn parse(name: &str) -> Result<Self, String> {
        match name.to_ascii_uppercase().as_str() {
            "GET" => Ok(Self::Get),
            "POST" => Ok(Self::Post),
            "PUT" => Ok(Self::Put),
            "PATCH" => Ok(Self::Patch),
            "DELETE" => Ok(Self::Delete),
            other => Err(format!("method {other} is not one of GET, POST, PUT, PATCH, DELETE")),
        }
    }

    fn has_body(self) -> bool {
        matches!(self, Self::Post | Self::Put | Self::Patch)
    }

    pub(crate) fn reqwest(self) -> reqwest::Method {
        match self {
            Self::Get => reqwest::Method::GET,
            Self::Post => reqwest::Method::POST,
            Self::Put => reqwest::Method::PUT,
            Self::Patch => reqwest::Method::PATCH,
            Self::Delete => reqwest::Method::DELETE,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Segment {
    Literal(String),
    Argument(String),
}

/// One tool's request shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    method: Method,
    segments: Vec<Segment>,
    query: Vec<String>,
    /// Header name (lowercase) and the argument it carries.
    headers: Vec<(String, String)>,
}

/// A request a route produced.
#[derive(Debug, Clone, PartialEq)]
pub struct Request {
    pub method: Method,
    pub url: Url,
    pub body: Option<Map<String, Value>>,
    /// Headers taken from arguments.
    pub headers: Vec<(reqwest::header::HeaderName, reqwest::header::HeaderValue)>,
}

/// Headers an argument may never set: credentials, and those the gateway or the
/// HTTP stack sets itself.
fn reserved_for_arguments(name: &str) -> bool {
    matches!(
        name,
        "authorization"
            | "proxy-authorization"
            | "cookie"
            | "set-cookie"
            | "host"
            | "content-length"
            | "content-type"
            | "accept"
            | "transfer-encoding"
            | "connection"
            | "te"
            | "upgrade"
            | "traceparent"
            | "tracestate"
            | "idempotency-key"
            | "mcp-protocol-version"
            | "mcp-session-id"
            | "x-api-key"
            | "forwarded"
    ) || name.starts_with("x-contextos-")
        || name.starts_with("x-forwarded-")
}

fn is_argument_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

impl Route {
    /// Checks a route: `path` is relative to the endpoint, made of literal segments and
    /// `{argument}` placeholders.
    pub fn new(method: &str, path: &str, query: Vec<String>) -> Result<Self, String> {
        let method = Method::parse(method)?;
        if path.is_empty() || path.starts_with('/') || path.contains("//") || path.contains(['?', '#', ':']) {
            return Err(format!(
                "path {path:?} must be relative to the endpoint, without a query, fragment or empty segment"
            ));
        }
        let mut names = BTreeSet::new();
        let mut segments = Vec::new();
        for part in path.split('/') {
            if let Some(name) = part.strip_prefix('{').and_then(|p| p.strip_suffix('}')) {
                if !is_argument_name(name) || !names.insert(name.to_owned()) {
                    return Err(format!(
                        "path {path:?}: {{{name}}} is not a usable, unique argument name"
                    ));
                }
                segments.push(Segment::Argument(name.to_owned()));
            } else if is_path_segment(part) {
                segments.push(Segment::Literal(part.to_owned()));
            } else {
                return Err(format!("path {path:?}: segment {part:?} is not allowed"));
            }
        }
        for name in &query {
            if !is_argument_name(name) || !names.insert(name.clone()) {
                return Err(format!("query argument {name:?} is not a usable, unique argument name"));
            }
        }
        Ok(Self {
            method,
            segments,
            query,
            headers: Vec::new(),
        })
    }

    /// Adds headers taken from arguments: `(header name, argument name)`.
    pub fn with_headers(mut self, headers: impl IntoIterator<Item = (String, String)>) -> Result<Self, String> {
        let mut names: BTreeSet<String> = self
            .segments
            .iter()
            .filter_map(|s| match s {
                Segment::Argument(n) => Some(n.clone()),
                Segment::Literal(_) => None,
            })
            .chain(self.query.iter().cloned())
            .collect();
        for (header, argument) in headers {
            let lower = header.to_ascii_lowercase();
            if reqwest::header::HeaderName::from_bytes(lower.as_bytes()).is_err() || reserved_for_arguments(&lower) {
                return Err(format!("header {header:?} cannot be taken from an argument"));
            }
            if self.headers.iter().any(|(h, _)| *h == lower) {
                return Err(format!("header {header:?} is mapped twice"));
            }
            if !is_argument_name(&argument) || !names.insert(argument.clone()) {
                return Err(format!(
                    "header {header:?}: argument {argument:?} is not a usable, unique argument name"
                ));
            }
            self.headers.push((lower, argument));
        }
        Ok(self)
    }

    pub fn method(&self) -> Method {
        self.method
    }

    /// The request for `arguments` under `endpoint` (whose path ends in `/`); `None`
    /// when an argument cannot be placed, so the call is not sent.
    pub fn request(&self, endpoint: &Url, arguments: &Value) -> Option<Request> {
        let mut rest = arguments.as_object().cloned().unwrap_or_default();
        let mut path = endpoint.path().to_owned();
        for (i, segment) in self.segments.iter().enumerate() {
            if i > 0 {
                path.push('/');
            }
            match segment {
                Segment::Literal(text) => path.push_str(text),
                Segment::Argument(name) => {
                    let value = match rest.remove(name)? {
                        Value::String(s) if !s.is_empty() && s != "." && s != ".." => s,
                        Value::Number(n) if n.is_i64() || n.is_u64() => n.to_string(),
                        _ => return None,
                    };
                    path.push_str(&encode(&value));
                }
            }
        }
        let mut url = endpoint.clone();
        url.set_path(&path);
        url.set_query(None);
        let mut headers = Vec::new();
        for (header, argument) in &self.headers {
            if let Some(value) = rest.remove(argument) {
                let value = reqwest::header::HeaderValue::from_str(&scalar(&value)?).ok()?;
                headers.push((reqwest::header::HeaderName::from_bytes(header.as_bytes()).ok()?, value));
            }
        }
        let mut pairs = Vec::new();
        for name in &self.query {
            if let Some(value) = rest.remove(name) {
                pairs.push((name.clone(), scalar(&value)?));
            }
        }
        let body = if self.method.has_body() {
            Some(rest)
        } else {
            for (name, value) in rest {
                pairs.push((name, scalar(&value)?));
            }
            None
        };
        if !pairs.is_empty() {
            url.query_pairs_mut().extend_pairs(pairs);
        }
        Some(Request {
            method: self.method,
            url,
            body,
            headers,
        })
    }
}

fn scalar(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// Percent-encodes everything but RFC 3986 unreserved characters.
fn encode(segment: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(segment.len());
    for b in segment.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn endpoint() -> Url {
        Url::parse("https://payments.internal/api/v2/").unwrap()
    }

    #[test]
    fn path_and_query_arguments_are_placed_and_the_rest_is_the_body() {
        let route = Route::new("post", "orders/{order_id}/refunds", vec!["notify".into()]).unwrap();
        let request = route
            .request(
                &endpoint(),
                &json!({"order_id": "ord 7/../x", "notify": true, "amount_minor": 500}),
            )
            .unwrap();
        assert_eq!(request.method, Method::Post);
        assert_eq!(
            request.url.as_str(),
            "https://payments.internal/api/v2/orders/ord%207%2F..%2Fx/refunds?notify=true"
        );
        assert_eq!(
            request.body.unwrap(),
            *json!({"amount_minor": 500}).as_object().unwrap()
        );
    }

    #[test]
    fn get_sends_every_other_argument_in_the_query() {
        let route = Route::new("GET", "customers/{id}", vec![]).unwrap();
        let request = route
            .request(&endpoint(), &json!({"id": 42, "expand": "orders"}))
            .unwrap();
        assert_eq!(
            request.url.as_str(),
            "https://payments.internal/api/v2/customers/42?expand=orders"
        );
        assert_eq!(request.body, None);
        // An object cannot go in a query string: the call is not sent.
        assert_eq!(route.request(&endpoint(), &json!({"id": 1, "filter": {"a": 1}})), None);
    }

    #[test]
    fn unplaceable_arguments_stop_the_call() {
        let route = Route::new("DELETE", "sessions/{session}", vec![]).unwrap();
        for arguments in [
            json!({}),
            json!({"session": ""}),
            json!({"session": ".."}),
            json!({"session": 1.5}),
        ] {
            assert_eq!(route.request(&endpoint(), &arguments), None, "{arguments}");
        }
    }

    #[test]
    fn unsafe_templates_are_refused() {
        for path in [
            "/abs",
            "a//b",
            "../up",
            "a/./b",
            "a?x=1",
            "https://evil/x",
            "a/{b}/{b}",
            "{}",
            "a/{b c}",
        ] {
            assert!(Route::new("POST", path, vec![]).is_err(), "{path}");
        }
        assert!(Route::new("POST", "a/{b}", vec!["b".into()]).is_err());
        assert!(Route::new("TRACE", "a", vec![]).is_err());
    }
}
