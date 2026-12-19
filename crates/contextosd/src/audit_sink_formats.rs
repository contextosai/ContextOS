//! Wire formats for audit sinks: ContextOS's own batch, or the ingestion API of a SIEM.
//!
//! | `format` | Request | Credential header (`token_env`) |
//! |---|---|---|
//! | `contextos` (default) | `{sink, tenant_id, from_sequence, to_sequence, entries}` | none |
//! | `splunk_hec` | one HEC event per entry, concatenated: `{"time", "source": "contextos", "sourcetype": "contextos:audit", "event"}` | `Authorization: Splunk <token>` |
//! | `datadog` | a JSON array for the logs intake: `{"ddsource": "contextos", "service": "contextosd", "ddtags", "message", "contextos"}` | `DD-API-KEY: <token>` |
//! | `elastic_bulk` | NDJSON `create` actions with `_id` `<tenant>:<sequence>` | `Authorization: ApiKey <token>` |
//! | `otlp_logs` | OTLP/HTTP JSON (`ExportLogsServiceRequest`) for an OpenTelemetry collector's `/v1/logs`: one log record per entry, the entry as its body | `Authorization: Bearer <token>`, when set |
//! | `cef` | newline-delimited ArcSight CEF lines, for a collector that forwards them to syslog or a SIEM | `Authorization: Bearer <token>`, when set |
//!
//! OTLP and CEF carry a severity from the entry's kind: refusals and quarantines are
//! warnings, revocations, break-glass grants, tripped breakers and full indexes are high,
//! everything else informational.
//!
//! Every format carries the same entries, masked as the sink says, and every request is
//! still signed (`ContextOS-Signature`). Delivery is at least once: Elasticsearch drops a
//! redelivered entry by its `_id`; Splunk and Datadog receive it again, keyed by
//! `tenant_id` and `sequence` for deduplication in search.

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SinkFormat {
    #[default]
    Contextos,
    SplunkHec,
    Datadog,
    ElasticBulk,
    OtlpLogs,
    Cef,
}

/// How much an audit entry needs attention: (CEF 0–10, OpenTelemetry severity number,
/// its text).
fn severity(kind: &str) -> (u8, u8, &'static str) {
    const HIGH: [&str; 6] = [
        "revocation",
        "break_glass_opened",
        "circuit_breaker_tripped",
        "index_full",
        "audit_verification_failed",
        "conflicting_facts",
    ];
    if HIGH.contains(&kind) {
        (8, 17, "ERROR")
    } else if kind.contains("refus") || kind.contains("quarantine") || kind.contains("timed_out") {
        (6, 13, "WARN")
    } else {
        (3, 9, "INFO")
    }
}

/// CEF header fields escape `\` and `|`; extension values escape `\`, `=` and line breaks.
fn cef_header(text: &str) -> String {
    text.replace('\\', "\\\\").replace('|', "\\|")
}

fn cef_value(text: &str) -> String {
    text.replace('\\', "\\\\")
        .replace('=', "\\=")
        .replace('\r', "\\r")
        .replace('\n', "\\n")
}

/// One CEF line for an audit entry.
fn cef_line(tenant: &str, entry: &Value) -> String {
    let kind = entry["kind"].as_str().unwrap_or("unknown");
    let (level, _, _) = severity(kind);
    let at = entry["emitted_at"]
        .as_str()
        .and_then(|t| contextos_contract::validation::elapsed_millis("1970-01-01T00:00:00Z", t));
    let mut extension = format!(
        "cs1Label=tenant cs1={} cn1Label=sequence cn1={}",
        cef_value(tenant),
        entry["sequence"].as_u64().unwrap_or(0)
    );
    if let Some(ms) = at {
        let _ = write!(extension, " rt={ms}");
    }
    let _ = write!(extension, " msg={}", cef_value(&entry.to_string()));
    format!(
        "CEF:0|ContextOS|contextosd|{}|{}|{}|{level}|{extension}",
        cef_header(env!("CARGO_PKG_VERSION")),
        cef_header(kind),
        cef_header(kind)
    )
}

fn otel_string(key: &str, value: &str) -> Value {
    json!({"key": key, "value": {"stringValue": value}})
}

/// An OTLP/HTTP JSON logs request for a batch.
fn otlp(sink: &str, tenant: &str, entries: &[Value]) -> Value {
    let records: Vec<Value> = entries
        .iter()
        .map(|e| {
            let kind = e["kind"].as_str().unwrap_or("unknown");
            let (_, number, text) = severity(kind);
            let nanos = e["emitted_at"]
                .as_str()
                .and_then(|t| contextos_contract::validation::elapsed_millis("1970-01-01T00:00:00Z", t))
                .map_or_else(|| "0".to_owned(), |ms| format!("{}", u128::from(ms) * 1_000_000));
            json!({
                "timeUnixNano": nanos,
                "severityNumber": number,
                "severityText": text,
                "eventName": format!("contextos.audit.{kind}"),
                "body": {"stringValue": e.to_string()},
                "attributes": [
                    otel_string("contextos.tenant_id", tenant),
                    otel_string("contextos.audit.kind", kind),
                    {"key": "contextos.audit.sequence", "value": {"intValue": e["sequence"].as_u64().unwrap_or(0).to_string()}},
                    otel_string("contextos.audit.sink", sink),
                ],
            })
        })
        .collect();
    json!({"resourceLogs": [{
        "resource": {"attributes": [otel_string("service.name", "contextosd"),
            otel_string("service.version", env!("CARGO_PKG_VERSION"))]},
        "scopeLogs": [{"scope": {"name": "contextos.audit"}, "logRecords": records}],
    }]})
}

/// Seconds since the Unix epoch for an RFC 3339 time, for Splunk's `time`.
fn epoch_seconds(at: &str) -> Option<u64> {
    contextos_contract::validation::elapsed_millis("1970-01-01T00:00:00Z", at).map(|ms| ms / 1000)
}

impl SinkFormat {
    /// Whether the format needs a credential (`token_env`).
    #[must_use]
    pub fn needs_token(self) -> bool {
        !matches!(self, Self::Contextos | Self::OtlpLogs | Self::Cef)
    }

    /// The request body and its content type for one batch.
    #[must_use]
    pub fn encode(self, sink: &str, tenant: &str, from: u64, to: u64, entries: &[Value]) -> (&'static str, Vec<u8>) {
        match self {
            Self::Contextos => (
                "application/json",
                serde_json::to_vec(&json!({"sink": sink, "tenant_id": tenant, "from_sequence": from,
                    "to_sequence": to, "entries": entries}))
                .unwrap_or_default(),
            ),
            Self::SplunkHec => {
                let mut out = Vec::new();
                for e in entries {
                    let event = json!({"time": e["emitted_at"].as_str().and_then(epoch_seconds),
                        "source": "contextos", "sourcetype": "contextos:audit", "event": e});
                    out.extend(serde_json::to_vec(&event).unwrap_or_default());
                    out.push(b'\n');
                }
                ("application/json", out)
            }
            Self::Datadog => {
                let logs: Vec<Value> = entries
                    .iter()
                    .map(|e| {
                        let kind = e["kind"].as_str().unwrap_or("unknown");
                        json!({"ddsource": "contextos", "service": "contextosd",
                            "ddtags": format!("tenant:{tenant},kind:{kind},sink:{sink}"),
                            "message": format!("{kind} #{}", e["sequence"]), "contextos": e})
                    })
                    .collect();
                ("application/json", serde_json::to_vec(&logs).unwrap_or_default())
            }
            Self::ElasticBulk => {
                let mut out = Vec::new();
                for e in entries {
                    let action = json!({"create": {"_id": format!("{tenant}:{}", e["sequence"])}});
                    out.extend(serde_json::to_vec(&action).unwrap_or_default());
                    out.push(b'\n');
                    out.extend(serde_json::to_vec(e).unwrap_or_default());
                    out.push(b'\n');
                }
                ("application/x-ndjson", out)
            }
            Self::OtlpLogs => (
                "application/json",
                serde_json::to_vec(&otlp(sink, tenant, entries)).unwrap_or_default(),
            ),
            Self::Cef => {
                let mut out = String::new();
                for e in entries {
                    out.push_str(&cef_line(tenant, e));
                    out.push('\n');
                }
                ("text/plain; charset=utf-8", out.into_bytes())
            }
        }
    }

    /// The credential header, for formats that take one.
    #[must_use]
    pub fn auth_header(self, token: &str) -> Option<(&'static str, String)> {
        match self {
            Self::Contextos => None,
            Self::SplunkHec => Some(("authorization", format!("Splunk {token}"))),
            Self::Datadog => Some(("dd-api-key", token.to_owned())),
            Self::ElasticBulk => Some(("authorization", format!("ApiKey {token}"))),
            Self::OtlpLogs | Self::Cef => Some(("authorization", format!("Bearer {token}"))),
        }
    }

    /// Whether the receiver accepted the whole batch. A bulk request answers 200 even
    /// when items failed, so its items are checked; an item that already exists (409,
    /// a redelivery) counts as accepted.
    #[must_use]
    pub fn accepted(self, status: u16, body: &[u8], expected: usize) -> bool {
        if !(200..300).contains(&status) {
            return false;
        }
        match self {
            Self::ElasticBulk => {
                let Ok(reply) = serde_json::from_slice::<Value>(body) else {
                    return false;
                };
                if reply["errors"] == false {
                    return true;
                }
                reply["items"].as_array().is_some_and(|items| {
                    !items.is_empty()
                        && items.len() == expected
                        && items.iter().all(|i| {
                            let status = i["create"]["status"].as_u64().unwrap_or(0);
                            (200..300).contains(&status) || status == 409
                        })
                })
            }
            _ => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entries() -> Vec<Value> {
        vec![
            json!({"tenant_id": "acme", "sequence": 7, "kind": "run_admitted", "emitted_at": "2026-11-26T10:00:00Z",
                "payload": {"email": "masked:hmac-sha256:ab"}}),
            json!({"tenant_id": "acme", "sequence": 8, "kind": "revocation", "emitted_at": "2026-11-26T10:00:01Z", "payload": {}}),
        ]
    }

    #[test]
    fn splunk_gets_one_event_per_entry_with_its_time() {
        let (kind, body) = SinkFormat::SplunkHec.encode("siem", "acme", 7, 8, &entries());
        assert_eq!(kind, "application/json");
        let lines: Vec<Value> = body
            .split(|b| *b == b'\n')
            .filter(|l| !l.is_empty())
            .map(|l| serde_json::from_slice(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["time"], 1_795_687_200);
        assert_eq!(
            lines[0]["event"]["payload"]["email"], "masked:hmac-sha256:ab",
            "masking is kept"
        );
        assert_eq!(
            SinkFormat::SplunkHec.auth_header("tok"),
            Some(("authorization", "Splunk tok".into()))
        );
    }

    #[test]
    fn datadog_gets_tagged_logs() {
        let (_, body) = SinkFormat::Datadog.encode("siem", "acme", 7, 8, &entries());
        let logs: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(logs[1]["ddtags"], "tenant:acme,kind:revocation,sink:siem");
        assert_eq!(logs[1]["contextos"]["sequence"], 8);
        assert_eq!(SinkFormat::Datadog.auth_header("k").unwrap().0, "dd-api-key");
    }

    #[test]
    fn elastic_creates_by_tenant_and_sequence_and_checks_items() {
        let (kind, body) = SinkFormat::ElasticBulk.encode("siem", "acme", 7, 8, &entries());
        assert_eq!(kind, "application/x-ndjson");
        let text = String::from_utf8(body).unwrap();
        assert!(text.starts_with("{\"create\":{\"_id\":\"acme:7\"}}\n"), "{text}");
        assert_eq!(text.lines().count(), 4);
        let ok = br#"{"errors": false, "items": []}"#;
        let redelivered = br#"{"errors": true, "items": [{"create": {"status": 201}}, {"create": {"status": 409}}]}"#;
        let failed = br#"{"errors": true, "items": [{"create": {"status": 201}}, {"create": {"status": 400}}]}"#;
        assert!(SinkFormat::ElasticBulk.accepted(200, ok, 2));
        assert!(SinkFormat::ElasticBulk.accepted(200, redelivered, 2));
        assert!(!SinkFormat::ElasticBulk.accepted(200, br#"{"errors": true, "items": []}"#, 2));
        assert!(!SinkFormat::ElasticBulk.accepted(200, failed, 2));
        assert!(!SinkFormat::ElasticBulk.accepted(200, b"not json", 2));
        assert!(!SinkFormat::Datadog.accepted(403, b"", 2));
        assert!(SinkFormat::Datadog.accepted(202, b"", 2));
    }

    #[test]
    fn otlp_logs_carry_each_entry_with_time_severity_and_keys() {
        let mut batch = entries();
        batch[1]["kind"] = json!("revocation");
        let (kind, body) = SinkFormat::OtlpLogs.encode("siem", "acme", 7, 8, &batch);
        assert_eq!(kind, "application/json");
        let request: Value = serde_json::from_slice(&body).unwrap();
        let resource = &request["resourceLogs"][0];
        assert_eq!(
            resource["resource"]["attributes"][0]["value"]["stringValue"],
            "contextosd"
        );
        let records = resource["scopeLogs"][0]["logRecords"].as_array().unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0]["timeUnixNano"], "1795687200000000000");
        assert_eq!(records[0]["severityNumber"], 9);
        assert_eq!(records[1]["severityText"], "ERROR");
        assert_eq!(records[1]["eventName"], "contextos.audit.revocation");
        let body: Value = serde_json::from_str(records[0]["body"]["stringValue"].as_str().unwrap()).unwrap();
        assert_eq!(body["payload"]["email"], "masked:hmac-sha256:ab", "masking is kept");
        assert_eq!(records[1]["attributes"][2]["value"]["intValue"], "8");
        assert!(!SinkFormat::OtlpLogs.needs_token());
    }

    #[test]
    fn cef_lines_escape_what_the_format_reserves() {
        let batch = vec![json!({"tenant_id": "a=b", "sequence": 9, "kind": "usage_refused",
            "emitted_at": "2026-11-26T10:00:00Z", "payload": {"note": "x|y=z\\w\nnext"}})];
        let (kind, body) = SinkFormat::Cef.encode("siem", "a=b", 9, 9, &batch);
        assert_eq!(kind, "text/plain; charset=utf-8");
        let text = String::from_utf8(body).unwrap();
        assert_eq!(text.lines().count(), 1, "a line break in a value stays escaped");
        let line = text.lines().next().unwrap();
        assert!(
            line.starts_with(&format!(
                "CEF:0|ContextOS|contextosd|{}|usage_refused|usage_refused|6|cs1Label=tenant cs1=a\\=b cn1Label=sequence cn1=9 rt=1795687200000 msg=",
                env!("CARGO_PKG_VERSION")
            )),
            "{line}"
        );
        assert!(line.contains("x|y\\=z"), "{line}");
        assert_eq!(
            SinkFormat::Cef.auth_header("t"),
            Some(("authorization", "Bearer t".into()))
        );
    }
}
