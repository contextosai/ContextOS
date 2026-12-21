//! Built-in secret scanning of tool-call arguments and tool results.
//!
//! A deterministic detector for credentials and card numbers. It needs no service and
//! runs on every call, beside the optional action monitor and result screening
//! providers:
//!
//! - **Arguments.** In `observe` mode a call whose arguments carry a secret is audited
//!   (`secrets_in_arguments`, with JSON pointers and kinds, never the values) and
//!   proceeds. In `block` mode it is also refused before anything is sent
//!   (`secret_in_arguments`), so an agent cannot hand a credential it read to a tool
//!   that sends it elsewhere.
//! - **Results.** With `results` on, each string in a tool's output that carries a
//!   secret is replaced with `"[redacted]"` before the agent sees it, audited as
//!   `result_screened` with verdict `redact`.
//!
//! Kinds: `secret.private_key` (PEM), `secret.aws_access_key`, `secret.github_token`,
//! `secret.slack_token`, `secret.stripe_live_key`, `secret.anthropic_key`, `secret.jwt`
//! and `pii.card_number` (13 to 19 digits with a card prefix that pass the Luhn check).
//! Patterns are prefix-anchored so ordinary identifiers do not match.

use contextos_store::{AppendLog, DocumentStore};
use serde_json::{Value, json};

use crate::{CapabilityManifest, Gateway, GatewayError, Pipeline};

/// How arguments are scanned.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ArgumentScan {
    Off,
    /// Audit and proceed.
    #[default]
    Observe,
    /// Audit and refuse.
    Block,
}

/// The gateway's secret scanning.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SecretScan {
    pub arguments: ArgumentScan,
    /// Redact secrets from tool output.
    pub results: bool,
}

/// One string that carries a secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    /// JSON pointer to the string.
    pub pointer: String,
    pub kind: &'static str,
}

const MAX_DEPTH: usize = 64;
/// Bytes of string content scanned at most per value.
const MAX_BYTES: usize = 4 * 1024 * 1024;

/// Every string in `value` that carries a secret, first kind found per string.
#[must_use]
pub fn scan(value: &Value) -> Vec<Hit> {
    let mut hits = Vec::new();
    let mut budget = MAX_BYTES;
    walk(value, &mut String::new(), 0, &mut budget, &mut hits);
    hits
}

fn walk(value: &Value, pointer: &mut String, depth: usize, budget: &mut usize, hits: &mut Vec<Hit>) {
    if depth > MAX_DEPTH {
        return;
    }
    match value {
        Value::String(text) => {
            if *budget == 0 {
                return;
            }
            let text = if text.len() > *budget {
                let mut end = *budget;
                while !text.is_char_boundary(end) {
                    end -= 1;
                }
                &text[..end]
            } else {
                text.as_str()
            };
            *budget -= text.len();
            if let Some(kind) = secret_kind(text) {
                hits.push(Hit {
                    pointer: pointer.clone(),
                    kind,
                });
            }
        }
        Value::Array(items) => {
            for (i, item) in items.iter().enumerate() {
                let len = pointer.len();
                pointer.push('/');
                pointer.push_str(&i.to_string());
                walk(item, pointer, depth + 1, budget, hits);
                pointer.truncate(len);
            }
        }
        Value::Object(map) => {
            for (key, item) in map {
                let len = pointer.len();
                pointer.push('/');
                pointer.push_str(&key.replace('~', "~0").replace('/', "~1"));
                walk(item, pointer, depth + 1, budget, hits);
                pointer.truncate(len);
            }
        }
        _ => {}
    }
}

fn token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')
}

fn run_of(s: &str, allowed: impl Fn(char) -> bool) -> usize {
    s.chars().take_while(|c| allowed(*c)).count()
}

/// The kind of secret `text` carries, if any.
#[must_use]
pub fn secret_kind(text: &str) -> Option<&'static str> {
    if text.contains("-----BEGIN ") && text.contains("PRIVATE KEY-----") {
        return Some("secret.private_key");
    }
    for word in text.split(|c: char| !token_char(c)).filter(|w| w.len() >= 16) {
        if let Some(kind) = word_kind(word) {
            return Some(kind);
        }
    }
    card_number(text).then_some("pii.card_number")
}

/// AWS access key id prefixes.
const AWS: [&str; 8] = ["AKIA", "ASIA", "AGPA", "AIDA", "AROA", "ANPA", "ANVA", "AIPA"];

fn word_kind(word: &str) -> Option<&'static str> {
    let alnum = |c: char| c.is_ascii_alphanumeric();
    if word.len() == 20
        && AWS.iter().any(|p| word.starts_with(p))
        && word[4..].chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
    {
        return Some("secret.aws_access_key");
    }
    for prefix in ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"] {
        if let Some(rest) = word.strip_prefix(prefix)
            && run_of(rest, alnum) >= 36
        {
            return Some("secret.github_token");
        }
    }
    if let Some(rest) = word.strip_prefix("github_pat_")
        && run_of(rest, |c| alnum(c) || c == '_') >= 22
    {
        return Some("secret.github_token");
    }
    for prefix in ["xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-"] {
        if let Some(rest) = word.strip_prefix(prefix)
            && run_of(rest, |c| alnum(c) || c == '-') >= 10
        {
            return Some("secret.slack_token");
        }
    }
    for prefix in ["sk_live_", "rk_live_"] {
        if let Some(rest) = word.strip_prefix(prefix)
            && run_of(rest, alnum) >= 16
        {
            return Some("secret.stripe_live_key");
        }
    }
    if let Some(rest) = word.strip_prefix("sk-ant-")
        && run_of(rest, |c| alnum(c) || c == '-' || c == '_') >= 20
    {
        return Some("secret.anthropic_key");
    }
    let parts: Vec<&str> = word.split('.').collect();
    let b64 = |c: char| alnum(c) || c == '_' || c == '-';
    if parts.len() == 3
        && parts[0].starts_with("eyJ")
        && parts[1].starts_with("eyJ")
        && parts.iter().all(|p| p.len() >= 10 && p.chars().all(b64))
    {
        return Some("secret.jwt");
    }
    None
}

/// Whether `text` holds a card number: 13 to 19 digits, optionally grouped by single
/// spaces or dashes, with a card network prefix, passing the Luhn check.
fn card_number(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() || (i > 0 && bytes[i - 1].is_ascii_alphanumeric()) {
            i += 1;
            continue;
        }
        let mut digits = Vec::new();
        let mut j = i;
        while j < bytes.len() && digits.len() < 20 {
            if bytes[j].is_ascii_digit() {
                digits.push(bytes[j] - b'0');
                j += 1;
            } else if matches!(bytes[j], b' ' | b'-') && j + 1 < bytes.len() && bytes[j + 1].is_ascii_digit() {
                j += 1;
            } else {
                break;
            }
        }
        let bounded = j >= bytes.len() || !bytes[j].is_ascii_alphanumeric();
        if bounded && (13..=19).contains(&digits.len()) && network(&digits) && luhn(&digits) {
            return true;
        }
        i = j.max(i + 1);
    }
    false
}

fn network(d: &[u8]) -> bool {
    let two = d[0] * 10 + d[1];
    let four = u16::from(two) * 100 + u16::from(d[2]) * 10 + u16::from(d[3]);
    d[0] == 4
        || (51..=55).contains(&two)
        || (22..=27).contains(&two)
        || two == 34
        || two == 37
        || four == 6011
        || two == 65
}

fn luhn(digits: &[u8]) -> bool {
    let sum: u32 = digits
        .iter()
        .rev()
        .enumerate()
        .map(|(i, d)| {
            let d = u32::from(*d);
            if i % 2 == 1 {
                let doubled = d * 2;
                if doubled > 9 { doubled - 9 } else { doubled }
            } else {
                d
            }
        })
        .sum();
    sum.is_multiple_of(10)
}

/// Replaces each hit's string with `"[redacted]"`.
pub fn redact(value: &mut Value, hits: &[Hit]) {
    for hit in hits {
        if let Some(slot) = value.pointer_mut(&hit.pointer) {
            *slot = Value::String("[redacted]".into());
        }
    }
}

fn kinds(hits: &[Hit]) -> Vec<&'static str> {
    let mut kinds: Vec<&'static str> = hits.iter().map(|h| h.kind).collect();
    kinds.sort_unstable();
    kinds.dedup();
    kinds
}

impl<S: DocumentStore + 'static, L: AppendLog + 'static> Gateway<S, L> {
    /// Scans a call's arguments; returns the audit sequence of a finding, and whether
    /// the call is refused. A dry run (`check`) audits nothing.
    pub(crate) async fn scan_arguments(
        &self,
        p: &Pipeline<'_>,
        manifest: &CapabilityManifest,
        tool_call_id: &str,
        arguments: &Value,
    ) -> Result<(Option<u64>, bool), GatewayError> {
        let (admission, check) = (p.admission, p.check);
        let mode = p.guards.guards.secret_scan.arguments;
        if mode == ArgumentScan::Off {
            return Ok((None, false));
        }
        let hits = scan(arguments);
        if hits.is_empty() {
            return Ok((None, false));
        }
        let block = mode == ArgumentScan::Block;
        if check {
            return Ok((None, block));
        }
        let pointers: Vec<&str> = hits.iter().map(|h| h.pointer.as_str()).collect();
        let entry = self
            .audit
            .append(
                &admission.tenant_id,
                "secrets_in_arguments",
                p.stamp(json!({"run_id": admission.run_id, "tool_call_id": tool_call_id,
                    "capability_id": manifest.capability_id, "pointers": pointers, "kinds": kinds(&hits),
                    "action": if block { "blocked" } else { "observed" }})),
                &self.now(),
            )
            .await?;
        Ok((Some(entry.sequence), block))
    }

    /// Redacts secrets from a tool's output when result scanning is on; returns the
    /// audit sequence when anything was redacted.
    pub(crate) async fn redact_result_secrets(
        &self,
        p: &Pipeline<'_>,
        manifest: &CapabilityManifest,
        operation_id: &str,
        output: &mut serde_json::Map<String, Value>,
    ) -> Result<Option<u64>, GatewayError> {
        let admission = p.admission;
        if !p.guards.guards.secret_scan.results {
            return Ok(None);
        }
        let mut value = Value::Object(std::mem::take(output));
        let hits = scan(&value);
        redact(&mut value, &hits);
        if let Value::Object(map) = value {
            *output = map;
        }
        if hits.is_empty() {
            return Ok(None);
        }
        let pointers: Vec<&str> = hits.iter().map(|h| h.pointer.as_str()).collect();
        let entry = self
            .audit
            .append(
                &admission.tenant_id,
                "result_screened",
                p.stamp(json!({"run_id": admission.run_id, "operation_id": operation_id,
                    "capability_id": manifest.capability_id, "verdict": "redact",
                    "pointers": pointers, "reason_codes": kinds(&hits)})),
                &self.now(),
            )
            .await?;
        Ok(Some(entry.sequence))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_and_card_numbers_are_found_by_pointer() {
        let value = json!({
            "note": "deploy with AKIAIOSFODNN7EXAMPLE please",
            "headers": {"a/b": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"},
            "items": ["fine", "ghp_0123456789abcdefghijABCDEFGHIJ012345"],
            "card": "4111 1111 1111 1111",
            "key": "-----BEGIN OPENSSH PRIVATE KEY-----\nb3Bl\n-----END OPENSSH PRIVATE KEY-----",
        });
        let mut hits = scan(&value);
        hits.sort_by(|a, b| a.pointer.cmp(&b.pointer));
        let found: Vec<(&str, &str)> = hits.iter().map(|h| (h.pointer.as_str(), h.kind)).collect();
        assert_eq!(
            found,
            [
                ("/card", "pii.card_number"),
                ("/headers/a~1b", "secret.jwt"),
                ("/items/1", "secret.github_token"),
                ("/key", "secret.private_key"),
                ("/note", "secret.aws_access_key"),
            ]
        );
        let mut redacted = value.clone();
        redact(&mut redacted, &hits);
        assert_eq!(redacted["items"], json!(["fine", "[redacted]"]));
    }

    #[test]
    fn ordinary_identifiers_and_numbers_do_not_match() {
        for text in [
            "order ord_1234567890123456 shipped",
            "tracking 1234567890123",
            "4111111111111112",
            "AKIAlowercase0000000",
            "sk_test_0123456789abcdef0123",
            "ghp_short",
            "eyJ.not.a.jwt",
            "run_7f3a9c2e1b4d6f8a0c2e4b6d8f0a2c4e",
            "phone +1 415 555 0100",
        ] {
            assert_eq!(secret_kind(text), None, "{text}");
        }
        assert_eq!(secret_kind("5500-0000-0000-0004"), Some("pii.card_number"));
    }
}
