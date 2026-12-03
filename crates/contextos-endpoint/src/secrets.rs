//! Secret discovery and redaction.
//!
//! Three sources say a value is a secret: a known credential format (an AWS access
//! key, a GitHub token, a private key block), a pattern the organization defines, or
//! the value of an environment variable the policy names (`DATABASE_URL`). Findings
//! carry the detector's name and position, never the value. High-confidence
//! detectors decide; the generic `password = …` detector only redacts.

use std::fmt::Write as _;
use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};

/// How far a detector's match can be trusted to be a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    High,
    Low,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub detector: String,
    pub confidence: Confidence,
    pub start: usize,
    pub end: usize,
}

/// An organization-defined detector from the policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatternRule {
    pub name: String,
    /// A regular expression (Rust `regex` syntax).
    pub regex: String,
}

const BUILT_IN: &[(&str, Confidence, &str)] = &[
    ("aws_access_key_id", Confidence::High, r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    (
        "aws_secret_access_key",
        Confidence::High,
        r#"(?i)aws_secret_access_key["']?\s*[=:]\s*["']?[A-Za-z0-9/+=]{40}"#,
    ),
    (
        "github_token",
        Confidence::High,
        r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b",
    ),
    (
        "github_fine_grained_token",
        Confidence::High,
        r"\bgithub_pat_[A-Za-z0-9_]{50,}\b",
    ),
    ("gitlab_token", Confidence::High, r"\bglpat-[A-Za-z0-9_\-]{20,}\b"),
    ("slack_token", Confidence::High, r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b"),
    (
        "slack_webhook",
        Confidence::High,
        r"https://hooks\.slack\.com/services/[A-Za-z0-9_/]{20,}",
    ),
    ("stripe_live_key", Confidence::High, r"\b[sr]k_live_[A-Za-z0-9]{20,}\b"),
    ("google_api_key", Confidence::High, r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    ("anthropic_api_key", Confidence::High, r"\bsk-ant-[A-Za-z0-9_\-]{20,}"),
    (
        "openai_api_key",
        Confidence::High,
        r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{32,}",
    ),
    ("npm_token", Confidence::High, r"\bnpm_[A-Za-z0-9]{36}\b"),
    (
        "private_key",
        Confidence::High,
        r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----",
    ),
    (
        "jwt",
        Confidence::High,
        r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
    ),
    (
        "url_credentials",
        Confidence::High,
        r"\b[a-z][a-z0-9+.-]*://[^\s:/@]+:[^\s@/]{6,}@[^\s/]+",
    ),
    (
        "generic_assignment",
        Confidence::Low,
        r#"(?i)\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)["']?\s*[=:]\s*["']?[^\s"'$<>{}]{8,}"#,
    ),
];

fn built_in() -> &'static [(String, Confidence, Regex)] {
    static CELL: OnceLock<Vec<(String, Confidence, Regex)>> = OnceLock::new();
    CELL.get_or_init(|| {
        BUILT_IN
            .iter()
            .filter_map(|(name, confidence, re)| Regex::new(re).ok().map(|r| ((*name).to_string(), *confidence, r)))
            .collect()
    })
}

/// Named-secret values shorter than this are not matched (too many false hits).
const MIN_NAMED: usize = 8;

/// The detectors in force for one evaluation.
#[derive(Debug, Default)]
pub struct Detectors {
    custom: Vec<(String, Regex)>,
    /// `(variable, value)` of the named secrets present in the environment.
    named: Vec<(String, String)>,
}

impl Detectors {
    /// Compiles the organization's patterns and reads the named variables from `env`.
    pub fn new(
        patterns: &[PatternRule],
        named_env: &[String],
        env: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Self, String> {
        let custom = patterns
            .iter()
            .map(|p| {
                Regex::new(&p.regex)
                    .map(|r| (p.name.clone(), r))
                    .map_err(|e| format!("secret pattern {}: {e}", p.name))
            })
            .collect::<Result<_, _>>()?;
        let named = named_env
            .iter()
            .filter_map(|var| env(var).filter(|v| v.len() >= MIN_NAMED).map(|v| (var.clone(), v)))
            .collect();
        Ok(Self { custom, named })
    }

    /// Every finding in `text`, ordered by position.
    #[must_use]
    pub fn scan(&self, text: &str) -> Vec<Finding> {
        let mut out = Vec::new();
        for (name, confidence, re) in built_in() {
            for m in re.find_iter(text) {
                out.push(Finding {
                    detector: name.clone(),
                    confidence: *confidence,
                    start: m.start(),
                    end: m.end(),
                });
            }
        }
        for (name, re) in &self.custom {
            for m in re.find_iter(text) {
                out.push(Finding {
                    detector: name.clone(),
                    confidence: Confidence::High,
                    start: m.start(),
                    end: m.end(),
                });
            }
        }
        for (var, value) in &self.named {
            let mut from = 0;
            while let Some(i) = text[from..].find(value.as_str()) {
                let start = from + i;
                out.push(Finding {
                    detector: format!("env:{var}"),
                    confidence: Confidence::High,
                    start,
                    end: start + value.len(),
                });
                from = start + value.len();
            }
        }
        out.sort_by_key(|f| (f.start, std::cmp::Reverse(f.end)));
        out
    }

    /// The detectors of high-confidence findings in `text`, sorted and unique.
    #[must_use]
    pub fn high(&self, text: &str) -> Vec<String> {
        let mut names: Vec<String> = self
            .scan(text)
            .into_iter()
            .filter(|f| f.confidence == Confidence::High)
            .map(|f| f.detector)
            .collect();
        names.sort();
        names.dedup();
        names
    }

    /// `text` with every finding replaced by `[REDACTED:<detector>]`, and how many.
    #[must_use]
    pub fn redact(&self, text: &str) -> (String, usize) {
        let findings = self.scan(text);
        let mut out = String::with_capacity(text.len());
        let mut cursor = 0;
        let mut count = 0;
        for f in findings {
            if f.start < cursor {
                continue;
            }
            out.push_str(&text[cursor..f.start]);
            let _ = write!(out, "[REDACTED:{}]", f.detector);
            cursor = f.end;
            count += 1;
        }
        out.push_str(&text[cursor..]);
        (out, count)
    }

    /// Redacts every string in a JSON value; returns how many findings were replaced.
    pub fn redact_json(&self, value: &mut serde_json::Value) -> usize {
        match value {
            serde_json::Value::String(s) => {
                let (redacted, n) = self.redact(s);
                if n > 0 {
                    *s = redacted;
                }
                n
            }
            serde_json::Value::Array(items) => items.iter_mut().map(|v| self.redact_json(v)).sum(),
            serde_json::Value::Object(map) => map.values_mut().map(|v| self.redact_json(v)).sum(),
            _ => 0,
        }
    }

    /// High-confidence detectors matching any string in a JSON value.
    #[must_use]
    pub fn high_json(&self, value: &serde_json::Value) -> Vec<String> {
        let mut names = Vec::new();
        collect_strings(value, &mut |s| names.extend(self.high(s)));
        names.sort();
        names.dedup();
        names
    }
}

fn collect_strings(value: &serde_json::Value, f: &mut dyn FnMut(&str)) {
    match value {
        serde_json::Value::String(s) => f(s),
        serde_json::Value::Array(items) => items.iter().for_each(|v| collect_strings(v, f)),
        serde_json::Value::Object(map) => map.values().for_each(|v| collect_strings(v, f)),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn detectors() -> Detectors {
        let env = |var: &str| (var == "DATABASE_URL").then(|| "postgres://app:hunter2hunter2@db/prod".to_string());
        Detectors::new(
            &[PatternRule {
                name: "acme_token".into(),
                regex: r"\bacme_[a-f0-9]{24}\b".into(),
            }],
            &["DATABASE_URL".into(), "UNSET".into()],
            &env,
        )
        .unwrap()
    }

    #[test]
    fn finds_known_formats_custom_patterns_and_named_values() {
        let d = detectors();
        // Assembled at run time so the source holds no complete key.
        let aws = format!("AKIA{}", "Q".repeat(16));
        let text = format!(
            "key={aws} tok=acme_{} url=postgres://app:hunter2hunter2@db/prod",
            "ab".repeat(12)
        );
        let high = d.high(&text);
        assert!(high.contains(&"aws_access_key_id".to_string()));
        assert!(high.contains(&"acme_token".to_string()));
        assert!(high.contains(&"env:DATABASE_URL".to_string()));
        let (redacted, n) = d.redact(&text);
        assert!(n >= 3);
        assert!(!redacted.contains(&aws));
        assert!(!redacted.contains("hunter2"));
    }

    #[test]
    fn ordinary_text_has_no_high_findings() {
        let d = detectors();
        for text in [
            "cargo test --workspace",
            "git push origin feature/login",
            "export PATH=$HOME/bin:$PATH",
            "password = os.environ['DB_PASSWORD']",
        ] {
            assert!(d.high(text).is_empty(), "{text}");
        }
    }

    #[test]
    fn private_keys_and_json_values() {
        let d = detectors();
        let mut value = serde_json::json!({"args": {"body": "-----BEGIN OPENSSH PRIVATE KEY-----\nabc"}});
        assert_eq!(d.high_json(&value), vec!["private_key".to_string()]);
        assert_eq!(d.redact_json(&mut value), 1);
        assert!(
            value["args"]["body"]
                .as_str()
                .unwrap()
                .starts_with("[REDACTED:private_key]")
        );
    }
}
