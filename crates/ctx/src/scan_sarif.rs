//! Reading scanners' SARIF 2.1.0 reports into findings.
//!
//! Each result becomes a finding keyed by a stable id, so the same issue keeps its
//! id, and what was decided about it, from one scan to the next. The id is a digest
//! of the scanner, the rule and the result's fingerprints when the scanner gives them
//! (`fingerprints`, `partialFingerprints`); otherwise of the file and the flagged
//! text, so it survives the file's lines moving. Severity comes from the result's or
//! rule's `security-severity` score (CVSS bands), else from the SARIF level.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Severities, lowest first.
pub(crate) const SEVERITIES: [&str; 5] = ["info", "low", "medium", "high", "critical"];

/// The rank of a severity name (`info` = 0); `None` for an unknown name.
pub(crate) fn rank(severity: &str) -> Option<usize> {
    SEVERITIES.iter().position(|s| *s == severity)
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct Location {
    pub uri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u64>,
}

/// One result of one scan.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct Observed {
    pub id: String,
    pub scanner: String,
    pub rule: String,
    pub severity: String,
    pub message: String,
    pub location: Option<Location>,
    /// The scanner reports it suppressed in the source (an inline ignore).
    pub suppressed: bool,
}

/// One scanner's results in a report.
#[derive(Debug, Default)]
pub(crate) struct Scan {
    pub scanner: String,
    pub results: Vec<Observed>,
}

fn severity_from_score(score: f64) -> &'static str {
    match score {
        s if s >= 9.0 => "critical",
        s if s >= 7.0 => "high",
        s if s >= 4.0 => "medium",
        s if s > 0.0 => "low",
        _ => "info",
    }
}

fn score(properties: &Value) -> Option<f64> {
    let value = &properties["security-severity"];
    value
        .as_f64()
        .or_else(|| value.as_str().and_then(|s| s.trim().parse().ok()))
}

fn severity(result: &Value, rule: Option<&Value>) -> String {
    let rule_score = rule.and_then(|r| score(&r["properties"]));
    if let Some(s) = score(&result["properties"]).or(rule_score) {
        return severity_from_score(s).into();
    }
    let level = result["level"]
        .as_str()
        .or_else(|| rule.and_then(|r| r["defaultConfiguration"]["level"].as_str()))
        .unwrap_or("warning");
    match level {
        "error" => "high",
        "warning" => "medium",
        "note" => "low",
        _ => "info",
    }
    .into()
}

fn text(message: &Value, rule: Option<&Value>) -> String {
    let own = message["text"].as_str().or_else(|| message["markdown"].as_str());
    let from_rule = || {
        let id = message["id"].as_str()?;
        rule?["messageStrings"][id]["text"].as_str()
    };
    own.or_else(from_rule).unwrap_or_default().to_string()
}

fn digest(parts: &[&str]) -> String {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part.as_bytes());
        hasher.update([0]);
    }
    format!("f_{}", &hex::encode(hasher.finalize())[..16])
}

/// The fingerprints a result carries, as `name=value` in name order.
fn fingerprints(result: &Value) -> Vec<String> {
    let mut all = BTreeMap::new();
    for field in ["fingerprints", "partialFingerprints"] {
        if let Some(map) = result[field].as_object() {
            for (name, value) in map {
                if let Some(v) = value.as_str() {
                    all.insert(format!("{field}.{name}"), v.to_string());
                }
            }
        }
    }
    all.into_iter().map(|(k, v)| format!("{k}={v}")).collect()
}

/// The scans in a SARIF 2.1.0 report, one per run.
pub(crate) fn read(report: &Value) -> Result<Vec<Scan>, String> {
    if let Some(version) = report["version"].as_str()
        && version != "2.1.0"
    {
        return Err(format!("SARIF version {version} is not supported (2.1.0 is)"));
    }
    let runs = report["runs"].as_array().ok_or("not a SARIF report: no runs")?;
    let mut scans = Vec::new();
    for run in runs {
        let driver = &run["tool"]["driver"];
        let scanner = driver["name"].as_str().ok_or("a run names no tool")?.to_string();
        let rules: Vec<&Value> = driver["rules"]
            .as_array()
            .map(|r| r.iter().collect())
            .unwrap_or_default();
        let mut scan = Scan {
            scanner: scanner.clone(),
            results: Vec::new(),
        };
        for result in run["results"].as_array().into_iter().flatten() {
            // `pass`, `notApplicable` and `informational` results are not findings.
            if !matches!(result["kind"].as_str().unwrap_or("fail"), "fail" | "open" | "review") {
                continue;
            }
            let rule = result["ruleIndex"]
                .as_u64()
                .and_then(|i| rules.get(usize::try_from(i).ok()?).copied())
                .or_else(|| {
                    let id = result["ruleId"].as_str()?;
                    rules.iter().copied().find(|r| r["id"] == id)
                });
            let rule_id = result["ruleId"]
                .as_str()
                .or_else(|| result["rule"]["id"].as_str())
                .or_else(|| rule.and_then(|r| r["id"].as_str()))
                .unwrap_or("unknown")
                .to_string();
            let physical = &result["locations"][0]["physicalLocation"];
            let location = physical["artifactLocation"]["uri"].as_str().map(|uri| Location {
                uri: uri.trim_start_matches("file://").to_string(),
                line: physical["region"]["startLine"].as_u64(),
            });
            let message = text(&result["message"], rule);
            let prints = fingerprints(result);
            let id = if prints.is_empty() {
                let uri = location.as_ref().map_or("", |l| l.uri.as_str());
                let flagged = physical["region"]["snippet"]["text"]
                    .as_str()
                    .map_or(message.as_str(), str::trim);
                digest(&[&scanner, &rule_id, uri, flagged])
            } else {
                let mut parts = vec![scanner.as_str(), rule_id.as_str()];
                parts.extend(prints.iter().map(String::as_str));
                digest(&parts)
            };
            let suppressed = result["suppressions"].as_array().is_some_and(|s| {
                s.iter()
                    .any(|x| x["status"].as_str().unwrap_or("accepted") == "accepted")
            });
            scan.results.push(Observed {
                id,
                scanner: scanner.clone(),
                rule: rule_id,
                severity: severity(result, rule),
                message,
                location,
                suppressed,
            });
        }
        // The same issue reported twice in one run is one finding.
        scan.results.sort_by(|a, b| a.id.cmp(&b.id));
        scan.results.dedup_by(|a, b| a.id == b.id);
        scans.push(scan);
    }
    Ok(scans)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn report(results: Value) -> Value {
        json!({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "semgrep", "rules": [
            {"id": "sqli", "properties": {"security-severity": "8.1"}},
            {"id": "weak-hash", "defaultConfiguration": {"level": "note"}}
        ]}}, "results": results}]})
    }

    fn at(uri: &str, line: u64) -> Value {
        json!([{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": line,
            "snippet": {"text": "db.query(q + id)"}}}}])
    }

    #[test]
    fn severities_ids_and_kinds() {
        let scans = read(&report(json!([
            {"ruleId": "sqli", "message": {"text": "SQL built from input"}, "locations": at("src/a.py", 10)},
            {"ruleId": "weak-hash", "message": {"text": "md5"}, "locations": at("src/b.py", 3)},
            {"ruleId": "sqli", "kind": "pass", "message": {"text": "fine"}},
            {"ruleId": "x", "level": "error", "message": {"text": "x"},
             "properties": {"security-severity": 9.8}, "partialFingerprints": {"h": "1"}},
            {"ruleId": "sqli", "message": {"text": "ignored here"}, "locations": at("src/c.py", 1),
             "suppressions": [{"kind": "inSource"}]}
        ])))
        .unwrap();
        let results = &scans[0].results;
        assert_eq!(results.len(), 4, "the pass result is not a finding");
        let by_rule = |r: &str, uri: &str| {
            results
                .iter()
                .find(|o| o.rule == r && o.location.as_ref().map_or("", |l| l.uri.as_str()) == uri)
                .unwrap()
        };
        assert_eq!(by_rule("sqli", "src/a.py").severity, "high");
        assert_eq!(by_rule("weak-hash", "src/b.py").severity, "low");
        assert_eq!(by_rule("x", "").severity, "critical");
        assert!(by_rule("sqli", "src/c.py").suppressed);
    }

    #[test]
    fn an_id_survives_the_lines_moving_and_follows_fingerprints() {
        let id = |results: Value| read(&report(results)).unwrap()[0].results[0].id.clone();
        let one = id(json!([{"ruleId": "sqli", "message": {"text": "m"}, "locations": at("src/a.py", 10)}]));
        let moved = id(json!([{"ruleId": "sqli", "message": {"text": "m"}, "locations": at("src/a.py", 42)}]));
        let other_file = id(json!([{"ruleId": "sqli", "message": {"text": "m"}, "locations": at("src/z.py", 10)}]));
        assert_eq!(one, moved);
        assert_ne!(one, other_file);
        let printed = |h: &str| {
            id(
                json!([{"ruleId": "sqli", "message": {"text": "m"}, "locations": at("src/a.py", 1),
                "partialFingerprints": {"primaryLocationLineHash": h}}]),
            )
        };
        assert_eq!(printed("abc"), printed("abc"));
        assert_ne!(printed("abc"), printed("abd"));
    }

    #[test]
    fn not_sarif_is_refused() {
        assert!(read(&json!({"version": "1.0.0", "runs": []})).is_err());
        assert!(read(&json!({"results": []})).is_err());
    }
}
