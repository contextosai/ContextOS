//! How risk alerts read: Slack messages, and digests of several alerts.
//!
//! A Slack incoming webhook takes `{"text", "blocks"}`; its URL is its secret, so the
//! webhook reads it from an environment variable (`url_env`) and nothing is signed.
//! A digest gathers the alerts of `digest_minutes` into one message (Slack) or one
//! CloudEvent of type `io.contextos.endpoint_finding.digest` whose `data.alerts` lists
//! each alert's `data`.

use std::fmt::Write as _;

use serde_json::{Value, json};

/// The most alerts a digest lists by line; the rest are counted.
const DIGEST_LINES: usize = 20;

/// Slack's mrkdwn escapes.
fn escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

fn line(data: &Value) -> String {
    let field = |k: &str| escape(data[k].as_str().unwrap_or("—"));
    let mut s = format!(
        "*{}* risk {} on `{}`: {}",
        capitalized(data["severity"].as_str().unwrap_or("")),
        field("change"),
        field("hostname"),
        field("title"),
    );
    if let Some(link) = data["link"]
        .as_str()
        .filter(|l| l.starts_with("https://") || l.starts_with("http://"))
    {
        let _ = write!(s, " <{}|Open in Tower>", escape(link));
    }
    s
}

fn capitalized(s: &str) -> String {
    let mut c = s.chars();
    c.next()
        .map_or_else(String::new, |f| f.to_uppercase().chain(c).collect())
}

/// A Slack message for one alert (a CloudEvent as [`crate::endpoint_alerts::event`] makes it).
#[must_use]
pub fn slack(alert: &Value) -> Value {
    let text = line(&alert["data"]);
    json!({"text": text, "blocks": [{"type": "section", "text": {"type": "mrkdwn", "text": text}}]})
}

/// A Slack message for the alerts of a digest window.
#[must_use]
pub fn slack_digest(alerts: &[Value], minutes: u32) -> Value {
    let mut by_severity = [0usize; 4];
    for a in alerts {
        if let Some(i) = ["low", "medium", "high", "critical"]
            .iter()
            .position(|s| a["data"]["severity"] == *s)
        {
            by_severity[i] += 1;
        }
    }
    let counts: Vec<String> = ["critical", "high", "medium", "low"]
        .iter()
        .zip([3, 2, 1, 0])
        .filter(|(_, i)| by_severity[*i] > 0)
        .map(|(s, i)| format!("{} {s}", by_severity[i]))
        .collect();
    let head = format!(
        "*{} coding-agent risk {} in the last {minutes} min* ({})",
        alerts.len(),
        if alerts.len() == 1 { "change" } else { "changes" },
        counts.join(", ")
    );
    let mut body: Vec<String> = alerts
        .iter()
        .take(DIGEST_LINES)
        .map(|a| format!("• {}", line(&a["data"])))
        .collect();
    if alerts.len() > DIGEST_LINES {
        body.push(format!("…and {} more in Tower", alerts.len() - DIGEST_LINES));
    }
    json!({"text": head, "blocks": [
        {"type": "section", "text": {"type": "mrkdwn", "text": head}},
        {"type": "section", "text": {"type": "mrkdwn", "text": body.join("\n")}},
    ]})
}

/// One CloudEvent for the alerts of a digest window.
#[must_use]
pub fn cloudevents_digest(alerts: &[Value], minutes: u32) -> Value {
    let last = alerts.last().cloned().unwrap_or(Value::Null);
    json!({
        "specversion": "1.0",
        "id": format!("digest:{}", last["id"].as_str().unwrap_or("")),
        "source": "contextos/tower",
        "type": "io.contextos.endpoint_finding.digest",
        "time": last["time"],
        "datacontenttype": "application/json",
        "data": {"window_minutes": minutes, "count": alerts.len(),
            "alerts": alerts.iter().map(|a| a["data"].clone()).collect::<Vec<_>>()},
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alert(severity: &str, title: &str) -> Value {
        json!({"id": "sha256:1", "time": "t", "data": {"change": "opened", "severity": severity, "hostname": "dev-3",
            "title": title, "link": "https://tower.example/tower/endpoints/findings/ef_1"}})
    }

    #[test]
    fn slack_messages_say_what_where_and_link_to_tower() {
        let m = slack(&alert("critical", "Secret <sent> & more"));
        let text = m["text"].as_str().unwrap();
        assert_eq!(
            text,
            "*Critical* risk opened on `dev-3`: Secret &lt;sent&gt; &amp; more <https://tower.example/tower/endpoints/findings/ef_1|Open in Tower>"
        );
        let many: Vec<Value> = (0..25)
            .map(|i| alert(if i % 5 == 0 { "critical" } else { "high" }, "t"))
            .collect();
        let d = slack_digest(&many, 60);
        assert_eq!(
            d["text"],
            "*25 coding-agent risk changes in the last 60 min* (5 critical, 20 high)"
        );
        assert!(
            d["blocks"][1]["text"]["text"]
                .as_str()
                .unwrap()
                .ends_with("…and 5 more in Tower")
        );
        let e = cloudevents_digest(&many[..2], 15);
        assert_eq!(
            (e["type"].as_str(), e["data"]["count"].as_u64()),
            (Some("io.contextos.endpoint_finding.digest"), Some(2))
        );
    }
}
