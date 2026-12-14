//! Risk alerts: signed webhooks that tell people a coding-agent risk finding opened,
//! escalated or reopened at or above a severity (`[[endpoints.alerts]]`).
//!
//! Tower's journal is the outbox. A finding's `endpoint_finding_opened`,
//! `endpoint_finding_escalated` and `endpoint_finding_reopened` entries are appended
//! when the change commits, so each webhook reads the journal after its cursor (the
//! status document `endpoint-alerts/<id>`) and moves the cursor past each entry it
//! delivered. An alert is never sent for a change that did not happen, and none is
//! lost while its attempts last. Delivery is at least once: receivers drop
//! duplicates by the event `id`. A webhook starts at the journal's head; it does not
//! replay history.
//!
//! Events are CloudEvents 1.0 (structured JSON) carrying the finding's identifiers,
//! category, severity, title and device, never what the agent read or ran. Each
//! request is signed like contextosd's escalation webhooks: `ContextOS-Signature:
//! t=<unix seconds>,v1=<hex HMAC-SHA256 of "<t>.<body>">` under the webhook's secret,
//! so `examples/notify/relay.py` relays them to Slack or `PagerDuty`. Alerts grant
//! nothing; people act on a finding in Tower.

use std::sync::Arc;
use std::time::Duration;

use contextos_store::{AppendLog, DocumentStore};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::Tower;
use crate::records::{NAMESPACE, RecordError};

/// Severity ranks, lowest first, as findings name them.
const SEVERITIES: [&str; 4] = ["low", "medium", "high", "critical"];
const KINDS: [&str; 3] = [
    "endpoint_finding_opened",
    "endpoint_finding_escalated",
    "endpoint_finding_reopened",
];
const MAX_WEBHOOKS: usize = 8;
const PAGE: usize = 200;

/// `[[endpoints.alerts]]`: where to send risk alerts.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertWebhook {
    /// Names the webhook's cursor and its log lines.
    pub id: String,
    /// HTTPS endpoint (HTTP on loopback in development).
    pub url: String,
    /// Environment variable holding the signing secret (at least 32 bytes).
    pub secret_env: String,
    /// The lowest severity sent: `low`, `medium`, `high` (default) or `critical`.
    #[serde(default = "default_severity")]
    pub min_severity: String,
    /// Link to the finding, with `{finding_id}` replaced (for example your Tower URL).
    #[serde(default)]
    pub link_template: Option<String>,
    /// Attempts per alert before it is given up (logged).
    #[serde(default = "default_attempts")]
    pub max_attempts: u32,
}

fn default_severity() -> String {
    "high".into()
}
fn default_attempts() -> u32 {
    12
}

fn rank(severity: &str) -> Option<usize> {
    SEVERITIES.iter().position(|s| *s == severity)
}

/// Checks the alert webhooks a configuration lists.
pub fn check(webhooks: &[AlertWebhook], development: bool) -> Result<(), String> {
    if webhooks.len() > MAX_WEBHOOKS {
        return Err(format!("at most {MAX_WEBHOOKS} [[endpoints.alerts]]"));
    }
    let mut ids = std::collections::BTreeSet::new();
    for w in webhooks {
        let valid_id =
            !w.id.is_empty() && w.id.len() <= 64 && w.id.chars().all(|c| c.is_ascii_alphanumeric() || "-_".contains(c));
        if !valid_id || !ids.insert(&w.id) {
            return Err(format!(
                "endpoints.alerts: ids must be unique letters, digits, '-' or '_': {:?}",
                w.id
            ));
        }
        let loopback = w.url.starts_with("http://127.0.0.1") || w.url.starts_with("http://localhost");
        if !(w.url.starts_with("https://") || (development && loopback)) {
            return Err(format!(
                "endpoints.alerts {}: url must be https (http on loopback in development)",
                w.id
            ));
        }
        if rank(&w.min_severity).is_none() {
            return Err(format!(
                "endpoints.alerts {}: min_severity is one of {}",
                w.id,
                SEVERITIES.join(", ")
            ));
        }
        if w.max_attempts == 0 {
            return Err(format!("endpoints.alerts {}: max_attempts must be at least 1", w.id));
        }
    }
    Ok(())
}

/// The value of `ContextOS-Signature` for `body` sent at `timestamp`.
#[must_use]
pub fn signature(secret: &[u8], timestamp: u64, body: &[u8]) -> String {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret);
    let mut ctx = ring::hmac::Context::with_key(&key);
    ctx.update(format!("{timestamp}.").as_bytes());
    ctx.update(body);
    format!("t={timestamp},v1={}", hex::encode(ctx.sign().as_ref()))
}

/// The alert for a journal entry, if it is a finding change at or above `webhook`'s
/// severity.
#[must_use]
pub fn event(entry: &Value, webhook: &AlertWebhook) -> Option<Value> {
    let kind = entry["kind"].as_str().filter(|k| KINDS.contains(k))?;
    let p = &entry["payload"];
    if rank(p["severity"].as_str()?)? < rank(&webhook.min_severity)? {
        return None;
    }
    let id = p["id"].as_str()?;
    let link = webhook.link_template.as_ref().map(|t| t.replace("{finding_id}", id));
    let change = kind.trim_start_matches("endpoint_finding_");
    Some(json!({
        "specversion": "1.0",
        "id": entry["record_hash"],
        "source": "contextos/tower",
        "type": format!("io.contextos.endpoint_finding.{change}"),
        "subject": id,
        "time": entry["emitted_at"],
        "datacontenttype": "application/json",
        "data": {"finding_id": id, "change": change, "category": p["category"], "severity": p["severity"],
            "title": p["title"], "status": p["status"], "device_id": p["device_id"], "hostname": p["hostname"],
            "agent": p["agent"], "session_id": p["session_id"], "link": link},
    }))
}

/// A webhook ready to send: its configuration and secret.
pub struct Alerts {
    webhooks: Vec<(AlertWebhook, Vec<u8>)>,
    http: reqwest::Client,
}

impl std::fmt::Debug for Alerts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the secrets.
        let ids: Vec<&str> = self.webhooks.iter().map(|(w, _)| w.id.as_str()).collect();
        f.debug_struct("Alerts").field("webhooks", &ids).finish_non_exhaustive()
    }
}

impl Alerts {
    /// Reads each webhook's secret through `env`.
    pub fn new(webhooks: &[AlertWebhook], env: &dyn Fn(&str) -> Option<String>) -> Result<Self, String> {
        let mut ready = Vec::new();
        for w in webhooks {
            let secret =
                env(&w.secret_env).ok_or_else(|| format!("endpoints.alerts {}: {} is not set", w.id, w.secret_env))?;
            if secret.len() < 32 {
                return Err(format!(
                    "endpoints.alerts {}: the secret must be at least 32 bytes",
                    w.id
                ));
            }
            ready.push((w.clone(), secret.into_bytes()));
        }
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self { webhooks: ready, http })
    }

    /// Delivers what each webhook has not yet received; returns the alerts sent.
    pub async fn tick<S: DocumentStore, L: AppendLog>(&self, tower: &Tower<S, L>) -> usize {
        let mut sent = 0;
        for (w, secret) in &self.webhooks {
            match self.deliver(tower, w, secret).await {
                Ok(n) => sent += n,
                Err(e) => tracing::warn!(webhook = %w.id, error = %e, "risk alerts deferred"),
            }
        }
        sent
    }

    async fn deliver<S: DocumentStore, L: AppendLog>(
        &self,
        tower: &Tower<S, L>,
        w: &AlertWebhook,
        secret: &[u8],
    ) -> Result<usize, RecordError> {
        let doc = format!("endpoint-alerts/{}", w.id);
        let log = tower.records.journal().log();
        let head = log
            .head(NAMESPACE)
            .await
            .map_err(|_| RecordError::Journal)?
            .map_or(0, |r| r.sequence);
        let Some((revision, cursor)) = tower.records.status(&doc).await? else {
            // A new webhook starts at the head.
            tower
                .records
                .set_status(&doc, None, &json!({"after": head, "attempts": 0}))
                .await?;
            return Ok(0);
        };
        let (mut after, mut attempts) = (
            cursor["after"].as_u64().unwrap_or(head),
            cursor["attempts"].as_u64().unwrap_or(0),
        );
        let rows = log
            .range(NAMESPACE, after + 1, PAGE)
            .await
            .map_err(|_| RecordError::Journal)?;
        let mut sent = 0;
        for row in rows {
            if let Some(alert) = event(&row.body, w) {
                if let Err(e) = self.post(w, secret, &alert).await {
                    attempts += 1;
                    if attempts < u64::from(w.max_attempts) {
                        tracing::warn!(webhook = %w.id, sequence = row.sequence, attempts, error = %e, "risk alert not delivered; retrying");
                        break;
                    }
                    tracing::error!(webhook = %w.id, sequence = row.sequence, error = %e, "risk alert given up");
                } else {
                    sent += 1;
                }
            }
            after = row.sequence;
            attempts = 0;
        }
        if after != cursor["after"].as_u64().unwrap_or(head) || attempts != cursor["attempts"].as_u64().unwrap_or(0) {
            // Another replica that moved the cursor wins; this one's alerts were duplicates.
            match tower
                .records
                .set_status(&doc, Some(revision), &json!({"after": after, "attempts": attempts}))
                .await
            {
                Ok(()) | Err(RecordError::Conflict(_)) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(sent)
    }

    async fn post(&self, w: &AlertWebhook, secret: &[u8], alert: &Value) -> Result<(), String> {
        let body = serde_json::to_vec(alert).map_err(|e| e.to_string())?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let response = self
            .http
            .post(&w.url)
            .header("content-type", "application/cloudevents+json")
            .header("contextos-signature", signature(secret, now, &body))
            .body(body)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if response.status().is_success() {
            Ok(())
        } else {
            Err(format!("answered {}", response.status()))
        }
    }
}

/// Sends risk alerts every few seconds, when `[[endpoints.alerts]]` lists any.
pub fn spawn<S: DocumentStore + 'static, L: AppendLog + 'static>(tower: &Arc<Tower<S, L>>) -> Result<(), String> {
    if tower.config.endpoints.alerts.is_empty() {
        return Ok(());
    }
    let alerts = Alerts::new(&tower.config.endpoints.alerts, &|k| std::env::var(k).ok())?;
    let tower = tower.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(5));
        loop {
            tick.tick().await;
            alerts.tick(&tower).await;
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn webhook(min: &str) -> AlertWebhook {
        toml::from_str(&format!(
            "id = \"slack\"\nurl = \"https://relay.example\"\nsecret_env = \"S\"\nmin_severity = \"{min}\"\nlink_template = \"https://tower.example/tower/endpoints/findings/{{finding_id}}\""
        ))
        .unwrap()
    }

    fn entry(kind: &str, severity: &str) -> Value {
        json!({"kind": kind, "record_hash": "sha256:ab", "emitted_at": "2026-12-14T00:00:00Z",
            "payload": {"id": "ef_1", "severity": severity, "category": "secret_exposure", "title": "t", "hostname": "h"}})
    }

    #[test]
    fn findings_at_or_above_the_severity_become_alerts() {
        let w = webhook("high");
        let e = event(&entry("endpoint_finding_opened", "critical"), &w).unwrap();
        assert_eq!(e["type"], "io.contextos.endpoint_finding.opened");
        assert_eq!(e["data"]["link"], "https://tower.example/tower/endpoints/findings/ef_1");
        assert!(event(&entry("endpoint_finding_escalated", "high"), &w).is_some());
        assert!(event(&entry("endpoint_finding_opened", "medium"), &w).is_none());
        assert!(event(&entry("endpoint_finding_status", "critical"), &w).is_none());
        assert!(event(&entry("endpoint_enrolled", "critical"), &webhook("low")).is_none());
    }

    #[test]
    fn configuration_is_checked_and_requests_are_signed() {
        assert!(check(&[webhook("high")], false).is_ok());
        assert!(check(&[webhook("severe")], false).is_err());
        let mut plain = webhook("high");
        plain.url = "http://127.0.0.1:9".into();
        assert!(check(std::slice::from_ref(&plain), false).is_err());
        assert!(check(&[plain], true).is_ok());
        assert!(
            check(&[webhook("high"), webhook("low")], false).is_err(),
            "duplicate ids"
        );
        assert!(Alerts::new(&[webhook("high")], &|_| Some("short".into())).is_err());
        // The same construction contextosd's relay verifies.
        assert_eq!(
            signature(b"k", 1, b"{}"),
            format!(
                "t=1,v1={}",
                hex::encode(ring::hmac::sign(&ring::hmac::Key::new(ring::hmac::HMAC_SHA256, b"k"), b"1.{}").as_ref())
            )
        );
    }
}
