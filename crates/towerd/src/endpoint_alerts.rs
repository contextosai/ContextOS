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
//! so `examples/notify/relay.py` relays them to Slack or `PagerDuty`. With
//! `format = "slack"` Tower posts to a Slack incoming webhook itself (its URL, the
//! secret, read from `url_env`), and with `digest_minutes` it sends the alerts of
//! each window together (see [`crate::endpoint_alerts_format`]). Alerts grant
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
const KINDS: [&str; 6] = [
    "endpoint_finding_opened",
    "endpoint_finding_escalated",
    "endpoint_finding_reopened",
    "agent_finding_opened",
    "agent_finding_escalated",
    "agent_finding_reopened",
];
const MAX_WEBHOOKS: usize = 8;
/// Journal pages a digest reads in one go.
const DIGEST_PAGES: usize = 10;

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
const PAGE: usize = 200;

/// `[[endpoints.alerts]]`: where to send risk alerts.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertWebhook {
    /// Names the webhook's cursor and its log lines.
    pub id: String,
    /// HTTPS endpoint (HTTP on loopback in development); or `url_env`.
    #[serde(default)]
    pub url: Option<String>,
    /// Environment variable holding the URL, for one that is itself a secret (Slack's).
    #[serde(default)]
    pub url_env: Option<String>,
    /// Environment variable holding the signing secret (at least 32 bytes); needed by
    /// `cloudevents`.
    #[serde(default)]
    pub secret_env: Option<String>,
    /// `cloudevents` (default; signed) or `slack` (a Slack incoming webhook).
    #[serde(default = "default_format")]
    pub format: String,
    /// Send the alerts of each window of this many minutes together, not one by one.
    #[serde(default)]
    pub digest_minutes: Option<u32>,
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

fn default_format() -> String {
    "cloudevents".into()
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
        if w.url.is_some() == w.url_env.is_some() {
            return Err(format!("endpoints.alerts {}: set exactly one of url or url_env", w.id));
        }
        if let Some(url) = &w.url {
            check_url(&w.id, url, development)?;
        }
        match (w.format.as_str(), &w.secret_env) {
            ("cloudevents", None) => {
                return Err(format!("endpoints.alerts {}: cloudevents needs secret_env", w.id));
            }
            ("slack", Some(_)) => {
                return Err(format!(
                    "endpoints.alerts {}: Slack does not verify signatures; keep its URL secret in url_env instead of secret_env",
                    w.id
                ));
            }
            ("cloudevents" | "slack", _) => {}
            (other, _) => return Err(format!("endpoints.alerts {}: unknown format {other:?}", w.id)),
        }
        if w.digest_minutes.is_some_and(|m| m == 0 || m > 1440) {
            return Err(format!("endpoints.alerts {}: digest_minutes is 1 to 1440", w.id));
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

fn check_url(id: &str, url: &str, development: bool) -> Result<(), String> {
    let loopback = url.starts_with("http://127.0.0.1") || url.starts_with("http://localhost");
    if url.starts_with("https://") || (development && loopback) {
        Ok(())
    } else {
        Err(format!(
            "endpoints.alerts {id}: url must be https (http on loopback in development)"
        ))
    }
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
    let (family, change) = kind.rsplit_once("_finding_")?;
    Some(json!({
        "specversion": "1.0",
        "id": entry["record_hash"],
        "source": "contextos/tower",
        "type": format!("io.contextos.{family}_finding.{change}"),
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
    webhooks: Vec<Ready>,
    http: reqwest::Client,
}

impl std::fmt::Debug for Alerts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the secrets.
        let ids: Vec<&str> = self.webhooks.iter().map(|r| r.webhook.id.as_str()).collect();
        f.debug_struct("Alerts").field("webhooks", &ids).finish_non_exhaustive()
    }
}

/// A webhook with its URL and secret read.
struct Ready {
    webhook: AlertWebhook,
    url: String,
    secret: Option<Vec<u8>>,
}

impl Alerts {
    /// Reads each webhook's URL and secret through `env`; `development` allows HTTP on
    /// loopback, as [`check`] does.
    pub fn new(
        webhooks: &[AlertWebhook],
        env: &dyn Fn(&str) -> Option<String>,
        development: bool,
    ) -> Result<Self, String> {
        let mut ready = Vec::new();
        let read = |w: &AlertWebhook, var: &str| {
            env(var).ok_or_else(|| format!("endpoints.alerts {}: {var} is not set", w.id))
        };
        for w in webhooks {
            let url = match (&w.url, &w.url_env) {
                (Some(url), _) => url.clone(),
                (None, Some(var)) => {
                    let url = read(w, var)?;
                    check_url(&w.id, &url, development)?;
                    url
                }
                (None, None) => return Err(format!("endpoints.alerts {}: no url", w.id)),
            };
            let secret = match &w.secret_env {
                Some(var) => {
                    let secret = read(w, var)?;
                    if secret.len() < 32 {
                        return Err(format!(
                            "endpoints.alerts {}: the secret must be at least 32 bytes",
                            w.id
                        ));
                    }
                    Some(secret.into_bytes())
                }
                None => None,
            };
            ready.push(Ready {
                webhook: w.clone(),
                url,
                secret,
            });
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
        for ready in &self.webhooks {
            match self.deliver(tower, ready).await {
                Ok(n) => sent += n,
                Err(e) => tracing::warn!(webhook = %ready.webhook.id, error = %e, "risk alerts deferred"),
            }
        }
        sent
    }

    async fn deliver<S: DocumentStore, L: AppendLog>(
        &self,
        tower: &Tower<S, L>,
        ready: &Ready,
    ) -> Result<usize, RecordError> {
        let w = &ready.webhook;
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
        let now = unix_now();
        if let Some(minutes) = w.digest_minutes {
            let last_sent = cursor["last_sent"].as_u64().unwrap_or(0);
            if now < last_sent + u64::from(minutes) * 60 {
                return Ok(0);
            }
            // Everything since the cursor, a bounded number of pages at a time.
            let mut alerts = Vec::new();
            let mut last = after;
            for _ in 0..DIGEST_PAGES {
                let rows = log
                    .range(NAMESPACE, last + 1, PAGE)
                    .await
                    .map_err(|_| RecordError::Journal)?;
                let Some(end) = rows.last().map(|r| r.sequence) else {
                    break;
                };
                alerts.extend(rows.iter().filter_map(|r| event(&r.body, w)));
                last = end;
            }
            let mut sent = 0;
            let mut next = json!({"after": last, "attempts": 0, "last_sent": now});
            if !alerts.is_empty() {
                if let Err(e) = self.post(ready, &alerts, Some(minutes)).await {
                    attempts += 1;
                    if attempts < u64::from(w.max_attempts) {
                        tracing::warn!(webhook = %w.id, attempts, error = %e, "risk digest not delivered; retrying");
                        next = json!({"after": after, "attempts": attempts, "last_sent": last_sent});
                    } else {
                        tracing::error!(webhook = %w.id, alerts = alerts.len(), error = %e, "risk digest given up");
                    }
                } else {
                    sent = alerts.len();
                }
            }
            match tower.records.set_status(&doc, Some(revision), &next).await {
                Ok(()) | Err(RecordError::Conflict(_)) => {}
                Err(e) => return Err(e),
            }
            return Ok(sent);
        }
        let rows = log
            .range(NAMESPACE, after + 1, PAGE)
            .await
            .map_err(|_| RecordError::Journal)?;
        let mut sent = 0;
        for row in rows {
            if let Some(alert) = event(&row.body, w) {
                if let Err(e) = self.post(ready, std::slice::from_ref(&alert), None).await {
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

    async fn post(&self, ready: &Ready, alerts: &[Value], digest: Option<u32>) -> Result<(), String> {
        use crate::endpoint_alerts_format as format;
        let slack = ready.webhook.format == "slack";
        let message = match (slack, digest, alerts) {
            (true, None, [one]) => format::slack(one),
            (true, minutes, _) => format::slack_digest(alerts, minutes.unwrap_or(0)),
            (false, None, [one]) => one.clone(),
            (false, minutes, _) => format::cloudevents_digest(alerts, minutes.unwrap_or(0)),
        };
        let body = serde_json::to_vec(&message).map_err(|e| e.to_string())?;
        let mut request = self.http.post(&ready.url);
        if let Some(secret) = &ready.secret {
            request = request
                .header("content-type", "application/cloudevents+json")
                .header("contextos-signature", signature(secret, unix_now(), &body));
        } else {
            request = request.header("content-type", "application/json");
        }
        let response = request.body(body).send().await.map_err(|e| e.to_string())?;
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
    let alerts = Alerts::new(
        &tower.config.endpoints.alerts,
        &|k| std::env::var(k).ok(),
        tower.config.server.development,
    )?;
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
        plain.url = Some("http://127.0.0.1:9".into());
        assert!(check(std::slice::from_ref(&plain), false).is_err());
        assert!(check(&[plain], true).is_ok());
        assert!(
            check(&[webhook("high"), webhook("low")], false).is_err(),
            "duplicate ids"
        );
        assert!(Alerts::new(&[webhook("high")], &|_| Some("short".into()), false).is_err());
        // Slack: the URL from the environment, no signing secret; digests bounded.
        let slack: AlertWebhook =
            toml::from_str("id = \"s\"\nurl_env = \"SLACK_URL\"\nformat = \"slack\"\ndigest_minutes = 60").unwrap();
        assert!(check(std::slice::from_ref(&slack), false).is_ok());
        let mut signed = slack.clone();
        signed.secret_env = Some("S".into());
        assert!(check(&[signed], false).is_err());
        let mut both = slack.clone();
        both.url = Some("https://hooks.slack.example/x".into());
        assert!(check(&[both], false).is_err());
        let mut long = slack.clone();
        long.digest_minutes = Some(5000);
        assert!(check(&[long], false).is_err());
        assert!(
            Alerts::new(
                std::slice::from_ref(&slack),
                &|_| Some("http://plain.example".into()),
                false
            )
            .is_err()
        );
        assert!(Alerts::new(&[slack], &|_| Some("https://hooks.slack.example/T/B/x".into()), false).is_ok());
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
