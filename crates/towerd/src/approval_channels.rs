//! Where people hear of approval requests: Slack, Microsoft Teams, e-mail and signed
//! webhooks (`[[approval_service.channels]]`), and who a Slack user or a mailbox is
//! (`[[approval_service.people]]`).
//!
//! ```toml
//! [approval_service]
//! public_url = "https://tower.acme.example"   # links in every message
//!
//! [[approval_service.people]]
//! principal = "ana@acme.example"
//! email = "ana@acme.example"
//! slack_user = "U0123ABCD"
//!
//! [[approval_service.channels]]
//! id = "finance-slack"
//! kind = "slack"                     # an incoming webhook of a Slack app
//! url_env = "FINANCE_SLACK_WEBHOOK"
//! signing_secret_env = "SLACK_SIGNING_SECRET"   # Approve and Deny buttons
//! team_id = "T0123ABCD"
//!
//! [[approval_service.channels]]
//! id = "finance-teams"
//! kind = "teams"                     # a Teams Workflows webhook
//! url_env = "FINANCE_TEAMS_WEBHOOK"
//!
//! [[approval_service.channels]]
//! id = "approver-mail"
//! kind = "email"                     # to each approver reached, by `people`
//! smtp_host = "smtp.acme.example"
//! from = "Tower <tower@acme.example>"
//! username_env = "SMTP_USER"
//! password_env = "SMTP_PASSWORD"
//!
//! [[approval_service.channels]]
//! id = "itsm"
//! kind = "webhook"                   # CloudEvents, signed like risk alerts
//! url = "https://itsm.acme.example/hooks/contextos"
//! secret_env = "ITSM_HOOK_SECRET"
//! ```
//!
//! A route names the channels it notifies (`notify = ["finance-slack"]`).
//!
//! - **Slack.** People decide with the message's buttons. Slack signs each click; Tower
//!   checks the signature, its age and the workspace, maps the Slack user to a person,
//!   and decides as on the Approve page, by the same rules. A Slack user who is not in
//!   `people` decides nothing.
//! - **Teams and e-mail.** Messages link to the request in Tower, where people sign in
//!   to decide. No link decides by itself: anyone a message is forwarded to would hold it.
//! - Messages carry what is asked and by whom, never the action's arguments.

use std::time::Duration;

use lettre::message::Mailbox;
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use serde::Deserialize;
use serde_json::Value;

use crate::approval_service::ApprovalServiceConfig;

const KINDS: [&str; 4] = ["slack", "teams", "email", "webhook"];
const MAX_CHANNELS: usize = 16;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Person {
    /// The Tower principal id routes name.
    pub principal: String,
    #[serde(default)]
    pub email: Option<String>,
    /// Slack member id (`U…` or `W…`).
    #[serde(default)]
    pub slack_user: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Channel {
    pub id: String,
    /// `slack`, `teams`, `email` or `webhook`.
    pub kind: String,
    /// The webhook URL (webhook only; Slack and Teams URLs are secrets: `url_env`).
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub url_env: Option<String>,
    /// Webhook: the HMAC signing secret (at least 32 bytes).
    #[serde(default)]
    pub secret_env: Option<String>,
    /// Slack: the app's signing secret, which turns on the Approve and Deny buttons.
    #[serde(default)]
    pub signing_secret_env: Option<String>,
    /// Slack: the workspace whose clicks are accepted.
    #[serde(default)]
    pub team_id: Option<String>,
    /// E-mail: the SMTP relay.
    #[serde(default)]
    pub smtp_host: Option<String>,
    #[serde(default)]
    pub smtp_port: Option<u16>,
    /// `starttls` (default), `tls`, or `none` (development, on loopback only).
    #[serde(default)]
    pub tls: Option<String>,
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub username_env: Option<String>,
    #[serde(default)]
    pub password_env: Option<String>,
}

fn loopback(host_or_url: &str) -> bool {
    let rest = host_or_url.strip_prefix("http://").unwrap_or(host_or_url);
    rest == "localhost" || rest == "127.0.0.1" || rest.starts_with("127.0.0.1:") || rest.starts_with("localhost:")
}

/// HTTPS, or HTTP on loopback in development.
pub fn url_ok(url: &str, development: bool) -> bool {
    url.starts_with("https://") || (development && url.starts_with("http://") && loopback(url))
}

fn id_ok(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.chars().all(|c| c.is_ascii_alphanumeric() || "-_".contains(c))
}

/// Checks channels, people and the routes' `notify` lists.
pub fn check(config: &ApprovalServiceConfig, development: bool) -> Result<(), String> {
    let fail = |m: String| Err(format!("[approval_service] {m}"));
    if config.channels.len() > MAX_CHANNELS {
        return fail(format!("at most {MAX_CHANNELS} channels"));
    }
    let mut ids = std::collections::BTreeSet::new();
    for c in &config.channels {
        if !id_ok(&c.id) || !ids.insert(c.id.as_str()) {
            return fail(format!(
                "channel ids must be unique letters, digits, '-' or '_': {:?}",
                c.id
            ));
        }
        check_channel(c, development).map_err(|m| format!("[approval_service] channel {}: {m}", c.id))?;
    }
    for r in &config.routes {
        if let Some(unknown) = r.notify.iter().find(|n| !ids.contains(n.as_str())) {
            return fail(format!("route {} notifies the unknown channel {unknown:?}", r.id));
        }
    }
    if !config.channels.is_empty() {
        match &config.public_url {
            Some(url) if url_ok(url, development) && !url.ends_with('/') => {}
            _ => return fail("channels need public_url, Tower's https address without a trailing '/'".into()),
        }
    }
    let mut principals = std::collections::BTreeSet::new();
    let mut slack_users = std::collections::BTreeSet::new();
    for p in &config.people {
        if p.principal.trim().is_empty() || !principals.insert(p.principal.as_str()) {
            return fail(format!("people: each principal once: {:?}", p.principal));
        }
        if p.email.as_deref().is_some_and(|e| e.parse::<Mailbox>().is_err()) {
            return fail(format!("people {}: email is not an address", p.principal));
        }
        if let Some(u) = &p.slack_user {
            let well_formed =
                u.len() <= 32 && u.len() > 1 && u.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit());
            if !well_formed || !slack_users.insert(u.as_str()) {
                return fail(format!(
                    "people {}: slack_user must be one person's member id",
                    p.principal
                ));
            }
        }
    }
    Ok(())
}

fn check_channel(c: &Channel, development: bool) -> Result<(), String> {
    let only = |allowed: &[&str]| {
        let set = [
            ("url", c.url.is_some()),
            ("url_env", c.url_env.is_some()),
            ("secret_env", c.secret_env.is_some()),
            ("signing_secret_env", c.signing_secret_env.is_some()),
            ("team_id", c.team_id.is_some()),
            ("smtp_host", c.smtp_host.is_some()),
            ("smtp_port", c.smtp_port.is_some()),
            ("tls", c.tls.is_some()),
            ("from", c.from.is_some()),
            ("username_env", c.username_env.is_some()),
            ("password_env", c.password_env.is_some()),
        ];
        match set.iter().find(|(k, on)| *on && !allowed.contains(k)) {
            Some((k, _)) => Err(format!("{k} does not apply to a {} channel", c.kind)),
            None => Ok(()),
        }
    };
    match c.kind.as_str() {
        "slack" => {
            only(&["url_env", "signing_secret_env", "team_id"])?;
            if c.url_env.is_none() {
                return Err("needs url_env: a Slack webhook URL is a secret".into());
            }
            if c.signing_secret_env.is_some() != c.team_id.is_some() {
                return Err("buttons need both signing_secret_env and team_id".into());
            }
        }
        "teams" => {
            only(&["url_env"])?;
            if c.url_env.is_none() {
                return Err("needs url_env: a Teams webhook URL is a secret".into());
            }
        }
        "webhook" => {
            only(&["url", "url_env", "secret_env"])?;
            if c.url.is_some() == c.url_env.is_some() || c.secret_env.is_none() {
                return Err("needs one of url or url_env, and secret_env".into());
            }
            if c.url.as_deref().is_some_and(|u| !url_ok(u, development)) {
                return Err("url must be https (http on loopback in development)".into());
            }
        }
        "email" => {
            only(&["smtp_host", "smtp_port", "tls", "from", "username_env", "password_env"])?;
            let (Some(host), Some(from)) = (&c.smtp_host, &c.from) else {
                return Err("needs smtp_host and from".into());
            };
            if from.parse::<Mailbox>().is_err() {
                return Err("from is not an address".into());
            }
            match c.tls.as_deref().unwrap_or("starttls") {
                "starttls" | "tls" => {}
                "none" if development && loopback(host) => {}
                "none" => return Err("tls = \"none\" only in development, to a loopback relay".into()),
                other => return Err(format!("unknown tls {other:?}")),
            }
            if c.username_env.is_some() != c.password_env.is_some() {
                return Err("set both username_env and password_env, or neither".into());
            }
        }
        other => return Err(format!("unknown kind {other:?}; one of {}", KINDS.join(", "))),
    }
    Ok(())
}

/// One channel with its secrets read.
pub struct Ready {
    pub channel: Channel,
    url: Option<String>,
    secret: Option<Vec<u8>>,
    /// Slack: the signing secret for clicks.
    pub signing_secret: Option<Vec<u8>>,
    mailer: Option<(AsyncSmtpTransport<Tokio1Executor>, Mailbox)>,
}

impl std::fmt::Debug for Ready {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the URL or the secrets.
        f.debug_struct("Ready")
            .field("channel", &self.channel.id)
            .finish_non_exhaustive()
    }
}

/// The configured channels, ready to send.
pub struct Channels {
    pub ready: Vec<Ready>,
    http: reqwest::Client,
    pub development: bool,
}

impl std::fmt::Debug for Channels {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the secrets.
        let ids: Vec<&str> = self.ready.iter().map(|r| r.channel.id.as_str()).collect();
        f.debug_struct("Channels")
            .field("channels", &ids)
            .finish_non_exhaustive()
    }
}

impl Channels {
    /// Reads each channel's URL and secrets through `env`.
    pub fn new(
        config: &ApprovalServiceConfig,
        env: &dyn Fn(&str) -> Option<String>,
        development: bool,
    ) -> Result<Self, String> {
        let mut ready = Vec::new();
        for c in &config.channels {
            let read = |var: &str| env(var).ok_or_else(|| format!("approval channel {}: {var} is not set", c.id));
            let url = match (&c.url, &c.url_env) {
                (Some(url), _) => Some(url.clone()),
                (None, Some(var)) => {
                    let url = read(var)?;
                    if !url_ok(&url, development) {
                        return Err(format!("approval channel {}: {var} must hold an https URL", c.id));
                    }
                    Some(url)
                }
                (None, None) => None,
            };
            let secret = |var: &Option<String>| -> Result<Option<Vec<u8>>, String> {
                let Some(var) = var else { return Ok(None) };
                let s = read(var)?;
                if s.len() < 16 {
                    return Err(format!("approval channel {}: {var} is too short to be a secret", c.id));
                }
                Ok(Some(s.into_bytes()))
            };
            let webhook_secret = secret(&c.secret_env)?;
            if webhook_secret.as_ref().is_some_and(|s| s.len() < 32) {
                return Err(format!(
                    "approval channel {}: the webhook secret must be at least 32 bytes",
                    c.id
                ));
            }
            let mailer = if c.kind == "email" {
                let credentials = match (&c.username_env, &c.password_env) {
                    (Some(u), Some(p)) => Some(Credentials::new(read(u)?, read(p)?)),
                    _ => None,
                };
                Some(mailer(c, credentials)?)
            } else {
                None
            };
            ready.push(Ready {
                channel: c.clone(),
                url,
                secret: webhook_secret,
                signing_secret: secret(&c.signing_secret_env)?,
                mailer,
            });
        }
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self {
            ready,
            http,
            development,
        })
    }

    pub fn get(&self, id: &str) -> Option<&Ready> {
        self.ready.iter().find(|r| r.channel.id == id)
    }

    /// Posts `body` as JSON to the channel's URL; a webhook's is signed.
    pub async fn post(&self, ready: &Ready, body: &Value) -> Result<(), String> {
        let url = ready.url.as_deref().ok_or("the channel has no URL")?;
        self.post_to(url, body, ready.secret.as_deref()).await
    }

    /// Posts `body` to `url`, signed with `secret` when given.
    pub async fn post_to(&self, url: &str, body: &Value, secret: Option<&[u8]>) -> Result<(), String> {
        let bytes = serde_json::to_vec(body).map_err(|e| e.to_string())?;
        let mut request = self.http.post(url);
        if let Some(secret) = secret {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            request = request.header("content-type", "application/cloudevents+json").header(
                "contextos-signature",
                crate::endpoint_alerts::signature(secret, now, &bytes),
            );
        } else {
            request = request.header("content-type", "application/json");
        }
        let response = request.body(bytes).send().await.map_err(|e| e.to_string())?;
        if response.status().is_success() {
            Ok(())
        } else {
            Err(format!("answered {}", response.status()))
        }
    }

    /// Sends one plain-text e-mail to `to`.
    pub async fn mail(&self, ready: &Ready, to: &[String], subject: &str, text: &str) -> Result<(), String> {
        let (transport, from) = ready.mailer.as_ref().ok_or("the channel is not e-mail")?;
        let mut message = Message::builder().from(from.clone()).subject(subject);
        for address in to {
            message = message.to(address.parse::<Mailbox>().map_err(|e| e.to_string())?);
        }
        let message = message
            .header(lettre::message::header::ContentType::TEXT_PLAIN)
            .body(text.to_owned())
            .map_err(|e| e.to_string())?;
        transport.send(message).await.map(|_| ()).map_err(|e| e.to_string())
    }
}

fn mailer(
    c: &Channel,
    credentials: Option<Credentials>,
) -> Result<(AsyncSmtpTransport<Tokio1Executor>, Mailbox), String> {
    let host = c.smtp_host.as_deref().unwrap_or_default();
    let fail = |e: lettre::transport::smtp::Error| format!("approval channel {}: {e}", c.id);
    let mut builder = match c.tls.as_deref().unwrap_or("starttls") {
        "tls" => AsyncSmtpTransport::<Tokio1Executor>::relay(host).map_err(fail)?,
        "none" => AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(host),
        _ => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(host).map_err(fail)?,
    };
    if let Some(port) = c.smtp_port {
        builder = builder.port(port);
    }
    if let Some(credentials) = credentials {
        builder = builder.credentials(credentials);
    }
    let from = c
        .from
        .as_deref()
        .unwrap_or_default()
        .parse::<Mailbox>()
        .map_err(|e| format!("approval channel {}: {e}", c.id))?;
    Ok((builder.timeout(Some(Duration::from_secs(10))).build(), from))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(extra: &str) -> ApprovalServiceConfig {
        toml::from_str(&format!(
            r#"
            trust_domain = "acme.example"
            observer = "svc"
            trusted_observers = [{{ principal_id = "svc", trust_domain = "acme.example" }}]
            gateways = []
            public_url = "https://tower.acme.example"
            [[routes]]
            id = "r"
            role = "lead"
            notify = ["c"]
            tiers = [{{ approvers = ["ana"] }}]
            {extra}
            "#
        ))
        .unwrap()
    }

    #[test]
    fn channels_are_checked() {
        let ok = |extra: &str, dev: bool| check(&config(extra), dev);
        assert!(ok("[[channels]]\nid = \"c\"\nkind = \"slack\"\nurl_env = \"U\"", false).is_ok());
        let refused = [
            (
                "[[channels]]\nid = \"c\"\nkind = \"slack\"\nurl = \"https://hooks.slack.com/x\"",
                "url does not apply",
            ),
            (
                "[[channels]]\nid = \"c\"\nkind = \"slack\"\nurl_env = \"U\"\nteam_id = \"T\"",
                "both",
            ),
            (
                "[[channels]]\nid = \"c\"\nkind = \"teams\"\nurl_env = \"U\"\nsecret_env = \"S\"",
                "does not apply",
            ),
            (
                "[[channels]]\nid = \"c\"\nkind = \"webhook\"\nurl = \"http://hooks.example\"\nsecret_env = \"S\"",
                "https",
            ),
            (
                "[[channels]]\nid = \"c\"\nkind = \"email\"\nsmtp_host = \"127.0.0.1\"\nfrom = \"t@x.example\"\ntls = \"none\"",
                "development",
            ),
            (
                "[[channels]]\nid = \"c\"\nkind = \"email\"\nsmtp_host = \"smtp\"\nfrom = \"not an address\"",
                "address",
            ),
            ("[[channels]]\nid = \"c\"\nkind = \"pager\"", "unknown kind"),
            (
                "[[channels]]\nid = \"d\"\nkind = \"teams\"\nurl_env = \"U\"",
                "unknown channel",
            ),
            (
                "[[channels]]\nid = \"c\"\nkind = \"teams\"\nurl_env = \"U\"\n[[people]]\nprincipal = \"a\"\nslack_user = \"u1\"\n[[people]]\nprincipal = \"b\"",
                "member id",
            ),
        ];
        for (extra, why) in refused {
            let e = ok(extra, false).unwrap_err();
            assert!(e.contains(why), "{extra}: {e}");
        }
        assert!(ok("[[channels]]\nid = \"c\"\nkind = \"email\"\nsmtp_host = \"127.0.0.1\"\nfrom = \"t@x.example\"\ntls = \"none\"", true).is_ok());
        let mut no_url = config("[[channels]]\nid = \"c\"\nkind = \"teams\"\nurl_env = \"U\"");
        no_url.public_url = None;
        assert!(check(&no_url, false).unwrap_err().contains("public_url"));
        // Secrets are read at startup; a missing one fails it.
        let slack = config("[[channels]]\nid = \"c\"\nkind = \"slack\"\nurl_env = \"U\"");
        assert!(Channels::new(&slack, &|_| None, false).is_err());
        assert!(Channels::new(&slack, &|_| Some("http://plain.example".into()), false).is_err());
        assert!(
            Channels::new(
                &slack,
                &|_| Some("https://hooks.slack.com/services/T/B/x".into()),
                false
            )
            .is_ok()
        );
    }
}
