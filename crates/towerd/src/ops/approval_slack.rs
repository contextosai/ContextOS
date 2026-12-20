//! Decisions from Slack: `POST /approval-channels/slack/{channel}` is the Request URL
//! of the Slack app behind a `slack` channel with buttons.
//!
//! Tower accepts a click only when Slack signed it with the channel's signing secret
//! (`X-Slack-Signature`, HMAC-SHA256 of `v0:{timestamp}:{body}`), at most five minutes
//! ago, from the channel's workspace, for a request that channel was told of. The
//! Slack user must be one of `[[approval_service.people]]`; Tower then decides as that
//! person, by the same rules as the Approve page. The outcome replaces the message for
//! the person who clicked, or tells only them why nothing was decided.

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use contextos_store::{AppendLog, DocumentStore};
use serde_json::{Value, json};

use crate::api::{ApiError, Shared};
use crate::approval_channels::{Ready, url_ok};
use crate::approval_messages as messages;
use crate::approval_notify::{decided_event, notice};
use crate::approval_store::{self as store, COLLECTION};

/// How old a signed click may be.
const MAX_AGE_SECS: u64 = 300;

pub fn routes<S, L>() -> Router<Shared<S, L>>
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    Router::new().route("/approval-channels/slack/{channel}", post(click::<S, L>))
}

fn refused(status: StatusCode, message: &str) -> ApiError {
    ApiError::new(status, "refused", message)
}

/// Checks Slack's signature of `body`.
pub fn verify(secret: &[u8], headers: &HeaderMap, body: &[u8], now_secs: u64) -> bool {
    let header = |k: &str| headers.get(k).and_then(|v| v.to_str().ok()).unwrap_or_default();
    let timestamp = header("x-slack-request-timestamp");
    let Ok(sent) = timestamp.parse::<u64>() else {
        return false;
    };
    if sent.abs_diff(now_secs) > MAX_AGE_SECS {
        return false;
    }
    let Some(Ok(tag)) = header("x-slack-signature").strip_prefix("v0=").map(hex::decode) else {
        return false;
    };
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret);
    let mut signed = format!("v0:{timestamp}:").into_bytes();
    signed.extend_from_slice(body);
    ring::hmac::verify(&key, &signed, &tag).is_ok()
}

/// The value of `key` in a form-encoded body.
fn form_value(body: &[u8], key: &str) -> Option<String> {
    let text = std::str::from_utf8(body).ok()?;
    let raw = text
        .split('&')
        .find_map(|pair| pair.strip_prefix(key)?.strip_prefix('='))?;
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' => {
                let hex = std::str::from_utf8(bytes.get(i + 1..i + 3)?).ok()?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                i += 2;
            }
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8(out).ok()
}

/// Where Slack takes the reply: its hooks host (or loopback in development).
fn reply_url_ok(url: &str, development: bool) -> bool {
    url.starts_with("https://hooks.slack.com/") || (development && url_ok(url, true) && url.starts_with("http://"))
}

async fn click<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    Path(channel): Path<String>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Result<StatusCode, ApiError> {
    let not_here = || refused(StatusCode::NOT_FOUND, "No Slack channel with buttons by that id.");
    let (Some(config), Some(channels)) = (t.config.approval_service.as_ref(), t.approval_channels.clone()) else {
        return Err(not_here());
    };
    let ready: &Ready = channels
        .get(&channel)
        .filter(|r| r.channel.kind == "slack")
        .ok_or_else(not_here)?;
    let secret = ready.signing_secret.as_deref().ok_or_else(not_here)?;
    let now_secs = u64::try_from(store::now_micros() / 1_000_000).unwrap_or(0);
    if !verify(secret, &headers, &bytes, now_secs) {
        return Err(refused(StatusCode::UNAUTHORIZED, "Slack's signature does not verify."));
    }
    let payload: Value = form_value(&bytes, "payload")
        .and_then(|p| serde_json::from_str(&p).ok())
        .ok_or_else(|| ApiError::bad("a Slack interaction payload is required"))?;
    if payload["type"] != "block_actions" {
        return Ok(StatusCode::OK);
    }
    if payload["team"]["id"].as_str() != ready.channel.team_id.as_deref() {
        return Err(refused(
            StatusCode::FORBIDDEN,
            "The click came from another Slack workspace.",
        ));
    }
    let action = &payload["actions"][0];
    let decision = match action["action_id"].as_str() {
        Some("approve") => "approved",
        Some("deny") => "denied",
        // "Open in Tower" only opens a link.
        _ => return Ok(StatusCode::OK),
    };
    let id = action["value"].as_str().unwrap_or_default().to_owned();
    let slack_user = payload["user"]["id"].as_str().unwrap_or_default();
    let person = config
        .people
        .iter()
        .find(|p| p.slack_user.as_deref() == Some(slack_user));
    let items = t.records.load(COLLECTION).await?;
    let entry = items.get(&id).cloned().unwrap_or(Value::Null);
    let told_here = entry["notify"]
        .as_array()
        .is_some_and(|n| n.iter().any(|c| c == channel.as_str()));
    let outcome = match person {
        _ if !told_here => Err("This request was not sent to this channel.".to_owned()),
        None => Err("Your Slack account is not linked to a Tower approver. Decide in Tower instead.".to_owned()),
        Some(p) => {
            let reason = if decision == "approved" {
                "Approved in Slack"
            } else {
                "Denied in Slack"
            };
            store::decide_as(&t, config, &id, &p.principal, decision, reason, "slack")
                .await
                .map_err(|e| e.message().to_owned())
        }
    };
    let reply = match &outcome {
        Ok(entry) => {
            let n = notice(config, &id, entry, decided_event(entry));
            let mut m = messages::slack(&n, &config.people, false);
            m["replace_original"] = json!(true);
            m
        }
        Err(why) => json!({"response_type": "ephemeral", "replace_original": false,
            "text": format!("Nothing was decided: {why}")}),
    };
    match payload["response_url"].as_str() {
        Some(url) if reply_url_ok(url, channels.development) => {
            let url = url.to_owned();
            // Slack wants an answer within three seconds; the reply follows.
            tokio::spawn(async move {
                if let Err(error) = channels.post_to(&url, &reply, None).await {
                    tracing::warn!(%error, "could not reply to Slack");
                }
            });
        }
        _ => tracing::warn!(channel = %channel, "Slack click without a Slack response_url"),
    }
    if let Err(why) = outcome {
        tracing::info!(request = %id, slack_user, %why, "Slack click decided nothing");
    }
    Ok(StatusCode::OK)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forms_decode_and_signatures_bind_time_and_body() {
        assert_eq!(
            form_value(b"a=1&payload=%7B%22x%22%3A+1%7D", "payload").as_deref(),
            Some("{\"x\": 1}")
        );
        assert_eq!(form_value(b"payloadx=1", "payload"), None);
        let sign = |ts: u64, body: &[u8]| {
            let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, b"secret-of-sixteen-bytes");
            let mut m = format!("v0:{ts}:").into_bytes();
            m.extend_from_slice(body);
            let mut h = HeaderMap::new();
            h.insert("x-slack-request-timestamp", ts.to_string().parse().unwrap());
            h.insert(
                "x-slack-signature",
                format!("v0={}", hex::encode(ring::hmac::sign(&key, &m).as_ref()))
                    .parse()
                    .unwrap(),
            );
            h
        };
        let s = b"secret-of-sixteen-bytes";
        assert!(verify(s, &sign(1000, b"body"), b"body", 1100));
        assert!(!verify(s, &sign(1000, b"body"), b"other", 1100));
        assert!(!verify(s, &sign(1000, b"body"), b"body", 1400), "too old");
        assert!(!verify(b"another-secret-entirely", &sign(1000, b"body"), b"body", 1000));
        assert!(reply_url_ok("https://hooks.slack.com/actions/T/1/x", false));
        assert!(!reply_url_ok("https://evil.example/x", false));
        assert!(!reply_url_ok("http://127.0.0.1:9/x", false));
        assert!(reply_url_ok("http://127.0.0.1:9/x", true));
    }
}
