//! Delivery of approval notices: a request's channels are told when it opens, again
//! each time a later tier is reached, and once it is decided.
//!
//! What each channel has been told of each request lives in one status document. A
//! tick finds what is due, claims it there under compare-and-swap (so replicas do not
//! send the same notice), sends it, and records the outcome: told, or retried with
//! backoff until [`MAX_ATTEMPTS`]. A claim that is never settled, because a replica
//! stopped while sending, lapses after a minute and the notice is sent again, so
//! delivery is at least once; CloudEvent ids repeat for receivers to drop duplicates.
//! Each notice delivered or given up is journaled (`approval_notified`,
//! `approval_notice_failed`), so who was told and when is evidence too.
//!
//! When Tower was down while several tiers were reached, one notice names every
//! person newly reached. A channel added later is told only of requests opened after
//! routes name it; a decision is announced only where the request was.

use std::sync::Arc;
use std::time::Duration;

use contextos_store::{AppendLog, DocumentStore};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::Tower;
use crate::approval_channels::Channels;
use crate::approval_messages::{self as messages, Event, Notice};
use crate::approval_service::{ApprovalServiceConfig, Tier, to_tell};
use crate::approval_store::{self as store, COLLECTION};
use crate::records::RecordError;

/// The status document holding what each channel has been told.
pub const STATE: &str = "approval-notifications";
/// Attempts per notice before it is given up.
pub const MAX_ATTEMPTS: u32 = 12;
const CLAIM_MICROS: i64 = 60_000_000;
const TICK: Duration = Duration::from_secs(5);

/// What one channel has been told of one request.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
struct Told {
    /// Tiers announced so far.
    #[serde(default)]
    tier: usize,
    #[serde(default)]
    decided: bool,
    #[serde(default)]
    attempts: u32,
    #[serde(default)]
    retry_after_us: i64,
    #[serde(default)]
    claimed_until_us: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    error: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Step {
    Reached { from: usize, to: usize },
    Decided,
}

#[derive(Debug, Clone)]
struct Work {
    id: String,
    channel: String,
    step: Step,
}

fn backoff_micros(attempts: u32) -> i64 {
    (5_000_000i64 << attempts.min(6)).min(300_000_000)
}

fn at(micros: i64) -> String {
    contextos_contract::validation::format_unix_micros(micros)
}

fn told(state: &Value, id: &str, channel: &str) -> Told {
    serde_json::from_value(state["requests"][id][channel].clone()).unwrap_or_default()
}

fn set_told(state: &mut Value, id: &str, channel: &str, t: &Told) {
    if !state["requests"].is_object() {
        state["requests"] = json!({});
    }
    let requests = state["requests"].as_object_mut().expect("object");
    let per = requests.entry(id.to_owned()).or_insert_with(|| json!({}));
    per[channel] = serde_json::to_value(t).unwrap_or(Value::Null);
}

/// Drops what was told of requests Tower no longer tracks.
fn prune(state: &mut Value, items: &Value) -> bool {
    let Some(requests) = state["requests"].as_object_mut() else {
        return false;
    };
    let before = requests.len();
    requests.retain(|id, _| items.get(id).is_some());
    requests.len() != before
}

/// What is due at `now_us`.
fn due(items: &Value, state: &Value, channels: &Channels, now_us: i64) -> Vec<Work> {
    let now = at(now_us);
    let mut work = Vec::new();
    for (id, entry) in items.as_object().into_iter().flatten() {
        for channel in entry["notify"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            let Some(ready) = channels.get(channel) else {
                continue;
            };
            let t = told(state, id, channel);
            if t.claimed_until_us > now_us || t.retry_after_us > now_us {
                continue;
            }
            let step = match entry["status"].as_str() {
                Some("open") => {
                    let open = entry["expires_at"].as_str().is_some_and(|e| {
                        contextos_contract::validation::compare_contract_times(e, &now)
                            == Some(std::cmp::Ordering::Greater)
                    });
                    let waited =
                        u64::try_from((now_us - entry["opened_us"].as_i64().unwrap_or(now_us)).max(0) / 60_000_000)
                            .unwrap_or(0);
                    let reached = entry["tier_minutes"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .take_while(|m| m.as_u64().is_some_and(|m| m <= waited))
                        .count();
                    (open && reached > t.tier).then_some(Step::Reached {
                        from: t.tier,
                        to: reached,
                    })
                }
                Some("approved" | "denied") => {
                    (t.tier > 0 && !t.decided && ready.channel.kind != "email").then_some(Step::Decided)
                }
                _ => None,
            };
            if let Some(step) = step {
                work.push(Work {
                    id: id.clone(),
                    channel: channel.to_owned(),
                    step,
                });
            }
        }
    }
    work
}

/// The notice of `event` on request `id`.
#[must_use]
pub fn notice(config: &ApprovalServiceConfig, id: &str, entry: &Value, event: Event) -> Notice {
    let field = |k: &str| entry[k].as_str().unwrap_or_default().to_owned();
    Notice {
        id: id.to_owned(),
        source: field("source"),
        capability: field("capability"),
        route: field("route"),
        requester: field("requester"),
        expires_at: field("expires_at"),
        link: format!(
            "{}/tower/approval-requests?request={id}",
            config.public_url.as_deref().unwrap_or_default()
        ),
        event,
    }
}

/// The decision on `entry` as a notice event.
#[must_use]
pub fn decided_event(entry: &Value) -> Event {
    let d = &entry["decision"];
    Event::Decided {
        decision: entry["status"].as_str().unwrap_or_default().to_owned(),
        approver: d["approver"].as_str().unwrap_or_default().to_owned(),
        on_behalf_of: d["on_behalf_of"].as_str().map(str::to_owned),
        reason: entry["reason"].as_str().unwrap_or_default().to_owned(),
        channel: entry["channel"].as_str().unwrap_or_default().to_owned(),
    }
}

/// Sends one notice; the number of people it went to.
async fn send<S: DocumentStore, L: AppendLog>(
    t: &Tower<S, L>,
    config: &ApprovalServiceConfig,
    channels: &Channels,
    entry: &Value,
    w: &Work,
    now_us: i64,
) -> Result<(Notice, usize), String> {
    let ready = channels.get(&w.channel).ok_or("the channel is no longer configured")?;
    let event = match w.step {
        Step::Reached { from, to } => {
            let request = store::request(t, &w.id)
                .await
                .map_err(|e| e.message().to_owned())?
                .ok_or("the request document is missing")?;
            let tiers: Vec<Tier> = serde_json::from_value(request["route"]["tiers"].clone()).unwrap_or_default();
            let requester = entry["requester"].as_str().unwrap_or_default();
            Event::Reached {
                tier: to,
                tiers: tiers.len(),
                people: to_tell(&tiers, from, to, &config.delegations, requester, &at(now_us)),
            }
        }
        Step::Decided => decided_event(entry),
    };
    let n = notice(config, &w.id, entry, event);
    let people = match &n.event {
        Event::Reached { people, .. } => people.len(),
        Event::Decided { .. } => 0,
    };
    match ready.channel.kind.as_str() {
        "slack" => {
            let body = messages::slack(&n, &config.people, ready.signing_secret.is_some());
            channels.post(ready, &body).await?;
        }
        "teams" => channels.post(ready, &messages::teams(&n)).await?,
        "webhook" => channels.post(ready, &messages::cloudevent(&n, &at(now_us))).await?,
        "email" => {
            let Event::Reached { people, .. } = &n.event else {
                return Ok((n, 0));
            };
            let to: Vec<String> = people
                .iter()
                .filter_map(|p| config.people.iter().find(|x| x.principal == *p))
                .filter_map(|p| p.email.clone())
                .collect();
            if to.is_empty() {
                tracing::warn!(request = %w.id, channel = %w.channel, "no approver reached has an e-mail address in [[approval_service.people]]");
                return Ok((n, 0));
            }
            let (subject, text) = messages::email(&n);
            channels.mail(ready, &to, &subject, &text).await?;
            return Ok((n, to.len()));
        }
        other => return Err(format!("unknown channel kind {other}")),
    }
    Ok((n, people))
}

/// Sends what is due at `now_us`; returns the notices delivered.
pub async fn tick<S: DocumentStore, L: AppendLog>(
    t: &Tower<S, L>,
    channels: &Channels,
    now_us: i64,
) -> Result<usize, RecordError> {
    let Some(config) = t.config.approval_service.as_ref() else {
        return Ok(0);
    };
    let items = t.records.load(COLLECTION).await?;
    let (revision, mut state) = match t.records.status(STATE).await? {
        Some((r, v)) => (Some(r), v),
        None => (None, json!({"requests": {}})),
    };
    let work = due(&items, &state, channels, now_us);
    let pruned = prune(&mut state, &items);
    if work.is_empty() {
        if pruned {
            // Losing this race only leaves pruning to the next tick.
            let _ = t.records.set_status(STATE, revision, &state).await;
        }
        return Ok(0);
    }
    for w in &work {
        let mut claimed = told(&state, &w.id, &w.channel);
        claimed.claimed_until_us = now_us + CLAIM_MICROS;
        set_told(&mut state, &w.id, &w.channel, &claimed);
    }
    match t.records.set_status(STATE, revision, &state).await {
        Ok(()) => {}
        // Another replica claimed first; it sends.
        Err(RecordError::Conflict(_)) => return Ok(0),
        Err(e) => return Err(e),
    }
    let mut outcomes = Vec::with_capacity(work.len());
    for w in work {
        let sent = send(t, config, channels, &items[&w.id], &w, now_us).await;
        outcomes.push((w, sent));
    }
    let mut journal = Vec::new();
    for _ in 0..8 {
        let (revision, mut state) = match t.records.status(STATE).await? {
            Some((r, v)) => (Some(r), v),
            None => (None, json!({"requests": {}})),
        };
        journal.clear();
        for (w, sent) in &outcomes {
            let mut t = told(&state, &w.id, &w.channel);
            t.claimed_until_us = 0;
            let done = |t: &mut Told| match w.step {
                Step::Reached { to, .. } => t.tier = to,
                Step::Decided => t.decided = true,
            };
            let base = json!({"id": w.id, "channel": w.channel, "tier": match w.step {
                Step::Reached { to, .. } => json!(to), Step::Decided => Value::Null }});
            match sent {
                Ok((n, people)) => {
                    done(&mut t);
                    t.attempts = 0;
                    t.error.clear();
                    let mut p = base;
                    p["notice"] = json!(n.kind());
                    p["people"] = json!(people);
                    journal.push(("approval_notified", p));
                }
                Err(error) => {
                    t.attempts += 1;
                    t.error.clone_from(error);
                    if t.attempts >= MAX_ATTEMPTS {
                        tracing::error!(request = %w.id, channel = %w.channel, %error, "approval notice given up");
                        done(&mut t);
                        t.attempts = 0;
                        let mut p = base;
                        p["error"] = json!(error);
                        journal.push(("approval_notice_failed", p));
                    } else {
                        tracing::warn!(request = %w.id, channel = %w.channel, attempts = t.attempts, %error, "approval notice not delivered; retrying");
                        t.retry_after_us = now_us + backoff_micros(t.attempts);
                    }
                }
            }
            set_told(&mut state, &w.id, &w.channel, &t);
        }
        match t.records.set_status(STATE, revision, &state).await {
            Ok(()) => break,
            Err(RecordError::Conflict(_)) => {}
            Err(e) => return Err(e),
        }
    }
    let delivered = journal.iter().filter(|(k, _)| *k == "approval_notified").count();
    for (kind, payload) in journal {
        if let Err(e) = t.records.note(kind, payload, &at(now_us)).await {
            tracing::warn!(error = %e, "approval notice not journaled");
        }
    }
    Ok(delivered)
}

/// Sends approval notices in the background, when channels are configured.
pub fn spawn<S: DocumentStore + 'static, L: AppendLog + 'static>(tower: &Arc<Tower<S, L>>) {
    let Some(channels) = tower.approval_channels.clone() else {
        return;
    };
    let tower = tower.clone();
    tokio::spawn(async move {
        let mut tick_every = tokio::time::interval(TICK);
        loop {
            tick_every.tick().await;
            if let Err(error) = tick(&tower, &channels, store::now_micros()).await {
                tracing::warn!(%error, "approval notices deferred");
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_to_five_minutes_and_state_prunes() {
        assert_eq!(backoff_micros(1), 10_000_000);
        assert_eq!(backoff_micros(20), 300_000_000);
        let mut state = json!({"requests": {"apr_a": {}, "apr_b": {}}});
        assert!(prune(&mut state, &json!({"apr_a": {}})));
        assert_eq!(state, json!({"requests": {"apr_a": {}}}));
        assert!(!prune(&mut state, &json!({"apr_a": {}})));
    }
}
