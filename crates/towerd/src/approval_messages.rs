//! How approval notices read on each channel: Slack blocks with Approve and Deny
//! buttons, a Teams adaptive card, a plain-text e-mail and a CloudEvent.
//!
//! A notice says what is asked (capability, runtime, requester), who may decide and
//! until when, and links to the request in Tower. It never carries the action's
//! arguments: a channel reaches more people than may see them.

use std::fmt::Write as _;

use serde_json::{Value, json};

use crate::approval_channels::Person;

/// What happened to a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// Tiers up to `tier` (1-based, of `tiers`) may decide; `people` were newly reached.
    Reached {
        tier: usize,
        tiers: usize,
        people: Vec<String>,
    },
    Decided {
        decision: String,
        approver: String,
        on_behalf_of: Option<String>,
        reason: String,
        channel: String,
    },
}

/// One request's notice.
#[derive(Debug, Clone)]
pub struct Notice {
    pub id: String,
    pub source: String,
    pub capability: String,
    pub route: String,
    pub requester: String,
    pub expires_at: String,
    pub link: String,
    pub event: Event,
}

impl Notice {
    /// `requested`, `escalated` or `decided`.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match &self.event {
            Event::Reached { tier: 1, .. } => "requested",
            Event::Reached { .. } => "escalated",
            Event::Decided { .. } => "decided",
        }
    }

    fn headline(&self) -> String {
        match &self.event {
            Event::Reached { tier: 1, .. } => "Approval needed".into(),
            Event::Reached { tier, tiers, .. } => format!("Escalated to tier {tier} of {tiers}"),
            Event::Decided { decision, .. } => capitalized(decision),
        }
    }

    /// Who decided, as `name` shows a principal and `text` escapes free text.
    fn decided_line(&self, name: &dyn Fn(&str) -> String, text: &dyn Fn(&str) -> String) -> Option<String> {
        let Event::Decided {
            approver,
            on_behalf_of,
            reason,
            channel,
            ..
        } = &self.event
        else {
            return None;
        };
        let mut s = format!("by {}", name(approver));
        if let Some(whom) = on_behalf_of {
            let _ = write!(s, " for {}", name(whom));
        }
        let via = if channel == "tower" {
            "Tower".to_owned()
        } else {
            text(channel)
        };
        let _ = write!(s, " in {via}");
        if !reason.is_empty() {
            let _ = write!(s, ": {}", text(reason));
        }
        Some(s)
    }
}

fn capitalized(s: &str) -> String {
    let mut c = s.chars();
    c.next()
        .map_or_else(String::new, |f| f.to_uppercase().chain(c).collect())
}

/// Slack's mrkdwn escapes.
fn escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// A Slack message; with `buttons`, people decide from it.
#[must_use]
pub fn slack(n: &Notice, people: &[Person], buttons: bool) -> Value {
    let name = |principal: &str| {
        people
            .iter()
            .find(|p| p.principal == principal)
            .and_then(|p| p.slack_user.as_deref())
            .map_or_else(|| escape(principal), |u| format!("<@{u}>"))
    };
    let mut text = format!(
        "*{}*: `{}` on `{}`, requested by {}",
        n.headline(),
        escape(&n.capability),
        escape(&n.source),
        name(&n.requester)
    );
    if let Some(line) = n.decided_line(&name, &escape) {
        let _ = write!(text, "\n{line}");
    }
    let mut blocks = vec![json!({"type": "section", "text": {"type": "mrkdwn", "text": text}})];
    if let Event::Reached { people: reached, .. } = &n.event {
        let who: Vec<String> = reached.iter().map(|p| name(p)).collect();
        blocks.push(
            json!({"type": "context", "elements": [{"type": "mrkdwn", "text": format!(
            "Who may decide now: {} · until {} · {}",
            if who.is_empty() { "the approvers already asked".into() } else { who.join(", ") },
            escape(&n.expires_at), escape(&n.id))}]}),
        );
        let mut actions = Vec::new();
        if buttons {
            let confirm = |verb: &str| {
                json!({"title": {"type": "plain_text", "text": format!("{verb} this request?")},
                "text": {"type": "plain_text", "text": format!("{} on {}", n.capability, n.source)},
                "confirm": {"type": "plain_text", "text": verb}, "deny": {"type": "plain_text", "text": "Cancel"}})
            };
            actions.push(
                json!({"type": "button", "action_id": "approve", "style": "primary", "value": n.id,
                "text": {"type": "plain_text", "text": "Approve"}, "confirm": confirm("Approve")}),
            );
            actions.push(
                json!({"type": "button", "action_id": "deny", "style": "danger", "value": n.id,
                "text": {"type": "plain_text", "text": "Deny"}, "confirm": confirm("Deny")}),
            );
        }
        actions.push(json!({"type": "button", "action_id": "open", "url": n.link,
            "text": {"type": "plain_text", "text": "Open in Tower"}}));
        blocks.push(json!({"type": "actions", "block_id": "approval", "elements": actions}));
    }
    json!({"text": text, "blocks": blocks})
}

/// A Teams adaptive card for a Workflows webhook.
#[must_use]
pub fn teams(n: &Notice) -> Value {
    let mut facts = vec![
        json!({"title": "Capability", "value": n.capability}),
        json!({"title": "Runtime", "value": n.source}),
        json!({"title": "Requested by", "value": n.requester}),
        json!({"title": "Route", "value": n.route}),
    ];
    match &n.event {
        Event::Reached { people, .. } => {
            facts.push(json!({"title": "Who may decide now", "value": people.join(", ")}));
            facts.push(json!({"title": "Decide by", "value": n.expires_at}));
        }
        Event::Decided { .. } => {
            facts.push(json!({"title": "Decision", "value": n.decided_line(&str::to_owned, &str::to_owned)}));
        }
    }
    // An Adaptive Card (https://adaptivecards.microsoft.com); Teams needs no `$schema`.
    let card = json!({"type": "AdaptiveCard",
        "version": "1.4", "body": [
            {"type": "TextBlock", "size": "Medium", "weight": "Bolder", "wrap": true,
             "text": format!("{}: {} on {}", n.headline(), n.capability, n.source)},
            {"type": "FactSet", "facts": facts},
        ],
        "actions": [{"type": "Action.OpenUrl", "title": "Review in Tower", "url": n.link}]});
    json!({"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive",
        "contentUrl": null, "content": card}]})
}

/// An e-mail's subject and plain text.
#[must_use]
pub fn email(n: &Notice) -> (String, String) {
    let subject = format!("{}: {} on {}", n.headline(), n.capability, n.source);
    let mut text = format!(
        "{subject}\n\nRequested by: {}\nRoute: {}\nRequest: {}\n",
        n.requester, n.route, n.id
    );
    if let Event::Reached { people, .. } = &n.event {
        let _ = writeln!(
            text,
            "Who may decide now: {}\nDecide by: {}",
            people.join(", "),
            n.expires_at
        );
    }
    let _ = write!(
        text,
        "\nReview and decide in Tower (sign-in required):\n{}\n\nThis message cannot approve anything by itself.\n",
        n.link
    );
    (subject, text)
}

/// A CloudEvent; `id` repeats for a redelivery, so receivers drop duplicates by it.
#[must_use]
pub fn cloudevent(n: &Notice, time: &str) -> Value {
    let mut data = json!({"request_id": n.id, "source": n.source, "capability": n.capability,
        "route": n.route, "requester": n.requester, "expires_at": n.expires_at, "link": n.link});
    let step = match &n.event {
        Event::Reached { tier, tiers, people } => {
            data["tier"] = json!(tier);
            data["tiers"] = json!(tiers);
            data["approvers"] = json!(people);
            tier.to_string()
        }
        Event::Decided {
            decision,
            approver,
            on_behalf_of,
            reason,
            channel,
        } => {
            data["decision"] = json!({"decision": decision, "approver": approver,
                "on_behalf_of": on_behalf_of, "reason": reason, "channel": channel});
            "decided".into()
        }
    };
    json!({"specversion": "1.0", "id": format!("{}:{step}", n.id), "source": "contextos/tower",
        "type": format!("io.contextos.approval.{}", n.kind()), "subject": n.id, "time": time,
        "datacontenttype": "application/json", "data": data})
}

#[cfg(test)]
mod tests {
    use super::*;

    fn notice(event: Event) -> Notice {
        Notice {
            id: "apr_1".into(),
            source: "eu-support".into(),
            capability: "adp_payments.refund".into(),
            route: "refunds".into(),
            requester: "maya".into(),
            expires_at: "2026-12-27T00:00:00Z".into(),
            link: "https://tower.example/tower/approval-requests?request=apr_1".into(),
            event,
        }
    }

    fn people() -> Vec<Person> {
        vec![Person {
            principal: "ana".into(),
            email: None,
            slack_user: Some("U1".into()),
        }]
    }

    #[test]
    fn slack_mentions_approvers_and_offers_buttons_only_when_signed() {
        let n = notice(Event::Reached {
            tier: 1,
            tiers: 2,
            people: vec!["ana".into(), "b<en>".into()],
        });
        let m = slack(&n, &people(), true);
        assert_eq!(
            m["text"],
            "*Approval needed*: `adp_payments.refund` on `eu-support`, requested by maya"
        );
        let who = m["blocks"][1]["elements"][0]["text"].as_str().unwrap();
        assert!(who.starts_with("Who may decide now: <@U1>, b&lt;en&gt;"), "{who}");
        let ids: Vec<&str> = m["blocks"][2]["elements"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["action_id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, ["approve", "deny", "open"]);
        let plain = slack(&n, &people(), false);
        assert_eq!(plain["blocks"][2]["elements"].as_array().unwrap().len(), 1);
        let decided = slack(
            &notice(Event::Decided {
                decision: "approved".into(),
                approver: "ana".into(),
                on_behalf_of: None,
                reason: "ok <fine>".into(),
                channel: "slack".into(),
            }),
            &people(),
            true,
        );
        assert_eq!(
            decided["text"],
            "*Approved*: `adp_payments.refund` on `eu-support`, requested by maya\nby <@U1> in slack: ok &lt;fine&gt;"
        );
    }

    #[test]
    fn teams_email_and_events_link_to_tower() {
        let n = notice(Event::Reached {
            tier: 2,
            tiers: 2,
            people: vec!["cfo".into()],
        });
        assert_eq!(n.kind(), "escalated");
        let card = teams(&n);
        assert_eq!(card["attachments"][0]["content"]["actions"][0]["url"], n.link.as_str());
        let (subject, text) = email(&n);
        assert_eq!(subject, "Escalated to tier 2 of 2: adp_payments.refund on eu-support");
        assert!(text.contains(&n.link) && text.contains("cannot approve anything"));
        let e = cloudevent(&n, "2026-12-20T00:00:00Z");
        assert_eq!(
            (e["id"].as_str(), e["type"].as_str()),
            (Some("apr_1:2"), Some("io.contextos.approval.escalated"))
        );
        assert_eq!(e["data"]["approvers"], json!(["cfo"]));
    }
}
