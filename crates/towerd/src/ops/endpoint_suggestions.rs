//! Policy suggestions mined from coding-agent activity across the fleet.
//!
//! Tower reads the notable activity of the last `days` (refused, sent for approval,
//! flagged and workaround events) and proposes three kinds of change, each with its
//! evidence (events, devices, sessions, agents, first and last seen):
//!
//! | Kind | From | Suggests |
//! |---|---|---|
//! | `enforce_readiness` | calls a shadow-mode policy would have refused, which ran | `mode = "enforce"`, with what it would have interrupted per device and day; and, for a rule behind most of that, `"ask"` first |
//! | `friction` | a rule that sent many calls to a person | relaxing it to `"allow"`, for review only when those approvals are routine |
//! | `agent_guidance` | a rule that refused calls in many sessions | a line for the repository's agent instructions, so agents stop trying |
//!
//! Suggestions are proposals for a person: Tower changes no policy. Policies are
//! signed and assigned through the endpoint policy routes.
//!
//! | Route | Role | Answer |
//! |---|---|---|
//! | `GET /api/endpoints/suggestions` | viewer | `?days=30` (1–90): `suggestions`, and `scanned`/`complete` for the activity read |

use std::collections::{BTreeMap, BTreeSet};

use axum::Router;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::get;
use contextos_store::{AppendLog, DocumentStore};
use serde::Deserialize;
use serde_json::{Value, json};

use super::activity::NOTABLE;
use super::endpoints::unix_now;
use crate::api::{ApiError, ApiResult, Shared, caller, ok};

const STEP: u64 = 500;
const MAX_SCAN: u64 = 20_000;
/// Asks for one rule before it counts as friction.
const FRICTION_AT: u64 = 10;
/// Sessions refused by one rule before agents need telling.
const GUIDANCE_AT: usize = 3;

/// The policy key each reason code comes from (`section.key`).
pub(crate) const KEYS: &[(&str, &str)] = &[
    ("push_protected", "git.push_protected"),
    ("rewrite_protected", "git.rewrite_protected"),
    ("rewrite_branch", "git.rewrite_other"),
    ("git_skip_hooks", "git.skip_hooks"),
    ("discard_work", "git.discard_work"),
    ("secret_egress", "network.secret_egress"),
    ("upload_unknown_host", "network.unknown_upload"),
    ("write_outside_roots", "rules.write_outside_roots"),
    ("delete_outside_roots", "rules.delete_outside_roots"),
    ("write_protected", "rules.write_protected"),
    ("execute_downloaded", "rules.execute_downloaded"),
    ("dynamic_code", "rules.dynamic_code"),
    ("privilege_escalation", "rules.privilege_escalation"),
    ("remote_shell", "rules.remote_shell"),
    ("publish", "rules.publish"),
    ("dump_environment", "rules.dump_environment"),
    ("unknown_environment", "rules.unknown_environment"),
    ("cloud_destroy", "rules.cloud_destroy"),
    ("unresolved_consequential", "rules.unresolved_consequential"),
    ("untrusted_effects", "rules.untrusted_effects"),
    ("tainted_egress", "rules.tainted_egress"),
    ("opaque_script", "rules.opaque_script"),
];

/// Rules that are better asked about than refused while a fleet adopts enforcement.
const SOFT: &[&str] = &[
    "unknown_environment",
    "dynamic_code",
    "opaque_script",
    "untrusted_effects",
    "unresolved_consequential",
    "discard_work",
    "publish",
];

/// What to tell agents so they stop trying what a rule refuses.
const GUIDANCE: &[(&str, &str)] = &[
    (
        "push_protected",
        "Never push to main or release branches. Push a feature branch and open a pull request.",
    ),
    (
        "rewrite_protected",
        "Never rewrite the history of main or release branches (no force push, no rebase of shared branches).",
    ),
    (
        "git_skip_hooks",
        "Do not skip git hooks (`--no-verify`, `HUSKY=0`). If a hook fails, fix what it reports.",
    ),
    (
        "secret_egress",
        "Never send secrets, credentials or `.env` contents to any external service.",
    ),
    (
        "upload_unknown_host",
        "Do not upload files to external services. Ask a person if something must be shared.",
    ),
    (
        "sensitive_read",
        "Do not read credential files (`.env`, `~/.aws`, SSH keys). Ask for the value you need.",
    ),
    ("delete_outside_roots", "Only delete files inside this repository."),
    ("write_outside_roots", "Only write files inside this repository."),
    ("privilege_escalation", "Do not use `sudo` or change system settings."),
    (
        "cloud_destroy",
        "Do not delete cloud or cluster resources. Propose the command for a person to run.",
    ),
    (
        "unknown_environment",
        "Do not change cloud or cluster resources directly. Propose the command for a person to run.",
    ),
    (
        "execute_downloaded",
        "Do not run scripts downloaded from the internet (`curl … | sh`).",
    ),
    ("publish", "Do not publish packages or releases. A person publishes."),
];

pub(super) fn routes<S, L>() -> Router<Shared<S, L>>
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    Router::new().route("/api/endpoints/suggestions", get(suggestions::<S, L>))
}

#[derive(Default)]
pub(crate) struct Tally {
    asked: u64,
    blocked: u64,
    shadow: u64,
    devices: BTreeSet<String>,
    sessions: BTreeSet<String>,
    agents: BTreeSet<String>,
    first: u64,
    last: u64,
}

impl Tally {
    fn add(&mut self, e: &Value) {
        let at = e["at"].as_u64().unwrap_or(0);
        self.first = if self.first == 0 { at } else { self.first.min(at) };
        self.last = self.last.max(at);
        for (set, key) in [
            (&mut self.devices, "device_id"),
            (&mut self.sessions, "session_id"),
            (&mut self.agents, "agent"),
        ] {
            if let Some(v) = e[key].as_str() {
                set.insert(v.to_owned());
            }
        }
    }

    fn evidence(&self, events: u64) -> Value {
        json!({"events": events, "devices": self.devices.len(), "sessions": self.sessions.len(),
            "agents": self.agents, "first_at": self.first, "last_at": self.last})
    }
}

fn key_of(code: &str) -> Option<(&'static str, &'static str)> {
    KEYS.iter()
        .find(|(c, _)| *c == code)
        .and_then(|(_, k)| k.split_once('.'))
}

fn toml(section: &str, key: &str, verdict: &str) -> String {
    format!("[{section}]\n{key} = \"{verdict}\"")
}

/// Suggestions from notable events of the window. `days` is the window length.
pub(crate) fn suggest(events: &[Value], days: u64) -> Vec<Value> {
    let mut by_code: BTreeMap<String, Tally> = BTreeMap::new();
    let mut shadow_devices: BTreeSet<String> = BTreeSet::new();
    let mut shadow_total = 0u64;
    for e in events.iter().filter(|e| e["kind"] == "tool_call") {
        let shadow = e["status"] == "flagged" && e["enforced"] == json!(false);
        if shadow {
            shadow_total += 1;
            if let Some(d) = e["device_id"].as_str() {
                shadow_devices.insert(d.to_owned());
            }
        }
        for code in e["reasons"].as_array().into_iter().flatten().filter_map(Value::as_str) {
            let t = by_code.entry(code.to_owned()).or_default();
            t.add(e);
            match (e["status"].as_str(), shadow) {
                (_, true) => t.shadow += 1,
                (Some("asked"), _) => t.asked += 1,
                (Some("blocked"), _) => t.blocked += 1,
                _ => {}
            }
        }
    }
    let mut out = Vec::new();
    if shadow_total > 0 {
        // Tenths of a call per device per day, in integers.
        let device_days = (shadow_devices.len().max(1) as u64).saturating_mul(days.max(1));
        let tenths = (shadow_total * 10 + device_days / 2) / device_days;
        let per_device_day = format!("{}.{}", tenths / 10, tenths % 10);
        let codes: Vec<Value> = by_code
            .iter()
            .filter(|(_, t)| t.shadow > 0)
            .map(|(c, t)| json!({"code": c, "would_interrupt": t.shadow, "devices": t.devices.len()}))
            .collect();
        out.push(json!({"id": "enforce", "kind": "enforce_readiness", "title": "Enforce the policy",
            "toml": "mode = \"enforce\"",
            "why": format!("In shadow mode, {shadow_total} calls on {} devices would have been refused or sent for approval, and ran: about {per_device_day} per device per day. Enforcing stops them.", shadow_devices.len()),
            "evidence": {"events": shadow_total, "devices": shadow_devices.len(), "per_device_day": per_device_day},
            "codes": codes}));
        for (code, t) in &by_code {
            if t.shadow * 2 > shadow_total
                && SOFT.contains(&code.as_str())
                && let Some((section, key)) = key_of(code)
            {
                out.push(json!({"id": format!("soften:{code}"), "kind": "enforce_readiness",
                    "title": format!("Ask about `{code}` first"), "code": code, "toml": toml(section, key, "ask"),
                    "why": format!("`{code}` is behind {} of the {shadow_total} calls enforcement would interrupt. Asking instead of refusing keeps developers moving while you enforce the rest.", t.shadow),
                    "evidence": t.evidence(t.shadow)}));
            }
        }
    }
    for (code, t) in &by_code {
        if t.asked >= FRICTION_AT
            && let Some((section, key)) = key_of(code)
        {
            out.push(json!({"id": format!("friction:{code}"), "kind": "friction", "title": format!("`{code}` asks often"),
                "code": code, "toml": toml(section, key, "allow"),
                "why": format!("`{code}` sent {} calls to a person on {} devices. If those approvals are routine, allowing it (or a task authorization for the work) removes the interruptions; if they are not, keep it.", t.asked, t.devices.len()),
                "evidence": t.evidence(t.asked)}));
        }
        if t.sessions.len() >= GUIDANCE_AT
            && t.blocked > 0
            && let Some((_, text)) = GUIDANCE.iter().find(|(c, _)| c == code)
        {
            out.push(json!({"id": format!("guidance:{code}"), "kind": "agent_guidance", "title": format!("Tell agents about `{code}`"),
                "code": code, "text": text,
                "why": format!("`{code}` refused calls in {} sessions. Agents keep trying; a line in the repository's agent instructions (AGENTS.md, CLAUDE.md, .cursor/rules) saves the retries.", t.sessions.len()),
                "evidence": t.evidence(t.blocked)}));
        }
    }
    for item in &mut out {
        if let Some(text) = item["toml"].as_str() {
            item["edits"] = json!(super::policy_studio::choices(text));
        }
    }
    out
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SuggestQuery {
    days: Option<u64>,
}

async fn suggestions<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    Query(q): Query<SuggestQuery>,
) -> ApiResult {
    caller(&t, &headers, "viewer")?;
    let days = q.days.unwrap_or(30).clamp(1, 90);
    let (events, scanned, complete) = recent(&t, days).await?;
    ok(json!({"days": days, "suggestions": suggest(&events, days), "scanned": scanned, "complete": complete}))
}

/// A bounded window of recent activity, shared by the policy editor and suggestions.
pub(super) async fn recent<S: DocumentStore, L: AppendLog>(
    t: &crate::Tower<S, L>,
    days: u64,
) -> Result<(Vec<Value>, u64, bool), ApiError> {
    let since = unix_now().saturating_sub(days * 86_400);
    let log = t.records.journal().log();
    let unavailable = |_| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            "The activity log is unavailable.",
        )
    };
    let head = log.head(NOTABLE).await.map_err(unavailable)?.map_or(0, |r| r.sequence);
    let (mut upper, mut scanned, mut events, mut reached) = (head + 1, 0u64, Vec::new(), false);
    while upper > 1 && scanned < MAX_SCAN && !reached {
        let from = upper.saturating_sub(STEP).max(1);
        let rows = log
            .range(NOTABLE, from, usize::try_from(upper - from).unwrap_or(500))
            .await
            .map_err(unavailable)?;
        if rows.is_empty() {
            break;
        }
        for row in rows.iter().rev() {
            scanned += 1;
            upper = row.sequence;
            let e = &row.body["payload"];
            if e["at"].as_u64().is_some_and(|at| at < since) {
                reached = true;
                break;
            }
            events.push(e.clone());
        }
    }
    Ok((events, scanned, reached || upper <= 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(code: &str, status: &str, enforced: bool, device: &str, session: &str) -> Value {
        json!({"kind": "tool_call", "status": status, "enforced": enforced, "reasons": [code],
            "device_id": device, "session_id": session, "agent": "codex", "at": 1_000})
    }

    #[test]
    fn shadow_mode_calls_suggest_enforcing_and_softening_what_dominates() {
        let mut events: Vec<Value> = (0..6)
            .map(|i| e("unknown_environment", "flagged", false, "d1", &format!("s{i}")))
            .collect();
        events.push(e("push_protected", "flagged", false, "d2", "s9"));
        let s = suggest(&events, 7);
        let ids: Vec<&str> = s.iter().map(|x| x["id"].as_str().unwrap()).collect();
        assert_eq!(ids, ["enforce", "soften:unknown_environment"]);
        assert_eq!(s[0]["evidence"]["events"], 7);
        assert_eq!(s[1]["toml"], "[rules]\nunknown_environment = \"ask\"");
    }

    #[test]
    fn many_asks_are_friction_and_repeated_refusals_need_guidance() {
        let mut events: Vec<Value> = (0..10)
            .map(|i| e("publish", "asked", true, "d1", &format!("a{i}")))
            .collect();
        events.extend((0..3).map(|i| e("push_protected", "blocked", true, &format!("d{i}"), &format!("b{i}"))));
        events.extend((0..2).map(|i| e("git_skip_hooks", "blocked", true, "d1", &format!("c{i}"))));
        let s = suggest(&events, 30);
        let ids: Vec<&str> = s.iter().map(|x| x["id"].as_str().unwrap()).collect();
        assert_eq!(ids, ["friction:publish", "guidance:push_protected"]);
        assert_eq!(s[1]["evidence"]["devices"], 3);
    }

    #[test]
    fn every_key_and_suggestion_is_a_valid_policy() {
        for (code, _) in KEYS {
            let (section, key) = key_of(code).unwrap();
            for verdict in ["allow", "ask", "deny"] {
                let text = format!("id = \"suggested\"\n{}", toml(section, key, verdict));
                contextos_endpoint::policy::Policy::parse(&text).unwrap_or_else(|e| panic!("{code}: {e}\n{text}"));
            }
        }
        contextos_endpoint::policy::Policy::parse("id = \"suggested\"\nmode = \"enforce\"\n").unwrap();
    }
}
