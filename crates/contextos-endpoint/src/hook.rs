//! The Claude Code integration: its hook events in, its hook answers out.
//!
//! Claude Code runs `ctx endpoint hook claude-code` for `PreToolUse`, `PostToolUse`,
//! `PostToolUseFailure`, `UserPromptSubmit` and `SessionStart`, passing the event as
//! JSON on standard input.
//! The answers use its documented hook output:
//!
//! - `PreToolUse`: `permissionDecision` `deny` or `ask` with a reason. An action
//!   ContextOS allows gets no decision at all, so the agent's own permission rules
//!   still apply: ContextOS never widens them. A rewritten input (secrets redacted,
//!   or the command routed to the executor) is returned as `updatedInput` with `ask`,
//!   so a person sees exactly what will run.
//! - `PostToolUse`: `updatedToolOutput` with secrets redacted.
//! - `PostToolUseFailure`: no answer; the failure is recorded as the call's outcome,
//!   so a consequential command that failed is not later held as unknown.
//! - `SessionStart`: warnings as `additionalContext`.
//!
//! Hook mode is only as strong as the hook configuration: by default Claude Code runs
//! a tool when a hook crashes or times out, and a user can remove hooks that are not
//! set in managed settings. The `PreToolUse` handler is installed with
//! `"onFailure": "block"` (honoured from Claude Code 2.1.295), every internal error is
//! answered here, in enforce mode with `deny`, and `ctx endpoint status` reports
//! whether the hooks are managed.

use serde_json::{Value, json};

use crate::engine::{Capabilities, Endpoint};
use crate::observe::ToolCall;
use crate::policy::Verdict;

pub const AGENT: &str = "claude-code";

/// What the hook process prints and exits with.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HookAnswer {
    pub stdout: String,
    pub exit_code: i32,
}

impl HookAnswer {
    fn none() -> Self {
        Self {
            stdout: String::new(),
            exit_code: 0,
        }
    }

    fn json(value: &Value) -> Self {
        Self {
            stdout: value.to_string(),
            exit_code: 0,
        }
    }
}

fn str_field<'a>(event: &'a Value, key: &str) -> &'a str {
    event.get(key).and_then(Value::as_str).unwrap_or_default()
}

fn tool_call(event: &Value) -> ToolCall {
    ToolCall {
        session_id: str_field(event, "session_id").to_string(),
        tool_call_id: event.get("tool_use_id").and_then(Value::as_str).map(str::to_string),
        agent: AGENT.into(),
        agent_version: None,
        tool: str_field(event, "tool_name").to_string(),
        input: event.get("tool_input").cloned().unwrap_or(Value::Null),
        cwd: str_field(event, "cwd").to_string(),
    }
}

fn pre_tool_answer(decision: &str, reason: &str, updated: Option<Value>) -> HookAnswer {
    let mut out = json!({
        "hookEventName": "PreToolUse",
        "permissionDecision": decision,
        "permissionDecisionReason": reason,
    });
    if let Some(input) = updated {
        out["updatedInput"] = input;
    }
    HookAnswer::json(&json!({"hookSpecificOutput": out}))
}

/// Answers one Claude Code hook event as `decider` (`service`, or `hook` deciding
/// in the hook process): verification probes and canaries (see
/// [`crate::verification`]) are recorded and denied, every other event is decided.
#[must_use]
pub fn answer(endpoint: &Endpoint, event: &Value, now: u64, decider: &str) -> HookAnswer {
    crate::verification::intercept(&endpoint.store.dir, event, now, decider, || {
        claude_code(endpoint, event, now)
    })
    .unwrap_or_else(|| claude_code(endpoint, event, now))
}

/// The agents with an integration.
pub const AGENTS: &[&str] = &[AGENT, crate::agents::CODEX, crate::agents::CURSOR];

/// Answers one hook event of `agent` (see [`AGENTS`]).
#[must_use]
pub fn answer_for(agent: &str, endpoint: &Endpoint, event: &Value, now: u64, decider: &str) -> HookAnswer {
    match agent {
        crate::agents::CODEX => crate::agents::codex(endpoint, event, now),
        crate::agents::CURSOR => crate::agents::cursor(endpoint, event, now),
        _ => answer(endpoint, event, now, decider),
    }
}

/// A refusal of a tool call in `agent`'s own answer format.
#[must_use]
pub fn refusal(agent: &str, reason: &str) -> HookAnswer {
    match agent {
        crate::agents::CODEX => crate::agents::codex_refusal(reason),
        crate::agents::CURSOR => crate::agents::cursor_refusal(reason),
        _ => pre_tool_answer("deny", &format!("ContextOS: {reason}"), None),
    }
}

/// The session an event of `agent` belongs to.
#[must_use]
pub fn session_of<'a>(agent: &str, event: &'a Value) -> &'a str {
    let key = if agent == crate::agents::CURSOR {
        "conversation_id"
    } else {
        "session_id"
    };
    str_field(event, key)
}

/// Whether `event` asks before a tool runs, in `agent`'s naming.
#[must_use]
pub fn is_pre_tool(agent: &str, event: &Value) -> bool {
    let name = str_field(event, "hook_event_name");
    match agent {
        crate::agents::CURSOR => name.starts_with("before") && name != "beforeSubmitPrompt",
        _ => name == "PreToolUse",
    }
}

/// Answers one Claude Code hook event.
#[must_use]
pub fn claude_code(endpoint: &Endpoint, event: &Value, now: u64) -> HookAnswer {
    let enforce = endpoint.policy.mode == crate::policy::Mode::Enforce;
    let name = str_field(event, "hook_event_name");
    let session = str_field(event, "session_id");
    if session.is_empty() {
        return if enforce && name == "PreToolUse" {
            pre_tool_answer("deny", "ContextOS: the hook event carries no session_id", None)
        } else {
            HookAnswer::none()
        };
    }
    match name {
        "PreToolUse" => {
            let call = tool_call(event);
            let caps = Capabilities {
                redact_output: true,
                rewrite_input: true,
            };
            match endpoint.pre_tool(&call, caps, now) {
                Ok(result) if result.enforce => {
                    let reason = format!("ContextOS: {}", result.decision.summary());
                    match (result.decision.verdict, result.rewrite) {
                        (Verdict::Deny, _) => pre_tool_answer("deny", &reason, None),
                        (Verdict::Ask, rewrite) => pre_tool_answer("ask", &reason, rewrite),
                        (Verdict::Allow, Some(rewrite)) => pre_tool_answer("ask", &reason, Some(rewrite)),
                        (Verdict::Allow, None) => HookAnswer::none(),
                    }
                }
                Ok(_) => HookAnswer::none(),
                Err(e) if enforce => pre_tool_answer("deny", &format!("ContextOS endpoint error: {e}"), None),
                Err(_) => HookAnswer::none(),
            }
        }
        "PostToolUse" => {
            let call = tool_call(event);
            let response = event.get("tool_response").cloned().unwrap_or(Value::Null);
            match endpoint.post_tool(&call, &response, now) {
                Ok(post) if enforce => match post.redacted {
                    Some(redacted) => HookAnswer::json(&json!({"hookSpecificOutput": {
                        "hookEventName": "PostToolUse",
                        "updatedToolOutput": redacted,
                        "additionalContext": "ContextOS redacted credentials from this result. Do not try to recover them.",
                    }})),
                    None => HookAnswer::none(),
                },
                // The outcome could not be recorded: the result is still redacted.
                Err(_) if enforce => redacted_result(endpoint, event),
                _ => HookAnswer::none(),
            }
        }
        "PostToolUseFailure" => {
            let call = tool_call(event);
            let response = json!({
                "failed": true,
                "error": event.get("error").cloned().unwrap_or(Value::Null),
                "interrupted": event.get("is_interrupt").and_then(Value::as_bool).unwrap_or(false),
            });
            let _ = endpoint.post_tool(&call, &response, now);
            HookAnswer::none()
        }
        "UserPromptSubmit" => {
            let _ = endpoint.user_prompt(session, str_field(event, "prompt"), now);
            HookAnswer::none()
        }
        "SessionStart" => {
            let origin = str_field(event, "source");
            match endpoint.session_start(session, AGENT, str_field(event, "cwd"), origin, now) {
                Ok(warnings) if !warnings.is_empty() => HookAnswer::json(&json!({"hookSpecificOutput": {
                    "hookEventName": "SessionStart",
                    "additionalContext": warnings.join("\n"),
                }})),
                _ => HookAnswer::none(),
            }
        }
        _ => HookAnswer::none(),
    }
}

/// The events this integration registers for.
pub const EVENTS: &[&str] = &[
    "PreToolUse",
    "PostToolUse",
    "PostToolUseFailure",
    "UserPromptSubmit",
    "SessionStart",
];

/// A `PostToolUse` result with credentials redacted by the detectors alone, recording
/// nothing: for when the outcome cannot be recorded or the service cannot be reached.
#[must_use]
pub fn redacted_result(endpoint: &Endpoint, event: &Value) -> HookAnswer {
    let mut response = event.get("tool_response").cloned().unwrap_or(Value::Null);
    if endpoint.detectors().redact_json(&mut response) == 0 {
        return HookAnswer::none();
    }
    HookAnswer::json(&json!({"hookSpecificOutput": {
        "hookEventName": "PostToolUse",
        "updatedToolOutput": response,
        "additionalContext": "ContextOS redacted credentials from this result. Do not try to recover them.",
    }}))
}

/// The `hooks` settings block that runs `command` for every event and tool.
#[must_use]
pub fn settings_block(command: &str, timeout_secs: u64) -> Value {
    let mut hooks = serde_json::Map::new();
    for event in EVENTS {
        let mut handler = json!({"type": "command", "command": command, "timeout": timeout_secs});
        if *event == "PreToolUse" {
            // A decision that times out or crashes blocks the call instead of letting
            // it run (Claude Code 2.1.295 and later; earlier versions ignore it).
            handler["onFailure"] = json!("block");
        }
        let handler = json!([handler]);
        let group = if event.contains("ToolUse") {
            json!([{"matcher": "*", "hooks": handler}])
        } else {
            json!([{"hooks": handler}])
        };
        hooks.insert((*event).to_string(), group);
    }
    Value::Object(hooks)
}

/// Whether a hook handler is this integration's.
#[must_use]
pub fn is_ours(handler: &Value) -> bool {
    handler
        .get("command")
        .and_then(Value::as_str)
        .is_some_and(|c| c.contains("endpoint hook claude-code"))
}

/// Adds the integration's hooks to a settings document, replacing earlier copies.
pub fn install_into(settings: &mut Value, command: &str, timeout_secs: u64) -> Result<(), String> {
    if !settings.is_object() {
        *settings = json!({});
    }
    let hooks = settings
        .as_object_mut()
        .ok_or("settings is not an object")?
        .entry("hooks")
        .or_insert_with(|| json!({}));
    let hooks = hooks.as_object_mut().ok_or("settings.hooks is not an object")?;
    remove_ours(hooks);
    let block = settings_block(command, timeout_secs);
    for (event, groups) in block.as_object().into_iter().flatten() {
        let list = hooks.entry(event.clone()).or_insert_with(|| json!([]));
        let list = list
            .as_array_mut()
            .ok_or_else(|| format!("settings.hooks.{event} is not a list"))?;
        list.extend(groups.as_array().cloned().unwrap_or_default());
    }
    Ok(())
}

/// Removes the integration's hooks from a settings `hooks` object.
pub fn remove_ours(hooks: &mut serde_json::Map<String, Value>) {
    for groups in hooks.values_mut() {
        if let Some(list) = groups.as_array_mut() {
            for group in list.iter_mut() {
                if let Some(handlers) = group.get_mut("hooks").and_then(Value::as_array_mut) {
                    handlers.retain(|h| !is_ours(h));
                }
            }
            list.retain(|g| g.get("hooks").and_then(Value::as_array).is_none_or(|h| !h.is_empty()));
        }
    }
    hooks.retain(|_, v| v.as_array().is_none_or(|l| !l.is_empty()));
}
