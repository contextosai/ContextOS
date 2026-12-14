//! The Codex and Cursor integrations: their hook events in, their hook answers out.
//! Both are decided by the same engine as Claude Code ([`crate::hook`]); what differs
//! is how each agent names its events and tools, and what its hooks can answer.
//!
//! **Codex** runs `ctx endpoint hook codex` for `PreToolUse`, `PostToolUse`,
//! `UserPromptSubmit` and `SessionStart` (`~/.codex/hooks.json`, a trusted project's
//! `.codex/hooks.json`, or the managed `/etc/codex/hooks.json`). Its events carry
//! the Claude Code fields (`session_id`, `tool_name`, `tool_use_id`, `tool_input`,
//! `cwd`). `PreToolUse` answers `deny` with a reason or `allow` with `updatedInput`;
//! it has no `ask`, so an action that needs a person is denied with the command that
//! approves it. `PostToolUse` cannot replace a result, only block it, which replaces
//! the result with the reason: a result carrying credentials is blocked that way.
//! Codex documents that a hook error, timeout or malformed answer can let the tool
//! run: the integration is never reported as fully protected.
//!
//! **Cursor** runs `ctx endpoint hook cursor` for `beforeShellExecution`,
//! `beforeMCPExecution`, `beforeReadFile`, `beforeSubmitPrompt`,
//! `afterShellExecution`, `afterMCPExecution` and `afterFileEdit`
//! (`~/.cursor/hooks.json` or a project's `.cursor/hooks.json`). The session is the
//! `conversation_id`. A `before…` hook answers `permission` `allow` or `deny` with a
//! message; a denial also exits with status 2, which Cursor treats as a denial even
//! when it cannot read the answer. `ask` is not used: Cursor has run commands whose
//! hook asked, so an action that needs a person is denied with the command that
//! approves it. File edits are seen only afterwards (`afterFileEdit`) and recorded
//! as outcomes. Cursor runs a tool when a hook fails in any other way.

use serde_json::{Value, json};

use crate::engine::{Capabilities, Endpoint};
use crate::hook::HookAnswer;
use crate::observe::ToolCall;
use crate::policy::{Mode, Verdict};

pub const CODEX: &str = "codex";
pub const CURSOR: &str = "cursor";

/// The Codex events this integration registers for.
pub const CODEX_EVENTS: &[&str] = &["PreToolUse", "PostToolUse", "UserPromptSubmit", "SessionStart"];

/// The Cursor events this integration registers for.
pub const CURSOR_EVENTS: &[&str] = &[
    "beforeShellExecution",
    "beforeMCPExecution",
    "beforeReadFile",
    "beforeSubmitPrompt",
    "afterShellExecution",
    "afterMCPExecution",
    "afterFileEdit",
];

fn text<'a>(event: &'a Value, key: &str) -> &'a str {
    event.get(key).and_then(Value::as_str).unwrap_or_default()
}

fn enforce(endpoint: &Endpoint) -> bool {
    endpoint.policy.mode == Mode::Enforce
}

/// What a person runs to approve an action the agent cannot ask about.
fn approval_hint(digest: &str) -> String {
    format!(
        "this action needs approval; a person approves it with `ctx endpoint approve {digest}` and the agent retries"
    )
}

// ---- Codex ----

fn codex_call(event: &Value) -> ToolCall {
    ToolCall {
        session_id: text(event, "session_id").into(),
        tool_call_id: event.get("tool_use_id").and_then(Value::as_str).map(str::to_owned),
        agent: CODEX.into(),
        agent_version: None,
        tool: text(event, "tool_name").into(),
        input: event.get("tool_input").cloned().unwrap_or(Value::Null),
        cwd: text(event, "cwd").into(),
    }
}

fn codex_pre(decision: &str, reason: &str, updated: Option<Value>) -> HookAnswer {
    let mut out = json!({"hookEventName": "PreToolUse", "permissionDecision": decision,
        "permissionDecisionReason": reason});
    if let Some(input) = updated {
        out["updatedInput"] = input;
    }
    HookAnswer {
        stdout: json!({"hookSpecificOutput": out}).to_string(),
        exit_code: 0,
    }
}

/// A Codex `PreToolUse` refusal.
#[must_use]
pub fn codex_refusal(reason: &str) -> HookAnswer {
    codex_pre("deny", &format!("ContextOS: {reason}"), None)
}

/// Answers one Codex hook event.
#[must_use]
pub fn codex(endpoint: &Endpoint, event: &Value, now: u64) -> HookAnswer {
    let name = text(event, "hook_event_name");
    let session = text(event, "session_id");
    if session.is_empty() {
        return if enforce(endpoint) && name == "PreToolUse" {
            codex_refusal("the hook event carries no session_id")
        } else {
            HookAnswer::default()
        };
    }
    match name {
        "PreToolUse" => {
            let call = codex_call(event);
            let caps = Capabilities {
                redact_output: true,
                rewrite_input: true,
            };
            match endpoint.pre_tool(&call, caps, now) {
                Ok(r) if r.enforce => {
                    let reason = format!("ContextOS: {}", r.decision.summary());
                    match (r.decision.verdict, r.rewrite) {
                        (Verdict::Deny, _) => codex_pre("deny", &reason, None),
                        (Verdict::Ask, _) => codex_pre(
                            "deny",
                            &format!("{reason}; {}", approval_hint(&r.observation.action_digest)),
                            None,
                        ),
                        (Verdict::Allow, Some(rewrite)) => codex_pre("allow", &reason, Some(rewrite)),
                        (Verdict::Allow, None) => HookAnswer::default(),
                    }
                }
                Ok(_) => HookAnswer::default(),
                Err(e) if enforce(endpoint) => codex_refusal(&format!("endpoint error: {e}")),
                Err(_) => HookAnswer::default(),
            }
        }
        "PostToolUse" => {
            let call = codex_call(event);
            let response = event.get("tool_response").cloned().unwrap_or(Value::Null);
            let redacted = match endpoint.post_tool(&call, &response, now) {
                Ok(post) => post.redacted.is_some(),
                Err(_) => !endpoint.detectors().high_json(&response).is_empty(),
            };
            if redacted && enforce(endpoint) {
                HookAnswer {
                    stdout: json!({"decision": "block", "reason":
                        "ContextOS withheld this result because it carries credentials. Do not try to recover them."})
                    .to_string(),
                    exit_code: 0,
                }
            } else {
                HookAnswer::default()
            }
        }
        "UserPromptSubmit" => {
            let _ = endpoint.user_prompt(session, text(event, "prompt"), now);
            HookAnswer::default()
        }
        "SessionStart" => {
            match endpoint.session_start(session, CODEX, text(event, "cwd"), text(event, "source"), now) {
                Ok(warnings) if !warnings.is_empty() => HookAnswer {
                    stdout: json!({"hookSpecificOutput": {"hookEventName": "SessionStart",
                        "additionalContext": warnings.join("\n")}})
                    .to_string(),
                    exit_code: 0,
                },
                _ => HookAnswer::default(),
            }
        }
        _ => HookAnswer::default(),
    }
}

// ---- Cursor ----

/// The working directory of a Cursor event: its own, else the first workspace root.
fn cursor_cwd(event: &Value) -> String {
    event
        .get("cwd")
        .and_then(Value::as_str)
        .filter(|c| !c.is_empty())
        .or_else(|| event["workspace_roots"].get(0).and_then(Value::as_str))
        .unwrap_or_default()
        .to_owned()
}

/// A Cursor MCP tool as ContextOS names MCP tools: `mcp__<server>__<tool>`, the
/// server being the configured URL's host or the launch command's name.
fn cursor_mcp_tool(event: &Value) -> String {
    let tool = text(event, "tool_name");
    if tool.starts_with("mcp__") {
        return tool.to_owned();
    }
    let server = event
        .get("url")
        .and_then(Value::as_str)
        .and_then(crate::analyze::host_of)
        .or_else(|| {
            event
                .get("command")
                .and_then(Value::as_str)
                .and_then(|c| c.split_whitespace().next())
                .map(|c| c.rsplit('/').next().unwrap_or(c).to_owned())
        })
        .unwrap_or_else(|| "cursor".into());
    format!("mcp__{server}__{tool}")
}

/// The arguments of a Cursor MCP call: given as a JSON string or an object.
fn cursor_mcp_input(event: &Value) -> Value {
    match event.get("tool_input") {
        Some(Value::String(s)) => serde_json::from_str(s).unwrap_or_else(|_| json!({"raw": s})),
        Some(v) => v.clone(),
        None => Value::Null,
    }
}

/// The tool call a Cursor event describes, by event name.
fn cursor_call(event: &Value) -> Option<ToolCall> {
    let (tool, input) = match text(event, "hook_event_name") {
        "beforeShellExecution" | "afterShellExecution" => {
            ("Bash".to_owned(), json!({"command": text(event, "command")}))
        }
        "beforeMCPExecution" | "afterMCPExecution" => (cursor_mcp_tool(event), cursor_mcp_input(event)),
        "beforeReadFile" => ("Read".to_owned(), json!({"file_path": text(event, "file_path")})),
        "afterFileEdit" => ("Edit".to_owned(), json!({"file_path": text(event, "file_path")})),
        _ => return None,
    };
    Some(ToolCall {
        session_id: text(event, "conversation_id").into(),
        tool_call_id: None,
        agent: CURSOR.into(),
        agent_version: None,
        tool,
        input,
        cwd: cursor_cwd(event),
    })
}

fn cursor_permission(allow: bool, message: &str) -> HookAnswer {
    let permission = if allow { "allow" } else { "deny" };
    // Both spellings: Cursor versions differ in which they read.
    let stdout = json!({"permission": permission, "user_message": message, "agent_message": message,
        "userMessage": message, "agentMessage": message})
    .to_string();
    HookAnswer {
        stdout,
        exit_code: if allow { 0 } else { 2 },
    }
}

/// A Cursor `before…` refusal.
#[must_use]
pub fn cursor_refusal(reason: &str) -> HookAnswer {
    cursor_permission(false, &format!("ContextOS: {reason}"))
}

/// Starts the session at the first event of a conversation: Cursor has no session
/// start event this integration registers for.
fn ensure_session(endpoint: &Endpoint, session: &str, cwd: &str, now: u64) {
    let state: Option<crate::store::SessionState> =
        crate::store::read_json(&endpoint.store.session_dir(session).join("state.json"))
            .ok()
            .flatten();
    if state.is_none_or(|s| s.agent.is_empty()) {
        let _ = endpoint.session_start(session, CURSOR, cwd, "first_event", now);
    }
}

fn allowed() -> HookAnswer {
    HookAnswer {
        stdout: json!({"permission": "allow"}).to_string(),
        exit_code: 0,
    }
}

/// Answers one Cursor hook event.
#[must_use]
pub fn cursor(endpoint: &Endpoint, event: &Value, now: u64) -> HookAnswer {
    let name = text(event, "hook_event_name");
    let session = text(event, "conversation_id");
    let before = name.starts_with("before") && name != "beforeSubmitPrompt";
    if session.is_empty() {
        return if enforce(endpoint) && before {
            cursor_refusal("the hook event carries no conversation_id")
        } else {
            HookAnswer::default()
        };
    }
    if name == "beforeSubmitPrompt" {
        let _ = endpoint.user_prompt(session, text(event, "prompt"), now);
        return HookAnswer {
            stdout: json!({"continue": true}).to_string(),
            exit_code: 0,
        };
    }
    let Some(call) = cursor_call(event) else {
        return HookAnswer::default();
    };
    if before {
        // The first event of a conversation starts its session.
        ensure_session(endpoint, session, &call.cwd, now);
        let caps = Capabilities {
            redact_output: false,
            rewrite_input: false,
        };
        return match endpoint.pre_tool(&call, caps, now) {
            Ok(r) if r.enforce => {
                let reason = format!("ContextOS: {}", r.decision.summary());
                match r.decision.verdict {
                    Verdict::Allow => allowed(),
                    Verdict::Ask => cursor_permission(
                        false,
                        &format!("{reason}; {}", approval_hint(&r.observation.action_digest)),
                    ),
                    Verdict::Deny => cursor_permission(false, &reason),
                }
            }
            Ok(_) => allowed(),
            Err(e) if enforce(endpoint) => cursor_refusal(&format!("endpoint error: {e}")),
            Err(_) => allowed(),
        };
    }
    let response = match name {
        "afterShellExecution" => json!({"output": event.get("output").cloned().unwrap_or(Value::Null)}),
        "afterMCPExecution" => event.get("result_json").cloned().unwrap_or(Value::Null),
        _ => json!({"edits": event.get("edits").map_or(0, |e| e.as_array().map_or(0, Vec::len))}),
    };
    let _ = endpoint.post_tool(&call, &response, now);
    HookAnswer::default()
}

// ---- configuration ----

/// Whether a hook handler runs this integration for `agent`.
#[must_use]
pub fn is_ours(handler: &Value, agent: &str) -> bool {
    handler
        .get("command")
        .and_then(Value::as_str)
        .is_some_and(|c| c.contains(&format!("endpoint hook {agent}")))
}

/// The `hooks` object of a Codex `hooks.json` that runs `command` for every event
/// and tool.
#[must_use]
pub fn codex_block(command: &str, timeout_secs: u64) -> Value {
    let mut hooks = serde_json::Map::new();
    for event in CODEX_EVENTS {
        let handler = json!([{"type": "command", "command": command, "timeout": timeout_secs}]);
        let group = if event.contains("ToolUse") {
            json!([{"matcher": "*", "hooks": handler}])
        } else {
            json!([{"hooks": handler}])
        };
        hooks.insert((*event).to_owned(), group);
    }
    Value::Object(hooks)
}

/// The `hooks` object of a Cursor `hooks.json` that runs `command` for every event.
#[must_use]
pub fn cursor_block(command: &str) -> Value {
    let mut hooks = serde_json::Map::new();
    for event in CURSOR_EVENTS {
        hooks.insert((*event).to_owned(), json!([{"command": command}]));
    }
    Value::Object(hooks)
}

/// Adds `agent`'s hooks to a `hooks.json` document, replacing earlier copies.
pub fn install_into(doc: &mut Value, agent: &str, command: &str, timeout_secs: u64) -> Result<(), String> {
    if !doc.is_object() {
        *doc = json!({});
    }
    if agent == CURSOR && doc.get("version").is_none() {
        doc["version"] = json!(1);
    }
    let hooks = doc
        .as_object_mut()
        .ok_or("hooks.json is not an object")?
        .entry("hooks")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or("hooks.json `hooks` is not an object")?;
    remove_ours(hooks, agent);
    let block = if agent == CURSOR {
        cursor_block(command)
    } else {
        codex_block(command, timeout_secs)
    };
    for (event, entries) in block.as_object().into_iter().flatten() {
        let list = hooks.entry(event.clone()).or_insert_with(|| json!([]));
        list.as_array_mut()
            .ok_or_else(|| format!("hooks.{event} is not a list"))?
            .extend(entries.as_array().cloned().unwrap_or_default());
    }
    Ok(())
}

/// Removes `agent`'s hooks from a `hooks` object (Codex groups or Cursor entries).
pub fn remove_ours(hooks: &mut serde_json::Map<String, Value>, agent: &str) {
    for list in hooks.values_mut().filter_map(Value::as_array_mut) {
        for group in list.iter_mut() {
            if let Some(handlers) = group.get_mut("hooks").and_then(Value::as_array_mut) {
                handlers.retain(|h| !is_ours(h, agent));
            }
        }
        list.retain(|g| !is_ours(g, agent) && g.get("hooks").and_then(Value::as_array).is_none_or(|h| !h.is_empty()));
    }
    hooks.retain(|_, v| v.as_array().is_none_or(|l| !l.is_empty()));
}

/// Events of `agent` that `hooks` runs this integration for.
#[must_use]
pub fn installed_events(hooks: &Value, agent: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (event, list) in hooks.as_object().into_iter().flatten() {
        let ours = list
            .as_array()
            .into_iter()
            .flatten()
            .any(|g| is_ours(g, agent) || g["hooks"].as_array().into_iter().flatten().any(|h| is_ours(h, agent)));
        if ours {
            out.push(event.clone());
        }
    }
    out
}
