# Codex and Cursor

ContextOS decides the tool calls Codex and Cursor propose with the same engine,
policy and journal as [Claude Code](claude-code.md). What differs is what each
agent's hooks let it see and answer, and both agents run a tool when their hook fails
or times out, so neither integration is ever reported better than
`partially_protected`.

## Install

```sh
ctx endpoint install codex                    # ~/.codex/hooks.json ($CODEX_HOME), this user
ctx endpoint install codex --scope project    # .codex/hooks.json in the repo (a trusted project)
ctx endpoint install codex --scope managed    # prints hooks for /etc/codex/hooks.json (managed endpoint)
ctx endpoint install cursor                   # ~/.cursor/hooks.json, this user
ctx endpoint install cursor --scope project   # .cursor/hooks.json in the repo
ctx endpoint status                           # posture of every integration
```

Installing keeps other hooks in the file and replaces only earlier ContextOS entries;
`ctx endpoint uninstall codex|cursor` removes them.

**Codex** runs new user and project hooks only after a person trusts them in `/hooks`,
and a user can remove them. For enforcement install the managed endpoint
(`ctx endpoint system install`), put the printed hooks in `/etc/codex/hooks.json`,
and set `allow_managed_hooks_only = true` and `[features] hooks = true` in Codex's
`requirements.toml`, so user, project and plugin hooks cannot replace them and hooks
cannot be switched off. `status` reports `degraded` when `~/.codex/config.toml` turns
hooks off.

**Cursor** reads the user's and the project's `hooks.json`. A user can edit their own
file: distribute it with device management and watch `status` (and Tower's fleet
view) for devices where it changed.

## What each agent's hooks allow

| | Codex | Cursor |
|---|---|---|
| Events | `PreToolUse`, `PostToolUse`, `UserPromptSubmit`, `SessionStart` | `beforeShellExecution`, `beforeMCPExecution`, `beforeReadFile`, `beforeSubmitPrompt`, `afterShellExecution`, `afterMCPExecution`, `afterFileEdit` |
| Session | `session_id` | `conversation_id` (the first event starts the session) |
| Tools seen before they run | shell (`Bash`), patches (`apply_patch`, read for every file they touch), MCP (`mcp__server__tool`), other local tools | shell, MCP calls, file reads |
| Tools seen only afterwards | — | file edits (`afterFileEdit`, recorded as outcomes) |
| Block | `permissionDecision: "deny"` with a reason | `permission: "deny"` with a message, and exit status 2 |
| Ask a person | not supported: denied, with the `ctx endpoint approve <digest>` command that approves it; the agent then retries | not used (Cursor has run commands whose hook asked): denied the same way |
| Rewrite input | `allow` with `updatedInput` (commands routed to the executor) | not supported |
| Redact a result | the result is withheld (`decision: "block"` replaces it with a notice) | not supported |
| On a hook failure or timeout | the tool can run | the tool runs (except exit status 2) |
| Managed lock | `allow_managed_hooks_only` | none documented |

Every decision is journaled under the session with the agent's name, and enrolled
devices send it to Tower like Claude Code's (see
[activity across the fleet](../design/coding-agents.md#activity-across-the-fleet)).

The hook formats follow each vendor's published hook documentation and are tested
with captured-shape fixtures (`agents_tests.rs`) and the fleet example; no live run
against either agent is part of CI.
