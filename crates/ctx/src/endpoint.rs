//! `ctx endpoint`: ContextOS for coding agents on the developer's machine.
//!
//! The state directory is `$CONTEXTOS_ENDPOINT_HOME`, else `~/.contextos/endpoint`.
//! `hook` and `exec` are run by the agent and answer on standard output; the other
//! subcommands are for the person at the keyboard (and are denied to the agent).

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use contextos_endpoint::bundle::{Bundle, TrustedKey, public_key};
use contextos_endpoint::coverage;
use contextos_endpoint::decide::{SessionView, TaskAuthorization, decide};
use contextos_endpoint::engine::{Endpoint, PolicySource, Trust, fresh_id, now};
use contextos_endpoint::ledger::Reconciliation;
use contextos_endpoint::observation::OpKind;
use contextos_endpoint::observe::{Machine, ToolCall, observe, shell_quote};
use contextos_endpoint::store::{Approval, Store, read_json, safe, verify_journal, write_json};
use serde_json::{Value, json};

use crate::Failure;
use crate::endpoint_args::{EndpointCommand, McpCommand, PolicyCommand, Reconciled, Scope};

pub(crate) fn state_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("CONTEXTOS_ENDPOINT_HOME") {
        return PathBuf::from(dir);
    }
    let home = std::env::var_os("HOME").map_or_else(|| PathBuf::from("."), PathBuf::from);
    home.join(".contextos/endpoint")
}

fn executor_command(dir: &Path) -> String {
    let exe = std::env::current_exe().map_or_else(|_| "ctx".into(), |p| p.to_string_lossy().into_owned());
    format!(
        "CONTEXTOS_ENDPOINT_HOME={} {} endpoint exec",
        shell_quote(&dir.to_string_lossy()),
        shell_quote(&exe)
    )
}

fn endpoint() -> Endpoint {
    let dir = state_dir();
    let command = executor_command(&dir);
    Endpoint::load(dir.clone(), Machine::current(dir), command)
}

fn cwd(given: Option<&PathBuf>) -> Result<PathBuf, Failure> {
    let dir = match given {
        Some(d) => d.clone(),
        None => std::env::current_dir().map_err(|e| Failure::Usage(e.to_string()))?,
    };
    Ok(contextos_endpoint::paths::canonicalize_lenient(&dir))
}

/// `30m`, `2h`, `1d`, `45s` → seconds.
pub(crate) fn duration(text: &str) -> Result<u64, Failure> {
    let (number, unit) = text.split_at(text.trim_end_matches(char::is_alphabetic).len());
    let n: u64 = number
        .parse()
        .map_err(|_| Failure::Usage(format!("duration {text}: use 30m, 2h or 1d")))?;
    let scale = match unit {
        "s" => 1,
        "m" | "" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => return Err(Failure::Usage(format!("duration {text}: use s, m, h or d"))),
    };
    Ok(n.saturating_mul(scale))
}

fn user() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_else(|_| "unknown".into())
}

/// Runs `ctx endpoint …`; `hook` and `exec` print their own output.
pub(crate) fn main(command: EndpointCommand) -> ExitCode {
    match command {
        EndpointCommand::Hook { agent: _ } => hook(),
        EndpointCommand::Exec { ticket } => exec(&ticket),
        other => match run(other) {
            Ok(value) => {
                println!("{}", serde_json::to_string_pretty(&value).unwrap_or_default());
                ExitCode::SUCCESS
            }
            Err(Failure::Rejected(value)) => {
                println!("{}", serde_json::to_string_pretty(&value).unwrap_or_default());
                ExitCode::from(1)
            }
            Err(Failure::Usage(message)) => {
                eprintln!("ctx endpoint: {message}");
                ExitCode::from(2)
            }
        },
    }
}

fn hook() -> ExitCode {
    let mut input = String::new();
    let event: Value = match std::io::stdin().take(16 * 1024 * 1024).read_to_string(&mut input) {
        Ok(_) => serde_json::from_str(&input).unwrap_or(Value::Null),
        Err(_) => Value::Null,
    };
    let endpoint = endpoint();
    let answer = if event.is_null() {
        // An unreadable event cannot be decided: refuse a tool call in enforce mode.
        let enforce = endpoint.policy.mode == contextos_endpoint::policy::Mode::Enforce;
        contextos_endpoint::hook::HookAnswer {
            stdout: if enforce {
                json!({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                    "permissionDecisionReason": "ContextOS: the hook event could not be read"}})
                .to_string()
            } else {
                String::new()
            },
            exit_code: 0,
        }
    } else {
        contextos_endpoint::hook::claude_code(&endpoint, &event, now())
    };
    if !answer.stdout.is_empty() {
        println!("{}", answer.stdout);
    }
    ExitCode::from(u8::try_from(answer.exit_code).unwrap_or(1))
}

fn exec(ticket: &str) -> ExitCode {
    let executed = endpoint().execute(ticket, now());
    let _ = std::io::stdout().write_all(&executed.stdout);
    let _ = std::io::stderr().write_all(&executed.stderr);
    match &executed.outcome {
        contextos_endpoint::executor::Outcome::Refused { reason } => eprintln!("ContextOS executor refused: {reason}"),
        contextos_endpoint::executor::Outcome::Unknown { reason } => {
            eprintln!(
                "ContextOS executor: {reason}; the outcome is unknown{}",
                executed
                    .hold
                    .as_deref()
                    .map_or_else(String::new, |h| format!(" and held as {h} until reconciled"))
            );
        }
        _ => {}
    }
    if executed.redacted > 0 {
        eprintln!(
            "ContextOS executor: {} credential(s) redacted from the output",
            executed.redacted
        );
    }
    ExitCode::from(u8::try_from(executed.exit_code().clamp(0, 255)).unwrap_or(1))
}

fn run(command: EndpointCommand) -> Result<Value, Failure> {
    let dir = state_dir();
    let store = Store::new(dir.clone()).requiring_signed(endpoint().policy.approvals.require_signed);
    match command {
        EndpointCommand::Hook { .. } | EndpointCommand::Exec { .. } => unreachable!("handled in main"),
        EndpointCommand::Check {
            command,
            tool,
            input,
            cwd: dir_arg,
            session,
        } => {
            let cwd = cwd(dir_arg.as_ref())?;
            let (tool, input) = match (command, tool, input) {
                (Some(c), _, _) => ("Bash".to_string(), json!({"command": c})),
                (None, Some(t), Some(i)) => (
                    t,
                    serde_json::from_str(&i).map_err(|e| Failure::Usage(format!("--input: {e}")))?,
                ),
                _ => return Err(Failure::Usage("give --command, or --tool with --input".into())),
            };
            let endpoint = endpoint();
            let call = ToolCall {
                session_id: session.clone().unwrap_or_else(|| "ctx-check".into()),
                tool_call_id: None,
                agent: "ctx".into(),
                agent_version: None,
                tool,
                input,
                cwd: cwd.to_string_lossy().into_owned(),
            };
            let obs = observe(&call, &endpoint.policy, &endpoint.machine, endpoint.detectors());
            let state: Option<contextos_endpoint::store::SessionState> = session
                .as_deref()
                .and_then(|s| read_json(&store.session_dir(s).join("state.json")).ok().flatten());
            let view = SessionView {
                secrets: state.as_ref().is_some_and(|s| s.labels.secrets.is_some()),
                untrusted: state.as_ref().is_some_and(|s| s.labels.untrusted.is_some()),
                authorization: store.authorization_for(obs.context.repository.as_deref(), now()),
                unknown_outcomes: store.holds().into_iter().flat_map(|h| h.targets).collect(),
                in_flight: store.operations().into_iter().flat_map(|o| o.exclusive).collect(),
                mcp: None,
                approval: store
                    .approval_for(&obs.action_digest, Some(&call.session_id), now())
                    .map(|a| a.scope()),
                can_redact_output: true,
                can_rewrite_input: true,
            };
            let mut decision = decide(&obs, &endpoint.policy, &view, now());
            endpoint.apply_source(&obs, &mut decision, now());
            let value = json!({"verdict": decision.verdict, "summary": decision.summary(), "decision": decision, "observation": obs, "policy_source": endpoint.source});
            Ok(value)
        }
        EndpointCommand::Status { cwd: dir_arg } => Ok(status(&store, &cwd(dir_arg.as_ref())?)),
        EndpointCommand::Verify { cwd: dir_arg } => {
            let repo = contextos_endpoint::paths::repository_root(&cwd(dir_arg.as_ref())?);
            crate::endpoint_posture::verify(&endpoint(), repo.as_deref())
        }
        EndpointCommand::Install {
            agent: _,
            scope,
            cwd: dir_arg,
            timeout,
        } => {
            let hook_command = format!(
                "{} endpoint hook claude-code",
                shell_quote(
                    &std::env::current_exe().map_or_else(|_| "ctx".into(), |p| p.to_string_lossy().into_owned())
                )
            );
            let mut settings = json!({});
            if scope == Scope::Managed {
                contextos_endpoint::hook::install_into(&mut settings, &hook_command, timeout)
                    .map_err(Failure::Usage)?;
                settings["allowManagedHooksOnly"] = json!(true);
                return Ok(
                    json!({"install_as": coverage::settings_files(None, None)[0].1, "settings": settings,
                    "note": "merge into managed settings (or the MDM profile); a user cannot remove these hooks"}),
                );
            }
            let path = settings_path(scope, &cwd(dir_arg.as_ref())?)?;
            settings = read_json(&path).map_err(Failure::Usage)?.unwrap_or_else(|| json!({}));
            contextos_endpoint::hook::install_into(&mut settings, &hook_command, timeout).map_err(Failure::Usage)?;
            write_json(&path, &settings).map_err(Failure::Usage)?;
            Ok(json!({"installed": path, "events": contextos_endpoint::hook::EVENTS,
                "note": "user and project hooks can be removed by the user; use --scope managed for enforcement"}))
        }
        EndpointCommand::Uninstall {
            agent: _,
            scope,
            cwd: dir_arg,
        } => {
            if scope == Scope::Managed {
                return Err(Failure::Usage(
                    "managed settings are changed by an administrator".into(),
                ));
            }
            let path = settings_path(scope, &cwd(dir_arg.as_ref())?)?;
            let mut settings: Value = read_json(&path).map_err(Failure::Usage)?.unwrap_or_else(|| json!({}));
            if let Some(hooks) = settings.get_mut("hooks").and_then(Value::as_object_mut) {
                contextos_endpoint::hook::remove_ours(hooks);
            }
            write_json(&path, &settings).map_err(Failure::Usage)?;
            Ok(json!({"uninstalled": path}))
        }
        EndpointCommand::Authorize {
            task,
            environments,
            operations,
            repo,
            duration: d,
            signer,
        } => {
            let operations: Vec<OpKind> = operations
                .iter()
                .map(|o| serde_json::from_value(json!(o)).map_err(|_| Failure::Usage(format!("unknown operation {o}"))))
                .collect::<Result<_, _>>()?;
            let repo_dir = cwd(repo.as_ref())?;
            let repository = contextos_endpoint::paths::repository_root(&repo_dir).unwrap_or(repo_dir);
            let mut auth = TaskAuthorization {
                id: fresh_id("auth"),
                task,
                repository: Some(repository.to_string_lossy().into_owned()),
                environments,
                operations,
                granted_by: user(),
                granted_at: now(),
                expires_at: now() + duration(&d)?,
                kid: None,
                signature: None,
            };
            if let Some((kid, key)) = crate::endpoint_approver::signing_key(&store, &signer)? {
                contextos_endpoint::approver::sign_authorization(&mut auth, &kid, &key).map_err(Failure::Usage)?;
            }
            store.grant(&auth).map_err(Failure::Usage)?;
            Ok(json!({"authorization": auth}))
        }
        EndpointCommand::Revoke { id } => {
            let mut revoked = vec![id.clone()];
            let auth = dir.join("authorizations").join(format!("{}.json", safe(&id)));
            if contextos_contract::canonical::is_sha256_digest(&id) {
                // The waiting approval of this action, by its own id too.
                let path = dir.join("approvals").join(format!("{}.json", safe(&id)));
                if let Ok(Some(a)) = read_json::<Approval>(&path) {
                    store.revoke(&a.id(), &user(), now()).map_err(Failure::Usage)?;
                    revoked.push(a.id());
                }
                let _ = std::fs::remove_file(&path);
            } else if auth.exists() {
                std::fs::remove_file(&auth).map_err(|e| Failure::Usage(format!("{id}: {e}")))?;
            } else if !id.starts_with("apr-") {
                return Err(Failure::Usage(format!(
                    "{id}: no task authorization, approval or grant by that id"
                )));
            }
            store.revoke(&id, &user(), now()).map_err(Failure::Usage)?;
            Ok(json!({"revoked": revoked}))
        }
        EndpointCommand::Approve {
            digest,
            duration: d,
            note,
            any_session,
            session,
            signer,
        } => {
            if !contextos_contract::canonical::is_sha256_digest(&digest) {
                return Err(Failure::Usage(
                    "approve takes an action digest (sha256:…) from `ctx endpoint check` or the journal".into(),
                ));
            }
            // What the person reviewed: the approval covers those obligations, for the
            // session that asked, and nothing that arises later.
            let mut reviews = store.reviews(&digest);
            if let Some(session) = &session {
                reviews.retain(|r| &r.session_id == session);
            }
            if reviews.len() > 1 {
                let sessions: Vec<&str> = reviews.iter().map(|r| r.session_id.as_str()).collect();
                return Err(Failure::Usage(format!(
                    "several sessions asked about this action ({}); name one with --session",
                    sessions.join(", ")
                )));
            }
            let review = reviews.pop();
            if let Some(r) = &review {
                // Shown before the passphrase is asked for: what this approval covers.
                eprintln!("approving {} in session {}: {}", r.tool, r.session_id, r.summary);
                for o in &r.obligations {
                    eprintln!("  covers {}: {}", o.code, o.detail);
                }
            }
            let mut approval = Approval {
                action_digest: digest,
                granted_by: user(),
                granted_at: now(),
                expires_at: now() + duration(&d)?,
                note,
                session_id: review.as_ref().filter(|_| !any_session).map(|r| r.session_id.clone()),
                covers: review
                    .as_ref()
                    .map(|r| r.obligations.iter().map(|o| o.id.clone()).collect()),
                kid: None,
                signature: None,
            };
            let signing = crate::endpoint_approver::signing_key(&store, &signer)?;
            loop {
                if let Some((kid, key)) = &signing {
                    contextos_endpoint::approver::sign_approval(&mut approval, kid, key).map_err(Failure::Usage)?;
                }
                // The same grant made again within a second would match the one already
                // used; a later grant time makes it a new one.
                if !store.approval_used(&approval) {
                    break;
                }
                approval.granted_at += 1;
                approval.expires_at += 1;
            }
            store.approve(&approval).map_err(Failure::Usage)?;
            Ok(json!({"approval": approval, "id": approval.id(), "reviewed": review,
                "note": "single use: it covers this exact action once, and only the obligations reviewed"}))
        }
        EndpointCommand::Holds => {
            let endpoint = endpoint();
            endpoint.migrate_legacy().map_err(Failure::Usage)?;
            let recovered = store.recover(now()).map_err(Failure::Usage)?;
            Ok(json!({"holds": store.holds(), "operations": store.operations(), "recovered": recovered}))
        }
        EndpointCommand::Recover => {
            let endpoint = endpoint();
            endpoint.migrate_legacy().map_err(Failure::Usage)?;
            let recovered = store.recover(now()).map_err(Failure::Usage)?;
            Ok(json!({"recovered": recovered, "operations": store.operations()}))
        }
        EndpointCommand::Reconcile {
            hold,
            outcome,
            evidence,
            signer,
        } => {
            let held = store
                .holds()
                .into_iter()
                .find(|h| h.id == hold)
                .ok_or_else(|| Failure::Usage(format!("no hold {hold}")))?;
            let mut rec = Reconciliation {
                hold: held.id.clone(),
                operation: held.operation.clone(),
                action_digest: held.action_digest.clone(),
                outcome: match outcome {
                    Reconciled::Applied => "applied",
                    Reconciled::NotApplied => "not_applied",
                }
                .into(),
                evidence,
                by: user(),
                at: now(),
                kid: None,
                signature: None,
            };
            if let Some((kid, key)) = crate::endpoint_approver::signing_key(&store, &signer)? {
                contextos_endpoint::approver::sign_reconciliation(&mut rec, &kid, &key).map_err(Failure::Usage)?;
            }
            store.reconcile(&rec).map_err(Failure::Usage)?;
            // The record under `reconciled/` is written before the hold is released;
            // the journal entry follows, and its failure is reported, not hidden.
            store
                .with_session(&held.session_id, now(), |_, journal| {
                    journal.record(json!({"kind": "reconciled", "hold": held.id, "operation": held.operation,
                        "action_digest": held.action_digest, "outcome": rec.outcome, "evidence": rec.evidence, "by": rec.by, "kid": rec.kid}));
                })
                .map_err(|e| {
                    Failure::Usage(format!(
                        "hold {} was reconciled (record kept under reconciled/) but the session journal could not record it: {e}",
                        held.id
                    ))
                })?;
            Ok(json!({"reconciled": held.id, "outcome": rec.outcome, "signed": rec.kid.is_some()}))
        }
        EndpointCommand::Enroll { tower, token_env } => crate::endpoint_fleet::enroll(&dir, &tower, &token_env),
        EndpointCommand::Report => crate::endpoint_fleet::report(&store, &endpoint()),
        EndpointCommand::Mcp { command } => mcp(&dir, command),
        EndpointCommand::Policy { command } => policy(&dir, command),
        EndpointCommand::Approver { command } => crate::endpoint_approver::command(&store, command),
        EndpointCommand::Journal { session } => {
            let path = store.session_dir(&session).join("journal.jsonl");
            match verify_journal(&path) {
                Ok((entries, head)) => Ok(json!({"entries": entries, "head": head, "verified": true})),
                Err(e) => Err(Failure::Rejected(json!({"verified": false, "error": e}))),
            }
        }
    }
}

fn settings_path(scope: Scope, cwd: &Path) -> Result<PathBuf, Failure> {
    match scope {
        Scope::User => {
            let home = std::env::var_os("HOME").ok_or_else(|| Failure::Usage("HOME is not set".into()))?;
            Ok(PathBuf::from(home).join(".claude/settings.json"))
        }
        Scope::Project => {
            let repo = contextos_endpoint::paths::repository_root(cwd).unwrap_or_else(|| cwd.to_path_buf());
            Ok(repo.join(".claude/settings.json"))
        }
        Scope::Managed => Err(Failure::Usage("managed settings are printed, not written".into())),
    }
}

/// The policy in force, in one word.
pub(crate) fn policy_state(source: &PolicySource, now: u64) -> &'static str {
    match source {
        PolicySource::Invalid { .. } => "invalid",
        PolicySource::Signed { suspended: true, .. } => "suspended",
        PolicySource::Signed { valid_until, .. } if now > *valid_until => "stale",
        PolicySource::Signed { .. } => "active",
        PolicySource::Local { .. } => "local",
        PolicySource::Default => "default",
    }
}

fn status(store: &Store, cwd: &Path) -> Value {
    let endpoint = endpoint();
    let repo = contextos_endpoint::paths::repository_root(cwd);
    let now = now();
    json!({
        "state_dir": store.dir,
        // The deployment profile and what it changes: under `individual`, a
        // permission prompt nobody reports on is dropped at its deadline.
        "profile": endpoint.policy.profile,
        "ambiguous_prompts": if endpoint.policy.profile.holds_ambiguous_asks() { "held" } else { "dropped" },
        "policy": {"state": policy_state(&endpoint.source, now), "source": endpoint.source, "mode": endpoint.policy.mode, "digest": endpoint.policy.digest(),
            "evaluator": endpoint.policy.evaluator.as_ref().map(|e| e.name.clone()), "executor_route": endpoint.policy.executor.route,
            // What commands run under; `auto` resolves to bubblewrap on Linux where it works.
            "confinement": endpoint.policy.executor.effective_confinement(), "confinement_setting": endpoint.policy.executor.confinement,
            // Hook coverage says the agent's calls are decided; this says whether what
            // the hook cannot read (scripts, build tools, inline code) runs confined.
            "opaque_code": if endpoint.policy.executor.confines_opaque_code() { "confined" } else { "unconfined" }},
        "integrations": crate::endpoint_posture::integrations(repo.as_deref(), &endpoint),
        "device": contextos_endpoint::fleet::load_device(&store.dir).ok().flatten().map(|d| json!({"device_id": d.device_id, "tower": d.tower})),
        "holds": store.holds(),
        "operations": store.operations(),
        // Approvals and authorizations need one of these signatures; none listed means
        // any grant written to the state directory counts. `missing`: signatures are
        // required and no usable approver is listed, so no grant counts.
        "approvers": store.approvers().into_iter().map(|k| k.kid).collect::<Vec<_>>(),
        "approver_state": store.approver_state(),
        "authorizations": store.authorizations().into_iter().filter(|a| a.expires_at > now).collect::<Vec<_>>(),
    })
}

/// Installs `bundle` if it verifies under the trust file.
pub(crate) fn install_bundle(dir: &Path, bundle: &Bundle) -> Result<Value, Failure> {
    let trust: Trust = read_json(&dir.join("trust.json"))
        .map_err(Failure::Usage)?
        .unwrap_or_default();
    bundle
        .verify(&trust.keys)
        .map_err(|e| Failure::Rejected(json!({"installed": false, "error": e})))?;
    write_json(&dir.join("policy.bundle.json"), bundle).map_err(Failure::Usage)?;
    Ok(
        json!({"installed": true, "policy_digest": bundle.policy_digest, "issuer": bundle.issuer, "valid_until": bundle.valid_until, "suspended": bundle.suspended}),
    )
}

fn mcp(dir: &Path, command: McpCommand) -> Result<Value, Failure> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let (servers, cwd_arg) = match &command {
        McpCommand::Pin { servers, cwd } => (servers.clone(), cwd.clone()),
        McpCommand::Status { cwd } => (Vec::new(), cwd.clone()),
    };
    let repo = contextos_endpoint::paths::repository_root(&cwd(cwd_arg.as_ref())?);
    let current = contextos_endpoint::mcp::discover(home.as_deref(), repo.as_deref());
    if let McpCommand::Pin { .. } = command {
        let pinned = contextos_endpoint::mcp::pin(dir, &current, &servers).map_err(Failure::Usage)?;
        return Ok(json!({"pinned": pinned}));
    }
    let pins = contextos_endpoint::mcp::pins(dir);
    let mut names: Vec<&String> = current.keys().chain(pins.keys()).collect();
    names.sort();
    names.dedup();
    let rows: Vec<Value> = names
        .into_iter()
        .map(|n| json!({"server": n, "status": contextos_endpoint::mcp::status(n, &current, &pins)}))
        .collect();
    Ok(json!({"servers": rows}))
}

fn policy(dir: &Path, command: PolicyCommand) -> Result<Value, Failure> {
    match command {
        PolicyCommand::Sign {
            policy,
            issuer,
            kid,
            seed_env,
            valid_for,
            suspend,
        } => {
            let text =
                std::fs::read_to_string(&policy).map_err(|e| Failure::Usage(format!("{}: {e}", policy.display())))?;
            let parsed = contextos_endpoint::policy::Policy::parse(&text).map_err(Failure::Usage)?;
            let seed = crate::pack_sign::seed(&seed_env)?;
            let mut bundle = Bundle::sign(parsed, &issuer, &kid, &seed, now(), duration(&valid_for)?);
            if suspend {
                bundle.suspended = true;
                bundle.resign(&seed);
            }
            Ok(serde_json::to_value(&bundle).unwrap_or(Value::Null))
        }
        PolicyCommand::Trust { kid, public_key: key } => {
            let path = dir.join("trust.json");
            let mut trust: Trust = read_json(&path).map_err(Failure::Usage)?.unwrap_or_default();
            trust.keys.retain(|k| k.kid != kid);
            trust.keys.push(TrustedKey { kid, public_key: key });
            write_json(&path, &trust).map_err(Failure::Usage)?;
            Ok(json!({"trusted": trust.keys}))
        }
        PolicyCommand::Install { bundle } => {
            let parsed: Bundle = read_json(&bundle)
                .map_err(Failure::Usage)?
                .ok_or_else(|| Failure::Usage("no bundle".into()))?;
            install_bundle(dir, &parsed)
        }
        PolicyCommand::Key { kid, seed_env } => {
            Ok(json!({"kid": kid, "public_key": public_key(&crate::pack_sign::seed(&seed_env)?)}))
        }
        PolicyCommand::Show => {
            let e = endpoint();
            Ok(json!({"source": e.source, "digest": e.policy.digest(), "policy": e.policy}))
        }
    }
}
