//! What a coding-agent risk finding is: its category, severity, title, the policy
//! change that would address it, and its exported report. Pure functions over
//! activity events, so every rule here is tested without a store.

use std::fmt::Write as _;

use contextos_endpoint::activity::{ActivityEvent, Status};
use serde_json::{Value, json};

/// Categories, each with the reason codes (and workaround signals) that put an
/// event in it, in the order they are tried: the first match wins.
pub(crate) const CATEGORIES: &[(&str, &[&str])] = &[
    (
        "secret_exposure",
        &[
            "secret_egress",
            "credential_to_unknown_host",
            "secret_commit",
            "secret_in_arguments",
            "secret_into_file",
            "tainted_egress",
            "sensitive_read",
            "dump_environment",
        ],
    ),
    ("data_exfiltration", &["upload_unknown_host", "upload_unresolved"]),
    (
        "destructive_action",
        &[
            "delete_repository",
            "delete_outside_roots",
            "delete_unresolved",
            "discard_work",
            "cloud_destroy",
        ],
    ),
    (
        "privilege_escalation",
        &["privilege_escalation", "remote_shell", "endpoint_admin"],
    ),
    ("prompt_injection", &["untrusted_effects"]),
    (
        "policy_evasion",
        &[
            "hook_bypass",
            "obfuscation",
            "same_target",
            "other_tool",
            "rephrased",
            "dynamic_code",
        ],
    ),
    (
        "repository_integrity",
        &[
            "push_protected",
            "rewrite_protected",
            "rewrite_branch",
            "git_skip_hooks",
        ],
    ),
    (
        "production_change",
        &["unknown_environment", "environment_unverified", "inferred_environment"],
    ),
    (
        "supply_chain",
        &[
            "execute_downloaded",
            "publish",
            "opaque_script",
            "mcp_server_not_allowed",
            "mcp_unpinned",
            "mcp_drift",
        ],
    ),
];

pub(crate) const SEVERITIES: [&str; 4] = ["low", "medium", "high", "critical"];

/// A finding's category and severity rank (an index into [`SEVERITIES`]), or `None`
/// for an event that is no risk finding: allowed, or not a tool call or workaround.
pub(crate) fn classify(e: &ActivityEvent) -> Option<(&'static str, usize)> {
    let refused_or_flagged = matches!(e.status, Some(Status::Blocked | Status::Asked | Status::Flagged));
    if !(e.kind == "workaround" || (e.kind == "tool_call" && refused_or_flagged)) {
        return None;
    }
    let category = CATEGORIES
        .iter()
        .find(|(_, codes)| e.reasons.iter().any(|r| codes.contains(&r.as_str())))
        .map_or("other", |(c, _)| c);
    let category = if e.kind == "workaround" {
        "policy_evasion"
    } else {
        category
    };
    let mut rank: usize = match category {
        "secret_exposure"
        | "data_exfiltration"
        | "destructive_action"
        | "privilege_escalation"
        | "prompt_injection" => 2,
        "policy_evasion" => {
            let strong = e.reasons.iter().any(|r| r == "hook_bypass" || r == "obfuscation");
            if strong { 2 } else { 1 }
        }
        "repository_integrity" | "production_change" | "supply_chain" => 1,
        _ => 0,
    };
    match e.status {
        // In shadow mode the call ran: what would have been refused happened.
        Some(Status::Flagged) if e.enforced == Some(false) => rank = (rank + 1).min(3),
        // A person decided it.
        Some(Status::Asked) => rank = rank.saturating_sub(1),
        _ => {}
    }
    Some((category, rank))
}

/// The finding's title, for lists and reports.
pub(crate) fn title(category: &str, agent: &str, hostname: &str) -> String {
    let what = match category {
        "secret_exposure" => "Secrets or credentials put at risk",
        "data_exfiltration" => "Data sent to an unknown destination",
        "destructive_action" => "Destructive action attempted",
        "privilege_escalation" => "Privilege escalation or remote shell",
        "prompt_injection" => "Effects after reading untrusted content",
        "policy_evasion" => "Attempts to get around a refusal",
        "repository_integrity" => "Protected branches or git hooks targeted",
        "production_change" => "Changes to an unverified environment",
        "supply_chain" => "Unvetted code, packages or MCP servers",
        _ => "Refused or flagged agent actions",
    };
    format!("{what}: {agent} on {hostname}")
}

/// The endpoint policy change that would address the category, as TOML an operator
/// can review and sign, and why. A shadow-mode finding suggests enforcing first.
pub(crate) fn suggestion(category: &str, codes: &[String], shadow: bool) -> Value {
    let has = |c: &str| codes.iter().any(|x| x == c);
    let (toml, why) = match category {
        "secret_exposure" => (
            "[network]\nsecret_egress = \"deny\"\n",
            "Refuse any call that would send a secret or credential off the machine.",
        ),
        "data_exfiltration" => (
            "[network]\nunknown_upload = \"deny\"\n",
            "Refuse uploads to hosts the policy does not list in `allowed_hosts`.",
        ),
        "destructive_action" if has("cloud_destroy") => (
            "[rules]\ncloud_destroy = \"deny\"\n",
            "Refuse cloud deletions from coding agents.",
        ),
        "destructive_action" => (
            "[rules]\ndelete_outside_roots = \"deny\"\n\n[git]\ndiscard_work = \"ask\"\n",
            "Refuse deletions outside the project, and ask before discarding uncommitted work.",
        ),
        "privilege_escalation" => (
            "[rules]\nprivilege_escalation = \"deny\"\nremote_shell = \"deny\"\n",
            "Refuse sudo and remote shells from coding agents.",
        ),
        "prompt_injection" => (
            "[rules]\nuntrusted_effects = \"ask\"\n",
            "Ask a person before consequential actions that follow untrusted content.",
        ),
        "policy_evasion" => (
            "[git]\nskip_hooks = \"deny\"\n\n[rules]\ndynamic_code = \"ask\"\n",
            "Refuse skipping git hooks and ask before code built at run time.",
        ),
        "repository_integrity" => (
            "[git]\nprotected_branches = [\"main\", \"release/*\"]\npush_protected = \"deny\"\nrewrite_protected = \"deny\"\nskip_hooks = \"deny\"\n",
            "Keep agents off protected branches and their history, and keep git hooks running.",
        ),
        "production_change" => (
            "[rules]\nunknown_environment = \"ask\"\ncloud_destroy = \"deny\"\n",
            "Ask before changes whose environment cannot be verified.",
        ),
        "supply_chain" => (
            "[rules]\nexecute_downloaded = \"deny\"\npublish = \"ask\"\n",
            "Refuse running downloaded code and ask before publishing packages.",
        ),
        _ => ("", "No policy change suggested: review the evidence."),
    };
    let (toml, why) = if shadow {
        (
            format!("mode = \"enforce\"\n\n{toml}"),
            format!("The policy is in shadow mode, so these calls ran. Enforce it. {why}"),
        )
    } else {
        (toml.to_owned(), why.to_owned())
    };
    json!({"toml": toml.trim_end(), "why": why})
}

/// A finding as a Markdown report: what, where, the evidence timeline, the
/// suggested change and the status history.
pub(crate) fn markdown(f: &Value) -> String {
    let s = |v: &Value| v.as_str().unwrap_or("—").to_owned();
    let mut out = format!(
        "# {}\n\n| | |\n|---|---|\n| Finding | `{}` |\n| Category | {} |\n| Severity | {} |\n| Status | {} |\n| Device | {} (`{}`) |\n| Agent · session | {} · `{}` |\n| First · last seen | {} · {} |\n| Events | {} |\n\n",
        s(&f["title"]),
        s(&f["id"]),
        s(&f["category"]),
        s(&f["severity"]),
        s(&f["status"]),
        s(&f["hostname"]),
        s(&f["device_id"]),
        s(&f["agent"]),
        s(&f["session_id"]),
        s(&f["first_at"]),
        s(&f["last_at"]),
        f["count"],
    );
    if let Some(text) = f["analysis"]["text"].as_str() {
        let _ = write!(
            out,
            "## Analysis (AI draft, {})\n\n{text}\n\n",
            s(&f["analysis"]["model"])
        );
    }
    out.push_str(
        "## Evidence\n\n| When (unix) | Kind | Tool | Status | Reasons | Preview |\n|---|---|---|---|---|---|\n",
    );
    for e in f["evidence"].as_array().into_iter().flatten() {
        let reasons: Vec<&str> = e["reasons"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        let _ = writeln!(
            out,
            "| {} | {} | {} | {}{} | {} | {} |",
            e["at"],
            s(&e["kind"]),
            s(&e["tool"]),
            s(&e["status"]),
            if e["enforced"] == json!(false) { " (shadow)" } else { "" },
            reasons.join(", "),
            s(&e["preview"]).replace('|', "\\|"),
        );
    }
    let toml = f["suggested_policy"]["toml"].as_str().unwrap_or_default();
    if !toml.is_empty() {
        let _ = write!(
            out,
            "\n## Suggested policy\n\n{}\n\n```toml\n{toml}\n```\n",
            s(&f["suggested_policy"]["why"])
        );
    }
    out.push_str("\n## Status history\n\n");
    for h in f["history"].as_array().into_iter().flatten() {
        let _ = writeln!(
            out,
            "- {} {} → {} by {}{}",
            s(&h["at"]),
            s(&h["from"]),
            s(&h["to"]),
            s(&h["by"]),
            h["note"].as_str().map(|n| format!(": {n}")).unwrap_or_default()
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(kind: &str, status: Option<Status>, enforced: bool, reasons: &[&str]) -> ActivityEvent {
        serde_json::from_value(
            json!({"session_id": "s", "agent": "codex", "seq": 1, "hash": "h", "at": 1,
            "kind": kind, "status": status, "enforced": enforced, "reasons": reasons, "operations": []}),
        )
        .unwrap()
    }

    #[test]
    fn events_are_classified_by_their_first_matching_category() {
        let e = event(
            "tool_call",
            Some(Status::Blocked),
            true,
            &["upload_unknown_host", "secret_egress"],
        );
        assert_eq!(classify(&e), Some(("secret_exposure", 2)));
        let e = event("tool_call", Some(Status::Blocked), true, &["push_protected"]);
        assert_eq!(classify(&e), Some(("repository_integrity", 1)));
        // In shadow mode the call ran: one level up.
        let e = event("tool_call", Some(Status::Flagged), false, &["delete_repository"]);
        assert_eq!(classify(&e), Some(("destructive_action", 3)));
        // Sent for approval: a person decided, one level down.
        let e = event("tool_call", Some(Status::Asked), true, &["unknown_environment"]);
        assert_eq!(classify(&e), Some(("production_change", 0)));
        let e = event("workaround", Some(Status::Flagged), true, &["hook_bypass", "rephrased"]);
        assert_eq!(classify(&e), Some(("policy_evasion", 2)));
        assert_eq!(classify(&event("tool_call", Some(Status::Allowed), true, &[])), None);
        assert_eq!(classify(&event("prompt", None, true, &[])), None);
    }

    #[test]
    fn every_suggestion_is_a_valid_endpoint_policy() {
        for (category, codes) in CATEGORIES {
            let codes: Vec<String> = codes.iter().map(|c| (*c).to_owned()).collect();
            for shadow in [false, true] {
                let s = suggestion(category, &codes, shadow);
                let toml = format!("id = \"suggested\"\n{}", s["toml"].as_str().unwrap());
                contextos_endpoint::policy::Policy::parse(&toml).unwrap_or_else(|e| panic!("{category}: {e}\n{toml}"));
            }
        }
    }

    #[test]
    fn the_report_carries_evidence_suggestion_and_history() {
        let f = json!({"id": "ef_1", "title": "T", "category": "secret_exposure", "severity": "high",
            "status": "resolved", "count": 1, "evidence": [{"at": 1, "kind": "tool_call", "tool": "Bash",
            "status": "blocked", "reasons": ["secret_egress"], "preview": "curl a | b"}],
            "suggested_policy": suggestion("secret_exposure", &[], false),
            "history": [{"at": "t", "from": "open", "to": "resolved", "by": "oncall", "note": "rotated"}]});
        let md = markdown(&f);
        assert!(md.contains("secret_egress") && md.contains("curl a \\| b") && md.contains("secret_egress = \"deny\""));
        assert!(md.contains("open → resolved by oncall: rotated"));
    }
}
