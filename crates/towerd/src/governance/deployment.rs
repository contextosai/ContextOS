//! Findings for the particular replica observed by the source collector.
use super::{Finding, Value};

pub(super) fn findings(out: &mut Vec<Finding>, id: &str, deployment: &Value) {
    let policy = &deployment["release_policy"];
    if matches!(policy["state"].as_str(), Some("mismatch" | "unavailable")) {
        out.push(Finding {
            id:format!("release_policy_drift:{id}"),rule:"release_policy_drift".into(),
            severity:"critical",agent:None,source:Some(id.to_owned()),
            title:format!("Release policy cannot be confirmed on {id}"),
            detail:"The observed replica cannot verify the active release policy. New governed work is blocked.".into(),
            remediation:"Check shared storage and compare the replica's release settings with the approved digest. Route work to a matching replica.".into(),
            evidence:policy.clone(),waiver:None,
        });
    }
    for q in deployment["quarantined_tools"]
        .as_array()
        .into_iter()
        .flatten()
        .take(64)
    {
        let capability = q["capability_id"].as_str().unwrap_or("?");
        out.push(Finding {
            id: format!("tool_quarantined:{}:{capability}", id),
            rule: "tool_quarantined".into(),
            severity: "high",
            agent: None,
            source: Some(id.to_owned()),
            title: format!("{capability} is quarantined in {}", id),
            detail: format!(
                "Its upstream tool changed from the reviewed definition (since {}); calls are refused until it is \
                     re-pinned or released, even if the provider changes it back.",
                q["since"].as_str().unwrap_or("?")
            ),
            remediation: "Review the upstream change. Re-pin the reviewed new definition (--pin-mcp-tools), or \
                              release it with a reason (POST /v1/upstream/quarantine/release) if it was benign."
                .into(),
            evidence: q.clone(),
            waiver: None,
        });
    }
}

#[test]
fn flags_only_unhealthy_observations() {
    for state in ["unmanaged", "matched", "mismatch", "unavailable"] {
        let mut out = Vec::new();
        findings(&mut out, "eu", &serde_json::json!({"release_policy":{"state":state}}));
        assert_eq!(out.len(), usize::from(matches!(state, "mismatch" | "unavailable")));
    }
}
