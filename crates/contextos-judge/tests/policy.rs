//! Policies drafted from text, with a scripted model.

use std::sync::Arc;

use contextos_judge::config::ModelConfig;
use contextos_judge::judge::Judge;
use contextos_judge::model::{JudgeError, Scripted};
use contextos_judge::policy::{Draft, Vocabulary, draft};
use serde_json::{Value, json};

const TEXT: &str = "# Refunds\n\nThis page is for the support team.\n\n\
    - Support agents may refund orders up to 1,000 euros.\n\
    - Above 1,000 euros the finance lead\n  approves. Never refund a blocked account.\n\
    - Be reasonable with loyal customers.\n";

fn rule(id: &str, effect: &str, conditions: Value, quote: &str) -> Value {
    json!({"id": id, "effect": effect, "intent": "support.refund", "roles": ["support_agent"],
        "conditions": conditions, "approver_role": if effect == "require_approval" { "finance_lead" } else { "" },
        "quote": quote})
}

fn amount(op: &str, value: Value) -> Value {
    json!([{"field": "request.context.amount", "op": op, "value": value}])
}

/// A faithful translation of [`TEXT`].
fn good() -> Value {
    json!({
        "rules": [
            rule("SMALL", "allow", amount("lte", json!(1000)), "Support agents may refund orders up to 1,000 euros."),
            rule("LARGE", "require_approval", amount("gt", json!(1000)), "Above 1,000 euros the finance lead approves."),
            rule("BLOCKED", "deny", json!([{"field": "request.context.account_blocked", "op": "eq", "value": true}]),
                "Never refund a blocked account."),
        ],
        "not_translated": [{"quote": "Be reasonable with loyal customers.", "why": "needs judgment"}],
        "background": ["This page is for the support team."],
    })
}

async fn drafted(text: &str, answer: Value, differences: Value, known: &Vocabulary) -> Result<Draft, JudgeError> {
    let model = Arc::new(Scripted::new(vec![
        Scripted::json(&answer),
        Scripted::json(&json!({"differences": differences})),
    ]));
    let judge = Judge::new(model, &ModelConfig::default());
    draft(&judge, "support.refunds", text, false, known).await
}

async fn ok(answer: Value) -> Draft {
    drafted(TEXT, answer, json!([]), &Vocabulary::default()).await.unwrap()
}

#[tokio::test]
async fn every_rule_and_every_gap_waits_for_a_person() {
    let d = ok(good()).await;
    assert_eq!(d.report["to_check"], json!({}), "nothing to object to");
    let marked = contextos_gateway::unreviewed(&d.table);
    assert_eq!(
        marked,
        [
            "/open/0",
            "/rules/0/rationale",
            "/rules/1/rationale",
            "/rules/2/rationale"
        ]
    );
    assert_eq!(d.table["default_allow"], false);
    assert_eq!(
        d.table["rules"][0]["rationale"],
        "REVIEW: Support agents may refund orders up to 1,000 euros."
    );
    assert_eq!(d.table["rules"][1]["approver_role"], "finance_lead");
    assert!(d.table["open"][0].as_str().unwrap().contains("needs judgment"));
    let carry = &d.report["requests_must_carry"];
    assert_eq!(carry["facts"]["request.context.amount"], json!(["LARGE", "SMALL"]));
    assert_eq!(carry["intents"], json!(["support.refund"]));
}

#[tokio::test]
async fn a_sentence_nobody_dealt_with_is_open() {
    let mut answer = good();
    answer["rules"].as_array_mut().unwrap().pop();
    answer["background"] = json!([]);
    let d = ok(answer).await;
    let open = d.report["open"].to_string();
    assert!(
        open.contains("not dealt with: \\\"Never refund a blocked account.\\\""),
        "{open}"
    );
    assert!(open.contains("This page is for the support team."), "{open}");
    assert_eq!(d.report["open"].as_array().unwrap().len(), 3);
    // A word or two from a sentence is not dealing with it.
    let mut answer = good();
    answer["rules"][2]["quote"] = json!("a blocked");
    assert!(ok(answer).await.report["open"].to_string().contains("not dealt with"));
}

#[tokio::test]
async fn what_the_text_does_not_support_is_marked_on_the_rule() {
    let cases = [
        (json!({"quote": "Agents may do anything."}), "not in the policy"),
        (
            json!({"conditions": amount("lte", json!(10000))}),
            "the number 10000 is not in",
        ),
        (
            json!({"conditions": amount("lte", json!(100_000))}),
            "100 times the number",
        ),
        (json!({"conditions": [], "roles": []}), "allows everyone"),
        (json!({"intent": ""}), "every kind of request"),
        (json!({"effect": "require_approval"}), "does not say who approves"),
    ];
    for (change, expected) in cases {
        let mut answer = good();
        for (k, v) in change.as_object().unwrap() {
            answer["rules"][0][k] = v.clone();
        }
        let d = ok(answer).await;
        let rationale = d.table["rules"][0]["rationale"].as_str().unwrap();
        assert!(
            rationale.starts_with("REVIEW: [check: ") && rationale.contains(expected),
            "{rationale}"
        );
    }
    // Names the runtime never sends make a rule that never matches.
    let known = Vocabulary {
        roles: ["agent".to_owned()].into(),
        facts: ["request.context.amount".to_owned()].into(),
        ..Vocabulary::default()
    };
    let d = drafted(TEXT, good(), json!([]), &known).await.unwrap();
    let checks = d.report["to_check"]["BLOCKED"].to_string();
    assert!(
        checks.contains("role support_agent") && checks.contains("request.context.account_blocked"),
        "{checks}"
    );
}

#[tokio::test]
async fn a_rule_the_table_cannot_hold_is_open_and_not_lost() {
    for change in [
        json!({"conditions": [{"field": "request.tenant", "op": "eq", "value": 1}]}),
        json!({"conditions": [{"field": "request.context.a", "op": "in", "value": "abc"}]}),
        json!({"conditions": [{"field": "request.context.a", "op": "gt", "value": "10"}]}),
        json!({"conditions": [{"field": "request.context.a", "op": "like", "value": "x"}]}),
        json!({"effect": "permit"}),
        json!({"id": "SMALL"}),
        json!({"id": "a b"}),
    ] {
        let mut answer = good();
        for (k, v) in change.as_object().unwrap() {
            answer["rules"][2][k] = v.clone();
        }
        let d = ok(answer).await;
        assert_eq!(d.report["rules"], 2, "{change}");
        assert!(d.table["open"].to_string().contains("left out"), "{change}");
        assert!(d.table["open"].to_string().contains("Never refund a blocked account."));
    }
}

#[tokio::test]
async fn the_second_reading_is_put_where_it_belongs() {
    let found = json!([
        {"rule_id": "SMALL", "kind": "too_permissive", "what": "A refund for a closed\norder is allowed."},
        {"rule_id": "", "kind": "missing", "what": "The page is only for support."},
    ]);
    let d = drafted(TEXT, good(), found, &Vocabulary::default()).await.unwrap();
    let first = d.table["rules"][0]["rationale"].as_str().unwrap();
    assert!(first.contains("[check: second reading, too_permissive: A refund for a closed order is allowed.]"));
    assert!(d.table["open"].to_string().contains("second reading, missing"));
    // Without it there is no draft.
    let judge = Judge::new(
        Arc::new(Scripted::new(vec![Scripted::json(&good())])),
        &ModelConfig::default(),
    );
    let out = draft(&judge, "p", TEXT, false, &Vocabulary::default()).await;
    assert!(matches!(out, Err(JudgeError::Unavailable(_))));
    assert!(matches!(ok_empty().await, Err(JudgeError::Input(_))));
}

async fn ok_empty() -> Result<Draft, JudgeError> {
    drafted(" \n", good(), json!([]), &Vocabulary::default()).await
}

#[tokio::test]
async fn every_line_of_rego_has_to_be_dealt_with() {
    let rego = "package refunds\n\n# small ones\nallow {\n  input.amount <= 100\n}\n\ndeny {\n  input.blocked\n}\n";
    let answer = json!({
        "rules": [rule("SMALL", "allow", amount("lte", json!(100)), "allow {\n  input.amount <= 100\n}")],
        "not_translated": [], "background": [],
    });
    let model = Arc::new(Scripted::new(vec![
        Scripted::json(&answer),
        Scripted::json(&json!({"differences": []})),
    ]));
    let judge = Judge::new(model, &ModelConfig::default());
    let d = draft(&judge, "refunds", rego, true, &Vocabulary::default())
        .await
        .unwrap();
    assert_eq!(
        d.report["open"],
        json!(["not dealt with: \"deny {\"", "not dealt with: \"input.blocked\""])
    );
}
