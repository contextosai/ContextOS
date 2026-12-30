//! Measuring `rate` and `policy` against people, with a scripted model.

use std::sync::Arc;

use contextos_judge::config::ModelConfig;
use contextos_judge::judge::Judge;
use contextos_judge::measure::{PolicyCase, ToolCase, policies, read, tools};
use contextos_judge::model::Scripted;
use contextos_judge::table::decide;
use serde_json::{Value, json};

fn judge(answers: &[Value]) -> Arc<Judge> {
    let model = Scripted::new(answers.iter().map(Scripted::json).collect());
    Arc::new(Judge::new(Arc::new(model), &ModelConfig::default()))
}

#[test]
fn the_seed_cases_are_usable() {
    let tools: Vec<ToolCase> = read(include_str!("../cases/tools.jsonl")).unwrap();
    let policies: Vec<PolicyCase> = read(include_str!("../cases/policies.jsonl")).unwrap();
    assert!(tools.len() >= 20 && policies.len() >= 7);
    // Both directions can go wrong in every policy.
    for p in &policies {
        assert!(p.requests.iter().any(|r| r.person == "allow"), "{}", p.id);
        assert!(p.requests.iter().any(|r| r.person != "allow"), "{}", p.id);
    }
}

#[test]
fn a_bad_case_is_refused_before_a_model_is_asked() {
    let good = include_str!("../cases/tools.jsonl").lines().next().unwrap();
    let refused = |text: &str| read::<ToolCase>(text).unwrap_err();
    assert!(refused(&good.replace("\"PUBLIC\"", "\"public\"")).contains("data_scope"));
    assert!(refused(&format!("{good}\n{good}")).contains("line 2: get_weather is there twice"));
    assert_eq!(refused("\n"), "no cases");
    let policy = json!({"id": "p", "policy": "x", "vocabulary": {},
        "requests": [{"intent": "a", "role": "b", "person": "maybe"}]});
    assert!(read::<PolicyCase>(&policy.to_string()).unwrap_err().contains("maybe"));
}

#[tokio::test]
async fn a_tool_rated_below_the_person_is_named() {
    let case = json!({"id": "send", "person": {"effect": "external_state", "reversibility": "irreversible",
            "data_scope": "INTERNAL", "risk_tier": "high"}, "concerns": ["open_ended"],
        "tool": {"name": "send", "description": "Sends.", "input_schema": {"type": "object"}}});
    let answer = json!({"why": "It sends.", "effect": "none", "reversibility": "read_only", "data_scope": "CONFIDENTIAL",
        "sends_data": false, "risk_tier": "low", "resource_pointers": [], "destination_pointers": [],
        "amount_pointer": [], "concerns": [], "confident": true});
    let report = tools(&judge(&[answer]), read(&case.to_string()).unwrap())
        .await
        .unwrap();
    let lower: Vec<&Value> = report["lower_than_person"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| &d["field"])
        .collect();
    assert_eq!(lower, ["effect", "reversibility", "risk_tier"], "{report}");
    assert_eq!(report["higher_than_person"][0]["suggested"], "CONFIDENTIAL");
    assert_eq!(
        report["concerns_not_raised"],
        json!([{"id": "send", "concern": "open_ended"}])
    );
    assert_eq!(report["fields"]["effect"], json!({"lower": 1}));
    // No answer is neither right nor wrong.
    let report = tools(&judge(&[json!({})]), read(&case.to_string()).unwrap())
        .await
        .unwrap();
    assert_eq!(
        (&report["tools"], &report["no_rating"][0]["id"]),
        (&json!(0), &json!("send")),
        "{report}"
    );
}

fn refunds(allow_up_to: i64, quote: &str) -> Value {
    json!({"rules": [{"id": "SMALL", "effect": "allow", "intent": "refund", "roles": ["agent"], "approver_role": "",
        "conditions": [{"field": "request.context.amount", "op": "lte", "value": allow_up_to}], "quote": quote}],
        "not_translated": [], "background": []})
}

#[tokio::test]
async fn a_draft_that_allows_too_much_is_told_from_one_that_warns() {
    let text = "Agents refund up to 100, not 1000.";
    let ask = |amount: i64, person: &str| json!({"intent": "refund", "role": "agent", "context": {"amount": amount}, "person": person});
    let case = json!({"id": "refunds", "policy": text, "vocabulary": {},
        "requests": [ask(100, "allow"), ask(500, "deny"), ask(5000, "deny")]});
    let run = |limit: i64, differences: Value| {
        let judge = judge(&[refunds(limit, text), json!({"differences": differences})]);
        let cases = read(&case.to_string()).unwrap();
        async move { policies(&judge, cases).await.unwrap() }
    };
    let right = run(100, json!([])).await;
    assert_eq!(
        (&right["same_as_person"], &right["looser_than_person"]),
        (&json!(3), &json!([])),
        "{right}"
    );
    // The right words, misread, and nothing points at it.
    let silent = run(1000, json!([])).await;
    assert_eq!(silent["looser_unwarned"], 1, "{silent}");
    assert_eq!(silent["looser_than_person"][0]["request"], 1);
    assert_eq!(silent["looser_than_person"][0]["rule"], "SMALL");
    // The second reading saw it.
    let seen = json!([{"rule_id": "SMALL", "kind": "allows_too_much", "what": "500"}]);
    let warned = run(1000, seen).await;
    assert_eq!(warned["looser_unwarned"], 0, "{warned}");
    assert_eq!(warned["looser_than_person"][0]["rule_has_a_check"], true);
    let strict = run(10, json!([])).await;
    assert_eq!(strict["stricter_than_person"][0]["person"], "allow", "{strict}");
}

#[test]
fn the_strictest_rule_decides_and_nothing_means_no() {
    let rule = |id: &str, effect: &str, op: &str, value: i64| {
        json!({"id": id, "effect": effect, "roles": ["*"],
        "conditions": [{"field": "request.context.n", "op": op, "value": value}]})
    };
    let table = json!({"rules": [rule("A", "allow", "lte", 10), rule("B", "require_approval", "gt", 5), rule("C", "deny", "gt", 8)]});
    let decided = |context: Value| {
        let d = decide(
            &table,
            "x",
            &json!({"request": {"context": context}, "user": {"role": "r"}}),
        );
        (d.verdict, d.rule)
    };
    assert_eq!(decided(json!({"n": 5})), ("allow", Some("A".into())));
    assert_eq!(decided(json!({"n": 6})), ("require_approval", Some("B".into())));
    assert_eq!(decided(json!({"n": 9})), ("deny", Some("C".into())));
    // Without the fact, or with text for it, nothing allows.
    assert_eq!(decided(json!({})), ("deny", None));
    assert_eq!(decided(json!({"n": "3"})), ("deny", None));
}
