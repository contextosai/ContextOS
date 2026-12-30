//! What an imported rule does with a fact the request does not carry, and the cases
//! that show it.
//!
//! In the languages policies are imported from, comparing a fact that is not there does
//! not match. In JsonLogic it is `null`, which counts as 0: `amount <= 100` holds for a
//! request without an amount, and `!sanctioned` for one that does not say. [`guard`]
//! rewrites the condition of an allow rule so that a missing fact, or text where a number
//! belongs, never makes it match. Deny and approval rules stay as written: there a missing
//! fact can only stop the action or ask a person.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde_json::{Value, json};

use crate::import_policy::{ImportedEffect, ImportedRule};

const ORDER: [&str; 4] = ["<", "<=", ">", ">="];
const COMPARE: [&str; 7] = ["<", "<=", ">", ">=", "==", "!=", "in"];

fn operator(v: &Value) -> Option<(&str, &Value)> {
    let fields = v.as_object().filter(|f| f.len() == 1)?;
    fields.iter().next().map(|(op, args)| (op.as_str(), args))
}

fn var(v: &Value) -> Option<&str> {
    operator(v).filter(|(op, _)| *op == "var")?.1.as_str()
}

/// What must hold of `fact` before it can be compared.
fn usable(fact: &Value, op: &str, other: &Value) -> Value {
    if ORDER.contains(&op) && (other.is_number() || var(other).is_some()) {
        // Only a number is strictly equal to itself read as a number.
        json!({"===": [fact, {"+": [fact]}]})
    } else {
        json!({"!==": [fact, null]})
    }
}

/// `condition`, rewritten so that a fact that is missing or of the wrong kind makes it
/// false. `wanted` is what the part being rewritten must be for the whole to match.
fn rewrite(condition: &Value, wanted: bool) -> Value {
    let guarded = |checks: Vec<Value>| {
        if checks.is_empty() {
            return condition.clone();
        }
        if wanted {
            let mut all = checks;
            all.push(condition.clone());
            json!({"and": all})
        } else {
            // Under a negation the part must come out true for the rule not to match.
            let mut any: Vec<Value> = checks.into_iter().map(|c| json!({"!": [c]})).collect();
            any.push(condition.clone());
            json!({"or": any})
        }
    };
    let Some((op, args)) = operator(condition) else {
        return condition.clone();
    };
    match (op, args) {
        ("and" | "or", Value::Array(parts)) => {
            json!({op: parts.iter().map(|p| rewrite(p, wanted)).collect::<Vec<_>>()})
        }
        ("!", Value::Array(parts)) if parts.len() == 1 => json!({"!": [rewrite(&parts[0], !wanted)]}),
        ("!", inner) => json!({"!": [rewrite(inner, !wanted)]}),
        ("var", _) => guarded(vec![json!({"!==": [condition, null]})]),
        (op, Value::Array(sides)) if COMPARE.contains(&op) && sides.len() == 2 => {
            // A missing fact equals nothing and is in no list, so these are false as they are.
            let false_anyway = wanted && (op == "==" || (op == "in" && sides[1].is_array()));
            let checks = [(0, 1), (1, 0)]
                .into_iter()
                .filter(|(i, other)| {
                    var(&sides[*i]).is_some()
                        && !(false_anyway && !sides[*other].is_null() && var(&sides[*other]).is_none())
                })
                .map(|(i, other)| usable(&sides[i], op, &sides[other]))
                .collect();
            guarded(checks)
        }
        _ => condition.clone(),
    }
}

/// Makes every allow rule need the facts it compares.
pub(crate) fn guard(rules: &mut [ImportedRule]) {
    for rule in rules.iter_mut().filter(|r| r.effect == ImportedEffect::Allow) {
        rule.condition = rewrite(&rule.condition, true);
    }
}

/// The values worth trying for each fact `condition` compares: at the limit, beside it,
/// and absent (`null`).
fn values(condition: &Value, found: &mut BTreeMap<String, Vec<Value>>) {
    let Some((op, args)) = operator(condition) else {
        return;
    };
    let mut add = |name: &str, new: Vec<Value>| {
        let known = found.entry(name.to_owned()).or_default();
        for value in new {
            if !known.contains(&value) {
                known.push(value);
            }
        }
    };
    if op == "var" {
        if let Some(name) = args.as_str() {
            add(name, vec![json!(true), json!(false)]);
        }
        return;
    }
    if !["and", "or", "!"].contains(&op) && !COMPARE.contains(&op) {
        // The checks `guard` added.
        return;
    }
    let sides = args.as_array().map_or(std::slice::from_ref(args), Vec::as_slice);
    if COMPARE.contains(&op) && sides.len() == 2 {
        for (fact, other) in [(&sides[0], &sides[1]), (&sides[1], &sides[0])] {
            let Some(name) = var(fact) else { continue };
            add(
                name,
                match other {
                    Value::Number(n) if n.is_i64() => {
                        let n = n.as_i64().unwrap_or_default();
                        vec![json!(n), json!(n.saturating_add(1)), json!(n.saturating_sub(1))]
                    }
                    Value::Number(n) => {
                        let n = n.as_f64().unwrap_or_default();
                        vec![json!(n), json!(n + 1.0), json!(n - 1.0)]
                    }
                    Value::Bool(b) => vec![json!(b), json!(!b)],
                    Value::Array(items) => {
                        let mut all = items.clone();
                        all.push(json!("other"));
                        all
                    }
                    Value::String(s) => vec![json!(s), json!("other")],
                    _ => vec![json!("one")],
                },
            );
        }
        return;
    }
    for side in sides {
        values(side, found);
    }
}

type Facts = BTreeMap<String, Value>;

/// Sets `path` in `data`. A fact inside another fact's value is left out.
fn set(data: &mut Value, path: &str, value: &Value) {
    let mut at = data;
    for part in path.split('.') {
        if !at.is_object() {
            *at = json!({});
        }
        at = &mut at[part];
    }
    *at = value.clone();
}

fn data(facts: &Facts) -> Value {
    let mut data = json!({});
    for (path, value) in facts.iter().filter(|(_, v)| !v.is_null()) {
        set(&mut data, path, value);
    }
    data
}

fn matches(rule: &ImportedRule, intent: Option<&str>, data: &Value) -> bool {
    rule.intent.as_deref().is_none_or(|i| Some(i) == intent)
        && contextos_policy::predicate(&rule.condition, data).unwrap_or(false)
}

/// What the imported rules decide: a deny wins, then an approval, then an allow.
pub(crate) fn decides(rules: &[ImportedRule], intent: Option<&str>, data: &Value) -> &'static str {
    let any = |effect| rules.iter().any(|r| r.effect == effect && matches(r, intent, data));
    if any(ImportedEffect::Deny) {
        "deny"
    } else if any(ImportedEffect::RequireApproval) {
        "require_approval"
    } else if any(ImportedEffect::Allow) {
        "allow"
    } else {
        "deny"
    }
}

fn verdict(rules: &[ImportedRule], intent: Option<&str>, facts: &Facts) -> &'static str {
    decides(rules, intent, &data(facts))
}

/// Most combinations tried to find facts a rule matches.
const MAX_TRIED: usize = 20_000;
/// Most cases written.
const MAX_CASES: usize = 200;

/// Facts that make `rule` match, and nothing stricter if possible.
fn example(rules: &[ImportedRule], rule: &ImportedRule, all: &BTreeMap<String, Vec<Value>>) -> Option<Facts> {
    let mut own = BTreeMap::new();
    values(&rule.condition, &mut own);
    let names: Vec<&String> = own.keys().collect();
    let wanted = match rule.effect {
        ImportedEffect::Allow => "allow",
        ImportedEffect::Deny => "deny",
        ImportedEffect::RequireApproval => "require_approval",
    };
    let mut fallback = None;
    let mut index = vec![0usize; names.len()];
    for _ in 0..MAX_TRIED {
        let facts: Facts = names
            .iter()
            .zip(&index)
            .map(|(name, i)| ((*name).clone(), all[*name][*i].clone()))
            .collect();
        if matches(rule, rule.intent.as_deref(), &data(&facts)) {
            if verdict(rules, rule.intent.as_deref(), &facts) == wanted {
                return Some(facts);
            }
            fallback.get_or_insert(facts);
        }
        // The next combination, like an odometer.
        let mut place = 0;
        while place < index.len() {
            index[place] += 1;
            if index[place] < all[names[place]].len() {
                break;
            }
            index[place] = 0;
            place += 1;
        }
        if place == index.len() {
            break;
        }
    }
    fallback
}

fn say(facts: &Facts, changed: Option<&str>) -> String {
    let short = |name: &str| name.strip_prefix("request.context.").unwrap_or(name).to_owned();
    let one = |(name, value): (&String, &Value)| {
        if value.is_null() {
            format!("no {}", short(name))
        } else {
            format!("{}={value}", short(name))
        }
    };
    match changed {
        Some(name) => facts.get_key_value(name).map(one).unwrap_or_default(),
        None if facts.is_empty() => "any request".into(),
        None => facts.iter().map(one).collect::<Vec<_>>().join(", "),
    }
}

/// A `ctx test` suite that shows what the imported rules decide: for each rule a request
/// it matches, then the same request with one fact at a time at and beside its limit,
/// different, or missing. The expectations come from the imported rules, so they show
/// what was imported: whether that is what was meant is for a person to say.
pub(crate) fn suite(source: &str, tenant: &str, rules: &[ImportedRule]) -> Value {
    let mut all = BTreeMap::new();
    for rule in rules {
        values(&rule.condition, &mut all);
    }
    let first = rules.iter().find_map(|r| r.intent.clone());
    let base_intent = first.unwrap_or_else(|| source.to_owned());
    let mut tests = Vec::new();
    let mut seen = BTreeSet::new();
    let mut no_example = Vec::new();
    let mut left_out = 0;
    for rule in rules {
        let Some(mut facts) = example(rules, rule, &all) else {
            no_example.push(rule.rule_id.clone());
            continue;
        };
        let intent = rule.intent.as_deref().unwrap_or(&base_intent);
        if rule.effect != ImportedEffect::Deny {
            // What other rules ask about the same request, which this one does not say.
            let mut asked = BTreeMap::new();
            for other in rules.iter().filter(|o| o.intent.as_deref().is_none_or(|i| i == intent)) {
                values(&other.condition, &mut asked);
            }
            for name in asked.into_keys().filter(|n| n != "user.role") {
                facts.entry(name).or_insert(Value::Null);
            }
        }
        let mut cases = vec![(facts.clone(), None)];
        for name in facts.keys() {
            for value in all[name].iter().chain([&Value::Null]) {
                if facts[name] != *value {
                    let mut other = facts.clone();
                    other.insert(name.clone(), value.clone());
                    cases.push((other, Some(name.as_str())));
                }
            }
        }
        for (facts, changed) in cases {
            let decides = verdict(rules, Some(intent), &facts);
            let data = data(&facts);
            // Every run has a user with a role, so that one is never missing.
            let mut user = json!({"role": "other"});
            for (key, value) in data["user"].as_object().into_iter().flatten() {
                user[key] = value.clone();
            }
            let with = json!({
                "request": {"input": {"intent": intent, "context": data["request"]["context"].as_object().cloned().unwrap_or_default()}, "user": user},
                "run_context": {"intent": intent, "user": user},
            });
            if !seen.insert(with.to_string()) {
                continue;
            }
            if tests.len() == MAX_CASES {
                left_out += 1;
            } else {
                tests.push(json!({
                    "name": format!("{}: {} -> {decides}", rule.rule_id, say(&facts, changed)),
                    "with": with, "expect": {"verdict": decides},
                }));
            }
        }
    }
    let nobody = json!({"user_id": "user", "role": "__unmatched_role__"});
    let nothing = Facts::from([("user.role".to_owned(), nobody["role"].clone())]);
    tests.push(json!({
        "name": "a request no rule is about", "with": {"request": {"user": nobody}, "run_context": {"user": nobody}},
        "expect": {"verdict": verdict(rules, Some(&base_intent), &nothing)}
    }));
    let mut description = "What the imported policy decides, one case per line: a request each rule matches, then \
        the same with one fact changed or missing. Generated from the imported rules by `ctx import-policy`: read \
        the names and correct what is not meant."
        .to_owned();
    if !no_example.is_empty() {
        let _ = write!(
            description,
            " No request found that matches: {}.",
            no_example.join(", ")
        );
    }
    if left_out > 0 {
        let _ = write!(description, " {left_out} more cases were left out.");
    }
    json!({"suite": format!("imported-{source}"), "description": description, "base": base(&base_intent, tenant), "tests": tests})
}

/// The request and run every case starts from.
fn base(intent: &str, tenant: &str) -> Value {
    let user = json!({"user_id": "user", "role": "other"});
    let agent = json!({"agent_id": "agent", "workload_identity": "spiffe://contextos/agents/test", "role": "agent"});
    json!({
        "request": {
            "request_id": "request", "session_id": "session", "tenant_id": tenant, "user": user, "agent": agent,
            "context_pack_refs": [], "mode": "stream",
            "input": {"intent": intent, "message": "test", "channel": "test", "locale": "en", "context": {}},
            "runtime": {"plan_timeout_ms": 15000, "max_tool_calls": 8, "max_cost_cents": 25},
            "trace": {"trace_id": "4bf92f3577b34da6a3ce929d0e0e4736", "span_id": "00f067aa0ba902b7", "trace_flags": "01"}
        },
        "run_context": {
            "run_id": "run", "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736", "session_id": "session",
            "tenant_id": tenant, "user": user, "agent": agent, "intent": intent, "locale": "en",
            "safety_mode": "destructive",
            "run_budget": {
                "total_tokens": 12000,
                "bucket_tokens": {"business": 1500, "policy": 1800, "tool": 1500, "evidence": 400, "memory": 1500, "session": 2200},
                "max_tool_calls": 8, "max_replan_attempts": 2, "wall_clock_ms": 30000, "max_cost_cents": 25,
                "tokens_used": 0, "tool_calls_used": 0, "latency_ms_used": 0, "cost_cents_used": 0
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::import_cerbos::parse_cel_subset;
    use crate::import_policy::assemble_pack;
    use contextos_kernel::pack_test::{PackTestSuite, run_pack_tests};

    fn rule(id: &str, effect: ImportedEffect, condition: Value) -> ImportedRule {
        ImportedRule {
            rule_id: id.into(),
            intent: Some("support.refund".into()),
            effect,
            condition,
            approver_role: None,
            rationale: "why".into(),
        }
    }

    #[test]
    fn a_missing_or_mistyped_fact_never_satisfies_an_allow_rule() {
        let c = |context: Value| json!({"request": {"context": context}, "user": {"role": "agent"}});
        for (expression, good, bad) in [
            ("R.attr.n <= 100", json!({"n": 100}), json!({"n": 101})),
            ("100 >= R.attr.n", json!({"n": 0}), json!({"n": 101})),
            ("R.attr.n < R.attr.max", json!({"n": 1, "max": 2}), json!({"n": 1})),
            (
                "R.attr.region != 'us'",
                json!({"region": "eu"}),
                json!({"region": "us"}),
            ),
            ("!R.attr.n", json!({"n": false}), json!({"n": true})),
            ("!(R.attr.n == true)", json!({"n": false}), json!({"n": true})),
            ("!(R.attr.n > 100)", json!({"n": 100}), json!({"n": 101})),
            ("!(R.attr.n in ['a', 'b'])", json!({"n": "c"}), json!({"n": "a"})),
            ("!(R.attr.n > 100 || R.attr.n == 7)", json!({"n": 5}), json!({"n": 7})),
            ("!!(R.attr.n <= 100)", json!({"n": 5}), json!({"n": 500})),
            ("R.attr.n == true", json!({"n": true}), json!({"n": false})),
            ("R.attr.n in ['a', 'b']", json!({"n": "a"}), json!({"n": "c"})),
        ] {
            let mut rules = [rule("R", ImportedEffect::Allow, parse_cel_subset(expression).unwrap())];
            guard(&mut rules);
            let holds = |context: Value| contextos_policy::predicate(&rules[0].condition, &c(context)).unwrap();
            assert!(holds(good), "{expression}");
            assert!(!holds(bad), "{expression}");
            assert!(!holds(json!({})), "{expression} without its fact");
            assert!(!holds(json!({"n": null, "region": null})), "{expression} of null");
            if expression.contains("100") {
                for odd in [
                    json!(""),
                    json!("5"),
                    json!("lots"),
                    json!(false),
                    json!([]),
                    json!([5]),
                ] {
                    assert!(!holds(json!({"n": odd})), "{expression} of {odd}");
                }
            }
        }
        // What stops an action or asks a person is left as it was written.
        let condition = json!({"!=": [{"var": "request.context.region"}, "eu"]});
        for effect in [ImportedEffect::Deny, ImportedEffect::RequireApproval] {
            let mut rules = [rule("R", effect, condition.clone())];
            guard(&mut rules);
            assert_eq!(rules[0].condition, condition);
        }
    }

    #[test]
    fn the_starter_suite_shows_each_limit_and_passes_on_the_imported_pack() {
        let amount = |op: &str, n: i64| json!({op: [{"var": "request.context.amount"}, n]});
        let mut rules = [
            rule("SMALL", ImportedEffect::Allow, amount("<=", 100)),
            rule(
                "LARGE",
                ImportedEffect::RequireApproval,
                json!({"and": [amount(">", 100), {"in": [{"var": "user.role"}, ["agent", "lead"]]}]}),
            ),
            rule(
                "BLOCKED",
                ImportedEffect::Deny,
                json!({"==": [{"var": "request.context.blocked"}, true]}),
            ),
        ];
        guard(&mut rules);
        let pack = assemble_pack("refunds", "opa", "ctxpack.refunds", "1.0.0", "tenant_a", &rules).unwrap();
        let written = suite("refunds", "tenant_a", &rules);
        let names: Vec<&str> = written["tests"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        for expected in [
            "SMALL: amount=100, no blocked -> allow",
            "SMALL: blocked=true -> deny",
            "SMALL: amount=101 -> deny",
            "SMALL: no amount -> deny",
            "LARGE: amount=101, no blocked, user.role=\"agent\" -> require_approval",
            "BLOCKED: blocked=true -> deny",
        ] {
            assert!(names.contains(&expected), "{expected} in {names:#?}");
        }
        let suite: PackTestSuite = serde_json::from_value(written.clone()).unwrap();
        let report = run_pack_tests(&serde_json::from_value(pack).unwrap(), &suite).unwrap();
        assert_eq!(report.failed, 0, "{:#?}", report.tests);
        assert!(report.passed >= names.len());
    }
}
