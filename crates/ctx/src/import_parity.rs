//! Holds `contextos-judge eval`, which decides a table without importing it, to what the
//! importer makes of the same table.

use serde_json::{Value, json};

use crate::import_facts;
use crate::import_policy::parse_opa;

#[test]
fn a_table_decides_the_same_before_and_after_the_import() {
    let c = |op: &str, value: Value| json!([{"field": "request.context.n", "op": op, "value": value}]);
    let mut checked = 0;
    for effect in ["allow", "deny", "require_approval"] {
        for conditions in [
            c("lte", json!(5)),
            c("lt", json!(5)),
            c("gt", json!(5)),
            c("gte", json!(5)),
            c("eq", json!(5)),
            c("ne", json!(5)),
            c("eq", json!(true)),
            c("ne", json!("a")),
            c("in", json!(["a", 5])),
            json!([]),
        ] {
            for roles in [json!([]), json!(["*"]), json!(["agent"]), json!(["agent", "lead"])] {
                let table = json!({"package": "p", "rules": [
                    {"id": "R", "effect": effect, "intent": "x", "roles": roles, "conditions": conditions},
                    {"id": "BASE", "effect": "allow", "roles": ["lead"], "conditions": []}]});
                let (_, mut rules) = parse_opa(table.clone()).unwrap();
                import_facts::guard(&mut rules);
                for n in [
                    Value::Null,
                    json!(4),
                    json!(5),
                    json!(6),
                    json!("a"),
                    json!("5"),
                    json!(true),
                    json!(false),
                ] {
                    for (intent, role) in [("x", "agent"), ("x", "lead"), ("x", "other"), ("y", "agent")] {
                        let context = if n.is_null() { json!({}) } else { json!({"n": n}) };
                        let data = json!({"request": {"context": context}, "user": {"role": role}});
                        assert_eq!(
                            contextos_judge::table::decide(&table, intent, &data).verdict,
                            import_facts::decides(&rules, Some(intent), &data),
                            "{table} {intent} {data}"
                        );
                        checked += 1;
                    }
                }
            }
        }
    }
    assert_eq!(checked, 3 * 10 * 4 * 8 * 4);
}
