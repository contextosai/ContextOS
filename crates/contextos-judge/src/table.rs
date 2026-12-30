//! What a decision table decides about a request, before anyone has imported it.
//!
//! The same answer as the pack `ctx import-policy` compiles from the table: a deny wins,
//! then an approval, then an allow, and what no rule is about is denied. A test in `ctx`
//! holds the two together.

use serde_json::{Value, json};

/// The decision and the rule that made it; no rule for the default.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decided {
    pub verdict: &'static str,
    pub rule: Option<String>,
}

fn holds(condition: &Value, data: &Value, allow: bool) -> bool {
    let op = condition["op"].as_str().unwrap_or_default();
    let compare = match op {
        "eq" => "==",
        "ne" => "!=",
        "gt" => ">",
        "gte" => ">=",
        "lt" => "<",
        "lte" => "<=",
        other => other,
    };
    let field = condition["field"].as_str().unwrap_or_default();
    let fact = field.split('.').fold(data, |at, part| &at[part]);
    // A fact that is missing, or no number where one is compared, never allows.
    let usable = if matches!(op, "gt" | "gte" | "lt" | "lte") {
        fact.is_number()
    } else {
        !fact.is_null()
    };
    (usable || !allow)
        && contextos_policy::predicate(&json!({compare: [{"var": field}, condition["value"]]}), data).unwrap_or(false)
}

fn matches(rule: &Value, intent: &str, data: &Value) -> bool {
    let allow = rule["effect"] == "allow";
    let role = &data["user"]["role"];
    rule["intent"].as_str().is_none_or(|i| i == intent)
        && rule["roles"]
            .as_array()
            .is_none_or(|r| r.is_empty() || r.iter().any(|r| r == "*" || r == role))
        && rule["conditions"]
            .as_array()
            .is_none_or(|all| all.iter().all(|c| holds(c, data, allow)))
}

/// What `table` decides about a request of `intent` that carries `data`:
/// `{"request": {"context": {…}}, "user": {"role", …}}`.
#[must_use]
pub fn decide(table: &Value, intent: &str, data: &Value) -> Decided {
    let rules = table["rules"].as_array().map_or(&[][..], Vec::as_slice);
    ["deny", "require_approval", "allow"]
        .into_iter()
        .find_map(|verdict| {
            let rule = rules
                .iter()
                .find(|r| r["effect"] == verdict && matches(r, intent, data))?;
            Some(Decided {
                verdict,
                rule: rule["id"].as_str().map(str::to_owned),
            })
        })
        .unwrap_or(Decided {
            verdict: "deny",
            rule: None,
        })
}
