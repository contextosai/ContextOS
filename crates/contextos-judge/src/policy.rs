//! Drafts a policy from text people wrote: a handbook page, a procedure, or Rego.
//!
//! The model writes the decision table `ctx import-policy` compiles, never a pack. Every
//! rule carries the text it comes from behind a `REVIEW:` marker, and the importer refuses
//! the table until a person has removed each one. Fixed checks then look for what models
//! get wrong: a rule its text does not support, a number that is not there, a rule that
//! allows everyone, a sentence nobody dealt with. A second reading compares the table with
//! the text. What they find goes into the draft, so that it cannot be overlooked.

use std::collections::{BTreeMap, BTreeSet};

use contextos_gateway::REVIEW_MARKER;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::judge::{Cost, Judge};
use crate::model::JudgeError;
use crate::policy_prompts as prompts;
use crate::rate::plain;

/// Long enough for some hundred rules.
const MAX_TOKENS: u32 = 32_000;

/// What requests can carry. A rule about anything else would never match.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Vocabulary {
    pub intents: BTreeSet<String>,
    pub roles: BTreeSet<String>,
    /// `request.context.…` or `user.…`.
    pub facts: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Draft {
    /// For `ctx import-policy --format opa`, once a person has reviewed it.
    pub table: Value,
    pub report: Value,
}

#[derive(Debug, Deserialize)]
struct Rule {
    id: String,
    effect: String,
    intent: String,
    roles: Vec<String>,
    conditions: Vec<Condition>,
    approver_role: String,
    quote: String,
}

#[derive(Debug, Deserialize)]
struct Condition {
    field: String,
    op: String,
    value: Value,
}

#[derive(Debug, Deserialize)]
struct Left {
    quote: String,
    why: String,
}

#[derive(Debug, Deserialize)]
struct Answer {
    rules: Vec<Rule>,
    not_translated: Vec<Left>,
    background: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct Difference {
    rule_id: String,
    kind: String,
    what: String,
}

fn words(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase()
}

/// The numbers in `text`, with thousands separators read as such.
fn numbers(text: &str) -> Vec<f64> {
    let mut found = Vec::new();
    let mut current = String::new();
    let chars: Vec<char> = text.chars().collect();
    for (i, c) in chars.iter().enumerate() {
        let digit_next = chars.get(i + 1).is_some_and(char::is_ascii_digit);
        if c.is_ascii_digit() || (*c == '.' && digit_next && !current.is_empty()) {
            current.push(*c);
        } else if !(matches!(c, ',' | '_') && digit_next && !current.is_empty()) {
            found.extend(current.parse::<f64>());
            current.clear();
        }
    }
    found.extend(current.parse::<f64>());
    found
}

fn is_fact(field: &str) -> bool {
    field
        .strip_prefix("request.context.")
        .or_else(|| field.strip_prefix("user."))
        .is_some_and(|rest| {
            rest.split('.')
                .all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
        })
}

/// Why `rule` cannot be put into the table at all.
fn unusable(rule: &Rule) -> Option<String> {
    let id = &rule.id;
    if id.is_empty() || id.len() > 64 || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return Some("its id is not a name".into());
    }
    if !["allow", "deny", "require_approval"].contains(&rule.effect.as_str()) {
        return Some(format!("its effect is {:?}", rule.effect));
    }
    rule.conditions.iter().find_map(|c| {
        let ordered = ["gt", "gte", "lt", "lte"].contains(&c.op.as_str());
        if !is_fact(&c.field) {
            Some(format!("{:?} is not a fact a request can carry", c.field))
        } else if !ordered && !["eq", "ne", "in"].contains(&c.op.as_str()) {
            Some(format!("{:?} is not a comparison", c.op))
        } else if (c.op == "in") != c.value.is_array() || (ordered && !c.value.is_number()) {
            Some(format!("{} cannot be compared with {} by {}", c.field, c.value, c.op))
        } else {
            None
        }
    })
}

/// What a reviewer has to look at in `rule`.
fn notes(rule: &Rule, source: &str, known: &Vocabulary) -> Vec<String> {
    let mut notes = Vec::new();
    let quote = words(&rule.quote);
    if quote.is_empty() || !source.contains(&quote) {
        notes.push("the quoted text is not in the policy".into());
    }
    let said = numbers(&rule.quote);
    let compared = rule.conditions.iter().flat_map(|c| match &c.value {
        Value::Array(items) => items.iter().collect::<Vec<_>>(),
        one => vec![one],
    });
    for n in compared.filter_map(Value::as_f64) {
        let has = |x: f64| said.iter().any(|s| (s - x).abs() < 1e-9);
        if has(n / 100.0) && !has(n) {
            notes.push(format!(
                "{n} is 100 times the number in the text: right only for an amount in minor units"
            ));
        } else if !has(n) {
            notes.push(format!("the number {n} is not in the quoted text"));
        }
    }
    let anyone = rule.roles.is_empty() || rule.roles.iter().any(|r| r == "*");
    if rule.effect == "allow" && anyone && rule.conditions.is_empty() {
        notes.push("it allows everyone, always".into());
    }
    if rule.effect == "allow" && rule.intent.is_empty() {
        notes.push("it allows every kind of request".into());
    }
    if rule.effect == "require_approval" && rule.approver_role.is_empty() {
        notes.push("the text does not say who approves".into());
    }
    let unknown = |what: &str, name: &str, list: &BTreeSet<String>| {
        (!list.is_empty() && !name.is_empty() && name != "*" && !list.contains(name))
            .then(|| format!("{what} {name} is not in the vocabulary, so the rule would never match"))
    };
    notes.extend(unknown("intent", &rule.intent, &known.intents));
    notes.extend(rule.roles.iter().filter_map(|r| unknown("role", r, &known.roles)));
    notes.extend(
        rule.conditions
            .iter()
            .filter_map(|c| unknown("fact", &c.field, &known.facts)),
    );
    notes
}

/// The parts of the text that must each be dealt with: sentences and list items, or the
/// lines of Rego.
fn units(text: &str, rego: bool) -> Vec<String> {
    if rego {
        return text
            .lines()
            .map(str::trim)
            .filter(|l| l.chars().any(char::is_alphanumeric))
            .filter(|l| !["#", "package ", "import "].iter().any(|p| l.starts_with(p)))
            .map(str::to_owned)
            .collect();
    }
    let mut blocks = vec![String::new()];
    for line in text.lines().map(str::trim) {
        let numbered = line.trim_start_matches(|c: char| c.is_ascii_digit());
        let item =
            line.starts_with(['-', '*', '+', '|']) || (numbered.len() < line.len() && numbered.starts_with(['.', ')']));
        if line.is_empty() || item || line.starts_with('#') {
            blocks.push(String::new());
        }
        if !line.starts_with('#') {
            let block = blocks.last_mut().expect("never empty");
            block.push_str(if item {
                line.trim_start_matches(['-', '*', '+', '|', ' '])
            } else {
                line
            });
            block.push(' ');
        }
    }
    let mut found = Vec::new();
    for block in blocks {
        let mut sentence = String::new();
        let mut chars = block.chars().peekable();
        while let Some(c) = chars.next() {
            sentence.push(c);
            if matches!(c, '.' | ';' | '!' | '?') && chars.peek().is_none_or(|n| n.is_whitespace()) {
                found.push(std::mem::take(&mut sentence));
            }
        }
        found.push(sentence);
    }
    found.retain(|s| {
        s.split_whitespace()
            .filter(|w| w.chars().any(char::is_alphabetic))
            .count()
            > 1
    });
    found
}

/// What no quote covers.
fn untouched(text: &str, rego: bool, quotes: &[String]) -> Vec<String> {
    let bare = |s: &str| words(s).trim_matches(|c: char| !c.is_alphanumeric()).to_owned();
    let quotes: Vec<String> = quotes.iter().map(|q| bare(q)).filter(|q| !q.is_empty()).collect();
    units(text, rego)
        .into_iter()
        .filter(|unit| {
            let unit = bare(unit);
            // A few words quoted from a long sentence do not deal with it.
            !quotes
                .iter()
                .any(|q| q.contains(&unit) || (unit.contains(q.as_str()) && q.len() * 2 >= unit.len()))
        })
        .collect()
}

fn row(rule: &Rule, notes: &[String]) -> Value {
    let checks = if notes.is_empty() {
        String::new()
    } else {
        format!("[check: {}] ", notes.join("; "))
    };
    let mut row = json!({
        "id": rule.id, "effect": rule.effect, "roles": rule.roles,
        "conditions": rule.conditions.iter()
            .map(|c| json!({"field": c.field, "op": c.op, "value": c.value})).collect::<Vec<_>>(),
        "rationale": format!("{REVIEW_MARKER} {checks}{}", plain(&rule.quote)),
    });
    if !rule.intent.is_empty() {
        row["intent"] = json!(rule.intent);
    }
    if rule.effect == "require_approval" && !rule.approver_role.is_empty() {
        row["approver_role"] = json!(rule.approver_role);
    }
    row
}

/// Drafts the decision table for `text`, named `package`.
pub async fn draft(
    judge: &Judge,
    package: &str,
    text: &str,
    rego: bool,
    known: &Vocabulary,
) -> Result<Draft, JudgeError> {
    if text.trim().is_empty() {
        return Err(JudgeError::Input("the policy is empty".into()));
    }
    let malformed = |e: serde_json::Error| JudgeError::Malformed(e.to_string());
    let vocabulary = json!({"intents": known.intents, "roles": known.roles, "facts": known.facts});
    let (said, cost) = judge
        .once(
            prompts::DRAFT,
            prompts::draft_schema(),
            json!({"policy": text, "language": if rego { "rego" } else { "prose" }, "vocabulary": vocabulary}),
            MAX_TOKENS,
        )
        .await?;
    let answer: Answer = serde_json::from_value(said).map_err(malformed)?;

    let source = words(text);
    let mut open = Vec::new();
    let mut kept: Vec<(&Rule, Vec<String>)> = Vec::new();
    for rule in &answer.rules {
        let twice = kept.iter().any(|(k, _)| k.id == rule.id);
        match unusable(rule).or_else(|| twice.then(|| "its id is used twice".into())) {
            Some(why) => open.push(format!(
                "left out, {why}: {} \"{}\"",
                plain(&rule.id),
                plain(&rule.quote)
            )),
            None => kept.push((rule, notes(rule, &source, known))),
        }
    }
    for left in &answer.not_translated {
        open.push(format!(
            "not translated, {}: \"{}\"",
            plain(&left.why),
            plain(&left.quote)
        ));
    }
    let quotes: Vec<String> = answer
        .rules
        .iter()
        .map(|r| &r.quote)
        .chain(answer.not_translated.iter().map(|l| &l.quote))
        .chain(&answer.background)
        .cloned()
        .collect();
    for unit in untouched(text, rego, &quotes) {
        open.push(format!("not dealt with: \"{}\"", plain(&unit)));
    }

    let second = compare(judge, text, &kept, &answer.background).await?;
    for d in &second.0 {
        let note = format!("second reading, {}: {}", d.kind, plain(&d.what));
        match kept.iter_mut().find(|(r, _)| r.id == d.rule_id) {
            Some((_, notes)) => notes.push(note),
            None => open.push(note),
        }
    }

    let mut table = json!({
        "package": package, "default_allow": false,
        "rules": kept.iter().map(|(r, n)| row(r, n)).collect::<Vec<_>>(),
    });
    if !open.is_empty() {
        // The importer takes no such field, so these have to be settled and removed too.
        table["open"] = open.iter().map(|o| json!(format!("{REVIEW_MARKER} {o}"))).collect();
    }
    let report = report(&kept, &open, &answer.background, [cost, second.1]);
    Ok(Draft { table, report })
}

/// The second reading: where the table does not say what the text says.
async fn compare(
    judge: &Judge,
    text: &str,
    kept: &[(&Rule, Vec<String>)],
    background: &[String],
) -> Result<(Vec<Difference>, Cost), JudgeError> {
    let rules: Vec<Value> = kept
        .iter()
        .map(|(r, _)| {
            let mut shown = row(r, &[]);
            if let Some(fields) = shown.as_object_mut() {
                fields.remove("rationale");
            }
            shown
        })
        .collect();
    let (said, cost) = judge
        .once(
            prompts::CHECK,
            prompts::check_schema(),
            json!({"policy": text, "rules": rules, "treated_as_background": background}),
            MAX_TOKENS,
        )
        .await?;
    let differences =
        serde_json::from_value(said["differences"].clone()).map_err(|e| JudgeError::Malformed(e.to_string()))?;
    Ok((differences, cost))
}

fn report(kept: &[(&Rule, Vec<String>)], open: &[String], background: &[String], costs: [Cost; 2]) -> Value {
    let mut facts: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for (rule, _) in kept {
        for c in &rule.conditions {
            facts.entry(&c.field).or_default().insert(&rule.id);
        }
    }
    let named = |f: fn(&Rule) -> Vec<&String>| -> BTreeSet<&String> {
        kept.iter().flat_map(|(r, _)| f(r)).filter(|n| !n.is_empty()).collect()
    };
    let to_check: BTreeMap<&str, &Vec<String>> = kept
        .iter()
        .filter(|(_, n)| !n.is_empty())
        .map(|(r, n)| (r.id.as_str(), n))
        .collect();
    json!({
        "rules": kept.len(), "to_check": to_check, "open": open,
        "background": background.iter().map(|b| plain(b)).collect::<Vec<_>>(),
        // Names the gateway must be sent, or the rules that use them never match.
        "requests_must_carry": {
            "intents": named(|r| vec![&r.intent]), "roles": named(|r| r.roles.iter().collect()), "facts": facts,
        },
        "input_tokens": costs.iter().map(|c| c.input_tokens).sum::<u64>(),
        "output_tokens": costs.iter().map(|c| c.output_tokens).sum::<u64>(),
    })
}
