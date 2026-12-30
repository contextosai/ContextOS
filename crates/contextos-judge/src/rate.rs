//! Suggests how risky a tool is, for the person who reviews its capability manifest.
//!
//! `ctx init-tool` drafts a manifest with every decision left as a `REVIEW:` string. This
//! reads such a draft, asks a model what the tool does, and writes its suggestion into
//! those strings. They stay `REVIEW:` strings, so no runtime loads the manifest until a
//! person has decided each one.
//!
//! A tool's description is written by whoever runs its server, so it may lie to the model.
//! Fixed rules therefore check each answer and can only raise it ([`check`]).
//!
//! What a person already decided is never changed or shown to the model. It is compared
//! with the suggestion instead, which measures the model and points at reviews worth a
//! second look.

use std::collections::BTreeSet;

use contextos_gateway::{REVIEW_MARKER, destructive_verb};
use contextos_kernel::action_risk::{parse_risk, project_action_risk};
use serde_json::{Map, Value, json};

use crate::judge::Judge;
use crate::model::JudgeError;
use crate::prompts;

/// The values of each rated field, from least to most risky.
pub const EFFECTS: [&str; 4] = ["none", "local_state", "external_state", "physical_world"];
pub const REVERSIBILITY: [&str; 4] = ["read_only", "reversible", "compensatable", "irreversible"];
pub const DATA: [&str; 4] = ["PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED"];
/// `prohibited` is an organization's choice, so it is never suggested.
pub const TIERS: [&str; 3] = ["low", "limited", "high"];
const LIMITED: usize = 1;
const HIGH: usize = 2;
const EXTERNAL: usize = 2;
const COMPENSATABLE: usize = 2;
const IRREVERSIBLE: usize = 3;
const RESTRICTED: usize = 3;

/// What a suggestion starts with.
const SUGGESTED: &str = "suggested";

/// Longest explanation passed on, in characters.
const MAX_WHY: usize = 400;

/// What the model says a tool is, and what the rules made of it. Levels are positions in
/// the lists above.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rating {
    pub effect: usize,
    pub reversibility: usize,
    pub data: usize,
    pub tier: usize,
    pub sends_data: bool,
    pub resources: BTreeSet<String>,
    pub destinations: BTreeSet<String>,
    pub amount: Option<String>,
    pub concerns: BTreeSet<String>,
    pub confident: bool,
    /// The name, a hint or the HTTP method says that it destroys something.
    pub destroys: bool,
    pub why: String,
    /// What the rules changed, and why.
    pub rules: Vec<String>,
}

/// A manifest with suggestions, and the report on it.
#[derive(Debug, Clone, PartialEq)]
pub struct Rated {
    /// The document given, in the same form, with suggestions in its `REVIEW:` strings.
    pub document: Value,
    /// Whether anything in it was still to be reviewed.
    pub draft: bool,
    pub report: Value,
}

/// The manifest in `document`: itself, or under `manifest` as `ctx init-tool --openapi`
/// writes it.
fn manifest(document: &Value) -> Result<&Value, JudgeError> {
    let m = document.get("manifest").filter(|m| m.is_object()).unwrap_or(document);
    if m["capability_id"].is_string() && m["protocol_tool"].is_string() {
        Ok(m)
    } else {
        Err(JudgeError::Input("not a capability manifest".into()))
    }
}

/// Whether a person still has to decide something in the manifest.
#[must_use]
pub fn is_draft(document: &Value) -> bool {
    manifest(document).is_ok_and(|m| !contextos_gateway::unreviewed(m).is_empty())
}

fn to_review(v: &Value) -> Option<&str> {
    v.as_str()?.trim_start().strip_prefix(REVIEW_MARKER).map(str::trim)
}

/// What the model is shown: what the server says about the tool, and nothing a person has
/// decided.
fn evidence(document: &Value, m: &Value) -> Value {
    json!({
        "tool": m["protocol_tool"],
        "capability": m["capability_id"],
        "server_text": m["description"],
        "hints": to_review(&m["action_risk"]["effect"]),
        "http_method": document["adapter_route"]["method"],
        "arguments": m["input_schema"],
        "result": m["output_schema"],
    })
}

/// The type of the argument `pointer` names in `schema`, if it names one.
fn argument<'a>(schema: &'a Value, pointer: &str) -> Option<&'a Value> {
    let mut at = schema;
    for part in pointer.strip_prefix('/')?.split('/') {
        at = at.get("properties")?.get(part.replace("~1", "/").replace("~0", "~"))?;
    }
    Some(&at["type"])
}

fn is_type(found: &Value, wanted: &str) -> bool {
    found == wanted || found.as_array().is_some_and(|t| t.iter().any(|t| t == wanted))
}

/// Applies the fixed rules to what the model said. They raise a level or drop a pointer,
/// and never lower anything.
fn check(r: &mut Rating, document: &Value, m: &Value) {
    let mut notes = Vec::new();
    // A pointer to nothing would bind nothing.
    let schema = &m["input_schema"];
    for pointers in [&mut r.resources, &mut r.destinations] {
        pointers.retain(|p| {
            let ok = argument(schema, p).is_some_and(|t| is_type(t, "string"));
            if !ok {
                notes.push(format!("{p} left out: not a text argument of the tool"));
            }
            ok
        });
    }
    r.amount = r.amount.take().filter(|p| {
        let ok = argument(schema, p).is_some_and(|t| is_type(t, "integer"));
        if !ok {
            notes.push(format!(
                "{p} left out as amount: not a whole-number argument of the tool"
            ));
        }
        ok
    });

    let mut raise = |level: &mut usize, to: usize, names: &[&str], why: &str| {
        if *level < to {
            notes.push(format!("{} instead of {}: {why}", names[to], names[*level]));
            *level = to;
        }
    };
    let name = m["protocol_tool"].as_str().unwrap_or_default();
    let id = m["capability_id"].as_str().unwrap_or_default();
    let local = id.split_once('.').map_or(id, |(_, local)| local);
    let hints = to_review(&m["action_risk"]["effect"]).unwrap_or_default();
    let method = document["adapter_route"]["method"].as_str().unwrap_or_default();

    let destroys = if let Some(verb) = destructive_verb(name).or_else(|| destructive_verb(local)) {
        Some(format!("the name says \"{verb}\""))
    } else if hints.contains("destructiveHint=true") {
        Some("the server says that it is destructive".into())
    } else {
        method
            .eq_ignore_ascii_case("DELETE")
            .then(|| "the HTTP method is DELETE".into())
    };
    r.destroys = destroys.is_some();
    if let Some(why) = &destroys {
        let to = if r.effect == 0 { HIGH } else { LIMITED };
        raise(&mut r.tier, to, &TIERS, why);
        raise(&mut r.effect, 1, &EFFECTS, why);
        raise(&mut r.reversibility, COMPENSATABLE, &REVERSIBILITY, why);
    }
    if ["PUT", "PATCH"].iter().any(|w| method.eq_ignore_ascii_case(w)) {
        raise(&mut r.effect, EXTERNAL, &EFFECTS, "the HTTP method changes something");
    }
    if r.amount.is_some() {
        raise(&mut r.effect, EXTERNAL, &EFFECTS, "it has an amount");
    }
    // Nothing is undone that was not done, and what was done is not a read.
    if r.reversibility > 0 {
        raise(&mut r.effect, 1, &EFFECTS, "a read has nothing to reverse");
    }
    if r.effect > 0 && r.reversibility == 0 {
        raise(
            &mut r.reversibility,
            IRREVERSIBLE,
            &REVERSIBILITY,
            "it has an effect, and nothing says how to undo it",
        );
    }

    if r.effect >= EXTERNAL {
        raise(&mut r.tier, LIMITED, &TIERS, "it changes something outside the agent");
    }
    if r.data == RESTRICTED {
        raise(&mut r.tier, LIMITED, &TIERS, "it handles restricted data");
    }
    for (applies, why) in [
        (r.effect > EXTERNAL, "it acts on the physical world"),
        (r.reversibility == IRREVERSIBLE, "it cannot be undone"),
        (r.amount.is_some(), "it has an amount"),
        (r.data == RESTRICTED && r.sends_data, "it sends restricted data out"),
        (!r.concerns.is_empty(), "there are concerns about it"),
        (!r.confident, "the model was not sure"),
    ] {
        if applies {
            raise(&mut r.tier, HIGH, &TIERS, why);
        }
    }
    r.rules = notes;
}

fn level(v: &Value, names: &[&str]) -> Option<usize> {
    let said = v.as_str()?;
    names.iter().position(|n| n.eq_ignore_ascii_case(said))
}

fn parse(v: &Value) -> Result<Rating, JudgeError> {
    let bad = |what: &str| JudgeError::Malformed(what.to_owned());
    let strings = |field: &str| -> Result<BTreeSet<String>, JudgeError> {
        v[field]
            .as_array()
            .ok_or_else(|| bad(field))?
            .iter()
            .map(|s| s.as_str().map(plain).ok_or_else(|| bad(field)))
            .collect()
    };
    let concerns = strings("concerns")?;
    if concerns.iter().any(|c| !prompts::TOOL_CONCERNS.contains(&c.as_str())) {
        return Err(bad("concerns"));
    }
    let mut amount = strings("amount_pointer")?;
    if amount.len() > 1 {
        return Err(bad("amount_pointer"));
    }
    Ok(Rating {
        effect: level(&v["effect"], &EFFECTS).ok_or_else(|| bad("effect"))?,
        reversibility: level(&v["reversibility"], &REVERSIBILITY).ok_or_else(|| bad("reversibility"))?,
        data: level(&v["data_scope"], &DATA).ok_or_else(|| bad("data_scope"))?,
        tier: level(&v["risk_tier"], &TIERS).ok_or_else(|| bad("risk_tier"))?,
        sends_data: v["sends_data"].as_bool().ok_or_else(|| bad("sends_data"))?,
        resources: strings("resource_pointers")?,
        destinations: strings("destination_pointers")?,
        amount: amount.pop_first(),
        concerns,
        confident: v["confident"].as_bool().ok_or_else(|| bad("confident"))?,
        destroys: false,
        why: plain(v["why"].as_str().ok_or_else(|| bad("why"))?),
        rules: Vec::new(),
    })
}

/// One bounded line: the model may repeat text the server wrote.
pub(crate) fn plain(text: &str) -> String {
    let words: Vec<&str> = text.split(|c: char| c.is_whitespace() || c.is_control()).collect();
    let line: String = words
        .into_iter()
        .filter(|w| !w.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    line.chars().filter(|c| !invisible(*c)).take(MAX_WHY).collect()
}

/// Characters that hide or reorder text for the person reading it.
fn invisible(c: char) -> bool {
    matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
        | '\u{feff}' | '\u{ad}' | '\u{e0000}'..='\u{e007f}')
}

impl Rating {
    /// The least `approval_mode` the suggested risk allows for a service calling an API,
    /// and what `ctx manifest` expects of a tool named like a destructive call.
    fn approval_mode(&self) -> Value {
        if self.destroys {
            return json!("destructive");
        }
        parse_risk(&json!({
            "effect": EFFECTS[self.effect], "authority": "service",
            "reversibility": REVERSIBILITY[self.reversibility], "interaction": "api",
            "data_scope": DATA[self.data],
        }))
        .map_or(Value::Null, |risk| json!(project_action_risk(&risk)))
    }

    fn shown(&self) -> Value {
        json!({
            "effect": EFFECTS[self.effect], "reversibility": REVERSIBILITY[self.reversibility],
            "data_scope": DATA[self.data], "risk_tier": TIERS[self.tier],
            "approval_mode": self.approval_mode(), "sends_data": self.sends_data,
            "resource_pointers": self.resources, "destination_pointers": self.destinations,
            "amount_pointer": self.amount,
        })
    }
}

/// Puts `suggestion` first in the `REVIEW:` string at `slot`; what a person decided stays.
fn suggest(slot: &mut Value, suggestion: &str) {
    if let Some(rest) = to_review(slot) {
        *slot = json!(format!("{REVIEW_MARKER} {SUGGESTED} {suggestion}; {rest}"));
    }
}

fn list(pointers: &BTreeSet<String>) -> String {
    json!(pointers).to_string()
}

fn fill(m: &mut Map<String, Value>, r: &Rating) {
    for (field, value) in [
        ("effect", EFFECTS[r.effect]),
        ("reversibility", REVERSIBILITY[r.reversibility]),
        ("data_scope", DATA[r.data]),
    ] {
        if let Some(slot) = m.get_mut("action_risk").and_then(|a| a.get_mut(field)) {
            suggest(slot, value);
        }
    }
    if let Some(slot) = m.get_mut("approval_mode") {
        suggest(slot, r.approval_mode().as_str().unwrap_or("destructive"));
    }
    for (field, pointers) in [
        ("resource_pointers", &r.resources),
        ("destination_pointers", &r.destinations),
    ] {
        if let Some(slot) = m.get_mut(field).and_then(|p| p.get_mut(0)) {
            suggest(slot, &list(pointers));
        }
    }
    if let (Some(slot), Some(pointer)) = (m.get_mut("amount"), &r.amount) {
        suggest(slot, &format!("minor_units_pointer {pointer}, if it is in minor units"));
    }
    let mut why = r.why.clone();
    if !r.concerns.is_empty() {
        let concerns: Vec<&str> = r.concerns.iter().map(String::as_str).collect();
        why = format!("{why} Concerns: {}.", concerns.join(", "));
    }
    // A field the drafts do not have. Left out, the tool would count as unclassified.
    m.entry("risk_tier").or_insert_with(|| {
        json!(format!(
            "{REVIEW_MARKER} suggested {}: {why} low | limited | high | prohibited",
            TIERS[r.tier]
        ))
    });
    // The default is false, which switches the data-flow checks off.
    if r.sends_data {
        m.entry("sends_data")
            .or_insert_with(|| json!(format!("{REVIEW_MARKER} suggested true; true | false")));
    }
}

/// Where a person's decision and the suggestion differ. `lower` is the direction to look
/// at when measuring the model, `higher` when checking the review.
fn compare(m: &Value, r: &Rating) -> (usize, Vec<Value>) {
    let mut same = 0;
    let mut differ = Vec::new();
    let risk = &m["action_risk"];
    for (field, decided, names, suggested) in [
        ("effect", &risk["effect"], &EFFECTS[..], r.effect),
        (
            "reversibility",
            &risk["reversibility"],
            &REVERSIBILITY[..],
            r.reversibility,
        ),
        ("data_scope", &risk["data_scope"], &DATA[..], r.data),
        (
            "risk_tier",
            &m["risk_tier"],
            &["low", "limited", "high", "prohibited"][..],
            r.tier,
        ),
    ] {
        let Some(person) = level(decided, names) else { continue };
        if person == suggested {
            same += 1;
        } else {
            differ.push(
                json!({"field": field, "person": names[person], "suggested": names[suggested],
                "suggestion_is": if suggested < person { "lower" } else { "higher" }}),
            );
        }
    }
    (same, differ)
}

/// Rates the tool a manifest is about.
pub async fn rate(judge: &Judge, document: &Value) -> Result<Rated, JudgeError> {
    let m = manifest(document)?;
    if to_review(&m["action_risk"]["effect"]).is_some_and(|t| t.starts_with(SUGGESTED)) {
        // The model would be shown its own earlier answer.
        return Err(JudgeError::Input(
            "already has suggestions: rate the original draft".into(),
        ));
    }
    let (said, cost) = judge
        .once(prompts::TOOL, prompts::tool_schema(), evidence(document, m), 8000)
        .await?;
    let mut rating = parse(&said)?;
    check(&mut rating, document, m);
    let (same, differ) = compare(m, &rating);
    let draft = is_draft(document);
    let report = json!({
        "capability_id": m["capability_id"], "draft": draft, "suggested": rating.shown(),
        "why": rating.why, "concerns": rating.concerns, "confident": rating.confident,
        "rules": rating.rules, "same_as_person": same, "differs_from_person": differ,
        "model": cost.models, "input_tokens": cost.input_tokens, "output_tokens": cost.output_tokens,
    });
    let mut out = document.clone();
    if draft {
        let target = if document["manifest"].is_object() {
            &mut out["manifest"]
        } else {
            &mut out
        };
        if let Some(fields) = target.as_object_mut() {
            fill(fields, &rating);
        }
    }
    Ok(Rated {
        document: out,
        draft,
        report,
    })
}
