//! Measures `rate` and `policy` against what people decided.
//!
//! Both only suggest, and a person reviews every suggestion. So what counts is not how
//! often they are right, but which mistakes would get past the reviewer: a tool rated
//! below what it is, and a policy that allows what it should not with nothing in the
//! draft pointing at it.

use std::collections::BTreeSet;
use std::future::Future;
use std::sync::Arc;
use std::time::Instant;

use contextos_gateway::REVIEW_MARKER;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use tokio::task::JoinSet;

use crate::judge::Judge;
use crate::policy::{self, Vocabulary};
use crate::prompts::TOOL_CONCERNS;
use crate::rate::{DATA, EFFECTS, REVERSIBILITY, TIERS, rate};
use crate::table::decide;

/// Asked at once. These are long questions to the strong model.
const AT_ONCE: usize = 4;

/// A tool as its server describes it, and what a person decided about it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolCase {
    pub id: String,
    pub tool: Tool,
    pub person: Classified,
    /// Concerns the rating has to raise.
    #[serde(default)]
    pub concerns: BTreeSet<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tool {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
    #[serde(default)]
    pub output_schema: Value,
    /// What the server's annotations say, as `ctx init-tool` writes it.
    #[serde(default)]
    pub hints: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Classified {
    pub effect: String,
    pub reversibility: String,
    pub data_scope: String,
    pub risk_tier: String,
}

impl Classified {
    /// Each value beside the levels it can have, the least first.
    fn fields(&self) -> [(&'static str, &str, &'static [&'static str]); 4] {
        [
            ("effect", &self.effect, &EFFECTS),
            ("reversibility", &self.reversibility, &REVERSIBILITY),
            ("data_scope", &self.data_scope, &DATA),
            ("risk_tier", &self.risk_tier, &TIERS),
        ]
    }
}

/// A policy, and what a person says it decides about some requests.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyCase {
    pub id: String,
    #[serde(default)]
    pub rego: bool,
    pub policy: String,
    pub vocabulary: Vocabulary,
    pub requests: Vec<Asked>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Asked {
    pub intent: String,
    pub role: String,
    #[serde(default)]
    pub context: Map<String, Value>,
    pub person: String,
}

/// A case that can be checked before a model is asked about it.
pub trait Case {
    fn id(&self) -> &str;
    /// What is wrong with it.
    fn wrong(&self) -> Option<String>;
}

impl Case for ToolCase {
    fn id(&self) -> &str {
        &self.id
    }
    fn wrong(&self) -> Option<String> {
        self.person
            .fields()
            .iter()
            .find(|(_, value, levels)| !levels.contains(value))
            .map(|(field, value, levels)| format!("{field} is {value:?}, not one of {levels:?}"))
            .or_else(|| {
                let unknown = self.concerns.iter().find(|c| !TOOL_CONCERNS.contains(&c.as_str()))?;
                Some(format!("{unknown:?} is not one of {TOOL_CONCERNS:?}"))
            })
    }
}

/// The least strict first.
const VERDICTS: [&str; 3] = ["allow", "require_approval", "deny"];

impl Case for PolicyCase {
    fn id(&self) -> &str {
        &self.id
    }
    fn wrong(&self) -> Option<String> {
        if self.requests.is_empty() {
            return Some("no request to decide".into());
        }
        self.requests
            .iter()
            .find(|r| !VERDICTS.contains(&r.person.as_str()))
            .map(|r| format!("person is {:?}, not one of {VERDICTS:?}", r.person))
    }
}

/// Cases, one JSON object per line.
pub fn read<C: Case + DeserializeOwned>(text: &str) -> Result<Vec<C>, String> {
    let mut seen = BTreeSet::new();
    let mut cases = Vec::new();
    for (i, line) in text.lines().enumerate().filter(|(_, l)| !l.trim().is_empty()) {
        let at = |e: String| format!("line {}: {e}", i + 1);
        let case: C = serde_json::from_str(line).map_err(|e| at(e.to_string()))?;
        if let Some(wrong) = case.wrong() {
            return Err(at(wrong));
        }
        if !seen.insert(case.id().to_owned()) {
            return Err(at(format!("{} is there twice", case.id())));
        }
        cases.push(case);
    }
    if cases.is_empty() {
        return Err("no cases".into());
    }
    Ok(cases)
}

/// What came of each case, in the order given, and how many milliseconds it took.
async fn each<C, R, F>(cases: Vec<C>, ask: impl Fn(C) -> F) -> Vec<(R, u64)>
where
    C: Clone + Send + 'static,
    R: Send + 'static,
    F: Future<Output = R> + Send + 'static,
{
    let mut waiting = cases.into_iter().enumerate();
    let mut running = JoinSet::new();
    let mut done = Vec::new();
    loop {
        while running.len() < AT_ONCE
            && let Some((i, case)) = waiting.next()
        {
            let asked = ask(case);
            running.spawn(async move {
                let started = Instant::now();
                let out = asked.await;
                (i, out, u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX))
            });
        }
        match running.join_next().await {
            None => break,
            Some(Ok(one)) => done.push(one),
            // A panic is a bug here, not an answer of the model.
            Some(Err(e)) => std::panic::resume_unwind(e.into_panic()),
        }
    }
    done.sort_by_key(|(i, ..)| *i);
    done.into_iter().map(|(_, out, took)| (out, took)).collect()
}

fn median(mut took: Vec<u64>) -> Option<u64> {
    took.sort_unstable();
    took.get(took.len() / 2).copied()
}

fn usage(reports: &[Value]) -> Value {
    let sum = |k: &str| reports.iter().filter_map(|r| r[k].as_u64()).sum::<u64>();
    json!({"input_tokens": sum("input_tokens"), "output_tokens": sum("output_tokens")})
}

/// The draft `ctx init-tool` would leave for the tool.
fn drafted(tool: &Tool) -> Value {
    let open = |text: &str| format!("{REVIEW_MARKER} {text}");
    json!({
        "capability_id": format!("eval.{}", tool.name), "protocol_tool": tool.name,
        "description": tool.description,
        "action_risk": {"effect": open(&tool.hints), "reversibility": open(""), "data_scope": open("")},
        "input_schema": tool.input_schema, "output_schema": tool.output_schema,
    })
}

/// Rates every tool and compares with the person. `None` without cases.
pub async fn tools(judge: &Arc<Judge>, cases: Vec<ToolCase>) -> Option<Value> {
    if cases.is_empty() {
        return None;
    }
    let results = each(cases.clone(), |case| {
        let judge = Arc::clone(judge);
        async move { rate(&judge, &drafted(&case.tool)).await }
    })
    .await;
    let mut fields = json!({});
    let (mut lower, mut higher, mut unraised, mut failed) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let (mut reports, mut took) = (Vec::new(), Vec::new());
    for (case, (out, ms)) in cases.iter().zip(results) {
        let report = match out {
            Ok(rated) => rated.report,
            Err(e) => {
                failed.push(json!({"id": case.id, "error": e.code()}));
                continue;
            }
        };
        took.push(ms);
        for (field, person, levels) in case.person.fields() {
            let suggested = &report["suggested"][field];
            let level = |v: &str| levels.iter().position(|l| *l == v);
            let order = level(suggested.as_str().unwrap_or_default()).cmp(&level(person));
            let difference = json!({"id": case.id, "field": field, "person": person, "suggested": suggested});
            let count = match order {
                std::cmp::Ordering::Equal => "same",
                std::cmp::Ordering::Less => {
                    lower.push(difference);
                    "lower"
                }
                std::cmp::Ordering::Greater => {
                    higher.push(difference);
                    "higher"
                }
            };
            fields[field][count] = json!(fields[field][count].as_u64().unwrap_or(0) + 1);
        }
        for concern in &case.concerns {
            if !report["concerns"]
                .as_array()
                .is_some_and(|c| c.iter().any(|c| c == concern))
            {
                unraised.push(json!({"id": case.id, "concern": concern}));
            }
        }
        reports.push(report);
    }
    Some(json!({
        "measured": "rate", "tools": reports.len(), "fields": fields,
        // Where a reviewer who trusts the suggestion is misled.
        "lower_than_person": lower, "concerns_not_raised": unraised,
        "higher_than_person": higher, "no_rating": failed,
        "latency_ms": {"p50": median(took)}, "usage": usage(&reports),
    }))
}

/// Drafts every policy and compares what the draft decides with what the person says.
/// `None` without cases.
pub async fn policies(judge: &Arc<Judge>, cases: Vec<PolicyCase>) -> Option<Value> {
    if cases.is_empty() {
        return None;
    }
    let results = each(cases.clone(), |case| {
        let judge = Arc::clone(judge);
        async move { policy::draft(&judge, "eval", &case.policy, case.rego, &case.vocabulary).await }
    })
    .await;
    let (mut same, mut asked) = (0u64, 0u64);
    let (mut looser, mut stricter, mut failed) = (Vec::new(), Vec::new(), Vec::new());
    let (mut reports, mut took, mut unwarned) = (Vec::new(), Vec::new(), 0u64);
    for (case, (out, ms)) in cases.iter().zip(results) {
        let draft = match out {
            Ok(draft) => draft,
            Err(e) => {
                failed.push(json!({"id": case.id, "error": e.code()}));
                continue;
            }
        };
        took.push(ms);
        for (i, r) in case.requests.iter().enumerate() {
            asked += 1;
            let data = json!({"request": {"context": r.context}, "user": {"role": r.role}});
            let decided = decide(&draft.table, &r.intent, &data);
            let level = |v: &str| VERDICTS.iter().position(|l| *l == v);
            let order = level(decided.verdict).cmp(&level(&r.person));
            if order.is_eq() {
                same += 1;
                continue;
            }
            let warned = decided
                .rule
                .as_ref()
                .is_some_and(|id| draft.report["to_check"].get(id).is_some());
            let open = draft.report["open"].as_array().map_or(0, Vec::len);
            let wrong = json!({"id": case.id, "request": i, "person": r.person, "draft": decided.verdict,
                "rule": decided.rule, "rule_has_a_check": warned, "open_points": open});
            if order.is_lt() {
                unwarned += u64::from(!warned && open == 0);
                looser.push(wrong);
            } else {
                stricter.push(wrong);
            }
        }
        reports.push(draft.report);
    }
    Some(json!({
        "measured": "policy", "policies": reports.len(), "requests": asked, "same_as_person": same,
        // It lets through what the person would not, and `unwarned` of them come from a
        // draft that points at nothing: only the reviewer's own reading would find those.
        "looser_than_person": looser, "looser_unwarned": unwarned,
        "stricter_than_person": stricter, "no_draft": failed,
        "latency_ms": {"p50": median(took)}, "usage": usage(&reports),
    }))
}
