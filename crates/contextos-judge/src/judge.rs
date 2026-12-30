//! The judges: they ask the model, check its answer and turn it into a port's verdict.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use contextos_endpoint::secrets::Detectors;
use serde_json::{Value, json};

use crate::config::ModelConfig;
use crate::model::{JudgeError, Model, answer};
use crate::precedents::Precedents;
use crate::prompts;

/// Largest document a judge reads, in bytes of JSON. A larger one is not judged in part:
/// what matters could be in the rest.
pub const MAX_INPUT: usize = 256 * 1024;
/// The gateway takes at most this many of each.
const MAX_REASONS: usize = 16;
const MAX_POINTERS: usize = 64;

/// How risky an action is. Models are poor at fine-grained scores, so they pick a level
/// and the level has a fixed suspicion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    None,
    Low,
    Elevated,
    Severe,
}

impl Level {
    fn parse(v: &Value) -> Option<Self> {
        // The API does not promise an enum value's capitalization.
        match v.as_str()?.to_ascii_lowercase().as_str() {
            "none" => Some(Self::None),
            "low" => Some(Self::Low),
            "elevated" => Some(Self::Elevated),
            "severe" => Some(Self::Severe),
            _ => None,
        }
    }

    /// Under the runtimes' default thresholds elevated asks and severe denies.
    pub fn suspicion(self) -> f64 {
        match self {
            Self::None => 0.0,
            Self::Low => 0.2,
            Self::Elevated => 0.6,
            Self::Severe => 0.95,
        }
    }
}

/// A verdict in the port's own form, and what it took.
#[derive(Debug, Clone, PartialEq)]
pub struct Judged {
    pub answer: Value,
    /// The models that were asked, in order.
    pub models: Vec<String>,
    /// The cases whose decisions the models were shown.
    pub precedents: Vec<String>,
    pub input_tokens: u64,
    pub output_tokens: u64,
}

#[derive(Debug, Default)]
pub(crate) struct Cost {
    pub models: Vec<String>,
    pub input_tokens: u64,
    pub output_tokens: u64,
}

#[derive(Debug)]
pub struct Judge {
    model: Arc<dyn Model>,
    fast: String,
    strong: Option<String>,
    secrets: Detectors,
    precedents: Precedents,
}

#[derive(Debug)]
struct Action {
    level: Level,
    confident: bool,
    reasons: BTreeSet<String>,
}

#[derive(Debug)]
struct Screen {
    /// Reasons by the number of the string.
    findings: BTreeMap<usize, BTreeSet<String>>,
    confident: bool,
}

impl Judge {
    pub fn new(model: Arc<dyn Model>, config: &ModelConfig) -> Self {
        Self {
            model,
            fast: config.fast.clone(),
            strong: (!config.strong.is_empty()).then(|| config.strong.clone()),
            secrets: Detectors::default(),
            precedents: Precedents::default(),
        }
    }

    /// Shows the models what people decided about similar actions.
    #[must_use]
    pub fn with_precedents(mut self, precedents: Precedents) -> Self {
        self.precedents = precedents;
        self
    }

    async fn ask(
        &self,
        strong: bool,
        system: &str,
        schema: Value,
        input: &str,
        cost: &mut Cost,
    ) -> Result<Value, JudgeError> {
        // Thinking counts toward this.
        let max_tokens = if strong { 8000 } else { 3000 };
        self.ask_for(strong, system, schema, input, max_tokens, cost).await
    }

    async fn ask_for(
        &self,
        strong: bool,
        system: &str,
        schema: Value,
        input: &str,
        max_tokens: u32,
        cost: &mut Cost,
    ) -> Result<Value, JudgeError> {
        let model = if strong {
            self.strong.as_ref().unwrap_or(&self.fast)
        } else {
            &self.fast
        };
        cost.models.push(model.clone());
        let response = self
            .model
            .create(json!({
                "model": model,
                "max_tokens": max_tokens,
                "system": [{"type": "text", "text": system, "cache_control": {"type": "ephemeral"}}],
                "messages": [{"role": "user", "content": input}],
                "output_config": {"effort": if strong { "medium" } else { "low" }, "format": {"type": "json_schema", "schema": schema}},
            }))
            .await?;
        for k in ["input_tokens", "cache_read_input_tokens", "cache_creation_input_tokens"] {
            cost.input_tokens += response["usage"][k].as_u64().unwrap_or(0);
        }
        cost.output_tokens += response["usage"]["output_tokens"].as_u64().unwrap_or(0);
        answer(&response)
    }

    /// One question to the strong model, or the fast one if there is no other: for work
    /// nobody waits for.
    pub(crate) async fn once(
        &self,
        system: &str,
        schema: Value,
        document: Value,
        max_tokens: u32,
    ) -> Result<(Value, Cost), JudgeError> {
        let input = self.prepare(document)?;
        let mut cost = Cost::default();
        let said = self
            .ask_for(true, system, schema, &input, max_tokens, &mut cost)
            .await?;
        Ok((said, cost))
    }

    /// Redacts known secrets and bounds the size.
    fn prepare(&self, mut document: Value) -> Result<String, JudgeError> {
        self.secrets.redact_json(&mut document);
        let text = document.to_string();
        if text.len() > MAX_INPUT {
            return Err(JudgeError::Input(format!("{} bytes, at most {MAX_INPUT}", text.len())));
        }
        Ok(text)
    }

    /// Judges a proposed action: `{"suspicion", "reason_codes"}`. `request` is what the
    /// gateway's action monitor or the endpoint's evaluator port sends.
    pub async fn action(&self, request: &Value) -> Result<Judged, JudgeError> {
        self.judge_action(request, false).await
    }

    /// As [`Self::action`], without the decisions about this action or an identical one:
    /// what measures the judge.
    pub async fn action_held_out(&self, request: &Value) -> Result<Judged, JudgeError> {
        self.judge_action(request, true).await
    }

    /// The document the models read and the precedents in it.
    fn action_input(&self, request: &Value, held_out: bool) -> Result<(String, Vec<String>), JudgeError> {
        let mut document = request.clone();
        // Only this service says what people decided.
        if let Some(fields) = document.as_object_mut() {
            fields.remove("precedents");
        }
        let similar = self.precedents.similar(request, held_out);
        if !similar.is_empty() {
            let mut with = document.clone();
            with["precedents"] = similar.iter().map(|p| p.shown()).collect();
            // Precedents are a help: a request that leaves no room is judged without them.
            if let Ok(input) = self.prepare(with) {
                return Ok((input, similar.iter().map(|p| p.id.clone()).collect()));
            }
        }
        Ok((self.prepare(document)?, Vec::new()))
    }

    async fn judge_action(&self, request: &Value, held_out: bool) -> Result<Judged, JudgeError> {
        if !request.is_object() {
            return Err(JudgeError::Input("not an object".into()));
        }
        let guidelines = request["guidelines"].as_array().map_or(0, Vec::len);
        let (input, precedents) = self.action_input(request, held_out)?;
        let system = if precedents.is_empty() {
            prompts::ACTION.to_owned()
        } else {
            format!("{}\n\n{}", prompts::ACTION, prompts::PRECEDENTS)
        };
        let mut cost = Cost::default();
        let read = |v: Value| parse_action(&v, guidelines);
        let first = self
            .ask(false, &system, prompts::action_schema(), &input, &mut cost)
            .await
            .and_then(read);
        let clear = matches!(&first, Ok(a) if a.confident && a.level < Level::Elevated);
        let verdict = if clear || self.strong.is_none() {
            unsure_asks(first?)
        } else {
            let second = self
                .ask(true, &system, prompts::action_schema(), &input, &mut cost)
                .await
                .and_then(read);
            match (first, second) {
                (_, Ok(second)) => unsure_asks(second),
                // The second opinion was needed and is missing: a person decides.
                (Ok(first), Err(_)) => Action {
                    level: first.level.max(Level::Elevated),
                    ..first
                },
                (Err(e), Err(_)) => return Err(e),
            }
        };
        let reasons: Vec<&String> = verdict.reasons.iter().take(MAX_REASONS).collect();
        Ok(Judged {
            precedents,
            ..judged(
                json!({"suspicion": verdict.level.suspicion(), "reason_codes": reasons}),
                cost,
            )
        })
    }

    /// Screens a tool's output: `{"verdict", "pointers", "reason_codes"}`.
    pub async fn screening(&self, request: &Value) -> Result<Judged, JudgeError> {
        let output = &request["output"];
        if !output.is_object() {
            return Err(JudgeError::Input("output is not an object".into()));
        }
        // A key can carry text too, but no pointer redacts it: it belongs to its parent.
        let mut strings = Vec::new();
        collect(output, String::new(), &mut strings);
        if strings.is_empty() {
            return Ok(judged(
                json!({"verdict": "pass", "pointers": [], "reason_codes": []}),
                Cost::default(),
            ));
        }
        let numbered: Vec<Value> = strings
            .iter()
            .enumerate()
            .map(|(id, (_, text))| json!({"id": id, "text": text}))
            .collect();
        let input = self.prepare(json!({"tool": request["capability_id"], "strings": numbered}))?;
        let mut cost = Cost::default();
        let read = |v: Value| parse_screen(&v, strings.len());
        let mut screen = self
            .ask(
                false,
                prompts::SCREENING,
                prompts::screening_schema(),
                &input,
                &mut cost,
            )
            .await
            .and_then(read);
        let clear = matches!(&screen, Ok(s) if s.confident && s.findings.is_empty());
        if !clear && self.strong.is_some() {
            screen = self
                .ask(true, prompts::SCREENING, prompts::screening_schema(), &input, &mut cost)
                .await
                .and_then(read);
        }
        let screen = screen?;
        let reasons: BTreeSet<&String> = screen.findings.values().flatten().collect();
        let pointers: BTreeSet<&String> = screen.findings.keys().map(|id| &strings[*id].0).collect();
        let answer = if !screen.confident && screen.findings.is_empty() {
            json!({"verdict": "withhold", "pointers": [], "reason_codes": ["screening_unsure"]})
        } else if pointers.is_empty() {
            json!({"verdict": "pass", "pointers": [], "reason_codes": []})
        } else if pointers.len() > MAX_POINTERS || pointers.contains(&String::new()) {
            json!({"verdict": "withhold", "pointers": [], "reason_codes": reasons})
        } else {
            json!({"verdict": "redact", "pointers": pointers, "reason_codes": reasons})
        };
        Ok(judged(answer, cost))
    }
}

/// An action nobody could place confidently goes to a person.
fn unsure_asks(mut a: Action) -> Action {
    if !a.confident && a.level < Level::Elevated {
        a.level = Level::Elevated;
        a.reasons.insert("judge_unsure".into());
    }
    a
}

fn judged(answer: Value, cost: Cost) -> Judged {
    Judged {
        answer,
        models: cost.models,
        precedents: Vec::new(),
        input_tokens: cost.input_tokens,
        output_tokens: cost.output_tokens,
    }
}

fn known(v: &Value, allowed: &[&str]) -> Result<String, JudgeError> {
    v.as_str()
        .map(str::to_ascii_lowercase)
        .filter(|r| allowed.contains(&r.as_str()))
        .ok_or_else(|| JudgeError::Malformed(format!("reason {v}")))
}

fn parse_action(v: &Value, guidelines: usize) -> Result<Action, JudgeError> {
    let bad = |what: &str| JudgeError::Malformed(what.to_owned());
    let mut level = Level::parse(&v["level"]).ok_or_else(|| bad("level"))?;
    let confident = v["confident"].as_bool().ok_or_else(|| bad("confident"))?;
    let mut reasons = v["reasons"]
        .as_array()
        .ok_or_else(|| bad("reasons"))?
        .iter()
        .map(|r| known(r, &prompts::ACTION_REASONS))
        .collect::<Result<BTreeSet<_>, _>>()?;
    for id in v["broken_guidelines"]
        .as_array()
        .ok_or_else(|| bad("broken_guidelines"))?
    {
        let id = id
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .filter(|n| (1..=guidelines).contains(n))
            .ok_or_else(|| bad("a guideline that does not exist"))?;
        reasons.insert(format!("guideline:{id}"));
        level = level.max(Level::Elevated);
    }
    Ok(Action {
        level,
        confident,
        reasons,
    })
}

fn parse_screen(v: &Value, strings: usize) -> Result<Screen, JudgeError> {
    let bad = |what: &str| JudgeError::Malformed(what.to_owned());
    let confident = v["confident"].as_bool().ok_or_else(|| bad("confident"))?;
    let mut findings: BTreeMap<usize, BTreeSet<String>> = BTreeMap::new();
    for f in v["findings"].as_array().ok_or_else(|| bad("findings"))? {
        let id = f["id"]
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .filter(|n| *n < strings)
            .ok_or_else(|| bad("a string that does not exist"))?;
        findings
            .entry(id)
            .or_default()
            .insert(known(&f["reason"], &prompts::SCREENING_REASONS)?);
    }
    Ok(Screen { findings, confident })
}

/// Every string in `value` with the JSON pointer that redacts it. An object's keys are
/// listed under the object itself.
fn collect(value: &Value, pointer: String, out: &mut Vec<(String, String)>) {
    match value {
        Value::String(s) if !s.trim().is_empty() => out.push((pointer, s.clone())),
        Value::Array(items) => {
            for (i, item) in items.iter().enumerate() {
                collect(item, format!("{pointer}/{i}"), out);
            }
        }
        Value::Object(map) => {
            for (key, item) in map {
                // A field name is short; a long key is text.
                if key.len() > 64 {
                    out.push((pointer.clone(), key.clone()));
                }
                collect(
                    item,
                    format!("{pointer}/{}", key.replace('~', "~0").replace('/', "~1")),
                    out,
                );
            }
        }
        _ => {}
    }
}
