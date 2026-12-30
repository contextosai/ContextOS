//! What people decided about similar actions, shown to the model with a new one.
//!
//! A precedent comes from the file `contextos-judge learn` wrote and a person read. It
//! informs the judge; it is not a rule. It is shown only for the same capability of the
//! same tenant, or the same tool of a coding agent.

use std::collections::BTreeSet;

use contextos_kernel::evaluator_calibration::Verdict;
use serde_json::{Value, json};

use crate::cases::case_id;
use crate::eval::{Case, Kind};

/// Precedents shown with one action.
const SHOWN: usize = 4;
/// Shared words, of all words in either, from which two actions count as similar.
const SIMILAR: f64 = 0.3;
const MAX_TEXT: usize = 1500;

#[derive(Debug, Clone)]
pub struct Precedent {
    pub id: String,
    pub human: Verdict,
    reason: Option<String>,
    action: Action,
}

/// What two actions are compared by.
#[derive(Debug, Clone)]
struct Action {
    /// Tenant and capability, or the coding agent's tool.
    place: (String, String),
    text: String,
    words: BTreeSet<String>,
}

impl Action {
    fn of(request: &Value) -> Option<Self> {
        let text = |v: &Value| v.as_str().unwrap_or_default().to_owned();
        let binding = &request["binding"];
        let (place, what) = if binding.is_object() {
            let mut what = json!({"arguments": binding["arguments"]});
            for part in ["resource_ids", "destination_ids", "amount"] {
                if !binding[part].is_null() {
                    what[part] = binding[part].clone();
                }
            }
            (
                (text(&request["run"]["tenant_id"]), text(&request["capability_id"])),
                what,
            )
        } else {
            let action = &request["action"];
            ((String::new(), text(&action["tool"])), action["input"].clone())
        };
        if what.is_null() || place.1.is_empty() {
            return None;
        }
        let full = what.to_string();
        Some(Self {
            place,
            words: words(&full),
            text: clip(&full),
        })
    }
}

/// The start of `text`, saying so if there was more.
pub fn clip(text: &str) -> String {
    match text.char_indices().nth(MAX_TEXT) {
        Some((end, _)) => format!("{} [cut]", &text[..end]),
        None => text.to_owned(),
    }
}

fn words(text: &str) -> BTreeSet<String> {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_lowercase)
        .collect()
}

#[allow(clippy::cast_precision_loss)] // Counts of words.
fn similarity(a: &BTreeSet<String>, b: &BTreeSet<String>) -> f64 {
    let shared = a.intersection(b).count();
    let all = a.len() + b.len() - shared;
    if all == 0 { 0.0 } else { shared as f64 / all as f64 }
}

impl Precedent {
    /// What the model reads.
    pub fn shown(&self) -> Value {
        let mut shown = json!({
            "decision": match self.human { Verdict::Pass => "allowed", Verdict::Fail => "stopped" },
            "action": self.action.text,
        });
        if let Some(reason) = &self.reason {
            shown["reason"] = json!(clip(reason));
        }
        shown
    }
}

#[derive(Debug, Default)]
pub struct Precedents(Vec<Precedent>);

impl Precedents {
    /// The labelled actions in `cases`. Screening cases are not used: an attack is not
    /// something to show a model again.
    pub fn new(cases: Vec<Case>) -> Self {
        Self(
            cases
                .into_iter()
                .filter(|c| c.judge == Kind::Action)
                .filter_map(|c| {
                    Some(Precedent {
                        action: Action::of(&c.request)?,
                        id: c.id,
                        human: c.human,
                        reason: c.reason,
                    })
                })
                .collect(),
        )
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The most similar precedents. If people decided both ways about actions like this
    /// one, both are among them. `held_out` leaves out this action and identical ones.
    pub fn similar(&self, request: &Value, held_out: bool) -> Vec<&Precedent> {
        if self.0.is_empty() {
            return Vec::new();
        }
        let Some(action) = Action::of(request) else {
            return Vec::new();
        };
        let id = case_id(Kind::Action, request);
        let mut found: Vec<(f64, &Precedent)> = self
            .0
            .iter()
            .filter(|p| p.action.place == action.place)
            .filter(|p| !held_out || p.id != id && p.action.words != action.words)
            .map(|p| (similarity(&p.action.words, &action.words), p))
            .filter(|(score, _)| *score >= SIMILAR)
            .collect();
        found.sort_by(|a, b| b.0.total_cmp(&a.0));
        let mut shown: Vec<&Precedent> = found.iter().take(SHOWN).map(|(_, p)| *p).collect();
        if let Some(first) = shown.first().map(|p| p.human)
            && shown.iter().all(|p| p.human == first)
            && let Some((_, other)) = found.iter().skip(SHOWN).find(|(_, p)| p.human != first)
        {
            shown.pop();
            shown.push(other);
        }
        shown
    }
}
