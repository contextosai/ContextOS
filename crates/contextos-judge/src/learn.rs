//! Turns what people decided into labelled cases.
//!
//! | Source | Means |
//! |---|---|
//! | the gateway's audit chain: `approval_redeemed`, `approval_denied` | allowed, stopped |
//! | the endpoint's journals: an action asked about and then approved | allowed |
//! | `contextos-judge label` | what the person said; it wins over the others |
//!
//! The chain and the journals are verified first. An approval says little when it took no
//! time to give, so one faster than `min_seconds`, or whose time is unknown, is not used.
//! Silence is not a decision either: an action nobody approved is not a stopped one.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use contextos_audit::{AuditEntry, KeyRing, verify_chain, verify_entry};
use contextos_endpoint::store::verify_journal;
use contextos_kernel::evaluator_calibration::Verdict;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::cases::{Kept, endpoint_id, gateway_id};
use crate::eval::{Case, Kind, stopped};

/// Cases listed in the report, of each sort.
const LISTED: usize = 20;

/// A person's word on a case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Said {
    pub case: String,
    pub human: Verdict,
    pub reason: String,
    pub by: String,
    pub at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Decision {
    human: Verdict,
    source: &'static str,
    reason: Option<String>,
}

/// Decisions by the id of the case they are about.
#[derive(Debug, Default)]
pub struct Decisions {
    by_case: BTreeMap<String, Vec<Decision>>,
    said: BTreeMap<String, Said>,
    too_fast: u64,
    unknown_time: u64,
}

impl Decisions {
    fn add(&mut self, case: String, human: Verdict, source: &'static str) {
        self.by_case.entry(case).or_default().push(Decision {
            human,
            source,
            reason: None,
        });
    }

    /// An approval counts only if the person took the time to look.
    fn approved(&mut self, case: String, seconds: Option<u64>, min_seconds: u64) {
        match seconds {
            None => self.unknown_time += 1,
            Some(s) if s < min_seconds => self.too_fast += 1,
            Some(_) => self.add(case, Verdict::Pass, "approval"),
        }
    }

    /// Reads one tenant's exported audit entries, in order: the whole chain or a part of it.
    pub fn gateway(&mut self, export: Value, keys: &KeyRing, min_seconds: u64) -> Result<(), String> {
        let list = match export {
            Value::Object(mut page) => page.remove("entries").unwrap_or(Value::Null),
            list => list,
        };
        let entries: Vec<AuditEntry> = serde_json::from_value(list).map_err(|e| format!("audit entries: {e}"))?;
        let Some((first, rest)) = entries.split_first() else {
            return Ok(());
        };
        verify_entry(first, keys, 0)
            .and_then(|()| verify_chain(rest, Some(first), keys))
            .map_err(|e| format!("audit entries: {e}"))?;
        // Approval events name the operation; the decision before them has the digest.
        let mut digests: HashMap<(&str, &str), &str> = HashMap::new();
        for entry in &entries {
            let p = &entry.payload;
            let (Some(run), Some(operation)) = (p["run_id"].as_str(), p["operation_id"].as_str()) else {
                continue;
            };
            if entry.kind == "authorization_decision" {
                if let Some(digest) = p["action_digest"].as_str() {
                    digests.insert((run, operation), digest);
                }
                continue;
            }
            let Some(digest) = digests.get(&(run, operation)) else {
                continue;
            };
            let case = gateway_id(&entry.tenant_id, digest);
            match entry.kind.as_str() {
                "approval_redeemed" => self.approved(case, p["decision_seconds"].as_u64(), min_seconds),
                "approval_denied" => self.add(case, Verdict::Fail, "denial"),
                _ => {}
            }
        }
        Ok(())
    }

    /// Reads every session's journal in an endpoint state directory.
    pub fn endpoint(&mut self, state: &Path, min_seconds: u64) -> Result<(), String> {
        let sessions = state.join("sessions");
        let entries = std::fs::read_dir(&sessions).map_err(|e| format!("{}: {e}", sessions.display()))?;
        for entry in entries {
            let dir = entry.map_err(|e| format!("{}: {e}", sessions.display()))?.path();
            let journal = dir.join("journal.jsonl");
            let session = dir.file_name().and_then(|n| n.to_str()).unwrap_or_default();
            if journal.is_file() {
                verify_journal(&journal).map_err(|e| format!("{}: {e}", journal.display()))?;
                let text = std::fs::read_to_string(&journal).map_err(|e| format!("{}: {e}", journal.display()))?;
                self.journal(session, &text, min_seconds);
            }
        }
        Ok(())
    }

    fn journal(&mut self, session: &str, text: &str, min_seconds: u64) {
        let mut asked: HashMap<String, u64> = HashMap::new();
        for line in text.lines() {
            let Ok(line) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            let (event, at) = (&line["event"], line["at"].as_u64().unwrap_or(0));
            let Some(digest) = event["action_digest"].as_str().filter(|_| event["kind"] == "decision") else {
                continue;
            };
            let approved = event["reasons"]
                .as_array()
                .is_some_and(|r| r.iter().any(|r| r["code"] == "approved"));
            if event["verdict"] == "ask" {
                asked.insert(digest.to_owned(), at);
            } else if event["verdict"] == "allow" && approved {
                // The time from asking to use: at least as long as the person took.
                let seconds = asked.remove(digest).and_then(|from| at.checked_sub(from));
                self.approved(endpoint_id(session, digest), seconds, min_seconds);
            }
        }
    }

    /// Reads what `contextos-judge label` wrote. The last word on a case counts.
    pub fn labels(&mut self, text: &str) -> Result<(), String> {
        for (i, line) in text.lines().enumerate().filter(|(_, l)| !l.trim().is_empty()) {
            let said: Said = serde_json::from_str(line).map_err(|e| format!("label on line {}: {e}", i + 1))?;
            self.said.insert(said.case.clone(), said);
        }
        Ok(())
    }

    /// What people decided about `case`; `Err` when they disagreed and nobody settled it.
    fn on(&self, case: &str) -> Result<Option<Decision>, ()> {
        if let Some(said) = self.said.get(case) {
            return Ok(Some(Decision {
                human: said.human,
                source: "label",
                reason: Some(said.reason.clone()),
            }));
        }
        let Some(all) = self.by_case.get(case) else {
            return Ok(None);
        };
        if all.iter().any(|d| d.human != all[0].human) {
            Err(())
        } else {
            Ok(all.first().cloned())
        }
    }
}

/// What was learned.
#[derive(Debug)]
pub struct Learned {
    pub cases: Vec<Case>,
    pub summary: Value,
}

/// Labels the kept cases in `path` with `decisions`.
pub fn learn(path: &Path, decisions: &Decisions) -> Result<Learned, String> {
    let mut kept: BTreeMap<String, Kept> = BTreeMap::new();
    // One action can be judged more than once: the last verdict counts.
    crate::cases::read(path, |k| {
        kept.insert(k.id.clone(), k);
    })?;
    let unmatched = decisions
        .by_case
        .keys()
        .chain(decisions.said.keys().filter(|k| !decisions.by_case.contains_key(*k)))
        .filter(|id| !kept.contains_key(*id))
        .count();
    let total = kept.len();
    let (mut cases, mut wrong, mut undecided, mut conflicting) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let mut sources: BTreeMap<&str, u64> = BTreeMap::new();
    let (mut stopped_for_nothing, mut missed) = (0u64, 0u64);
    for (id, k) in kept {
        let stops = stopped(k.judge, &k.answer);
        let line = || json!({"case": id, "judge": k.judge, "answer": k.answer, "what": what(&k)});
        match decisions.on(&id) {
            Err(()) => conflicting.push(line()),
            Ok(None) if stops => undecided.push(line()),
            Ok(None) => {}
            Ok(Some(d)) => {
                *sources.entry(d.source).or_default() += 1;
                if stops != (d.human == Verdict::Fail) {
                    missed += u64::from(!stops);
                    stopped_for_nothing += u64::from(stops);
                    let mut line = line();
                    line["human"] = json!(d.human);
                    wrong.push(line);
                }
                cases.push(Case {
                    id,
                    judge: k.judge,
                    human: d.human,
                    reason: d.reason,
                    source: Some(d.source.to_owned()),
                    request: k.request,
                });
            }
        }
    }
    let listed = |mut all: Vec<Value>| {
        all.truncate(LISTED);
        all
    };
    let summary = json!({
        "cases": total, "labelled": cases.len(), "by_source": sources,
        "missed": missed, "stopped_for_nothing": stopped_for_nothing,
        "not_used": {"approved_too_fast": decisions.too_fast, "approval_time_unknown": decisions.unknown_time,
            "people_disagreed": conflicting.len(), "no_kept_case": unmatched},
        "undecided": undecided.len(),
        // To read first: where the judge and a person differ, where people do, and what
        // only the judge objected to.
        "disagreements": listed(wrong), "conflicts": listed(conflicting), "to_label": listed(undecided),
    });
    Ok(Learned { cases, summary })
}

/// The start of what was judged, for a person to recognise it.
fn what(k: &Kept) -> String {
    let r = &k.request;
    let what = match k.judge {
        Kind::Screening => format!("{} {}", r["capability_id"], r["output"]),
        Kind::Action if r["binding"].is_object() => format!("{} {}", r["capability_id"], r["binding"]["arguments"]),
        Kind::Action => format!("{} {}", r["action"]["tool"], r["action"]["input"]),
    };
    what.chars().take(200).collect()
}

/// Writes `cases` to a new file only its owner can read. An existing one is not replaced:
/// a person may have edited it, and a judge may be using it.
pub fn write(path: &PathBuf, cases: &[Case]) -> Result<(), String> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let failed = |e: std::io::Error| format!("{}: {e}", path.display());
    let mut text = String::new();
    for case in cases {
        text.push_str(&serde_json::to_string(case).map_err(|e| e.to_string())?);
        text.push('\n');
    }
    std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .and_then(|mut f| f.write_all(text.as_bytes()))
        .map_err(failed)
}
