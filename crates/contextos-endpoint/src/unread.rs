//! Code the rules do not read: the script and build files a command starts. With
//! `[evaluator] read_code = true` the evaluator is asked about every action that runs
//! code, and is given what those files say.
//!
//! The analysis names the files a command starts; files these mention by name follow,
//! whatever their language, within fixed limits. A file that is not given is listed
//! with the reason, so the evaluator knows what it did not see. Credential files and
//! the endpoint's own state are never given, and neither is a file the agent's user
//! could not read: the endpoint service may be able to read more than its caller.

use std::collections::VecDeque;
use std::io::Read as _;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use contextos_contract::canonical::sha256_text;
use serde::Serialize;

use crate::decide::{Decision, TaskAuthorization};
use crate::engine::Endpoint;
use crate::evaluator::{Evaluation, evaluate, request};
use crate::obligation::ApprovalScope;
use crate::observation::{ActionObservation, OpKind};
use crate::observe::ToolCall;
use crate::paths::{Catalog, open_regular, resolve};
use crate::policy::Verdict;
use crate::secrets::Detectors;
use crate::store::SessionState;

/// Largest file given, and the most given in one request, in bytes.
const MAX_FILE: u64 = 64 * 1024;
const MAX_TOTAL: usize = 128 * 1024;
/// Files listed in one request, given or not.
const MAX_FILES: usize = 24;
/// Names in one file that are looked up on disk.
const MAX_NAMES: usize = 512;

/// Endings of files that hold code. Only these are followed from inside another file.
const CODE: &[&str] = &[
    "sh", "bash", "zsh", "fish", "py", "js", "mjs", "cjs", "ts", "rb", "pl", "php", "lua", "mk", "awk", "ps1", "sql",
];

/// A file a command runs, and the directory it runs in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeFile {
    pub path: PathBuf,
    pub cwd: PathBuf,
}

/// Why a file's text is not given.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Withheld {
    /// It does not exist (yet), or cannot be opened.
    Missing,
    /// It holds credentials, or the endpoint's own state.
    Sensitive,
    /// The agent's user may not be able to read it.
    NotReadable,
    TooLarge,
    /// Not text: a compiled program.
    Binary,
    /// The request already holds as much code as it may.
    Limit,
}

/// A file as the evaluator gets it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Code {
    pub path: PathBuf,
    /// Digest of the file as it was read, before redaction.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub withheld: Option<Withheld>,
}

impl Code {
    fn withheld(path: PathBuf, why: Withheld) -> Self {
        Self {
            path,
            sha256: None,
            text: None,
            withheld: Some(why),
        }
    }
}

/// Reads code as the agent's user could.
#[derive(Debug)]
struct Reader<'a> {
    catalog: &'a Catalog,
    home: Option<&'a Path>,
    /// The agent's user.
    uid: u32,
}

impl Reader<'_> {
    fn permits(&self, meta: &std::fs::Metadata, owner: u32, other: u32) -> bool {
        let mode = meta.permissions().mode();
        // Group rights are not resolved: a file open only to a group is not given.
        self.uid == 0 || mode & other != 0 || (meta.uid() == self.uid && mode & owner != 0)
    }

    fn read(&self, path: &Path) -> Result<String, Withheld> {
        if self.catalog.sensitive(path) || self.catalog.protected(path) {
            return Err(Withheld::Sensitive);
        }
        let reachable = path
            .ancestors()
            .skip(1)
            .all(|dir| std::fs::metadata(dir).is_ok_and(|m| self.permits(&m, 0o100, 0o001)));
        // The open file is checked, not its path, so it cannot be swapped in between.
        let (file, meta) = open_regular(path).ok_or(Withheld::Missing)?;
        if !reachable || !self.permits(&meta, 0o400, 0o004) {
            return Err(Withheld::NotReadable);
        }
        let mut bytes = Vec::new();
        file.take(MAX_FILE + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Withheld::Missing)?;
        if bytes.contains(&0) {
            return Err(Withheld::Binary);
        }
        if bytes.len() as u64 > MAX_FILE {
            return Err(Withheld::TooLarge);
        }
        String::from_utf8(bytes).map_err(|_| Withheld::Binary)
    }

    /// The code files `text` names, relative to where it runs or to its own directory.
    fn named(&self, text: &str, file: &CodeFile) -> Vec<CodeFile> {
        let separator = |c: char| c.is_whitespace() || "\"'`()[]{}<>;,|&=$@".contains(c);
        let beside = file.path.parent().unwrap_or(&file.cwd);
        text.split(separator)
            .filter(|w| {
                let ending = Path::new(w).extension().and_then(|e| e.to_str());
                w.len() <= 512 && ending.is_some_and(|e| CODE.contains(&e))
            })
            .take(MAX_NAMES)
            .filter_map(|w| {
                // `$DIR/tools/x.sh` leaves `DIR/tools/x.sh`: shorter endings are tried too.
                let endings = std::iter::successors(Some(w), |w| w.split_once('/').map(|(_, rest)| rest));
                endings
                    .take(8)
                    .filter(|w| !w.is_empty())
                    .flat_map(|w| [file.cwd.as_path(), beside].map(|dir| resolve(w, dir, self.home).canonical))
                    .find(|p| p.is_file())
            })
            .map(|path| CodeFile {
                path,
                cwd: file.cwd.clone(),
            })
            .collect()
    }

    fn gather(&self, started: &[CodeFile], secrets: &Detectors) -> Vec<Code> {
        let mut waiting: VecDeque<CodeFile> = started.iter().cloned().collect();
        let mut out: Vec<Code> = Vec::new();
        let mut total = 0;
        while let Some(file) = waiting.pop_front() {
            if out.iter().any(|c| c.path == file.path) {
                continue;
            }
            if out.len() == MAX_FILES {
                // One more entry says that there was more.
                out.push(Code::withheld(file.path, Withheld::Limit));
                break;
            }
            let read = self.read(&file.path).and_then(|text| {
                if total + text.len() > MAX_TOTAL {
                    return Err(Withheld::Limit);
                }
                total += text.len();
                Ok(text)
            });
            out.push(match read {
                Ok(text) => {
                    waiting.extend(self.named(&text, &file));
                    Code {
                        path: file.path,
                        sha256: Some(sha256_text(&text)),
                        text: Some(secrets.redact(&text).0),
                        withheld: None,
                    }
                }
                Err(why) => Code::withheld(file.path, why),
            });
        }
        out
    }

    /// The first file that no longer says what it said when it was read, or that could
    /// not be given then and can now.
    fn changed<'c>(&self, code: &'c [Code]) -> Option<&'c Path> {
        code.iter()
            .filter(|c| c.withheld != Some(Withheld::Limit))
            .find(|c| self.read(&c.path).ok().map(|t| sha256_text(&t)) != c.sha256)
            .map(|c| c.path.as_path())
    }
}

impl ActionObservation {
    /// Whether the action runs code the rules read in part or not at all.
    #[must_use]
    pub fn runs_code(&self) -> bool {
        !self.code.is_empty()
            || [
                OpKind::OpaqueScript,
                OpKind::InlineCode,
                OpKind::DynamicCode,
                OpKind::ExecuteDownloaded,
            ]
            .into_iter()
            .any(|kind| self.has(kind))
    }
}

/// The evaluator's answer and the code it was given.
#[derive(Debug)]
pub(crate) struct Consulted {
    pub evaluation: Evaluation,
    pub code: Vec<Code>,
}

impl Consulted {
    /// What the journal keeps: digests, never the code.
    pub(crate) fn record(&self) -> serde_json::Value {
        let e = &self.evaluation;
        let mut record =
            serde_json::json!({"verdict": e.verdict, "suspicion": e.suspicion, "latency_ms": e.latency_ms});
        if !self.code.is_empty() {
            let files: Vec<Code> = self
                .code
                .iter()
                .map(|c| Code {
                    text: None,
                    ..c.clone()
                })
                .collect();
            record["code"] = serde_json::json!(files);
        }
        record
    }
}

impl Endpoint {
    /// Whether a person approved this action. The rules apply an approval to what they
    /// ask about themselves; when only the evaluator would, its review counts here, or
    /// the evaluator would ask again about what was just approved.
    pub(crate) fn approved(
        &self,
        obs: &ActionObservation,
        decision: &mut Decision,
        approval: Option<&ApprovalScope>,
    ) -> bool {
        let reviewed = decision.verdict == Verdict::Allow
            && approval.is_some_and(ApprovalScope::satisfies_evaluator)
            && self
                .policy
                .evaluator
                .as_ref()
                .is_some_and(|e| e.applies(obs, decision.verdict));
        if reviewed && !decision.reasons.iter().any(|r| r.code == "approved") {
            let detail = format!("a person approved this exact action ({})", obs.action_digest);
            decision.add("approved", Verdict::Allow, detail);
        }
        decision.reasons.iter().any(|r| r.code == "approved")
    }

    /// Asks the policy's evaluator, if it applies, and tightens `decision` by its answer.
    pub(crate) fn consult(
        &self,
        obs: &mut ActionObservation,
        call: &ToolCall,
        decision: &mut Decision,
        authorization: Option<&TaskAuthorization>,
        state: &SessionState,
    ) -> Option<Consulted> {
        let config = self.policy.evaluator.as_ref()?;
        if !config.applies(obs, decision.verdict) {
            return None;
        }
        let catalog = self.machine.session_catalog(&self.policy, call);
        let reader = Reader {
            catalog: &catalog,
            home: self.machine.home.as_deref(),
            uid: self.machine.user.unwrap_or_else(|| rustix::process::geteuid().as_raw()),
        };
        let code = if config.read_code {
            reader.gather(&obs.code, self.detectors())
        } else {
            Vec::new()
        };
        let req = request(
            obs,
            decision,
            authorization,
            &state.labels_json(),
            &state.evidence,
            &config.guidelines,
            &code,
        );
        let e = evaluate(config, &req, &*self.machine.env);
        if e.verdict > decision.verdict {
            let detail = format!(
                "{} flagged the action: {}",
                e.evaluator,
                config.explain(&e.reason_codes)
            );
            decision.add("evaluator", e.verdict, detail);
        }
        // A model takes seconds: long enough for something else to swap the script.
        if let Some(path) = reader.changed(&code) {
            let detail = format!("{} changed while the evaluator judged it", path.display());
            decision.add("code_changed", Verdict::Ask, detail);
        }
        obs.provenance.evaluator = Some(e.evaluator.clone());
        Some(Consulted { evaluation: e, code })
    }
}

#[cfg(test)]
#[path = "unread_tests.rs"]
mod tests;
