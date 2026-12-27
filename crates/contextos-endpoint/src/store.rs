//! The endpoint's local state: per-session labels, evidence and journal; task
//! authorizations; exact approvals; and holds on actions whose outcome is unknown.
//!
//! Layout under the state directory:
//!
//! ```text
//! sessions/<id>/state.json      labels, pending actions, recent evidence
//! sessions/<id>/journal.jsonl   hash-chained record of every event
//! authorizations/<id>.json      task authorizations granted by a person
//! approvals/<digest>.json       single-use approvals of one exact action (see [`crate::approval`])
//! operations/<id>.json          consequential operations in flight (see [`crate::ledger`])
//! holds/<id>.json               consequential actions with an unknown outcome
//! ```
//!
//! The journal is tamper-evident, not tamper-proof: the agent runs as the same user.
//! The policy therefore denies the agent writes to this directory and the endpoint's
//! administrative commands, and the export to Tower carries the chain head so a
//! rewritten journal is detected there.

use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::decide::TaskAuthorization;
use crate::evaluator::{EvidenceItem, Source};

/// Evidence items kept per session for the evaluator.
const MAX_EVIDENCE: usize = 24;
/// Characters kept of each evidence item.
const MAX_EVIDENCE_TEXT: usize = 2000;

/// A file-name-safe form of an identifier.
#[must_use]
pub fn safe(id: &str) -> String {
    let cleaned: String = id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(96)
        .collect();
    if cleaned.is_empty() { "_".into() } else { cleaned }
}

/// An exclusive lock on a directory, by an exclusively created file.
#[derive(Debug)]
pub struct Lock(PathBuf);

impl Lock {
    pub fn acquire(dir: &Path) -> Result<Self, String> {
        create_dirs(dir)?;
        let path = dir.join(".lock");
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(_) => return Ok(Self(path)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    let stale = std::fs::metadata(&path)
                        .and_then(|m| m.modified())
                        .ok()
                        .and_then(|t| t.elapsed().ok())
                        .is_some_and(|age| age > Duration::from_secs(30));
                    if stale {
                        let _ = std::fs::remove_file(&path);
                        continue;
                    }
                    if Instant::now() >= deadline {
                        return Err(format!("{} is locked", dir.display()));
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => return Err(format!("{}: {e}", path.display())),
            }
        }
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Creates `dir` and its missing parents, owner-only (`0700`) whatever the umask.
pub fn create_dirs(dir: &Path) -> Result<(), String> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))
}

/// Makes a directory's entries (a file created, renamed or removed in it) durable.
pub fn sync_dir(dir: &Path) -> Result<(), String> {
    std::fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| format!("{}: could not be made durable: {e}", dir.display()))
}

/// Writes so far, naming each temporary file uniquely.
static WRITES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Writes `value` to `path` atomically and durably: a temporary file, flushed to
/// disk, renamed over it, and the directory flushed. An error means the write may
/// not survive a crash, and the caller must not act as if it had.
pub fn write_json(path: &Path, value: &impl Serialize) -> Result<(), String> {
    let dir = path.parent().unwrap_or(Path::new("."));
    create_dirs(dir)?;
    // Unique per write: the service writes from several threads at once.
    let n = WRITES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = path.with_extension(format!("tmp{}-{n}", std::process::id()));
    let bytes = serde_json::to_vec_pretty(value).map_err(|e| e.to_string())?;
    // Readable by the state's owner only, from the moment it exists: some records
    // hold keys (the device key) and all of them describe the developer's work.
    let written = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .and_then(|mut f| f.write_all(&bytes).and_then(|()| f.sync_all()));
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("{}: {e}", tmp.display()));
    }
    std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))?;
    sync_dir(dir).map_err(|e| format!("{} was written, but may not survive a crash: {e}", path.display()))
}

/// Creates the marker `path` exclusively and durably: `Ok(true)` when this call
/// created it, `Ok(false)` when it already existed. A marker that cannot be made
/// durable is an error, so nothing is used up that a crash could give back.
pub fn create_marker(path: &Path) -> Result<bool, String> {
    let dir = path.parent().unwrap_or(Path::new("."));
    create_dirs(dir)?;
    match OpenOptions::new().write(true).create_new(true).mode(0o600).open(path) {
        Ok(file) => {
            file.sync_all().map_err(|e| format!("{}: {e}", path.display()))?;
            sync_dir(dir).map(|()| true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

pub fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<Option<T>, String> {
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|e| format!("{}: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Labels {
    /// Why the session counts as having read sensitive data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secrets: Option<String>,
    /// Why the session counts as having read untrusted content.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub untrusted: Option<String>,
}

/// A consequential action that was allowed and has not reported its outcome.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Pending {
    pub tool_call_id: String,
    pub action_digest: String,
    pub targets: Vec<String>,
    pub at: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SessionState {
    pub session_id: String,
    pub started_at: u64,
    #[serde(default)]
    pub agent: String,
    #[serde(default)]
    pub labels: Labels,
    #[serde(default)]
    pub pending: Vec<Pending>,
    #[serde(default)]
    pub evidence: Vec<EvidenceItem>,
    #[serde(default)]
    pub journal_seq: u64,
    #[serde(default)]
    pub journal_head: String,
    #[serde(default)]
    pub decisions: u64,
    /// MCP configuration fingerprints seen at session start.
    #[serde(default)]
    pub mcp: Vec<(String, String)>,
    /// Calls refused in the last minutes, to recognize a way around them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refused: Vec<crate::workaround::Refused>,
    /// Files that received a credential, newest last.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub copies: Vec<crate::copies::Copied>,
}

impl SessionState {
    pub fn remember(&mut self, source: Source, text: &str, at: u64) {
        let text: String = text.chars().take(MAX_EVIDENCE_TEXT).collect();
        self.evidence.push(EvidenceItem { source, text, at });
        if self.evidence.len() > MAX_EVIDENCE {
            // Keep the user's words longest: drop the oldest other item first.
            let drop = self
                .evidence
                .iter()
                .position(|e| e.source != Source::UserPrompt)
                .unwrap_or(0);
            self.evidence.remove(drop);
        }
    }

    #[must_use]
    pub fn labels_json(&self) -> Value {
        json!({"secrets": self.labels.secrets.is_some(), "untrusted": self.labels.untrusted.is_some()})
    }
}

/// A consequential action whose outcome is unknown, held until a person reconciles it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Hold {
    pub id: String,
    pub session_id: String,
    pub action_digest: String,
    pub targets: Vec<String>,
    pub reason: String,
    pub at: u64,
    /// The ledger operation it holds (see [`crate::ledger`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<String>,
}

pub use crate::approval::Approval;

/// The state directory.
#[derive(Debug, Clone)]
pub struct Store {
    pub dir: PathBuf,
    /// The policy requires signed approvals and authorizations.
    pub require_signed: bool,
}

/// Left in the state directory once approvers were listed: a trust file that later
/// lists none, or is gone, then accepts nothing unsigned.
const APPROVERS_SEEN: &str = "approvers.required";

impl Store {
    #[must_use]
    pub fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            require_signed: false,
        }
    }

    /// This store, with the policy's `[approvals] require_signed`.
    #[must_use]
    pub fn requiring_signed(mut self, required: bool) -> Self {
        self.require_signed = required;
        self
    }

    #[must_use]
    pub fn session_dir(&self, session: &str) -> PathBuf {
        self.dir.join("sessions").join(safe(session))
    }

    /// Runs `f` on the session's state under its lock, then saves it.
    pub fn with_session<T>(
        &self,
        session: &str,
        now: u64,
        f: impl FnOnce(&mut SessionState, &mut Journal) -> T,
    ) -> Result<T, String> {
        let dir = self.session_dir(session);
        let _lock = Lock::acquire(&dir)?;
        let path = dir.join("state.json");
        let mut state: SessionState = read_json(&path)?.unwrap_or_else(|| SessionState {
            session_id: session.into(),
            started_at: now,
            ..SessionState::default()
        });
        let mut journal = Journal {
            path: dir.join("journal.jsonl"),
            entries: Vec::new(),
        };
        let out = f(&mut state, &mut journal);
        journal.flush(&mut state, now)?;
        write_json(&path, &state)?;
        Ok(out)
    }

    /// Leaves the marker that approvers were listed, once. Owner-only like every
    /// record: it is one of the trusted files.
    fn mark_approvers_required(&self) -> Result<(), String> {
        let seen = self.dir.join(APPROVERS_SEEN);
        if seen.try_exists().unwrap_or(false) {
            return Ok(());
        }
        let created = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&seen)
            .and_then(|mut f| {
                f.write_all(b"Approvers were listed in trust.json: approvals need their signature until an administrator removes this file.\n")
                    .and_then(|()| f.sync_all())
            });
        match created {
            Ok(()) => sync_dir(&self.dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
            Err(e) => Err(format!("{}: {e}", seen.display())),
        }
    }

    /// Writes the trust file. When it lists approvers the marker is made durable
    /// first, so deleting the trust file never reads as "no approvers were ever
    /// listed", even before anything has read it.
    pub fn write_trust(&self, trust: &crate::engine::Trust) -> Result<(), String> {
        if !trust.approvers.is_empty() {
            self.mark_approvers_required()?;
        }
        write_json(&self.dir.join("trust.json"), trust)
    }

    /// The approvers the trust file lists. When it lists none, but the policy
    /// requires signatures or approvers were listed before, or when it cannot be
    /// read, the answer is one approver nobody can satisfy, so nothing is accepted
    /// unsigned.
    #[must_use]
    pub fn approvers(&self) -> Vec<crate::bundle::TrustedKey> {
        let unsatisfiable = |why: &str| {
            vec![crate::bundle::TrustedKey {
                kid: format!("<{why}>"),
                public_key: String::new(),
            }]
        };
        let seen = self.dir.join(APPROVERS_SEEN);
        match read_json::<crate::engine::Trust>(&self.dir.join("trust.json")) {
            Ok(Some(trust)) if !trust.approvers.is_empty() => {
                // A trust file written by hand, not through `write_trust`.
                let _ = self.mark_approvers_required();
                trust.approvers
            }
            Ok(_) if self.require_signed => {
                unsatisfiable("the policy requires signed approvals and no approver is listed")
            }
            // A marker that cannot be checked counts as present.
            Ok(_) if seen.try_exists().unwrap_or(true) => {
                unsatisfiable("approvers were listed and the trust file no longer lists them")
            }
            Ok(_) => Vec::new(),
            Err(_) => unsatisfiable("unreadable trust file"),
        }
    }

    /// `none` (grants need no signature), `listed`, or `missing` (signatures are
    /// required and no usable approver is listed).
    #[must_use]
    pub fn approver_state(&self) -> &'static str {
        match self.approvers().first() {
            None => "none",
            Some(k) if k.public_key.is_empty() => "missing",
            Some(_) => "listed",
        }
    }

    /// Every task authorization on disk, signed or not.
    #[must_use]
    pub fn authorizations_unchecked(&self) -> Vec<TaskAuthorization> {
        list(&self.dir.join("authorizations"))
    }

    /// The task authorizations that count: not revoked, and signed by a trusted
    /// approver when the trust file lists any. A revoked one written back (a signed
    /// record replayed) does not count again.
    pub fn authorizations(&self) -> Vec<TaskAuthorization> {
        let approvers = self.approvers();
        list::<TaskAuthorization>(&self.dir.join("authorizations"))
            .into_iter()
            .filter(|a| crate::approver::authorization_valid(a, &approvers) && !self.revoked(&a.id))
            .collect()
    }

    /// The most recent unexpired authorization covering `repository`.
    #[must_use]
    pub fn authorization_for(&self, repository: Option<&str>, now: u64) -> Option<TaskAuthorization> {
        self.authorizations()
            .into_iter()
            .filter(|a| a.expires_at > now)
            .filter(|a| {
                a.repository
                    .as_deref()
                    .is_none_or(|r| repository.is_some_and(|repo| Path::new(repo).starts_with(r)))
            })
            .max_by_key(|a| a.granted_at)
    }

    pub fn grant(&self, auth: &TaskAuthorization) -> Result<(), String> {
        write_json(
            &self.dir.join("authorizations").join(format!("{}.json", safe(&auth.id))),
            auth,
        )
    }

    /// Every hold that could be read. For decisions use [`Store::holds_checked`],
    /// which fails rather than overlooks an unreadable hold.
    pub fn holds(&self) -> Vec<Hold> {
        list(&self.dir.join("holds"))
    }

    /// Every hold, or an error when the directory or any hold cannot be read: a
    /// hold that cannot be read must not let its repeat through.
    pub fn holds_checked(&self) -> Result<Vec<Hold>, String> {
        list_strict(&self.dir.join("holds"))
    }

    pub fn hold(&self, hold: &Hold) -> Result<(), String> {
        write_json(&self.dir.join("holds").join(format!("{}.json", safe(&hold.id))), hold)
    }

    /// Removes a hold; `false` if there was none.
    pub fn release(&self, id: &str) -> bool {
        std::fs::remove_file(self.dir.join("holds").join(format!("{}.json", safe(id)))).is_ok()
    }
}

pub(crate) fn list<T: for<'de> Deserialize<'de>>(dir: &Path) -> Vec<T> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().is_some_and(|e| e.eq_ignore_ascii_case("json"))
            && let Ok(Some(item)) = read_json(&path)
        {
            out.push(item);
        }
    }
    out
}

/// Every `*.json` item in `dir`; an unreadable directory or item is an error (a
/// missing directory is empty).
pub(crate) fn list_strict<T: for<'de> Deserialize<'de>>(dir: &Path) -> Result<Vec<T>, String> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    };
    let mut out = Vec::new();
    for entry in entries {
        let path = entry.map_err(|e| format!("{}: {e}", dir.display()))?.path();
        if path.extension().is_some_and(|e| e.eq_ignore_ascii_case("json")) {
            out.extend(read_json(&path)?);
        }
    }
    Ok(out)
}

/// Events appended to a session's journal when its state is saved.
#[derive(Debug)]
pub struct Journal {
    path: PathBuf,
    entries: Vec<Value>,
}

impl Journal {
    pub fn record(&mut self, event: Value) {
        self.entries.push(event);
    }

    fn flush(&mut self, state: &mut SessionState, now: u64) -> Result<(), String> {
        if self.entries.is_empty() {
            return Ok(());
        }
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&self.path)
            .map_err(|e| format!("{}: {e}", self.path.display()))?;
        for event in self.entries.drain(..) {
            state.journal_seq += 1;
            let body = json!({"seq": state.journal_seq, "at": now, "prev": state.journal_head, "event": event});
            let hash = contextos_contract::canonical::sha256_canonical(&body)
                .unwrap_or_else(|_| contextos_contract::canonical::sha256_text(&body.to_string()));
            let line = json!({"seq": state.journal_seq, "at": now, "prev": state.journal_head, "hash": hash, "event": body["event"]});
            writeln!(file, "{line}").map_err(|e| e.to_string())?;
            state.journal_head = hash;
        }
        // The journal is evidence: an entry that might not survive a crash is an
        // error, and the state that names its head is not written.
        file.sync_data()
            .map_err(|e| format!("{}: could not be made durable: {e}", self.path.display()))
    }
}

/// Re-computes a journal's chain; returns the number of entries and the head, or the
/// first broken sequence number.
pub fn verify_journal(path: &Path) -> Result<(u64, String), String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut head = String::new();
    let mut seq = 0u64;
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let entry: Value = serde_json::from_str(line).map_err(|e| format!("entry {}: {e}", seq + 1))?;
        seq += 1;
        let body = json!({"seq": entry["seq"], "at": entry["at"], "prev": entry["prev"], "event": entry["event"]});
        let hash = contextos_contract::canonical::sha256_canonical(&body)
            .unwrap_or_else(|_| contextos_contract::canonical::sha256_text(&body.to_string()));
        if entry["seq"] != seq || entry["prev"] != head.as_str() || entry["hash"] != hash.as_str() {
            return Err(format!("journal broken at entry {seq}"));
        }
        head = hash;
    }
    Ok((seq, head))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store(name: &str) -> Store {
        let dir = std::env::temp_dir().join(format!("contextos-store-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Store::new(dir)
    }

    #[test]
    fn journal_chains_and_detects_edits() {
        let s = store("journal");
        for i in 0..3 {
            s.with_session("sess/1", 10 + i, |state, journal| {
                state.decisions += 1;
                journal.record(json!({"kind": "decision", "i": i}));
            })
            .unwrap();
        }
        let path = s.session_dir("sess/1").join("journal.jsonl");
        let (n, head) = verify_journal(&path).unwrap();
        assert_eq!(n, 3);
        assert!(head.starts_with("sha256:"));
        let text = std::fs::read_to_string(&path).unwrap().replace("\"i\":1", "\"i\":9");
        std::fs::write(&path, text).unwrap();
        assert!(verify_journal(&path).is_err());
    }

    #[test]
    fn evidence_is_bounded_and_keeps_prompts() {
        let mut state = SessionState::default();
        state.remember(Source::UserPrompt, "deploy to staging", 1);
        for i in 0..40 {
            state.remember(Source::ToolOutput, &format!("out {i}"), 2);
        }
        assert_eq!(state.evidence.len(), MAX_EVIDENCE);
        assert_eq!(state.evidence[0].source, Source::UserPrompt);
    }
}
