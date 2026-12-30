//! What was judged, kept so that people's decisions about it can be learned from.
//!
//! One JSON line per verdict: the request with known secrets redacted, and the judge's
//! answer. Unlike the records this is content, so it is off unless `[learning] cases`
//! names a file.

use std::fs::File;
use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use contextos_contract::canonical::sha256_text;
use contextos_endpoint::secrets::Detectors;
use contextos_endpoint::store::safe;
use contextos_kernel::authorization::digest_action_binding;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::LearningConfig;
use crate::eval::Kind;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Kept {
    pub id: String,
    pub at: u64,
    pub judge: Kind,
    pub answer: Value,
    pub request: Value,
}

/// The id of a gateway action: its tenant and the digest an approval binds.
pub fn gateway_id(tenant: &str, digest: &str) -> String {
    id(&["gateway", tenant, digest])
}

/// The id of a coding agent's action: its session and the digest an approval binds.
pub fn endpoint_id(session: &str, digest: &str) -> String {
    id(&["endpoint", &safe(session), digest])
}

fn id(parts: &[&str]) -> String {
    let digest = sha256_text(&parts.join("\u{0}"));
    let hex = digest.trim_start_matches("sha256:");
    format!("case-{}", &hex[..hex.len().min(24)])
}

/// The id of a request: the same for every verdict on one action, and what a decision
/// about that action is matched by.
pub fn case_id(kind: Kind, request: &Value) -> String {
    let action = &request["action"];
    if kind == Kind::Action {
        if let (Some(tenant), Ok(digest)) = (
            request["run"]["tenant_id"].as_str(),
            digest_action_binding(&request["binding"]),
        ) {
            return gateway_id(tenant, &digest);
        }
        if let (Some(session), Some(digest)) = (
            action["identity"]["session_id"].as_str(),
            action["action_digest"].as_str(),
        ) {
            return endpoint_id(session, digest);
        }
    }
    id(&["request", &request.to_string()])
}

/// Appends judged requests to a file only its owner can read.
#[derive(Debug)]
pub struct Keeper {
    file: Mutex<(File, u64)>,
    limit: u64,
    outputs: bool,
    secrets: Detectors,
}

impl Keeper {
    /// `None` when nothing is to be kept.
    pub fn open(config: &LearningConfig) -> Result<Option<Self>, String> {
        let Some(path) = &config.cases else { return Ok(None) };
        let failed = |e: std::io::Error| format!("cases {}: {e}", path.display());
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(path)
            .map_err(failed)?;
        let size = file.metadata().map_err(failed)?.len();
        Ok(Some(Self {
            file: Mutex::new((file, size)),
            limit: config.max_cases_mb.saturating_mul(1024 * 1024),
            outputs: config.keep_outputs,
            secrets: Detectors::default(),
        }))
    }

    pub fn keep(&self, judge: Kind, request: &Value, answer: &Value) {
        if judge == Kind::Screening && !self.outputs {
            return;
        }
        let mut kept = Kept {
            id: case_id(judge, request),
            at: SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()),
            judge,
            answer: answer.clone(),
            request: request.clone(),
        };
        self.secrets.redact_json(&mut kept.request);
        let Ok(mut line) = serde_json::to_string(&kept) else {
            return;
        };
        line.push('\n');
        let Ok(mut guard) = self.file.lock() else { return };
        let (file, size) = &mut *guard;
        let after = *size + line.len() as u64;
        if after > self.limit {
            tracing::warn!(case = kept.id, "a case was not kept: the file has reached max_cases_mb");
            return;
        }
        match file.write_all(line.as_bytes()) {
            Ok(()) => *size = after,
            Err(e) => tracing::error!(error = %e, "a case was not kept"),
        }
    }
}

/// Reads kept cases one at a time: the file can be large.
pub fn read(path: &Path, mut each: impl FnMut(Kept)) -> Result<(), String> {
    let failed = |e: std::io::Error| format!("{}: {e}", path.display());
    for (i, line) in BufReader::new(File::open(path).map_err(failed)?).lines().enumerate() {
        let line = line.map_err(failed)?;
        if !line.trim().is_empty() {
            each(serde_json::from_str(&line).map_err(|e| format!("{} line {}: {e}", path.display(), i + 1))?);
        }
    }
    Ok(())
}
