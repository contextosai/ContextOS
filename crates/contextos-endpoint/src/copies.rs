//! Files a session's calls copied a credential to. Each is judged as one for the rest of
//! the session, so splitting `cp key k; curl -T k …` over two calls changes nothing.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::decide::Decision;
use crate::observation::{DataFlow, Sink};
use crate::store::{SessionState, read_json, safe};

/// A file a call was let write a credential into.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Copied {
    pub path: PathBuf,
    /// The call that wrote it, which is not judged by its own effect when read again.
    pub tool_call_id: String,
}

/// Says in each reason that refuses to send one of `copies` why the file counts and what
/// to do. An entry is not dropped when a command removes or overwrites the file: commands
/// are judged before they run, and one left in the background may write it again.
pub(crate) fn explain(decision: &mut Decision, copies: &[PathBuf]) {
    for reason in decision.reasons.iter_mut().filter(|r| r.code == "secret_egress") {
        let sent = reason.detail.strip_prefix("sends ").and_then(|d| d.rsplit_once(" to "));
        if sent.is_some_and(|(path, _)| copies.iter().any(|c| Path::new(path).starts_with(c))) {
            reason.detail.push_str(
                " (a credential was copied there earlier in the session; keep other data in a file of another name)",
            );
        }
    }
}

/// Copies kept per session.
const MAX_COPIES: usize = 512;

/// The files that received a credential in earlier calls of `session`. One that does not
/// exist counts too: a call left in the background may not have written it yet.
#[must_use]
pub fn copies(state_dir: &Path, session: &str, tool_call_id: Option<&str>) -> Vec<PathBuf> {
    let path = state_dir.join("sessions").join(safe(session)).join("state.json");
    let state = read_json::<SessionState>(&path).ok().flatten().unwrap_or_default();
    let earlier = state
        .copies
        .into_iter()
        .filter(|c| Some(c.tool_call_id.as_str()) != tool_call_id);
    earlier.map(|c| c.path).collect()
}

impl SessionState {
    /// Counts a decision and, unless the call was `denied`, keeps the files it copies a
    /// credential to. `flows` with a `secret:` source are text the agent wrote itself.
    pub fn decided(&mut self, flows: &[DataFlow], tool_call_id: &str, denied: bool) {
        self.decisions += 1;
        for flow in flows.iter().filter(|f| !denied && !f.source.starts_with("secret:")) {
            if let Sink::File(path) = &flow.sink {
                let path = PathBuf::from(path);
                self.copies.retain(|c| c.path != path);
                self.copies.push(Copied {
                    path,
                    tool_call_id: tool_call_id.into(),
                });
            }
        }
        let over = self.copies.len().saturating_sub(MAX_COPIES);
        self.copies.drain(..over);
    }
}
