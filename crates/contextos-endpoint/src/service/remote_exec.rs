//! The executor as a client of the service: the service claims the ticket and
//! records the outcome in the state it owns; the command runs here, as the
//! developer, under the confinement the policy names.

use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;

use base64::Engine;
use serde_json::{Value, json};

use super::client::{CallError, call};
use super::wire::{Request, Verb};
use crate::dispatch::Executed;
use crate::executor::{ExecutorConfig, Outcome, Ticket, run_with};
use crate::secrets::Detectors;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

fn unreadable(what: &str) -> CallError {
    CallError::Unreachable(format!("the service's answer has no readable {what}"))
}

/// Runs ticket `id` through the service at `socket`. `Err` means the service gave
/// no answer to the claim, and nothing ran. Once the claim succeeded the command
/// runs, and an outcome the service did not take is reported on standard error,
/// with the output redacted by `detectors`; the claim it leaves is held when its
/// deadline passes.
pub fn execute<S: std::hash::BuildHasher>(
    socket: &Path,
    id: &str,
    env: HashMap<String, String, S>,
    home: Option<&Path>,
    detectors: &Detectors,
    timeout: Duration,
    now: impl Fn() -> u64,
) -> Result<Executed, CallError> {
    let begin = Request::new(
        Verb::ExecBegin,
        json!({"ticket": id, "env": env.into_iter().collect::<std::collections::BTreeMap<_, _>>()}),
        now(),
    );
    let claimed = match call(socket, &begin, timeout) {
        Ok(claimed) => claimed,
        Err(CallError::Refused(r)) if r.code == "ticket_refused" => return Ok(Executed::refused(r.message)),
        Err(e) => return Err(e),
    };
    let ticket: Ticket = serde_json::from_value(claimed["ticket"].clone()).map_err(|_| unreadable("ticket"))?;
    let config: ExecutorConfig =
        serde_json::from_value(claimed["executor"].clone()).map_err(|_| unreadable("executor settings"))?;
    let credentials: Vec<(String, String)> =
        serde_json::from_value(claimed["credentials"].clone()).map_err(|_| unreadable("credentials"))?;
    let (outcome, stdout, stderr) = run_with(&config, &ticket, home, &credentials);
    let end = Request::new(
        Verb::ExecEnd,
        json!({"ticket": ticket.id, "outcome": outcome, "stdout": B64.encode(&stdout), "stderr": B64.encode(&stderr)}),
        now(),
    );
    match call(socket, &end, timeout) {
        Ok(reported) => Ok(reported_outcome(&reported)
            .unwrap_or_else(|| unrecorded(outcome, &stdout, &stderr, detectors, "its answer was unreadable"))),
        Err(e) => Ok(unrecorded(outcome, &stdout, &stderr, detectors, &e.to_string())),
    }
}

fn reported_outcome(reported: &Value) -> Option<Executed> {
    let decode = |key: &str| B64.decode(reported[key].as_str()?).ok();
    Some(Executed {
        outcome: serde_json::from_value(reported["outcome"].clone()).ok()?,
        stdout: decode("stdout")?,
        stderr: decode("stderr")?,
        redacted: usize::try_from(reported["redacted"].as_u64()?).ok()?,
        hold: reported["hold"].as_str().map(String::from),
    })
}

/// The outcome the service did not record: the output redacted here, and a note.
fn unrecorded(outcome: Outcome, stdout: &[u8], stderr: &[u8], detectors: &Detectors, why: &str) -> Executed {
    let redact = |bytes: &[u8]| {
        let (text, n) = detectors.redact(&String::from_utf8_lossy(bytes));
        (if n > 0 { text.into_bytes() } else { bytes.to_vec() }, n)
    };
    let (stdout, n1) = redact(stdout);
    let (mut stderr, n2) = redact(stderr);
    stderr.extend_from_slice(
        format!(
            "\ncontextos: the endpoint service did not record the outcome ({why}); the operation stays claimed and is held when its deadline passes\n"
        )
        .as_bytes(),
    );
    Executed {
        outcome,
        stdout,
        stderr,
        redacted: n1 + n2,
        hold: None,
    }
}
