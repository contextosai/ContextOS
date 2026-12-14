//! Activity export after each report: the session journals' new entries, sent to
//! Tower in signed batches (see `contextos_endpoint::activity`).

use std::path::Path;
use std::time::Duration;

use contextos_endpoint::activity::{self, ACTIVITY_SCHEMA, ActivityBatch, Content, MAX_BATCH};
use contextos_endpoint::engine::now;
use contextos_endpoint::fleet::{self, Device, DeviceKey};
use serde_json::{Value, json};

/// Batches sent per report, at most; the rest wait for the next report.
const MAX_BATCHES: usize = 25;

/// Sends what the journals hold past the acknowledged cursor. Returns a summary; an
/// error stops the export and leaves the cursor at the last acknowledged batch.
pub(crate) fn push(dir: &Path, device: &Device, key: &DeviceKey, content: Content, timeout: Duration) -> Value {
    let mut sent = 0usize;
    let mut accepted = 0u64;
    for _ in 0..MAX_BATCHES {
        let mut cursor = match activity::load_cursor(dir) {
            Ok(c) => c,
            Err(e) => return json!({"sent": sent, "accepted": accepted, "error": e}),
        };
        let (events, next) = activity::collect(dir, content, &cursor, MAX_BATCH);
        if events.is_empty() {
            // Sessions whose entries were all bookkeeping still advance.
            if next != cursor {
                let _ = activity::save_cursor(dir, &next);
            }
            break;
        }
        // The sequence is saved before sending, so a crash never reuses it.
        cursor.sequence += 1;
        if let Err(e) = activity::save_cursor(dir, &cursor) {
            return json!({"sent": sent, "accepted": accepted, "error": e});
        }
        let count = events.len();
        let batch = ActivityBatch {
            device_id: device.device_id.clone(),
            sequence: cursor.sequence,
            sent_at: now(),
            events,
        };
        let signed = match key.sign(ACTIVITY_SCHEMA, batch) {
            Ok(s) => s,
            Err(e) => return json!({"sent": sent, "accepted": accepted, "error": e}),
        };
        let value = serde_json::to_value(&signed).unwrap_or(Value::Null);
        match fleet::post(&format!("{}/api/endpoints/activity", device.tower), &value, timeout) {
            Ok(reply) => {
                accepted += reply["accepted"].as_u64().unwrap_or(0);
                sent += count;
                let acknowledged = activity::Cursor {
                    sequence: cursor.sequence,
                    sessions: next.sessions,
                };
                if let Err(e) = activity::save_cursor(dir, &acknowledged) {
                    return json!({"sent": sent, "accepted": accepted, "error": e});
                }
            }
            Err(e) => return json!({"sent": sent, "accepted": accepted, "error": e}),
        }
    }
    json!({"sent": sent, "accepted": accepted})
}
