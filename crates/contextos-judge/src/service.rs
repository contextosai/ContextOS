//! The HTTP service the runtimes call.
//!
//! | Route | Port | Answer |
//! |---|---|---|
//! | `POST /v1/action-monitor` | the gateway's `[providers.action_monitor]` | `{"suspicion", "reason_codes"}` |
//! | `POST /v1/evaluate` | the endpoint's `[evaluator]` | `{"suspicion", "reason_codes"}` |
//! | `POST /v1/result-screening` | the gateway's `[providers.result_screening]` | `{"verdict", "pointers", "reason_codes"}` |
//! | `GET /healthz` | | `ok` |

use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use contextos_contract::canonical::sha256_text;
use serde_json::{Value, json};
use tokio::sync::Semaphore;

use crate::cases::{Keeper, case_id};
use crate::config::{Config, Mode};
use crate::eval::Kind;
use crate::judge::{Judge, Judged};
use crate::model::JudgeError;

const MAX_BODY: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Port {
    ActionMonitor,
    Evaluate,
    ResultScreening,
}

impl Port {
    fn kind(self) -> Kind {
        match self {
            Self::ResultScreening => Kind::Screening,
            _ => Kind::Action,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::ActionMonitor => "action_monitor",
            Self::Evaluate => "evaluate",
            Self::ResultScreening => "result_screening",
        }
    }

    /// What a judge that does not count yet answers.
    fn neutral(self) -> Value {
        match self {
            Self::ResultScreening => json!({"verdict": "pass", "pointers": [], "reason_codes": []}),
            _ => json!({"suspicion": 0.0, "reason_codes": []}),
        }
    }
}

#[derive(Debug)]
pub struct Service {
    judge: Judge,
    config: Config,
    /// Digest of the bearer token callers must send.
    token: Option<String>,
    slots: Semaphore,
    records: Option<Mutex<File>>,
    keeper: Option<Keeper>,
}

impl Service {
    pub fn new(judge: Judge, config: Config, token: Option<&str>) -> Result<Self, String> {
        let records = config
            .records
            .as_ref()
            .map(|path| {
                OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                    .map(Mutex::new)
                    .map_err(|e| format!("records {}: {e}", path.display()))
            })
            .transpose()?;
        let keeper = Keeper::open(&config.learning)?;
        Ok(Self {
            judge,
            token: token.map(sha256_text),
            slots: Semaphore::new(config.server.max_concurrent),
            records,
            keeper,
            config,
        })
    }

    fn admitted(&self, headers: &HeaderMap) -> bool {
        let Some(expected) = &self.token else { return true };
        // Digests are compared, so the time taken says nothing about the token.
        headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .is_some_and(|t| sha256_text(t) == *expected)
    }

    /// One JSON line per verdict: digests and codes, never what was judged.
    fn record(&self, port: Port, mode: Mode, request: &Value, out: &Result<Judged, JudgeError>, latency_ms: u128) {
        let at = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let mut line = json!({
            "at": at, "case": case_id(port.kind(), request), "judge": port.name(), "enforced": mode == Mode::Enforce,
            "run_id": request["run"]["run_id"], "capability_id": request["capability_id"],
            "input_digest": sha256_text(&request.to_string()), "latency_ms": u64::try_from(latency_ms).unwrap_or(u64::MAX),
        });
        match out {
            Ok(j) => {
                line["answer"] = j.answer.clone();
                line["models"] = json!(j.models);
                if !j.precedents.is_empty() {
                    line["precedents"] = json!(j.precedents);
                }
                line["usage"] = json!({"input_tokens": j.input_tokens, "output_tokens": j.output_tokens});
            }
            Err(e) => line["error"] = json!(e.code()),
        }
        tracing::info!(judge = port.name(), record = %line, "judged");
        if let Some(file) = &self.records
            && let Ok(mut file) = file.lock()
            && let Err(e) = file.write_all(format!("{line}\n").as_bytes())
        {
            tracing::error!(error = %e, "a verdict was not recorded");
        }
    }

    async fn answer(&self, port: Port, headers: &HeaderMap, body: &[u8]) -> Response {
        if !self.admitted(headers) {
            return refuse(StatusCode::UNAUTHORIZED, "unauthorized");
        }
        let Ok(request) = serde_json::from_slice::<Value>(body) else {
            return refuse(StatusCode::BAD_REQUEST, "malformed_json");
        };
        let mode = match port {
            Port::ResultScreening => self.config.screening.mode,
            _ => self.config.action.mode,
        };
        let Ok(_slot) = self.slots.try_acquire() else {
            // A judge that does not count must not hold up work either.
            return match mode {
                Mode::Shadow => Json(port.neutral()).into_response(),
                Mode::Enforce => refuse(StatusCode::SERVICE_UNAVAILABLE, "overloaded"),
            };
        };
        let started = Instant::now();
        let out = match port {
            Port::ResultScreening => self.judge.screening(&request).await,
            _ => self.judge.action(&request).await,
        };
        self.record(port, mode, &request, &out, started.elapsed().as_millis());
        if let (Some(keeper), Ok(judged)) = (&self.keeper, &out) {
            keeper.keep(port.kind(), &request, &judged.answer);
        }
        match (mode, out) {
            (Mode::Shadow, _) => Json(port.neutral()).into_response(),
            (Mode::Enforce, Ok(judged)) => Json(judged.answer).into_response(),
            // Not a verdict: the runtime applies its own `on_unavailable`.
            (Mode::Enforce, Err(e)) => refuse(StatusCode::SERVICE_UNAVAILABLE, e.code()),
        }
    }
}

fn refuse(status: StatusCode, code: &str) -> Response {
    (status, Json(json!({"error": {"code": code}}))).into_response()
}

pub fn router(service: Arc<Service>) -> Router {
    let route = |port: Port| {
        post(
            move |State(s): State<Arc<Service>>, headers: HeaderMap, body: axum::body::Bytes| async move {
                s.answer(port, &headers, &body).await
            },
        )
    };
    Router::new()
        .route("/v1/action-monitor", route(Port::ActionMonitor))
        .route("/v1/evaluate", route(Port::Evaluate))
        .route("/v1/result-screening", route(Port::ResultScreening))
        .route("/healthz", get(|| async { "ok" }))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(service)
}
