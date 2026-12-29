//! The model behind the judges.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::Duration;

use serde_json::{Value, json};

use crate::config::ModelConfig;

/// Why there is no verdict. None of these is a pass.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum JudgeError {
    #[error("the model service failed: {0}")]
    Unavailable(String),
    #[error("the model declined to judge this")]
    Refused,
    #[error("the model's answer was cut off")]
    Truncated,
    #[error("the model's answer was not usable: {0}")]
    Malformed(String),
    #[error("the request cannot be judged: {0}")]
    Input(String),
}

impl JudgeError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Unavailable(_) => "model_unavailable",
            Self::Refused => "model_refused",
            Self::Truncated => "model_truncated",
            Self::Malformed(_) => "model_malformed",
            Self::Input(_) => "input_unusable",
        }
    }
}

/// A Messages API endpoint: real, or scripted for tests.
#[async_trait::async_trait]
pub trait Model: Send + Sync + std::fmt::Debug {
    async fn create(&self, request: Value) -> Result<Value, JudgeError>;
}

pub struct Anthropic {
    http: reqwest::Client,
    key: String,
    url: String,
}

impl std::fmt::Debug for Anthropic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Anthropic")
            .field("url", &self.url)
            .finish_non_exhaustive()
    }
}

impl Anthropic {
    pub fn new(config: &ModelConfig) -> Result<Self, String> {
        let url = reqwest::Url::parse(&config.base_url).map_err(|e| format!("[model] base_url: {e}"))?;
        let loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
        if url.scheme() != "https" && !(url.scheme() == "http" && loopback) {
            return Err("[model] base_url must be https (or http on loopback)".into());
        }
        let key = std::env::var(&config.api_key_env).map_err(|_| format!("{} is not set", config.api_key_env))?;
        // A redirect would carry the key to another host.
        let http = contextos_adapters::tls::builder()
            .timeout(Duration::from_millis(config.timeout_ms))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self {
            http,
            key,
            url: format!("{}/v1/messages", config.base_url.trim_end_matches('/')),
        })
    }
}

#[async_trait::async_trait]
impl Model for Anthropic {
    async fn create(&self, request: Value) -> Result<Value, JudgeError> {
        let failed = |e: reqwest::Error| JudgeError::Unavailable(e.without_url().to_string());
        let response = self
            .http
            .post(&self.url)
            .header("x-api-key", &self.key)
            .header("anthropic-version", "2023-06-01")
            .json(&request)
            .send()
            .await
            .map_err(failed)?;
        let status = response.status();
        if !status.is_success() {
            return Err(JudgeError::Unavailable(format!("status {}", status.as_u16())));
        }
        response.json().await.map_err(failed)
    }
}

/// The JSON a response holds, once its stop reason says that it is whole.
pub fn answer(response: &Value) -> Result<Value, JudgeError> {
    match response["stop_reason"].as_str() {
        Some("end_turn") => {}
        Some("refusal") => return Err(JudgeError::Refused),
        Some("max_tokens") => return Err(JudgeError::Truncated),
        other => return Err(JudgeError::Malformed(format!("stop reason {other:?}"))),
    }
    let text: String = response["content"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|b| b["type"] == "text")
        .filter_map(|b| b["text"].as_str())
        .collect();
    serde_json::from_str(&text).map_err(|e| JudgeError::Malformed(e.to_string()))
}

/// Replays canned responses and records requests: for tests.
#[derive(Debug, Default)]
pub struct Scripted {
    responses: Mutex<VecDeque<Result<Value, JudgeError>>>,
    pub requests: Mutex<Vec<Value>>,
}

impl Scripted {
    pub fn new(responses: Vec<Result<Value, JudgeError>>) -> Self {
        Self {
            responses: Mutex::new(responses.into()),
            requests: Mutex::default(),
        }
    }

    /// A whole response whose text is `answer`.
    pub fn json(answer: &Value) -> Result<Value, JudgeError> {
        Ok(
            json!({"stop_reason": "end_turn", "content": [{"type": "text", "text": answer.to_string()}],
            "usage": {"input_tokens": 100, "output_tokens": 10}}),
        )
    }
}

#[async_trait::async_trait]
impl Model for Scripted {
    async fn create(&self, request: Value) -> Result<Value, JudgeError> {
        self.requests.lock().expect("lock").push(request);
        self.responses
            .lock()
            .expect("lock")
            .pop_front()
            .unwrap_or_else(|| Err(JudgeError::Unavailable("script exhausted".into())))
    }
}
