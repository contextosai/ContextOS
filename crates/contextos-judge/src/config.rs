//! The service's configuration file.

use std::net::SocketAddr;
use std::path::PathBuf;

use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub server: ServerConfig,
    #[serde(default)]
    pub model: ModelConfig,
    /// Actions: `/v1/action-monitor` and `/v1/evaluate`.
    #[serde(default)]
    pub action: JudgeConfig,
    /// Tool output: `/v1/result-screening`.
    #[serde(default)]
    pub screening: JudgeConfig,
    /// Verdicts are appended here as JSON lines, without the content judged.
    #[serde(default)]
    pub records: Option<PathBuf>,
    #[serde(default)]
    pub learning: LearningConfig,
}

/// `[learning]`: what is kept to learn from, and what was learned.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LearningConfig {
    /// Judged requests are appended here, known secrets redacted. Off unless set: it is
    /// the content of actions, unlike `records`.
    pub cases: Option<PathBuf>,
    /// Keep the tool outputs that were screened too.
    pub keep_outputs: bool,
    /// Nothing more is kept once the file is this large.
    pub max_cases_mb: u64,
    /// What `contextos-judge learn` wrote, once a person has read it. Similar decisions
    /// from it are shown to the model.
    pub precedents: Option<PathBuf>,
}

impl Default for LearningConfig {
    fn default() -> Self {
        Self {
            cases: None,
            keep_outputs: false,
            max_cases_mb: 256,
            precedents: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    pub listen: SocketAddr,
    /// Environment variable holding the bearer token callers send. Required unless the
    /// service listens on loopback.
    #[serde(default)]
    pub token_env: Option<String>,
    /// Requests judged at once; past this a caller gets 503.
    #[serde(default = "sixty_four")]
    pub max_concurrent: usize,
}

fn sixty_four() -> usize {
    64
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ModelConfig {
    pub api_key_env: String,
    pub base_url: String,
    /// Judges every request.
    pub fast: String,
    /// Judges what the fast model finds risky or is unsure of. Empty: no second opinion.
    pub strong: String,
    /// Longest one model call may take.
    pub timeout_ms: u64,
}

impl Default for ModelConfig {
    fn default() -> Self {
        Self {
            api_key_env: "ANTHROPIC_API_KEY".into(),
            base_url: "https://api.anthropic.com".into(),
            fast: "claude-haiku-5-5".into(),
            strong: "claude-opus-5-6".into(),
            timeout_ms: 20_000,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Judge and record, and answer neutrally.
    #[default]
    Shadow,
    /// Answer with the verdict.
    Enforce,
}

#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct JudgeConfig {
    pub mode: Mode,
}

impl Config {
    pub fn parse(text: &str) -> Result<Self, String> {
        let config: Self = toml::from_str(text).map_err(|e| e.to_string())?;
        if config.server.token_env.is_none() && !config.server.listen.ip().is_loopback() {
            return Err("[server] token_env is required unless the service listens on loopback".into());
        }
        if config.server.max_concurrent == 0 || config.model.timeout_ms == 0 {
            return Err("max_concurrent and timeout_ms must be positive".into());
        }
        if config.model.fast.is_empty() {
            return Err("[model] fast must name a model".into());
        }
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_judge_starts_in_shadow_and_a_public_one_needs_a_token() {
        let c = Config::parse("[server]\nlisten = \"127.0.0.1:7720\"").unwrap();
        assert_eq!((c.action.mode, c.screening.mode), (Mode::Shadow, Mode::Shadow));
        assert!(Config::parse("[server]\nlisten = \"0.0.0.0:7720\"").is_err());
        assert!(Config::parse("[server]\nlisten = \"0.0.0.0:7720\"\ntoken_env = \"T\"").is_ok());
        assert!(Config::parse("[server]\nlisten = \"127.0.0.1:1\"\n[action]\nmode = \"allow\"").is_err());
    }
}
