//! The Vault token the audit signer sends, kept valid while the server runs.
//!
//! A token read once at startup expires with its TTL, and from then on every audit
//! append fails. Two ways keep it valid:
//!
//! - `token_file`: a file a Vault Agent (or another sidecar) keeps current. It is read
//!   again every 30 seconds and whenever Vault refuses the token.
//! - `renew_token = true`: the server renews its own token
//!   (`POST /v1/auth/token/renew-self`) at half its remaining TTL, as reported by
//!   `GET /v1/auth/token/lookup-self`. A token that is not renewable is left alone.

use std::sync::{Arc, RwLock, Weak};
use std::time::Duration;

use serde_json::Value;

/// How often a `token_file` is read again.
const FILE_RELOAD: Duration = Duration::from_secs(30);
/// The shortest wait between renewals.
const MIN_RENEW: Duration = Duration::from_secs(10);

/// Where the token comes from.
#[derive(Debug, Clone)]
pub enum Source {
    Env(String),
    File(String),
}

impl Source {
    pub fn read(&self) -> Result<String, String> {
        match self {
            Self::Env(name) => std::env::var(name).map_err(|_| format!("{name} is not set")),
            Self::File(path) => std::fs::read_to_string(path)
                .map(|t| t.trim().to_owned())
                .map_err(|e| format!("the Vault token file {path} cannot be read: {e}"))
                .and_then(|t| {
                    if t.is_empty() {
                        Err(format!("the Vault token file {path} is empty"))
                    } else {
                        Ok(t)
                    }
                }),
        }
    }
}

/// The current token, replaced when the source changes.
#[derive(Debug)]
pub struct Token {
    source: Source,
    current: RwLock<String>,
}

impl Token {
    pub fn load(source: Source) -> Result<Arc<Self>, String> {
        let current = RwLock::new(source.read()?);
        Ok(Arc::new(Self { source, current }))
    }

    pub fn get(&self) -> String {
        self.current
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Reads the source again; `true` when the token changed.
    pub fn reload(&self) -> bool {
        let Ok(next) = self.source.read() else {
            return false;
        };
        let mut current = self.current.write().unwrap_or_else(std::sync::PoisonError::into_inner);
        if *current == next {
            return false;
        }
        *current = next;
        true
    }

    pub fn from_file(&self) -> bool {
        matches!(self.source, Source::File(_))
    }
}

/// Reads a `token_file` again every 30 seconds while the signer lives.
pub async fn reload_file(token: Weak<Token>) {
    loop {
        tokio::time::sleep(FILE_RELOAD).await;
        let Some(token) = token.upgrade() else { return };
        if token.reload() {
            tracing::info!("reloaded the Vault token from its file");
        }
    }
}

/// Seconds until the next renewal: half the remaining TTL, at least ten seconds;
/// `None` when the token cannot be renewed (or never expires).
fn renew_after(lookup: &Value) -> Option<Duration> {
    let data = &lookup["data"];
    if data["renewable"] != true {
        return None;
    }
    let ttl = data["ttl"].as_u64().filter(|t| *t > 0)?;
    Some(Duration::from_secs(ttl / 2).max(MIN_RENEW))
}

/// Renews the token at half its TTL while the signer lives.
pub async fn renew(http: reqwest::Client, base: String, token: Weak<Token>) {
    loop {
        let Some(current) = token.upgrade() else { return };
        let lookup = http
            .get(format!("{base}/v1/auth/token/lookup-self"))
            .header("X-Vault-Token", current.get())
            .send()
            .await
            .and_then(reqwest::Response::error_for_status);
        let wait = match lookup {
            Ok(response) => match response.json::<Value>().await.ok().as_ref().map(renew_after) {
                Some(Some(wait)) => wait,
                Some(None) => {
                    tracing::info!("the Vault token is not renewable or does not expire; not renewing it");
                    return;
                }
                None => MIN_RENEW,
            },
            Err(error) => {
                tracing::warn!(%error, "could not look up the Vault token");
                MIN_RENEW
            }
        };
        drop(current);
        tokio::time::sleep(wait).await;
        let Some(current) = token.upgrade() else { return };
        let renewed = http
            .post(format!("{base}/v1/auth/token/renew-self"))
            .header("X-Vault-Token", current.get())
            .json(&serde_json::json!({}))
            .send()
            .await
            .and_then(reqwest::Response::error_for_status);
        match renewed {
            Ok(_) => tracing::debug!("renewed the Vault token"),
            Err(error) => tracing::warn!(%error, "could not renew the Vault token"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renewal_runs_at_half_the_ttl_only_for_renewable_tokens() {
        let lookup = |renewable: bool, ttl: u64| serde_json::json!({"data": {"renewable": renewable, "ttl": ttl}});
        assert_eq!(renew_after(&lookup(true, 3600)), Some(Duration::from_secs(1800)));
        assert_eq!(renew_after(&lookup(true, 4)), Some(MIN_RENEW));
        assert_eq!(renew_after(&lookup(false, 3600)), None);
        assert_eq!(renew_after(&lookup(true, 0)), None, "a root token never expires");
    }
}
