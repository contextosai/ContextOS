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
//! - `[audit.kms.kubernetes]`: the server logs in with its Kubernetes service account
//!   (`POST /v1/auth/{mount}/login` with the projected token) and logs in again at two
//!   thirds of the lease, and whenever Vault refuses the token. The service account
//!   token file is read on every login, so a rotated projected token is picked up.

use std::sync::{Arc, RwLock, Weak};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// How often a `token_file` is read again.
const FILE_RELOAD: Duration = Duration::from_secs(30);
/// The shortest wait between renewals.
const MIN_RENEW: Duration = Duration::from_secs(10);

/// `[audit.kms.kubernetes]`: Vault's Kubernetes auth method.
#[derive(Debug, Clone, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KubernetesAuth {
    /// The Vault role bound to this service account.
    pub role: String,
    /// The auth method's mount path (default `kubernetes`).
    #[serde(default = "default_kubernetes_mount")]
    pub mount: String,
    /// The service account token file (default: the projected token Kubernetes mounts).
    #[serde(default = "default_jwt_file")]
    pub jwt_file: String,
}

fn default_kubernetes_mount() -> String {
    "kubernetes".into()
}

fn default_jwt_file() -> String {
    "/var/run/secrets/kubernetes.io/serviceaccount/token".into()
}

/// Where the token comes from.
#[derive(Debug, Clone)]
pub enum Source {
    Env(String),
    File(String),
    /// Logged in for: see [`login`].
    Kubernetes(KubernetesAuth),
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
            Self::Kubernetes(auth) => Err(format!(
                "a token from Kubernetes auth (role {}) is obtained by logging in",
                auth.role
            )),
        }
    }

    /// Checks what the source needs without contacting Vault.
    pub fn check(&self) -> Result<(), String> {
        match self {
            Self::Kubernetes(auth) => service_account_token(auth).map(|_| ()),
            other => other.read().map(|_| ()),
        }
    }
}

fn service_account_token(auth: &KubernetesAuth) -> Result<String, String> {
    if auth.role.is_empty() || auth.mount.is_empty() || auth.mount.contains(['?', '#']) {
        return Err("[audit.kms.kubernetes] needs a role and a mount path".into());
    }
    let jwt = std::fs::read_to_string(&auth.jwt_file)
        .map_err(|e| format!("the service account token {} cannot be read: {e}", auth.jwt_file))?;
    let jwt = jwt.trim();
    if jwt.is_empty() {
        return Err(format!("the service account token {} is empty", auth.jwt_file));
    }
    Ok(jwt.to_owned())
}

/// Logs in with Kubernetes auth: the client token, and when to log in again (two
/// thirds of the lease, at least ten seconds; `None` for a token without a lease).
pub async fn login(
    http: &reqwest::Client,
    base: &str,
    auth: &KubernetesAuth,
) -> Result<(String, Option<Duration>), String> {
    let jwt = service_account_token(auth)?;
    let answer: Value = http
        .post(format!("{base}/v1/auth/{}/login", auth.mount.trim_matches('/')))
        .json(&serde_json::json!({"role": auth.role, "jwt": jwt}))
        .send()
        .await
        .map_err(|_| "Vault is unreachable for the Kubernetes login".to_owned())?
        .error_for_status()
        .map_err(|e| {
            format!(
                "Vault refused the Kubernetes login ({})",
                e.status().unwrap_or_default()
            )
        })?
        .json()
        .await
        .map_err(|_| "Vault answered the Kubernetes login with malformed JSON".to_owned())?;
    let token = answer["auth"]["client_token"]
        .as_str()
        .filter(|t| !t.is_empty())
        .ok_or_else(|| "Vault's Kubernetes login returned no client token".to_owned())?;
    let again = answer["auth"]["lease_duration"]
        .as_u64()
        .filter(|l| *l > 0)
        .map(|l| Duration::from_secs(l * 2 / 3).max(MIN_RENEW));
    Ok((token.to_owned(), again))
}

/// Logs in again before each lease runs out while the signer lives.
pub async fn relogin(http: reqwest::Client, base: String, auth: KubernetesAuth, token: Weak<Token>, first: Duration) {
    let mut wait = first;
    loop {
        tokio::time::sleep(wait).await;
        let Some(current) = token.upgrade() else { return };
        match login(&http, &base, &auth).await {
            Ok((next, again)) => {
                current.set(next);
                tracing::debug!("logged in to Vault again with the service account");
                let Some(again) = again else { return };
                wait = again;
            }
            Err(error) => {
                tracing::warn!(%error, "could not log in to Vault again; retrying");
                wait = MIN_RENEW;
            }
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

    /// A token obtained by logging in.
    pub fn logged_in(auth: KubernetesAuth, token: String) -> Arc<Self> {
        Arc::new(Self {
            source: Source::Kubernetes(auth),
            current: RwLock::new(token),
        })
    }

    pub fn set(&self, token: String) {
        *self.current.write().unwrap_or_else(std::sync::PoisonError::into_inner) = token;
    }

    /// The Kubernetes auth settings, when the token comes from a login.
    pub fn kubernetes(&self) -> Option<&KubernetesAuth> {
        match &self.source {
            Source::Kubernetes(auth) => Some(auth),
            _ => None,
        }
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

    #[test]
    fn a_kubernetes_source_needs_a_readable_service_account_token() {
        let auth = |file: &str| KubernetesAuth {
            role: "contextosd".into(),
            mount: "kubernetes".into(),
            jwt_file: file.into(),
        };
        assert!(Source::Kubernetes(auth("/nonexistent/token")).check().is_err());
        let path = std::env::temp_dir().join(format!("contextos-sa-{}", std::process::id()));
        std::fs::write(&path, "eyJ.sa.token\n").unwrap();
        assert!(Source::Kubernetes(auth(path.to_str().unwrap())).check().is_ok());
        assert!(
            Source::Kubernetes(auth(path.to_str().unwrap())).read().is_err(),
            "logged in, never read"
        );
        let _ = std::fs::remove_file(path);
    }
}
