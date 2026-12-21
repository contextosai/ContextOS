//! Audit signing with a key held in a KMS (the spec's key management: signing keys
//! are stored in a KMS and the runtime never holds a raw private key).
//!
//! The supported protocol is the HashiCorp Vault Transit secrets engine (also served by
//! OpenBao and compatible gateways in front of cloud KMSs) with an `ed25519` key:
//!
//! - at startup, `GET {url}/v1/transit/keys/{key}` gives the pinned key version's
//!   public key, which must equal the configured `public_key`; every returned
//!   signature is checked against it;
//! - each group commit signs all its record hashes with one
//!   `POST {url}/v1/transit/sign/{key}` using `batch_input` and the pinned
//!   `key_version`, and each signature must carry that version's `vault:vN:` prefix.
//!
//! The token comes from an environment variable or a file a Vault Agent keeps current,
//! and is sent only to the configured URL; see [`crate::kms_token`] for how it stays
//! valid. A signing call that cannot reach Vault or gets a 5xx is tried three times;
//! one refused with 403 is tried again after the token file is read. A signer that
//! still fails, or returns a signature that does not verify, fails the append; nothing
//! is written unsigned.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use contextos_audit::{AuditSigner, RemoteSigner};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Debug, Clone, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KmsConfig {
    /// `vault_transit`.
    pub kind: String,
    /// Base URL, e.g. `https://vault.internal:8200` (HTTPS outside development).
    pub url: String,
    /// The Transit key name (an `ed25519` key).
    pub key_name: String,
    /// Environment variable holding the Vault token. Name it, `token_file` or
    /// `[audit.kms.kubernetes]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_env: Option<String>,
    /// A file holding the Vault token, such as a Vault Agent sink: read again every 30
    /// seconds and whenever Vault refuses the token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_file: Option<String>,
    /// Renew the token at half its TTL (`auth/token/renew-self`). Leave off when an
    /// agent renews it.
    #[serde(default)]
    pub renew_token: bool,
    /// Log in with the pod's Kubernetes service account instead of a token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kubernetes: Option<crate::kms_token::KubernetesAuth>,
    /// The Transit key version that signs (pinned: a rotation inside Vault does not
    /// silently change what this `key_id` means).
    pub key_version: u64,
    /// The expected Ed25519 public key (base64url, unpadded) of that version. Startup
    /// fails if the KMS reports another, so a hijacked endpoint cannot substitute its own.
    pub public_key: String,
    /// Transit mount path (default `transit`).
    #[serde(default = "default_mount")]
    pub mount: String,
}

fn default_mount() -> String {
    "transit".into()
}

struct VaultTransit {
    http: reqwest::Client,
    base: String,
    sign_url: String,
    token: Arc<crate::kms_token::Token>,
    key_version: u64,
}

/// Signing attempts for a transport failure or a 5xx.
const ATTEMPTS: u32 = 3;

impl VaultTransit {
    async fn post(&self, body: &Value) -> Result<reqwest::Response, String> {
        let mut attempt = 0;
        let mut reloaded = false;
        let kubernetes = self.token.kubernetes().cloned();
        loop {
            attempt += 1;
            let sent = self
                .http
                .post(&self.sign_url)
                .header("X-Vault-Token", self.token.get())
                .json(body)
                .send()
                .await;
            match sent {
                Ok(r) if r.status().is_success() => {
                    crate::store_metrics::kms("signed");
                    return Ok(r);
                }
                Ok(r) if r.status() == reqwest::StatusCode::FORBIDDEN && !reloaded && kubernetes.is_some() => {
                    // The lease may have ended early (revoked, or Vault restarted).
                    reloaded = true;
                    let Some(auth) = &kubernetes else { continue };
                    match crate::kms_token::login(&self.http, &self.base, auth).await {
                        Ok((token, _)) => self.token.set(token),
                        Err(error) => {
                            crate::store_metrics::kms("failed");
                            return Err(format!("the KMS refused to sign ({}); {error}", r.status()));
                        }
                    }
                }
                Ok(r) if r.status() == reqwest::StatusCode::FORBIDDEN && !reloaded && self.token.from_file() => {
                    // The agent may have replaced an expired token.
                    reloaded = true;
                    if !self.token.reload() {
                        crate::store_metrics::kms("failed");
                        return Err(format!("the KMS refused to sign ({})", r.status()));
                    }
                }
                Ok(r) if r.status().is_server_error() && attempt < ATTEMPTS => {}
                Ok(r) => {
                    crate::store_metrics::kms("failed");
                    return Err(format!("the KMS refused to sign ({})", r.status()));
                }
                Err(_) if attempt < ATTEMPTS => {}
                Err(_) => {
                    crate::store_metrics::kms("failed");
                    return Err("the KMS is unreachable".to_owned());
                }
            }
            crate::store_metrics::kms("retried");
            tokio::time::sleep(Duration::from_millis(200 * u64::from(attempt))).await;
        }
    }
}

const STD: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

#[async_trait::async_trait]
impl RemoteSigner for VaultTransit {
    async fn sign_batch(&self, messages: &[String]) -> Result<Vec<Vec<u8>>, String> {
        let batch: Vec<Value> = messages
            .iter()
            .map(|m| json!({"input": STD.encode(m.as_bytes())}))
            .collect();
        let response = self
            .post(&json!({"batch_input": batch, "key_version": self.key_version}))
            .await?;
        let body: Value = response
            .json()
            .await
            .map_err(|_| "the KMS answered malformed JSON".to_owned())?;
        body["data"]["batch_results"]
            .as_array()
            .ok_or_else(|| "the KMS answer has no batch results".to_owned())?
            .iter()
            .map(|result| {
                // "vault:v<version>:<base64 signature>"
                let signature = result["signature"]
                    .as_str()
                    .ok_or_else(|| "the KMS did not sign an entry".to_owned())?;
                // By the pinned version only.
                let encoded = signature
                    .strip_prefix(&format!("vault:v{}:", self.key_version))
                    .ok_or_else(|| "the KMS signed with another key version".to_owned())?;
                STD.decode(encoded)
                    .map_err(|_| "the KMS returned an undecodable signature".to_owned())
            })
            .collect()
    }
}

/// Where `[audit.kms]` takes its token from: exactly one of `token_env`, `token_file`
/// and `[audit.kms.kubernetes]`.
pub fn token_source(config: &KmsConfig) -> Result<crate::kms_token::Source, String> {
    match (&config.token_env, &config.token_file, &config.kubernetes) {
        (Some(name), None, None) => Ok(crate::kms_token::Source::Env(name.clone())),
        (None, Some(path), None) => Ok(crate::kms_token::Source::File(path.clone())),
        (None, None, Some(auth)) => Ok(crate::kms_token::Source::Kubernetes(auth.clone())),
        _ => Err("[audit.kms] needs exactly one of token_env, token_file and [audit.kms.kubernetes]".into()),
    }
}

/// Builds the audit signer for a Vault Transit key: checks the pinned version's public
/// key against the configured one and returns a signer that signs remotely.
pub async fn vault_transit_signer(config: &KmsConfig, key_id: &str, development: bool) -> Result<AuditSigner, String> {
    if config.kind != "vault_transit" {
        return Err(format!(
            "unsupported KMS kind {:?} (supported: vault_transit)",
            config.kind
        ));
    }
    if !development && !config.url.starts_with("https://") {
        return Err("[audit.kms] url must be https outside development mode".into());
    }
    let pinned = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(&config.public_key)
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
        .and_then(|b| ed25519_dalek::VerifyingKey::from_bytes(&b).ok())
        .ok_or_else(|| "[audit.kms] public_key must be a base64url Ed25519 public key".to_owned())?;
    let source = token_source(config)?;
    let http = contextos_adapters::tls::builder()
        .https_only(!development)
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| e.to_string())?;
    let base = config.url.trim_end_matches('/');
    let mut relogin = None;
    let token = match source {
        crate::kms_token::Source::Kubernetes(auth) => {
            let (token, again) = crate::kms_token::login(&http, base, &auth).await?;
            relogin = again;
            crate::kms_token::Token::logged_in(auth, token)
        }
        source => crate::kms_token::Token::load(source)?,
    };
    let key: Value = http
        .get(format!("{base}/v1/{}/keys/{}", config.mount, config.key_name))
        .header("X-Vault-Token", token.get())
        .send()
        .await
        .map_err(|_| "the KMS is unreachable".to_owned())?
        .error_for_status()
        .map_err(|e| format!("the KMS refused the key lookup ({})", e.status().unwrap_or_default()))?
        .json()
        .await
        .map_err(|_| "the KMS answered malformed JSON".to_owned())?;
    if key["data"]["type"] != "ed25519" {
        return Err(format!("the Transit key {} must be of type ed25519", config.key_name));
    }
    let version = config.key_version.to_string();
    let public = key["data"]["keys"][&version]["public_key"]
        .as_str()
        .and_then(|k| STD.decode(k).ok())
        .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
        .and_then(|b| ed25519_dalek::VerifyingKey::from_bytes(&b).ok())
        .ok_or_else(|| format!("the KMS has no Ed25519 public key for version {version}"))?;
    if public != pinned {
        return Err("the KMS public key does not match [audit.kms] public_key".into());
    }
    if token.from_file() {
        tokio::spawn(crate::kms_token::reload_file(Arc::downgrade(&token)));
    }
    if let (Some(auth), Some(first)) = (token.kubernetes(), relogin) {
        tokio::spawn(crate::kms_token::relogin(
            http.clone(),
            base.to_owned(),
            auth.clone(),
            Arc::downgrade(&token),
            first,
        ));
    }
    if config.renew_token && token.kubernetes().is_none() {
        tokio::spawn(crate::kms_token::renew(
            http.clone(),
            base.to_owned(),
            Arc::downgrade(&token),
        ));
    }
    let remote = VaultTransit {
        http,
        base: base.to_owned(),
        sign_url: format!("{base}/v1/{}/sign/{}", config.mount, config.key_name),
        token,
        key_version: config.key_version,
    };
    Ok(AuditSigner::remote(key_id, public, Arc::new(remote)))
}
