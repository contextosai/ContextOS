//! Provider credentials for adapters, from configuration.
//!
//! An adapter's credential comes from `token_env` (a bearer token), `oauth` (the client
//! credentials grant) or `credential`, which can name:
//!
//! - the secret's source: an environment variable (`env`) or a file (`file`), such as a
//!   mounted Kubernetes secret or a Vault Agent sink. A file is read again whenever it
//!   changes, so a rotated secret is used without a restart.
//! - how it is sent: in `header` (default `Authorization`) as `bearer` (`Bearer
//!   <secret>`), `basic` (the secret is `user:password`, sent base64-encoded) or `raw`
//!   (as is, for API-key headers such as `X-API-Key`).
//!
//! `capability_credentials` gives single capabilities their own credential, so a
//! capability that moves money can hold a narrower key than one that reads. Tool
//! discovery uses the adapter's own credential.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use base64::Engine as _;
use contextos_adapters::{Credential, CredentialBroker};
use contextos_gateway::{AdapterCall, CapabilityManifest, PortError};

use crate::config::{AdapterConfig, CredentialConfig, CredentialScheme};

const PORT: &str = "credentials";

/// One configured credential, read from its source when used.
#[derive(Debug)]
pub struct Configured {
    config: CredentialConfig,
    /// A fixed credential (`token_env`), read once at startup.
    fixed: Option<Credential>,
    /// A file's modification time and contents when last read.
    cached: Mutex<Option<(Option<SystemTime>, String)>>,
}

impl Configured {
    /// Checks the configuration and reads the secret once, so a missing one stops startup.
    pub fn new(config: &CredentialConfig) -> Result<Self, String> {
        if config.env.is_some() == config.file.is_some() {
            return Err("a credential names exactly one of env and file".into());
        }
        if Credential::header_value(&config.header, "x").is_none() {
            return Err(format!(
                "credential header {:?} is not a header name ContextOS may set",
                config.header
            ));
        }
        let configured = Self {
            config: config.clone(),
            fixed: None,
            cached: Mutex::default(),
        };
        configured.credential()?;
        Ok(configured)
    }

    fn secret(&self) -> Result<String, String> {
        if let Some(var) = &self.config.env {
            return std::env::var(var).map_err(|_| format!("{var} is not set"));
        }
        let path = self.config.file.as_deref().unwrap_or_default();
        let modified = std::fs::metadata(path)
            .map_err(|e| format!("credential file {path}: {e}"))?
            .modified()
            .ok();
        let mut cached = self.cached.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((seen, secret)) = cached.as_ref()
            && modified.is_some()
            && *seen == modified
        {
            return Ok(secret.clone());
        }
        let secret = std::fs::read_to_string(path)
            .map_err(|e| format!("credential file {path}: {e}"))?
            .trim()
            .to_owned();
        if secret.is_empty() {
            return Err(format!("credential file {path} is empty"));
        }
        *cached = Some((modified, secret.clone()));
        Ok(secret)
    }

    fn credential(&self) -> Result<Credential, String> {
        if let Some(fixed) = &self.fixed {
            return Ok(fixed.clone());
        }
        let secret = self.secret()?;
        let value = match self.config.scheme {
            CredentialScheme::Bearer => format!("Bearer {secret}"),
            CredentialScheme::Basic => {
                if !secret.contains(':') {
                    return Err("a basic credential is user:password".into());
                }
                format!(
                    "Basic {}",
                    base64::engine::general_purpose::STANDARD.encode(secret.as_bytes())
                )
            }
            CredentialScheme::Raw => secret,
        };
        Credential::header_value(&self.config.header, value).ok_or_else(|| "credential header refused".to_owned())
    }
}

#[async_trait::async_trait]
impl CredentialBroker for Configured {
    async fn credential(&self, _: &CapabilityManifest, _: &AdapterCall) -> Result<Option<Credential>, PortError> {
        Configured::credential(self)
            .map(Some)
            .map_err(|e| PortError::new(PORT, e))
    }

    async fn discovery_credential(&self) -> Result<Option<Credential>, PortError> {
        Configured::credential(self)
            .map(Some)
            .map_err(|e| PortError::new(PORT, e))
    }
}

/// The adapter's credential, with per-capability credentials in front of it.
struct PerCapability {
    adapter: Arc<dyn CredentialBroker>,
    capabilities: BTreeMap<String, Configured>,
}

#[async_trait::async_trait]
impl CredentialBroker for PerCapability {
    async fn credential(
        &self,
        manifest: &CapabilityManifest,
        call: &AdapterCall,
    ) -> Result<Option<Credential>, PortError> {
        match self.capabilities.get(&manifest.capability_id) {
            Some(own) => CredentialBroker::credential(own, manifest, call).await,
            None => self.adapter.credential(manifest, call).await,
        }
    }

    async fn discovery_credential(&self) -> Result<Option<Credential>, PortError> {
        self.adapter.discovery_credential().await
    }
}

/// The credential broker for `adapter`.
pub fn broker(
    adapter: &AdapterConfig,
    policy: &contextos_adapters::TransportPolicy,
) -> Result<Arc<dyn CredentialBroker>, String> {
    let sources = usize::from(adapter.token_env.is_some())
        + usize::from(adapter.oauth.is_some())
        + usize::from(adapter.credential.is_some());
    if sources > 1 {
        return Err(format!("{}: set one of token_env, oauth and credential", adapter.id));
    }
    let own: Arc<dyn CredentialBroker> = if let Some(oauth) = &adapter.oauth {
        Arc::new(crate::runtime::oauth_broker(adapter, oauth, policy)?)
    } else if let Some(config) = &adapter.credential {
        Arc::new(Configured::new(config).map_err(|e| format!("{}: {e}", adapter.id))?)
    } else if let Some(var) = &adapter.token_env {
        let token = std::env::var(var).map_err(|_| format!("{var} is not set"))?;
        Arc::new(Configured::from_token(token))
    } else {
        Arc::new(contextos_adapters::NoCredentials)
    };
    if adapter.capability_credentials.is_empty() {
        return Ok(own);
    }
    let mut capabilities = BTreeMap::new();
    for (capability, config) in &adapter.capability_credentials {
        if !capability.starts_with(&format!("{}.", adapter.id)) {
            return Err(format!(
                "{}: capability_credentials names {capability:?}, which is not one of this adapter's capabilities",
                adapter.id
            ));
        }
        let configured = Configured::new(config).map_err(|e| format!("{}: {capability}: {e}", adapter.id))?;
        capabilities.insert(capability.clone(), configured);
    }
    Ok(Arc::new(PerCapability {
        adapter: own,
        capabilities,
    }))
}

impl Configured {
    /// A fixed bearer token (`token_env`).
    fn from_token(token: String) -> Self {
        Self {
            config: CredentialConfig {
                env: None,
                file: None,
                header: "authorization".into(),
                scheme: CredentialScheme::Bearer,
            },
            fixed: Some(Credential::bearer(token)),
            cached: Mutex::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(file: &std::path::Path, header: &str, scheme: CredentialScheme) -> CredentialConfig {
        CredentialConfig {
            env: None,
            file: Some(file.to_string_lossy().into_owned()),
            header: header.into(),
            scheme,
        }
    }

    #[test]
    fn a_rotated_file_is_read_again_and_schemes_render() {
        let dir = std::env::temp_dir().join(format!("contextos-cred-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("key");
        std::fs::write(&file, "first\n").unwrap();
        let raw = Configured::new(&config(&file, "X-API-Key", CredentialScheme::Raw)).unwrap();
        assert_eq!(format!("{:?}", raw.credential().unwrap()), "Credential(<redacted>)");
        assert_eq!(raw.secret().unwrap(), "first");
        // A rotation changes the file's modification time.
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(&file, "second\n").unwrap();
        let later = SystemTime::now() + std::time::Duration::from_secs(5);
        std::fs::File::options()
            .write(true)
            .open(&file)
            .unwrap()
            .set_modified(later)
            .unwrap();
        assert_eq!(raw.secret().unwrap(), "second");

        std::fs::write(&file, "no-colon").unwrap();
        assert!(Configured::new(&config(&file, "Authorization", CredentialScheme::Basic)).is_err());
        // Headers the gateway sets itself cannot carry a credential.
        assert!(Configured::new(&config(&file, "X-ContextOS-Operation-Id", CredentialScheme::Raw)).is_err());
        assert!(Configured::new(&config(&file, "Host", CredentialScheme::Raw)).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }
}
