//! The endpoint's side of fleet management: enrollment with a device key, and signed
//! reports of coverage, policy and health to Tower.
//!
//! Each endpoint generates an Ed25519 key at enrollment and keeps its seed in its
//! state directory. Tower registers the public key against a single-use enrollment
//! token an operator issued, and from then on accepts a report only when it is
//! signed by that key, carries a sequence number above the last one accepted, and was
//! sent within the allowed clock skew. A report names the policy bundle the endpoint
//! has applied, so Tower knows which endpoints acknowledged the bundle it assigned.
//! Tower's answer carries the assigned bundle when the endpoint has not applied it;
//! the endpoint installs it only if it verifies under the endpoint's own trust file.

use std::io::Read as _;
use std::path::Path;
use std::time::Duration;

use base64::Engine;
use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::bundle::{Bundle, TrustedKey};
use crate::coverage::Status;
use crate::policy::Mode;

pub const ENROLL_SCHEMA: &str = "contextos.endpoint.enroll.v1";
pub const REPORT_SCHEMA: &str = "contextos.endpoint.report.v1";
/// How far a signed message's `sent_at` may be from the receiver's clock.
pub const MAX_SKEW_SECS: u64 = 300;
/// The largest answer the endpoint reads from Tower.
const MAX_ANSWER: usize = 1024 * 1024;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

/// What an endpoint sends to enroll, signed with the key it registers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Enrollment {
    /// The enrollment token an operator issued (`cxe_…`).
    pub token: String,
    /// Base64 Ed25519 public key of the device.
    pub public_key: String,
    pub hostname: String,
    pub os: String,
    /// The `ctx` version.
    pub version: String,
    /// Seconds since the Unix epoch.
    pub sent_at: u64,
    /// The operating-system user who enrolled the device, so Tower can say whose
    /// machine it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
}

/// One agent integration's coverage, as the endpoint measured it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntegrationReport {
    pub agent: String,
    pub status: Status,
}

/// The policy in force on the endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyReport {
    /// `active`, `stale`, `suspended`, `invalid`, `local` or `default`.
    pub state: String,
    pub mode: Mode,
    pub policy_digest: String,
    /// [`Bundle::signing_digest`] of the applied bundle, when the policy is signed.
    #[serde(default)]
    pub bundle_digest: Option<String>,
    #[serde(default)]
    pub valid_until: Option<u64>,
    /// Why the policy is invalid, when it is.
    #[serde(default)]
    pub error: Option<String>,
}

/// A periodic report, signed with the device key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub device_id: String,
    /// Strictly increasing per device: Tower refuses a report it has seen or passed.
    pub sequence: u64,
    pub sent_at: u64,
    pub version: String,
    pub policy: PolicyReport,
    pub integrations: Vec<IntegrationReport>,
    /// Open holds: consequential actions with an unknown outcome.
    pub holds: u64,
    /// Task authorizations in force.
    pub authorizations: u64,
    /// The deployment profile in force. Absent from an individual endpoint's report,
    /// and the lists below when empty, so reports from earlier versions verify.
    #[serde(default, skip_serializing_if = "crate::policy::Profile::is_individual")]
    pub profile: crate::policy::Profile,
    /// Required guarantees of the profile that failed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub degraded: Vec<String>,
    /// Required guarantees the endpoint could not check.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unverified: Vec<String>,
    /// Health checks that failed (see [`crate::health`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub health_failed: Vec<String>,
    /// Hooks that disappeared since the last report and were reinstalled, or could
    /// not be (see [`crate::drift`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub repairs: Vec<crate::drift::RepairReport>,
    /// The MCP servers the device's agents are configured with (see
    /// [`crate::inventory`]); absent when there are none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mcp_servers: Vec<crate::inventory::McpServer>,
    /// What ContextOS itself used since the previous report (see [`crate::resources`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<crate::resources::Resources>,
    /// A pause in force: who paused protection, until when and why (see [`crate::pause`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paused: Option<crate::pause::Pause>,
    /// Plugins installed for the agents (see [`crate::inventory_extensions`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub plugins: Vec<crate::inventory_extensions::Plugin>,
    /// Skills the agents can load.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skills: Vec<crate::inventory_extensions::Skill>,
}

/// A message and the base64 Ed25519 signature over its domain digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signed<T> {
    pub body: T,
    pub signature: String,
}

/// The digest a signature covers: the message's canonical JSON under its schema.
fn signing_digest<T: Serialize>(schema: &str, body: &T) -> Result<String, String> {
    contextos_contract::canonical::domain_digest(schema, body).map_err(|e| e.to_string())
}

/// The device identifier a public key gets: stable, and derived so that it cannot be
/// claimed by another key.
#[must_use]
pub fn device_id(public_key: &str) -> String {
    let digest = contextos_contract::canonical::sha256_text(public_key);
    format!("dev_{}", &digest[7..27])
}

/// A device's signing key.
#[derive(Clone)]
pub struct DeviceKey {
    seed: [u8; 32],
}

impl std::fmt::Debug for DeviceKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceKey")
            .field("public_key", &self.public_key())
            .finish()
    }
}

impl DeviceKey {
    #[must_use]
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self { seed }
    }

    /// A new key from the operating system's random source.
    pub fn generate() -> Result<Self, String> {
        Ok(Self { seed: random()? })
    }

    #[must_use]
    pub fn seed_hex(&self) -> String {
        hex::encode(self.seed)
    }

    pub fn from_hex(text: &str) -> Result<Self, String> {
        let seed: [u8; 32] = hex::decode(text.trim())
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or("device key is not 32 hex bytes")?;
        Ok(Self { seed })
    }

    #[must_use]
    pub fn public_key(&self) -> String {
        B64.encode(SigningKey::from_bytes(&self.seed).verifying_key().to_bytes())
    }

    #[must_use]
    pub fn device_id(&self) -> String {
        device_id(&self.public_key())
    }

    /// Signs `body` under `schema`.
    pub fn sign<T: Serialize>(&self, schema: &str, body: T) -> Result<Signed<T>, String> {
        let digest = signing_digest(schema, &body)?;
        let signature = SigningKey::from_bytes(&self.seed).sign(digest.as_bytes());
        Ok(Signed {
            body,
            signature: B64.encode(signature.to_bytes()),
        })
    }
}

/// 32 bytes from the operating system's random source.
pub fn random() -> Result<[u8; 32], String> {
    let mut bytes = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .map_err(|e| format!("cannot read the system random source: {e}"))?;
    Ok(bytes)
}

/// Checks `signed` under `public_key` (base64) and `schema`.
pub fn verify<T: Serialize>(public_key: &str, schema: &str, signed: &Signed<T>) -> Result<(), String> {
    let key: [u8; 32] = B64
        .decode(public_key)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or("public key is not 32 bytes of base64")?;
    let signature: [u8; 64] = B64
        .decode(&signed.signature)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or("signature is not 64 bytes of base64")?;
    let verifying = VerifyingKey::from_bytes(&key).map_err(|e| e.to_string())?;
    verifying
        .verify(
            signing_digest(schema, &signed.body)?.as_bytes(),
            &ed25519_dalek::Signature::from_bytes(&signature),
        )
        .map_err(|_| "signature does not verify".to_string())
}

/// Whether `sent_at` is within [`MAX_SKEW_SECS`] of `now`.
#[must_use]
pub fn fresh(sent_at: u64, now: u64) -> bool {
    sent_at.abs_diff(now) <= MAX_SKEW_SECS
}

/// Tower's answer to an enrollment or a report.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Answer {
    #[serde(default)]
    pub device_id: Option<String>,
    /// The assigned bundle, when the endpoint has not applied it.
    #[serde(default)]
    pub policy: Option<Bundle>,
    /// Keys Tower's operators sign bundles with. The endpoint adopts them only when
    /// its trust file is empty (first enrollment).
    #[serde(default)]
    pub policy_keys: Vec<TrustedKey>,
}

/// The device's enrollment, kept in the state directory (`device.json`, mode 0600).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Device {
    pub device_id: String,
    /// Tower's base URL.
    pub tower: String,
    /// Hex seed of the device key.
    pub key: String,
    /// The last report sequence used.
    #[serde(default)]
    pub sequence: u64,
}

/// Writes `device` to `dir/device.json`, readable only by its owner from the moment
/// it is created (see [`crate::store::write_json`]).
pub fn save_device(dir: &Path, device: &Device) -> Result<(), String> {
    crate::store::write_json(&dir.join("device.json"), device)
}

pub fn load_device(dir: &Path) -> Result<Option<Device>, String> {
    crate::store::read_json(&dir.join("device.json"))
}

/// Posts `body` to `url` and reads Tower's JSON answer.
pub fn post(url: &str, body: &Value, timeout: Duration) -> Result<Value, String> {
    let url = url.to_owned();
    let body = body.clone();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    runtime.block_on(async move {
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .map_err(|e| e.to_string())?;
        let response = client
            .post(&url)
            .json(&body)
            .send()
            .await
            .map_err(|e| format!("tower: {e}"))?;
        let status = response.status();
        let bytes = response.bytes().await.map_err(|e| e.to_string())?;
        if bytes.len() > MAX_ANSWER {
            return Err("tower answer too large".into());
        }
        let value: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        if !status.is_success() {
            let message = value["error"]["message"].as_str().unwrap_or("no detail");
            return Err(format!("tower answered {status}: {message}"));
        }
        Ok(value)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(key: &DeviceKey, sequence: u64) -> Report {
        Report {
            device_id: key.device_id(),
            sequence,
            sent_at: 1_000,
            version: "0.1.0".into(),
            policy: PolicyReport {
                state: "default".into(),
                mode: Mode::Enforce,
                policy_digest: "sha256:00".into(),
                bundle_digest: None,
                valid_until: None,
                error: None,
            },
            integrations: vec![IntegrationReport {
                agent: "claude-code".into(),
                status: Status::PartiallyProtected,
            }],
            holds: 0,
            authorizations: 0,
            profile: crate::policy::Profile::default(),
            degraded: Vec::new(),
            unverified: Vec::new(),
            health_failed: Vec::new(),
            repairs: Vec::new(),
            mcp_servers: Vec::new(),
            resources: None,
            paused: None,
            plugins: Vec::new(),
            skills: Vec::new(),
        }
    }

    #[test]
    fn a_report_without_a_profile_is_signed_as_earlier_versions_signed_it() {
        // Tower re-serializes a report to check its signature: fields an earlier
        // endpoint never sent must not appear when they hold their defaults.
        let key = DeviceKey::from_seed([9; 32]);
        let plain = serde_json::to_value(report(&key, 1)).unwrap();
        for absent in ["profile", "degraded", "unverified"] {
            assert!(plain.get(absent).is_none(), "{absent}: {plain}");
        }
        let mut managed = report(&key, 2);
        managed.profile = crate::policy::Profile::Managed;
        managed.degraded = vec!["protected_state".into()];
        let signed = key.sign(REPORT_SCHEMA, managed).unwrap();
        let wire: Signed<Report> = serde_json::from_value(serde_json::to_value(&signed).unwrap()).unwrap();
        assert!(verify(&key.public_key(), REPORT_SCHEMA, &wire).is_ok());
        assert_eq!(wire.body.degraded, ["protected_state"]);
    }

    #[test]
    fn signed_reports_verify_only_unchanged_under_their_key() {
        let key = DeviceKey::from_seed([7; 32]);
        let signed = key.sign(REPORT_SCHEMA, report(&key, 1)).unwrap();
        verify(&key.public_key(), REPORT_SCHEMA, &signed).unwrap();
        assert!(
            verify(&key.public_key(), ENROLL_SCHEMA, &signed).is_err(),
            "schema is bound"
        );
        let mut changed = signed.clone();
        changed.body.holds = 3;
        assert!(verify(&key.public_key(), REPORT_SCHEMA, &changed).is_err());
        let other = DeviceKey::from_seed([8; 32]);
        assert!(verify(&other.public_key(), REPORT_SCHEMA, &signed).is_err());
        let json = serde_json::to_value(&signed).unwrap();
        let back: Signed<Report> = serde_json::from_value(json).unwrap();
        verify(&key.public_key(), REPORT_SCHEMA, &back).unwrap();
    }

    #[test]
    fn device_ids_derive_from_keys() {
        let key = DeviceKey::from_seed([7; 32]);
        assert_eq!(key.device_id(), device_id(&key.public_key()));
        assert_ne!(key.device_id(), DeviceKey::from_seed([8; 32]).device_id());
        assert!(key.device_id().starts_with("dev_"));
        let generated = DeviceKey::generate().unwrap();
        assert_eq!(
            DeviceKey::from_hex(&generated.seed_hex()).unwrap().public_key(),
            generated.public_key()
        );
        assert!(fresh(1_000, 1_200) && !fresh(1_000, 1_400));
    }
}
