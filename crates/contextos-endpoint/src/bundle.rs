//! Signed policy bundles: how an organization distributes the endpoint policy.
//!
//! Tower (or any signer holding the key) wraps a policy with its issuer, validity
//! window, offline behaviour and suspension flag, and signs the canonical digest
//! with Ed25519. The endpoint accepts a bundle only under a key in its trust file,
//! written at enrollment. A bundle past `valid_until` still applies, but every
//! consequential or egress action also gets `offline_verdict`: the endpoint has not
//! heard from its policy source and revocations may be missing. `suspended` is the
//! fleet kill switch: every action except reads is denied.

use base64::Engine;
use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::policy::{Policy, Verdict};

pub const BUNDLE_SCHEMA: &str = "contextos.endpoint.policy-bundle.v1";

fn ask() -> Verdict {
    Verdict::Ask
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bundle {
    pub schema: String,
    pub policy: Policy,
    pub policy_digest: String,
    pub issuer: String,
    pub kid: String,
    pub issued_at: u64,
    pub valid_until: u64,
    #[serde(default = "ask")]
    pub offline_verdict: Verdict,
    #[serde(default)]
    pub suspended: bool,
    /// Base64 Ed25519 signature over [`Bundle::signing_digest`].
    #[serde(default)]
    pub signature: String,
}

/// A key the endpoint trusts to sign bundles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedKey {
    pub kid: String,
    /// Base64 Ed25519 public key.
    pub public_key: String,
}

#[must_use]
pub fn public_key(seed: &[u8; 32]) -> String {
    base64::engine::general_purpose::STANDARD.encode(SigningKey::from_bytes(seed).verifying_key().to_bytes())
}

impl Bundle {
    /// The digest the signature covers: every field but the signature.
    #[must_use]
    pub fn signing_digest(&self) -> String {
        let mut unsigned = self.clone();
        unsigned.signature = String::new();
        let value = serde_json::to_value(&unsigned).unwrap_or_default();
        contextos_contract::canonical::domain_digest(BUNDLE_SCHEMA, &value)
            .unwrap_or_else(|_| contextos_contract::canonical::sha256_text(&value.to_string()))
    }

    /// Wraps and signs `policy`.
    #[must_use]
    pub fn sign(policy: Policy, issuer: &str, kid: &str, seed: &[u8; 32], issued_at: u64, valid_for_secs: u64) -> Self {
        let mut bundle = Self {
            schema: BUNDLE_SCHEMA.into(),
            policy_digest: policy.digest(),
            policy,
            issuer: issuer.into(),
            kid: kid.into(),
            issued_at,
            valid_until: issued_at.saturating_add(valid_for_secs),
            offline_verdict: Verdict::Ask,
            suspended: false,
            signature: String::new(),
        };
        bundle.resign(seed);
        bundle
    }

    /// Signs again after a field changed.
    pub fn resign(&mut self, seed: &[u8; 32]) {
        self.signature = String::new();
        let digest = self.signing_digest();
        let sig = SigningKey::from_bytes(seed).sign(digest.as_bytes());
        self.signature = base64::engine::general_purpose::STANDARD.encode(sig.to_bytes());
    }

    /// Checks the schema, the policy digest and the signature under `trusted`.
    pub fn verify(&self, trusted: &[TrustedKey]) -> Result<(), String> {
        if self.schema != BUNDLE_SCHEMA {
            return Err(format!("policy bundle: unknown schema {}", self.schema));
        }
        self.policy.validate()?;
        if self.policy.digest() != self.policy_digest {
            return Err("policy bundle: policy_digest does not match the policy".into());
        }
        let key = trusted
            .iter()
            .find(|k| k.kid == self.kid)
            .ok_or_else(|| format!("policy bundle: key {} is not trusted", self.kid))?;
        let b64 = base64::engine::general_purpose::STANDARD;
        let key_bytes: [u8; 32] = b64
            .decode(&key.public_key)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or("policy bundle: trusted key is not 32 bytes")?;
        let sig_bytes: [u8; 64] = b64
            .decode(&self.signature)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or("policy bundle: signature is not 64 bytes")?;
        let verifying = VerifyingKey::from_bytes(&key_bytes).map_err(|e| format!("policy bundle: {e}"))?;
        verifying
            .verify(
                self.signing_digest().as_bytes(),
                &ed25519_dalek::Signature::from_bytes(&sig_bytes),
            )
            .map_err(|_| "policy bundle: signature does not verify".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundles_verify_only_unchanged_under_a_trusted_key() {
        let seed = [7u8; 32];
        let bundle = Bundle::sign(Policy::default(), "tower", "k1", &seed, 100, 3600);
        let trusted = vec![TrustedKey {
            kid: "k1".into(),
            public_key: public_key(&seed),
        }];
        bundle.verify(&trusted).unwrap();
        assert!(bundle.verify(&[]).is_err());
        let mut tampered = bundle.clone();
        tampered.suspended = true;
        assert!(tampered.verify(&trusted).is_err());
        let mut widened = bundle.clone();
        widened.policy.rules.write_protected = Verdict::Allow;
        assert!(widened.verify(&trusted).is_err());
        let mut other = bundle;
        other.resign(&[8u8; 32]);
        assert!(other.verify(&trusted).is_err());
    }
}
