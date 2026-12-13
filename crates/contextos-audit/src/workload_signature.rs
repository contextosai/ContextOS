//! Detached verifier proof. The relying party reconstructs every identity field
//! from its own deployment, the authenticated connection and the admitted run.
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use contextos_contract::canonical::sha256_canonical;
use ed25519_dalek::{Signature, Signer as _, SigningKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::pack_signature::decode_public_key;

const DOMAIN: &str = "contextos-workload-attestation-v1:";

/// Input to an independent workload verifier's signer.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Claims {
    pub audience: String,
    pub tenant_id: String,
    pub run_id: String,
    pub agent_id: String,
    pub admitted_by: String,
    pub workload_identity: String,
    pub client_cert_sha256: String,
    pub release: Value,
    pub measured_at: String,
    pub expires_at: String,
}

/// The only fields that need to travel with an admission request.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Proof {
    pub kid: String,
    pub measured_at: String,
    pub expires_at: String,
    pub signature: String,
}

/// Signed reference to the exact proof and executor epoch being replaced.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BindingRef {
    pub statement_sha256: String,
    pub revision: u64,
    pub executor_generation: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Renewal {
    pub previous: BindingRef,
    pub proof: Proof,
}

fn statement(kid: &str, claims: &Claims, previous: Option<&BindingRef>) -> Option<(String, String)> {
    let mut body = json!({"kid":kid,"claims":claims});
    let domain = if let Some(link) = previous {
        body["previous"] = json!(link);
        "contextos-workload-renewal-v1:"
    } else {
        DOMAIN
    };
    let hash = sha256_canonical(&body).ok()?;
    Some((format!("{domain}{hash}"), hash))
}

pub fn sign(seed: &[u8; 32], kid: &str, claims: &Claims) -> Option<Proof> {
    sign_statement(seed, kid, claims, None)
}

pub fn renew(seed: &[u8; 32], kid: &str, claims: &Claims, previous: BindingRef) -> Option<Renewal> {
    let proof = sign_statement(seed, kid, claims, Some(&previous))?;
    Some(Renewal { previous, proof })
}

fn sign_statement(seed: &[u8; 32], kid: &str, claims: &Claims, previous: Option<&BindingRef>) -> Option<Proof> {
    let (message, _) = statement(kid, claims, previous)?;
    let signature = SigningKey::from_bytes(seed).sign(message.as_bytes());
    Some(Proof {
        kid: kid.into(),
        measured_at: claims.measured_at.clone(),
        expires_at: claims.expires_at.clone(),
        signature: URL_SAFE_NO_PAD.encode(signature.to_bytes()),
    })
}

/// Return the statement digest only for a verified binding.
pub fn verify(public_key: &str, claims: &Claims, proof: &Proof) -> Option<String> {
    verify_statement(public_key, claims, proof, None)
}

pub fn verify_statement(
    public_key: &str,
    claims: &Claims,
    proof: &Proof,
    previous: Option<&BindingRef>,
) -> Option<String> {
    if proof.measured_at != claims.measured_at || proof.expires_at != claims.expires_at || proof.signature.len() != 86 {
        return None;
    }
    let key = decode_public_key(public_key)?;
    let signature = Signature::from_slice(&URL_SAFE_NO_PAD.decode(&proof.signature).ok()?).ok()?;
    let (message, hash) = statement(&proof.kid, claims, previous)?;
    key.verify_strict(message.as_bytes(), &signature).ok()?;
    Some(hash)
}
