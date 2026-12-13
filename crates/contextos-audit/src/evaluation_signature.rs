//! Detached evaluator signatures. The tenant and principal come from the authenticated
//! request, never from report JSON. The key id, completion time and every result field
//! are covered, with a domain distinct from pack and gateway signatures.
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use contextos_contract::canonical::sha256_canonical;
use ed25519_dalek::{Signature, Signer as _, SigningKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::pack_signature::decode_public_key;

const DOMAIN: &str = "contextos-release-evaluation-v1:";

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Attestation {
    pub kid: String,
    pub completed_at: String,
    pub signature: String,
}

pub fn valid_key(encoded: &str) -> bool {
    decode_public_key(encoded).is_some_and(|key| !key.is_weak())
}

fn digest(tenant: &str, evaluator: &str, result: &Value, kid: &str, completed_at: &str) -> Option<String> {
    sha256_canonical(&json!({
        "tenant_id": tenant, "evaluator": evaluator, "result": result,
        "kid": kid, "completed_at": completed_at,
    }))
    .ok()
}

pub fn sign(
    seed: &[u8; 32],
    tenant: &str,
    evaluator: &str,
    result: &Value,
    kid: &str,
    completed_at: &str,
) -> Option<Attestation> {
    let hash = digest(tenant, evaluator, result, kid, completed_at)?;
    let signature = SigningKey::from_bytes(seed).sign(format!("{DOMAIN}{hash}").as_bytes());
    Some(Attestation {
        kid: kid.into(),
        completed_at: completed_at.into(),
        signature: URL_SAFE_NO_PAD.encode(signature.to_bytes()),
    })
}

/// Return the exact statement digest only after strict signature verification.
pub fn verify(
    public_key: &str,
    tenant: &str,
    evaluator: &str,
    result: &Value,
    attestation: &Attestation,
) -> Option<String> {
    let key = decode_public_key(public_key)?;
    let bytes = URL_SAFE_NO_PAD.decode(&attestation.signature).ok()?;
    let signature = Signature::from_slice(&bytes).ok()?;
    let hash = digest(tenant, evaluator, result, &attestation.kid, &attestation.completed_at)?;
    key.verify_strict(format!("{DOMAIN}{hash}").as_bytes(), &signature)
        .ok()?;
    Some(hash)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pack_signature::{self, public_key};

    #[test]
    fn binds_identity_time_key_and_result_in_its_own_domain() {
        let seed = [42; 32];
        let key = public_key(&seed);
        let result = json!({"outcome":"passed","cases_total":3});
        let signed = sign(&seed, "t", "q", &result, "k", "2026-04-02T01:02:03Z").unwrap();
        let check = |s: &Attestation| verify(&key, "t", "q", &result, s);
        let hash = check(&signed).unwrap();
        assert_eq!(
            verify(&key, "t", "q", &json!({"cases_total":3,"outcome":"passed"}), &signed),
            Some(hash.clone())
        );
        assert!(verify(&key, "other", "q", &result, &signed).is_none());
        assert!(verify(&key, "t", "other", &result, &signed).is_none());
        assert!(verify(&key, "t", "q", &json!({"outcome":"failed","cases_total":3}), &signed).is_none());
        let mut changed = signed.clone();
        changed.completed_at = "2026-04-02T01:02:04Z".into();
        assert!(check(&changed).is_none());
        changed = signed.clone();
        changed.kid = "other".into();
        assert!(check(&changed).is_none());
        changed = signed;
        changed.signature = pack_signature::sign(&seed, "k", &hash)["signature"]
            .as_str()
            .unwrap()
            .into();
        assert!(check(&changed).is_none());
        assert!(!valid_key(&URL_SAFE_NO_PAD.encode([0_u8; 32])));
    }
}
