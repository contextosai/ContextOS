//! Approver keys: what makes an approval or a task authorization a person's, not a
//! file anyone running as the developer could write.
//!
//! An approver's Ed25519 key is kept encrypted under a passphrase they type (Argon2id,
//! then XChaCha20-Poly1305). The trust file lists approvers' public keys; once it
//! lists any, the hook accepts only approvals and authorizations signed by one of
//! them. An agent can run commands as the developer and drive their terminal, but it
//! does not know the passphrase. The trust file itself must then be out of the
//! agent's reach: provisioned read-only (owned by root, through MDM).

use std::path::{Path, PathBuf};

use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::bundle::TrustedKey;
use crate::decide::TaskAuthorization;
use crate::fleet::{DeviceKey, Signed, random, verify};
use crate::ledger::Reconciliation;
use crate::store::Approval;

pub const APPROVAL_SCHEMA: &str = "contextos.endpoint.approval.v1";
pub const AUTHORIZATION_SCHEMA: &str = "contextos.endpoint.authorization.v1";
pub const RECONCILIATION_SCHEMA: &str = "contextos.endpoint.reconciliation.v1";
/// Shortest passphrase accepted.
pub const MIN_PASSPHRASE: usize = 12;

/// Argon2id cost: 64 MiB, three passes, one lane.
const M_COST: u32 = 64 * 1024;
const T_COST: u32 = 3;

/// An approver key file: the public half in the clear, the seed encrypted.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyFile {
    pub kid: String,
    pub public_key: String,
    pub kdf: Kdf,
    /// XChaCha20-Poly1305 nonce (24 bytes, base64).
    pub nonce: String,
    /// The encrypted seed with its tag (base64).
    pub ciphertext: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Kdf {
    pub algorithm: String,
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub salt: String,
}

fn derive(passphrase: &str, kdf: &Kdf) -> Result<Zeroizing<[u8; 32]>, String> {
    if kdf.algorithm != "argon2id" {
        return Err(format!("unsupported key derivation `{}`", kdf.algorithm));
    }
    let salt = B64.decode(&kdf.salt).map_err(|e| format!("salt: {e}"))?;
    let params = Params::new(kdf.m_cost, kdf.t_cost, kdf.p_cost, Some(32)).map_err(|e| e.to_string())?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase.as_bytes(), &salt, key.as_mut())
        .map_err(|e| e.to_string())?;
    Ok(key)
}

fn cipher(key: &[u8; 32]) -> Result<XChaCha20Poly1305, String> {
    XChaCha20Poly1305::new_from_slice(key).map_err(|e| e.to_string())
}

impl KeyFile {
    /// A new approver key, encrypted under `passphrase`.
    pub fn create(kid: &str, passphrase: &str) -> Result<(Self, DeviceKey), String> {
        if passphrase.chars().count() < MIN_PASSPHRASE {
            return Err(format!("the passphrase must be at least {MIN_PASSPHRASE} characters"));
        }
        let key = DeviceKey::generate()?;
        let salt = random()?;
        let kdf = Kdf {
            algorithm: "argon2id".into(),
            m_cost: M_COST,
            t_cost: T_COST,
            p_cost: 1,
            salt: B64.encode(&salt[..16]),
        };
        let nonce_bytes = random()?;
        let nonce = XNonce::try_from(&nonce_bytes[..24]).map_err(|_| "nonce length")?;
        let seed = Zeroizing::new(hex::decode(key.seed_hex()).map_err(|e| e.to_string())?);
        let ciphertext = cipher(&*derive(passphrase, &kdf)?)?
            .encrypt(&nonce, seed.as_slice())
            .map_err(|_| "could not encrypt the key")?;
        let file = Self {
            kid: kid.into(),
            public_key: key.public_key(),
            kdf,
            nonce: B64.encode(&nonce_bytes[..24]),
            ciphertext: B64.encode(ciphertext),
        };
        Ok((file, key))
    }

    /// The signing key, if `passphrase` opens it.
    pub fn open(&self, passphrase: &str) -> Result<DeviceKey, String> {
        let nonce_bytes = B64.decode(&self.nonce).map_err(|e| format!("nonce: {e}"))?;
        let nonce = XNonce::try_from(nonce_bytes.as_slice()).map_err(|_| "nonce is not 24 bytes")?;
        let ciphertext = B64.decode(&self.ciphertext).map_err(|e| format!("ciphertext: {e}"))?;
        let seed = Zeroizing::new(
            cipher(&*derive(passphrase, &self.kdf)?)?
                .decrypt(&nonce, ciphertext.as_slice())
                .map_err(|_| "wrong passphrase, or the key file was changed")?,
        );
        let seed: [u8; 32] = seed.as_slice().try_into().map_err(|_| "key is not 32 bytes")?;
        let key = DeviceKey::from_seed(seed);
        if key.public_key() != self.public_key {
            return Err("the key does not match its public key".into());
        }
        Ok(key)
    }
}

/// Where approver key files are kept by default: outside the state directory, which
/// the trust file and the hook's state live in.
#[must_use]
pub fn default_dir(home: Option<&Path>) -> PathBuf {
    home.map_or_else(
        || PathBuf::from(".contextos/approvers"),
        |h| h.join(".contextos/approvers"),
    )
}

fn signed<T: Clone>(body: &T, signature: Option<&String>) -> Option<Signed<T>> {
    signature.map(|s| Signed {
        body: body.clone(),
        signature: s.clone(),
    })
}

/// Signs `approval` with `key` as approver `kid`.
pub fn sign_approval(approval: &mut Approval, kid: &str, key: &DeviceKey) -> Result<(), String> {
    approval.kid = Some(kid.into());
    approval.signature = None;
    approval.signature = Some(key.sign(APPROVAL_SCHEMA, approval.clone())?.signature);
    Ok(())
}

/// Signs `auth` with `key` as approver `kid`.
pub fn sign_authorization(auth: &mut TaskAuthorization, kid: &str, key: &DeviceKey) -> Result<(), String> {
    auth.kid = Some(kid.into());
    auth.signature = None;
    auth.signature = Some(key.sign(AUTHORIZATION_SCHEMA, auth.clone())?.signature);
    Ok(())
}

/// Signs `rec` with `key` as approver `kid`.
pub fn sign_reconciliation(rec: &mut Reconciliation, kid: &str, key: &DeviceKey) -> Result<(), String> {
    rec.kid = Some(kid.into());
    rec.signature = None;
    rec.signature = Some(key.sign(RECONCILIATION_SCHEMA, rec.clone())?.signature);
    Ok(())
}

/// Whether `rec` counts, as [`approval_valid`].
#[must_use]
pub fn reconciliation_valid(rec: &Reconciliation, approvers: &[TrustedKey]) -> bool {
    if approvers.is_empty() {
        return true;
    }
    let body = Reconciliation {
        signature: None,
        ..rec.clone()
    };
    key_of(approvers, rec.kid.as_ref())
        .zip(signed(&body, rec.signature.as_ref()))
        .is_some_and(|(k, s)| verify(&k.public_key, RECONCILIATION_SCHEMA, &s).is_ok())
}

fn key_of<'a>(approvers: &'a [TrustedKey], kid: Option<&String>) -> Option<&'a TrustedKey> {
    kid.and_then(|kid| approvers.iter().find(|k| &k.kid == kid))
}

/// Whether `approval` counts: always when no approver is trusted, otherwise only
/// when a trusted approver signed it.
#[must_use]
pub fn approval_valid(approval: &Approval, approvers: &[TrustedKey]) -> bool {
    if approvers.is_empty() {
        return true;
    }
    let body = Approval {
        signature: None,
        ..approval.clone()
    };
    key_of(approvers, approval.kid.as_ref())
        .zip(signed(&body, approval.signature.as_ref()))
        .is_some_and(|(k, s)| verify(&k.public_key, APPROVAL_SCHEMA, &s).is_ok())
}

/// Whether `auth` counts, as [`approval_valid`].
#[must_use]
pub fn authorization_valid(auth: &TaskAuthorization, approvers: &[TrustedKey]) -> bool {
    if approvers.is_empty() {
        return true;
    }
    let body = TaskAuthorization {
        signature: None,
        ..auth.clone()
    };
    key_of(approvers, auth.kid.as_ref())
        .zip(signed(&body, auth.signature.as_ref()))
        .is_some_and(|(k, s)| verify(&k.public_key, AUTHORIZATION_SCHEMA, &s).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn approval() -> Approval {
        Approval {
            action_digest: "sha256:ab".into(),
            granted_by: "dev".into(),
            granted_at: 1,
            expires_at: 100,
            ..Approval::default()
        }
    }

    #[test]
    fn a_key_opens_only_with_its_passphrase() {
        assert!(KeyFile::create("dev", "short").is_err());
        let (file, key) = KeyFile::create("dev", "correct horse battery").unwrap();
        assert_eq!(
            file.open("correct horse battery").unwrap().public_key(),
            key.public_key()
        );
        assert!(file.open("wrong horse battery").is_err());
        let mut changed = file.clone();
        changed.public_key = DeviceKey::from_seed([7; 32]).public_key();
        assert!(changed.open("correct horse battery").is_err());
    }

    #[test]
    fn only_trusted_signatures_count_once_approvers_are_listed() {
        let key = DeviceKey::from_seed([3; 32]);
        let trusted = [TrustedKey {
            kid: "dev".into(),
            public_key: key.public_key(),
        }];
        let unsigned = approval();
        assert!(approval_valid(&unsigned, &[]), "no approvers: as before");
        assert!(!approval_valid(&unsigned, &trusted));
        let mut signed = approval();
        sign_approval(&mut signed, "dev", &key).unwrap();
        assert!(approval_valid(&signed, &trusted));
        let mut stretched = signed.clone();
        stretched.expires_at = 10_000;
        assert!(!approval_valid(&stretched, &trusted), "changed after signing");
        let mut other = approval();
        sign_approval(&mut other, "dev", &DeviceKey::from_seed([4; 32])).unwrap();
        assert!(!approval_valid(&other, &trusted), "signed by an untrusted key");
    }
}
