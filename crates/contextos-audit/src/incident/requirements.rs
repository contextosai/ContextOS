//! Commit to the recovery rules that applied when an incident opened.
//! These fingerprints constrain live trust. They never provide a public key.
use super::{
    Error, Invalid, field,
    provenance::{ApprovalPolicy, RecordRef},
};
use contextos_contract::canonical::{is_sha256_digest, sha256_canonical};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryRequirements {
    reviewer_sha256: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tower: Option<TowerRequirement>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TowerRequirement {
    authority_sha256: String,
    pub max_age_seconds: u64,
    key_sha256: BTreeSet<String>,
}

fn fingerprint(value: &Value) -> Result<String, Error> {
    sha256_canonical(value).map_err(|_| Invalid("recovery requirement encoding"))
}

fn controller(id: &str, principal: &str) -> Result<String, Error> {
    fingerprint(&json!(["reviewer", id, principal]))
}

fn authority(id: &str, policy: &ApprovalPolicy) -> Result<String, Error> {
    fingerprint(&json!([
        "tower",
        id,
        policy.source,
        policy.audience,
        policy.control_principal
    ]))
}

fn journal_key(id: &str, kid: &str, key: &str) -> Result<String, Error> {
    fingerprint(&json!(["journal", id, kid, key]))
}

impl RecoveryRequirements {
    pub fn capture(
        id: &str,
        reviewers: &BTreeSet<String>,
        tower: Option<(&ApprovalPolicy, &BTreeMap<String, String>)>,
    ) -> Result<Self, Error> {
        let tower = match tower {
            Some((policy, keys)) => Some(TowerRequirement {
                authority_sha256: authority(id, policy)?,
                max_age_seconds: policy.max_age_seconds,
                key_sha256: keys
                    .iter()
                    .map(|(kid, key)| journal_key(id, kid, key))
                    .collect::<Result<_, _>>()?,
            }),
            None => None,
        };
        let requirements = Self {
            reviewer_sha256: reviewers.iter().map(|p| controller(id, p)).collect::<Result<_, _>>()?,
            tower,
        };
        if !requirements.valid() {
            return Err(Invalid("recovery requirements"));
        }
        Ok(requirements)
    }

    pub fn valid(&self) -> bool {
        (1..=64).contains(&self.reviewer_sha256.len())
            && self.reviewer_sha256.iter().all(|h| is_sha256_digest(h))
            && self.tower.as_ref().is_none_or(|p| {
                self.reviewer_sha256.len() == 1
                    && (1..=300).contains(&p.max_age_seconds)
                    && (1..=8).contains(&p.key_sha256.len())
                    && is_sha256_digest(&p.authority_sha256)
                    && p.key_sha256.iter().all(|h| is_sha256_digest(h))
            })
    }

    pub fn digest(&self) -> Result<String, Error> {
        fingerprint(&json!(self))
    }

    pub fn permits(&self, id: &str, principal: &str) -> bool {
        controller(id, principal).is_ok_and(|hash| self.reviewer_sha256.contains(&hash))
    }
}

impl TowerRequirement {
    pub fn matches_authority(&self, id: &str, policy: &ApprovalPolicy) -> bool {
        authority(id, policy).is_ok_and(|hash| hash == self.authority_sha256)
    }

    pub fn permits_key(&self, id: &str, kid: &str, key: &str) -> bool {
        journal_key(id, kid, key).is_ok_and(|hash| self.key_sha256.contains(&hash))
    }
}

/// Both ends must agree on the original requirements. Older pairs have
/// neither field and remain verifiable without claiming persisted protection.
pub(super) fn verify(id: &str, hold: &Value, release: &Value) -> Result<Option<RecoveryRequirements>, Error> {
    let digest = release.get("recovery_requirements_sha256");
    let Some(raw) = hold.get("recovery_requirements") else {
        return if digest.is_none() {
            Ok(None)
        } else {
            Err(Invalid("missing opening requirements"))
        };
    };
    let requirements: RecoveryRequirements =
        serde_json::from_value(raw.clone()).map_err(|_| Invalid("malformed recovery requirements"))?;
    let principal = field(release, "by")?;
    if !requirements.valid()
        || json!(requirements) != *raw
        || digest != Some(&json!(requirements.digest()?))
        || !requirements.permits(id, principal)
    {
        return Err(Invalid("recovery contradicts the opening requirements"));
    }
    if let Some(pin) = &requirements.tower {
        let approval = &release["tower_authorization"];
        let policy: ApprovalPolicy = serde_json::from_value(approval["policy"].clone())
            .map_err(|_| Invalid("missing required Tower authorization"))?;
        let link: RecordRef = serde_json::from_value(release["tower_review"].clone())
            .map_err(|_| Invalid("missing required Tower request reference"))?;
        field(approval, "kid")?;
        if !link.valid()
            || !pin.matches_authority(id, &policy)
            || policy.control_principal != principal
            || !(1..=pin.max_age_seconds).contains(&policy.max_age_seconds)
        {
            return Err(Invalid("weakened Tower recovery policy"));
        }
    }
    Ok(Some(requirements))
}
