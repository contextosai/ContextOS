//! Bounded Tower registries committed under one revision. Apply their larger
//! storage budget only to these exact keys, on both backends.

use contextos_contract::canonical::{canonicalize_storage_collection, check_canonical, sha256_text};
use serde_json::Value;

use super::{DocKey, DocKind, Encoded, StoreError};

impl Encoded {
    /// Encode a document for the store. Individual status records, execution
    /// state and journal outbox entries retain the ordinary canonical limits.
    pub fn document(key: &DocKey, body: &Value) -> Result<Self, StoreError> {
        if key.kind != DocKind::Governance
            || key.tenant_id != "tower"
            || !matches!(key.id.as_str(), "endpoints" | "agent_findings")
        {
            return Self::of(body);
        }
        // Never commit a pending entry too large for the journal to publish.
        check_canonical(&body["pending"])?;
        let text = canonicalize_storage_collection(body)?;
        let digest = sha256_text(&text);
        Ok(Self { text, digest })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contextos_contract::canonical::{CanonicalError, MAX_VALUES};
    use serde_json::json;

    #[test]
    fn only_tower_registries_get_the_storage_budget() {
        let key = DocKey::new("tower", DocKind::Governance, "endpoints");
        let small = json!({"items":{"devices":{"d":{"hostname":"café"}}},"pending":[]});
        assert_eq!(Encoded::document(&key, &small).unwrap(), Encoded::of(&small).unwrap());
        let entries = vec![true; MAX_VALUES];
        let large = json!({"items":entries,"pending":[]});
        assert!(Encoded::document(&key, &large).is_ok());
        let findings = DocKey::new("tower", DocKind::Governance, "agent_findings");
        let rows: serde_json::Map<_, _> = (0..2000)
            .map(|id| {
                (
                    format!("finding-{id}"),
                    json!({"agent": "team/a", "rule": "unreviewed", "owner": "maya", "status": "open",
                "first_seen": "2026-12-01T00:00:00Z", "version": "v1"}),
                )
            })
            .collect();
        assert!(Encoded::document(&findings, &json!({"items": rows, "pending": []})).is_ok());
        for other in [
            DocKey::new("another", DocKind::Governance, "endpoints"),
            DocKey::new("another", DocKind::Governance, "agent_findings"),
            DocKey::new("tower", DocKind::Governance, "agent_findings_extra"),
            DocKey::new("tower", DocKind::Governance, "state/endpoint/device"),
            DocKey::new("tower", DocKind::RunState, "endpoints"),
        ] {
            assert!(matches!(
                Encoded::document(&other, &large),
                Err(StoreError::Encoding(CanonicalError::ResourceLimit))
            ));
        }
        let event = json!({"items":{},"pending":entries});
        assert!(Encoded::document(&key, &event).is_err());
        assert!(Encoded::document(&findings, &event).is_err());
        let too_many = json!({"items":vec![false;500_000]});
        assert!(Encoded::document(&key, &too_many).is_err());
    }
}
