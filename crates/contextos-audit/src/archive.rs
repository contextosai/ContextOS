//! Sealed audit segments: a tenant's chain cut into consecutive pieces for long-term
//! archive, each with a signed manifest.
//!
//! A segment is the entries `first_sequence..=last_sequence` as JSON lines, exactly as
//! the chain holds them. Its manifest names the range, the hashes at both edges, the
//! SHA-256 of the segment's bytes and the digest of the previous segment's manifest,
//! and is signed by the runtime's audit key over `contextos.audit_segment.v1:<digest>`,
//! a statement no audit entry signature can be mistaken for. Manifests therefore form a
//! chain of their own from the tenant's genesis entry: a segment removed, replaced or
//! reordered breaks it, and so does any change to a segment's bytes.
//!
//! [`verify_segments`] checks an archive offline: every manifest's signature and link,
//! every segment's bytes, and the entries themselves across segment boundaries, as
//! [`crate::verify_chain`] checks a live chain.

use contextos_contract::canonical::{CanonicalError, sha256_canonical, sha256_text};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{AuditEntry, ChainError, EntrySignature, KeyRing, verify_chain};

pub const SEGMENT_FORMAT: &str = "contextos.audit_segment.v1";

/// A sealed segment's manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SegmentManifest {
    pub format: String,
    pub tenant_id: String,
    pub first_sequence: u64,
    pub last_sequence: u64,
    pub count: u64,
    /// The `prev_hash` of the first entry (`None` from genesis).
    pub first_prev_hash: Option<String>,
    pub last_record_hash: String,
    pub first_emitted_at: String,
    pub last_emitted_at: String,
    /// `sha256:<hex>` of the segment's bytes.
    pub entries_sha256: String,
    /// The [`SegmentManifest::digest`] of the previous segment (`None` for the first).
    pub previous_manifest: Option<String>,
    pub sealed_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<EntrySignature>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ArchiveError {
    #[error("segment {segment}: {reason}")]
    Invalid { segment: usize, reason: String },
    #[error("segment {segment}: {source}")]
    Chain { segment: usize, source: ChainError },
    #[error(transparent)]
    Encoding(#[from] CanonicalError),
}

fn invalid(segment: usize, reason: impl Into<String>) -> ArchiveError {
    ArchiveError::Invalid {
        segment,
        reason: reason.into(),
    }
}

/// A segment's bytes: one entry per line, as the chain holds it.
#[must_use]
pub fn segment_text(entries: &[AuditEntry]) -> String {
    let mut text = String::new();
    for entry in entries {
        text.push_str(&serde_json::to_string(entry).unwrap_or_default());
        text.push('\n');
    }
    text
}

impl SegmentManifest {
    /// The unsigned manifest for `entries` (non-empty and consecutive).
    #[must_use]
    pub fn new(entries: &[AuditEntry], text: &str, previous_manifest: Option<String>, sealed_at: &str) -> Option<Self> {
        let (first, last) = (entries.first()?, entries.last()?);
        Some(Self {
            format: SEGMENT_FORMAT.into(),
            tenant_id: first.tenant_id.clone(),
            first_sequence: first.sequence,
            last_sequence: last.sequence,
            count: entries.len() as u64,
            first_prev_hash: first.prev_hash.clone(),
            last_record_hash: last.record_hash.clone(),
            first_emitted_at: first.emitted_at.clone(),
            last_emitted_at: last.emitted_at.clone(),
            entries_sha256: sha256_text(text),
            previous_manifest,
            sealed_at: sealed_at.into(),
            signature: None,
        })
    }

    /// The digest of the manifest without its signature; the next manifest links it.
    pub fn digest(&self) -> Result<String, CanonicalError> {
        let mut unsigned = serde_json::to_value(self).unwrap_or(Value::Null);
        if let Some(map) = unsigned.as_object_mut() {
            map.remove("signature");
        }
        sha256_canonical(&unsigned)
    }

    /// What the audit key signs.
    pub fn statement(&self) -> Result<String, CanonicalError> {
        Ok(format!("{SEGMENT_FORMAT}:{}", self.digest()?))
    }

    /// The object names of this segment under `prefix`: entries, then manifest.
    #[must_use]
    pub fn object_names(&self, prefix: &str) -> (String, String) {
        let base = format!(
            "{prefix}{}/{:020}-{:020}",
            self.tenant_id, self.first_sequence, self.last_sequence
        );
        (format!("{base}.jsonl"), format!("{base}.manifest.json"))
    }
}

/// What [`verify_segments`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveReport {
    pub tenant_id: String,
    pub segments: usize,
    pub entries: u64,
    pub last_sequence: u64,
    pub last_record_hash: String,
}

/// Verifies one tenant's segments, in order from its genesis entry: each manifest's
/// signature under `keys`, its link to the previous manifest, the segment's bytes, and
/// every entry's hash, signature and link across segment boundaries.
pub fn verify_segments(segments: &[(SegmentManifest, String)], keys: &KeyRing) -> Result<ArchiveReport, ArchiveError> {
    let Some((first, _)) = segments.first() else {
        return Err(invalid(0, "no segments"));
    };
    let tenant = first.tenant_id.clone();
    let mut previous: Option<(String, AuditEntry)> = None;
    let mut total = 0u64;
    for (index, (manifest, text)) in segments.iter().enumerate() {
        if manifest.format != SEGMENT_FORMAT {
            return Err(invalid(index, format!("unknown format {:?}", manifest.format)));
        }
        if manifest.tenant_id != tenant {
            return Err(invalid(index, "the tenant changes between segments"));
        }
        let signature = manifest
            .signature
            .as_ref()
            .ok_or_else(|| invalid(index, "the manifest is not signed"))?;
        if !keys.verify(signature, &manifest.statement()?) {
            return Err(invalid(index, "the manifest signature does not verify"));
        }
        if manifest.previous_manifest.as_deref() != previous.as_ref().map(|(d, _)| d.as_str()) {
            return Err(invalid(
                index,
                "the manifest does not follow the previous segment (missing, replaced or reordered)",
            ));
        }
        if sha256_text(text) != manifest.entries_sha256 {
            return Err(invalid(index, "the segment's bytes do not match its manifest"));
        }
        let entries = text
            .lines()
            .map(serde_json::from_str::<AuditEntry>)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| invalid(index, format!("an entry does not parse: {e}")))?;
        let expected = SegmentManifest::new(&entries, text, manifest.previous_manifest.clone(), &manifest.sealed_at);
        let mut stated = manifest.clone();
        stated.signature = None;
        if expected.as_ref() != Some(&stated) {
            return Err(invalid(index, "the manifest does not describe the segment's entries"));
        }
        verify_chain(&entries, previous.as_ref().map(|(_, e)| e), keys)
            .map_err(|source| ArchiveError::Chain { segment: index, source })?;
        total += manifest.count;
        let last = entries
            .last()
            .cloned()
            .ok_or_else(|| invalid(index, "an empty segment"))?;
        previous = Some((manifest.digest()?, last));
    }
    let (_, last) = previous.expect("at least one segment");
    Ok(ArchiveReport {
        tenant_id: tenant,
        segments: segments.len(),
        entries: total,
        last_sequence: last.sequence,
        last_record_hash: last.record_hash,
    })
}
