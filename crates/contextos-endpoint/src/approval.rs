//! Approvals of one exact action, the reviews they answer, and revocation.
//!
//! When a decision asks for review, the endpoint records the obligations it put to
//! the person (`reviews/<digest>/<session>.json`). `ctx endpoint approve` binds the approval to
//! those obligations and to the asking session, so an approval covers what was
//! reviewed and nothing that arises later. An approval is used once: the endpoint
//! claims it with an exclusive create, and a used approval becomes an
//! [`ExecutionGrant`](crate::grant::ExecutionGrant) only for the dispatch that used it.
//!
//! ```text
//! approvals/<digest>.json        an approval waiting to be used
//! approvals/used/<digest>.<id>   the claim of a used approval
//! reviews/<digest>/<session>.json the obligations put to a person, per session
//! revoked/<id>                   a revoked approval, grant or task authorization
//! ```

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::obligation::{ApprovalScope, Obligation};
use crate::store::{Store, read_json, safe, write_json};

/// A single-use approval of one exact action.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Approval {
    pub action_digest: String,
    pub granted_by: String,
    pub granted_at: u64,
    pub expires_at: u64,
    #[serde(default)]
    pub note: String,
    /// The session the approval is for; `None` for any session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// The obligation ids the person reviewed (see [`crate::obligation`]); `None`
    /// covers every obligation an approval can satisfy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub covers: Option<Vec<String>>,
    /// The approver whose key signed it (see [`crate::approver`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

impl Approval {
    /// A digest of the whole approval, signature included: two grants differ in it.
    #[must_use]
    pub fn content_hash(&self) -> String {
        let content = serde_json::to_value(self).unwrap_or_default();
        let hash = contextos_contract::canonical::sha256_canonical(&content)
            .unwrap_or_else(|_| contextos_contract::canonical::sha256_text(&content.to_string()));
        hash.trim_start_matches("sha256:")
            .get(..16)
            .unwrap_or_default()
            .to_string()
    }

    /// The approval's identifier, `apr-` and its content hash.
    #[must_use]
    pub fn id(&self) -> String {
        format!("apr-{}", self.content_hash())
    }

    /// Whether it is unexpired at `now` (valid while `now < expires_at`).
    #[must_use]
    pub fn live(&self, now: u64) -> bool {
        now < self.expires_at
    }

    /// What it covers, for the decision.
    #[must_use]
    pub fn scope(&self) -> ApprovalScope {
        ApprovalScope {
            covers: self.covers.clone(),
        }
    }
}

/// The obligations a decision put to a person, for `ctx endpoint approve`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Review {
    pub action_digest: String,
    pub session_id: String,
    pub tool: String,
    /// What the action does, in one line, secrets redacted.
    pub summary: String,
    pub obligations: Vec<Obligation>,
    pub at: u64,
}

impl Store {
    fn approval_path(&self, digest: &str) -> PathBuf {
        self.dir.join("approvals").join(format!("{}.json", safe(digest)))
    }

    pub fn approve(&self, approval: &Approval) -> Result<(), String> {
        write_json(&self.approval_path(&approval.action_digest), approval)
    }

    /// The approval of `digest` that counts for `session` at `now`: unexpired, not
    /// revoked, for that session (or any), signed by a trusted approver when the
    /// trust file lists any.
    #[must_use]
    pub fn approval_for(&self, digest: &str, session: Option<&str>, now: u64) -> Option<Approval> {
        read_json::<Approval>(&self.approval_path(digest))
            .ok()
            .flatten()
            .filter(|a| a.live(now) && !self.approval_revoked(a))
            .filter(|a| a.session_id.as_deref().is_none_or(|s| Some(s) == session))
            .filter(|a| crate::approver::approval_valid(a, &self.approvers()))
    }

    /// Whether an approval of `digest` counts at `now` for some session.
    #[must_use]
    pub fn approved(&self, digest: &str, now: u64) -> bool {
        read_json::<Approval>(&self.approval_path(digest))
            .ok()
            .flatten()
            .and_then(|a| self.approval_for(digest, a.session_id.clone().as_deref(), now))
            .is_some()
    }

    /// Uses up `approval` (as read from the store): when two decisions try at once,
    /// exactly one gets it back. The claim is an exclusive create of a marker named
    /// for the grant (`O_EXCL` is atomic; concurrent unlinks are not reliably
    /// exclusive), so an approval granted again later can be used again.
    #[must_use]
    pub fn consume(&self, approval: &Approval) -> bool {
        // A claim that could not be made durable is not a claim: a crash could give
        // the approval back after it was used.
        let claimed = crate::store::create_marker(&self.claim_marker(approval)) == Ok(true);
        if claimed {
            let path = self.approval_path(&approval.action_digest);
            // Remove the file only if it still holds this approval.
            if read_json::<Approval>(&path).ok().flatten().as_ref() == Some(approval) {
                let _ = std::fs::remove_file(&path);
            }
        }
        claimed
    }

    /// Uses up the approval of `digest`, whatever it covers; `true` if this call got it.
    #[must_use]
    pub fn consume_approval(&self, digest: &str) -> bool {
        read_json::<Approval>(&self.approval_path(digest))
            .ok()
            .flatten()
            .is_some_and(|a| self.consume(&a))
    }

    /// The marker that claims `approval`: named for its whole content, so only an
    /// identical approval (the same grant) is already used.
    fn claim_marker(&self, approval: &Approval) -> PathBuf {
        self.dir.join("approvals").join("used").join(format!(
            "{}.{}",
            safe(&approval.action_digest),
            approval.content_hash()
        ))
    }

    /// Whether `approval`, as it stands, was already used.
    #[must_use]
    pub fn approval_used(&self, approval: &Approval) -> bool {
        // A marker that cannot be checked counts as used.
        self.claim_marker(approval).try_exists().unwrap_or(true)
    }

    /// Records the obligations put to a person for `review.action_digest` in
    /// `review.session_id`: one review per action and session, so a session cannot
    /// replace what another session's approval binds to.
    pub fn record_review(&self, review: &Review) -> Result<(), String> {
        write_json(
            &self
                .dir
                .join("reviews")
                .join(safe(&review.action_digest))
                .join(format!("{}.json", safe(&review.session_id))),
            review,
        )
    }

    /// The reviews of `digest`, one per session that was asked about it.
    #[must_use]
    pub fn reviews(&self, digest: &str) -> Vec<Review> {
        crate::store::list(&self.dir.join("reviews").join(safe(digest)))
    }

    /// Revokes an approval, execution grant or task authorization by id. A revoked
    /// id never authorizes a dispatch again; the record is kept.
    pub fn revoke(&self, id: &str, by: &str, now: u64) -> Result<(), String> {
        // For an action digest, every approval of it known now (waiting or already
        // used) by content: revoked whatever its `granted_at` says, so one granted in
        // the same second, or stamped ahead by another clock, is not missed.
        let mut known: Vec<String> = Vec::new();
        if contextos_contract::canonical::is_sha256_digest(id) {
            if let Ok(Some(a)) = read_json::<Approval>(&self.approval_path(id)) {
                known.push(a.content_hash());
            }
            let prefix = format!("{}.", safe(id));
            if let Ok(entries) = std::fs::read_dir(self.dir.join("approvals").join("used")) {
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if let Some(hash) = name.strip_prefix(&prefix) {
                        known.push(hash.to_string());
                    }
                }
            }
        }
        write_json(
            &self.dir.join("revoked").join(format!("{}.json", safe(id))),
            &serde_json::json!({"id": id, "by": by, "at": now, "approvals": known}),
        )
    }

    #[must_use]
    pub fn revoked(&self, id: &str) -> bool {
        // A record that cannot be checked counts as a revocation.
        self.dir
            .join("revoked")
            .join(format!("{}.json", safe(id)))
            .try_exists()
            .unwrap_or(true)
    }

    /// When `id` was revoked. An unreadable record counts as revoked at the end of
    /// time, so it voids everything rather than nothing.
    #[must_use]
    pub fn revoked_at(&self, id: &str) -> Option<u64> {
        let path = self.dir.join("revoked").join(format!("{}.json", safe(id)));
        if matches!(path.try_exists(), Ok(false)) {
            return None;
        }
        Some(
            read_json::<serde_json::Value>(&path)
                .ok()
                .flatten()
                .and_then(|v| v["at"].as_u64())
                .unwrap_or(u64::MAX),
        )
    }

    /// Whether `approval` is revoked: by its own id, or because its action was
    /// revoked at or after it was granted. The one check every route uses (the
    /// hook, the executor's lookup, grant issuance and grant verification): an
    /// action approved again after its revocation is a new decision and counts.
    #[must_use]
    pub fn approval_revoked(&self, approval: &Approval) -> bool {
        if self.revoked(&approval.id()) {
            return true;
        }
        let Some(at) = self.revoked_at(&approval.action_digest) else {
            return false;
        };
        let listed = read_json::<serde_json::Value>(
            &self
                .dir
                .join("revoked")
                .join(format!("{}.json", safe(&approval.action_digest))),
        )
        .ok()
        .flatten()
        .and_then(|v| v["approvals"].as_array().cloned())
        .unwrap_or_default();
        let hash = approval.content_hash();
        approval.granted_at <= at || listed.iter().any(|h| h.as_str() == Some(hash.as_str()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store(name: &str) -> Store {
        let dir = std::env::temp_dir().join(format!("contextos-approval-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Store::new(dir)
    }

    fn approval(expires_at: u64) -> Approval {
        Approval {
            action_digest: "sha256:ab".into(),
            granted_by: "dev".into(),
            granted_at: 1,
            expires_at,
            ..Approval::default()
        }
    }

    #[test]
    fn approvals_expire_and_are_single_use() {
        let s = store("single");
        s.approve(&approval(100)).unwrap();
        assert!(s.approved("sha256:ab", 50));
        assert!(s.approved("sha256:ab", 99), "valid while now < expires_at");
        assert!(!s.approved("sha256:ab", 100), "not at expiry");
        assert!(!s.approved("sha256:cd", 50));
        assert!(s.consume_approval("sha256:ab"));
        assert!(!s.approved("sha256:ab", 50));
        assert!(!s.consume_approval("sha256:ab"), "used once");
    }

    #[test]
    fn session_bound_and_revoked_approvals() {
        let s = store("bound");
        let a = Approval {
            session_id: Some("s1".into()),
            ..approval(100)
        };
        s.approve(&a).unwrap();
        assert!(s.approval_for("sha256:ab", Some("s1"), 10).is_some());
        assert!(s.approval_for("sha256:ab", Some("s2"), 10).is_none(), "another session");
        assert!(s.approval_for("sha256:ab", None, 10).is_none());
        s.revoke(&a.id(), "admin", 11).unwrap();
        assert!(s.approval_for("sha256:ab", Some("s1"), 12).is_none(), "revoked");
    }
}
