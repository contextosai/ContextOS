//! Guard document records and their lifecycle (see [`super`]).
//!
//! Per tenant, one head document (`guards/head`) names the latest version number, the
//! active and staged versions and the last [`MAX_HISTORY`] changes; every replica
//! polls it. Each version is its own document (`guards/v/<n>`), immutable in content.
//! Each change is audited before it is written, so a failed audit append never
//! changes which guards decide; an entry whose write then lost a race names the head
//! revision it expected.

use contextos_audit::AuditWriter;
use contextos_store::{AppendLog, DocKey, DocKind, DocumentStore, StoreError, Versioned};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::guards::GuardsConfig;

/// Changes kept in the head document.
pub const MAX_HISTORY: usize = 50;
/// Longest note or reason.
pub const MAX_TEXT: usize = 1024;
/// Agents a staged version may name.
pub const MAX_AGENTS: usize = 100;
/// Versions listed per page at most.
pub const MAX_PAGE: usize = 100;

#[derive(Debug, thiserror::Error)]
pub enum GuardError {
    #[error("{0}")]
    Invalid(String),
    #[error("No such guard document version.")]
    NotFound,
    #[error("{0}")]
    State(String),
    #[error("{0}")]
    TwoPerson(String),
    #[error("The guard documents changed meanwhile; read them and retry.")]
    Conflict,
    #[error("The store or audit log is unavailable.")]
    Unavailable(String),
}

impl From<StoreError> for GuardError {
    fn from(e: StoreError) -> Self {
        if e.is_conflict() {
            Self::Conflict
        } else {
            Self::Unavailable(e.to_string())
        }
    }
}

pub fn head_key(tenant_id: &str) -> DocKey {
    DocKey::new(tenant_id, DocKind::Governance, "guards/head")
}

pub fn version_key(tenant_id: &str, version: u64) -> DocKey {
    DocKey::new(tenant_id, DocKind::Governance, format!("guards/v/{version:010}"))
}

/// The head as stored, or an empty one.
pub fn head_body(doc: Option<&Versioned>) -> Value {
    doc.map_or_else(
        || json!({"latest": 0, "active": null, "staged": null, "history": []}),
        |d| d.body.clone(),
    )
}

/// Who changes what, when.
pub struct Ctx<'a, S, L> {
    pub store: &'a S,
    pub audit: &'a AuditWriter<L>,
    pub tenant_id: &'a str,
    pub by: &'a str,
    pub now: &'a str,
}

impl<S, L> std::fmt::Debug for Ctx<'_, S, L> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ctx")
            .field("tenant_id", &self.tenant_id)
            .field("by", &self.by)
            .finish_non_exhaustive()
    }
}

/// How a staged version is applied.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StageRequest {
    #[serde(default)]
    pub percent: u8,
    #[serde(default)]
    pub agents: Vec<String>,
    #[serde(default)]
    pub shadow: bool,
    pub reason: String,
}

fn text_ok(text: &str) -> bool {
    !text.trim().is_empty() && text.len() <= MAX_TEXT
}

fn reason_ok(reason: &str) -> Result<(), GuardError> {
    if text_ok(reason) {
        Ok(())
    } else {
        Err(GuardError::Invalid(format!(
            "a reason of 1 to {MAX_TEXT} bytes is required"
        )))
    }
}

impl<S: DocumentStore, L: AppendLog> Ctx<'_, S, L> {
    async fn audit(&self, kind: &str, body: Value) -> Result<(), GuardError> {
        self.audit
            .append(self.tenant_id, kind, body, self.now)
            .await
            .map(|_| ())
            .map_err(|e| GuardError::Unavailable(e.to_string()))
    }

    async fn head(&self) -> Result<Option<Versioned>, GuardError> {
        Ok(self.store.get(&head_key(self.tenant_id)).await?)
    }

    /// The version document, or `NotFound`.
    pub async fn version(&self, version: u64) -> Result<Versioned, GuardError> {
        self.store
            .get(&version_key(self.tenant_id, version))
            .await?
            .ok_or(GuardError::NotFound)
    }

    async fn write_head(&self, current: Option<&Versioned>, body: &Value) -> Result<(), GuardError> {
        let key = head_key(self.tenant_id);
        match current {
            Some(c) => self.store.compare_and_swap(&key, c.revision, body).await?,
            None => self.store.create(&key, body).await?,
        };
        Ok(())
    }

    /// Drafts a new version from `content`, checked by `check`; its parent is the
    /// version active now.
    pub async fn draft(
        &self,
        content: Value,
        note: Option<String>,
        check: impl Fn(&Value) -> Result<GuardsConfig, String>,
    ) -> Result<Value, GuardError> {
        check(&content).map_err(GuardError::Invalid)?;
        if note.as_deref().is_some_and(|n| !text_ok(n)) {
            return Err(GuardError::Invalid(format!("a note is 1 to {MAX_TEXT} bytes")));
        }
        let digest = super::digest(self.tenant_id, &content);
        // Allocate the number on the head: concurrent drafts get distinct numbers.
        let mut attempts = 0;
        let (version, parent) = loop {
            let current = self.head().await?;
            let mut head = head_body(current.as_ref());
            let version = head["latest"].as_u64().unwrap_or(0) + 1;
            head["latest"] = json!(version);
            let parent = head["active"]["version"].as_u64();
            match self.write_head(current.as_ref(), &head).await {
                Ok(()) => break (version, parent),
                Err(GuardError::Conflict) if attempts < 8 => attempts += 1,
                Err(e) => return Err(e),
            }
        };
        let body = json!({"version": version, "parent_version": parent, "digest": digest, "guards": content,
            "note": note, "author": self.by, "created_at": self.now, "status": "draft"});
        self.store.create(&version_key(self.tenant_id, version), &body).await?;
        self.audit(
            "guards_drafted",
            json!({"version": version, "parent_version": parent, "digest": digest, "by": self.by}),
        )
        .await?;
        Ok(body)
    }

    /// Moves a version through review: `propose` (from draft), `approve` (from
    /// proposed, by someone who neither drafted nor proposed it, re-checked), or
    /// `reject` (from draft or proposed).
    pub async fn review(
        &self,
        version: u64,
        action: &str,
        reason: Option<&str>,
        check: impl Fn(&Value) -> Result<GuardsConfig, String>,
    ) -> Result<Value, GuardError> {
        let doc = self.version(version).await?;
        let mut body = doc.body.clone();
        let status = body["status"].as_str().unwrap_or_default();
        let (from, to, kind): (&[&str], &str, &str) = match action {
            "propose" => (&["draft"], "proposed", "guards_proposed"),
            "approve" => (&["proposed"], "approved", "guards_approved"),
            "reject" => (&["draft", "proposed"], "rejected", "guards_rejected"),
            _ => return Err(GuardError::Invalid("unknown review action".into())),
        };
        if !from.contains(&status) {
            return Err(GuardError::State(format!(
                "version {version} is {status}; cannot {action} it"
            )));
        }
        if let Some(reason) = reason {
            reason_ok(reason)?;
        }
        if action == "approve" {
            if body["author"] == self.by || body["proposed_by"] == self.by {
                return Err(GuardError::TwoPerson(
                    "a version is approved by someone who neither drafted nor proposed it".into(),
                ));
            }
            check(&body["guards"]).map_err(GuardError::Invalid)?;
        }
        body["status"] = json!(to);
        body[format!("{to}_by")] = json!(self.by);
        body[format!("{to}_at")] = json!(self.now);
        if let Some(reason) = reason {
            body[format!("{to}_reason")] = json!(reason);
        }
        self.audit(
            kind,
            json!({"version": version, "digest": body["digest"], "by": self.by, "reason": reason,
                "author": body["author"], "proposed_by": body["proposed_by"]}),
        )
        .await?;
        self.store
            .compare_and_swap(&version_key(self.tenant_id, version), doc.revision, &body)
            .await?;
        Ok(body)
    }

    async fn approved(&self, version: u64) -> Result<Value, GuardError> {
        let doc = self.version(version).await?;
        if doc.body["status"] != "approved" {
            return Err(GuardError::State(format!(
                "version {version} is {}; only an approved version is staged or activated",
                doc.body["status"].as_str().unwrap_or_default()
            )));
        }
        Ok(doc.body)
    }

    /// Stages an approved version for a cohort, or in shadow.
    pub async fn stage(
        &self,
        version: u64,
        request: &StageRequest,
        check: impl Fn(&Value) -> Result<GuardsConfig, String>,
    ) -> Result<Value, GuardError> {
        reason_ok(&request.reason)?;
        if request.percent > 100
            || request.agents.len() > MAX_AGENTS
            || request.agents.iter().any(|a| a.trim().is_empty() || a.len() > 256)
        {
            return Err(GuardError::Invalid(format!(
                "percent is 0 to 100, and at most {MAX_AGENTS} non-empty agent ids"
            )));
        }
        if !request.shadow && request.percent == 0 && request.agents.is_empty() {
            return Err(GuardError::Invalid(
                "a staged version needs a percent, agents, or shadow".into(),
            ));
        }
        let doc = self.approved(version).await?;
        check(&doc["guards"]).map_err(GuardError::Invalid)?;
        let current = self.head().await?;
        let mut head = head_body(current.as_ref());
        if head["active"]["version"].as_u64() == Some(version) {
            return Err(GuardError::State(format!("version {version} is already active")));
        }
        let staged = json!({"version": version, "digest": doc["digest"], "percent": request.percent,
            "agents": request.agents, "shadow": request.shadow, "by": self.by, "at": self.now,
            "reason": request.reason});
        head["staged"] = staged.clone();
        push_history(&mut head, "staged", version, self.by, self.now, &request.reason);
        let mut entry = staged;
        entry["head_revision"] = json!(current.as_ref().map(|c| c.revision));
        self.audit("guards_staged", entry).await?;
        self.write_head(current.as_ref(), &head).await?;
        Ok(head)
    }

    /// Withdraws the staged version.
    pub async fn unstage(&self, reason: &str) -> Result<Value, GuardError> {
        reason_ok(reason)?;
        let current = self.head().await?;
        let mut head = head_body(current.as_ref());
        let Some(version) = head["staged"]["version"].as_u64() else {
            return Err(GuardError::State("no version is staged".into()));
        };
        head["staged"] = Value::Null;
        push_history(&mut head, "unstaged", version, self.by, self.now, reason);
        self.audit(
            "guards_unstaged",
            json!({"version": version, "by": self.by, "reason": reason,
                "head_revision": current.as_ref().map(|c| c.revision)}),
        )
        .await?;
        self.write_head(current.as_ref(), &head).await?;
        Ok(head)
    }

    /// Activates an approved version; as a `rollback`, an earlier approved version or,
    /// with `version` 0, the configuration file alone.
    /// `file` is the configuration's guards; `check` merges and checks a content.
    pub async fn activate(
        &self,
        version: u64,
        rollback: bool,
        reason: &str,
        file: &GuardsConfig,
        check: impl Fn(&Value) -> Result<GuardsConfig, String>,
    ) -> Result<Value, GuardError> {
        reason_ok(reason)?;
        let current = self.head().await?;
        let mut head = head_body(current.as_ref());
        let previous = head["active"]["version"].as_u64().unwrap_or(0);
        if version == previous {
            return Err(GuardError::State(format!("version {version} is already active")));
        }
        if rollback && version > previous {
            return Err(GuardError::Invalid(format!(
                "a rollback goes to a version before {previous}; activate a later one"
            )));
        }
        let target = if version == 0 {
            if !rollback {
                return Err(GuardError::Invalid(
                    "activate a version; roll back to 0 for the file alone".into(),
                ));
            }
            None
        } else {
            Some(self.approved(version).await?)
        };
        let after = match &target {
            Some(doc) => check(&doc["guards"]).map_err(GuardError::Invalid)?,
            None => file.clone(),
        };
        let before = if previous == 0 {
            file.clone()
        } else {
            let doc = self.version(previous).await?;
            // A previous version that no longer validates is compared as the file.
            check(&doc.body["guards"]).unwrap_or_else(|_| file.clone())
        };
        let changes = crate::configs::diff(&super::effective(&before), &super::effective(&after));
        let loosening: Vec<&str> = changes
            .iter()
            .filter(|c| c.effect == "loosens")
            .map(|c| c.path.as_str())
            .collect();
        head["active"] = target.as_ref().map_or(
            Value::Null,
            |doc| json!({"version": version, "digest": doc["digest"], "by": self.by, "at": self.now}),
        );
        if head["staged"]["version"].as_u64() == Some(version) {
            head["staged"] = Value::Null;
        }
        let (action, kind) = if rollback {
            ("rolled_back", "guards_rolled_back")
        } else {
            ("activated", "guards_activated")
        };
        push_history(&mut head, action, version, self.by, self.now, reason);
        self.audit(
            kind,
            json!({"version": version, "digest": target.as_ref().map(|d| &d["digest"]),
                "previous_version": previous, "by": self.by, "reason": reason, "changes": changes,
                "loosening": loosening, "head_revision": current.as_ref().map(|c| c.revision)}),
        )
        .await?;
        self.write_head(current.as_ref(), &head).await?;
        Ok(json!({"head": head, "changes": changes, "loosening": loosening}))
    }

    /// Versions newest first, below `before` (exclusive) when given; and the cursor
    /// for the next page.
    pub async fn list(&self, before: Option<u64>, limit: usize) -> Result<(Vec<Value>, Option<u64>), GuardError> {
        let head = head_body(self.head().await?.as_ref());
        let latest = head["latest"].as_u64().unwrap_or(0);
        let mut next = before.map_or(latest, |b| b.saturating_sub(1).min(latest));
        let mut out = Vec::new();
        while next > 0 && out.len() < limit.clamp(1, MAX_PAGE) {
            if let Some(doc) = self.store.get(&version_key(self.tenant_id, next)).await? {
                out.push(annotate(doc.body, &head));
            }
            next -= 1;
        }
        let cursor = out.last().and_then(|v| v["version"].as_u64()).filter(|_| next > 0);
        Ok((out, cursor))
    }
}

/// A version with `state`: `active`, `staged`, or its review status.
pub fn annotate(mut version: Value, head: &Value) -> Value {
    let n = version["version"].as_u64();
    let state = if n.is_some() && head["active"]["version"].as_u64() == n {
        json!("active")
    } else if n.is_some() && head["staged"]["version"].as_u64() == n {
        json!("staged")
    } else {
        version["status"].clone()
    };
    version["state"] = state;
    version
}

fn push_history(head: &mut Value, action: &str, version: u64, by: &str, at: &str, reason: &str) {
    if !head["history"].is_array() {
        head["history"] = json!([]);
    }
    if let Some(history) = head["history"].as_array_mut() {
        history.push(json!({"action": action, "version": version, "by": by, "at": at, "reason": reason}));
        let excess = history.len().saturating_sub(MAX_HISTORY);
        history.drain(..excess);
    }
}
