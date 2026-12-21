//! Approval timeouts: an approval request nobody decides is handed to a human, or
//! refused, instead of leaving its run waiting without anyone knowing.
//!
//! With `[guards.approval_timeout]`, each approval request the gateway makes for a
//! covered capability is watched. The governance sweep (on the leader) finds requests
//! with no redemption `timeout_seconds` after the gateway asked, audits
//! `approval_timed_out` with how long it waited, and then:
//!
//! - `on_timeout = "escalate"` (the default) opens an escalation for the run, so the
//!   request shows in the escalation inbox; a decision that arrives later still counts.
//! - `on_timeout = "deny"` also refuses any later decision on that request
//!   (`approval_timed_out`): the run must start a new operation if it still needs the
//!   effect.
//!
//! Time is the gateway's own, from when it first asked (see [`crate::approval_events`]).
//! The watch list is split into [`PAGES`] documents by request id, each holding at
//! most [`PAGE_CAPACITY`] requests, so a tenant can have [`MAX_TRACKED`] watched at
//! once and concurrent requests rarely contend on one document. Past a page's
//! capacity a new request is not timed out, which is recorded as `index_full` in the
//! tenant's audit chain and shows in `contextos_index_fill_ratio` (the fullest page)
//! before it happens.

use contextos_contract::validation::{elapsed_millis, is_contract_timestamp};
use contextos_store::{AppendLog, DocKey, DocKind, DocumentStore};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::admission::RunAdmission;
use crate::approval_events::requested_key;
use crate::{Gateway, GatewayError};

pub const MIN_TIMEOUT_SECONDS: u64 = 60;
pub const MAX_TIMEOUT_SECONDS: u64 = 7 * 86_400;
/// Requests watched per page at most. 9 000 leaves a page (one value per entry, plus its
/// own fields) inside the store's 10 000-value limit, so a full page refuses an entry
/// instead of failing the write.
pub const PAGE_CAPACITY: usize = 9_000;
/// Pages of the watch list per tenant.
pub const PAGES: usize = 8;
/// Requests watched per tenant at most.
pub const MAX_TRACKED: usize = PAGE_CAPACITY * PAGES;
/// Compare-and-swap attempts on the watch list before giving up for this call.
const ATTEMPTS: usize = 8;

/// What a timed-out request becomes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OnTimeout {
    /// Open an escalation; a later decision still counts.
    #[default]
    Escalate,
    /// Refuse any later decision on the request.
    Deny,
}

/// `[guards.approval_timeout]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TimeoutPolicy {
    /// Seconds after the gateway asked for an approval with no redemption, 60 to
    /// 604800 (seven days).
    pub timeout_seconds: u64,
    #[serde(default)]
    pub on_timeout: OnTimeout,
    /// Applies to approvals of these capabilities; every approval when empty.
    #[serde(default)]
    pub capabilities: Vec<String>,
}

impl TimeoutPolicy {
    pub fn validate(&self) -> Result<(), String> {
        if !(MIN_TIMEOUT_SECONDS..=MAX_TIMEOUT_SECONDS).contains(&self.timeout_seconds) {
            return Err(format!(
                "approval_timeout timeout_seconds must be {MIN_TIMEOUT_SECONDS}..={MAX_TIMEOUT_SECONDS}"
            ));
        }
        Ok(())
    }

    #[must_use]
    pub fn applies(&self, capability_id: &str) -> bool {
        self.capabilities.is_empty() || self.capabilities.iter().any(|c| c == capability_id)
    }
}

/// A page of the watch list; page 0 keeps the name of the single list it replaced.
fn page_key(tenant_id: &str, page: usize) -> DocKey {
    if page == 0 {
        DocKey::new(tenant_id, DocKind::ApprovalTimeouts, "open")
    } else {
        DocKey::new(tenant_id, DocKind::ApprovalTimeouts, format!("open.{page}"))
    }
}

/// The page a request is watched on (FNV-1a of its id).
fn page_of(request_id: &str) -> usize {
    let hash = request_id.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    });
    usize::try_from(hash % PAGES as u64).unwrap_or(0)
}

/// The watch-list page that holds `request_id`.
#[must_use]
pub fn watch_page_key(tenant_id: &str, request_id: &str) -> DocKey {
    page_key(tenant_id, page_of(request_id))
}

/// Every page of the tenant's watch list.
#[must_use]
pub fn watch_page_keys(tenant_id: &str) -> Vec<DocKey> {
    (0..PAGES).map(|p| page_key(tenant_id, p)).collect()
}

fn watched(body: Option<&Value>) -> Vec<String> {
    body.and_then(|b| b["ids"].as_array())
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect()
}

impl<S: DocumentStore + 'static, L: AppendLog + 'static> Gateway<S, L> {
    /// Times out approval requests nobody decides (see [`crate::approval_timeout`]).
    pub fn set_approval_timeout(&mut self, policy: Option<TimeoutPolicy>) {
        self.approval_timeout = policy;
    }

    /// Changes the watch list with `edit` (which returns `false` to leave it as is).
    async fn edit_watch(
        &self,
        tenant_id: &str,
        page: usize,
        edit: impl Fn(&mut Vec<String>) -> bool,
    ) -> Result<(), GatewayError> {
        let key = page_key(tenant_id, page);
        for _ in 0..ATTEMPTS {
            let current = self.store.get(&key).await?;
            let mut ids = watched(current.as_ref().map(|c| &c.body));
            if !edit(&mut ids) {
                return Ok(());
            }
            // Keep the sweep's place: resetting it would starve requests past its limit.
            let mut body = json!({"ids": ids});
            if let Some(cursor) = current.as_ref().and_then(|c| c.body["cursor"].as_u64()) {
                body["cursor"] = json!(cursor);
            }
            let written = match &current {
                None => self.store.create(&key, &body).await.map(|_| ()),
                Some(c) => self.store.compare_and_swap(&key, c.revision, &body).await.map(|_| ()),
            };
            match written {
                Ok(()) => return Ok(()),
                Err(e) if e.is_conflict() => {}
                Err(e) => return Err(e.into()),
            }
        }
        tracing::warn!(
            tenant_id,
            "approval timeout watch list is contended; will retry next time"
        );
        Ok(())
    }

    /// Watches an approval request just recorded, if a timeout covers its capability.
    pub(crate) async fn track_approval(
        &self,
        tenant_id: &str,
        request_id: &str,
        capability_id: &str,
    ) -> Result<(), GatewayError> {
        if !self.approval_timeout.as_ref().is_some_and(|p| p.applies(capability_id)) {
            return Ok(());
        }
        let full = std::sync::atomic::AtomicBool::new(false);
        self.edit_watch(tenant_id, page_of(request_id), |ids| {
            if ids.iter().any(|id| id == request_id) {
                return false;
            }
            if ids.len() >= PAGE_CAPACITY {
                full.store(true, std::sync::atomic::Ordering::Relaxed);
                return false;
            }
            ids.push(request_id.to_owned());
            true
        })
        .await?;
        if full.load(std::sync::atomic::Ordering::Relaxed) {
            self.index_full(tenant_id, "approval_timeouts", request_id).await?;
        }
        Ok(())
    }

    /// Whether a decision on the request in `material` comes too late: the request timed
    /// out and the timeout denies late decisions.
    pub(crate) async fn approval_too_late(
        &self,
        admission: &RunAdmission,
        material: Option<&Value>,
    ) -> Result<bool, GatewayError> {
        let request_id = material.map_or("", |m| m["request"]["approval_request_id"].as_str().unwrap_or(""));
        self.request_timed_out(admission, request_id).await
    }

    /// Whether request `request_id` timed out and the timeout denies late decisions.
    pub(crate) async fn request_timed_out(
        &self,
        admission: &RunAdmission,
        request_id: &str,
    ) -> Result<bool, GatewayError> {
        let Some(policy) = &self.approval_timeout else {
            return Ok(false);
        };
        if request_id.is_empty() || policy.on_timeout != OnTimeout::Deny {
            return Ok(false);
        }
        let Some(recorded) = self.store.get(&requested_key(&admission.tenant_id, request_id)).await? else {
            return Ok(false);
        };
        if recorded.body["timed_out_at"].is_string() {
            return Ok(true);
        }
        let cap = recorded.body["capability_id"].as_str().unwrap_or_default();
        if !policy.applies(cap) {
            return Ok(false);
        }
        // Redeemed in time: as for the sweep, the request is settled, and a retry of the
        // operation that redeemed it is left to the redemption check.
        let redemption = self
            .store
            .get(&DocKey::new(
                &admission.tenant_id,
                DocKind::ApprovalRedemption,
                request_id,
            ))
            .await?;
        if redemption.is_some_and(|r| r.body["operation_id"].is_string()) {
            return Ok(false);
        }
        let Some(at) = recorded.body["requested_at"].as_str() else {
            return Ok(true);
        };
        if !is_contract_timestamp(at) {
            return Ok(true);
        }
        let now = self.now();
        Ok(elapsed_millis(at, &now).is_some_and(|ms| ms / 1000 >= policy.timeout_seconds))
    }

    /// Times out watched requests of `tenant` with no redemption past the timeout,
    /// examining at most `limit` across the pages (in proportion to how many each
    /// holds) using a rotating cursor per page, so older waiting requests never starve
    /// newer ones. Returns how many timed out.
    pub async fn expire_approvals(&self, tenant: &str, limit: usize) -> Result<usize, GatewayError> {
        let Some(policy) = self.approval_timeout.clone() else {
            return Ok(0);
        };
        let mut sizes = Vec::with_capacity(PAGES);
        for page in 0..PAGES {
            let doc = self.store.get(&page_key(tenant, page)).await?;
            sizes.push(watched(doc.as_ref().map(|c| &c.body)).len());
        }
        let total: usize = sizes.iter().sum();
        let mut timed_out = 0;
        for (page, size) in sizes.into_iter().enumerate() {
            if size == 0 || total == 0 {
                continue;
            }
            let budget = (limit * size).div_ceil(total).min(size);
            timed_out += self.expire_page(tenant, page, budget, &policy).await?;
        }
        Ok(timed_out)
    }

    async fn expire_page(
        &self,
        tenant: &str,
        page: usize,
        limit: usize,
        policy: &TimeoutPolicy,
    ) -> Result<usize, GatewayError> {
        let doc = self.store.get(&page_key(tenant, page)).await?;
        let ids = watched(doc.as_ref().map(|c| &c.body));
        if ids.is_empty() || limit == 0 {
            return Ok(0);
        }
        let cursor = doc
            .as_ref()
            .and_then(|c| c.body["cursor"].as_u64())
            .and_then(|c| usize::try_from(c).ok())
            .map_or(0, |c| c % ids.len());
        let now = self.now();
        let mut done = Vec::new();
        let mut timed_out = 0;
        let scan_count = limit.min(ids.len());
        for offset in 0..scan_count {
            let id = &ids[(cursor + offset) % ids.len()];
            match self.examine_request(tenant, id, policy, &now).await? {
                Examined::Waiting => {}
                Examined::Settled => done.push(id.clone()),
                Examined::TimedOut => {
                    timed_out += 1;
                    done.push(id.clone());
                }
            }
        }
        let advance = ids.len() > limit;
        if !done.is_empty() || advance {
            let next_cursor = (cursor + scan_count) % ids.len();
            let key = page_key(tenant, page);
            for _ in 0..ATTEMPTS {
                let current = self.store.get(&key).await?;
                let mut cur_ids = watched(current.as_ref().map(|c| &c.body));
                cur_ids.retain(|id| !done.contains(id));
                let stored_cursor = if cur_ids.is_empty() {
                    0
                } else {
                    next_cursor % cur_ids.len()
                };
                let body = json!({"ids": cur_ids, "cursor": stored_cursor});
                let written = match &current {
                    None => self.store.create(&key, &body).await.map(|_| ()),
                    Some(c) => self.store.compare_and_swap(&key, c.revision, &body).await.map(|_| ()),
                };
                match written {
                    Ok(()) => break,
                    Err(e) if e.is_conflict() => {}
                    Err(e) => return Err(e.into()),
                }
            }
        }
        Ok(timed_out)
    }

    async fn examine_request(
        &self,
        tenant: &str,
        id: &str,
        policy: &TimeoutPolicy,
        now: &str,
    ) -> Result<Examined, GatewayError> {
        let key = requested_key(tenant, id);
        let Some(requested) = self.store.get(&key).await? else {
            return Ok(Examined::Settled);
        };
        if requested.body["timed_out_at"].is_string() {
            return Ok(Examined::Settled);
        }
        let redemption = self
            .store
            .get(&DocKey::new(tenant, DocKind::ApprovalRedemption, id))
            .await?;
        if redemption.is_some_and(|r| r.body["operation_id"].is_string()) {
            return Ok(Examined::Settled);
        }
        // An unreadable request time counts as timed out, as it does at dispatch.
        let waited = requested.body["requested_at"]
            .as_str()
            .filter(|at| is_contract_timestamp(at))
            .and_then(|at| elapsed_millis(at, now))
            .map(|ms| ms / 1000);
        if waited.is_some_and(|w| w < policy.timeout_seconds) {
            return Ok(Examined::Waiting);
        }
        let body = requested.body.clone();
        let on_timeout = serde_json::to_value(policy.on_timeout).unwrap_or(Value::Null);
        let facts = json!({"run_id": body["run_id"], "operation_id": body["operation_id"],
            "capability_id": body["capability_id"], "approval_request_id": id,
            "waited_seconds": waited, "on_timeout": on_timeout});
        // Audited before it is marked: a crash in between audits it again, never not at
        // all. A write racing the mark is re-read and the mark retried, not re-audited.
        self.audit.append(tenant, "approval_timed_out", facts, now).await?;
        let mut current = requested;
        let mut attempts = 0;
        loop {
            let mut marked = current.body.clone();
            marked["timed_out_at"] = json!(now);
            match self.store.compare_and_swap(&key, current.revision, &marked).await {
                Ok(_) => break,
                Err(e) if e.is_conflict() && attempts < ATTEMPTS => attempts += 1,
                Err(e) if e.is_conflict() => return Ok(Examined::Waiting),
                Err(e) => return Err(e.into()),
            }
            match self.store.get(&key).await? {
                Some(read) if !read.body["timed_out_at"].is_string() => current = read,
                // Marked by another sweep, or gone: nothing left to do here.
                _ => return Ok(Examined::Settled),
            }
        }
        if policy.on_timeout == OnTimeout::Escalate {
            let run_id = body["run_id"].as_str().unwrap_or_default();
            let admission = self
                .store
                .get(&DocKey::new(tenant, DocKind::RunAdmission, run_id))
                .await?
                .and_then(|r| serde_json::from_value::<RunAdmission>(r.body).ok());
            if let Some(admission) = admission {
                let facts = json!({"operation_id": body["operation_id"], "capability_id": body["capability_id"],
                    "approval_request_id": id, "reason_codes": ["approval_timed_out"]});
                self.open_escalation_for(&admission, &format!("approval_timeout:{id}"), facts)
                    .await?;
            }
        }
        Ok(Examined::TimedOut)
    }
}

enum Examined {
    Waiting,
    Settled,
    TimedOut,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_timeout_is_bounded_and_scoped() {
        let mut policy = TimeoutPolicy {
            timeout_seconds: 900,
            on_timeout: OnTimeout::default(),
            capabilities: vec![],
        };
        assert!(policy.validate().is_ok());
        assert!(policy.applies("any.capability"));
        policy.capabilities = vec!["pay.refund".into()];
        assert!(policy.applies("pay.refund") && !policy.applies("crm.note"));
        policy.timeout_seconds = 30;
        assert!(policy.validate().is_err());
        policy.timeout_seconds = MAX_TIMEOUT_SECONDS + 1;
        assert!(policy.validate().is_err());
        assert_eq!(OnTimeout::default(), OnTimeout::Escalate);
    }
}

#[cfg(test)]
mod paging_tests {
    use super::*;

    #[test]
    fn requests_spread_over_every_page_and_page_zero_keeps_its_name() {
        let mut counts = [0usize; PAGES];
        for i in 0..8_000 {
            counts[page_of(&format!("apr_{i}"))] += 1;
        }
        assert!(counts.iter().all(|&c| c > 800), "{counts:?}");
        assert_eq!(page_of("apr_1"), page_of("apr_1"), "stable");
        assert_eq!(page_key("t", 0).id, "open");
        assert_eq!(page_key("t", 3).id, "open.3");
        assert_eq!(watch_page_keys("t").len(), PAGES);
        const { assert!(MAX_TRACKED > PAGE_CAPACITY) };
    }
}
