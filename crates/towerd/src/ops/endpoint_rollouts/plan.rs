//! The review binds a signed release, a specific fleet baseline, a fixed pilot and
//! the health rules. Fleet membership is dynamic, so show live counts separately.

use std::collections::BTreeSet;

use contextos_endpoint::bundle::Bundle;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::config::EndpointsConfig;
use crate::records::RecordError as Error;

pub(super) const MAX_PILOT: usize = 200;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Kind {
    Bootstrap,
    Staged,
    Suspend,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub(super) struct Plan {
    pub digest: String,
    pub previous: Option<String>,
    pub pilot: Vec<String>,
    pub kind: Kind,
    pub observation_seconds: u64,
    pub require_protected: bool,
    /// A single-device evaluation may have no control group. A larger fleet
    /// may not silently lose the last non-pilot device before the start.
    pub require_holdback: bool,
    pub max_gap_seconds: u64,
    pub uploaded_by: String,
}

pub(super) fn verified(items: &Value, cfg: &EndpointsConfig, digest: &str, now: u64) -> Result<Bundle, Error> {
    let raw = &items["releases"][digest]["bundle"];
    if raw.is_null() {
        return Err(Error::NotFound);
    }
    let bundle: Bundle = serde_json::from_value(raw.clone()).map_err(|_| Error::Conflict("corrupt release"))?;
    bundle.verify(&cfg.policy_keys).map_err(Error::Invalid)?;
    if bundle.signing_digest() != digest || bundle.issued_at > now || bundle.valid_until <= now {
        return Err(Error::Conflict("release digest or validity window does not match"));
    }
    Ok(bundle)
}

impl Plan {
    pub fn build(
        items: &Value,
        cfg: &EndpointsConfig,
        digest: &str,
        mut pilot: Vec<String>,
        now: u64,
    ) -> Result<Self, Error> {
        let bundle = verified(items, cfg, digest, now)?;
        let previous = items["policy"]["digest"].as_str().map(str::to_owned);
        if previous.as_deref() == Some(digest) {
            return Err(Error::Conflict("already the fleet policy"));
        }
        let kind = if bundle.suspended {
            Kind::Suspend
        } else if previous.is_none() {
            Kind::Bootstrap
        } else {
            Kind::Staged
        };
        pilot.sort();
        let require_holdback = kind == Kind::Staged
            && items["devices"]
                .as_object()
                .into_iter()
                .flatten()
                .filter(|(id, d)| !d["revoked"].is_object() && !items["device_policies"][id].is_string())
                .nth(1)
                .is_some();
        let plan = Self {
            digest: digest.into(),
            previous,
            pilot,
            kind,
            observation_seconds: cfg.rollout_observation_seconds,
            require_protected: cfg.rollout_require_protected,
            require_holdback,
            max_gap_seconds: cfg.stale_after_minutes.saturating_mul(60).min(3600),
            uploaded_by: items["releases"][digest]["uploaded_by"]
                .as_str()
                .ok_or(Error::Conflict("release has no uploader"))?
                .into(),
        };
        plan.check_scope(items, false)?;
        Ok(plan)
    }

    pub fn fingerprint(&self) -> Result<String, Error> {
        contextos_contract::canonical::domain_digest("contextos.endpoint.rollout.v1", self)
            .map_err(|_| Error::Conflict("cannot digest this rollout"))
    }

    pub fn check_scope(&self, items: &Value, started: bool) -> Result<(), Error> {
        if items["policy"]["digest"].as_str() != self.previous.as_deref() {
            return Err(Error::Conflict("the fleet policy changed, refresh the preview"));
        }
        if self.kind != Kind::Staged {
            return if self.pilot.is_empty() {
                Ok(())
            } else {
                Err(Error::Invalid(
                    "initial deployment and suspension go directly to the fleet after approval".into(),
                ))
            };
        }
        if !(1..=MAX_PILOT).contains(&self.pilot.len()) || self.pilot.windows(2).any(|w| w[0] >= w[1]) {
            return Err(Error::Invalid(format!(
                "choose 1 to {MAX_PILOT} different pilot devices"
            )));
        }
        for id in &self.pilot {
            let d = &items["devices"][id];
            if !d.is_object() || d["revoked"].is_object() {
                return Err(Error::Conflict("a pilot device is missing or revoked"));
            }
            let expected = started.then_some(self.digest.as_str());
            if items["device_policies"][id].as_str() != expected {
                return Err(Error::Conflict("pilot devices must follow the fleet before the pilot"));
            }
        }
        if !started
            && self.require_holdback
            && !items["devices"].as_object().into_iter().flatten().any(|(id, d)| {
                !d["revoked"].is_object()
                    && !items["device_policies"][id].is_string()
                    && self.pilot.binary_search(id).is_err()
            })
        {
            return Err(Error::Conflict("leave at least one fleet device outside the pilot"));
        }
        Ok(())
    }

    pub fn check_settings(&self, cfg: &EndpointsConfig) -> Result<(), Error> {
        if cfg.rollout_observation_seconds != self.observation_seconds
            || cfg.rollout_require_protected != self.require_protected
            || cfg.stale_after_minutes.saturating_mul(60).min(3600) != self.max_gap_seconds
        {
            return Err(Error::Conflict(
                "rollout settings changed, cancel or roll back and request again",
            ));
        }
        Ok(())
    }
}

pub(super) fn impact(items: &Value) -> Value {
    let (mut eligible, mut pinned, mut revoked, mut applied) = (0usize, 0usize, 0usize, 0usize);
    let current = items["policy"]["digest"].as_str();
    let pending = &items["rollouts"][items["open_rollout"].as_str().unwrap_or_default()];
    let pilot: BTreeSet<&str> = pending["plan"]["pilot"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    for (id, d) in items["devices"].as_object().into_iter().flatten() {
        if d["revoked"].is_object() {
            revoked += 1;
        } else if items["device_policies"][id].is_string() && !pilot.contains(id.as_str()) {
            pinned += 1;
        } else {
            eligible += 1;
            if current.is_some() && d["applied_bundle"].as_str() == current {
                applied += 1;
            }
        }
    }
    json!({"eligible":eligible, "pinned":pinned,"revoked":revoked,"applied":applied,"fleet":current})
}

/// Compare the policy actually signed, including bundle controls. Arrays are a
/// single edit because reordering rules can alter their meaning.
pub(super) fn changes(items: &Value, plan: &Plan) -> Vec<Value> {
    fn delta(path: &str, a: Option<&Value>, b: Option<&Value>, out: &mut Vec<Value>) {
        if a == b {
            return;
        }
        if let (Some(Value::Object(left)), Some(Value::Object(right))) = (a, b) {
            for key in left.keys().chain(right.keys()).collect::<BTreeSet<_>>() {
                delta(&format!("{path}.{key}"), left.get(key), right.get(key), out);
            }
        } else {
            out.push(json!({"field":path,"before":a,"after":b}));
        }
    }
    let before = plan.previous.as_ref().map(|d| &items["releases"][d]["bundle"]);
    let after = &items["releases"][&plan.digest]["bundle"];
    let mut out = Vec::new();
    for field in [
        "policy",
        "suspended",
        "offline_verdict",
        "issuer",
        "kid",
        "issued_at",
        "valid_until",
    ] {
        delta(field, before.and_then(|b| b.get(field)), after.get(field), &mut out);
    }
    out
}
