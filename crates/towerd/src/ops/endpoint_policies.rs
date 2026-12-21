//! The endpoint policy lifecycle: drafts, signed releases, publication to the fleet
//! or to chosen devices, and who has acknowledged what.
//!
//! | Route | Role | Purpose |
//! |---|---|---|
//! | `GET /api/endpoints/policy-drafts` | viewer | every draft with its versions (newest first) |
//! | `POST /api/endpoints/policy-drafts` | operator | save a new version of a draft: TOML the endpoint can parse |
//! | `GET /api/endpoints/policies` | viewer | every signed release, newest first, with its publications and acknowledgement |
//! | `POST /api/endpoints/policies` | operator | upload a signed bundle as a release (not yet published) |
//! | `POST /api/endpoints/policies/{digest}/publish` | operator | assign a release to the fleet, or to listed devices |
//! | `POST /api/endpoints/policies/follow-fleet` | operator | drop listed devices' own assignment so they follow the fleet's |
//!
//! Tower never signs. A draft is text a person reviews; someone holding a policy key
//! signs it with `ctx endpoint policy sign` and uploads the bundle, which Tower
//! verifies under `[endpoints] policy_keys` and links to the draft version with the
//! same policy digest. Publishing is a separate, journaled step. A device with an
//! assignment of its own gets that release; every other device gets the fleet's.

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use contextos_endpoint::bundle::Bundle;
use contextos_endpoint::policy::Policy;
use contextos_store::{AppendLog, DocumentStore};
use serde::Deserialize;
use serde_json::{Value, json};

use super::endpoints::{COLLECTION, assigned_for, registry, registry_items, unix_now};
use crate::api::{ApiError, ApiResult, Shared, body, caller, ok};
use crate::collector::wall_clock;
use crate::records::{RecordError, object};

const DRAFTS: &str = "endpoint-policy-drafts";
pub(super) const MAX_DRAFT: usize = 64 * 1024;
const MAX_NAME: usize = 64;

pub fn routes<S, L>() -> Router<Shared<S, L>>
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    Router::new()
        .route(
            "/api/endpoints/policy-drafts",
            get(drafts::<S, L>).post(save_draft::<S, L>),
        )
        .route("/api/endpoints/policies", get(releases::<S, L>).post(upload::<S, L>))
        .route("/api/endpoints/policies/follow-fleet", post(follow_fleet::<S, L>))
        .route("/api/endpoints/policies/{digest}/publish", post(publish::<S, L>))
}

pub(super) fn map<'a>(items: &'a mut Value, key: &str) -> &'a mut serde_json::Map<String, Value> {
    let o = object(items);
    if !o.get(key).is_some_and(Value::is_object) {
        o.insert(key.into(), json!({}));
    }
    o[key].as_object_mut().expect("just set")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DraftBody {
    name: String,
    /// The version the editor opened. Zero reserves a new name.
    expected_version: Option<usize>,
    text: String,
    #[serde(default)]
    note: String,
}

async fn save_draft<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    bytes: Bytes,
) -> ApiResult {
    let c = caller(&t, &headers, "operator")?;
    let b: DraftBody = body(&bytes)?;
    let name = b.name.trim().to_owned();
    let valid_name = !name.is_empty()
        && name.len() <= MAX_NAME
        && name.chars().all(|ch| ch.is_ascii_alphanumeric() || "-_.".contains(ch));
    if !valid_name {
        return Err(ApiError::bad("name: 1 to 64 letters, digits, '-', '_' or '.'"));
    }
    if b.note.len() > 2000 {
        return Err(ApiError::bad("Keep the change note within 2000 bytes."));
    }
    if b.text.len() > MAX_DRAFT {
        return Err(ApiError::bad("the draft is larger than 64 KiB"));
    }
    let policy =
        Policy::parse(&b.text).map_err(|e| ApiError::bad(format!("the endpoint would refuse this policy: {e}")))?;
    let digest = policy.digest();
    let now = wall_clock();
    let mut saved = 0;
    let journaled =
        json!({"name": name, "policy_digest": digest, "policy_id": policy.id, "by": c.principal_id, "note": b.note});
    t.records
        .change(DRAFTS, "endpoint_policy_drafted", journaled, &now, |items| {
            let draft = map(items, "drafts")
                .entry(name.clone())
                .or_insert_with(|| json!({"versions": []}));
            let versions = draft["versions"]
                .as_array_mut()
                .ok_or(RecordError::Conflict("corrupt draft"))?;
            if b.expected_version.is_some_and(|v| v != versions.len()) {
                return Err(RecordError::Conflict(
                    "This draft has changed. Download your edits and reopen the latest version, or use another name.",
                ));
            }
            if versions
                .last()
                .is_some_and(|v| v["policy_digest"] == json!(digest) && v["text"] == json!(b.text))
            {
                return Err(RecordError::Conflict("this text is already the draft's latest version"));
            }
            saved = versions.len() + 1;
            versions.push(
                json!({"version": saved, "text": b.text, "policy_digest": digest, "policy_id": policy.id,
                "by": c.principal_id, "at": now, "note": b.note}),
            );
            Ok(())
        })
        .await?;
    ok(json!({"name": name, "version": saved, "policy_digest": digest,
        "sign": format!("ctx endpoint policy sign <file> --issuer <issuer> --kid <kid> --seed-env <VAR>  # expect policy_digest {digest}")}))
}

async fn drafts<S: DocumentStore, L: AppendLog>(State(t): State<Shared<S, L>>, headers: HeaderMap) -> ApiResult {
    caller(&t, &headers, "viewer")?;
    let items = t.records.load(DRAFTS).await?;
    let releases = registry_items(&t).await?["releases"].clone();
    let mut out: Vec<Value> = items["drafts"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(name, d)| {
            let mut versions = d["versions"].as_array().cloned().unwrap_or_default();
            for v in &mut versions {
                // Which signed releases carry exactly this policy.
                let signed: Vec<&String> = releases
                    .as_object()
                    .into_iter()
                    .flatten()
                    .filter(|(_, r)| r["bundle"]["policy_digest"] == v["policy_digest"])
                    .map(|(digest, _)| digest)
                    .collect();
                v["signed_as"] = json!(signed);
            }
            versions.reverse();
            json!({"name": name, "latest": versions.first(), "versions": versions})
        })
        .collect();
    out.sort_by(|a, b| b["latest"]["at"].as_str().cmp(&a["latest"]["at"].as_str()));
    ok(json!({"drafts": out}))
}

/// The release a signed bundle becomes, and the draft version it was signed from.
fn release(bundle: &Bundle, digest: &str, by: &str, at: &str) -> Value {
    json!({"bundle": bundle, "digest": digest, "uploaded_by": by, "uploaded_at": at, "publications": []})
}

/// Verifies a bundle for assignment: signed by a configured key and not expired.
pub(crate) fn admit<S, L>(t: &crate::Tower<S, L>, bundle: &Bundle) -> Result<String, ApiError> {
    let keys = &t.config.endpoints.policy_keys;
    if keys.is_empty() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "no_policy_keys",
            "Configure [endpoints] policy_keys: Tower assigns only bundles signed by them.",
        ));
    }
    bundle.verify(keys).map_err(ApiError::bad)?;
    if bundle.valid_until <= unix_now() {
        return Err(ApiError::bad("the bundle's valid_until has passed; sign a new one"));
    }
    Ok(bundle.signing_digest())
}

/// Records `bundle` as a release inside a registry change, if it is new.
pub(crate) fn remember(items: &mut Value, bundle: &Bundle, digest: &str, by: &str, at: &str) {
    map(items, "releases")
        .entry(digest.to_owned())
        .or_insert_with(|| release(bundle, digest, by, at));
}

/// Adds a publication to a release's history inside a registry change.
pub(crate) fn published(items: &mut Value, digest: &str, by: &str, at: &str, target: &Value, note: &str) {
    if let Some(list) = map(items, "releases")
        .get_mut(digest)
        .and_then(|r| r["publications"].as_array_mut())
    {
        list.push(json!({"at": at, "by": by, "target": target, "note": note}));
    }
}

async fn upload<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    bytes: Bytes,
) -> ApiResult {
    let c = caller(&t, &headers, "operator")?;
    let bundle: Bundle = body(&bytes)?;
    let digest = admit(&t, &bundle)?;
    let now = wall_clock();
    let journaled = json!({"digest": digest, "policy_id": bundle.policy.id, "policy_digest": bundle.policy_digest,
        "issuer": bundle.issuer, "kid": bundle.kid, "valid_until": bundle.valid_until, "by": c.principal_id});
    t.records
        .change(COLLECTION, "endpoint_policy_signed", journaled, &now, |items| {
            if items["releases"][&digest].is_object() {
                return Err(RecordError::Conflict("this bundle is already uploaded"));
            }
            remember(items, &bundle, &digest, &c.principal_id, &now);
            Ok(())
        })
        .await?;
    ok(json!({"digest": digest, "policy_digest": bundle.policy_digest, "state": "signed"}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublishBody {
    /// Devices to assign the release to; absent, it becomes the fleet's policy.
    #[serde(default)]
    devices: Option<Vec<String>>,
    note: String,
}

/// Devices to assign a release to: at most [`MAX_TARGETS`], each enrolled and live.
async fn check_devices<S: DocumentStore, L: AppendLog>(t: &crate::Tower<S, L>, ids: &[String]) -> Result<(), ApiError> {
    if ids.is_empty() || ids.len() > MAX_TARGETS {
        return Err(ApiError::bad(format!(
            "devices: list 1–{MAX_TARGETS}, or leave it out for the fleet"
        )));
    }
    for id in ids {
        match super::device_rows::get(t, id).await?.filter(Value::is_object) {
            None => return Err(ApiError::bad(format!("no device {id}"))),
            Some(d) if d["revoked"].is_object() => return Err(ApiError::bad(format!("{id} is revoked"))),
            Some(_) => {}
        }
    }
    Ok(())
}

/// Devices one publication may name.
const MAX_TARGETS: usize = 1_000;

async fn publish<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    Path(digest): Path<String>,
    bytes: Bytes,
) -> ApiResult {
    let c = caller(&t, &headers, "operator")?;
    let b: PublishBody = body(&bytes)?;
    super::endpoint_rollouts::direct_allowed(&t.config.endpoints)?;
    if b.note.trim().len() < 5 {
        return Err(ApiError::bad("a note (at least 5 characters) saying why is required"));
    }
    let items = registry_items(&t).await?;
    let stored = &items["releases"][&digest];
    if !stored.is_object() {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "No release with this digest.",
        ));
    }
    let bundle: Bundle = serde_json::from_value(stored["bundle"].clone()).map_err(|e| ApiError::bad(e.to_string()))?;
    admit(&t, &bundle)?;
    if let Some(ids) = &b.devices {
        check_devices(&t, ids).await?;
    }
    let now = wall_clock();
    let target = b.devices.clone().map_or_else(|| json!("fleet"), |d| json!(d));
    let journaled = json!({"digest": digest, "policy_id": bundle.policy.id, "target": target, "note": b.note, "by": c.principal_id});
    t.records
        .change(COLLECTION, "endpoint_policy_published", journaled, &now, |items| {
            super::endpoint_rollouts::idle(items)?;
            match &b.devices {
                None => {
                    object(items).insert(
                        "policy".into(),
                        json!({"bundle": bundle, "digest": digest, "assigned_by": c.principal_id, "assigned_at": now}),
                    );
                }
                Some(ids) => {
                    let own = map(items, "device_policies");
                    for id in ids {
                        own.insert(id.clone(), json!(digest));
                    }
                }
            }
            published(items, &digest, &c.principal_id, &now, &target, &b.note);
            Ok(())
        })
        .await?;
    ok(json!({"published": true, "digest": digest, "target": target}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FollowBody {
    devices: Vec<String>,
    note: String,
}

async fn follow_fleet<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    bytes: Bytes,
) -> ApiResult {
    let c = caller(&t, &headers, "operator")?;
    let b: FollowBody = body(&bytes)?;
    super::endpoint_rollouts::direct_allowed(&t.config.endpoints)?;
    if b.note.trim().len() < 5 {
        return Err(ApiError::bad("a note (at least 5 characters) saying why is required"));
    }
    let now = wall_clock();
    let journaled = json!({"devices": b.devices, "note": b.note, "by": c.principal_id});
    t.records
        .change(COLLECTION, "endpoint_policy_follows_fleet", journaled, &now, |items| {
            super::endpoint_rollouts::idle(items)?;
            let own = map(items, "device_policies");
            let before = own.len();
            for id in &b.devices {
                own.remove(id);
            }
            if own.len() == before {
                return Err(RecordError::Conflict("none of these devices has a policy of its own"));
            }
            Ok(())
        })
        .await?;
    ok(json!({"following_fleet": b.devices}))
}

async fn releases<S: DocumentStore, L: AppendLog>(State(t): State<Shared<S, L>>, headers: HeaderMap) -> ApiResult {
    caller(&t, &headers, "viewer")?;
    let items = registry(&t).await?;
    let now = unix_now();
    // What each live device is assigned and what it last applied.
    let mut targets: std::collections::BTreeMap<String, (u64, u64)> = std::collections::BTreeMap::new();
    for (id, d) in items["devices"].as_object().into_iter().flatten() {
        if d["revoked"].is_object() {
            continue;
        }
        let Some((digest, _)) = assigned_for(&items, id) else {
            continue;
        };
        let latest = t.records.status(&format!("endpoint/{id}")).await?.map(|(_, b)| b);
        let applied = latest
            .as_ref()
            .and_then(|l| l["report"]["policy"]["bundle_digest"].as_str().map(str::to_owned));
        let entry = targets.entry(digest.clone()).or_default();
        entry.1 += 1;
        if applied.as_deref() == Some(digest.as_str()) {
            entry.0 += 1;
        }
    }
    let fleet = items["policy"]["digest"].as_str();
    let mut out: Vec<Value> = items["releases"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(digest, r)| {
            let (acknowledged, assigned) = targets.get(digest).copied().unwrap_or_default();
            let own = items["device_policies"].as_object().map_or(0, |m| m.values().filter(|v| v.as_str() == Some(digest)).count());
            let state = if Some(digest.as_str()) == fleet {
                "published"
            } else if own > 0 {
                "published_to_devices"
            } else if r["publications"].as_array().is_some_and(|p| !p.is_empty()) {
                "superseded"
            } else {
                "signed"
            };
            let b = &r["bundle"];
            json!({"digest": digest, "state": state, "policy_id": b["policy"]["id"], "policy_digest": b["policy_digest"],
                "mode": b["policy"]["mode"], "issuer": b["issuer"], "kid": b["kid"], "issued_at": b["issued_at"],
                "valid_until": b["valid_until"], "expired": b["valid_until"].as_u64().is_some_and(|v| v <= now),
                "suspended": b["suspended"], "uploaded_by": r["uploaded_by"], "uploaded_at": r["uploaded_at"],
                "publications": r["publications"], "fleet": Some(digest.as_str()) == fleet, "devices": own,
                "assigned": assigned, "acknowledged": acknowledged})
        })
        .collect();
    out.sort_by(|a, b| b["uploaded_at"].as_str().cmp(&a["uploaded_at"].as_str()));
    ok(
        json!({"releases": out, "fleet": fleet, "require_rollout":t.config.endpoints.require_rollout,
        "open_rollout":items["open_rollout"]}),
    )
}
