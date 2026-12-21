//! Enrollment tokens as rollout profiles: who a token is for, how many devices it
//! may enroll and has enrolled, the release its devices get, an installer, and
//! revocation.
//!
//! | Route | Role | Purpose |
//! |---|---|---|
//! | `POST /api/endpoints/enrollments` | operator | issue a token (shown once) with an installer script |
//! | `GET /api/endpoints/enrollments` | viewer | every token, newest first, with its state and the devices it enrolled |
//! | `POST /api/endpoints/enrollments/{id}/revoke` | operator | stop a token enrolling more devices |
//!
//! Tower keeps only the token's hash, so the installer, which carries the token, is
//! answered once, at issue. A token with a `release` assigns that release to each
//! device it enrolls, ahead of the fleet's policy (see `endpoint_policies`).

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use contextos_endpoint::fleet;
use contextos_store::{AppendLog, DocumentStore};
use serde::Deserialize;
use serde_json::{Value, json};

use super::endpoints::{COLLECTION, enrollments, registry, registry_items, token_digest, unix_now};
use crate::api::{ApiError, ApiResult, Shared, body, caller, ok};
use crate::collector::wall_clock;
use crate::records::{RecordError, new_id};

/// How long an enrollment token is valid by default, and at most.
const TOKEN_HOURS: u64 = 24;
const TOKEN_HOURS_MAX: u64 = 24 * 30;
/// Devices one token may enroll, at most.
const TOKEN_USES_MAX: u64 = 1000;
/// The agents an installer can set up, as `ctx endpoint install` names them.
const AGENTS: [&str; 3] = ["claude-code", "codex", "cursor"];

pub fn routes<S, L>() -> Router<Shared<S, L>>
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    Router::new()
        .route("/api/endpoints/enrollments", get(list::<S, L>).post(issue::<S, L>))
        .route("/api/endpoints/enrollments/{id}/revoke", post(revoke::<S, L>))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IssueBody {
    /// Who or what the token is for, e.g. a team or an MDM rollout.
    note: String,
    #[serde(default)]
    hours: Option<u64>,
    #[serde(default)]
    uses: Option<u64>,
    /// A release (by digest) each enrolled device gets ahead of the fleet's policy.
    #[serde(default)]
    release: Option<String>,
    /// Agents the installer hooks; default `claude-code`.
    #[serde(default)]
    agents: Option<Vec<String>>,
    /// Tower's address as devices reach it, written into the installer.
    #[serde(default)]
    tower_url: Option<String>,
}

/// Quotes `s` for a POSIX shell.
fn sh(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// A shell script that enrolls this machine, hooks the agents and sends a first report.
fn installer(note: &str, token: &str, tower: &str, agents: &[String], expires_at: &str) -> String {
    let mut lines = vec![
        "#!/bin/sh".to_owned(),
        format!("# ContextOS coding-agent enrollment: {}", note.replace('\n', " ")),
        format!("# The token below enrolls devices until {expires_at}; treat this script as a secret."),
        "set -eu".to_owned(),
        "command -v ctx >/dev/null 2>&1 || { echo 'Install the ctx CLI first.' >&2; exit 1; }".to_owned(),
        format!(
            "CONTEXTOS_ENROLLMENT_TOKEN={} ctx endpoint enroll --tower {}",
            sh(token),
            sh(tower)
        ),
    ];
    lines.extend(agents.iter().map(|a| format!("ctx endpoint install {a}")));
    lines.push("ctx endpoint report".to_owned());
    lines.join("\n") + "\n"
}

fn check_url(url: &str) -> Result<(), ApiError> {
    let local = url.starts_with("http://127.0.0.1") || url.starts_with("http://localhost");
    if !(url.starts_with("https://") || local) || url.len() > 512 || url.chars().any(char::is_whitespace) {
        return Err(ApiError::bad("tower_url must be https (or http on localhost)"));
    }
    Ok(())
}

async fn issue<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    bytes: Bytes,
) -> ApiResult {
    let c = caller(&t, &headers, "operator")?;
    let b: IssueBody = body(&bytes)?;
    if b.note.trim().len() < 3 {
        return Err(ApiError::bad(
            "a note (at least 3 characters) says who the token is for",
        ));
    }
    let hours = b.hours.unwrap_or(TOKEN_HOURS);
    let uses = b.uses.unwrap_or(1);
    if !(1..=TOKEN_HOURS_MAX).contains(&hours) || !(1..=TOKEN_USES_MAX).contains(&uses) {
        return Err(ApiError::bad(format!(
            "hours must be 1–{TOKEN_HOURS_MAX} and uses 1–{TOKEN_USES_MAX}"
        )));
    }
    let agents = b.agents.clone().unwrap_or_else(|| vec!["claude-code".into()]);
    if let Some(a) = agents.iter().find(|a| !AGENTS.contains(&a.as_str())) {
        return Err(ApiError::bad(format!(
            "unknown agent {a}; one of {}",
            AGENTS.join(", ")
        )));
    }
    let tower = b
        .tower_url
        .clone()
        .unwrap_or_else(|| "https://tower.example.internal".into());
    check_url(&tower)?;
    if let Some(digest) = &b.release {
        super::endpoint_rollouts::direct_allowed(&t.config.endpoints)?;
        let items = registry_items(&t).await?;
        let r = &items["releases"][digest];
        if !r.is_object() {
            return Err(ApiError::bad(format!("no release {digest}")));
        }
        if r["bundle"]["valid_until"].as_u64().is_none_or(|v| v <= unix_now()) {
            return Err(ApiError::bad("that release has expired"));
        }
    }
    let random = fleet::random().map_err(|e| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "unavailable", e))?;
    let token = format!("cxe_{}", hex::encode(random));
    let id = new_id();
    let now = wall_clock();
    let expires_secs = unix_now() + hours * 3600;
    let expires_at = contextos_contract::validation::format_unix_micros(
        i64::try_from(expires_secs)
            .unwrap_or(i64::MAX)
            .saturating_mul(1_000_000),
    );
    let record = json!({"token_sha256": token_digest(&token), "note": b.note, "issued_by": c.principal_id,
        "issued_at": now, "expires_at": expires_at, "expires_at_secs": expires_secs, "uses": uses, "uses_left": uses,
        "release": b.release, "agents": agents});
    let journaled = json!({"enrollment_id": id, "note": b.note, "by": c.principal_id, "expires_at": expires_at,
        "uses": uses, "release": b.release, "agents": agents});
    t.records
        .change(COLLECTION, "endpoint_enrollment_issued", journaled, &now, |items| {
            if b.release.is_some() {
                super::endpoint_rollouts::idle(items)?;
            }
            enrollments(items).insert(id.clone(), record.clone());
            Ok(())
        })
        .await?;
    let script = installer(&b.note, &token, &tower, &agents, &expires_at);
    Ok((
        StatusCode::CREATED,
        axum::Json(json!({"id": id, "token": token, "expires_at": expires_at, "uses": uses, "installer": script})),
    )
        .into_response())
}

/// A token's state, in the order a person would ask.
fn state(e: &Value, now: u64) -> &'static str {
    if e["revoked"].is_object() {
        "revoked"
    } else if e["uses_left"].as_u64() == Some(0) {
        "used"
    } else if e["expires_at_secs"].as_u64().is_none_or(|x| x <= now) {
        "expired"
    } else {
        "open"
    }
}

async fn list<S: DocumentStore, L: AppendLog>(State(t): State<Shared<S, L>>, headers: HeaderMap) -> ApiResult {
    caller(&t, &headers, "viewer")?;
    let items = registry(&t).await?;
    let now = unix_now();
    let mut out: Vec<Value> = items["enrollments"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(id, e)| {
            let enrolled: Vec<&Value> = items["devices"]
                .as_object()
                .into_iter()
                .flatten()
                .filter(|(_, d)| d["enrollment_id"].as_str() == Some(id))
                .map(|(_, d)| d)
                .collect();
            let revoked_devices = enrolled.iter().filter(|d| d["revoked"].is_object()).count();
            // Tokens issued before `uses` was kept: what is left plus what enrolled.
            let uses = e["uses"]
                .as_u64()
                .unwrap_or(e["uses_left"].as_u64().unwrap_or(0) + enrolled.len() as u64);
            json!({"id": id, "note": e["note"], "state": state(e, now), "issued_by": e["issued_by"],
                "issued_at": e["issued_at"], "expires_at": e["expires_at"], "uses": uses, "uses_left": e["uses_left"],
                "enrolled": enrolled.len(), "revoked_devices": revoked_devices, "release": e["release"],
                "agents": e["agents"], "revoked": e["revoked"]})
        })
        .collect();
    out.sort_by(|a, b| b["issued_at"].as_str().cmp(&a["issued_at"].as_str()));
    ok(json!({"enrollments": out}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeBody {
    reason: String,
}

async fn revoke<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    bytes: Bytes,
) -> ApiResult {
    let c = caller(&t, &headers, "operator")?;
    let b: RevokeBody = body(&bytes)?;
    if b.reason.trim().len() < 5 {
        return Err(ApiError::bad("a reason (at least 5 characters) is required"));
    }
    let now = wall_clock();
    let journaled = json!({"enrollment_id": id, "reason": b.reason, "by": c.principal_id});
    t.records
        .change(COLLECTION, "endpoint_enrollment_revoked", journaled, &now, |items| {
            let e = enrollments(items).get_mut(&id).ok_or(RecordError::NotFound)?;
            if e["revoked"].is_object() {
                return Err(RecordError::Conflict("the token is already revoked"));
            }
            e["revoked"] = json!({"at": now, "by": c.principal_id, "reason": b.reason});
            Ok(())
        })
        .await?;
    ok(json!({"revoked": id}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_installer_quotes_what_it_is_given() {
        let s = installer(
            "team's laptops",
            "cxe_ab",
            "https://tower.example",
            &["claude-code".into(), "codex".into()],
            "2026-12-15",
        );
        assert!(s.starts_with("#!/bin/sh\n"));
        assert!(s.contains("CONTEXTOS_ENROLLMENT_TOKEN='cxe_ab' ctx endpoint enroll --tower 'https://tower.example'"));
        assert!(s.contains("ctx endpoint install codex\nctx endpoint report\n"));
        assert_eq!(sh("it's"), r"'it'\''s'");
        assert!(check_url("https://tower.example").is_ok());
        assert!(check_url("http://tower.example").is_err());
        assert!(check_url("https://a b").is_err());
    }

    #[test]
    fn a_token_is_revoked_used_expired_or_open() {
        assert_eq!(
            state(&json!({"revoked": {}, "uses_left": 1, "expires_at_secs": 10}), 5),
            "revoked"
        );
        assert_eq!(state(&json!({"uses_left": 0, "expires_at_secs": 10}), 5), "used");
        assert_eq!(state(&json!({"uses_left": 1, "expires_at_secs": 10}), 50), "expired");
        assert_eq!(state(&json!({"uses_left": 1, "expires_at_secs": 10}), 5), "open");
    }
}
