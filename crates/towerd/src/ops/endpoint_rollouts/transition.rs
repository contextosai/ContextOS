//! The state machine is shared by the read view and mutation path. All guard
//! checks that affect assignments are repeated on CAS retry, including freshness.

use crate::config::EndpointsConfig;
use crate::ops::endpoint_policies::{map, published};
use crate::ops::endpoints::unix_now;
use crate::records::RecordError as Error;
use serde_json::{Value, json};

use super::plan::{Kind, verified};
use super::{Rollout, Stage, health, idle};

pub(super) fn next(r: &Rollout, action: &str) -> Result<Stage, Error> {
    use Stage::{Approved, Cancelled, Pending, Pilot, Promoted, Rejected, RolledBack};
    match (r.state, action) {
        (Pending, "approve") => Ok(Approved),
        (Pending, "reject") => Ok(Rejected),
        (Pending | Approved, "cancel") => Ok(Cancelled),
        (Approved, "start") if r.plan.kind == Kind::Staged => Ok(Pilot),
        (Approved, "start") | (Pilot, "promote") => Ok(Promoted),
        (Pilot | Promoted, "rollback") => Ok(RolledBack),
        _ => Err(Error::Conflict(
            "this transition is not available in the current rollout state",
        )),
    }
}

pub(super) fn check_forward(items: &Value, r: &Rollout, cfg: &EndpointsConfig, now: u64) -> Result<(), Error> {
    let plan = &r.plan;
    if items["open_rollout"] != r.id || plan.fingerprint()? != r.plan_digest {
        return Err(Error::Conflict("rollout no longer active or plan changed"));
    }
    plan.check_settings(cfg)?;
    plan.check_scope(items, r.state == Stage::Pilot)?;
    verified(items, cfg, &plan.digest, now)?;
    Ok(())
}

pub(super) fn rollback_allowed(items: &Value, r: &Rollout, cfg: &EndpointsConfig, now: u64) -> Result<(), Error> {
    if r.plan.kind != Kind::Staged {
        return Err(Error::Conflict(
            "initial deployment or suspension requires a new rollout",
        ));
    }
    let previous = r.plan.previous.as_deref().ok_or(Error::Conflict("no prior release"))?;
    match r.state {
        // Withdrawing a pilot only removes its temporary assignments. The
        // existing fleet policy stays in force, even if it has gone stale.
        Stage::Pilot if items["open_rollout"] == r.id && items["policy"]["digest"] == previous => Ok(()),
        Stage::Promoted if items["policy"]["rollout_id"] == r.id && items["policy"]["digest"] == r.plan.digest => {
            idle(items)?;
            verified(items, cfg, previous, now)?;
            Ok(())
        }
        _ => Err(Error::Conflict("cannot undo a superseded rollout")),
    }
}

fn clear_pilot(items: &mut Value, r: &Rollout) -> Result<(), Error> {
    let own = map(items, "device_policies");
    for id in &r.plan.pilot {
        if own.get(id).and_then(Value::as_str) != Some(r.plan.digest.as_str()) {
            return Err(Error::Conflict("a pilot assignment changed"));
        }
        own.remove(id);
    }
    items["rollout_reports"] = Value::Null;
    items["pilot_started_at"] = Value::Null;
    Ok(())
}

pub(super) fn apply(
    items: &mut Value,
    cfg: &EndpointsConfig,
    r: &Rollout,
    next: Stage,
    by: &str,
    at: &str,
    note: &str,
) -> Result<(), Error> {
    let now = unix_now();
    match next {
        Stage::RolledBack => rollback_allowed(items, r, cfg, now)?,
        Stage::Rejected | Stage::Cancelled if items["open_rollout"] == r.id => {}
        _ => check_forward(items, r, cfg, now)?,
    }
    if r.state == Stage::Pilot {
        if next == Stage::Promoted {
            let live = health::gate(items, &r.plan, now);
            if live["ready"] != true || r.gate.as_ref() != Some(&live) {
                return Err(Error::Conflict(
                    "pilot evidence changed or not ready, check every device before promotion",
                ));
            }
        }
        clear_pilot(items, r)?;
    }
    let digest = &r.plan.digest;
    match next {
        Stage::Pilot => {
            let target = json!(r.plan.pilot);
            let own = map(items, "device_policies");
            for id in &r.plan.pilot {
                own.insert(id.clone(), json!(digest));
            }
            items["rollout_reports"] = json!({});
            items["pilot_started_at"] = json!(now);
            published(items, digest, by, at, &target, note);
        }
        // Withdrawing a pilot leaves the fleet default untouched.
        Stage::RolledBack if r.state == Stage::Pilot => {}
        Stage::Promoted | Stage::RolledBack => {
            let target = if next == Stage::Promoted {
                digest
            } else {
                r.plan.previous.as_ref().ok_or(Error::Conflict("no prior release"))?
            };
            items["policy"] = json!({"bundle":items["releases"][target]["bundle"],
                "digest":target,"assigned_by":by,"assigned_at":at,"rollout_id":r.id});
            published(items, target, by, at, &json!("fleet"), note);
        }
        _ => {}
    }
    if !matches!(next, Stage::Approved | Stage::Pilot) {
        items["open_rollout"] = Value::Null;
    }
    Ok(())
}
