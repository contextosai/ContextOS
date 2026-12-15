//! A personal next step for the Inbox. Reading it has no effect on a rollout.
//! The decision routes recheck authorization, scope, trust and evidence.

use contextos_store::{AppendLog, DocumentStore};
use serde_json::{Value, json};

use super::{Rollout, Stage, health, impact, read, registry, transition, unix_now};
use crate::api::{ApiError, Caller};
use crate::inbox::Filter;
use crate::records::RecordError;

impl Rollout {
    pub(super) fn independent(&self, principal: &str) -> bool {
        self.by != principal && self.plan.uploaded_by != principal
    }
}

pub(in crate::ops) async fn next<S: DocumentStore, L: AppendLog>(
    t: &crate::Tower<S, L>,
    person: &Caller,
    filter: &Filter,
) -> Result<Option<Value>, ApiError> {
    if filter.agent.is_some()
        || filter.source.is_some()
        || filter.team.is_some()
        || !(person.has("operator") || person.has("risk"))
    {
        return Ok(None);
    }
    let items = registry(t).await?;
    let open = items["open_rollout"].as_str();
    let Some(id) = open.or_else(|| items["policy"]["rollout_id"].as_str()) else {
        return Ok(None);
    };
    let r = read(&items, id)?;
    let last = r.history.last().ok_or(RecordError::Conflict("no rollout history"))?;
    let task = |action: &str, completed: u64, total: u64| {
        Some(json!({"id":id,"ticket":r.ticket,"by":r.by,"since":last["at"],
            "action":action,"completed":completed,"total":total}))
    };
    let operator = person.has("operator");
    if open.is_none() {
        if !operator {
            return Ok(None);
        }
        let counts = impact(&items);
        let applied = counts["applied"].as_u64().unwrap_or_default();
        let total = counts["eligible"].as_u64().unwrap_or_default();
        return Ok(if applied < total {
            task("verify", applied, total)
        } else {
            None
        });
    }
    let now = unix_now();
    let problem = transition::check_forward(&items, &r, &t.config.endpoints, now).is_err();
    let size = r.plan.pilot.len() as u64;
    if problem && operator {
        return Ok(task("investigate", 0, size));
    }
    if r.state == Stage::Pending && person.has("risk") && r.independent(&person.principal_id) {
        return Ok(task("review", 0, size));
    }
    if !operator || r.state == Stage::Pending {
        return Ok(None);
    }
    if r.state == Stage::Approved {
        return Ok(task("start", 0, size));
    }
    let gate = health::gate(&items, &r.plan, now);
    let failed = gate["devices"].as_array().into_iter().flatten().any(|d| {
        !matches!(
            d["reason"].as_str(),
            Some("ready" | "waiting" | "observing" | "awaiting_release")
        )
    });
    let action = if gate["ready"] == true {
        "promote"
    } else if failed {
        "investigate"
    } else {
        "observe"
    };
    Ok(task(action, gate["healthy"].as_u64().unwrap_or_default(), size))
}
