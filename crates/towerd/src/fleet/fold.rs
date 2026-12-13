//! Project verified events into the bounded fleet model.
use super::{AuditEntry, Fleet, MAX_BREAK_GLASS, Open, Revoked, Value, hour_index, json, s, strs};

fn release_refusal(source: &str, entry: &AuditEntry) -> Value {
    let p = &entry.payload;
    let suites: Vec<_> = p["gate"]["suites"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|row| row["status"] != "passed")
        .take(3)
        .map(|row| {
            json!({"suite_id":s(&row["suite_id"]),"status":s(&row["status"]),
            "audit_sequence":row["audit_sequence"].as_u64(),"expires_at":s(&row["expires_at"]),
            "verified_kid":s(&row["verified_kid"]),"completed_at":s(&row["completed_at"]),
            "statement_sha256":s(&row["statement_sha256"])})
        })
        .collect();
    let workload = &p["gate"]["workload"];
    let verified = s(&workload["verified_kid"]).map(|kid| {
        json!({
            "verified_kid":kid,"measured_at":s(&workload["measured_at"]),
            "expires_at":s(&workload["expires_at"]),"statement_sha256":s(&workload["statement_sha256"])
        })
    });
    json!({"source":source,"sequence":entry.sequence,"at":entry.emitted_at,"workload":verified,
        "agent_id":s(&p["agent_id"]),"version":s(&p["release"]["version"]),
        "sha256":s(&p["release"]["sha256"]),"phase":s(&p["phase"]).unwrap_or("admission"),
        "reason":s(&p["reason_codes"][0]),"run_id":s(&p["run_id"]),"evaluated_run_id":s(&p["evaluated_run_id"]),
        "missing":p["missing_suites"].as_array().map_or(0,Vec::len),"suites":suites})
}

impl Fleet {
    /// Folds one verified entry from `source` into the model.
    pub fn apply(&mut self, source: &str, entry: &AuditEntry) {
        self.revision += 1;
        let p = &entry.payload;
        let at = entry.emitted_at.as_str();
        {
            let state = self.source(source);
            state.tenant_id.get_or_insert_with(|| entry.tenant_id.clone());
            state.verified_to = entry.sequence;
            state.head = state.head.max(entry.sequence);
            if entry.kind == "release_evaluation_refusal" {
                state.release_refusals.push_front(release_refusal(source, entry));
                state.release_refusals.truncate(crate::dashboard::TOP);
            }
            super::recoveries::observe(&mut state.recoveries, entry);
            if entry.kind == "workload_renewed" {
                state.workload_renewals.push_front(json!({
                    "source":source,"sequence":entry.sequence,"at":entry.emitted_at,"run_id":s(&p["run_id"]),
                    "agent_id":s(&p["agent_id"]),"revision":p["current"]["revision"].as_u64(),
                    "certificate_rotated":p["certificate_rotated"].as_bool(),
                    "verified_kid":s(&p["verified_kid"]),"expires_at":s(&p["expires_at"]),
                    "authorization_sequence":p["authorization_sequence"].as_u64()
                }));
                state.workload_renewals.truncate(crate::dashboard::TOP);
            }
            *state.event_counts.entry(entry.kind.clone()).or_default() += 1;
        }
        let run_id = s(&p["run_id"]).map(str::to_owned);
        let agent = run_id.as_deref().and_then(|r| self.agent_of(source, r));
        if run_id.is_some() && agent.is_none() && entry.kind != "run_admitted" {
            self.source(source).unattributed += 1;
        }
        if let (Some(r), Some(_)) = (&run_id, &agent)
            && let Some(run) = self.runs.get_mut(&(source.to_owned(), r.clone()))
        {
            at.clone_into(&mut run.last_at);
            if let Some(measurement) = &mut run.measurement {
                measurement.observe(&entry.kind, p);
            }
        }
        if let Some(a) = agent.as_deref().and_then(|k| self.agents.get_mut(k)) {
            at.clone_into(&mut a.last_seen);
        }

        match entry.kind.as_str() {
            "run_admitted" => self.admitted(source, entry),
            "run_lifecycle" => {
                let status = s(&p["status"]).unwrap_or("unknown").to_owned();
                if let (Some(r), Some(k)) = (&run_id, &agent) {
                    if let Some(run) = self.runs.get_mut(&(source.to_owned(), r.clone())) {
                        run.status.clone_from(&status);
                    }
                    if let Some(a) = self.agent(k) {
                        if matches!(status.as_str(), "completed" | "failed" | "cancelled" | "expired") {
                            *a.runs_by_status.entry(status.clone()).or_default() += 1;
                        }
                        if status == "failed" || status == "expired" {
                            a.hour(at).failed_runs += 1;
                        }
                    }
                }
            }
            "delegation_admitted" => {
                let parent = s(&p["parent_run_id"]).and_then(|r| self.agent_of(source, r));
                let child = s(&p["child_run_id"]).and_then(|r| self.agent_of(source, r));
                if let Some(parent) = parent
                    && let Some(a) = self.agent(&parent)
                {
                    a.child_runs += 1;
                    if let Some(child) = child {
                        a.delegates_to.insert(child);
                    }
                }
            }
            "checkpoint_saved" => {
                if let Some(a) = agent.as_deref().and_then(|k| self.agents.get_mut(k)) {
                    a.checkpoints += 1;
                }
            }
            "authorization_decision" => {
                let verdict = s(&p["verdict"]).unwrap_or("error");
                let approved = verdict == "allow" && p["approval_refs"].as_array().is_some_and(|a| !a.is_empty());
                let reasons = strs(&p["reason_codes"]);
                if let Some(k) = &agent
                    && let Some(a) = self.agents.get_mut(k)
                {
                    match verdict {
                        "allow" if approved => {
                            a.approvals_redeemed += 1;
                            a.hour(at).approvals += 1;
                        }
                        "allow" => {}
                        "require_approval" => a.approvals_required += 1,
                        "escalate" => a.escalations += 1,
                        _ => {
                            for r in if reasons.is_empty() {
                                vec![format!("policy_{verdict}")]
                            } else {
                                reasons.clone()
                            } {
                                *a.refusals.entry(r).or_default() += 1;
                            }
                            a.hour(at).refused += 1;
                        }
                    }
                }
                if !matches!(verdict, "allow" | "require_approval" | "escalate")
                    && let Some(r) = &run_id
                    && let Some(run) = self.runs.get_mut(&(source.to_owned(), r.clone()))
                {
                    run.refused += 1;
                    run.refusal_reasons.extend(reasons);
                }
            }
            "operation_claim" => {
                let capability = s(&p["capability_id"]).unwrap_or("?").to_owned();
                if let (Some(r), Some(k)) = (&run_id, &agent) {
                    if let Some(a) = self.agents.get_mut(k) {
                        a.seen.saw("capability", &capability, at);
                        a.capabilities.entry(capability.clone()).or_default().attempted += 1;
                        a.hour(at).effects += 1;
                    }
                    if let Some(run) = self.runs.get_mut(&(source.to_owned(), r.clone())) {
                        run.effects += 1;
                        run.capabilities.insert(capability.clone());
                    }
                    if let Some(attempt) = s(&p["attempt_id"]) {
                        let key = (source.to_owned(), attempt.to_owned());
                        let open = Open {
                            run: r.clone(),
                            operation: s(&p["operation_id"]).unwrap_or_default().to_owned(),
                            capability,
                        };
                        if self.attempts.insert(key.clone(), open).is_none() {
                            self.attempt_order.push_back(key);
                        }
                        // The oldest attempts go first: their observations have
                        // almost always arrived already.
                        while self.attempts.len() > self.max_attempts {
                            if let Some(oldest) = self.attempt_order.pop_front() {
                                self.attempts.remove(&oldest);
                            }
                        }
                    }
                }
            }
            "effect_observation" => self.observed(source, entry),
            "effect_reconciliation" => {
                let Some(open) =
                    s(&p["attempt_id"]).and_then(|a| self.attempts.get(&(source.to_owned(), a.to_owned())))
                else {
                    return;
                };
                let key = format!("{source}|{}|{}", open.run, open.operation);
                if let Some(k) = self.agent_of(source, &open.run.clone())
                    && let Some(a) = self.agents.get_mut(&k)
                {
                    a.resolve(&key);
                }
            }
            "release_evaluation_refusal"
            | "revocation_refusal"
            | "boundary_refusal"
            | "repeated_effect_refusal"
            | "loop_detected"
            | "loop_guard_saturated" => {
                let reasons = if entry.kind.starts_with("loop") {
                    vec![entry.kind.clone()]
                } else {
                    strs(&p["reason_codes"])
                };
                let capability = s(&p["capability_id"]).map(str::to_owned);
                if let Some(k) = &agent
                    && let Some(a) = self.agents.get_mut(k)
                {
                    for r in &reasons {
                        *a.refusals.entry(r.clone()).or_default() += 1;
                    }
                    if entry.kind.starts_with("loop") {
                        a.loops += 1;
                    }
                    if entry.kind == "repeated_effect_refusal" {
                        a.repeated_effects += 1;
                    }
                    if let Some(c) = &capability {
                        a.seen.saw("capability", c, at);
                        a.capabilities.entry(c.clone()).or_default().refused += 1;
                    }
                    let h = a.hour(at);
                    h.refused += 1;
                    h.guard_hits += 1;
                }
                if let Some(r) = &run_id
                    && let Some(run) = self.runs.get_mut(&(source.to_owned(), r.clone()))
                {
                    run.refused += 1;
                    run.refusal_reasons.extend(reasons);
                }
            }
            "data_flow_decision" if p["allowed"] == false => {
                if let Some(k) = &agent
                    && let Some(a) = self.agents.get_mut(k)
                {
                    for r in strs(&p["reason_codes"]) {
                        *a.refusals.entry(r).or_default() += 1;
                    }
                    a.hour(at).refused += 1;
                }
            }
            "output_schema_violation" => {
                if let Some(a) = agent.as_deref().and_then(|k| self.agents.get_mut(k)) {
                    a.output_schema_violations += 1;
                }
            }
            "memory_lifecycle" => {
                if let Some(a) = agent.as_deref().and_then(|k| self.agents.get_mut(k)) {
                    a.memory_operations += 1;
                }
            }
            "escalation_opened" => {
                crate::escalated::note(self, source, entry);
                if let Some(a) = agent.as_deref().and_then(|k| self.agents.get_mut(k)) {
                    a.escalations += 1;
                    if let Some(c) = s(&p["capability_id"]) {
                        a.capabilities.entry(c.to_owned()).or_default().escalated += 1;
                    }
                }
            }
            "decision_record" => {
                let run = s(&p["trace_id"]).and_then(|t| self.traces.get(&(source.to_owned(), t.to_owned())).cloned());
                if let Some(r) = run {
                    if let Some(k) = self.agent_of(source, &r)
                        && let Some(a) = self.agents.get_mut(&k)
                    {
                        a.decisions += 1;
                    }
                    if let Some(summary) = self.runs.get_mut(&(source.to_owned(), r)) {
                        summary.decisions += 1;
                    }
                }
            }
            "run_score" => {
                if let Some(a) = agent.as_deref().and_then(|k| self.agents.get_mut(k)) {
                    a.scores += 1;
                    let card = &p["scorecard"];
                    if card["policy"].as_f64().is_some_and(|v| v < 1.0)
                        || card["safety"].as_f64().is_some_and(|v| v < 0.9)
                    {
                        a.low_scores += 1;
                    }
                }
            }
            "revocation" | "revocation_restored" => {
                let target = format!("{}:{}", s(&p["kind"]).unwrap_or("?"), s(&p["target"]).unwrap_or("?"));
                let reason = s(&p["reason"]).unwrap_or_default().to_owned();
                let restored = entry.kind == "revocation_restored";
                {
                    let state = self.source(source);
                    if restored {
                        state.revoked.remove(&target);
                        state.revocations.remove(&target);
                    } else {
                        state.revoked.insert(target.clone(), reason.clone());
                        state.revocations.insert(
                            target.clone(),
                            Revoked {
                                kind: s(&p["kind"]).unwrap_or("?").to_owned(),
                                target: s(&p["target"]).unwrap_or("?").to_owned(),
                                reason: reason.clone(),
                                by: s(&p["operator"]).map(str::to_owned),
                                at: at.to_owned(),
                                sequence: entry.sequence,
                            },
                        );
                    }
                }
                let verb = if restored { "Restored" } else { "Revoked" };
                self.change(source, entry, format!("{verb} {target}: {reason}"), s(&p["operator"]));
            }
            "break_glass_opened" => {
                let state = self.source(source);
                if state.break_glass.len() >= MAX_BREAK_GLASS {
                    state.break_glass.remove(0);
                }
                let mut grant = p.clone();
                grant["sequence"] = json!(entry.sequence);
                grant["calls"] = json!(0);
                state.break_glass.push(grant);
                self.change(
                    source,
                    entry,
                    format!("Break-glass opened: {}", s(&p["justification"]).unwrap_or("?")),
                    s(&p["opened_by"]),
                );
            }
            "break_glass_used" => {
                let state = self.source(source);
                if let Some(g) = state.break_glass.iter_mut().find(|g| g["grant_id"] == p["grant_id"]) {
                    g["calls"] = json!(g["calls"].as_u64().unwrap_or(0) + 1);
                }
            }
            "break_glass_closed" => {
                let state = self.source(source);
                if let Some(g) = state.break_glass.iter_mut().find(|g| g["grant_id"] == p["grant_id"]) {
                    g["closed_at"] = json!(at);
                }
            }
            "conformance_assessed" => {
                let state = self.source(source);
                if state.conformance.len() >= 256 {
                    state.conformance.remove(0);
                }
                state
                    .conformance
                    .push(json!({"workflow_id": p["workflow_id"], "outcome": p["outcome"],
                    "at": at, "sequence": entry.sequence}));
                self.change(
                    source,
                    entry,
                    format!(
                        "Conformance {} for {}",
                        s(&p["outcome"]).unwrap_or("?"),
                        s(&p["workflow_id"]).unwrap_or("?")
                    ),
                    None,
                );
            }
            "rollout_set" => self.change(
                source,
                entry,
                format!(
                    "Rollout {} → {} at {}%",
                    s(&p["baseline"]).unwrap_or("?"),
                    s(&p["candidate"]).unwrap_or("?"),
                    p["percent"]
                ),
                s(&p["by"]),
            ),
            "rollout_cleared" => self.change(
                source,
                entry,
                format!("Rollout of {} cleared", s(&p["baseline"]).unwrap_or("?")),
                s(&p["by"]),
            ),
            "config_proposed" => self.change(
                source,
                entry,
                format!("Configuration change proposed: {}", s(&p["summary"]).unwrap_or("")),
                s(&p["by"]),
            ),
            "config_reviewed" => self.change(
                source,
                entry,
                format!("Configuration change {}", s(&p["decision"]).unwrap_or("?")),
                s(&p["by"]),
            ),
            "signing_key_rotated" => self.change(
                source,
                entry,
                format!(
                    "Audit signing key rotated {} → {}",
                    s(&p["from_kid"]).unwrap_or("?"),
                    s(&p["to_kid"]).unwrap_or("?")
                ),
                None,
            ),
            "feedback_filed" => self.change(
                source,
                entry,
                format!(
                    "Feedback ({}) on {}",
                    s(&p["kind"]).unwrap_or("?"),
                    s(&p["target_surface"]).unwrap_or("?")
                ),
                s(&p["reporter"]),
            ),
            kind if crate::approvals::is_approval(kind) => self.approvals.apply(entry),
            kind if crate::spend::is_usage(kind) => {
                if let Some(k) = &agent {
                    self.spend.entry(k.clone()).or_default().apply(entry);
                }
            }
            _ => {}
        }
        let now = hour_index(at);
        if self.revision.is_multiple_of(4096) {
            self.prune_hours(now);
        }
    }
}
