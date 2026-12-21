//! Policy, identity, approval and data-flow checks before any claim.
use super::{
    ActionEffect, AppendLog, ApprovalNote, AuthorityFacts, Authorization, BoundCall, DispatchOutcome, DocKey, DocKind,
    DocumentStore, Gateway, GatewayError, Map, Pipeline, Value, break_glass, delegation, delegation_chain,
    evaluate_authorization, evaluate_data_flow, guard_policy, information_flow, intent_guard, json, loop_guard,
    operation_ledger_key, privilege, revocations, task_authorization, tool_call_check,
};

impl<S: DocumentStore + 'static, L: AppendLog + 'static> Gateway<S, L> {
    pub(super) async fn authorize_call<'a>(
        &self,
        mut p: Pipeline<'a>,
        bound: BoundCall<'a>,
        facts: AuthorityFacts,
    ) -> Result<DispatchOutcome, GatewayError> {
        let admission = p.admission;
        let envelope = p.envelope;
        let BoundCall {
            manifest,
            ref operation_id,
            ref action_digest,
            ref now,
            ref binding,
            ..
        } = bound;
        // Policy, constraint and approval facts are independent of each other (and of
        // the operation ledger read used by the duplicate fast path): fetch them at once.
        let operations_key = operation_ledger_key(admission, operation_id);
        let revocations_key = revocations::revocations_key(&admission.tenant_id);
        let global_revocations_key = revocations::global_key();
        let call_signature = loop_guard::signature(&manifest.capability_id, &binding["arguments"]);
        let loop_key = loop_guard::key(admission);
        let flow_key = information_flow::key(&admission.tenant_id, &admission.run_id);
        let (
            policy_outcomes,
            constraint_observations,
            approval_material,
            existing_ledger,
            boundary,
            (revoked, global_revoked),
            loops,
            flow,
            breaker,
            monitor,
        ) = tokio::join!(
            self.ports.policy.outcomes(admission, binding),
            self.ports
                .constraints
                .observations(admission, &admission.required_controls, action_digest),
            self.ports.approvals.approval(admission, action_digest),
            self.store.get(&operations_key),
            self.boundary_readiness(admission, now),
            async {
                tokio::join!(
                    self.store.get(&revocations_key),
                    self.store.get(&global_revocations_key)
                )
            },
            async {
                if p.guards.guards.loop_limit.is_some() || p.guards.guards.refuse_repeated_effects {
                    self.store.get(&loop_key).await
                } else {
                    Ok(None)
                }
            },
            async {
                if self.information_flow.is_some() {
                    self.store.get(&flow_key).await
                } else {
                    Ok(None)
                }
            },
            self.open_breaker(admission, manifest, now),
            self.assess_action(admission, manifest, binding),
        );
        // Kill switch: a revoked tenant, pack, agent, adapter or capability stops here,
        // before anything is reserved or claimed.
        let revoked = revoked?;
        let global_revoked = global_revoked?;
        let mut targets = revocations::run_targets(admission);
        targets.extend([
            ("adapter", manifest.adapter_id.as_str()),
            ("capability", manifest.capability_id.as_str()),
        ]);
        if let Some(revoked) = revocations::global_matched(global_revoked.as_ref().map(|g| &g.body))
            .or_else(|| revocations::matched(revoked.as_ref().map(|r| &r.body), &targets))
        {
            let body = json!({"run_id": admission.run_id, "operation_id": operation_id,
                "reason_codes": [revoked.reason_code], "revoked_kind": revoked.kind, "revoked_by": revoked.by});
            self.record(&mut p, "revocation_refusal", body, now).await?;
            return Ok(p.stop("blocked", vec![revoked.reason_code.clone()], &revoked.message()));
        }
        // Circuit breakers: too many effects or refusals for this agent, principal or
        // tenant across runs stops the call (and, once per window, trips the breaker).
        let breaker = breaker?;
        let lifted = match &breaker {
            Some(open) => self
                .break_glass_for(
                    &admission.tenant_id,
                    &manifest.capability_id,
                    break_glass::Lift::CircuitBreakers,
                    now,
                )
                .await?
                .map(|grant| (grant, open.rule.id.clone())),
            None => None,
        };
        if let Some((grant, breaker_id)) = lifted {
            let body = json!({"run_id": admission.run_id, "operation_id": operation_id,
                "capability_id": manifest.capability_id, "grant_id": grant, "lifted": "circuit_breakers",
                "breaker": breaker_id});
            self.record(&mut p, "break_glass_used", body, now).await?;
        } else if let Some(open) = breaker {
            let tripped = self.trip_breaker(admission, &open, now).await?;
            p.report.audit_sequences.extend(tripped);
            p.report.obligations.push("wait_for_circuit".into());
            return Ok(p.stop(
                "blocked",
                vec!["circuit_open".into()],
                &format!("Circuit breaker {} is open.", open.rule.id),
            ));
        }
        if let Some(reason) = self.drift.refusal(manifest) {
            let message = if reason == "upstream_tool_drifted" {
                "The upstream tool changed since this capability was reviewed."
            } else if reason == "upstream_tool_quarantined" {
                "The upstream tool changed since this capability was reviewed and is quarantined until it is re-pinned or released."
            } else {
                "The upstream tool has not been checked against its review yet; retry shortly."
            };
            return Ok(p.stop("blocked", vec![reason.into()], message));
        }
        let guards = p.guards.guards.clone();
        if let Some(policy) = &guards.environments
            && let Some(mismatch) = policy.check(&manifest.capability_id, &envelope["args"])
        {
            let body = json!({"run_id": admission.run_id, "operation_id": operation_id,
                "capability_id": manifest.capability_id, "gateway_environment": policy.current,
                "target_environment": mismatch.target, "enforced": policy.enforced(),
                "reason_codes": [mismatch.reason]});
            self.record(&mut p, "environment_refusal", body, now).await?;
            if policy.enforced() {
                return Ok(p.stop(
                    "blocked",
                    vec![mismatch.reason.into()],
                    &format!(
                        "This gateway serves {}; the call's target is {}.",
                        policy.current,
                        mismatch.target.as_deref().unwrap_or("in no known environment")
                    ),
                ));
            }
        }
        if let Some(reason) = privilege::refusal(manifest, admission) {
            let body = json!({"run_id": admission.run_id, "operation_id": operation_id,
                "capability_id": manifest.capability_id, "reason_codes": [reason]});
            self.record(&mut p, "privilege_refusal", body, now).await?;
            return Ok(p.stop(
                "blocked",
                vec![reason.into()],
                "The user this run acts for does not hold a role this action requires.",
            ));
        }
        if let Some(Err(reasons)) = boundary {
            let body = json!({"run_id": admission.run_id, "operation_id": operation_id, "reason_codes": reasons});
            self.record(&mut p, "boundary_refusal", body, now).await?;
            return Ok(p.stop("blocked", reasons, "The run's execution boundary is not active."));
        }
        let existing_ledger = existing_ledger?;
        // Loop guard: a new operation repeating an identical call too often is refused
        // with a structured reason for the planner (a retry of an operation is not new).
        let loops = loops?;
        let loop_state = loops.as_ref().map(|l| &l.body);
        if let Some(limit) = p.guards.guards.loop_limit
            && existing_ledger.is_none()
            && (loop_guard::count(loop_state, &call_signature) >= limit
                || loop_guard::saturated(loop_state, &call_signature))
        {
            let reason = if loop_guard::saturated(loop_state, &call_signature) {
                "loop_guard_saturated"
            } else {
                "loop_detected"
            };
            let body = json!({"run_id": admission.run_id, "operation_id": operation_id,
                "capability_id": manifest.capability_id, "call_signature": call_signature, "limit": limit});
            self.record(&mut p, reason, body, now).await?;
            p.report.obligations.push("change_approach".into());
            return Ok(p.stop(
                "blocked",
                vec![reason.into()],
                "This call repeats too often, or the run has made too many kinds of call.",
            ));
        }
        // Repeated effect: the same effect under another operation key (a host retrying
        // with a fresh key, or one effect sent through two routes) is not applied twice.
        let guards_effect = p.guards.guards.refuse_repeated_effects
            && manifest.action_risk.effect != ActionEffect::None
            && !manifest.repeatable;
        if guards_effect && existing_ledger.is_none() {
            let applied = loop_guard::applied_effect(loop_state, &call_signature);
            if applied.is_some() || loop_guard::effects_saturated(loop_state, &call_signature) {
                let reason = if applied.is_some() {
                    "effect_repeated"
                } else {
                    "effect_guard_saturated"
                };
                let body = json!({"run_id": admission.run_id, "operation_id": operation_id,
                    "capability_id": manifest.capability_id, "call_signature": call_signature,
                    "applied_operation_id": applied, "reason_codes": [reason]});
                self.record(&mut p, "repeated_effect_refusal", body, now).await?;
                p.report.obligations.push("reconcile_existing_operation".into());
                return Ok(p.stop(
                    "blocked",
                    vec![reason.into()],
                    &applied.map_or_else(
                        || "The run has recorded too many distinct effects to guard another.".to_owned(),
                        |op| format!("An identical effect was already requested in this run as operation {op}."),
                    ),
                ));
            }
        }
        // Intent key: the business request this call carries, deduplicated across runs.
        // Every attempt claims it, a retry too: a claim released after a definitive
        // not-applied may since have been taken by another run.
        let intent_digest = match &manifest.intent {
            Some(intent) => {
                let digest =
                    intent_guard::digest(&admission.tenant_id, &manifest.capability_id, intent, &envelope["args"]);
                if digest.is_none() {
                    let body = json!({"run_id": admission.run_id, "operation_id": operation_id,
                        "capability_id": manifest.capability_id, "reason_codes": ["intent_key_missing"]});
                    self.record(&mut p, "repeated_effect_refusal", body, now).await?;
                    return Ok(p.stop(
                        "rejected",
                        vec!["intent_key_missing".into()],
                        "The arguments that identify this request are missing.",
                    ));
                }
                digest
            }
            None => None,
        };
        let new_operation = existing_ledger.is_none();
        let mut policy_outcomes = match policy_outcomes {
            Ok(outcomes) => outcomes,
            Err(e) => return Ok(p.stop("blocked", vec!["policy_unavailable".into()], &e.to_string())),
        };
        // What the principal authorized, checked on the actual binding: an action
        // outside it is denied or needs an exact approval, whatever the request stated.
        // A task's limits are read here to refuse the sequential case early; the charge
        // before dispatch is authoritative.
        let mut outside_task = Vec::new();
        let amount = binding.get("amount").cloned();
        let task_op_key = task_authorization::charge_key(&admission.run_id, operation_id);
        let mut task_limits = Vec::new();
        for (index, task) in admission.task_authorizations.iter().enumerate() {
            let mut exceeds = false;
            if let Some(limits) = &task.limits
                && manifest.action_risk.effect != ActionEffect::None
            {
                let key =
                    task_authorization::exposure_key(&admission.tenant_id, admission.task_authorization_origin(index));
                let used = self.store.get(&key).await?;
                exceeds = limits.exceeded_by(used.as_ref().map(|u| &u.body), &task_op_key, amount.as_ref());
                // Past a limit, only an approval of this exact action (`ask`) may exceed it.
                task_limits.push((key, limits, exceeds));
            }
            let checked = task.check(&admission.run_id, binding, manifest.action_risk.effect, exceeds);
            policy_outcomes.push(checked.outcome);
            for code in checked.reason_codes {
                if !outside_task.contains(&code) {
                    outside_task.push(code);
                }
            }
        }
        // What the run has read decides what it may do next (information flow).
        // Runtime guards: what the run has read (information flow) and what a trusted
        // monitor makes of this action. A pinned run's decisions always cite its guard
        // policy, whichever guards add verdicts.
        policy_outcomes.extend(guard_policy::pinned_outcome(admission));
        let flow_gate = self
            .flow_guard(
                &mut p,
                admission,
                manifest,
                operation_id,
                flow?.as_ref().map(|f| &f.body),
                now,
            )
            .await?;
        let monitor_gate = self
            .monitor_guard(&mut p, admission, manifest, operation_id, monitor?, now)
            .await?;
        let tier_gate = self.tier_guard(&mut p, admission, manifest, operation_id, now).await?;
        let window_gate = self
            .window_guard(&mut p, admission, manifest, operation_id, now)
            .await?;
        for gate in [window_gate, tier_gate, flow_gate, monitor_gate] {
            match gate {
                guard_policy::FlowGate::Pass => {}
                guard_policy::FlowGate::Outcome(outcome, codes) => {
                    policy_outcomes.push(outcome);
                    outside_task.extend(codes);
                }
                guard_policy::FlowGate::Refuse(codes) => {
                    return Ok(p.stop("blocked", codes, "The run's guards do not allow this call."));
                }
            }
        }
        let constraint_observations = match constraint_observations {
            Ok(observations) => observations,
            Err(e) => return Ok(p.stop("blocked", vec!["constraints_unavailable".into()], &e.to_string())),
        };
        let approval_material = match approval_material {
            Ok(material) => material,
            Err(e) => return Ok(p.stop("blocked", vec!["approval_unavailable".into()], &e.to_string())),
        };
        // The approval service reports approvers' sign-in beside the decisions
        // (`assurance`); the kernel's input never carries it. An approval that needed a
        // step-up it lacks is not used at all.
        let mut step_up_refused = None;
        let approval_material = approval_material.and_then(|material| {
            let Value::Object(mut material) = material else {
                return Some(material);
            };
            let assurance = material.remove("assurance");
            if let Some(policy) = &self.approval_step_up
                && policy.applies(&manifest.capability_id, binding)
                && !policy.satisfied(&material, assurance.as_ref())
            {
                step_up_refused = Some(
                    material
                        .get("request")
                        .map_or(Value::Null, |r| r["approval_request_id"].clone()),
                );
                return None;
            }
            Some(Value::Object(material))
        });
        let (approval_material, review_refused) = self
            .review_approval(admission, &manifest.capability_id, binding, approval_material)
            .await?;
        if self.approval_too_late(admission, approval_material.as_ref()).await? {
            return Ok(p.stop(
                "blocked",
                vec!["approval_timed_out".into()],
                "The approval request timed out before it was decided.",
            ));
        }
        let mut approval_input = Value::Null;
        let mut redemption_key = None;
        if let Some(Value::Object(mut material)) = approval_material {
            let request_id = material
                .get("request")
                .and_then(|r| r["approval_request_id"].as_str())
                .unwrap_or_default()
                .to_owned();
            let key = DocKey::new(&admission.tenant_id, DocKind::ApprovalRedemption, &request_id);
            let state = if let Some(read) = self.store.get(&key).await? {
                read.body
            } else {
                let initial = json!({"approval_request_id": request_id, "revision": 0, "operation_id": null, "action_digest": null});
                // A check reads the state redemption would start from without creating it.
                if p.check {
                    initial
                } else {
                    match self.store.create(&key, &initial).await {
                        Ok(created) => created.body,
                        Err(e) if e.is_conflict() => self.store.get(&key).await?.map(|r| r.body).unwrap_or(initial),
                        Err(e) => return Err(e.into()),
                    }
                }
            };
            material.insert("binding".into(), binding.clone());
            material.insert("redemption_state".into(), state);
            material.insert("evaluation_time".into(), json!(now));
            approval_input = Value::Object(material);
            redemption_key = Some(key);
        }
        let decision_id = self.ports.ids.new_id("authz");
        p.policy_decision_id = Some(decision_id.clone());
        // For delegated runs the gateway, which created the lineage, attests the run
        // links up to the root; links the broker supplied take precedence.
        let mut run_links = facts.run_links.clone();
        run_links.extend(delegation::attested_links(admission, now, &facts.run_links));
        let authorization = evaluate_authorization(&json!({
            "decision_id": decision_id,
            "authority": {
                "binding": binding, "authenticated": facts.authenticated, "leaf_grant_ref": facts.leaf_grant_ref,
                "grants": facts.grants, "observations": facts.observations,
                "run_links": run_links,
                "evaluation_time": now,
            },
            "policy_outcomes": policy_outcomes,
            "approval": approval_input,
            "required_constraints": admission.required_controls,
            "constraint_observations": constraint_observations,
        }));
        let mut decision = serde_json::to_value(&authorization.decision).unwrap_or(Value::Null);
        // The capability decided, so recorded traffic can be replayed under other guards.
        if let Some(fields) = decision.as_object_mut() {
            fields.insert("capability_id".into(), json!(manifest.capability_id));
        }
        if let Some(chain) = delegation_chain::decision_record(admission)
            && let Some(fields) = decision.as_object_mut()
        {
            fields.insert("delegation".into(), chain);
        }
        self.record(&mut p, "authorization_decision", decision, now).await?;
        p.report.reason_codes.clone_from(&authorization.decision.reason_codes);
        // What runtime guards added to this decision, for approval analytics.
        let guard_reasons = outside_task.clone();
        p.report.reason_codes.extend(outside_task);
        if authorization
            .decision
            .reason_codes
            .iter()
            .any(|r| r == "approval_denied")
        {
            let deniers: Vec<&Value> = approval_input["decisions"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|d| d["decision"] == "denied")
                .map(|d| &d["approver"]["principal_id"])
                .collect();
            let body = json!({"run_id": admission.run_id, "operation_id": operation_id,
                "capability_id": manifest.capability_id,
                "approval_request_id": approval_input["request"]["approval_request_id"],
                "approvers": deniers, "guard_reasons": guard_reasons});
            self.record(&mut p, "approval_denied", body, now).await?;
        }
        if let Some(request_id) = step_up_refused {
            let body = json!({"run_id": admission.run_id, "operation_id": operation_id,
                "capability_id": manifest.capability_id, "approval_request_id": request_id});
            self.record(&mut p, "approval_step_up_refused", body, now).await?;
            p.report.reason_codes.push("approval_step_up_required".into());
            p.report.obligations.push("approve_with_step_up".into());
        }
        if let Some((request_id, seconds)) = review_refused {
            let body = json!({"run_id": admission.run_id, "operation_id": operation_id,
                "capability_id": manifest.capability_id, "approval_request_id": request_id,
                "review_seconds": seconds});
            self.record(&mut p, "approval_review_too_fast", body, now).await?;
            p.report.reason_codes.push("approval_review_too_fast".into());
            p.report.obligations.push("review_again".into());
        }
        // Policy obligations go back to the orchestrator whatever the verdict; they are
        // discharged independently of it.
        p.report
            .obligations
            .extend(authorization.decision.obligations.iter().cloned());
        match authorization.verdict.as_str() {
            "allow" => {}
            "require_approval" if p.check => {
                p.report.obligations.push("await_approval".into());
                return Ok(p.stop("approval_required", vec![], "Approval is required before this effect."));
            }
            "escalate" if p.check => {
                if !p.report.obligations.iter().any(|o| o == "escalate") {
                    p.report.obligations.push("escalate".into());
                }
                return Ok(p.stop(
                    "escalation_required",
                    vec!["policy_escalation".into()],
                    "Policy requires escalation to a human.",
                ));
            }
            "require_approval" => {
                return Ok(
                    match self.ports.approvals.request(admission, binding, action_digest).await {
                        Ok(id) if self.request_timed_out(admission, &id).await? => p.stop(
                            "blocked",
                            vec!["approval_timed_out".into()],
                            "The approval request timed out before it was decided.",
                        ),
                        Ok(id) => {
                            let requested = self
                                .approval_requested(admission, &id, (operation_id, &manifest.capability_id), now)
                                .await?;
                            if requested.is_some() {
                                p.report.approval = Some(ApprovalNote::Requested);
                            }
                            p.report.audit_sequences.extend(requested);
                            p.report.approval_request_id = Some(id);
                            p.report.obligations.push("await_approval".into());
                            p.finish(
                                "paused",
                                Map::new(),
                                Some("Approval is required before this effect.".into()),
                                vec![],
                            )
                        }
                        Err(e) => p.stop("blocked", vec!["approval_unavailable".into()], &e.to_string()),
                    },
                );
            }
            "escalate" => {
                // A structured hand-off, not a bare stop: the orchestrator routes the run
                // to a human with the audited decision.
                if !p.report.obligations.iter().any(|o| o == "escalate") {
                    p.report.obligations.push("escalate".into());
                }
                let facts = json!({"operation_id": operation_id, "capability_id": manifest.capability_id,
                    "action_digest": action_digest, "policy_decision_id": decision_id,
                    "reason_codes": authorization.decision.reason_codes});
                p.escalation_id = Some(self.open_escalation(admission, facts).await?);
                return Ok(p.stop(
                    "blocked",
                    vec!["policy_escalation".into()],
                    "Policy requires escalation to a human.",
                ));
            }
            _ => return Ok(p.stop("blocked", vec![], "Authorization denied.")),
        }
        // Data permissions are part of the conjunction: with a data-governance
        // provider, data sent to a destination must pass the kernel's flow policy.
        if let Some(provider) = &self.ports.data_flow
            && (manifest.sends_data || !manifest.destination_pointers.is_empty())
        {
            let refused = |p: Pipeline<'_>, reasons: Vec<String>| {
                Ok(p.stop("blocked", reasons, "The data this action sends is not permitted."))
            };
            let facts = match provider.data_flow(admission, binding, action_digest).await {
                Ok(Some(facts)) => facts,
                Ok(None) => return refused(p, vec!["data_flow_unknown".into()]),
                Err(_) => return refused(p, vec!["data_flow_unavailable".into()]),
            };
            let (request, policy) = facts;
            // The flow is judged for the recipient the arguments name; a capability with
            // a fixed recipient names it by its adapter. One request covers one
            // recipient, so a call naming several distinct recipients is refused.
            let mut recipients: Vec<&str> = binding["destination_ids"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            recipients.sort_unstable();
            recipients.dedup();
            let recipient = match recipients.as_slice() {
                [] => manifest.adapter_id.as_str(),
                [one] => one,
                _ => return refused(p, vec!["data_flow_multiple_destinations".into()]),
            };
            // The provider supplies facts; it cannot redirect them to another action.
            let bound = request["contract_id"] == admission.contract_id.as_str()
                && request["run_id"] == admission.run_id.as_str()
                && request["tenant_id"] == admission.tenant_id.as_str()
                && request["operation_id"] == operation_id.as_str()
                && request["action_digest"] == action_digest.as_str()
                && request["purpose_id"] == manifest.purpose_id.as_str()
                && request["destination_id"] == recipient;
            if !bound {
                return refused(p, vec!["data_flow_binding_mismatch".into()]);
            }
            let flow = evaluate_data_flow(&request, &policy, &json!(now));
            let body = serde_json::to_value(&flow).unwrap_or(Value::Null);
            self.record(&mut p, "data_flow_decision", body, now).await?;
            if !flow.allowed {
                p.report.obligations.extend(flow.unsatisfied_obligations.clone());
                return refused(p, flow.reason_codes);
            }
        }
        if p.check {
            return Ok(tool_call_check::conclude(p, &approval_input, existing_ledger.is_some()));
        }

        self.claim_call(
            p,
            bound,
            Authorization {
                operations_key,
                loop_key,
                loops,
                call_signature,
                guards_effect,
                new_operation,
                existing_ledger,
                intent_digest,
                task_limits,
                task_op_key,
                amount,
                guard_reasons,
                redemption_key,
                approval_input,
            },
        )
        .await
    }
}
