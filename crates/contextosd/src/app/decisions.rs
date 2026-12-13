use super::{
    ApiError, ApiResult, AppState, AppendLog, Arc, Bytes, DecisionError, DecisionRefusal, DecisionReport,
    DocumentStore, HeaderMap, IntoResponse, Path, STANDARD_PROFILE_REGISTRY, ScoreRefusal, ScoreReport, State,
    StatusCode, Value, authorize, dispatch_gateway, json, load_admission, load_owned_admission, parse_body,
    require_owner,
};

/// Records a DecisionRecord for the run, verified against the run's own records.
pub(super) async fn record_decision<S, L>(
    State(state): State<Arc<AppState<S, L>>>,
    Path(run_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let caller = authorize(&state, &headers, Some("dispatch"))?;
    let gateway = dispatch_gateway(&state)?;
    let report: DecisionReport = serde_json::from_value(parse_body(&state, &body)?).map_err(|e| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "request_invalid",
            format!("Invalid decision report: {e}"),
        )
    })?;
    let admission = load_owned_admission(&state, &caller, &run_id).await?;
    require_owner(gateway, &admission, &headers).await?;
    match gateway.record_decision(&admission, report, &caller.principal_id).await {
        Ok(recorded) => {
            state.metrics.decision(
                serde_json::to_value(recorded.record.status)
                    .ok()
                    .as_ref()
                    .and_then(Value::as_str)
                    .unwrap_or("unknown"),
            );
            Ok((StatusCode::CREATED, axum::Json(recorded)).into_response())
        }
        Err(refusal) => Err(match refusal {
            DecisionRefusal::Decision(DecisionError::EvidenceGateOpen(key)) => ApiError::new(
                StatusCode::CONFLICT,
                "evidence_gate_open",
                "The decision cannot be committed while its evidence gate is open.",
            )
            .with_detail(json!({"decision_key": key})),
            DecisionRefusal::Decision(DecisionError::OutcomeNotAllowed(outcome)) => ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "outcome_not_allowed",
                "The outcome is not an allowed outcome of the decision.",
            )
            .with_detail(json!({"outcome": outcome})),
            DecisionRefusal::UnknownToolCall(id) => ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "lineage_unverified",
                "A reported tool call is not a governed effect of this run.",
            )
            .with_detail(json!({"tool_call_id": id})),
            DecisionRefusal::OutcomePending(id) => ApiError::new(
                StatusCode::CONFLICT,
                "outcome_pending",
                "A cited effect's outcome witness has not reported; record the decision once it has.",
            )
            .with_detail(json!({"tool_call_id": id})),
            DecisionRefusal::ModelNotPinned(_) => ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "model_not_pinned",
                refusal.to_string(),
            ),
            DecisionRefusal::TooLarge => ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "decision_too_large",
                "The decision cites too many tool calls or its details are too large.",
            ),
            DecisionRefusal::CompiledContextMissing | DecisionRefusal::TooManyDecisions => {
                ApiError::new(StatusCode::CONFLICT, "decision_unavailable", refusal.to_string())
            }
            DecisionRefusal::Decision(other) => {
                ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "decision_invalid", other.to_string())
            }
            DecisionRefusal::Gateway(_) => ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "store_unavailable",
                "The store is unavailable.",
            ),
        }),
    }
}

/// Records an evaluator's score of one of the run's decisions. Separation of duties:
/// a principal that may run or admit agents cannot also score them.
pub(super) async fn score_decision<S, L>(
    State(state): State<Arc<AppState<S, L>>>,
    Path((run_id, record_id)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let caller = authorize(&state, &headers, Some("evaluate"))?;
    if caller.has("dispatch") || caller.has("admit") {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "evaluator_not_independent",
            "An evaluator cannot also run or admit agents.",
        ));
    }
    let gateway = dispatch_gateway(&state)?;
    let report: ScoreReport = serde_json::from_value(parse_body(&state, &body)?).map_err(|e| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "request_invalid",
            format!("Invalid score: {e}"),
        )
    })?;
    crate::evaluator_calibration::require(state.calibrated_evaluators.as_deref(), &report.evaluator_ref)?;
    let admission = load_admission(&state, &caller, &run_id).await?;
    match gateway
        .score_decision(&admission, &record_id, &caller.principal_id, &report)
        .await
    {
        Ok(score) => Ok((StatusCode::CREATED, axum::Json(score)).into_response()),
        Err(refusal) => Err(match refusal {
            ScoreRefusal::Invalid => {
                ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "score_invalid", refusal.to_string())
            }
            ScoreRefusal::UnknownDecision => {
                ApiError::new(StatusCode::NOT_FOUND, "decision_not_found", refusal.to_string())
            }
            ScoreRefusal::SelfScoring => {
                ApiError::new(StatusCode::FORBIDDEN, "evaluator_not_independent", refusal.to_string())
            }
            ScoreRefusal::AlreadyScored | ScoreRefusal::TooManyScores => {
                ApiError::new(StatusCode::CONFLICT, "score_exists", refusal.to_string())
            }
            ScoreRefusal::Gateway(_) => ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "store_unavailable",
                "The store is unavailable.",
            ),
        }),
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AssessmentScope {
    workflow_id: Value,
    release_refs: Value,
    environment_ref: Value,
    required_utility_case_ids: Value,
}

/// What the caller of an assessment supplies; trust anchors, the support declaration,
/// the registry, the implementation identity and the evaluation time are the server's.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AssessmentBody {
    contract: Value,
    features: Value,
    report: Value,
    report_verification: Value,
    evidence_observations: Value,
    scope: AssessmentScope,
    /// The report's evaluator's signature over the report, contract and features.
    report_signature: Value,
    /// The named observer's signature over `report_verification`.
    verification_signature: Value,
    /// One signature per evidence observation, by the observer it names.
    evidence_signatures: Vec<Value>,
}

/// Assesses a conformance report for this deployment and audits the outcome.
pub(super) async fn assess_conformance<S, L>(
    State(state): State<Arc<AppState<S, L>>>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    use crate::attest::{OBSERVATION_DOMAIN, REPORT_DOMAIN, TrustedSigner, VERIFICATION_DOMAIN, verify};
    let caller = authorize(&state, &headers, Some("audit:read"))?;
    let body: AssessmentBody = serde_json::from_value(parse_body(&state, &body)?).map_err(|e| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "request_invalid",
            format!("Invalid assessment: {e}"),
        )
    })?;
    let tenant_only = |signers: &[TrustedSigner]| -> Vec<TrustedSigner> {
        signers
            .iter()
            .filter(|s| s.principal["tenant_id"] == caller.tenant_id.as_str())
            .cloned()
            .collect()
    };
    let assessors = tenant_only(&state.conformance.trusted_assessors);
    let observers = tenant_only(&state.conformance.trusted_evidence_observers);
    if assessors.is_empty() || observers.is_empty() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "conformance_not_configured",
            "No trusted assessors or evidence observers are configured for this tenant.",
        ));
    }
    // Every attestation must be signed by the trusted principal it names; nothing the
    // caller asserts about verification is taken on its word.
    let attested_report = json!({"report": body.report, "contract": body.contract, "features": body.features});
    let observations = body.evidence_observations.as_array().map_or(&[][..], Vec::as_slice);
    let mut unverified = Vec::new();
    if !verify(
        &assessors,
        &body.report["evaluator"],
        REPORT_DOMAIN,
        &attested_report,
        &body.report_signature,
    ) {
        unverified.push("report".to_owned());
    }
    if !verify(
        &observers,
        &body.report_verification["observer"],
        VERIFICATION_DOMAIN,
        &body.report_verification,
        &body.verification_signature,
    ) {
        unverified.push("report_verification".to_owned());
    }
    if observations.len() != body.evidence_signatures.len() {
        unverified.push("evidence_signatures".to_owned());
    }
    for (i, (observation, signature)) in observations.iter().zip(&body.evidence_signatures).enumerate() {
        if !verify(
            &observers,
            &observation["observer"],
            OBSERVATION_DOMAIN,
            observation,
            signature,
        ) {
            unverified.push(format!("evidence_observations/{i}"));
        }
    }
    if !unverified.is_empty() {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "attestation_unverified",
            "An attestation is not signed by the trusted principal it names.",
        )
        .with_detail(json!(unverified)));
    }
    let assessors: Vec<Value> = assessors.into_iter().map(|s| s.principal).collect();
    let observers: Vec<Value> = observers.into_iter().map(|s| s.principal).collect();
    let now = state.gateway.as_ref().map_or_else(
        || {
            let micros = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_micros()).unwrap_or(i64::MAX));
            contextos_contract::validation::format_unix_micros(micros)
        },
        |g| g.now(),
    );
    let input = json!({
        "contract": body.contract, "features": body.features, "report": body.report,
        "report_verification": body.report_verification, "evidence_observations": body.evidence_observations,
        "support": state.support, "registry": serde_json::to_value(&*STANDARD_PROFILE_REGISTRY).unwrap_or(Value::Null),
        "evaluation_time": now,
        "scope": {"workflow_id": body.scope.workflow_id, "release_refs": body.scope.release_refs,
            "environment_ref": body.scope.environment_ref, "required_utility_case_ids": body.scope.required_utility_case_ids,
            "implementation_id": state.support["implementation_id"], "implementation_version": state.support["implementation_version"]},
        "trusted_assessors": assessors, "trusted_evidence_observers": observers,
    });
    let assessment = contextos_kernel::conformance::assess_conformance_report(&input);
    let acceptance = crate::conformance_acceptance::accept(
        &state.conformance.accepted_suites,
        &caller.tenant_id,
        &body.report,
        &assessment.outcome,
    );
    state
        .audit
        .append(
            &caller.tenant_id,
            "conformance_assessed",
            json!({"report_id": assessment.report_id, "workflow_id": assessment.workflow_id,
                "outcome": assessment.outcome, "reasons": assessment.reasons, "assessed_for": caller.principal_id,
                "acceptance": {"status": acceptance["status"], "reasons": acceptance["reasons"]}}),
            &now,
        )
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "audit_unavailable",
                "The audit log is unavailable.",
            )
        })?;
    let mut response = serde_json::to_value(&assessment).unwrap_or(Value::Null);
    response["acceptance"] = acceptance;
    Ok(axum::Json(response).into_response())
}
