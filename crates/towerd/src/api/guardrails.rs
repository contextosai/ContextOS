use super::{ApiError, ApiResult, Caller, Shared, Tower, body, caller, journal_use, model, ok, snapshot};
use crate::collector::wall_clock;
use crate::records::{RecordError, array, push_new};
use crate::{governance, intel::jobs};
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use contextos_store::{AppendLog, DocumentStore};
use serde::Deserialize;
use serde_json::{Value, json};

// ---- guardrails ----

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GuardrailBody {
    title: String,
    #[serde(default)]
    description: String,
    severity: String,
    rule: Value,
    #[serde(default)]
    remediation: String,
    /// `manual` or `ai_draft`.
    #[serde(default)]
    origin: Option<String>,
    #[serde(default)]
    intent: Option<String>,
    expected_impact: Option<String>,
}

async fn all_facts<S: DocumentStore, L: AppendLog>(t: &Tower<S, L>) -> Result<Vec<(String, Value)>, ApiError> {
    let snap = snapshot(t).await?;
    Ok(snap
        .views
        .iter()
        .map(|v| (v.key.clone(), governance::facts(v)))
        .collect())
}

fn impact(rule: &Value, facts: &[(String, Value)]) -> Value {
    jobs::guardrail_impact(rule, facts)
}

pub(super) async fn guardrails<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
) -> ApiResult {
    caller(&t, &headers, "viewer")?;
    let list = t.records.load("guardrails").await?;
    let facts = all_facts(&t).await?;
    let annotated: Vec<Value> = list
        .as_array()
        .into_iter()
        .flatten()
        .map(|g| {
            let mut g = g.clone();
            g["impact"] = impact(&g["rule"], &facts);
            g
        })
        .collect();
    ok(json!({"guardrails": annotated, "fields":crate::guardrail_fields::FIELDS}))
}

pub(super) async fn preview<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    bytes: Bytes,
) -> ApiResult {
    caller(&t, &headers, "risk")?;
    let request: Value = body(&bytes)?;
    let facts = all_facts(&t).await?;
    ok(impact(&request["rule"], &facts))
}

pub(super) async fn create_guardrail<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    bytes: Bytes,
) -> ApiResult {
    let c = caller(&t, &headers, "risk")?;
    let g: GuardrailBody = body(&bytes)?;
    if g.title.trim().is_empty() || !governance::SEVERITIES.contains(&g.severity.as_str()) || !g.rule.is_object() {
        return Err(ApiError::bad(
            "title, severity (critical|high|medium|low) and a JsonLogic rule object are required",
        ));
    }
    let facts = all_facts(&t).await?;
    check_impact(&g.rule, &facts, g.expected_impact.as_deref())?;
    if g.origin.as_deref().is_some_and(|o| !matches!(o, "manual" | "ai_draft")) {
        return Err(ApiError::bad("Use manual or ai_draft as the origin."));
    }
    let now = wall_clock();
    let id = crate::records::new_id();
    let record = json!({"id": id, "title": g.title, "description": g.description, "severity": g.severity, "rule": g.rule,
        "remediation": g.remediation, "origin": g.origin.unwrap_or_else(|| "manual".into()), "intent": g.intent,
        "status": "draft", "created_by": c.principal_id, "created_at": now});
    let stored = record.clone();
    t.records
        .change(
            "guardrails",
            "guardrail_drafted",
            json!({"guardrail": record}),
            &now,
            |items| push_new(items, &stored),
        )
        .await?;
    Ok((StatusCode::CREATED, axum::Json(record)).into_response())
}

fn check_impact(rule: &Value, facts: &[(String, Value)], expected: Option<&str>) -> Result<(), RecordError> {
    let current = impact(rule, facts);
    if current["valid"] != true {
        return Err(RecordError::Invalid(
            "Correct the failed rule checks before continuing.".into(),
        ));
    }
    if expected.is_some_and(|d| current["digest"] != d) {
        return Err(RecordError::Conflict(
            "Inventory impact changed. Refresh the impact and review the affected agents again.",
        ));
    }
    Ok(())
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Activation {
    expected_impact: Option<String>,
}

async fn guardrail_status<S: DocumentStore, L: AppendLog>(
    t: &Tower<S, L>,
    c: &Caller,
    id: &str,
    activation: Option<Activation>,
) -> ApiResult {
    let to = if activation.is_some() { "active" } else { "retired" };
    let facts = if activation.is_some() {
        all_facts(t).await?
    } else {
        vec![]
    };
    let now = wall_clock();
    let by = c.principal_id.clone();
    let result = t
        .records
        .change(
            "guardrails",
            if to == "active" {
                "guardrail_activated"
            } else {
                "guardrail_retired"
            },
            json!({"id": id, "by": by}),
            &now,
            |items| {
                let g = array(items)
                    .iter_mut()
                    .find(|g| g["id"] == id)
                    .ok_or(RecordError::NotFound)?;
                if let Some(request) = &activation {
                    if g["status"] != "draft" {
                        return Err(RecordError::Conflict("only a draft can be activated"));
                    }
                    if g["created_by"] == by.as_str() {
                        return Err(RecordError::Forbidden(
                            "A guardrail is activated by someone other than its author.",
                        ));
                    }
                    check_impact(&g["rule"], &facts, request.expected_impact.as_deref())?;
                    g["activated_by"] = json!(by);
                    g["activated_at"] = json!(now);
                } else {
                    if g["status"] == "retired" {
                        return Err(RecordError::Conflict("guardrail is already retired"));
                    }
                    g["retired_by"] = json!(by);
                    g["retired_at"] = json!(now);
                }
                g["status"] = json!(to);
                Ok(g.clone())
            },
        )
        .await?;
    ok(result)
}

pub(super) async fn activate<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    bytes: Bytes,
) -> ApiResult {
    let c = caller(&t, &headers, "risk")?;
    let request = if bytes.is_empty() {
        Activation::default()
    } else {
        body(&bytes)?
    };
    guardrail_status(&t, &c, &id, Some(request)).await
}

pub(super) async fn retire<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult {
    let c = caller(&t, &headers, "risk")?;
    guardrail_status(&t, &c, &id, None).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DraftBody {
    intent: String,
}

pub(super) async fn draft_guardrail<S: DocumentStore, L: AppendLog>(
    State(t): State<Shared<S, L>>,
    headers: HeaderMap,
    bytes: Bytes,
) -> ApiResult {
    let c = caller(&t, &headers, "risk")?;
    let request: DraftBody = body(&bytes)?;
    if request.intent.trim().chars().count() < 10 || request.intent.chars().count() > 2000 {
        return Err(ApiError::bad("describe the intent in 10 to 2000 characters"));
    }
    let m = model(&t)?;
    let facts = all_facts(&t).await?;
    let out = jobs::draft_guardrail(m, &request.intent, &facts).await?;
    journal_use(&t, &c, "draft_guardrail", &request.intent, &out).await?;
    ok(out)
}
