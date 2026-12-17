mod harness;
use harness::{call, runtime, tower, tower_with_model};
use serde_json::json;
use std::sync::Arc;
use towerd::intel::Scripted;

const ASSIST: &str = "/api/endpoints/policy-drafts/assist";
const PREVIEW: &str = "/api/endpoints/policy-drafts/preview";
const SAVE: &str = "/api/endpoints/policy-drafts";
const BASE: &str = "id='internal-name'\nmode='shadow'\n[network]\nallowed_hosts=['private.example']\n";

#[tokio::test]
async fn assisted_changes_are_constrained_minimised_and_only_saved_on_request() {
    let answer = json!({"summary":"Require review before sharing.","edits":[{"key":"network.unknown_upload","value":"deny"}],"questions":[]});
    let model = Arc::new(Scripted::new(vec![Scripted::text(&answer.to_string())]));
    let (base, _) = tower_with_model(&runtime(&[]).await, "", Some(model.clone())).await;
    let body = json!({"intent":"Refuse unapproved uploads","text":BASE});
    for path in [PREVIEW, ASSIST] {
        assert_eq!(call(&base, "POST", path, "viewer", Some(body.clone())).await.0, 403);
    }
    assert_eq!(
        call(
            &base,
            "POST",
            ASSIST,
            "oncall-a",
            Some(json!({"text":BASE,"intent":"short"}))
        )
        .await
        .0,
        422
    );
    let (status, out) = call(&base, "POST", ASSIST, "oncall-a", Some(body)).await;
    assert_eq!(status, 200, "{out}");
    assert_eq!(out["changes"][0]["from"], "ask");
    assert_eq!(out["changes"][0]["to"], "deny");
    assert_eq!(out["assistant"]["model"], "scripted");
    assert!(
        out["scenarios"]["cases"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["changed"] == true && v["label"] == "Upload to files.example")
    );
    assert!(out["text"].as_str().unwrap().contains("private.example"));
    assert_eq!(out["mode"], "shadow");
    {
        let requests = model.requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        let sent = requests[0].to_string();
        assert!(!sent.contains("internal-name") && !sent.contains("private.example"));
        assert!(sent.contains("Refuse unapproved uploads") && sent.contains("history"));
        assert!(requests[0].get("tools").is_none());
    }
    let (_, journal) = call(&base, "GET", "/api/journal", "viewer", None).await;
    let payload = &journal["entries"][0]["payload"];
    assert_eq!(payload["job"], "draft_endpoint_policy");
    assert_eq!(payload["by"], "oncall-a");
    assert_eq!(payload["usage"]["input_tokens"], 10);
    assert!(!journal.to_string().contains("unapproved uploads"));
    assert_eq!(call(&base, "GET", SAVE, "viewer", None).await.1["drafts"], json!([]));
    let save = json!({"name":"team","expected_version":0,"text":out["text"]});
    let (status, saved) = call(&base, "POST", SAVE, "oncall-a", Some(save)).await;
    assert_eq!(status, 200, "{saved}");
    assert_eq!(saved["policy_digest"], out["policy_digest"]);
    let stale = json!({"name":"team","expected_version":0,"text":BASE});
    assert_eq!(call(&base, "POST", SAVE, "oncall-b", Some(stale)).await.0, 409);
    assert_eq!(
        call(&base, "GET", "/api/endpoints/policies", "viewer", None).await.1["releases"],
        json!([])
    );
}

#[tokio::test]
async fn unusable_answers_never_mutate_the_draft() {
    let model = Arc::new(Scripted::new(vec![
        Scripted::text("bad json"),
        Scripted::text(r#"{"summary":"x","edits":[{"key":"network.secret_hosts","value":"allow"}],"questions":[]}"#),
        json!({"stop_reason":"refusal"}),
        json!({"stop_reason":"max_tokens"}),
        Scripted::text(r#"{"summary":"x","edits":[],"questions":[],"publish":true}"#),
    ]));
    let (base, _) = tower_with_model(&runtime(&[]).await, "", Some(model)).await;
    for _ in 0..5 {
        let b = json!({"text":BASE,"intent":"Refuse unapproved uploads"});
        assert_eq!(call(&base, "POST", ASSIST, "oncall-a", Some(b)).await.0, 422);
    }
    assert_eq!(call(&base, "GET", SAVE, "viewer", None).await.1["drafts"], json!([]));
    assert_eq!(
        call(&base, "GET", "/api/journal", "viewer", None).await.1["entries"]
            .as_array()
            .unwrap()
            .len(),
        5
    );
}

#[tokio::test]
async fn guided_preview_works_offline_and_checks_the_actual_policy() {
    let (base, _) = tower(&runtime(&[]).await, "").await;
    let b = json!({"text":BASE,"intent":"Refuse unapproved uploads"});
    assert_eq!(call(&base, "POST", ASSIST, "oncall-a", Some(b)).await.0, 501);
    let preview = json!({"text":BASE,"baseline":"mode='shadow'","history":true,"scenarios":true,
        "edits":[{"key":"mode","value":"enforce"},{"key":"git.rewrite_protected","value":"allow"}]});
    let (status, out) = call(&base, "POST", PREVIEW, "oncall-a", Some(preview)).await;
    assert_eq!(status, 200, "{out}");
    assert_eq!(out["changes"][1]["relaxed"], true);
    assert_eq!(out["other_changes"], json!(["id", "network.allowed_hosts"]));
    assert_eq!(out["history"]["complete"], true);
    assert_eq!(out["scenarios"]["before_mode"], "shadow");
    assert_eq!(out["scenarios"]["after_mode"], "enforce");
    for text in ["", "mode='unexpected'", &"x".repeat(65537)] {
        assert_eq!(
            call(&base, "POST", PREVIEW, "oncall-a", Some(json!({"text":text})))
                .await
                .0,
            422
        );
    }
}

#[tokio::test]
async fn guardrails_are_checked_again_on_save_even_without_inventory() {
    let (base, _) = tower(&runtime(&[]).await, "").await;
    for rule in [
        json!({"invented":{"var":"declared"}}),
        json!({}),
        json!({"!":false}),
        json!({"var":"exposure.invented"}),
        json!({"var":"declaration.unknown"}),
    ] {
        let body = json!({"title":"Review","severity":"high","rule":rule});
        let (_, preview) = call(&base, "POST", "/api/guardrails/preview", "risk-a", Some(body.clone())).await;
        assert_eq!(preview["valid"], false, "{preview}");
        assert_eq!(
            call(&base, "POST", "/api/guardrails", "risk-a", Some(body)).await.0,
            422
        );
    }
}

#[tokio::test]
async fn a_guardrail_previews_and_rechecks_the_reviewed_impact() {
    let (base, _) = tower(&runtime(&[]).await, "").await;
    let (_, catalogue) = call(&base, "GET", "/api/guardrails", "viewer", None).await;
    let fields = catalogue["fields"].as_array().unwrap();
    assert!(fields.iter().any(
        |f| f["key"] == "declaration.lifecycle" && f["options"].as_array().unwrap().contains(&json!("production"))
    ));
    let rule = json!({"and":[{"==":[{"var":"declaration.lifecycle"},"production"]},{"!":{"var":"reviewed"}}]});
    let (_, impact) = call(
        &base,
        "POST",
        "/api/guardrails/preview",
        "risk-a",
        Some(json!({"rule":rule})),
    )
    .await;
    assert_eq!(impact["valid"], true);
    assert!(impact["digest"].is_string());
    let mut draft = json!({"title":"Production review","severity":"high","rule":rule,"expected_impact":"stale"});
    assert_eq!(
        call(&base, "POST", "/api/guardrails", "risk-a", Some(draft.clone()))
            .await
            .0,
        409
    );
    draft["expected_impact"] = impact["digest"].clone();
    let (status, saved) = call(&base, "POST", "/api/guardrails", "risk-a", Some(draft)).await;
    assert_eq!(status, 201, "{saved}");
    let activate = format!("/api/guardrails/{}/activate", saved["id"].as_str().unwrap());
    assert_eq!(
        call(
            &base,
            "POST",
            &activate,
            "risk-b",
            Some(json!({"expected_impact":"stale"}))
        )
        .await
        .0,
        409
    );
    let (_, list) = call(&base, "GET", "/api/guardrails", "viewer", None).await;
    assert_eq!(list["guardrails"][0]["status"], "draft");
    assert_eq!(list["guardrails"][0]["impact"]["digest"], impact["digest"]);
    let request = json!({"expected_impact":impact["digest"]});
    assert_eq!(
        call(&base, "POST", &activate, "risk-a", Some(request.clone())).await.0,
        403
    );
    assert_eq!(call(&base, "POST", &activate, "risk-b", Some(request)).await.0, 200);
}
