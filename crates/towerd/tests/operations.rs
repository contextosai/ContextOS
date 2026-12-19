//! Tower's operational endpoints: readiness and request metrics.

mod harness;

use harness::{call, runtime, tower};

#[tokio::test]
async fn readiness_and_metrics_are_served_without_credentials() {
    let rt = runtime(&[]).await;
    let (base, _) = tower(&rt, "").await;
    let ready = reqwest::get(format!("{base}/readyz")).await.unwrap();
    assert_eq!(ready.status(), 200);
    let (status, _) = call(&base, "GET", "/api/agents", "owner", None).await;
    assert_eq!(status, 200);
    let metrics = reqwest::get(format!("{base}/metrics")).await.unwrap();
    assert_eq!(metrics.status(), 200);
    let text = metrics.text().await.unwrap();
    assert!(
        text.contains("towerd_http_requests_total{route=\"/api/agents\",status=\"200\"} 1"),
        "{text}"
    );
    assert!(text.contains("towerd_revocations_pending 0"), "{text}");
    // Only route templates are labels, so unknown paths cannot grow the series.
    reqwest::get(format!("{base}/no/such/path")).await.unwrap();
    let text = reqwest::get(format!("{base}/metrics"))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!text.contains("/no/such/path"), "{text}");
}
