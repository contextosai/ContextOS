//! A tool call is not cancelled with its request: a timed-out or dropped request
//! still lets the provider call finish and record its outcome.

use std::sync::atomic::Ordering;
use std::time::Duration;

use contextos_store::{MemoryLog, MemoryStore};
use contextosd::router;
use serde_json::Value;

use crate::harness::{ALL_CONTROLS, executor_client, replica_state, run_body, serve, tool_call, world_setup};

#[tokio::test]
async fn a_request_timeout_does_not_strand_the_effect() {
    let (config, provider_calls) = world_setup(&ALL_CONTROLS).await;
    let state = replica_state(
        &config,
        std::sync::Arc::new(MemoryStore::new()),
        std::sync::Arc::new(MemoryLog::new()),
    );
    // The request gives up after 200 ms; the provider takes 600 ms.
    let base = serve(router(state.clone(), Duration::from_millis(200))).await;
    let http = executor_client(2);
    let admitted = http
        .post(format!("{base}/v1/runs"))
        .bearer_auth("acme-key")
        .json(&run_body("run_slow", 1200))
        .send()
        .await
        .unwrap();
    assert_eq!(admitted.status(), 201, "{}", admitted.text().await.unwrap());

    let call = tool_call("run_slow", "tc_slow", 120_888);
    let timed_out = http
        .post(format!("{base}/v1/runs/run_slow/tool-calls"))
        .bearer_auth("acme-key")
        .json(&call)
        .send()
        .await
        .unwrap();
    assert_eq!(timed_out.status(), 504);
    assert_eq!(state.in_flight.count(), 1, "the dispatch keeps running");

    assert!(state.in_flight.drained(Duration::from_secs(5)).await);
    assert_eq!(provider_calls.load(Ordering::SeqCst), 1);

    // The same call again finds the recorded outcome instead of an effect of unknown
    // outcome that needs reconciliation, and the provider is not called twice.
    let again: Value = http
        .post(format!("{base}/v1/runs/run_slow/tool-calls"))
        .bearer_auth("acme-key")
        .json(&call)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let applied = &again["result"]["metadata"]["applied_operation"];
    assert_eq!(applied["outcome"], "confirmed", "{again}");
    assert_eq!(
        again["report"]["reason_codes"],
        serde_json::json!(["retry_unsafe"]),
        "{again}"
    );
    assert_eq!(provider_calls.load(Ordering::SeqCst), 1);
}
