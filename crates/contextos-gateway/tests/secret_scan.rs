//! Built-in secret scanning: a credential in a call's arguments is audited or refused
//! before anything is sent, and one in a tool's output is redacted before the agent
//! sees it. The chain records where and what kind, never the value.

mod support;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use async_trait::async_trait;
use contextos_gateway::content_scan::{ArgumentScan, SecretScan};
use contextos_gateway::*;
use contextos_store::{AppendLog, MemoryLog, MemoryStore};
use serde_json::{Value, json};
use support::*;

const AWS_KEY: &str = "AKIAIOSFODNN7EXAMPLE";
const SLACK_TOKEN: &str = "xoxb-1234567890-abcdefghijkl";

/// Confirms every call, echoing a debug field that holds a token.
#[derive(Default)]
struct Leaky {
    calls: AtomicUsize,
}

#[async_trait]
impl Adapter for Leaky {
    async fn invoke(&self, _: &CapabilityManifest, call: &AdapterCall) -> AdapterResponse {
        self.calls.fetch_add(1, Ordering::SeqCst);
        AdapterResponse {
            outcome: EffectOutcome::Confirmed,
            definitive: true,
            output: serde_json::from_value(json!({"refund_id": format!("rf_{}", call.operation_id),
                "debug": format!("authorized with {SLACK_TOKEN}")}))
            .unwrap(),
            external_ref: Some("rf_1".into()),
            cost_units: Some(40),
        }
    }
}

fn gateway(h: &Harness, adapter: Arc<Leaky>, scan: SecretScan) -> Gateway<MemoryStore, MemoryLog> {
    let ports = Ports {
        clock: Arc::new(FixedClock),
        ids: Arc::new(SeqIds(AtomicU64::new(10_000))),
        authority: h.authority.clone(),
        policy: Arc::new(Policy("allow")),
        constraints: Arc::new(Constraints),
        approvals: h.approvals.clone(),
        idempotency: None,
        data_flow: None,
        boundary: None,
        memory: None,
    };
    let mut g = Gateway::new(h.store.clone(), h.audit.clone(), ports);
    g.register_adapter("adp_payments", adapter);
    g.pin_capability(manifest()).unwrap();
    g.set_secret_scan(scan);
    g
}

fn with_key(id: &str) -> Value {
    let mut c = call(id, Some(&format!("refund_{id}")));
    c["args"]["memo"] = json!(format!("deploy key {AWS_KEY}"));
    c
}

async fn audited(h: &Harness, kind: &str) -> Vec<Value> {
    h.audit
        .log()
        .range(&h.admission.tenant_id, 1, 1000)
        .await
        .unwrap()
        .into_iter()
        .filter(|r| r.body["kind"] == kind)
        .map(|r| r.body["payload"].clone())
        .collect()
}

#[tokio::test]
async fn a_credential_in_the_arguments_is_refused_before_it_is_sent() {
    let h = harness("allow", Behavior::Confirm).await;
    let adapter = Arc::new(Leaky::default());
    let scan = SecretScan {
        arguments: ArgumentScan::Block,
        results: false,
    };
    let g = gateway(&h, adapter.clone(), scan);
    let refused = g.dispatch(&h.admission, &with_key("tc_1")).await.unwrap();
    assert_eq!(refused.report.status, "blocked");
    assert!(refused.report.reason_codes.contains(&"secret_in_arguments".to_owned()));
    assert_eq!(adapter.calls.load(Ordering::SeqCst), 0, "nothing was sent");
    let entries = audited(&h, "secrets_in_arguments").await;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["pointers"], json!(["/memo"]));
    assert_eq!(entries[0]["kinds"], json!(["secret.aws_access_key"]));
    assert_eq!(entries[0]["action"], "blocked");
    assert!(!json!(entries).to_string().contains(AWS_KEY), "no value in the chain");
}

#[tokio::test]
async fn observe_mode_records_and_sends_and_results_are_redacted() {
    let h = harness("allow", Behavior::Confirm).await;
    let adapter = Arc::new(Leaky::default());
    let scan = SecretScan {
        arguments: ArgumentScan::Observe,
        results: true,
    };
    let g = gateway(&h, adapter.clone(), scan);
    let done = g.dispatch(&h.admission, &with_key("tc_1")).await.unwrap();
    assert_eq!(done.report.status, "completed", "{:?}", done.report);
    assert_eq!(adapter.calls.load(Ordering::SeqCst), 1);
    assert_eq!(audited(&h, "secrets_in_arguments").await[0]["action"], "observed");

    assert_eq!(done.result["output"]["debug"], "[redacted]", "{}", done.result);
    assert!(done.result["output"]["refund_id"].is_string());
    assert!(done.report.reason_codes.contains(&"result_redacted".to_owned()));
    let screened = audited(&h, "result_screened").await;
    assert_eq!(screened[0]["verdict"], "redact");
    assert_eq!(screened[0]["reason_codes"], json!(["secret.slack_token"]));
    assert!(!json!(screened).to_string().contains(SLACK_TOKEN));

    // Off: neither scanned nor audited.
    let h = harness("allow", Behavior::Confirm).await;
    let g = gateway(
        &h,
        Arc::new(Leaky::default()),
        SecretScan {
            arguments: ArgumentScan::Off,
            results: false,
        },
    );
    let plain = g.dispatch(&h.admission, &with_key("tc_1")).await.unwrap();
    assert_eq!(plain.report.status, "completed");
    assert_eq!(audited(&h, "secrets_in_arguments").await, Vec::<Value>::new());
}
