//! Paged lists and their persisted rows end to end: agents and the inventory a page
//! at a time with opaque cursors, endpoint devices in their own documents and paged,
//! and devices kept by an earlier version in the registry document moved into their
//! own documents without losing a revocation or a report.

mod harness;

use contextos_endpoint::bundle::public_key;
use contextos_endpoint::fleet::DeviceKey;
use contextos_store::{DocKey, DocKind, DocumentStore};
#[path = "harness/devices.rs"]
mod devices;
use devices::*;
use harness::{call, runtime, tower};
use serde_json::{Value, json};

const AT: &str = "2026-10-21T10:00:00.000000Z";

fn admitted(run: &str, agent: &str) -> (&'static str, Value, &'static str) {
    (
        "run_admitted",
        json!({"run_id": run, "trace_id": format!("trace_{run}"), "agent_id": agent,
            "pack_ref": "ctxpack.support@5.2.0", "intent": "support.refund", "profiles": ["contextos.core"],
            "required_controls": [], "admitted_by": "svc", "surfaced_capabilities": ["adp_payments.issue_refund"]}),
        AT,
    )
}

/// Every row of `list` under `field`, read `limit` a page, and the pages it took.
async fn all_pages(base: &str, path: &str, list: &str, field: &str, limit: usize) -> (Vec<Value>, usize) {
    let (mut rows, mut cursor, mut pages) = (Vec::new(), String::new(), 0);
    loop {
        let sep = if path.contains('?') { '&' } else { '?' };
        let (status, page) = call(
            base,
            "GET",
            &format!("{path}{sep}limit={limit}{cursor}"),
            "viewer",
            None,
        )
        .await;
        assert_eq!(status, 200, "{page}");
        let got = page[list].as_array().unwrap();
        assert!(got.len() <= limit);
        rows.extend(got.iter().map(|r| r[field].clone()));
        pages += 1;
        match page["next_cursor"].as_str() {
            Some(c) => cursor = format!("&cursor={c}"),
            None => return (rows, pages),
        }
    }
}

#[tokio::test]
async fn agents_and_inventory_page_in_key_order_with_list_bound_cursors() {
    let agents = ["agt_a", "agt_b", "agt_c", "agt_d", "agt_e"];
    let entries: Vec<_> = agents
        .iter()
        .enumerate()
        .map(|(i, a)| admitted(&format!("r{i}"), a))
        .collect();
    let rt = runtime(&entries).await;
    let (base, tower) = tower(&rt, "").await;

    let (keys, pages) = all_pages(&base, "/api/agents", "agents", "key", 2).await;
    let expected: Vec<Value> = agents.iter().map(|a| json!(format!("tenant_acme_prod/{a}"))).collect();
    assert_eq!((keys, pages), (expected.clone(), 3));
    // Without a cursor, the first page holds every agent that fits.
    let (_, first) = call(&base, "GET", "/api/agents", "viewer", None).await;
    assert_eq!(first["agents"].as_array().unwrap().len(), 5);
    assert!(first["next_cursor"].is_null());
    // Filters apply before paging.
    let (_, one) = call(&base, "GET", "/api/agents?query=agt_c&limit=1", "viewer", None).await;
    assert_eq!(one["agents"][0]["key"], "tenant_acme_prod/agt_c");

    // The rows are persisted: one document per agent and a manifest.
    let store = tower.records.store();
    let row = DocKey::new("tower", DocKind::Governance, "fleet/agent/tenant_acme_prod/agt_a");
    assert_eq!(store.get(&row).await.unwrap().unwrap().body["row"]["key"], expected[0]);
    let manifest = DocKey::new("tower", DocKind::Governance, "fleet/manifest");
    assert_eq!(store.get(&manifest).await.unwrap().unwrap().body["agents"], 5);
    // Fresh rows are not rewritten.
    assert!(!towerd::read_model::refresh(&tower).await.unwrap());

    // A cursor is opaque, bound to its list, and checked.
    let (_, page) = call(&base, "GET", "/api/agents?limit=2", "viewer", None).await;
    let cursor = page["next_cursor"].as_str().unwrap().to_owned();
    for bad in [
        format!("/api/inventory?cursor={cursor}"),
        "/api/agents?cursor=not-a-cursor".to_owned(),
        "/api/agents?limit=0".to_owned(),
        "/api/agents?limit=1001".to_owned(),
        format!("/api/endpoints?cursor={cursor}"),
    ] {
        let (status, body) = call(&base, "GET", &bad, "viewer", None).await;
        assert_eq!(status, 422, "{bad}: {body}");
    }

    // The inventory pages in kind:id order; the shadow count covers every page.
    let (_, whole) = call(&base, "GET", "/api/inventory", "viewer", None).await;
    let total = whole["items"].as_array().unwrap().len();
    let (ids, pages) = all_pages(&base, "/api/inventory", "items", "id", 3).await;
    assert_eq!((ids.len(), pages), (total, total.div_ceil(3)));
    let (_, page) = call(&base, "GET", "/api/inventory?limit=1", "viewer", None).await;
    assert_eq!(page["shadow"], whole["shadow"]);
}

#[tokio::test]
async fn endpoint_devices_are_rows_paged_by_id_with_totals_on_the_first_page() {
    let rt = runtime(&[]).await;
    let extra = format!(
        "[endpoints]\npolicy_keys = [{{ kid = \"platform-1\", public_key = \"{}\" }}]\n",
        public_key(&SIGNER)
    );
    let (base, tower) = tower(&rt, &extra).await;
    let mut ids = Vec::new();
    for seed in 1..=5 {
        let key = enroll(&base, seed).await;
        send(&base, &key, 1, None).await;
        ids.push(key.device_id());
    }
    ids.sort();

    let (_, first) = call(&base, "GET", "/api/endpoints?limit=2", "viewer", None).await;
    assert_eq!(first["totals"]["devices"], 5, "{first}");
    let (rows, pages) = all_pages(&base, "/api/endpoints", "devices", "id", 2).await;
    assert_eq!(rows, ids.iter().map(|i| json!(i)).collect::<Vec<_>>());
    assert_eq!(pages, 3);
    let cursor = first["next_cursor"].as_str().unwrap();
    let (_, second) = call(
        &base,
        "GET",
        &format!("/api/endpoints?limit=2&cursor={cursor}"),
        "viewer",
        None,
    )
    .await;
    assert!(second["totals"].is_null());

    // A device enrolled between pages, before the cursor, does not shift the rest.
    let seed = (30..=u8::MAX)
        .find(|s| DeviceKey::from_seed([*s; 32]).device_id() < ids[1])
        .unwrap();
    let late = enroll(&base, seed).await.device_id();
    let (_, again) = call(
        &base,
        "GET",
        &format!("/api/endpoints?limit=2&cursor={cursor}"),
        "viewer",
        None,
    )
    .await;
    assert_eq!(again["devices"], second["devices"], "late device {late}");

    // Each device is its own document; the registry document holds none.
    let store = tower.records.store();
    let row = DocKey::new("tower", DocKind::Governance, format!("device/{}", ids[0]));
    assert_eq!(
        store.get(&row).await.unwrap().unwrap().body["items"]["coverage"],
        "protected"
    );
    let registry = DocKey::new("tower", DocKind::Governance, "endpoints");
    assert!(store.get(&registry).await.unwrap().unwrap().body["items"]["devices"].is_null());
}

#[tokio::test]
async fn devices_in_the_registry_document_move_to_their_own_rows_once() {
    let rt = runtime(&[]).await;
    let (base, tower) = tower(&rt, "").await;
    // Two devices as an earlier version kept them, beside a token it had issued.
    let (kept, revoked) = (DeviceKey::from_seed([21; 32]), DeviceKey::from_seed([22; 32]));
    let record = |k: &DeviceKey| {
        json!({"public_key": k.public_key(), "hostname": "legacy-host", "os": "linux", "version": "0.1.0",
            "user": null, "enrolled_at": AT, "enrollment_id": "tok_1", "enrolled_by": "oncall-a"})
    };
    let mut devices = serde_json::Map::new();
    devices.insert(kept.device_id(), record(&kept));
    devices.insert(revoked.device_id(), record(&revoked));
    let legacy = json!({"items": {"enrollments": {"tok_1": {"note": "old"}}, "devices": devices}, "seq": 3});
    let store = tower.records.store();
    let registry = DocKey::new("tower", DocKind::Governance, "endpoints");
    store.create(&registry, &legacy).await.unwrap();

    // Before migration, reads fall back to the registry document and reports work.
    let (_, page) = call(&base, "GET", "/api/endpoints", "viewer", None).await;
    assert_eq!(page["totals"]["devices"], 2, "{page}");
    send(&base, &kept, 1, None).await;
    let (status, one) = call(
        &base,
        "GET",
        &format!("/api/endpoints/{}", kept.device_id()),
        "viewer",
        None,
    )
    .await;
    assert_eq!((status, &one["device"]["coverage"]), (200, &json!("protected")));
    // A write to a device not yet moved moves the registry's devices first.
    let path = format!("/api/endpoints/{}/revoke", revoked.device_id());
    let (status, _) = call(
        &base,
        "POST",
        &path,
        "oncall-a",
        Some(json!({"reason": "laptop was lost"})),
    )
    .await;
    assert_eq!(status, 200);
    let after = store.get(&registry).await.unwrap().unwrap().body;
    assert!(after["items"]["devices"].is_null(), "{after}");
    assert_eq!(after["items"]["enrollments"]["tok_1"]["note"], "old");

    // Migration is idempotent, and nothing is lost.
    assert_eq!(towerd::ops::device_rows::migrate(&tower).await.unwrap(), 0);
    tower.migrate_endpoint_devices().await;
    let (_, page) = call(&base, "GET", "/api/endpoints", "viewer", None).await;
    assert_eq!(
        (&page["totals"]["devices"], &page["totals"]["revoked"]),
        (&json!(1), &json!(1))
    );
    let (status, _) = call(
        &base,
        "POST",
        "/api/endpoints/report",
        "",
        Some(report(
            &revoked,
            1,
            None,
            contextos_endpoint::coverage::Status::Protected,
        )),
    )
    .await;
    assert_eq!(status, 403);
    let (_, journal) = call(&base, "GET", "/api/journal?limit=500", "viewer", None).await;
    let kinds: Vec<&str> = journal["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["kind"].as_str())
        .collect();
    assert_eq!(
        kinds.iter().filter(|k| **k == "endpoint_devices_migrated").count(),
        1,
        "{kinds:?}"
    );
    assert!(kinds.contains(&"endpoint_revoked") && kinds.contains(&"endpoint_state_changed"));
}

#[tokio::test]
async fn findings_page_by_id_with_the_matching_total() {
    let entries: Vec<_> = ["agt_a", "agt_b", "agt_c"]
        .iter()
        .enumerate()
        .map(|(i, a)| admitted(&format!("r{i}"), a))
        .collect();
    let rt = runtime(&entries).await;
    let (base, _tower) = tower(&rt, "").await;
    let (_, whole) = call(&base, "GET", "/api/findings", "viewer", None).await;
    let total = whole["total"].as_u64().unwrap();
    assert!(total >= 3, "undeclared agents are findings: {whole}");
    assert!(whole["next_cursor"].is_null());
    let mut expected: Vec<Value> = whole["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["id"].clone())
        .collect();
    expected.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
    let (ids, pages) = all_pages(&base, "/api/findings", "findings", "id", 2).await;
    assert_eq!(ids, expected);
    assert_eq!(pages, usize::try_from(total).unwrap().div_ceil(2));
    // A cursor for another list is refused.
    let (_, agents) = call(&base, "GET", "/api/agents?limit=1", "viewer", None).await;
    let foreign = agents["next_cursor"].as_str().unwrap();
    let (status, _) = call(&base, "GET", &format!("/api/findings?cursor={foreign}"), "viewer", None).await;
    assert_eq!(status, 422);
}
