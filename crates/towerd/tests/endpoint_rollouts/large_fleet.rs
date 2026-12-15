//! Inventory and assignment boundaries. This seeds registry rows directly,
//! leaving device authentication and report handling to the signed fixtures.
use super::*;

pub(super) fn inventory(items: &mut Value, at: &str) {
    for i in 0..10_000 {
        items["devices"][format!("dev_{i:05}")] = json!({
            "hostname":format!("laptop-{i:05}"), "os":"linux", "version":"1.0",
            "enrolled_at":at, "enrolled_by":"platform", "enrollment_id":"engineering",
            "coverage":"protected"
        });
    }
}

async fn page(base: &str, query: &str, total: u64) -> Vec<String> {
    let path = format!("{ROOT}/targets?{query}");
    let (status, result) = call(base, "GET", &path, OP, None).await;
    assert_eq!(status, 200);
    assert_eq!(result["total"], total);
    let devices = result["devices"].as_array().unwrap();
    assert!(devices.len() <= 50);
    devices.iter().map(|d| d["id"].as_str().unwrap().into()).collect()
}

#[tokio::test]
async fn ten_thousand_devices_keep_the_reviewed_pilot_distinct_from_pins_and_revocations() {
    let rt = runtime(&[]).await;
    let config = format!(
        "[endpoints]\nrequire_rollout=true\npolicy_keys=[{{kid='k',public_key='{}'}}]",
        public_key(&SIGNER)
    );
    let (base, service) = tower(&rt, &config).await;
    let baseline = upload(&base, "standard").await;
    let first = submit(&base, &preview(&base, &baseline, &[]).await).await;
    begin(&base, &first).await;
    let digest = baseline.signing_digest();
    let candidate = upload(&base, "engineering").await;
    let at = towerd::collector::wall_clock();
    service
        .records
        .change("endpoints", "test_seed", json!({}), &at, |items| {
            inventory(items, &at);
            for i in 0..4000 {
                let id = format!("dev_{i:05}");
                match i {
                    0..500 => items["device_policies"][&id] = json!(digest),
                    500..1000 => items["devices"][&id]["revoked"] = json!({"at":at}),
                    _ => items["devices"][&id]["applied_bundle"] = json!(digest),
                }
            }
            Ok(())
        })
        .await
        .unwrap();

    let (status, list) = call(&base, "GET", ROOT, OP, None).await;
    assert_eq!(status, 200);
    let usage = &list["registry"];
    assert_eq!(usage["max_bytes"], 16_777_216);
    assert_eq!(usage["max_values"], 500_000);
    assert!(usage["item_bytes"].as_u64().unwrap() > 1_048_576);
    assert!(usage["item_values"].as_u64().unwrap() > 80_000);
    let task = inbox(&base, OP).await;
    assert_eq!(
        (task["completed"].as_u64(), task["total"].as_u64()),
        (Some(3000), Some(9000))
    );
    let tail = page(&base, "pending=true&offset=5998", 6000).await;
    assert_eq!(tail, ["dev_09998", "dev_09999"]);
    let mut ids = Vec::new();
    for offset in [0, 50, 100, 150] {
        let query = format!("q=LAPTOP-01&offset={offset}");
        ids.extend(page(&base, &query, 1000).await);
    }
    assert_eq!(ids, (1000..1200).map(|i| format!("dev_{i:05}")).collect::<Vec<_>>());
    let mut oversized = ids.clone();
    oversized.push("dev_01200".into());
    let body = json!({"digest":candidate.signing_digest(), "pilot":oversized});
    assert_eq!(
        call(&base, "POST", &format!("{ROOT}/preview"), OP, Some(body)).await.0,
        422
    );

    let plan = preview(&base, &candidate, &ids).await;
    assert_eq!(
        plan["impact"],
        json!({"eligible":9000,"pinned":500,"revoked":500,"applied":3000,"fleet":digest})
    );
    let id = submit(&base, &plan).await;
    begin(&base, &id).await;
    let live = service.records.load("endpoints").await.unwrap();
    let assigned = live["device_policies"].as_object().unwrap();
    assert_eq!(assigned.len(), 700);
    let next = candidate.signing_digest();
    assert!(ids.iter().all(|id| assigned[id] == next));
    assert_eq!(live["policy"]["digest"], digest);
    assert_eq!(page(&base, "offset=0", 8800).await[0], "dev_01200");
    act(&base, &id, "pilot", "promote", OP, 409).await;
    act(&base, &id, "pilot", "rollback", OP, 200).await;
    let restored = service.records.load("endpoints").await.unwrap();
    assert_eq!(restored["device_policies"].as_object().unwrap().len(), 500);
    assert_eq!(restored["device_policies"]["dev_00001"], digest);
    assert_eq!(restored["policy"]["digest"], digest);
}
