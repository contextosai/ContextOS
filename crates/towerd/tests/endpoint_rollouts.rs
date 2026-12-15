//! Exercise the real Tower router, device signatures, assignment replies and journal.
#[path = "harness/devices.rs"]
mod devices;
mod harness;
#[path = "endpoint_rollouts/large_fleet.rs"]
mod large_fleet;

use contextos_endpoint::bundle::{Bundle, public_key};
use contextos_endpoint::coverage::Status;
use contextos_endpoint::fleet::{DeviceKey, REPORT_SCHEMA, Report};
use contextos_endpoint::policy::Policy;
use devices::*;
use harness::{call, runtime, tower};
use serde_json::{Value, json};

const ROOT: &str = "/api/endpoints/rollouts";
const OP: &str = "oncall-a";

async fn setup(extra: &str) -> String {
    let rt = runtime(&[]).await;
    let config = format!(
        "[endpoints]\npolicy_keys = [{{ kid = \"k\", public_key = \"{}\" }}]\n{extra}",
        public_key(&SIGNER)
    );
    tower(&rt, &config).await.0
}

async fn upload(base: &str, id: &str) -> Bundle {
    let policy = Policy::parse(&format!("id = \"{id}\"\nmode = \"enforce\"")).unwrap();
    let bundle = Bundle::sign(policy, "platform", "k", &SIGNER, now(), 86400);
    let (status, r) = call(base, "POST", "/api/endpoints/policies", OP, Some(json!(bundle))).await;
    assert_eq!(status, 200, "{r}");
    bundle
}

async fn preview(base: &str, bundle: &Bundle, pilot: &[String]) -> Value {
    let (s, v) = call(
        base,
        "POST",
        &format!("{ROOT}/preview"),
        OP,
        Some(json!({
            "digest": bundle.signing_digest(), "pilot": pilot
        })),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    v
}

fn proposal(preview: &Value) -> Value {
    json!({"digest":preview["plan"]["digest"], "pilot":preview["plan"]["pilot"],
        "plan_digest":preview["plan_digest"], "ticket":"CHG-489", "note":"Block unapproved tools"})
}

async fn submit(base: &str, v: &Value) -> String {
    let (s, r) = call(base, "POST", ROOT, OP, Some(proposal(v))).await;
    assert_eq!(s, 200, "{r}");
    format!("{ROOT}/{}", r["id"].as_str().unwrap())
}

async fn act(base: &str, id: &str, state: &str, action: &str, who: &str, expected: u16) {
    let (s, r) = call(
        base,
        "POST",
        &format!("{id}/{action}"),
        who,
        Some(json!({"state":state,"note":"Change window open"})),
    )
    .await;
    assert_eq!(s, expected, "{action}: {r}");
}

async fn begin(base: &str, id: &str) {
    act(base, id, "pending", "approve", "risk-a", 200).await;
    act(base, id, "approved", "start", OP, 200).await;
}

async fn inbox(base: &str, key: &str) -> Value {
    let (s, v) = call(base, "GET", "/api/inbox", key, None).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["open"], 0, "rollout work must not inflate runtime escalations");
    v["rollout"].clone()
}

async fn observe(base: &str, device: &DeviceKey, seq: u64, release: &Bundle, broken: bool) {
    let raw = report(device, seq, Some(&release.signing_digest()), Status::Protected);
    let mut body: Report = serde_json::from_value(raw["body"].clone()).unwrap();
    body.policy.policy_digest.clone_from(&release.policy_digest);
    body.policy.valid_until = Some(release.valid_until);
    if broken {
        body.health_failed.push("probe".into());
    }
    let (s, r) = call(
        base,
        "POST",
        "/api/endpoints/report",
        "",
        Some(json!(device.sign(REPORT_SCHEMA, body).unwrap())),
    )
    .await;
    assert_eq!(s, 200, "{r}");
}

#[tokio::test]
async fn preview_is_read_only_and_bound_to_the_approved_scope() {
    let base = setup("").await;
    let first = upload(&base, "first").await;
    let v = preview(&base, &first, &[]).await;
    assert_eq!(v["plan"]["kind"], "bootstrap");
    let (_, list) = call(&base, "GET", ROOT, "viewer", None).await;
    assert_eq!(list["rollouts"], json!([]));
    let other = upload(&base, "other").await;
    let mut tampered = proposal(&v);
    tampered["digest"] = json!(other.signing_digest());
    assert_eq!(call(&base, "POST", ROOT, OP, Some(tampered)).await.0, 409);
    assert_eq!(call(&base, "POST", ROOT, "viewer", Some(proposal(&v))).await.0, 403);
    let id = submit(&base, &v).await;
    act(&base, &id, "pending", "start", OP, 409).await;
    act(&base, &id, "pending", "approve", OP, 403).await;
    act(&base, &id, "pending", "reject", "risk-b", 200).await;
    act(&base, &id, "pending", "approve", "risk-a", 409).await;
    let (_, releases) = call(&base, "GET", "/api/endpoints/policies", "viewer", None).await;
    assert!(releases["fleet"].is_null());
}

#[tokio::test]
async fn enforced_rollout_drives_real_devices_and_records_rollback() {
    let base = setup("require_rollout = true\nrollout_observation_seconds = 0").await;
    let a = enroll(&base, 1).await;
    let b = enroll(&base, 2).await;
    let first = upload(&base, "baseline").await;
    let next = upload(&base, "restricted").await;
    let digest = next.signing_digest();
    for (method, path, body) in [
        ("PUT", "/api/endpoints/policy".to_string(), json!(next)),
        (
            "POST",
            format!("/api/endpoints/policies/{digest}/publish"),
            json!({"note":"quick fix"}),
        ),
        (
            "POST",
            format!("/api/endpoints/policies/{digest}/publish"),
            json!({"note":"quick fix","devices":[b.device_id()]}),
        ),
        (
            "POST",
            "/api/endpoints/enrollments".into(),
            json!({"note":"new hires","release":digest}),
        ),
    ] {
        let (s, r) = call(&base, method, &path, OP, Some(body)).await;
        assert_eq!(s, 409, "{r}");
        assert_eq!(r["error"]["code"], "rollout_required");
    }
    let initial = submit(&base, &preview(&base, &first, &[]).await).await;
    assert_eq!(inbox(&base, "risk-a").await["action"], "review");
    let (_, scoped) = call(&base, "GET", "/api/inbox?team=payments", "risk-a", None).await;
    assert_eq!(scoped["rollout_unavailable"], false);
    assert!(scoped["rollout"].is_null());
    assert!(inbox(&base, OP).await.is_null());
    assert!(inbox(&base, "viewer").await.is_null());
    act(&base, &initial, "pending", "approve", "risk-a", 200).await;
    assert!(inbox(&base, "risk-a").await.is_null());
    assert_eq!(inbox(&base, OP).await["action"], "start");
    act(&base, &initial, "approved", "start", OP, 200).await;
    assert_eq!(inbox(&base, OP).await["action"], "verify");
    let pilot = [a.device_id()];
    let v = preview(&base, &next, &pilot).await;
    assert_eq!(v["impact"]["eligible"], 2);
    assert_eq!(v["plan"]["previous"], first.signing_digest());
    assert!(
        v["changes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["field"] == "policy.id" && d["after"] == "restricted")
    );
    let id = submit(&base, &v).await;
    assert_eq!(call(&base, "POST", ROOT, OP, Some(proposal(&v))).await.0, 409);
    // A report received before the pilot starts cannot satisfy its gate.
    observe(&base, &a, 1, &next, false).await;
    begin(&base, &id).await;
    assert_eq!(inbox(&base, OP).await["action"], "observe");
    act(&base, &id, "pilot", "promote", OP, 409).await;
    assert_eq!(send(&base, &a, 2, None).await["policy"], json!(next));
    assert_eq!(send(&base, &b, 1, None).await["policy"], json!(first));
    observe(&base, &a, 3, &next, true).await;
    assert_eq!(inbox(&base, OP).await["action"], "investigate");
    act(&base, &id, "pilot", "promote", OP, 409).await;
    let (_, detail) = call(&base, "GET", &id, "viewer", None).await;
    assert_eq!(detail["gate"]["devices"][0]["reason"], "health_failed", "{detail}");
    observe(&base, &a, 4, &next, false).await;
    assert_eq!(inbox(&base, OP).await["action"], "promote");
    let (_, detail) = call(&base, "GET", &id, "viewer", None).await;
    assert_eq!(detail["gate"]["ready"], true, "{detail}");
    let path = format!("{id}/promote");
    let promote = |who| {
        call(
            &base,
            "POST",
            &path,
            who,
            Some(json!({"state":"pilot","note":"Verified pilot"})),
        )
    };
    let (one, two) = tokio::join!(promote(OP), promote("oncall-b"));
    assert!(matches!((one.0, two.0), (200, 409) | (409, 200)));
    assert_eq!(send(&base, &b, 2, None).await["policy"], json!(next));
    act(&base, &id, "pilot", "rollback", OP, 409).await;
    act(&base, &id, "promoted", "rollback", OP, 200).await;
    assert_eq!(send(&base, &a, 5, None).await["policy"], json!(first));
    assert_eq!(send(&base, &b, 3, None).await["policy"], json!(first));
    send(&base, &a, 6, Some(&first.signing_digest())).await;
    send(&base, &b, 4, Some(&first.signing_digest())).await;
    assert!(inbox(&base, OP).await.is_null());
    let (_, detail) = call(&base, "GET", &id, "viewer", None).await;
    assert_eq!(detail["rollout"]["state"], "rolled_back");
    assert_eq!(detail["rollout"]["history"].as_array().unwrap().len(), 5);
    let (_, journal) = call(&base, "GET", "/api/journal?limit=500", "viewer", None).await;
    for kind in ["requested", "approved", "started", "promoted", "rolled_back"] {
        assert!(
            journal["entries"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["kind"] == format!("endpoint_rollout_{kind}"))
        );
    }
}

#[tokio::test]
async fn a_revoked_pilot_can_be_withdrawn_without_changing_another_groups_pin() {
    let base = setup("").await;
    let a = enroll(&base, 3).await;
    let pinned = enroll(&base, 4).await;
    let first = upload(&base, "standard").await;
    let own = upload(&base, "lab").await;
    let next = upload(&base, "new").await;
    let first_path = format!("/api/endpoints/policies/{}/publish", first.signing_digest());
    let pin_path = format!("/api/endpoints/policies/{}/publish", own.signing_digest());
    assert_eq!(
        call(&base, "POST", &first_path, OP, Some(json!({"note":"baseline"})))
            .await
            .0,
        200
    );
    assert_eq!(
        call(
            &base,
            "POST",
            &pin_path,
            OP,
            Some(json!({"note":"lab only","devices":[pinned.device_id()]}))
        )
        .await
        .0,
        200
    );
    let (s, targets) = call(
        &base,
        "GET",
        &format!("{ROOT}/targets?q=macos&pending=true"),
        "viewer",
        None,
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(targets["total"], 1);
    assert_eq!(targets["devices"][0]["id"], a.device_id());
    for pilot in [
        json!([]),
        json!([pinned.device_id()]),
        json!([a.device_id(), a.device_id()]),
        json!(["unknown"]),
    ] {
        let (s, _) = call(
            &base,
            "POST",
            &format!("{ROOT}/preview"),
            OP,
            Some(json!({
                "digest":next.signing_digest(),"pilot":pilot
            })),
        )
        .await;
        assert!(matches!(s, 409 | 422));
    }
    let v = preview(&base, &next, &[a.device_id()]).await;
    assert_eq!(v["impact"]["pinned"], 1);
    let id = submit(&base, &v).await;
    begin(&base, &id).await;
    assert_eq!(
        call(&base, "POST", &first_path, OP, Some(json!({"note":"publish again"})))
            .await
            .0,
        409
    );
    assert_eq!(
        call(&base, "PUT", "/api/endpoints/policy", OP, Some(json!(own)))
            .await
            .0,
        409
    );
    let follow = json!({"devices":[a.device_id()],"note":"unpin this device"});
    assert_eq!(
        call(&base, "POST", "/api/endpoints/policies/follow-fleet", OP, Some(follow))
            .await
            .0,
        409
    );
    observe(&base, &a, 1, &next, false).await;
    let (_, detail) = call(&base, "GET", &id, "viewer", None).await;
    assert_eq!(detail["gate"]["devices"][0]["reason"], "observing");
    let revoke = format!("/api/endpoints/{}/revoke", a.device_id());
    assert_eq!(
        call(
            &base,
            "POST",
            &revoke,
            OP,
            Some(json!({"reason":"retired test machine"}))
        )
        .await
        .0,
        200
    );
    act(&base, &id, "pilot", "promote", OP, 409).await;
    act(&base, &id, "pilot", "rollback", OP, 200).await;
    assert_eq!(send(&base, &pinned, 1, None).await["policy"], json!(own));
    let (_, list) = call(&base, "GET", ROOT, "viewer", None).await;
    assert_eq!(list["impact"]["fleet"], first.signing_digest());
    assert!(list["open_rollout"].is_null());
}

#[tokio::test]
async fn while_review_is_open_only_fleet_enrollment_is_allowed() {
    let base = setup("").await;
    let release = upload(&base, "new").await;
    let path = "/api/endpoints/enrollments";
    let token = json!({"note":"managed laptops", "release":release.signing_digest(),"uses":1});
    let (s, issued) = call(&base, "POST", path, OP, Some(token.clone())).await;
    assert_eq!(s, 201, "{issued}");
    let key = DeviceKey::from_seed([48; 32]);
    let body = enrollment(&key, issued["token"].as_str().unwrap());
    let enroll_path = "/api/endpoints/enroll";
    let id = submit(&base, &preview(&base, &release, &[]).await).await;
    assert_eq!(call(&base, "POST", path, OP, Some(token)).await.0, 409);
    assert_eq!(call(&base, "POST", enroll_path, "", Some(body.clone())).await.0, 403);
    enroll(&base, 49).await;
    act(&base, &id, "pending", "cancel", OP, 200).await;
    // The refusal must preserve the single use of this token.
    let (s, reply) = call(&base, "POST", enroll_path, "", Some(body)).await;
    assert_eq!(s, 201, "{reply}");
    assert_eq!(reply["policy"], json!(release));
}

#[tokio::test]
async fn an_admin_cannot_review_their_own_request_or_upload() {
    let hash = contextosd::auth::hash_api_key("independent");
    let base = setup(&format!(
        "[[api_keys]]\nkey_sha256 = \"{hash}\"\nprincipal_id = \"oncall-a\"\nroles = [\"admin\"]"
    ))
    .await;
    let first = upload(&base, "first").await;
    let v = preview(&base, &first, &[]).await;
    let id = submit(&base, &v).await;
    act(&base, &id, "pending", "approve", "independent", 403).await;
    act(&base, &id, "pending", "cancel", OP, 200).await;
    let (s, request) = call(&base, "POST", ROOT, "oncall-b", Some(proposal(&v))).await;
    assert_eq!(s, 200);
    let id = format!("{ROOT}/{}", request["id"].as_str().unwrap());
    assert!(
        inbox(&base, "independent").await.is_null(),
        "the admin uploaded the release"
    );
    act(&base, &id, "pending", "approve", "independent", 403).await;
    act(&base, &id, "pending", "approve", "risk-a", 200).await;
    act(&base, &id, "approved", "cancel", OP, 200).await;
}

#[tokio::test]
async fn pilot_requires_matching_profile_post_start_evidence_and_the_selected_protection_level() {
    let base = setup("rollout_require_protected = true\nrollout_observation_seconds = 0").await;
    let key = enroll(&base, 5).await;
    let first = upload(&base, "baseline").await;
    begin(&base, &submit(&base, &preview(&base, &first, &[]).await).await).await;
    let next = upload(&base, "prod").await;
    let v = preview(&base, &next, &[key.device_id()]).await;
    assert_eq!(v["plan"]["require_protected"], true);
    let id = submit(&base, &v).await;
    begin(&base, &id).await;
    for (sequence, reason) in [
        (1, "predates_pilot"),
        (2, "policy_mismatch"),
        (3, "partial_coverage"),
        (4, "unverified"),
        (5, "ready"),
    ] {
        let raw = report(&key, sequence, Some(&next.signing_digest()), Status::Protected);
        let mut r: Report = serde_json::from_value(raw["body"].clone()).unwrap();
        r.policy.policy_digest.clone_from(&next.policy_digest);
        r.policy.valid_until = Some(next.valid_until);
        match sequence {
            1 => r.sent_at -= 120,
            2 => r.profile = contextos_endpoint::policy::Profile::Managed,
            3 => r.integrations[0].status = Status::PartiallyProtected,
            4 => r.unverified.push("state".into()),
            _ => {}
        }
        let (s, resp) = call(
            &base,
            "POST",
            "/api/endpoints/report",
            "",
            Some(json!(key.sign(REPORT_SCHEMA, r).unwrap())),
        )
        .await;
        assert_eq!(s, 200, "{resp}");
        let (_, detail) = call(&base, "GET", &id, "viewer", None).await;
        assert_eq!(detail["gate"]["devices"][0]["reason"], reason);
        if sequence < 5 {
            act(&base, &id, "pilot", "promote", OP, 409).await;
        }
    }
    act(&base, &id, "pilot", "promote", OP, 200).await;
}

#[tokio::test]
async fn suspension_has_a_review_but_no_intermediate_pilot_or_unilateral_restore() {
    let base = setup("require_rollout = true").await;
    let first = upload(&base, "normal").await;
    begin(&base, &submit(&base, &preview(&base, &first, &[]).await).await).await;
    let key = enroll(&base, 6).await;
    let mut suspended = first.clone();
    suspended.suspended = true;
    suspended.resign(&SIGNER);
    assert_eq!(
        call(&base, "POST", "/api/endpoints/policies", OP, Some(json!(suspended)))
            .await
            .0,
        200
    );
    let v = preview(&base, &suspended, &[]).await;
    assert_eq!(v["plan"]["kind"], "suspend");
    let id = submit(&base, &v).await;
    act(&base, &id, "pending", "start", OP, 409).await;
    begin(&base, &id).await;
    assert_eq!(send(&base, &key, 1, None).await["policy"], json!(suspended));
    act(&base, &id, "promoted", "rollback", OP, 409).await;
}

#[tokio::test]
async fn a_pilot_cannot_quietly_target_the_entire_multi_device_fleet() {
    let base = setup("require_rollout = true").await;
    let first = upload(&base, "normal").await;
    begin(&base, &submit(&base, &preview(&base, &first, &[]).await).await).await;
    let a = enroll(&base, 11).await;
    let b = enroll(&base, 12).await;
    let next = upload(&base, "pilot").await;
    let scope = json!({"digest":next.signing_digest(),"pilot":[a.device_id(),b.device_id()]});
    let (s, v) = call(&base, "POST", &format!("{ROOT}/preview"), OP, Some(scope)).await;
    assert_eq!(s, 409, "{v}");
    let id = submit(&base, &preview(&base, &next, &[a.device_id()]).await).await;
    act(&base, &id, "pending", "approve", "risk-a", 200).await;
    let revoke = format!("/api/endpoints/{}/revoke", b.device_id());
    assert_eq!(
        call(
            &base,
            "POST",
            &revoke,
            OP,
            Some(json!({"reason":"retired the last non-pilot device"}))
        )
        .await
        .0,
        200
    );
    act(&base, &id, "approved", "start", OP, 409).await;
    act(&base, &id, "approved", "cancel", OP, 200).await;
}

#[tokio::test]
async fn postgres_reopens_a_pilot_and_serializes_competing_tower_replicas() {
    use contextos_audit::AuditSigner;
    use contextos_store::postgres::PostgresStore;
    use std::sync::Arc;
    use towerd::{Config, Tower, api};

    async fn replica(url: &str, initial: bool) -> (String, tokio::task::JoinHandle<()>) {
        let cfg = Config::parse(&format!(
            r#"
        [server]
        listen="127.0.0.1:0"
        development=true
        [journal]
        key_id="drill"
        signing_seed_env="UNUSED"
        [endpoints]
        policy_keys=[{{kid="k",public_key="{}"}}]
        require_rollout=true
        rollout_observation_seconds=0
        [[api_keys]]
        key_sha256="{}"
        principal_id="ops"
        roles=["operator"]
        [[api_keys]]
        key_sha256="{}"
        principal_id="reviewer"
        roles=["risk"]
        "#,
            public_key(&SIGNER),
            contextosd::auth::hash_api_key(OP),
            contextosd::auth::hash_api_key("risk-a")
        ))
        .unwrap();
        let listener = tokio::net::TcpListener::bind(cfg.server.listen).await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let store = Arc::new(PostgresStore::connect(url, 4).await.unwrap());
        store.migrate().await.unwrap();
        let tower = Tower::build(
            cfg,
            store.clone(),
            (*store).clone(),
            AuditSigner::from_seed("drill", [14; 32]),
            None,
        )
        .unwrap();
        if initial {
            assert!(
                tower.records.load("endpoints").await.unwrap().is_null(),
                "use a fresh disposable database"
            );
            let at = towerd::collector::wall_clock();
            tower
                .records
                .change("endpoints", "test_seed", json!({}), &at, |items| {
                    large_fleet::inventory(items, &at);
                    Ok(())
                })
                .await
                .unwrap();
        }
        let app = api::router(Arc::new(tower));
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (base, server)
    }

    // This test needs a dedicated empty database. Tower owns one registry per store.
    let Ok(url) = std::env::var("CONTEXTOS_ROLLOUT_TEST_DATABASE_URL") else {
        return;
    };
    let (base, server) = replica(&url, true).await;
    let a = enroll(&base, 91).await;
    let other = enroll(&base, 92).await;
    let first = upload(&base, "baseline").await;
    begin(&base, &submit(&base, &preview(&base, &first, &[]).await).await).await;
    let next = upload(&base, "next").await;
    let id = submit(&base, &preview(&base, &next, &[a.device_id()]).await).await;
    begin(&base, &id).await;
    observe(&base, &a, 1, &next, false).await;
    server.abort();
    let _ = server.await;

    let (left, _left_server) = replica(&url, false).await;
    let (right, _right_server) = replica(&url, false).await;
    let (s, detail) = call(&left, "GET", &id, OP, None).await;
    assert_eq!(s, 200);
    assert_eq!(detail["gate"]["ready"], true);
    assert_eq!(detail["impact"]["eligible"], 10_002);
    assert_eq!(inbox(&right, OP).await["action"], "promote");
    let path = format!("{id}/promote");
    let note = json!({"state":"pilot","note":"Verified after restart"});
    let (l, r) = tokio::join!(
        call(&left, "POST", &path, OP, Some(note.clone())),
        call(&right, "POST", &path, OP, Some(note))
    );
    assert!(matches!((l.0, r.0), (200, 409) | (409, 200)), "{l:?} {r:?}");
    assert_eq!(send(&right, &other, 1, None).await["policy"], json!(next));
    act(&left, &id, "promoted", "rollback", OP, 200).await;
    assert_eq!(send(&right, &other, 2, None).await["policy"], json!(first));
}
