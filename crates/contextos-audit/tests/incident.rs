use contextos_audit::{AuditEntry, AuditSigner, KeyRing, incident, next_entry};
use contextos_contract::canonical::sha256_canonical;
use serde_json::{Value, json};

const T: &str = "tenant";
const AT: &str = "2026-12-12T10:00:00Z";

fn id() -> String {
    let hash = sha256_canonical(&json!([T, "run", 0])).unwrap();
    format!("wq_{}", &hash[7..39])
}

fn keys() -> KeyRing {
    let mut ring = KeyRing::new();
    ring.insert("old", AuditSigner::from_seed("old", [1; 32]).verifying_key());
    ring.insert("new", AuditSigner::from_seed("new", [2; 32]).verifying_key());
    ring
}

fn sign(rows: Vec<(&str, Value)>) -> Vec<AuditEntry> {
    let old = AuditSigner::from_seed("old", [1; 32]);
    let new = AuditSigner::from_seed("new", [2; 32]);
    let mut entries = Vec::new();
    for (kind, payload) in rows {
        let signer = if entries.len() < 5 { &old } else { &new };
        entries.push(next_entry(entries.last(), T, kind, payload, AT, signer).unwrap());
    }
    entries
}

fn rows() -> Vec<(&'static str, Value)> {
    let prior =
        json!({"revision":0,"executor_generation":1,"statement_sha256":sha256_canonical(&json!("old")).unwrap()});
    let measurement =
        json!({"revision":1,"executor_generation":1,"statement_sha256":sha256_canonical(&json!("new")).unwrap()});
    let opened = json!({"escalation_id":id(),"operation_id":id(),"run_id":"run","trace_id":"trace","tenant_id":T,
        "status":"opening","agent_id":"agent","capability_id":"workload.identity","opened_at":AT,
        "quarantine":{"escalation_id":id(),"reason":"workload_attestation_expired","revision":0,"since":AT},
        "reason_codes":["workload_quarantined","workload_attestation_expired"]});
    let renewal = json!({"run_id":"run","agent_id":"agent","principal_id":"executor","previous":prior,
        "current":measurement,"verified_kid":"platform","measured_at":AT,"expires_at":"2026-12-12T11:00:00Z",
        "certificate_rotated":false});
    let mut refreshed = renewal.clone();
    refreshed["authorization_sequence"] = json!(2);
    let mut review = json!({"run_id":"run","escalation_id":id(),"agent_id":"agent","by":"ops","reason":"reviewed",
        "current":measurement});
    // Executor takeover after renewal preserves the proof but advances the generation.
    review["current"]["executor_generation"] = json!(2);
    let mut released = review.clone();
    released["authorization_sequence"] = json!(7);
    vec![
        ("run_admitted", json!({"unrelated":"sensitive"})),
        ("workload_renewal_authorized", renewal),
        ("escalation_opened", opened),
        ("workload_renewed", refreshed),
        ("model_usage", json!({"unrelated":"sensitive"})),
        (
            "workload_recovery_authorized",
            json!({"run_id":"run","escalation_id":id(),"reason":"losing race"}),
        ),
        ("workload_recovery_authorized", review),
        ("workload_quarantine_released", released),
        (
            "escalation_resolved",
            json!({"escalation_id":id(),"run_id":"run","outcome":"handled","by":"ops","reason":"reviewed"}),
        ),
        ("run_completed", json!({"run_id":"run"})),
    ]
}

#[test]
fn late_renewal_and_only_the_winning_authorization_survive_export() {
    let proof = incident::export(&sign(rows()), &keys(), T, &id()).unwrap();
    assert_eq!(proof["entries"].as_array().unwrap().len(), 8);
    assert!(proof["entries"][3]["payload"].is_null());
    assert!(!proof.to_string().contains("sensitive"));
    assert!(!proof.to_string().contains("losing race"));
    let report = incident::verify(&proof, &keys(), T, &id()).unwrap();
    assert_eq!(report["verified"], true);
    assert_eq!(report["authorization_sequence"], 7);
    assert_eq!(report["release_sequence"], 8);
    assert_eq!(report["bundle_sha256"], sha256_canonical(&proof).unwrap());
    assert_eq!(report["executor_generation"], 2);
}

#[test]
fn rejects_tampering_unsigned_metadata_untrusted_keys_and_wrong_case() {
    let proof = incident::export(&sign(rows()), &keys(), T, &id()).unwrap();
    let check = |value: &Value| incident::verify(value, &keys(), T, &id());
    for slot in 0..8 {
        let mut edited = proof.clone();
        edited["entries"][slot]["payload"] = json!({"reason":"changed"});
        assert!(check(&edited).is_err());
        let mut hidden = proof.clone();
        hidden["entries"][slot]["payload"] = Value::Null;
        if !proof["entries"][slot]["payload"].is_null() {
            assert!(check(&hidden).is_err());
        }
        let mut removed = proof.clone();
        removed["entries"].as_array_mut().unwrap().remove(slot);
        assert!(check(&removed).is_err());
        let mut corrupt = proof.clone();
        corrupt["entries"][slot]["signature"]["sig"] = json!("invalid");
        assert!(check(&corrupt).is_err());
    }
    let mut extra = proof.clone();
    extra["entries"][2]["masked"] = json!({});
    assert!(check(&extra).is_err());
    let mut extra = proof.clone();
    extra["approved_by"] = json!("someone else");
    assert!(check(&extra).is_err());
    let mut reordered = proof.clone();
    reordered["entries"].as_array_mut().unwrap().swap(3, 4);
    assert!(check(&reordered).is_err());
    assert!(incident::verify(&proof, &keys(), "other", &id()).is_err());
    assert!(incident::verify(&proof, &keys(), T, "wq_other").is_err());
    let mut untrusted = keys();
    untrusted.remove("old");
    assert!(incident::verify(&proof, &untrusted, T, &id()).is_err());
    untrusted.insert_retired(
        "old",
        AuditSigner::from_seed("old", [1; 32]).verifying_key(),
        "2026-12-11T00:00:00Z",
    );
    assert!(incident::verify(&proof, &untrusted, T, &id()).is_err());
}

#[test]
fn even_valid_signatures_cannot_substitute_for_the_required_facts() {
    let refused = |rows| assert!(incident::export(&sign(rows), &keys(), T, &id()).is_err());
    refused(rows()[..7].to_vec()); // authorization only
    refused(rows()[..8].to_vec()); // no resolution
    let mut records = rows();
    records[7].1["authorization_sequence"] = json!(6);
    refused(records);
    let mut records = rows();
    records[8].1["run_id"] = json!("other");
    refused(records);
    let mut records = rows();
    for i in [6, 7] {
        records[i].1["by"] = json!("executor");
    }
    refused(records);
    let mut records = rows();
    for i in [1, 3] {
        records[i].1["measured_at"] = json!("2026-12-12T09:59:59Z");
    }
    refused(records);
    let mut records = rows();
    records[2].1["quarantine"]["revision"] = json!(1);
    refused(records);
    let mut records = rows();
    records[3].1["current"]["revision"] = json!(3);
    refused(records);
}

#[test]
fn a_delayed_incident_or_refresh_confirmation_is_supported() {
    let mut records = rows();
    records.swap(2, 3);
    let bundle = incident::export(&sign(records), &keys(), T, &id()).unwrap();
    assert_eq!(
        incident::verify(&bundle, &keys(), T, &id()).unwrap()["opening_sequence"],
        4
    );
    let mut records = rows();
    records.swap(2, 1);
    records[3].1["authorization_sequence"] = json!(3);
    let bundle = incident::export(&sign(records), &keys(), T, &id()).unwrap();
    assert_eq!(
        incident::verify(&bundle, &keys(), T, &id()).unwrap()["opening_sequence"],
        2
    );
}

#[test]
fn long_segments_withhold_unrelated_payloads_beyond_the_single_event_limit() {
    let mut records = rows();
    for _ in 0..800 {
        records.insert(4, ("model_usage", json!({"args":"sensitive"})));
    }
    records[807].1["authorization_sequence"] = json!(807);
    let proof = incident::export(&sign(records), &keys(), T, &id()).unwrap();
    assert!(!proof.to_string().contains("sensitive"));
    let report = incident::verify(&proof, &keys(), T, &id()).unwrap();
    assert_eq!(report["withheld_payloads"], 802);
    assert_eq!(report["release_sequence"], 808);
    assert_eq!(report["bundle_sha256"].as_str().unwrap().len(), 71);
}

mod tower {
    use super::*;
    use contextos_audit::incident::{
        provenance::{self, RecordRef, Trust},
        requirements::RecoveryRequirements,
    };

    fn signer() -> AuditSigner {
        AuditSigner::from_seed("tower-key", [3; 32])
    }

    fn tower_keys() -> KeyRing {
        let mut ring = KeyRing::new();
        ring.insert("tower-key", signer().verifying_key());
        ring
    }

    fn trust<'a>(runtime: &'a KeyRing, journal: &'a KeyRing, id: &'a str) -> Trust<'a> {
        Trust {
            runtime,
            journal,
            tenant: T,
            id,
            source: "eu",
        }
    }

    fn fixture(change: impl FnOnce(&mut Value)) -> (Value, Vec<AuditEntry>) {
        fixture_with_authority(change, None)
    }

    fn fixture_with_authority(change: impl FnOnce(&mut Value), authority: Option<&Value>) -> (Value, Vec<AuditEntry>) {
        with_requirements(change, authority, None)
    }

    fn with_requirements(
        change: impl FnOnce(&mut Value),
        authority: Option<&Value>,
        requirements: Option<&RecoveryRequirements>,
    ) -> (Value, Vec<AuditEntry>) {
        let mut records = rows();
        if let Some(original) = requirements {
            records[2].1["quarantine"]["recovery_requirements"] = json!(original);
            for i in [6, 7] {
                records[i].1["recovery_requirements_sha256"] = json!(original.digest().unwrap());
            }
        }
        let measurement = &records[3].1;
        let mut request = json!({"source":"eu","tenant_id":T,"escalation_id":id(),"run_id":"run",
            "agent":"tenant/agent","agent_id":"agent","capability_id":"workload.identity","resolution":"recover_workload",
            "reason":"reviewed","by":"alex","reviewer_role":"operator","owner":"teamlead","declared_by":null,
            "workload_review":{"state":"review_required","verified_kid":"platform","revision":1,
            "executor_generation":2,"statement_sha256":measurement["current"]["statement_sha256"],
            "measured_at":AT,"expires_at":measurement["expires_at"]}});
        change(&mut request);
        let first = next_entry(
            None,
            "tower",
            "escalation_resolution_requested",
            request.clone(),
            AT,
            &signer(),
        )
        .unwrap();
        let link = json!(RecordRef::from(&first));
        for i in [6, 7] {
            if let Some(value) = authority {
                records[i].1["tower_authorization"] = value.clone();
            }
            records[i].1["tower_review"] = link.clone();
            records[i].1["reason"] = json!("reviewed (via Tower, alex)");
        }
        let runtime = sign(records);
        let mut journal = vec![first];
        let gap = next_entry(
            journal.last(),
            "tower",
            "private",
            json!({"note":"unrelated secret"}),
            AT,
            &signer(),
        )
        .unwrap();
        journal.push(gap);
        request["ok"] = json!(true);
        request["tower_review"] = link;
        request["release_record"] = json!(RecordRef::from(&runtime[7]));
        let result = next_entry(
            journal.last(),
            "tower",
            "escalation_resolution_result",
            request,
            AT,
            &signer(),
        )
        .unwrap();
        journal.push(result);
        (incident::export(&runtime, &keys(), T, &id()).unwrap(), journal)
    }

    #[test]
    fn binds_only_the_review_and_winning_release_across_independent_chains() {
        let (runtime, journal) = fixture(|_| {});
        let (keys, tower_keys, id) = (keys(), tower_keys(), id());
        let trust = trust(&keys, &tower_keys, &id);
        let bundle = provenance::export(&runtime, &journal, &trust).unwrap();
        assert!(!bundle.to_string().contains("unrelated secret"));
        let report = provenance::verify(&bundle, &trust).unwrap();
        assert_eq!(report["tower_reviewer"], "alex");
        assert_eq!(report["reviewer"], "ops");
        assert_eq!(report["tower_request_sequence"], 1);
        assert_eq!(report["tower_result_sequence"], 3);
        assert_eq!(report["bundle_sha256"], sha256_canonical(&bundle).unwrap());
        assert!(incident::verify(&bundle, &keys, T, &id).is_err());
        assert!(provenance::verify(&runtime, &trust).is_err());
        assert!(provenance::export(&runtime, &journal[..2], &trust).is_err());
    }

    #[test]
    fn distinguishes_enforced_approval_from_a_journal_link() {
        let (keys, tower, id) = (keys(), tower_keys(), id());
        let anchors = trust(&keys, &tower, &id);
        let policy = json!({"source":"eu","audience":"prod","control_principal":"ops","max_age_seconds":60});
        let approval = json!({"policy":policy,"kid":"tower-key"});
        let signed = |req: &mut Value| req["workload_review"]["tower_policy"] = policy.clone();
        let (runtime, journal) = fixture_with_authority(signed, Some(&approval));
        let bundle = provenance::export(&runtime, &journal, &anchors).unwrap();
        let report = provenance::verify(&bundle, &anchors).unwrap();
        assert_eq!(report["tower_approval_enforced"], true);
        assert_eq!(report["tower_authorization"], approval);
        let (runtime, journal) = fixture(|_| {});
        let linked = provenance::export(&runtime, &journal, &anchors).unwrap();
        assert_eq!(
            provenance::verify(&linked, &anchors).unwrap()["tower_approval_enforced"],
            false
        );
        for (key, value) in [
            ("source", json!("other")),
            ("control_principal", json!("other")),
            ("audience", json!("dev")),
            ("max_age_seconds", json!(301)),
        ] {
            let mut wrong = approval.clone();
            wrong["policy"][key] = value;
            let (runtime, journal) = fixture_with_authority(signed, Some(&wrong));
            assert!(provenance::export(&runtime, &journal, &anchors).is_err(), "{key}");
        }
        let (runtime, journal) = fixture_with_authority(|_| {}, Some(&approval));
        assert!(provenance::export(&runtime, &journal, &anchors).is_err());
    }

    #[test]
    fn checks_the_original_authority_window_and_actual_journal_key() {
        let (keys, tower, id) = (keys(), tower_keys(), id());
        let anchors = trust(&keys, &tower, &id);
        let policy = provenance::ApprovalPolicy {
            source: "eu".into(),
            audience: "prod".into(),
            control_principal: "ops".into(),
            max_age_seconds: 60,
        };
        let pin = |kid: &str, seed| {
            RecoveryRequirements::capture(
                &id,
                &["ops".to_owned()].into(),
                Some((
                    &policy,
                    &[(kid.to_owned(), contextos_audit::pack_signature::public_key(&seed))].into(),
                )),
            )
            .unwrap()
        };
        let signed = |req: &mut Value| req["workload_review"]["tower_policy"] = json!(policy);
        let approval = json!({"policy":policy,"kid":"tower-key"});
        let requirements = pin("tower-key", [3; 32]);
        let (runtime, journal) = with_requirements(signed, Some(&approval), Some(&requirements));
        let proof = provenance::export(&runtime, &journal, &anchors).unwrap();
        let report = provenance::verify(&proof, &anchors).unwrap();
        assert_eq!(report["tower_approval_pinned"], true);
        assert_eq!(report["recovery_requirements_sha256"], requirements.digest().unwrap());

        // Both chains are correctly signed, but membership at opening is different.
        for original in [pin("tower-key", [4; 32]), pin("other", [3; 32])] {
            let (runtime, journal) = with_requirements(signed, Some(&approval), Some(&original));
            assert!(provenance::export(&runtime, &journal, &anchors).is_err());
        }
        let (legacy, journal) = fixture_with_authority(signed, Some(&approval));
        let proof = provenance::export(&legacy, &journal, &anchors).unwrap();
        assert_eq!(
            provenance::verify(&proof, &anchors).unwrap()["tower_approval_pinned"],
            false
        );

        // The runtime-only verifier can already reject a missing or weakened requirement.
        let mut records = rows();
        records[2].1["quarantine"]["recovery_requirements"] = json!(requirements);
        for i in [6, 7] {
            records[i].1["recovery_requirements_sha256"] = json!(requirements.digest().unwrap());
            records[i].1["tower_review"] = json!(RecordRef::from(&journal[0]));
        }
        assert!(incident::export(&sign(records.clone()), &keys, T, &id).is_err());
        for (field, value) in [
            ("max_age_seconds", json!(61)),
            ("audience", json!("other")),
            ("source", json!("west")),
        ] {
            let mut altered = records.clone();
            for i in [6, 7] {
                altered[i].1["tower_authorization"] = approval.clone();
                altered[i].1["tower_authorization"]["policy"][field] = value.clone();
            }
            assert!(incident::export(&sign(altered), &keys, T, &id).is_err(), "{field}");
        }
    }

    #[test]
    fn direct_release_requires_the_same_opening_digest_and_an_original_reviewer() {
        let original = RecoveryRequirements::capture(&id(), &["ops".to_owned()].into(), None).unwrap();
        let mut events = rows();
        events[2].1["quarantine"]["recovery_requirements"] = json!(original);
        assert!(incident::export(&sign(events.clone()), &keys(), T, &id()).is_err());
        for i in [6, 7] {
            events[i].1["recovery_requirements_sha256"] = json!(original.digest().unwrap());
        }
        incident::export(&sign(events.clone()), &keys(), T, &id()).unwrap();
        for i in [6, 7] {
            events[i].1["by"] = json!("new");
        }
        assert!(incident::export(&sign(events.clone()), &keys(), T, &id()).is_err());
        events[2].1["quarantine"]
            .as_object_mut()
            .unwrap()
            .remove("recovery_requirements");
        assert!(incident::export(&sign(events), &keys(), T, &id()).is_err());
    }

    #[test]
    fn rejects_even_signed_disagreement_on_review_identity_and_authority() {
        let (keys, tower, id) = (keys(), tower_keys(), id());
        let anchors = trust(&keys, &tower, &id);
        for (key, value) in [
            ("by", "casey"),
            ("reviewer_role", "viewer"),
            ("owner", "alex"),
            ("declared_by", "alex"),
            ("tenant_id", "another"),
            ("run_id", "other"),
            ("source", "us"),
            ("reason", "changed"),
            ("agent_id", "other"),
        ] {
            let (runtime, journal) = fixture(|p| p[key] = json!(value));
            assert!(provenance::export(&runtime, &journal, &anchors).is_err(), "{key}");
        }
        for key in [
            "verified_kid",
            "revision",
            "statement_sha256",
            "executor_generation",
            "state",
        ] {
            let (runtime, journal) = fixture(|p| p["workload_review"][key] = json!("other"));
            assert!(provenance::export(&runtime, &journal, &anchors).is_err(), "{key}");
        }
    }

    #[test]
    fn refuses_mixed_chains_missing_results_and_evidence_downgrades() {
        let (runtime, journal) = fixture(|_| {});
        let (keys, tower, id) = (keys(), tower_keys(), id());
        let anchors = trust(&keys, &tower, &id);
        let bundle = provenance::export(&runtime, &journal, &anchors).unwrap();
        for (key, value) in [
            ("ok", json!(false)),
            ("release_record", json!(RecordRef::from(&journal[0]))),
            ("by", json!("other")),
            ("tower_review", json!(RecordRef::from(&journal[1]))),
        ] {
            let mut altered = journal.clone();
            let mut p = altered.pop().unwrap().payload;
            p[key] = value;
            let result = next_entry(
                altered.last(),
                "tower",
                "escalation_resolution_result",
                p,
                AT,
                &signer(),
            )
            .unwrap();
            altered.push(result);
            assert!(provenance::export(&runtime, &altered, &anchors).is_err());
        }
        let mut mixed = tower.clone();
        mixed.insert("unrelated-id", AuditSigner::from_seed("old", [1; 32]).verifying_key());
        assert!(provenance::verify(&bundle, &trust(&keys, &mixed, &id)).is_err());
        assert!(provenance::verify(&bundle, &trust(&keys, &KeyRing::new(), &id)).is_err());
        let other = Trust {
            source: "other",
            ..anchors
        };
        assert!(provenance::verify(&bundle, &other).is_err());
        let mut stripped = bundle.clone();
        stripped["journal_entries"].as_array_mut().unwrap().remove(1);
        assert!(provenance::verify(&stripped, &anchors).is_err());
        let mut extra = bundle.clone();
        extra["journal_entries"][1] = json!(journal[1]);
        assert!(provenance::verify(&extra, &anchors).is_err());
        let mut edit = bundle.clone();
        edit["journal_entries"][0]["payload"]["by"] = json!("mallory");
        assert!(provenance::verify(&edit, &anchors).is_err());
        let mut damaged = bundle.clone();
        damaged["journal_entries"][1]["signature"]["sig"] = json!("broken");
        assert!(provenance::verify(&damaged, &anchors).is_err());
        let unrelated = incident::export(&sign(rows()), &keys, T, &id).unwrap();
        assert!(provenance::export(&unrelated, &journal, &anchors).is_err());
    }
}
