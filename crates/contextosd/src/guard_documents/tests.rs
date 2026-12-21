//! Guard document validation and lifecycle against an in-memory store.

use contextos_audit::{AuditSigner, AuditWriter};
use contextos_store::{AppendLog, DocumentStore, MemoryLog, MemoryStore};
use serde_json::{Value, json};

use super::store::{Ctx, GuardError, StageRequest, head_key};
use super::*;

const TENANT: &str = "t_acme";

fn baseline() -> Baseline {
    Baseline {
        guards: GuardsConfig::default(),
        action_monitor: false,
        mutual_tls: false,
    }
}

fn known(id: &str) -> bool {
    id == "pay.refund"
}

fn check(content: &Value) -> Result<GuardsConfig, String> {
    baseline().check(content, known)
}

struct World {
    store: MemoryStore,
    audit: AuditWriter<MemoryLog>,
}

impl World {
    fn new() -> Self {
        Self {
            store: MemoryStore::new(),
            audit: AuditWriter::new(MemoryLog::new(), AuditSigner::from_seed("k", [3; 32])),
        }
    }

    fn by<'a>(&'a self, principal: &'a str) -> Ctx<'a, MemoryStore, MemoryLog> {
        Ctx {
            store: &self.store,
            audit: &self.audit,
            tenant_id: TENANT,
            by: principal,
            now: "2026-12-21T09:00:00Z",
        }
    }

    async fn kinds(&self) -> Vec<String> {
        self.audit
            .log()
            .range(TENANT, 1, 100)
            .await
            .unwrap()
            .iter()
            .map(|r| r.body["kind"].as_str().unwrap().to_owned())
            .collect()
    }

    /// Drafts, proposes and approves `content`; returns its version.
    async fn approved(&self, content: Value) -> u64 {
        let v = self.by("alice").draft(content, None, check).await.unwrap()["version"]
            .as_u64()
            .unwrap();
        self.by("alice").review(v, "propose", None, check).await.unwrap();
        self.by("bob").review(v, "approve", None, check).await.unwrap();
        v
    }
}

#[test]
fn documents_merge_over_the_file_and_validate_like_it() {
    let merged =
        check(&json!({"identical_tool_calls": 2, "risk_tiers": {"capabilities": {"pay.refund": "high"}}})).unwrap();
    assert_eq!(merged.identical_tool_calls, 2);
    assert!(merged.refuse_repeated_effects, "unset fields keep the file's values");
    assert!(merged.risk_tiers.is_some());
    // null switches an optional guard off.
    let mut file = baseline();
    file.guards.risk_tiers = merged.risk_tiers.clone();
    assert!(
        file.check(&json!({"risk_tiers": null}), known)
            .unwrap()
            .risk_tiers
            .is_none()
    );
    for (bad, why) in [
        (json!({}), "at least one"),
        (json!({"models": {}}), "unknown field"),
        (
            json!({"risk_tiers": {"capabilities": {"infra.drop": "high"}}}),
            "not a configured capability",
        ),
        (json!({"risk_tiers": {"prohibited": "allow"}}), ""),
        (
            json!({"change_windows": [{"name": "w", "capabilities": ["*"], "from": "2026-12-20T00:00:00Z", "until": "2026-12-01T00:00:00Z"}]}),
            "",
        ),
        (
            json!({"identical_tool_calls": "x".repeat(MAX_DOCUMENT_BYTES)}),
            "at most",
        ),
    ] {
        let error = check(&bad).unwrap_err();
        assert!(error.contains(why), "{bad}: {error}");
    }
}

#[test]
fn the_digest_binds_content_to_its_tenant() {
    let content = json!({"identical_tool_calls": 2});
    assert_eq!(digest("a", &content), digest("a", &content));
    assert_ne!(digest("a", &content), digest("b", &content));
}

#[tokio::test]
async fn versions_are_drafted_proposed_and_approved_by_two_people() {
    let w = World::new();
    let first = w
        .by("alice")
        .draft(json!({"identical_tool_calls": 2}), Some("tighter loops".into()), check)
        .await
        .unwrap();
    assert_eq!(
        (first["version"].clone(), first["status"].clone()),
        (json!(1), json!("draft"))
    );
    assert!(first["parent_version"].is_null());
    assert!(first["digest"].as_str().unwrap().starts_with("sha256:"));
    // Approval needs a proposal first.
    assert!(matches!(
        w.by("bob").review(1, "approve", None, check).await,
        Err(GuardError::State(_))
    ));
    w.by("alice").review(1, "propose", None, check).await.unwrap();
    // The author cannot approve; nor can whoever proposed.
    assert!(matches!(
        w.by("alice").review(1, "approve", None, check).await,
        Err(GuardError::TwoPerson(_))
    ));
    let approved = w.by("bob").review(1, "approve", None, check).await.unwrap();
    assert_eq!(approved["approved_by"], "bob");
    let v2 = w
        .by("carol")
        .draft(json!({"identical_tool_calls": 3}), None, check)
        .await
        .unwrap();
    w.by("dave").review(2, "propose", None, check).await.unwrap();
    assert!(matches!(
        w.by("dave").review(2, "approve", None, check).await,
        Err(GuardError::TwoPerson(_))
    ));
    w.by("erin")
        .review(2, "reject", Some("not needed"), check)
        .await
        .unwrap();
    assert_eq!(v2["version"], 2);
    assert!(matches!(
        w.by("alice").draft(json!({"nope": 1}), None, check).await,
        Err(GuardError::Invalid(_))
    ));
    assert_eq!(
        w.kinds().await,
        [
            "guards_drafted",
            "guards_proposed",
            "guards_approved",
            "guards_drafted",
            "guards_proposed",
            "guards_rejected"
        ]
    );
    let (page, next) = w.by("x").list(None, 1).await.unwrap();
    assert_eq!(
        (page[0]["version"].clone(), page[0]["state"].clone()),
        (json!(2), json!("rejected"))
    );
    let (page, next) = w.by("x").list(next, 10).await.unwrap();
    assert_eq!((page.len(), next), (1, None));
}

#[tokio::test]
async fn staging_activation_and_rollback_move_the_head() {
    let w = World::new();
    let file = GuardsConfig::default();
    let tight = w.approved(json!({"identical_tool_calls": 2})).await;
    let loose = w
        .approved(json!({"identical_tool_calls": 0, "refuse_repeated_effects": false}))
        .await;
    let stage = |shadow, percent| StageRequest {
        percent,
        agents: vec![],
        shadow,
        reason: "canary".into(),
    };
    assert!(matches!(
        w.by("ops").stage(tight, &stage(false, 0), check).await,
        Err(GuardError::Invalid(_))
    ));
    let head = w.by("ops").stage(tight, &stage(true, 0), check).await.unwrap();
    assert_eq!(head["staged"]["shadow"], true);
    let activated = w.by("ops").activate(tight, false, "go", &file, check).await.unwrap();
    assert_eq!(activated["head"]["active"]["version"], tight);
    assert!(
        activated["head"]["staged"].is_null(),
        "activating the staged version unstages it"
    );
    assert_eq!(activated["changes"][0]["path"], "guards.identical_tool_calls");
    assert_eq!(activated["changes"][0]["effect"], "tightens");
    let looser = w.by("ops").activate(loose, false, "go", &file, check).await.unwrap();
    let loosening = looser["loosening"].as_array().unwrap();
    assert!(loosening.contains(&json!("guards.identical_tool_calls")), "{looser}");
    assert!(loosening.contains(&json!("guards.refuse_repeated_effects")), "{looser}");
    // Rollback goes back, never forward.
    let back = w.by("ops").rollback_to(tight, &file).await.unwrap();
    assert_eq!(back["head"]["active"]["version"], tight);
    assert!(matches!(
        w.by("ops").activate(tight, false, "again", &file, check).await,
        Err(GuardError::State(_))
    ));
    assert!(matches!(
        w.by("ops").activate(loose, true, "forward", &file, check).await,
        Err(GuardError::Invalid(_))
    ));
    let none = w.by("ops").rollback_to(0, &file).await.unwrap();
    assert!(none["head"]["active"].is_null());
    let history: Vec<&str> = none["head"]["history"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h["action"].as_str().unwrap())
        .collect();
    assert_eq!(
        history,
        ["staged", "activated", "activated", "rolled_back", "rolled_back"]
    );
    let kinds = w.kinds().await;
    assert_eq!(kinds.iter().filter(|k| *k == "guards_rolled_back").count(), 2);
    // A draft is neither staged nor activated.
    let draft = w
        .by("alice")
        .draft(json!({"identical_tool_calls": 4}), None, check)
        .await
        .unwrap()["version"]
        .as_u64()
        .unwrap();
    assert!(matches!(
        w.by("ops").activate(draft, false, "skip review", &file, check).await,
        Err(GuardError::State(_))
    ));
    assert!(w.store.get(&head_key(TENANT)).await.unwrap().is_some());
}

impl Ctx<'_, MemoryStore, MemoryLog> {
    async fn rollback_to(&self, version: u64, file: &GuardsConfig) -> Result<Value, GuardError> {
        self.activate(version, true, "back", file, check).await
    }
}
