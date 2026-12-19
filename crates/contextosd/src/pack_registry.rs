//! The loaded Context Packs, and adding pack versions while the server runs.
//!
//! Packs come from the files `packs` names and the JSON files under `pack_dirs`
//! (searched recursively; names starting with `.` are skipped, so a git checkout's
//! `.git` is ignored). A directory kept current by git, an image volume or a
//! configuration system is how a deployment publishes packs; the server re-reads its
//! sources every `pack_reload_secs` and on `POST /v1/packs/reload`.
//!
//! Packs are keyed by tenant and reference: each tenant names its own packs, so two
//! tenants may publish the same reference with different content.
//!
//! A reload only adds. A pack reference names one content in its tenant, because runs, decision
//! records and replay cases cite it: the first load of a reference records
//! `pack_loaded` in its tenant's audit chain and binds the reference to the content's
//! sha256 in the store (see [`crate::pack_binding`]), before the pack serves traffic.
//! A file whose reference is bound to other content is refused (publish a new version),
//! and a file that disappears does not unload its pack (retire a version with a `pack`
//! revocation). A pack for a tenant no startup pack names is refused too, since the
//! per-tenant sweeps are fixed at startup.
//!
//! At startup any invalid source, and any pack whose reference is bound to other
//! content, stops the server; on reload such a file is refused alone and the rest
//! still load.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock, Weak};
use std::time::Duration;

use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use contextos_gateway::Clock;
use contextos_store::{AppendLog, DocumentStore};
use serde::Serialize;
use serde_json::json;

use crate::app::{ApiResult, AppState, LoadedPack, authorize, load_pack};
use crate::config::Config;
use crate::pack_binding::{BindError, PackIdentity, bind};
use crate::runtime::SystemClock;

/// At most this many files are read per directory scan.
const MAX_FILES: usize = 4096;
/// Pack files larger than this are refused without being read.
const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// A loaded pack's key: its tenant and its reference.
type PackKey = (String, String);
type Packs = HashMap<PackKey, Arc<LoadedPack>>;
/// The packs read at startup, each with its reference.
pub type LoadedPacks = Vec<(String, LoadedPack)>;
/// A source file, how responses and the audit chain name it, and what reading it gave.
/// The pack carries its signer when its signature verified; a refused signature is the
/// third element, so the refusal can name the pack.
type ReadPack = (PathBuf, String, Result<(String, LoadedPack, Option<String>), String>);
/// A pack a reload may add once it is bound: its reference, the pack and its source.
type Candidate = (String, LoadedPack, String);

/// Where packs are read from.
#[derive(Debug, Clone, Default)]
pub struct PackSources {
    pub files: Vec<PathBuf>,
    pub dirs: Vec<PathBuf>,
    /// `[pack_signing]`'s trusted keys: when set, each pack needs a valid `.sig`.
    pub trusted_keys: Option<Arc<Vec<(String, ed25519_dalek::VerifyingKey)>>>,
}

impl PackSources {
    pub fn of(config: &Config) -> Self {
        Self {
            files: config.packs.clone(),
            dirs: config.pack_dirs.clone(),
            // Validated with the configuration; an invalid set trusts nothing.
            trusted_keys: config
                .pack_signing
                .as_ref()
                .map(|s| Arc::new(s.keys().unwrap_or_default())),
        }
    }

    /// Every source file with the name it is reported under: the named files (by file
    /// name), then each directory's JSON files in order (relative to the directory). The
    /// server's own paths stay in its logs, out of API answers and tenants' audit chains.
    fn paths(&self) -> Result<Vec<(PathBuf, String)>, String> {
        let file_name = |p: &Path| {
            p.file_name()
                .map_or_else(String::new, |n| n.to_string_lossy().into_owned())
        };
        let mut paths: Vec<(PathBuf, String)> = self.files.iter().map(|p| (p.clone(), file_name(p))).collect();
        for dir in &self.dirs {
            let mut found = Vec::new();
            walk(dir, &mut found)?;
            found.sort();
            paths.extend(found.into_iter().map(|p| {
                let name = p
                    .strip_prefix(dir)
                    .map_or_else(|_| file_name(&p), |r| r.to_string_lossy().into_owned());
                (p, name)
            }));
        }
        Ok(paths)
    }
}

fn walk(dir: &Path, found: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
        if entry.file_name().to_string_lossy().starts_with('.') {
            continue;
        }
        let path = entry.path();
        let kind = entry.file_type().map_err(|e| format!("{}: {e}", path.display()))?;
        if kind.is_dir() {
            walk(&path, found)?;
        } else if path.extension().is_some_and(|x| x == "json") {
            found.push(path);
        }
        if found.len() > MAX_FILES {
            return Err(format!("{}: more than {MAX_FILES} pack files", dir.display()));
        }
    }
    Ok(())
}

/// Reads and validates one pack file, and its signature when packs must be signed.
fn read_pack(
    path: &Path,
    trusted: Option<&[(String, ed25519_dalek::VerifyingKey)]>,
) -> Result<(String, LoadedPack, Option<String>), String> {
    let size = std::fs::metadata(path).map_err(|e| e.to_string())?.len();
    if size > MAX_FILE_BYTES {
        return Err(format!("larger than {MAX_FILE_BYTES} bytes"));
    }
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    let (pack_ref, mut pack) = load_pack(&text)?;
    if let Some(trusted) = trusted {
        let mut sig_path = path.as_os_str().to_owned();
        sig_path.push(".sig");
        let signature: Option<serde_json::Value> = std::fs::read(&sig_path)
            .ok()
            .filter(|b| b.len() <= 4096)
            .and_then(|b| serde_json::from_slice(&b).ok());
        let Some(signature) = signature else {
            let refused = format!("pack_signature_missing: {pack_ref} has no readable <file>.sig next to it");
            return Ok((pack_ref, pack, Some(refused)));
        };
        let trusted = trusted.iter().map(|(k, v)| (k.as_str(), v));
        match contextos_audit::pack_signature::verify(&signature, &pack.sha256, trusted) {
            Ok(kid) => pack.signed_by = Some(kid),
            Err(r) => {
                let refused = format!("{}: the signature of {pack_ref} was refused", r.as_str());
                return Ok((pack_ref, pack, Some(refused)));
            }
        }
    }
    Ok((pack_ref, pack, None))
}

/// Reads every source for startup: any invalid file, or one reference with two
/// contents in a tenant, is an error.
pub fn load_all(sources: &PackSources) -> Result<LoadedPacks, String> {
    let mut packs: HashMap<PackKey, LoadedPack> = HashMap::new();
    for (path, _) in sources.paths()? {
        let trusted = sources.trusted_keys.as_deref().map(Vec::as_slice);
        let (pack_ref, pack, refused) = read_pack(&path, trusted).map_err(|e| format!("{}: {e}", path.display()))?;
        if let Some(refused) = refused {
            return Err(format!("{}: {refused}", path.display()));
        }
        let key = (pack.tenant_id.clone(), pack_ref);
        if let Some(loaded) = packs.get(&key)
            && loaded.sha256 != pack.sha256
        {
            return Err(format!(
                "{}: {} is also loaded with other content for tenant {}",
                path.display(),
                key.1,
                key.0
            ));
        }
        packs.insert(key, pack);
    }
    let mut packs: LoadedPacks = packs.into_iter().map(|((_, r), p)| (r, p)).collect();
    packs.sort_by(|a, b| (&a.1.tenant_id, &a.0).cmp(&(&b.1.tenant_id, &b.0)));
    Ok(packs)
}

#[derive(Debug, Clone, Serialize)]
pub struct AddedPack {
    pub pack_ref: String,
    pub tenant_id: String,
    pub sha256: String,
    /// The source file, relative to its pack directory (or its file name).
    pub source: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RefusedPack {
    /// The source file, relative to its pack directory (or its file name).
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pack_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    /// `invalid`, `signature_refused`, `pack_ref_immutable`, `tenant_not_configured` or
    /// `unrecorded`.
    pub reason: &'static str,
    pub detail: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ReloadReport {
    pub added: Vec<AddedPack>,
    pub unchanged: usize,
    pub refused: Vec<RefusedPack>,
}

/// The loaded packs. Readers take a snapshot; a reload swaps in a larger map.
pub struct PackRegistry {
    packs: RwLock<Arc<Packs>>,
    tenants: BTreeSet<String>,
    sources: PackSources,
    /// One reload at a time.
    reloading: tokio::sync::Mutex<()>,
}

impl std::fmt::Debug for PackRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut refs: Vec<String> = self.snapshot().keys().map(|(t, r)| format!("{t}/{r}")).collect();
        refs.sort_unstable();
        f.debug_struct("PackRegistry")
            .field("packs", &refs)
            .finish_non_exhaustive()
    }
}

impl PackRegistry {
    pub fn new(packs: LoadedPacks, sources: PackSources) -> Self {
        let tenants = packs.iter().map(|(_, p)| p.tenant_id.clone()).collect();
        let packs = packs
            .into_iter()
            .map(|(r, p)| ((p.tenant_id.clone(), r), Arc::new(p)))
            .collect();
        Self {
            packs: RwLock::new(Arc::new(packs)),
            tenants,
            sources,
            reloading: tokio::sync::Mutex::new(()),
        }
    }

    pub fn snapshot(&self) -> Arc<Packs> {
        self.packs
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// The tenant's pack with this reference.
    pub fn get(&self, tenant_id: &str, pack_ref: &str) -> Option<Arc<LoadedPack>> {
        self.snapshot()
            .get(&(tenant_id.to_owned(), pack_ref.to_owned()))
            .cloned()
    }

    /// The tenant's loaded packs by reference, in order.
    pub fn of_tenant(&self, tenant_id: &str) -> Vec<(String, Arc<LoadedPack>)> {
        let mut packs: Vec<(String, Arc<LoadedPack>)> = self
            .snapshot()
            .iter()
            .filter(|((t, _), _)| t == tenant_id)
            .map(|((_, r), p)| (r.clone(), p.clone()))
            .collect();
        packs.sort_by(|a, b| a.0.cmp(&b.0));
        packs
    }

    /// Tenants with a pack at startup, the only ones a reload may add packs for.
    pub fn tenants(&self) -> &BTreeSet<String> {
        &self.tenants
    }

    /// Sorts `read` (each source path and what reading it gave) into packs already
    /// loaded, refusals and candidates to add.
    fn classify(&self, read: Vec<ReadPack>) -> (ReloadReport, Vec<Candidate>) {
        let mut report = ReloadReport::default();
        let mut candidates: Vec<Candidate> = Vec::new();
        let loaded = self.snapshot();
        for (path, source, result) in read {
            let (pack_ref, pack, signature_refused) = match result {
                Ok(found) => found,
                Err(detail) => {
                    tracing::warn!(path = %path.display(), %detail, "context pack file refused");
                    report.refused.push(RefusedPack {
                        source,
                        pack_ref: None,
                        tenant_id: None,
                        reason: "invalid",
                        detail,
                    });
                    continue;
                }
            };
            let refuse = |reason, detail: String| RefusedPack {
                source: source.clone(),
                pack_ref: Some(pack_ref.clone()),
                tenant_id: Some(pack.tenant_id.clone()),
                reason,
                detail,
            };
            if let Some(detail) = signature_refused {
                report.refused.push(refuse("signature_refused", detail));
                continue;
            }
            let key = (pack.tenant_id.clone(), pack_ref.clone());
            let seen = loaded.get(&key).map(|p| p.sha256.clone()).or_else(|| {
                candidates
                    .iter()
                    .find(|c| c.0 == pack_ref && c.1.tenant_id == pack.tenant_id)
                    .map(|c| c.1.sha256.clone())
            });
            match seen {
                Some(sha256) if sha256 == pack.sha256 => report.unchanged += 1,
                Some(sha256) => report.refused.push(refuse(
                    "pack_ref_immutable",
                    format!("{pack_ref} is loaded as {sha256}; publish changes as a new version"),
                )),
                None if !self.tenants.contains(&pack.tenant_id) => report.refused.push(refuse(
                    "tenant_not_configured",
                    format!("no startup pack is for tenant {}", pack.tenant_id),
                )),
                None => candidates.push((pack_ref, pack, source)),
            }
        }
        (report, candidates)
    }

    /// Adds bound packs to the loaded ones.
    fn add(&self, bound: Vec<(String, LoadedPack)>) {
        if bound.is_empty() {
            return;
        }
        let mut next: Packs = (*self.snapshot()).clone();
        for (pack_ref, pack) in bound {
            next.insert((pack.tenant_id.clone(), pack_ref), Arc::new(pack));
        }
        *self.packs.write().unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(next);
    }
}

pub(crate) fn now<S, L>(state: &AppState<S, L>) -> String
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    state.gateway.as_ref().map_or_else(|| SystemClock.now(), |g| g.now())
}

/// Binds every pack loaded at startup (see [`crate::pack_binding`]); a reference bound
/// to other content, or a binding that cannot be read or written, is an error.
pub async fn bind_startup<S, L>(state: &AppState<S, L>) -> Result<(), String>
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let _one = state.packs.reloading.lock().await;
    let mut packs: Vec<(String, Arc<LoadedPack>)> = state
        .packs
        .snapshot()
        .iter()
        .map(|((_, r), p)| (r.clone(), p.clone()))
        .collect();
    packs.sort_by(|a, b| (&a.1.tenant_id, &a.0).cmp(&(&b.1.tenant_id, &b.0)));
    let now = now(state);
    for (pack_ref, pack) in packs {
        let identity = PackIdentity {
            pack_ref: &pack_ref,
            tenant_id: &pack.tenant_id,
            sha256: &pack.sha256,
            source: "startup",
            signed_by: pack.signed_by.as_deref(),
        };
        if bind(state.store.as_ref(), &state.audit, identity, &now)
            .await
            .map_err(|e| format!("{pack_ref}: {e}"))?
        {
            tracing::info!(%pack_ref, sha256 = %pack.sha256, "bound context pack");
        }
    }
    Ok(())
}

/// Re-reads every source, adds new pack versions and records each in its tenant's
/// audit chain. A source directory that cannot be read refuses nothing and adds nothing.
pub async fn reload<S, L>(state: &AppState<S, L>) -> Result<ReloadReport, String>
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let registry = &state.packs;
    let _one = registry.reloading.lock().await;
    let sources = registry.sources.clone();
    let read = tokio::task::spawn_blocking(move || {
        sources.paths().map(|paths| {
            paths
                .into_iter()
                .map(|(p, source)| {
                    let r = read_pack(&p, sources.trusted_keys.as_deref().map(Vec::as_slice));
                    (p, source, r)
                })
                .collect::<Vec<_>>()
        })
    })
    .await
    .map_err(|e| e.to_string())??;
    let (mut report, candidates) = registry.classify(read);
    let now = now(state);
    let mut bound = Vec::new();
    for (pack_ref, pack, source) in candidates {
        let identity = PackIdentity {
            pack_ref: &pack_ref,
            tenant_id: &pack.tenant_id,
            sha256: &pack.sha256,
            source: &source,
            signed_by: pack.signed_by.as_deref(),
        };
        match bind(state.store.as_ref(), &state.audit, identity, &now).await {
            Ok(_) => {
                tracing::info!(%pack_ref, tenant = %pack.tenant_id, "loaded context pack");
                report.added.push(AddedPack {
                    pack_ref: pack_ref.clone(),
                    tenant_id: pack.tenant_id.clone(),
                    sha256: pack.sha256.clone(),
                    source,
                });
                bound.push((pack_ref, pack));
            }
            Err(error) => report.refused.push(RefusedPack {
                source,
                pack_ref: Some(pack_ref.clone()),
                tenant_id: Some(pack.tenant_id.clone()),
                reason: match error {
                    BindError::Changed { .. } => "pack_ref_immutable",
                    BindError::Unrecorded(_) => "unrecorded",
                },
                detail: format!("{pack_ref}: {error}"),
            }),
        }
    }
    registry.add(bound);
    for refused in &report.refused {
        tracing::warn!(source = %refused.source, reason = refused.reason, detail = %refused.detail, "context pack refused");
    }
    Ok(report)
}

/// Reloads every `interval` until the server state is dropped.
pub async fn run<S, L>(state: Weak<AppState<S, L>>, interval: Duration)
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let mut tick = tokio::time::interval(interval);
    tick.tick().await;
    loop {
        tick.tick().await;
        let Some(state) = state.upgrade() else { return };
        if let Err(error) = reload(&state).await {
            tracing::warn!(%error, "context pack sources not read");
        }
    }
}

/// `POST /v1/packs/reload` (`control`): reload now. The answer lists what was added and
/// refused for the caller's tenant, and only counts what concerns other tenants or
/// files that are not packs.
pub async fn reload_handler<S, L>(State(state): State<Arc<AppState<S, L>>>, headers: HeaderMap) -> ApiResult
where
    S: DocumentStore + 'static,
    L: AppendLog + 'static,
{
    let caller = authorize(&state, &headers, Some("control"))?;
    let report = reload(&state).await.map_err(|error| {
        tracing::warn!(%error, "context pack sources not read");
        crate::app::ApiError::new(
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "pack_sources_unavailable",
            "The Context Pack sources could not be read.",
        )
    })?;
    let ours = |tenant: Option<&String>| tenant.is_some_and(|t| *t == caller.tenant_id);
    let added: Vec<&AddedPack> = report.added.iter().filter(|a| ours(Some(&a.tenant_id))).collect();
    let refused: Vec<&RefusedPack> = report.refused.iter().filter(|r| ours(r.tenant_id.as_ref())).collect();
    Ok(axum::Json(json!({
        "added": added,
        "refused": refused,
        "unchanged": report.unchanged,
        "other": {"added": report.added.len() - added.len(), "refused": report.refused.len() - refused.len()},
    }))
    .into_response())
}
