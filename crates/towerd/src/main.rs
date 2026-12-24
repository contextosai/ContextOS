//! Tower startup and static platform preflight.

use std::sync::Arc;

use contextos_store::{MemoryLog, MemoryStore};
use towerd::config::StoreConfig;
use towerd::{Config, Tower, api, intel};

fn fail(message: impl std::fmt::Display) -> ! {
    tracing::error!(%message, "startup failed");
    eprintln!("towerd: {message}");
    std::process::exit(2);
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if matches!(args.as_slice(), [_, flag] if flag == "--version") {
        println!("towerd {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let (flag, path) = match args.as_slice() {
        [_, flag, path]
            if matches!(
                flag.as_str(),
                "--config" | "--platform-config" | "--check-platform" | "--check-sso"
            ) =>
        {
            (flag, path)
        }
        _ => fail("usage: towerd (--config | --platform-config | --check-platform | --check-sso) <path> | --version"),
    };
    let config = Config::load(std::path::Path::new(path)).unwrap_or_else(|e| fail(e));
    if matches!(flag.as_str(), "--check-platform" | "--platform-config") {
        config.check_platform().unwrap_or_else(|e| fail(e));
        if flag == "--check-platform" {
            println!(
                "Tower platform configuration valid ({} sources). Connectivity and secrets unchecked.",
                config.sources.len()
            );
            return;
        }
    }
    // Before any client exists: every one trusts the private CAs it names.
    match contextos_adapters::tls::init() {
        Ok(0) => {}
        Ok(n) => tracing::info!(certificates = n, "trusting private CAs from CONTEXTOS_CA_BUNDLE"),
        Err(e) => fail(e),
    }
    if flag == "--check-sso" {
        let issuer =
            towerd::sso::Sso::new(config.sso.unwrap_or_else(|| fail("missing [sso]"))).unwrap_or_else(|e| fail(e));
        issuer
            .refresh(issuer.http_client())
            .await
            .unwrap_or_else(|_| fail("SSO discovery or signing key validation failed"));
        if !issuer.available() {
            fail("SSO needs live discovery, authorization and token endpoints");
        }
        println!("SSO discovery and signing keys verified. Check group grants through sign-in.");
        return;
    }
    let signer =
        towerd::signer_from_env(&config.journal.signing_seed_env, &config.journal.key_id).unwrap_or_else(|e| fail(e));
    let model: Option<Arc<dyn intel::Model>> = if config.intelligence.provider == "anthropic" {
        Some(Arc::new(
            intel::Anthropic::from_config(&config.intelligence, config.server.development).unwrap_or_else(|e| fail(e)),
        ))
    } else {
        tracing::info!("intelligence is off: everything deterministic still works");
        None
    };
    let listen = config.server.listen;
    let app = match config.store.clone() {
        StoreConfig::Memory => {
            if !config.server.development {
                fail(
                    "the in-memory store loses declarations, reviews, guardrails, waivers and the journal on restart: \
                     set [store] kind = \"postgres\", or [server] development = true to try Tower out",
                );
            }
            tracing::warn!("in-memory store: declarations, reviews, guardrails and waivers are lost on restart");
            let tower = Arc::new(
                Tower::build(config, Arc::new(MemoryStore::new()), MemoryLog::new(), signer, model)
                    .and_then(|t| t.with_approval_channels(&|k| std::env::var(k).ok()))
                    .unwrap_or_else(|e| fail(e)),
            );
            towerd::sources_admin::spawn(&tower);
            tower.spawn_read_model();
            tower.spawn_journal_recovery();
            tower.spawn_sso();
            towerd::endpoint_alerts::spawn(&tower).unwrap_or_else(|e| fail(e));
            towerd::revocation_outbox::spawn(&tower);
            towerd::approval_notify::spawn(&tower);
            towerd::finding_ledger::spawn(&tower);
            towerd::journal_archive::spawn(&tower, &|k| std::env::var(k).ok()).unwrap_or_else(|e| fail(e));
            api::router(tower)
        }
        StoreConfig::Postgres {
            url_env,
            max_connections,
            acquire_timeout_ms,
            statement_timeout_ms,
        } => {
            let url = std::env::var(&url_env).unwrap_or_else(|_| fail(format!("{url_env} is not set")));
            let settings = contextos_store::postgres::PoolSettings {
                max_connections,
                acquire_timeout: std::time::Duration::from_millis(acquire_timeout_ms),
                statement_timeout: std::time::Duration::from_millis(statement_timeout_ms),
            };
            let store = contextos_store::postgres::PostgresStore::connect_with(&url, settings)
                .await
                .unwrap_or_else(|e| fail(e));
            store.migrate().await.unwrap_or_else(|e| fail(e));
            let store = Arc::new(store);
            let tower = Arc::new(
                Tower::build(config, store.clone(), (*store).clone(), signer, model)
                    .and_then(|t| t.with_approval_channels(&|k| std::env::var(k).ok()))
                    .unwrap_or_else(|e| fail(e)),
            );
            towerd::finding_rows::migrate(&tower).await.unwrap_or_else(|e| fail(e));
            tower.restore_checkpoint().await;
            tower.migrate_endpoint_devices().await;
            tower.spawn_checkpoint_saver();
            towerd::sources_admin::spawn(&tower);
            tower.spawn_read_model();
            tower.spawn_journal_recovery();
            tower.spawn_sso();
            towerd::endpoint_alerts::spawn(&tower).unwrap_or_else(|e| fail(e));
            towerd::revocation_outbox::spawn(&tower);
            towerd::approval_notify::spawn(&tower);
            towerd::finding_ledger::spawn(&tower);
            towerd::journal_archive::spawn(&tower, &|k| std::env::var(k).ok()).unwrap_or_else(|e| fail(e));
            api::router(tower)
        }
    };
    let listener = tokio::net::TcpListener::bind(listen).await.unwrap_or_else(|e| fail(e));
    tracing::info!(%listen, "towerd listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            #[cfg(unix)]
            {
                match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                    Ok(mut sigterm) => {
                        tokio::select! {
                            _ = tokio::signal::ctrl_c() => {}
                            _ = sigterm.recv() => {}
                        }
                    }
                    Err(_) => {
                        let _ = tokio::signal::ctrl_c().await;
                    }
                }
            }
            #[cfg(not(unix))]
            {
                let _ = tokio::signal::ctrl_c().await;
            }
        })
        .await
        .unwrap_or_else(|e| fail(e));
}
