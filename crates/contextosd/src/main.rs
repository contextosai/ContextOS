//! `contextosd --config <path>`, `contextosd --check-config <path>`,
//! `contextosd --pin-mcp-tools <path>`, `contextosd --mcp-stdio <url>` or
//! `contextosd --version`

use contextosd::store_metrics::Measured;
use std::sync::Arc;
use std::time::Duration;

use contextos_store::{MemoryLog, MemoryStore};
use contextosd::config::StoreConfig;
use contextosd::runtime::dispatch_setup_from_config;
use contextosd::{Config, build_state, router};

#[cfg(feature = "mimalloc")]
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

const USAGE: &str = "\
usage: contextosd <command>

  --config <path>         serve with this configuration
  --check-config <path>   validate the configuration and its environment, then exit
  --pin-mcp-tools <path>  print upstream MCP tool digests to pin in capability manifests
  --migrate <path>        create or upgrade the PostgreSQL schema (as a role that owns it)
  --config-schema         print the configuration's JSON Schema
  --mcp-stdio <url>       connect a stdio MCP host to a run's MCP endpoint (token in CONTEXTOS_TOKEN,
                          executor generation in CONTEXTOS_EXECUTOR_GENERATION)
  --version               print the version
  --help                  print this help

Try it locally: ./examples/dev-server.sh. Configuration: docs/GUIDE.md section 3.";

fn fail(message: impl std::fmt::Display) -> ! {
    tracing::error!(%message, "startup failed");
    eprintln!("contextosd: {message}");
    std::process::exit(2);
}

/// Records and binds each startup pack's content (see `contextosd::pack_binding`); a
/// reference already bound to other content stops the server.
async fn bind_packs<S, L>(state: &contextosd::app::AppState<S, L>)
where
    S: contextos_store::DocumentStore + 'static,
    L: contextos_store::AppendLog + 'static,
{
    contextosd::pack_registry::bind_startup(state)
        .await
        .unwrap_or_else(|e| fail(format!("context pack {e}")));
    match contextosd::config_record::record_startup(state).await {
        Ok(true) => tracing::info!(digest = %state.running.digest, "recorded configuration in the audit chain"),
        Ok(false) => {}
        Err(e) => fail(format!("could not record the configuration in the audit chain: {e}")),
    }
    // Tenants' guard documents decide from the first call, never the file alone.
    contextosd::guard_documents::reload::refresh(state)
        .await
        .unwrap_or_else(|e| fail(format!("could not read guard documents: {e}")));
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if matches!(args.as_slice(), [_, flag] if flag == "--version") {
        println!("contextosd {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if matches!(args.as_slice(), [_, flag] if flag == "--config-schema") {
        let schema = contextosd::config_schema::schema();
        println!("{}", serde_json::to_string_pretty(&schema).unwrap_or_default());
        return;
    }
    if matches!(args.as_slice(), [_, flag] if flag == "--help" || flag == "-h") {
        println!("{USAGE}");
        return;
    }
    let known = [
        "--config",
        "--check-config",
        "--pin-mcp-tools",
        "--migrate",
        "--mcp-stdio",
    ];
    if !matches!(args.as_slice(), [_, flag, _] if known.contains(&flag.as_str())) {
        eprintln!("{USAGE}");
        std::process::exit(2);
    }
    if let [_, flag, path] = args.as_slice()
        && flag == "--check-config"
    {
        match contextosd::check::check_config(std::path::Path::new(path)) {
            Ok(report) => {
                for line in report {
                    if line.starts_with("warning: ") {
                        println!("{line}");
                    } else {
                        println!("ok: {line}");
                    }
                }
                return;
            }
            Err(e) => {
                eprintln!("contextosd: {path}: {e}");
                std::process::exit(2);
            }
        }
    }
    if let [_, flag, path] = args.as_slice()
        && flag == "--pin-mcp-tools"
    {
        contextos_adapters::tls::init().unwrap_or_else(|e| fail(e));
        let config = Config::load(std::path::Path::new(path)).unwrap_or_else(|e| fail(e));
        match contextosd::upstream_check::pin_report(&config).await {
            Ok(lines) => {
                for line in lines {
                    println!("{line}");
                }
                return;
            }
            Err(e) => {
                eprintln!("contextosd: {path}: {e}");
                std::process::exit(2);
            }
        }
    }
    if let [_, flag, url] = args.as_slice()
        && flag == "--mcp-stdio"
    {
        // No telemetry: stdout carries the protocol.
        contextos_adapters::tls::init().unwrap_or_else(|e| fail(e));
        if let Err(e) = contextosd::mcp_stdio::run(url).await {
            eprintln!("contextosd --mcp-stdio: {e}");
            std::process::exit(2);
        }
        return;
    }
    if let [_, flag, path] = args.as_slice()
        && flag == "--migrate"
    {
        contextos_adapters::tls::init().unwrap_or_else(|e| fail(e));
        let config = Config::load(std::path::Path::new(path)).unwrap_or_else(|e| fail(e));
        let StoreConfig::Postgres { url_env, .. } = &config.store else {
            fail("--migrate needs a PostgreSQL store; the in-memory store has no schema")
        };
        let url = std::env::var(url_env).unwrap_or_else(|_| fail(format!("{url_env} is not set")));
        let store = contextos_store::postgres::PostgresStore::connect(&url, 1)
            .await
            .unwrap_or_else(|e| fail(e));
        store.migrate().await.unwrap_or_else(|e| fail(e));
        println!("contextosd: schema is current");
        return;
    }
    // Before any client exists: every one trusts the private CAs it names.
    let private_cas = contextos_adapters::tls::init().unwrap_or_else(|e| fail(e));
    let telemetry = contextosd::telemetry::init().unwrap_or_else(|e| fail(e));
    if private_cas > 0 {
        tracing::info!(
            certificates = private_cas,
            "trusting private CAs from CONTEXTOS_CA_BUNDLE"
        );
    }
    let path = match args.as_slice() {
        [_, flag, path] if flag == "--config" => path.clone(),
        _ => unreachable!("arguments were checked above"),
    };
    let config = Config::load(std::path::Path::new(&path)).unwrap_or_else(|e| fail(e));
    let signer = contextosd::audit_signer(&config).await.unwrap_or_else(|e| fail(e));
    let packs = contextosd::load_packs(&config).unwrap_or_else(|e| fail(e));
    for (pack_ref, pack) in &packs {
        tracing::info!(%pack_ref, tenant = %pack.tenant_id, "loaded context pack");
    }
    let dispatch = dispatch_setup_from_config(&config).unwrap_or_else(|e| fail(e));
    for note in dispatch
        .as_ref()
        .map(contextosd::runtime::unbounded_capabilities)
        .unwrap_or_default()
    {
        tracing::warn!("{note}");
    }
    let manifests = dispatch.as_ref().map(|d| d.manifests.as_slice()).unwrap_or_default();
    if let Some(refusal) = contextosd::runtime::timeout_refusal(
        manifests,
        config.server.request_timeout_ms,
        config.server.drain_timeout_ms,
    ) {
        fail(refusal);
    }
    for note in contextosd::workflow_readiness::enforce(&config, &packs, manifests).unwrap_or_else(|e| fail(e)) {
        tracing::warn!("{note}");
    }
    if config.server.mode == contextosd::config::Mode::Production {
        let guards = &config.guards;
        if config.audit.kms.is_none() {
            tracing::warn!(
                "production: the audit signing key is a seed in the environment; keep it in a KMS ([audit.kms])"
            );
        }
        if guards.required_release_refs.as_ref().is_some_and(Vec::is_empty) {
            tracing::warn!("production: required_release_refs = [] opts out of model and evaluator pins");
        }
        if guards.require_user_role == Some(false) {
            tracing::warn!("production: require_user_role = false lets policy evaluate the compiler's default role");
        }
        if config.completion_score_floors().is_none() {
            tracing::warn!("production: completion_requires_scores = false lets runs complete with unjudged effects");
        }
    }
    let timeout = Duration::from_millis(config.server.request_timeout_ms);
    let (app, in_flight) = match &config.store {
        StoreConfig::Memory => {
            if let Some(refusal) = contextosd::config::startup_refusal(&config) {
                fail(refusal);
            }
            tracing::warn!("using in-memory store: state is lost on restart");
            let state = build_state(
                &config,
                Arc::new(Measured(Arc::new(MemoryStore::new()))),
                Measured(Arc::new(MemoryLog::new())),
                signer,
                packs,
                dispatch,
            )
            .unwrap_or_else(|e| fail(e));
            bind_packs(&state).await;
            (router(state.clone(), timeout), state.in_flight.clone())
        }
        StoreConfig::Postgres {
            url_env,
            max_connections,
            acquire_timeout_ms,
            statement_timeout_ms,
        } => {
            let url = std::env::var(url_env).unwrap_or_else(|_| fail(format!("{url_env} is not set")));
            let settings = contextos_store::postgres::PoolSettings {
                max_connections: *max_connections,
                acquire_timeout: Duration::from_millis(*acquire_timeout_ms),
                statement_timeout: Duration::from_millis(*statement_timeout_ms),
            };
            let store = contextos_store::postgres::PostgresStore::connect_with(&url, settings)
                .await
                .unwrap_or_else(|e| fail(e));
            // A current schema needs no DDL, so the runtime role may lack the right to
            // create tables; otherwise migrate now, which needs that right.
            if !store.schema_current().await.unwrap_or_else(|e| fail(e)) {
                store.migrate().await.unwrap_or_else(|e| {
                    fail(format!(
                        "{e}; the schema needs migrating: run `contextosd --migrate <config>` with \
                         {url_env} naming a role that owns the schema"
                    ))
                });
            }
            let store = Arc::new(store);
            tokio::spawn(contextosd::store_metrics::sample_pool(store.clone()));
            let state = build_state(
                &config,
                Arc::new(Measured(store.clone())),
                Measured(store),
                signer,
                packs,
                dispatch,
            )
            .unwrap_or_else(|e| fail(e));
            bind_packs(&state).await;
            (router(state.clone(), timeout), state.in_flight.clone())
        }
    };
    let listener = tokio::net::TcpListener::bind(config.server.listen)
        .await
        .unwrap_or_else(|e| fail(e));
    let shutdown = async {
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
        tracing::info!("shutting down");
    };
    if let Some(tls) = config.server.tls.clone() {
        tracing::info!(listen = %config.server.listen, mutual = tls.client_ca_path.is_some(), "contextosd listening (TLS)");
        contextosd::tls_server::serve(listener, app, tls, shutdown)
            .await
            .unwrap_or_else(|e| fail(e));
    } else {
        tracing::info!(listen = %config.server.listen, "contextosd listening");
        let limits =
            contextosd::tls_server::plain_limits(config.server.max_connections, config.server.header_timeout_secs)
                .unwrap_or_else(|e| fail(e));
        contextosd::tls_server::serve_plain(listener, app, limits, shutdown)
            .await
            .unwrap_or_else(|e| fail(e));
    }
    // Tool calls already sent finish and record their outcome before the process exits.
    let pending = in_flight.count();
    if pending > 0 {
        tracing::info!(pending, "waiting for tool calls in progress");
        let within = Duration::from_millis(config.server.drain_timeout_ms);
        if !in_flight.drained(within).await {
            tracing::warn!(
                pending = in_flight.count(),
                "drain timeout passed with tool calls in progress; their outcomes need reconciliation"
            );
        }
    }
    telemetry.shutdown().await;
}
