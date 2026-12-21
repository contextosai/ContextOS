//! Plain HTTP (HTTP/1.1, and HTTP/2 with prior knowledge) with the same limits the
//! TLS listener applies: a connection cap, a header-read timeout, idle connections
//! closed, and HTTP/2 keepalive. A proxy in front usually bounds clients too, but the
//! server no longer depends on it.

use std::time::Duration;

use super::{DRAIN_TIMEOUT, accept, connection_builder, idle};

/// Connection limits for plain HTTP, from `[server]`.
#[derive(Debug, Clone, Copy)]
pub struct PlainLimits {
    pub max_connections: usize,
    pub header_timeout_secs: u64,
}

/// `[server] max_connections` and `header_timeout_secs`, checked.
pub fn limits(max_connections: usize, header_timeout_secs: u64) -> Result<PlainLimits, String> {
    if max_connections == 0 {
        return Err("server.max_connections must be at least 1".into());
    }
    if header_timeout_secs == 0 {
        return Err("server.header_timeout_secs must be at least 1".into());
    }
    Ok(PlainLimits {
        max_connections,
        header_timeout_secs,
    })
}

/// Serves `app` over plain HTTP on `listener` until `shutdown` resolves, then lets
/// requests in progress finish (up to 30 seconds).
pub async fn serve_plain(
    listener: tokio::net::TcpListener,
    app: axum::Router,
    limits: PlainLimits,
    shutdown: impl std::future::Future<Output = ()>,
) -> Result<(), String> {
    let builder = connection_builder(limits.header_timeout_secs);
    let idle_limit = Duration::from_secs(limits.header_timeout_secs);
    let graceful = hyper_util::server::graceful::GracefulShutdown::new();
    tokio::pin!(shutdown);
    accept::run(&listener, limits.max_connections, shutdown, |accepted| {
        let activity = idle::Activity::new();
        let service = hyper_util::service::TowerToHyperService::new(idle::Counted {
            app: app.clone(),
            activity: activity.clone(),
        });
        let builder = builder.clone();
        let watcher = graceful.watcher();
        tokio::spawn(async move {
            let accept::Accepted { stream, peer, slot } = accepted;
            let _slot = slot;
            let connection = builder.serve_connection_with_upgrades(hyper_util::rt::TokioIo::new(stream), service);
            tokio::select! {
                _ = watcher.watch(connection.into_owned()) => {}
                () = activity.idle(idle_limit) => tracing::debug!(%peer, "closed an idle connection"),
            }
        });
    })
    .await?;
    drop(listener);
    if tokio::time::timeout(DRAIN_TIMEOUT, graceful.shutdown()).await.is_err() {
        tracing::warn!("requests still in progress after 30 seconds; closing");
    }
    Ok(())
}
