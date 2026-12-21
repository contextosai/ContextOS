//! The accept loop shared by the TLS and plain HTTP listeners: a connection slot
//! first, then an accepted connection, with a pause after a failed accept.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::{ACCEPT_BACKOFF_MAX, ACCEPT_BACKOFF_MIN};

/// One accepted connection and the slot it holds until it closes.
pub(super) struct Accepted {
    pub(super) stream: TcpStream,
    pub(super) peer: SocketAddr,
    pub(super) slot: OwnedSemaphorePermit,
}

/// Accepts connections on `listener`, at most `max_connections` open at once, handing
/// each to `on`, until `shutdown` resolves.
pub(super) async fn run(
    listener: &TcpListener,
    max_connections: usize,
    mut shutdown: Pin<&mut impl Future<Output = ()>>,
    mut on: impl FnMut(Accepted),
) -> Result<(), String> {
    let slots = Arc::new(Semaphore::new(max_connections));
    let mut backoff = ACCEPT_BACKOFF_MIN;
    loop {
        // A slot first: at the cap, connections wait in the accept queue.
        let slot = tokio::select! {
            slot = slots.clone().acquire_owned() => slot.map_err(|e| e.to_string())?,
            () = &mut shutdown => return Ok(()),
        };
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((stream, peer)) => {
                    backoff = ACCEPT_BACKOFF_MIN;
                    on(Accepted { stream, peer, slot });
                }
                Err(error) => {
                    // Out of file descriptors, every accept fails until a connection
                    // closes: pause rather than spin.
                    tracing::warn!(%error, pause = ?backoff, "accept failed");
                    tokio::select! {
                        () = tokio::time::sleep(backoff) => {}
                        () = &mut shutdown => return Ok(()),
                    }
                    backoff = (backoff * 2).min(ACCEPT_BACKOFF_MAX);
                }
            },
            () = &mut shutdown => return Ok(()),
        }
    }
}
