//! The service on a Unix domain socket: binding it safely, naming each caller by
//! its peer credentials, bounding connections, sizes and time, and running the
//! timer that reloads the policy and sweeps abandoned claims.

use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::server::{Peer, Service};
use super::wire::{Refusal, Response, encode, frame_len};
use crate::engine::now;

/// Where and as what the service runs.
#[derive(Debug, Clone)]
pub struct Options {
    /// The endpoint state directory.
    pub dir: PathBuf,
    pub socket: PathBuf,
    /// What routed commands are rewritten to run.
    pub executor_command: String,
}

/// Refuses a socket directory others could write: they could replace the socket.
fn check_directory(dir: &Path) -> Result<(), String> {
    let meta = std::fs::metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    if meta.mode() & 0o022 != 0 {
        return Err(format!(
            "{} is writable by other users: the socket could be replaced",
            dir.display()
        ));
    }
    Ok(())
}

/// Binds `socket`, replacing a stale socket but never a live service or another
/// kind of file, and sets its mode.
fn bind(socket: &Path, mode: u32) -> Result<UnixListener, String> {
    let dir = socket.parent().ok_or("the socket has no directory")?;
    if !dir.exists() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    }
    check_directory(dir)?;
    match std::fs::symlink_metadata(socket) {
        Ok(meta) if !meta.file_type().is_socket() => {
            return Err(format!("{} exists and is not a socket", socket.display()));
        }
        Ok(_) if std::os::unix::net::UnixStream::connect(socket).is_ok() => {
            return Err(format!("a service is already listening on {}", socket.display()));
        }
        Ok(_) => std::fs::remove_file(socket).map_err(|e| e.to_string())?,
        Err(_) => {}
    }
    let listener = UnixListener::bind(socket).map_err(|e| format!("{}: {e}", socket.display()))?;
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(mode)).map_err(|e| e.to_string())?;
    Ok(listener)
}

async fn write_response(stream: &mut UnixStream, response: &Response) {
    if let Ok(frame) = encode(response) {
        let _ = stream.write_all(&frame).await;
        let _ = stream.shutdown().await;
    }
}

/// One connection: one request, one response, within `limit`. `slot` is held until
/// the decision itself finishes, even after the caller was told it timed out, so the
/// connection limit bounds the work in progress, not only the open sockets.
async fn connection(service: Arc<Service>, mut stream: UnixStream, limit: Duration, slot: OwnedSemaphorePermit) {
    // The kernel's account of the caller; a connection without one is not served.
    let Ok(cred) = stream.peer_cred() else {
        return;
    };
    let peer = Peer {
        uid: cred.uid(),
        pid: cred.pid(),
    };
    // A user holding no role is refused before anything it sends is read.
    if service.roles(peer.uid).is_empty() {
        let refusal = Refusal::new("unauthorized", format!("user {} holds no role", peer.uid));
        return write_response(&mut stream, &Response::refused("", refusal)).await;
    }
    let read = tokio::time::timeout(limit, async {
        let mut header = [0u8; 4];
        stream
            .read_exact(&mut header)
            .await
            .map_err(|e| Refusal::new("malformed", e.to_string()))?;
        let len = frame_len(header)?;
        let mut body = vec![0u8; len];
        stream
            .read_exact(&mut body)
            .await
            .map_err(|e| Refusal::new("malformed", e.to_string()))?;
        Ok::<_, Refusal>(body)
    })
    .await;
    let frame = match read {
        Ok(Ok(frame)) => frame,
        Ok(Err(refusal)) => return write_response(&mut stream, &Response::refused("", refusal)).await,
        Err(_) => {
            let refusal = Refusal::new("timeout", "the request was not received in time");
            return write_response(&mut stream, &Response::refused("", refusal)).await;
        }
    };
    let worker = Arc::clone(&service);
    let decided = tokio::time::timeout(
        limit,
        tokio::task::spawn_blocking(move || {
            let answer = worker.handle(peer, &frame, now());
            drop(slot);
            answer
        }),
    )
    .await;
    let response = match decided {
        Ok(Ok(response)) => response,
        Ok(Err(_)) => Response::refused("", Refusal::new("internal", "the request could not be decided")),
        // The decision may still complete and claim the operation: the caller
        // treats a timeout as an unknown answer, never as permission.
        Err(_) => Response::refused("", Refusal::new("timeout", "the request was not decided in time")),
    };
    let _ = tokio::time::timeout(limit, write_response(&mut stream, &response)).await;
}

/// More connections than can be open at once.
const OPEN: u32 = 1 << 16;

/// Serves until [`Service::request_stop`]; removes the socket on the way out.
async fn serve(service: Arc<Service>, listener: UnixListener, socket: PathBuf) {
    let config = service.config();
    let slots = Arc::new(Semaphore::new(config.max_connections.max(1)));
    let limit = Duration::from_millis(config.request_timeout_ms.max(100));
    let mut ticker = tokio::time::interval(Duration::from_millis(250));
    // Held by each connection until its answer is written; a decision's slot is
    // released earlier, when the decision ends.
    let open = Arc::new(Semaphore::new(OPEN as usize));
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let Ok((mut stream, _)) = accepted else { continue };
                match Arc::clone(&slots).try_acquire_owned() {
                    Ok(permit) => {
                        let service = Arc::clone(&service);
                        let Ok(writing) = Arc::clone(&open).try_acquire_owned() else { continue };
                        tokio::spawn(async move {
                            connection(service, stream, limit, permit).await;
                            drop(writing);
                        });
                    }
                    Err(_) => {
                        tokio::spawn(async move {
                            let refusal = Refusal::new("busy", "too many connections");
                            write_response(&mut stream, &Response::refused("", refusal)).await;
                        });
                    }
                }
            }
            _ = ticker.tick() => {
                if service.stopping() {
                    break;
                }
            }
        }
    }
    // Let connections in flight write their answer (a shutdown's own reply among
    // them) before the runtime, and with it their tasks, is dropped.
    let _ = tokio::time::timeout(limit, open.acquire_many(OPEN)).await;
    let _ = std::fs::remove_file(&socket);
}

/// A service running on its own thread (tests, and `ctx endpoint serve` through
/// [`run`]).
#[derive(Debug)]
pub struct Running {
    pub service: Arc<Service>,
    pub socket: PathBuf,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Running {
    /// Stops the service and waits for it.
    pub fn stop(mut self) {
        self.service.request_stop();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Binds the socket and starts serving on a new thread.
pub fn start(mut options: Options) -> Result<Running, String> {
    // The state directory's resolved path, once: no link on it can be repointed later.
    if let Ok(resolved) = options.dir.canonicalize() {
        options.dir = resolved;
    }
    let (policy, _) = crate::engine::load_policy(&options.dir);
    // Decisions run on blocking threads, each holding a connection slot: no more
    // threads than slots.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .max_blocking_threads(policy.service.max_connections.max(1))
        .build()
        .map_err(|e| e.to_string())?;
    // State that must be protected and is not: refuse to start rather than serve
    // decisions an agent's user could rewrite.
    let euid = rustix::process::geteuid().as_raw();
    let agents = policy.service.holders(super::wire::Role::Agent, euid, policy.profile);
    if let super::state::Protection::Violated(reason) =
        super::state::Protection::check(&options.dir, euid, policy.profile, &agents)
    {
        return Err(format!("the endpoint state is not protected: {reason}"));
    }
    let mode = policy.service.socket_mode()?;
    let listener = runtime.block_on(async { bind(&options.socket, mode) })?;
    // The socket is created by this process: its owner is the service's user.
    let uid = std::fs::metadata(&options.socket).map_err(|e| e.to_string())?.uid();
    let service = Arc::new(Service::new(options.dir.clone(), uid, options.executor_command, now()));
    // The timer on its own thread: a slow decision never delays a reload (a
    // suspension bundle) or the sweep.
    let timer = Arc::clone(&service);
    std::thread::Builder::new()
        .name("contextos-endpointd-timer".into())
        .spawn(move || {
            let mut last = 0;
            while !timer.stopping() {
                let at = now();
                if at != last {
                    last = at;
                    timer.tick(at);
                }
                std::thread::sleep(Duration::from_millis(250));
            }
        })
        .map_err(|e| e.to_string())?;
    let serving = Arc::clone(&service);
    let socket = options.socket.clone();
    let thread = std::thread::Builder::new()
        .name("contextos-endpointd".into())
        .spawn(move || runtime.block_on(serve(serving, listener, socket)))
        .map_err(|e| e.to_string())?;
    Ok(Running {
        service,
        socket: options.socket,
        thread: Some(thread),
    })
}

/// Runs the service in the foreground until it is told to stop.
pub fn run(options: Options) -> Result<(), String> {
    let running = start(options)?;
    if let Some(thread) = running.thread {
        thread.join().map_err(|_| "the service thread panicked".to_string())?;
    }
    Ok(())
}
