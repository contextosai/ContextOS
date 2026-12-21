//! MCP servers the gateway runs as local processes: the stdio transport, protocol
//! versions `2025-03-26` to `2025-11-25`.
//!
//! The adapter starts one process per server and keeps it running: an `initialize`
//! handshake (no client capabilities, so the server asks nothing back except `ping`),
//! then newline-delimited JSON-RPC on stdin and stdout. Calls run concurrently. Each
//! request goes out under an id of the adapter's own, and the response gets the
//! caller's id back. Whatever the server writes to stderr is logged.
//!
//! The process gets only the environment it is configured with, not the gateway's.
//! It is stopped when the adapter is dropped. The process is the boundary, so no
//! credential is sent with a call; give the server its secrets through its environment.
//!
//! What a failure means for a call:
//!
//! - The process cannot be started, or the handshake fails: the request was never sent
//!   (not dispatched), and no start is tried again for [`RESTART_AFTER`]. A process
//!   that exits after a good handshake is started again on the next call.
//! - Writing the request fails: the line never ended, and the server reads only whole
//!   lines, so the request was not received (not dispatched).
//! - The process exits with the call outstanding: a read-only call is sent once more to
//!   a new process; an effectful call's outcome is unknown.
//! - No response within the call's timeout: unknown. The server is told with
//!   `notifications/cancelled`, and a late response is dropped.
//! - A line longer than the response limit: the process is stopped, since the stream
//!   can no longer be framed, and outstanding calls are unknown.

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use contextos_contract::ingress::parse_strict;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::oneshot;

use crate::mcp_session::SESSION_VERSIONS;
use crate::transport::Exchange;

/// After a failed start, calls are not dispatched for this long before the next try.
pub const RESTART_AFTER: Duration = Duration::from_secs(1);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest stderr line logged.
const STDERR_LINE: usize = 2048;

/// How to start a server.
#[derive(Debug, Clone)]
pub struct ProcessCommand {
    /// Absolute path of the program; there is no search of `PATH`.
    pub program: PathBuf,
    pub args: Vec<String>,
    /// The process's whole environment.
    pub env: Vec<(String, String)>,
    pub cwd: Option<PathBuf>,
}

type Pending = Arc<Mutex<HashMap<u64, oneshot::Sender<Value>>>>;
type Stdin = Arc<tokio::sync::Mutex<ChildStdin>>;

/// One started process.
struct Running {
    stdin: Stdin,
    pending: Pending,
    alive: Arc<AtomicBool>,
    /// Kept so that dropping the process stops it.
    _child: Child,
}

enum Sent {
    Unsent,
    Died,
    TimedOut(u64),
    Answered(Value),
}

/// A server run as a local process.
pub(crate) struct Process {
    command: ProcessCommand,
    client_name: String,
    max_bytes: usize,
    running: tokio::sync::Mutex<Option<Arc<Running>>>,
    failed_start: Mutex<Option<Instant>>,
    next_id: AtomicU64,
}

impl std::fmt::Debug for Process {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Process")
            .field("program", &self.command.program)
            .finish_non_exhaustive()
    }
}

async fn write_line(stdin: &Stdin, message: &Value) -> bool {
    let mut line = message.to_string().into_bytes();
    line.push(b'\n');
    let mut stdin = stdin.lock().await;
    stdin.write_all(&line).await.is_ok() && stdin.flush().await.is_ok()
}

/// Reads one line of at most `max` bytes: `None` at the end of the stream or when the
/// line is longer.
async fn read_line<R: AsyncRead + Unpin>(reader: &mut BufReader<R>, max: usize, line: &mut Vec<u8>) -> Option<()> {
    line.clear();
    let limit = u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1);
    let read = (&mut *reader).take(limit).read_until(b'\n', line).await.ok()?;
    (read > 0 && line.last() == Some(&b'\n')).then_some(())
}

/// Delivers responses to their callers and answers the server's `ping`.
async fn read_stdout(
    stdout: tokio::process::ChildStdout,
    stdin: Stdin,
    pending: Pending,
    alive: Arc<AtomicBool>,
    max: usize,
) {
    let mut reader = BufReader::new(stdout);
    let mut line = Vec::new();
    while read_line(&mut reader, max, &mut line).await.is_some() {
        let Ok(message) = parse_strict(&line, max) else {
            tracing::warn!("MCP server wrote a line that is not JSON-RPC to stdout");
            continue;
        };
        if let Some(method) = message["method"].as_str() {
            if message.get("id").is_some() {
                let answer = if method == "ping" {
                    json!({"jsonrpc": "2.0", "id": message["id"], "result": {}})
                } else {
                    json!({"jsonrpc": "2.0", "id": message["id"],
                        "error": {"code": -32601, "message": "the client offers no capabilities"}})
                };
                write_line(&stdin, &answer).await;
            }
            continue;
        }
        let waiter = message["id"]
            .as_u64()
            .and_then(|id| pending.lock().ok().and_then(|mut p| p.remove(&id)));
        if let Some(waiter) = waiter {
            let _ = waiter.send(message);
        }
    }
    if line.len() > max {
        tracing::warn!("MCP server wrote a line over the response limit: stopping it");
    }
    alive.store(false, Ordering::SeqCst);
    // Dropping the senders tells every outstanding call that the process is gone.
    if let Ok(mut pending) = pending.lock() {
        pending.clear();
    }
}

async fn log_stderr(stderr: tokio::process::ChildStderr, program: String) {
    let mut reader = BufReader::new(stderr);
    let mut line = Vec::new();
    loop {
        line.clear();
        match (&mut reader)
            .take(STDERR_LINE as u64)
            .read_until(b'\n', &mut line)
            .await
        {
            Ok(0) | Err(_) => return,
            Ok(_) => {
                let text = String::from_utf8_lossy(&line);
                tracing::info!(program, "{}", text.trim_end());
            }
        }
    }
}

impl Process {
    pub(crate) fn new(command: ProcessCommand, client_name: String, max_bytes: usize) -> Self {
        Self {
            command,
            client_name,
            max_bytes,
            running: tokio::sync::Mutex::default(),
            failed_start: Mutex::default(),
            next_id: AtomicU64::new(1),
        }
    }

    fn spawn(&self) -> Option<Running> {
        let mut command = Command::new(&self.command.program);
        command
            .args(&self.command.args)
            .env_clear()
            .envs(self.command.env.iter().map(|(k, v)| (k, v)))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        if let Some(cwd) = &self.command.cwd {
            command.current_dir(cwd);
        }
        let mut child = match command.spawn() {
            Ok(child) => child,
            Err(e) => {
                tracing::warn!(program = %self.command.program.display(), error = %e, "MCP server could not start");
                return None;
            }
        };
        let stdin: Stdin = Arc::new(tokio::sync::Mutex::new(child.stdin.take()?));
        let pending = Pending::default();
        let alive = Arc::new(AtomicBool::new(true));
        tokio::spawn(read_stdout(
            child.stdout.take()?,
            stdin.clone(),
            pending.clone(),
            alive.clone(),
            self.max_bytes,
        ));
        tokio::spawn(log_stderr(
            child.stderr.take()?,
            self.command.program.display().to_string(),
        ));
        Some(Running {
            stdin,
            pending,
            alive,
            _child: child,
        })
    }

    async fn request(&self, running: &Running, mut message: Value, timeout: Duration) -> Sent {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        message["id"] = json!(id);
        let (tx, rx) = oneshot::channel();
        match running.pending.lock() {
            Ok(mut pending) if running.alive.load(Ordering::SeqCst) => pending.insert(id, tx),
            _ => return Sent::Unsent,
        };
        if !write_line(&running.stdin, &message).await {
            if let Ok(mut pending) = running.pending.lock() {
                pending.remove(&id);
            }
            return Sent::Unsent;
        }
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(response)) => Sent::Answered(response),
            Ok(Err(_)) => Sent::Died,
            Err(_) => {
                if let Ok(mut pending) = running.pending.lock() {
                    pending.remove(&id);
                }
                Sent::TimedOut(id)
            }
        }
    }

    /// Starts the process and completes the handshake, unless a start failed lately.
    async fn start(&self) -> Option<Running> {
        if self
            .failed_start
            .lock()
            .ok()?
            .is_some_and(|t| t.elapsed() < RESTART_AFTER)
        {
            return None;
        }
        let started = self.handshake().await;
        if let Ok(mut failed) = self.failed_start.lock() {
            *failed = started.is_none().then(Instant::now);
        }
        started
    }

    async fn handshake(&self) -> Option<Running> {
        let running = self.spawn()?;
        let initialize = json!({"jsonrpc": "2.0", "method": "initialize", "params": {
            "protocolVersion": SESSION_VERSIONS[0], "capabilities": {},
            "clientInfo": {"name": self.client_name, "version": env!("CARGO_PKG_VERSION")}}});
        let Sent::Answered(answer) = self.request(&running, initialize, HANDSHAKE_TIMEOUT).await else {
            tracing::warn!(program = %self.command.program.display(), "MCP server did not answer initialize");
            return None;
        };
        let version = answer["result"]["protocolVersion"].as_str().unwrap_or_default();
        if !SESSION_VERSIONS.contains(&version) {
            tracing::warn!(program = %self.command.program.display(), version, "MCP server answered an unsupported protocol version");
            return None;
        }
        let initialized = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
        write_line(&running.stdin, &initialized).await.then_some(running)
    }

    /// The running process, started when there is none.
    async fn running(&self) -> Option<Arc<Running>> {
        let mut slot = self.running.lock().await;
        if let Some(running) = slot.as_ref().filter(|r| r.alive.load(Ordering::SeqCst)) {
            return Some(running.clone());
        }
        *slot = None;
        let running = Arc::new(self.start().await?);
        *slot = Some(running.clone());
        Some(running)
    }

    /// Sends one JSON-RPC request (see the module documentation for failures).
    pub(crate) async fn send(&self, body: &Value, timeout: Duration, read_only: bool) -> Exchange {
        for attempt in 0..2 {
            let Some(running) = self.running().await else {
                return Exchange::NotSent;
            };
            match self.request(&running, body.clone(), timeout).await {
                Sent::Unsent => return Exchange::NotSent,
                Sent::Died if read_only && attempt == 0 => {}
                Sent::Died => return Exchange::Lost,
                Sent::TimedOut(id) => {
                    let cancel = json!({"jsonrpc": "2.0", "method": "notifications/cancelled",
                        "params": {"requestId": id, "reason": "timed out"}});
                    write_line(&running.stdin, &cancel).await;
                    return Exchange::Lost;
                }
                Sent::Answered(mut response) => {
                    response["id"] = body["id"].clone();
                    return Exchange::Response {
                        status: 200,
                        content_type: "application/json".into(),
                        body: response.to_string().into_bytes(),
                        session: None,
                    };
                }
            }
        }
        Exchange::Lost
    }
}
