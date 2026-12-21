//! Plain HTTP applies the same connection limits as TLS: a header-read timeout, idle
//! connections closed, and a connection cap. Also: tool timeouts that would outlive a
//! request or a shutdown are refused at startup.

use std::time::Duration;

use contextosd::tls_server::{plain_limits, serve_plain};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

async fn serve(max_connections: usize, header_timeout_secs: u64) -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = axum::Router::new().route("/healthz", axum::routing::get(|| async { "ok" }));
    let limits = plain_limits(max_connections, header_timeout_secs).unwrap();
    tokio::spawn(async move {
        serve_plain(listener, app, limits, std::future::pending())
            .await
            .unwrap();
    });
    addr
}

async fn closed_within(stream: &mut TcpStream, within: Duration) -> bool {
    let mut buf = [0u8; 1024];
    let deadline = tokio::time::Instant::now() + within;
    loop {
        match tokio::time::timeout_at(deadline, stream.read(&mut buf)).await {
            Ok(Ok(0) | Err(_)) => return true,
            Ok(Ok(_)) => {}
            Err(_) => return false,
        }
    }
}

async fn get(addr: std::net::SocketAddr) -> String {
    reqwest::get(format!("http://{addr}/healthz"))
        .await
        .unwrap()
        .text()
        .await
        .unwrap()
}

#[tokio::test]
async fn a_plain_client_trickling_headers_or_idling_is_disconnected() {
    let addr = serve(16, 1).await;
    let mut slow = TcpStream::connect(addr).await.unwrap();
    slow.write_all(b"GET /healthz HTTP/1.1\r\nHost: 127").await.unwrap();
    assert!(
        closed_within(&mut slow, Duration::from_secs(5)).await,
        "slow headers closed"
    );
    let mut idle = TcpStream::connect(addr).await.unwrap();
    assert!(
        closed_within(&mut idle, Duration::from_secs(5)).await,
        "idle connection closed"
    );
    assert_eq!(get(addr).await, "ok");
}

#[tokio::test]
async fn plain_connections_past_the_cap_wait_for_a_slot() {
    let addr = serve(1, 30).await;
    let held = TcpStream::connect(addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let waiting = tokio::spawn(get(addr));
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!waiting.is_finished(), "a request past the cap waits");
    drop(held);
    let served = tokio::time::timeout(Duration::from_secs(5), waiting).await;
    assert_eq!(served.unwrap().unwrap(), "ok");
}

#[test]
fn zero_limits_are_refused() {
    assert!(plain_limits(0, 30).is_err());
    assert!(plain_limits(10, 0).is_err());
}

#[test]
fn tool_timeouts_at_or_over_the_request_or_drain_timeout_are_refused() {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples/support-refund/capabilities/issue_refund.json"
    ))
    .unwrap();
    let mut manifest: contextos_gateway::CapabilityManifest = serde_json::from_str(&text).unwrap();
    manifest.timeout_ms = 10_000;
    let manifests = [manifest];
    assert_eq!(contextosd::runtime::timeout_refusal(&manifests, 15_000, 25_000), None);
    let refusal = contextosd::runtime::timeout_refusal(&manifests, 10_000, 25_000).unwrap();
    assert!(
        refusal.contains("issue_refund") && refusal.contains("10000 ms"),
        "{refusal}"
    );
    assert!(contextosd::runtime::timeout_refusal(&manifests, 15_000, 9_000).is_some());
}
