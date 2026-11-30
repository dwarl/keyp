//! `keyp doctor` against real in-process discovery + relay servers (positive), and against a dead
//! port (negative). Mirrors the harness in `by_key.rs`.
//!
//! # Race-avoidance design
//!
//! Both scenarios mutate the same process-global env vars (`KEYP_DISCOVERY_URL`,
//! `KEYP_RELAY_URL`). Rather than two separate `#[tokio::test]` functions guarded by a
//! shared mutex (which still risks subtle ordering issues under the default multi-threaded
//! test executor), both scenarios are placed in a single `#[tokio::test]` that runs them
//! sequentially. This is the simplest dependency-free approach and is guaranteed race-free
//! with no need for `--test-threads=1`.

use std::time::Duration;

use keyp_cli::doctor::{self, Status};
use keyp_identity::Identity;
use keyp_transport::Server;
use tokio::net::UdpSocket;

#[tokio::test]
async fn doctor_live_and_dead() {
    // ── Positive scenario: both servers alive ─────────────────────────────────

    // Relay.
    let relay_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay_socket.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = keyp_relay_server::run(relay_socket).await;
    });

    // Discovery.
    let identity = Identity::generate().unwrap();
    let discovery = Server::bind_public("127.0.0.1:0".parse().unwrap(), &identity).unwrap();
    let discovery_addr = discovery.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = keyp_discovery_server::run(discovery).await;
    });

    std::env::set_var("KEYP_DISCOVERY_URL", discovery_addr.to_string());
    std::env::set_var("KEYP_RELAY_URL", relay_addr.to_string());

    let report = doctor::run_with_timeout(Duration::from_secs(3)).await;
    report.print();
    assert!(!report.failed(), "expected all checks to pass");
    let reachable: Vec<_> = report
        .checks
        .iter()
        .filter(|c| c.name == "discovery reachable" || c.name == "relay reachable")
        .collect();
    assert_eq!(reachable.len(), 2);
    assert!(reachable.iter().all(|c| c.status == Status::Ok));
    let relay = reachable.iter().find(|c| c.name == "relay reachable");
    assert_eq!(relay.map(|c| c.detail.as_str()), Some("v4"));

    // ── Negative scenario: dead ports ─────────────────────────────────────────

    std::env::set_var("KEYP_DISCOVERY_URL", "127.0.0.1:1");
    std::env::set_var("KEYP_RELAY_URL", "127.0.0.1:1");

    let report = doctor::run_with_timeout(Duration::from_millis(300)).await;
    assert!(report.failed(), "dead ports must fail");
}
