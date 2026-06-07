//! keyp relay server library: the routing core plus the async forward/evict loop.

mod router;

pub use router::{Action, Relay, MAX_SESSIONS, SLOT_TTL};

use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use tokio::net::UdpSocket;

const EVICT_INTERVAL: Duration = Duration::from_secs(10);
/// Large enough for any single UDP datagram (jumbo-safe).
const RECV_BUF: usize = 64 * 1024;

/// Run the relay forward/evict loop on an already-bound socket until a socket error occurs.
pub async fn run(socket: UdpSocket) -> Result<()> {
    let mut relay = Relay::new();
    let mut buf = vec![0u8; RECV_BUF];
    let mut evict = tokio::time::interval(EVICT_INTERVAL);

    loop {
        tokio::select! {
            received = socket.recv_from(&mut buf) => {
                let (len, src) = received.context("relay recv_from failed")?;
                if let Action::Forward { to, bytes } = relay.handle(src, &buf[..len], Instant::now()) {
                    let _ = socket.send_to(&bytes, to).await;
                }
            }
            _ = evict.tick() => {
                relay.evict_stale(Instant::now(), SLOT_TTL);
            }
        }
    }
}
