//! keyp relay server library: the routing core plus the async forward/evict loop.

mod router;

pub use router::{Action, Relay, MAX_SESSIONS, SLOT_TTL};

use std::time::{Duration, Instant};

use anyhow::Result;
use tokio::net::UdpSocket;

const EVICT_INTERVAL: Duration = Duration::from_secs(10);
/// Large enough for any single UDP datagram (jumbo-safe).
const RECV_BUF: usize = 64 * 1024;
/// Abort only after this many recv failures in a row — transient errors (e.g. Windows
/// `WSAECONNRESET` from earlier sends to NAT-expired client addresses) must not kill a public
/// server, but a persistently dead socket must not spin forever either.
const MAX_CONSECUTIVE_RECV_ERRORS: usize = 100;

/// Run the relay forward/evict loop on an already-bound socket until the socket fails
/// persistently.
pub async fn run(socket: UdpSocket) -> Result<()> {
    let mut relay = Relay::new();
    let mut buf = vec![0u8; RECV_BUF];
    let mut evict = tokio::time::interval(EVICT_INTERVAL);
    let mut consecutive_errors = 0usize;

    loop {
        tokio::select! {
            received = socket.recv_from(&mut buf) => {
                match received {
                    Ok((len, src)) => {
                        consecutive_errors = 0;
                        if let Action::Forward { to, bytes } =
                            relay.handle(src, &buf[..len], Instant::now())
                        {
                            let _ = socket.send_to(&bytes, to).await;
                        }
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "relay recv_from failed");
                        consecutive_errors += 1;
                        if consecutive_errors >= MAX_CONSECUTIVE_RECV_ERRORS {
                            return Err(anyhow::anyhow!("relay socket failing persistently: {e}"));
                        }
                    }
                }
            }
            _ = evict.tick() => {
                relay.evict_stale(Instant::now(), SLOT_TTL);
            }
        }
    }
}
