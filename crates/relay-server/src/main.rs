//! keyp relay server binary: binds `KEYP_RELAY_BIND` and runs the forwarding loop.

use anyhow::{Context, Result};
use tokio::net::UdpSocket;

const DEFAULT_BIND: &str = "0.0.0.0:7824";

#[tokio::main]
async fn main() -> Result<()> {
    keyp_observability::init(keyp_observability::Profile::Server);
    let bind = std::env::var("KEYP_RELAY_BIND").unwrap_or_else(|_| DEFAULT_BIND.to_string());
    let socket = UdpSocket::bind(&bind)
        .await
        .with_context(|| format!("binding relay UDP socket on {bind}"))?;
    tracing::info!(addr = %socket.local_addr()?, "keyp-relay listening");
    keyp_relay_server::run(socket).await
}
