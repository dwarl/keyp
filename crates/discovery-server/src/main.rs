//! keyp discovery server binary: binds `KEYP_DISCOVERY_BIND` and serves the directory.

use anyhow::{Context, Result};
use keyp_identity::Identity;
use keyp_transport::Server;

const DEFAULT_BIND: &str = "0.0.0.0:8443";

#[tokio::main]
async fn main() -> Result<()> {
    keyp_observability::init(keyp_observability::Profile::Server);
    let bind = std::env::var("KEYP_DISCOVERY_BIND").unwrap_or_else(|_| DEFAULT_BIND.to_string());
    let identity = Identity::generate()?;
    let server = Server::bind_public(
        bind.parse().context("invalid KEYP_DISCOVERY_BIND")?,
        &identity,
    )?;
    tracing::info!(addr = %server.local_addr()?, "keyp-discovery listening");
    keyp_discovery_server::run(server).await
}
