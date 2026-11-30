//! keyp discovery server library: the directory core plus the QUIC serve loop.

mod directory;
mod limits;
mod mailbox;

pub use directory::{Directory, FRESHNESS_SECS, MAX_PER_IDENTITY, MAX_RECORDS, MAX_TTL_SECS};
pub use mailbox::{
    Mailbox, CELL_TTL_SECS, MAX_CELLS, MAX_CELLS_PER_IP, MAX_CELL_BYTES, MAX_MSGS_PER_SLOT,
};

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use keyp_transport::{Connection, Server};
use keyp_wire::discovery::{decode_request, encode_response, DiscoveryResponse, DISCOVERY_VERSION};
use keyp_wire::net::prefix;
use limits::{ConnLimiter, MAX_CONNS_PER_PREFIX};
use tokio::sync::Semaphore;

/// Caps a single framed request (tag + version + payload) for either protocol on this endpoint.
const MAX_REQUEST_BYTES: usize = 8 * 1024;

/// Hard ceiling on one request's lifetime (read + handle + respond + drain). A client that opens
/// a stream and never finishes it (slowloris) is cut here instead of parking a task forever.
const SERVE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Connections (handshake + serve) in flight at once; past this, validated attempts are refused.
const MAX_CONNECTIONS: usize = 256;

/// A handshake that has not completed by now is dropped, freeing its permit.
const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Serve discovery and mailbox requests on an already-bound QUIC server until an accept error.
///
/// Each handshake runs in its own task, so a client that never completes one cannot stall the
/// accept loop. Unvalidated sources get a stateless Retry first: a spoofed address never gets a
/// handshake slot.
pub async fn run(server: Server) -> Result<()> {
    let directory = Arc::new(Mutex::new(Directory::new()));
    let mailbox = Arc::new(Mutex::new(Mailbox::new()));
    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let per_prefix = ConnLimiter::default();
    loop {
        let incoming = server.accept_incoming().await.context("accept failed")?;
        if !incoming.remote_address_validated() {
            if let Err(e) = incoming.retry() {
                e.into_incoming().ignore();
            }
            continue;
        }
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            incoming.refuse();
            continue;
        };
        let Some(guard) =
            per_prefix.try_acquire(prefix(incoming.remote_address().ip()), MAX_CONNS_PER_PREFIX)
        else {
            incoming.refuse();
            continue;
        };
        let directory = directory.clone();
        let mailbox = mailbox.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _guard = guard;
            let conn = match tokio::time::timeout(HANDSHAKE_TIMEOUT, incoming).await {
                Ok(Ok(conn)) => Connection::from(conn),
                Ok(Err(e)) => {
                    tracing::debug!(error = %e, "discovery handshake failed");
                    return;
                }
                Err(_) => {
                    tracing::debug!("discovery handshake timed out");
                    return;
                }
            };
            match tokio::time::timeout(SERVE_TIMEOUT, serve(conn, directory, mailbox)).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => tracing::debug!(error = %e, "discovery connection error"),
                Err(_) => tracing::debug!("discovery connection timed out"),
            }
        });
    }
}

async fn serve(
    conn: Connection,
    directory: Arc<Mutex<Directory>>,
    mailbox: Arc<Mutex<Mailbox>>,
) -> Result<()> {
    let (mut send, mut recv) = conn.accept_bi().await?;
    let remote_ip = conn.remote_address().ip();
    let bytes = recv.read_to_end(MAX_REQUEST_BYTES).await?;
    let (tag, version, payload) = keyp_wire::split_frame(&bytes)?;
    let now_unix = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let response_bytes = match tag {
        keyp_wire::TAG_DISCOVERY => {
            if version != DISCOVERY_VERSION {
                encode_response(&DiscoveryResponse::Error {
                    message: format!(
                        "unsupported discovery version {version} (server speaks {DISCOVERY_VERSION})"
                    ),
                })?
            } else {
                let request = decode_request(payload)?;
                let response = {
                    let mut dir = directory.lock().expect("directory mutex poisoned");
                    dir.evict_expired(now_unix);
                    dir.handle_from(request, now_unix, remote_ip)
                };
                encode_response(&response)?
            }
        }
        keyp_wire::TAG_MAILBOX => {
            if version != keyp_wire::mailbox::MAILBOX_VERSION {
                keyp_wire::mailbox::encode_response(&keyp_wire::mailbox::MailboxResponse::Error {
                    message: format!(
                        "unsupported mailbox version {version} (server speaks {})",
                        keyp_wire::mailbox::MAILBOX_VERSION
                    ),
                })?
            } else {
                let request = keyp_wire::mailbox::decode_request(payload)?;
                let response = {
                    let mut mbx = mailbox.lock().expect("mailbox mutex poisoned");
                    mbx.evict_expired(now_unix);
                    mbx.handle(request, now_unix, remote_ip)
                };
                keyp_wire::mailbox::encode_response(&response)?
            }
        }
        other => anyhow::bail!("unknown protocol tag {other}"),
    };
    send.write_all(&response_bytes).await?;
    send.finish()?;
    // Wait until the peer has consumed the response (and closed) before dropping the connection,
    // so the finished stream is delivered rather than aborted by an immediate CONNECTION_CLOSE.
    let _ = send.stopped().await;
    Ok(())
}
