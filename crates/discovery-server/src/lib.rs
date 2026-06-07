//! keyp discovery server library: the directory core plus the QUIC serve loop.

mod directory;

pub use directory::{Directory, FRESHNESS_SECS, MAX_PER_IDENTITY, MAX_RECORDS, MAX_TTL_SECS};

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use keyp_transport::{Connection, Server};
use keyp_wire::discovery::{decode_request, encode_response};

const MAX_REQUEST_BYTES: usize = 64 * 1024;

/// Serve discovery requests on an already-bound QUIC server until an accept error occurs.
pub async fn run(server: Server) -> Result<()> {
    let directory = Arc::new(Mutex::new(Directory::new()));
    loop {
        let conn = server.accept().await.context("accept failed")?;
        let directory = directory.clone();
        tokio::spawn(async move {
            if let Err(e) = serve(conn, directory).await {
                eprintln!("discovery connection error: {e}");
            }
        });
    }
}

async fn serve(conn: Connection, directory: Arc<Mutex<Directory>>) -> Result<()> {
    let (mut send, mut recv) = conn.accept_bi().await?;
    let bytes = recv.read_to_end(MAX_REQUEST_BYTES).await?;
    let request = decode_request(&bytes)?;
    let now_unix = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let response = {
        let mut dir = directory.lock().expect("directory mutex poisoned");
        dir.evict_expired(now_unix);
        dir.handle(request, now_unix)
    };
    send.write_all(&encode_response(&response)?).await?;
    send.finish()?;
    // Wait until the peer has consumed the response (and closed) before dropping the connection,
    // so the finished stream is delivered rather than aborted by an immediate CONNECTION_CLOSE.
    let _ = send.stopped().await;
    Ok(())
}
