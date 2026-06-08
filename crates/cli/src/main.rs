//! The `keyp` command-line entry point: `keygen`, `send`, `recv`.
//!
//! Glue: loads the local identity, then either transfers directly by address (S1 dev path) or
//! connects by key through the relay + discovery servers (S2). End-to-end behaviour is covered by
//! the integration test; building blocks are unit-tested in their own crates.

use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use keyp_core::{receive_file, send_file, ReceiveResult};
use keyp_identity::Identity;
use keyp_magicsock::{MagicSocket, SYNTHETIC_PEER_ADDR};
use keyp_transport::{connect, connect_on, Server};
use keyp_wire::discovery::{
    decode_response, encode_request, record_signing_bytes, unpublish_signing_bytes,
    DiscoveryRequest, DiscoveryResponse, Record, SignedRecord,
};
use keyp_wire::relay::Role;
use keyp_wire::ticket::{Ticket, TICKET_VERSION};
use keyp_wire::FileEntry;

/// How long a published record stays valid (seconds); within the discovery server's max TTL.
const RECORD_TTL_SECS: u64 = 300;
const DISCOVERY_LIMIT: usize = 64 * 1024;

#[derive(Parser)]
#[command(name = "keyp", about = "Secure 1:1 P2P file transfer by key", version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate (and store) this machine's identity, then print its fingerprint.
    Keygen,
    /// Send a file. By key through the relay by default, or directly with `--listen`.
    Send {
        path: PathBuf,
        /// Dev/LAN mode: listen on this address directly instead of using the relay.
        #[arg(long)]
        listen: Option<SocketAddr>,
    },
    /// Receive a file. By key (`kp_…`) by default, or directly with `--connect`.
    Recv {
        /// The `kp_…` key from the sender.
        ticket: Option<String>,
        /// Dev/LAN mode: connect to this sender address directly.
        #[arg(long)]
        connect: Option<SocketAddr>,
        #[arg(long, default_value = ".")]
        out: PathBuf,
        #[arg(long)]
        yes: bool,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Keygen => keygen(),
        Command::Send { path, listen } => match listen {
            Some(addr) => send_direct(path, addr).await,
            None => send_by_key(path).await,
        },
        Command::Recv {
            ticket,
            connect,
            out,
            yes,
        } => match (connect, ticket) {
            (Some(addr), _) => recv_direct(addr, out, yes).await,
            (None, Some(key)) => recv_by_key(key, out, yes).await,
            (None, None) => bail!("provide a kp_ key, or use --connect <addr> for direct mode"),
        },
    }
}

fn keygen() -> Result<()> {
    let identity = load_or_generate()?;
    println!("identity ready");
    println!("fingerprint: {}", identity.fingerprint());
    Ok(())
}

// ---- by key (S2) -------------------------------------------------------------------------------

/// Report whether traffic is flowing over the relay or a direct (hole-punched) path, and announce
/// transitions. Runs until aborted by the caller.
fn spawn_path_watcher(magic: Arc<MagicSocket>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut direct = magic.active_direct().is_some();
        if direct {
            println!("path: direct (peer-to-peer)");
        } else {
            println!("path: relayed (trying for a direct connection in the background...)");
        }
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            let now = magic.active_direct().is_some();
            if now != direct {
                if now {
                    println!("path: direct (upgraded to a peer-to-peer connection)");
                } else {
                    println!("path: relayed (direct connection lost; falling back)");
                }
                direct = now;
            }
        }
    })
}

async fn send_by_key(path: PathBuf) -> Result<()> {
    let identity = load_or_generate()?;
    let relay_url = env_var("KEYP_RELAY_URL")?;
    let discovery_addr = resolve(&env_var("KEYP_DISCOVERY_URL")?).await?;
    let relay_addr = resolve(&relay_url).await?;

    let mut session_id = [0u8; 16];
    getrandom::getrandom(&mut session_id)
        .map_err(|e| anyhow::anyhow!("generating a session id: {e}"))?;

    let magic = MagicSocket::connect_via_relay(relay_addr, session_id, Role::A).await?;
    let server = Server::bind_on(magic.clone(), &identity)?;

    let now = now_unix()?;
    let record = Record {
        id_fingerprint: identity.id_fingerprint(),
        session_id,
        relay_addr: relay_url,
        issued_at: now,
        expires_at: now + RECORD_TTL_SECS,
    };
    let signed = SignedRecord {
        sig: identity.sign(&record_signing_bytes(&record))?,
        signing_key: identity.verifying_key(),
        record,
    };
    match discovery_request(discovery_addr, DiscoveryRequest::Publish { record: signed }).await? {
        DiscoveryResponse::PublishOk => {}
        other => bail!("discovery rejected publish: {other:?}"),
    }

    let ticket = Ticket {
        version: TICKET_VERSION,
        id_fingerprint: identity.id_fingerprint(),
        session_id,
        content_hash: None,
    }
    .encode()?;
    println!("key: {ticket}");
    println!("waiting for the receiver — keep this running until the transfer completes...");

    let connection = server.accept().await?;
    let watcher = spawn_path_watcher(magic.clone());
    let (mut tx, mut rx) = connection.accept_bi().await?;
    send_file(&mut tx, &mut rx, &path).await?;
    watcher.abort();
    println!("done.");

    // Single-use: best-effort unpublish so the key cannot be resolved again.
    let sig = identity.sign(&unpublish_signing_bytes(
        &identity.id_fingerprint(),
        &session_id,
    ))?;
    let _ = discovery_request(
        discovery_addr,
        DiscoveryRequest::Unpublish {
            id_fingerprint: identity.id_fingerprint(),
            session_id,
            sig,
        },
    )
    .await;
    Ok(())
}

async fn recv_by_key(ticket_str: String, out: PathBuf, yes: bool) -> Result<()> {
    let ticket = Ticket::decode(&ticket_str).context("invalid key")?;
    let discovery_addr = resolve(&env_var("KEYP_DISCOVERY_URL")?).await?;

    let signed = match discovery_request(
        discovery_addr,
        DiscoveryRequest::Resolve {
            id_fingerprint: ticket.id_fingerprint,
            session_id: ticket.session_id,
        },
    )
    .await?
    {
        DiscoveryResponse::Resolved { record } => record,
        DiscoveryResponse::NotFound => bail!("key not found or expired; ask the sender to re-send"),
        other => bail!("discovery error: {other:?}"),
    };

    let relay_addr = resolve(&signed.record.relay_addr).await?;
    let magic = MagicSocket::connect_via_relay(relay_addr, ticket.session_id, Role::B).await?;
    let connection = connect_on(magic.clone(), SYNTHETIC_PEER_ADDR, ticket.id_fingerprint)
        .await
        .context("connecting to the sender (identity mismatch or sender offline)")?;
    println!("connected to the sender (identity verified)");

    let watcher = spawn_path_watcher(magic.clone());
    let (mut tx, mut rx) = connection.open_bi().await?;
    let result = receive_and_report(&mut tx, &mut rx, &out, yes).await;
    watcher.abort();
    result
}

/// One discovery request/response over a fresh QUIC connection (TOFU — discovery is untrusted).
async fn discovery_request(
    addr: SocketAddr,
    request: DiscoveryRequest,
) -> Result<DiscoveryResponse> {
    let connection = connect(addr).await.context("connecting to discovery")?;
    let (mut tx, mut rx) = connection.open_bi().await?;
    tx.write_all(&encode_request(&request)?).await?;
    tx.finish()?;
    let bytes = rx.read_to_end(DISCOVERY_LIMIT).await?;
    decode_response(&bytes)
}

// ---- direct (S1 dev/LAN) -----------------------------------------------------------------------

async fn send_direct(path: PathBuf, listen: SocketAddr) -> Result<()> {
    let identity = load_or_generate()?;
    let server = Server::bind(listen, &identity)?;
    println!("listening on {}", server.local_addr()?);
    println!("your fingerprint: {}", identity.fingerprint());
    println!("waiting for the receiver to connect...");

    let connection = server.accept().await?;
    let (mut tx, mut rx) = connection.accept_bi().await?;
    send_file(&mut tx, &mut rx, &path).await?;
    println!("done.");
    Ok(())
}

async fn recv_direct(addr: SocketAddr, out: PathBuf, yes: bool) -> Result<()> {
    let connection = connect(addr).await?;
    match connection.peer_fingerprint() {
        Some(fp) => println!("sender fingerprint: {fp}"),
        None => println!("warning: sender presented no certificate"),
    }
    let (mut tx, mut rx) = connection.open_bi().await?;
    receive_and_report(&mut tx, &mut rx, &out, yes).await
}

// ---- shared ------------------------------------------------------------------------------------

async fn receive_and_report(
    tx: &mut quinn::SendStream,
    rx: &mut quinn::RecvStream,
    out: &std::path::Path,
    yes: bool,
) -> Result<()> {
    let decide = |offer: &FileEntry| accept_offer(offer, yes);
    match receive_file(tx, rx, out, decide).await? {
        ReceiveResult::Rejected => println!("declined."),
        ReceiveResult::Completed {
            offer,
            path,
            verified,
        } => {
            let status = if verified { "verified" } else { "MISMATCH" };
            println!("received {} ({} bytes) [{status}]", offer.name, offer.size);
            println!("saved to {}", path.display());
        }
    }
    Ok(())
}

fn accept_offer(offer: &FileEntry, yes: bool) -> bool {
    println!("incoming file: {} ({} bytes)", offer.name, offer.size);
    if yes {
        return true;
    }
    print!("accept? [y/N] ");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line).is_err() {
        return false;
    }
    matches!(line.trim(), "y" | "Y" | "yes")
}

fn env_var(name: &str) -> Result<String> {
    std::env::var(name).with_context(|| format!("{name} is not set"))
}

fn now_unix() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

/// Resolve a `host:port` (optionally prefixed with a `scheme://`) to a socket address.
async fn resolve(url: &str) -> Result<SocketAddr> {
    let host_port = url.split_once("://").map(|(_, rest)| rest).unwrap_or(url);
    tokio::net::lookup_host(host_port)
        .await
        .with_context(|| format!("resolving {host_port}"))?
        .next()
        .with_context(|| format!("no address for {host_port}"))
}

fn load_or_generate() -> Result<Identity> {
    let path = identity_path()?;
    if path.exists() {
        return Identity::load(&path);
    }
    let identity = Identity::generate()?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    identity.save(&path)?;
    Ok(identity)
}

fn identity_path() -> Result<PathBuf> {
    let dirs = directories::ProjectDirs::from("", "", "keyp")
        .context("could not determine a config directory")?;
    Ok(dirs.config_dir().join("identity.pem"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn resolve_strips_a_scheme_prefix() {
        let a = resolve("127.0.0.1:7824").await.unwrap();
        let b = resolve("quic://127.0.0.1:7824").await.unwrap();
        assert_eq!(a, b);
        assert_eq!(a.port(), 7824);
    }
}
