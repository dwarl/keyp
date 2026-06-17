//! The `keyp` command-line entry point: `keygen`, `send`, `recv`.
//!
//! Glue: loads the local identity, then either transfers directly by address (S1 dev path) or
//! connects by key through the relay + discovery servers (S2). End-to-end behaviour is covered by
//! the integration test; building blocks are unit-tested in their own crates.

use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex as StdMutex;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use keyp_cli::identity_store::load_or_generate;
use keyp_cli::mailbox;
use keyp_core::{receive_file, send_file, CoreError, ReceiveResult, SendOutcome};
use keyp_magicsock::{MagicSocket, SYNTHETIC_PEER_ADDR};
use keyp_transport::{connect, connect_on, Server};
use keyp_wire::discovery::{
    decode_response, encode_request, record_signing_bytes, unpublish_signing_bytes,
    DiscoveryRequest, DiscoveryResponse, Record, SignedRecord, DISCOVERY_VERSION,
};
use keyp_wire::mailbox::ConnectInfo;
use keyp_wire::relay::Role;
use keyp_wire::ticket::{Ticket, TICKET_VERSION};
use keyp_wire::FileEntry;

/// How long a published record stays valid (seconds); within the discovery server's max TTL.
const RECORD_TTL_SECS: u64 = 300;
const DISCOVERY_LIMIT: usize = 64 * 1024;
/// How long the receiver waits for the sender's graceful close before tearing down anyway (B10).
const SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(10);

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
        /// Hand out a short speakable code instead of a kp_ key (PAKE-secured).
        #[arg(long, conflicts_with = "listen")]
        code: bool,
    },
    /// Receive a file. By key (`kp_…`) by default, or directly with `--connect`.
    Recv {
        /// The kp_… key or the short code from the sender.
        #[arg(conflicts_with = "connect")]
        ticket: Option<String>,
        /// Dev/LAN mode: connect to this sender address directly.
        #[arg(long)]
        connect: Option<SocketAddr>,
        #[arg(long, default_value = ".")]
        out: PathBuf,
        #[arg(long)]
        yes: bool,
    },
    /// Check env + connectivity to the relay and discovery servers.
    Doctor,
}

/// A CLI failure with a category that maps to a process exit code.
enum CliError {
    Usage(String),          // 2 — bad invocation / missing configuration
    Network(anyhow::Error), // 3 — relay/discovery/peer unreachable
    Verification,           // 4 — received bytes failed the BLAKE3 check
    Declined,               // 5 — receiver declined the transfer
    NotFound,               // 6 — key not found or expired
    Other(anyhow::Error),   // 1 — anything else
}

impl CliError {
    fn code(&self) -> u8 {
        match self {
            CliError::Other(_) => 1,
            CliError::Usage(_) => 2,
            CliError::Network(_) => 3,
            CliError::Verification => 4,
            CliError::Declined => 5,
            CliError::NotFound => 6,
        }
    }

    fn report(&self) {
        let msg = match self {
            CliError::Usage(m) => format!("usage: {m}"),
            CliError::Network(e) => format!("network error: {}", display_safe(&format!("{e:#}"))),
            CliError::Verification => {
                "integrity check failed: the received file did not match its hash".to_string()
            }
            CliError::Declined => "the receiver declined the transfer".to_string(),
            CliError::NotFound => "key not found or expired; ask the sender to re-send".to_string(),
            CliError::Other(e) => format!("error: {}", display_safe(&format!("{e:#}"))),
        };
        eprintln!("{msg}");
    }
}

impl From<anyhow::Error> for CliError {
    fn from(e: anyhow::Error) -> Self {
        CliError::Other(e)
    }
}

impl From<CoreError> for CliError {
    fn from(e: CoreError) -> Self {
        match e {
            // A failure once bytes are flowing is, to a calling script, a network failure.
            CoreError::Io(_) | CoreError::Protocol(_) | CoreError::IncompatibleVersion(_) => {
                CliError::Network(anyhow::Error::new(e))
            }
            CoreError::PeerReported(_) => CliError::Other(anyhow::Error::new(e)),
            CoreError::DestinationExists(_) => CliError::Usage(e.to_string()),
        }
    }
}

#[tokio::main]
async fn main() {
    keyp_observability::init(keyp_observability::Profile::Client);
    let result = match Cli::parse().command {
        Command::Keygen => keygen().map_err(CliError::from),
        Command::Send { path, listen, code } => match (listen, code) {
            (Some(addr), _) => send_direct(path, addr).await,
            (None, true) => send_by_code(path).await,
            (None, false) => send_by_key(path).await,
        },
        Command::Recv {
            ticket,
            connect,
            out,
            yes,
        } => match (connect, ticket) {
            (Some(addr), _) => recv_direct(addr, out, yes).await,
            (None, Some(input)) => {
                if input.starts_with("kp_") {
                    recv_by_key(input, out, yes).await
                } else {
                    recv_by_code(input, out, yes).await
                }
            }
            (None, None) => Err(CliError::Usage(
                "provide a kp_ key, or use --connect <addr> for direct mode".to_string(),
            )),
        },
        Command::Doctor => run_doctor().await,
    };
    if let Err(e) = result {
        e.report();
        std::process::exit(e.code() as i32);
    }
}

fn keygen() -> Result<()> {
    let identity = load_or_generate()?;
    println!("identity ready");
    println!("fingerprint: {}", identity.fingerprint());
    Ok(())
}

async fn run_doctor() -> std::result::Result<(), CliError> {
    let report = keyp_cli::doctor::run().await;
    report.print();
    if report.failed() {
        // Map "something is unreachable/misconfigured" onto the existing network exit code.
        Err(CliError::Network(anyhow::anyhow!(
            "doctor reported failures"
        )))
    } else {
        Ok(())
    }
}

// ---- progress bar helpers ----------------------------------------------------------------------

/// A handle shared between the transfer task and the path watcher: the active progress bar.
type BarSlot = Arc<StdMutex<Option<indicatif::ProgressBar>>>;

/// Create a byte-level progress bar showing transferred/total, speed, ETA, and a trailing message.
fn progress_bar(total: u64) -> indicatif::ProgressBar {
    let pb = indicatif::ProgressBar::new(total);
    pb.set_style(
        indicatif::ProgressStyle::with_template(
            "{bar:30} {bytes}/{total_bytes} ({bytes_per_sec}, ETA {eta}) {msg}",
        )
        .expect("valid template")
        .progress_chars("=>-"),
    );
    pb
}

// ---- by key (S2) -------------------------------------------------------------------------------

/// Poll the active transport path every 300 ms and update the progress bar's trailing message.
/// Runs until aborted by the caller.
fn spawn_path_watcher(magic: Arc<MagicSocket>, bar: BarSlot) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            let label = if magic.active_direct().is_some() {
                "path: direct"
            } else {
                "path: relayed"
            };
            if let Some(pb) = bar.lock().unwrap().as_ref() {
                pb.set_message(label);
            }
        }
    })
}

async fn send_by_key(path: PathBuf) -> std::result::Result<(), CliError> {
    let identity = load_or_generate()?;
    let relay_url = env_var("KEYP_RELAY_URL")?;
    let discovery_addr = resolve(&env_var("KEYP_DISCOVERY_URL")?)
        .await
        .map_err(CliError::Network)?;
    let relay_addr = resolve(&relay_url).await.map_err(CliError::Network)?;

    let mut session_id = [0u8; 16];
    getrandom::getrandom(&mut session_id)
        .map_err(|e| anyhow::anyhow!("generating a session id: {e}"))?;

    let magic = MagicSocket::connect_via_relay(relay_addr, session_id, Role::A)
        .await
        .map_err(CliError::Network)?;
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
    match discovery_request(discovery_addr, DiscoveryRequest::Publish { record: signed })
        .await
        .map_err(CliError::Network)?
    {
        DiscoveryResponse::PublishOk => {}
        other => {
            return Err(CliError::Other(anyhow::anyhow!(
                "discovery rejected publish: {other:?}"
            )))
        }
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

    // Run the transfer, then ALWAYS unpublish (single-use) regardless of how it ended, so the
    // key can't be resolved again while it points at a finished/closed session (B20).
    let outcome = serve_one_transfer(&server, magic.clone(), &path).await;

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

    outcome
}

/// Accept one connection on `server` and send `path` over it with a progress bar + path watcher.
async fn serve_one_transfer(
    server: &Server,
    magic: Arc<MagicSocket>,
    path: &std::path::Path,
) -> std::result::Result<(), CliError> {
    let connection = server.accept().await.map_err(CliError::Network)?;

    let total = std::fs::metadata(path)
        .map_err(|e| CliError::Other(e.into()))?
        .len();
    let bar: BarSlot = Arc::new(StdMutex::new(Some(progress_bar(total))));
    // ProgressBar is Arc-backed; this clone is a second handle to the same bar (one for the
    // watcher slot, one for the send closure).
    let pb = bar.lock().unwrap().clone().unwrap();
    let watcher = spawn_path_watcher(magic, bar.clone());
    let (mut tx, mut rx) = connection.accept_bi().await.map_err(CliError::Network)?;
    let outcome = send_file(&mut tx, &mut rx, path, |n| pb.set_position(n)).await;
    watcher.abort();
    match outcome? {
        SendOutcome::Completed => pb.finish_with_message("done"),
        SendOutcome::Declined => {
            pb.finish_and_clear();
            return Err(CliError::Declined);
        }
    }
    // Graceful close: the receiver keeps its endpoint alive until it sees this, so its `Complete`
    // ack is delivered before either side tears down (B10).
    connection.close();
    let _ = tokio::time::timeout(SHUTDOWN_GRACE, server.wait_idle()).await;
    Ok(())
}

/// Send by short code (S5): claim a mailbox slot, hand out the speakable code, run the PAKE
/// handshake to deliver the sealed connection info, then serve the transfer like by-key mode.
/// Nothing is published to discovery — the receiver gets everything via the mailbox.
async fn send_by_code(path: PathBuf) -> std::result::Result<(), CliError> {
    let identity = load_or_generate()?;
    let relay_url = env_var("KEYP_RELAY_URL")?;
    let discovery_addr = resolve(&env_var("KEYP_DISCOVERY_URL")?)
        .await
        .map_err(CliError::Network)?;
    let relay_addr = resolve(&relay_url).await.map_err(CliError::Network)?;

    let mut session_id = [0u8; 16];
    getrandom::getrandom(&mut session_id)
        .map_err(|e| anyhow::anyhow!("generating a session id: {e}"))?;

    let magic = MagicSocket::connect_via_relay(relay_addr, session_id, Role::A)
        .await
        .map_err(CliError::Network)?;
    let server = Server::bind_on(magic.clone(), &identity)?;

    let handshake = mailbox::sender_claim(discovery_addr)
        .await
        .map_err(CliError::Network)?;
    println!("code: {}", handshake.code);
    println!("on the other machine: keyp recv {}", handshake.code);
    println!("waiting for the receiver — the code expires in ~2 minutes...");

    // PAKE + key confirmation + sealed connection info. The session_id is revealed only to the
    // peer that proved knowledge of the code (closes B1).
    let info = ConnectInfo {
        id_fingerprint: identity.id_fingerprint(),
        session_id,
        relay_addr: relay_url,
    };
    handshake.finish(&info).await.map_err(CliError::Other)?;
    println!("receiver authenticated; transferring...");

    serve_one_transfer(&server, magic, &path).await
}

async fn recv_by_key(
    ticket_str: String,
    out: PathBuf,
    yes: bool,
) -> std::result::Result<(), CliError> {
    let ticket = Ticket::decode(&ticket_str)
        .context("invalid key")
        .map_err(CliError::Other)?;
    let discovery_addr = resolve(&env_var("KEYP_DISCOVERY_URL")?)
        .await
        .map_err(CliError::Network)?;

    let signed = match discovery_request(
        discovery_addr,
        DiscoveryRequest::Resolve {
            id_fingerprint: ticket.id_fingerprint,
            session_id: ticket.session_id,
        },
    )
    .await
    .map_err(CliError::Network)?
    {
        DiscoveryResponse::Resolved { record } => record,
        DiscoveryResponse::NotFound => return Err(CliError::NotFound),
        other => {
            return Err(CliError::Other(anyhow::anyhow!(
                "discovery error: {other:?}"
            )))
        }
    };

    relay_receive(
        &signed.record.relay_addr,
        ticket.session_id,
        ticket.id_fingerprint,
        out,
        yes,
    )
    .await
}

/// Receive by short code (S5): run the PAKE handshake against the mailbox to authenticate the
/// sender and decrypt the connection info, then reuse the relay connect + receive path.
async fn recv_by_code(
    code_str: String,
    out: PathBuf,
    yes: bool,
) -> std::result::Result<(), CliError> {
    let code = keyp_pake::Code::parse(&code_str).map_err(|_| {
        CliError::Usage("not a kp_ key or a short code (<number>-word-word)".to_string())
    })?;
    let discovery_addr = resolve(&env_var("KEYP_DISCOVERY_URL")?)
        .await
        .map_err(CliError::Network)?;

    let info = match mailbox::receiver_handshake(discovery_addr, &code).await {
        Ok(info) => info,
        Err(e) if e.downcast_ref::<mailbox::CodeNotFound>().is_some() => {
            return Err(CliError::NotFound)
        }
        Err(e) => return Err(CliError::Other(e)),
    };
    println!("code accepted; sender authenticated");

    relay_receive(
        &info.relay_addr,
        info.session_id,
        info.id_fingerprint,
        out,
        yes,
    )
    .await
}

/// Connect to the sender via the relay (with the S3 direct upgrade) pinning `id_fingerprint`,
/// then receive one file into `out`.
async fn relay_receive(
    relay_addr_url: &str,
    session_id: [u8; 16],
    id_fingerprint: [u8; 32],
    out: PathBuf,
    yes: bool,
) -> std::result::Result<(), CliError> {
    let relay_addr = resolve(relay_addr_url).await.map_err(CliError::Network)?;
    let magic = MagicSocket::connect_via_relay(relay_addr, session_id, Role::B)
        .await
        .map_err(CliError::Network)?;
    let connection = connect_on(magic.clone(), SYNTHETIC_PEER_ADDR, id_fingerprint)
        .await
        .context("connecting to the sender (identity mismatch or sender offline)")
        .map_err(CliError::Network)?;
    println!("connected to the sender (identity verified)");

    let bar: BarSlot = Arc::new(StdMutex::new(None));
    let watcher = spawn_path_watcher(magic.clone(), bar.clone());
    let (mut tx, mut rx) = connection.open_bi().await.map_err(CliError::Network)?;
    let result = receive_and_report(&mut tx, &mut rx, &out, yes, bar).await;
    watcher.abort();
    if result.is_ok() {
        // Wait for the sender's graceful close so our `Complete` ack is delivered first (B10).
        let _ = tokio::time::timeout(SHUTDOWN_GRACE, connection.closed()).await;
    }
    result
}

/// One discovery request/response over a fresh QUIC connection (TOFU — discovery is untrusted).
async fn discovery_request(
    addr: SocketAddr,
    request: DiscoveryRequest,
) -> Result<DiscoveryResponse> {
    let connection = connect(addr).await.context("connecting to discovery")?;
    let (mut tx, mut rx) = connection.open_bi().await?;
    tx.write_all(&keyp_wire::frame(
        keyp_wire::TAG_DISCOVERY,
        DISCOVERY_VERSION,
        &encode_request(&request)?,
    ))
    .await?;
    tx.finish()?;
    let bytes = rx.read_to_end(DISCOVERY_LIMIT).await?;
    decode_response(&bytes)
}

// ---- direct (S1 dev/LAN) -----------------------------------------------------------------------

async fn send_direct(path: PathBuf, listen: SocketAddr) -> std::result::Result<(), CliError> {
    let identity = load_or_generate()?;
    let server = Server::bind(listen, &identity)?;
    println!("listening on {}", server.local_addr()?);
    println!("your fingerprint: {}", identity.fingerprint());
    println!("waiting for the receiver to connect...");

    let total = std::fs::metadata(&path)
        .map_err(|e| CliError::Other(e.into()))?
        .len();
    let pb = progress_bar(total);
    let connection = server.accept().await.map_err(CliError::Network)?;
    let (mut tx, mut rx) = connection.accept_bi().await.map_err(CliError::Network)?;
    match send_file(&mut tx, &mut rx, &path, |n| pb.set_position(n)).await? {
        SendOutcome::Completed => pb.finish_with_message("done"),
        SendOutcome::Declined => {
            pb.finish_and_clear();
            return Err(CliError::Declined);
        }
    }
    // Graceful close: the receiver keeps its endpoint alive until it sees this, so its `Complete`
    // ack is delivered before either side tears down (B10).
    connection.close();
    let _ = tokio::time::timeout(SHUTDOWN_GRACE, server.wait_idle()).await;
    Ok(())
}

async fn recv_direct(
    addr: SocketAddr,
    out: PathBuf,
    yes: bool,
) -> std::result::Result<(), CliError> {
    let connection = connect(addr).await.map_err(CliError::Network)?;
    match connection.peer_fingerprint() {
        Some(fp) => println!("sender fingerprint: {fp}"),
        None => println!("warning: sender presented no certificate"),
    }
    let (mut tx, mut rx) = connection.open_bi().await.map_err(CliError::Network)?;
    let result =
        receive_and_report(&mut tx, &mut rx, &out, yes, Arc::new(StdMutex::new(None))).await;
    if result.is_ok() {
        // Wait for the sender's graceful close so our `Complete` ack is delivered first (B10).
        let _ = tokio::time::timeout(SHUTDOWN_GRACE, connection.closed()).await;
    }
    result
}

// ---- shared ------------------------------------------------------------------------------------

/// Receive a file, showing a progress bar after the offer is accepted.
///
/// The bar is lazily inserted into `bar` inside `decide` so the path watcher can update its
/// message as soon as the bar exists, without a separate synchronisation mechanism.
async fn receive_and_report(
    tx: &mut quinn::SendStream,
    rx: &mut quinn::RecvStream,
    out: &std::path::Path,
    yes: bool,
    bar: BarSlot,
) -> std::result::Result<(), CliError> {
    let bar_d = bar.clone();
    let decide = |offer: &FileEntry| {
        let accepted = accept_offer(offer, yes);
        if accepted {
            *bar_d.lock().unwrap() = Some(progress_bar(offer.size));
        }
        accepted
    };
    let bar_p = bar.clone();
    let on_progress = move |n: u64| {
        if let Some(pb) = bar_p.lock().unwrap().as_ref() {
            pb.set_position(n);
        }
    };

    let result = receive_file(tx, rx, out, decide, on_progress).await?;
    if let Some(pb) = bar.lock().unwrap().as_ref() {
        pb.finish_with_message("done");
    }
    match result {
        ReceiveResult::Rejected => {
            println!("declined.");
            return Err(CliError::Declined);
        }
        ReceiveResult::Completed { offer, path } => {
            println!(
                "received {} ({} bytes) [verified]",
                display_safe(&offer.name),
                offer.size
            );
            println!("saved to {}", path.display());
        }
        ReceiveResult::HashMismatch { offer } => {
            println!(
                "received {} ({} bytes) [MISMATCH] — discarded",
                display_safe(&offer.name),
                offer.size
            );
            return Err(CliError::Verification);
        }
    }
    Ok(())
}

/// Strip control characters from a peer-controlled string before printing it, so a crafted
/// filename or error message cannot inject ANSI escapes into the user's terminal (CP-11).
fn display_safe(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect()
}

fn accept_offer(offer: &FileEntry, yes: bool) -> bool {
    println!(
        "incoming file: {} ({} bytes)",
        display_safe(&offer.name),
        offer.size
    );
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

fn env_var(name: &str) -> std::result::Result<String, CliError> {
    std::env::var(name).map_err(|_| CliError::Usage(format!("{name} is not set")))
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

    #[test]
    fn exit_codes_match_categories() {
        assert_eq!(CliError::Usage("x".into()).code(), 2);
        assert_eq!(CliError::Network(anyhow::anyhow!("x")).code(), 3);
        assert_eq!(CliError::Verification.code(), 4);
        assert_eq!(CliError::Declined.code(), 5);
        assert_eq!(CliError::NotFound.code(), 6);
        assert_eq!(CliError::Other(anyhow::anyhow!("x")).code(), 1);
    }
}
